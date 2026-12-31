//! `apassy_request_declaration` (ADR 0053, broker-v0 section 4d): an agent asks the owner
//! for one exact declaration of a credential that it can see, and an iPhone of the vault
//! approves or denies it.
//!
//! The broker opens the request and waits; `questions::declaration_worker` carries it. This
//! module never writes a declaration, and the answer gives the agent no permission: each
//! use still goes to the bouncer. When the call ends, the request ends too, so no approval
//! can arrive for a question that nobody asks any more.

use std::time::{Duration, Instant};

use serde_json::json;

use super::agent_items::{begin, deny, invalid, resume};
use super::decide::{BrokerContext, lock};
use crate::agent::wire::{WireResponse, codes};
use crate::relay::membership::questions_membership;
use crate::vault::declaration_request::{
    DeclarationRefusal, DeclarationRequestState, MAX_DECLARATION_REQUESTS_PER_HOUR,
    NewDeclarationRequest,
};
use crate::vault::{
    ActivityDecision, Declaration, Environment, MembershipPurpose, NewActivity, RelayMembership,
    Reversibility, RiskLevel, Scope, TrustedDeviceKind, Vault,
};

const OPERATION: &str = "request a declaration";
const POLL: Duration = Duration::from_millis(100);

/// A `request_declaration` request, as the agent sent it.
#[derive(Debug)]
pub(super) struct DeclarationAsk<'a> {
    pub item_id: u64,
    pub environment: &'a str,
    pub risk: &'a str,
    pub scope: &'a str,
    pub reversibility: &'a str,
    pub project: Option<&'a str>,
    pub reason: &'a str,
    pub cwd: Option<&'a str>,
}

fn refusal(refusal: DeclarationRefusal, item_id: u64) -> WireResponse {
    let (code, text) = match refusal {
        DeclarationRefusal::NotFound => (
            "not_found",
            format!("No credential {item_id} is visible to this agent."),
        ),
        DeclarationRefusal::Archived => ("item_archived", super::run::archived_reason(item_id)),
        DeclarationRefusal::NeedsReview => ("review_required", super::run::review_reason(item_id)),
        DeclarationRefusal::Contradicted => (
            "declaration_refused",
            concat!(
                "Apassy found signs in this credential that need stricter values. Ask for stricter values, or ask the owner to set the declaration in Apassy on the ",
                crate::computer!(),
                "."
            )
            .to_owned(),
        ),
        DeclarationRefusal::OwnerSet => (
            "declaration_refused",
            concat!(
                "The owner confirmed a stricter value or another project. Only the owner changes it, in Apassy on the ",
                crate::computer!(),
                "."
            )
            .to_owned(),
        ),
        DeclarationRefusal::Invalid => (
            "invalid_request",
            "State a project of 1 to 64 bytes and a reason of 1 to 500 bytes.".to_owned(),
        ),
        DeclarationRefusal::Denied => return denied(),
        DeclarationRefusal::Busy => (
            codes::QUESTION_WAITING,
            super::run::QUESTION_WAITING.to_owned(),
        ),
        DeclarationRefusal::TooMany => (
            codes::TOO_MANY_REQUESTS,
            format!(
                "This agent made {MAX_DECLARATION_REQUESTS_PER_HOUR} declaration requests in the last hour. Tell the user."
            ),
        ),
        DeclarationRefusal::Changed => ("declaration_changed", CHANGED.to_owned()),
        DeclarationRefusal::AlreadySet | DeclarationRefusal::Storage => (
            "broker_error",
            "The broker cannot store the request.".to_owned(),
        ),
    };
    WireResponse::failure(code, text)
}

const CHANGED: &str = "The credential, its declaration, or its access changed while the owner was asked. Nothing was saved. Read apassy_list_access, then ask again if it is still needed.";

fn answer(item_id: u64, saved: bool) -> WireResponse {
    WireResponse::success(json!({
        "item_id": item_id,
        "status": if saved { "saved" } else { "already_set" },
        "note": "The declaration gives no permission. Apassy decides each use of the credential.",
    }))
}

fn denied() -> WireResponse {
    WireResponse::failure(
        "declaration_denied",
        "The owner denied this declaration. Do not ask for it again; tell the user.",
    )
}

/// An iPhone of the vault that can sign an approval: its requests are on, and it has a relay
/// number and an answer key of its own. When this Mac asks through its own queue, only a number
/// in that queue counts, as for the answer (`questions::worker::answering_in`).
fn has_approver(vault: &Vault) -> bool {
    questions_membership(vault)
        .ok()
        .flatten()
        .is_some_and(|membership| has_approver_in(vault, &membership))
}

fn has_approver_in(vault: &Vault, membership: &RelayMembership) -> bool {
    let own = membership
        .purposes
        .contains(&MembershipPurpose::RequestsMac);
    vault.question_key().ok().flatten().is_some()
        && vault.answering_devices().is_ok_and(|devices| {
            devices.iter().any(|device| {
                device.kind == TrustedDeviceKind::Iphone
                    && if own {
                        device.relay_devices.contains_key(&membership.team_id)
                    } else {
                        !device.relay_devices.is_empty()
                    }
                    && device
                        .answer_key
                        .as_ref()
                        .is_some_and(|key| *key != device.sign_key)
            })
        })
}

pub(super) fn request(ctx: &BrokerContext, token: &str, ask: &DeclarationAsk<'_>) -> WireResponse {
    let values = (
        Environment::parse(ask.environment),
        RiskLevel::parse(ask.risk),
        Scope::parse(ask.scope),
        Reversibility::parse(ask.reversibility),
    );
    let (Ok(environment), Ok(risk), Ok(scope), Ok(reversibility)) = values else {
        return invalid(
            "Name every value: environment (local, development, staging, production), risk (low, medium, high), scope (read-only, read-write, admin), and reversibility (reversible, partial, irreversible).",
        );
    };
    let caller = match begin(ctx, token, OPERATION, ask.cwd, None) {
        Ok(caller) => caller,
        Err(response) => return response,
    };
    let item_id = ask.item_id;
    let id = {
        let mut guard = lock(&ctx.vault);
        let vault = match resume(&mut guard, &caller, token, OPERATION) {
            Ok(vault) if vault.epoch() == caller.epoch => vault,
            Ok(_) => return super::decide::locked_response(),
            Err(response) => return response,
        };
        let refused =
            |vault: &mut Vault, response| deny(vault, &caller.agent, None, OPERATION, response);
        // The declared project stays; without one, the project of the agent.
        let project = match ask.project.map(str::trim).filter(|text| !text.is_empty()) {
            Some(project) => project.to_owned(),
            None => vault
                .declaration(item_id)
                .ok()
                .flatten()
                .map(|declaration| declaration.project)
                .filter(|project| !project.is_empty())
                .unwrap_or_else(|| caller.project_label()),
        };
        let new = NewDeclarationRequest {
            agent_id: caller.agent.id,
            agent_name: caller.agent.name.clone(),
            project_label: caller.project_label(),
            reason: ask.reason.to_owned(),
            item_id,
            declaration: Declaration {
                project,
                environment,
                risk,
                scope,
                reversibility,
            },
        };
        let now = crate::broker::learning::now();
        // One waiting question for each agent (ADR 0025 section 3). The vault counts the
        // declaration requests.
        if ctx
            .approvals
            .pending()
            .iter()
            .any(|pending| pending.agent == caller.agent.name)
        {
            return refused(vault, refusal(DeclarationRefusal::Busy, item_id));
        }
        if !has_approver(vault) {
            let response = WireResponse::failure(
                "no_approver",
                concat!(
                    "No iPhone of this vault can approve a declaration. Ask the owner to set it in Apassy on the ",
                    crate::computer!(),
                    "."
                ),
            );
            return refused(vault, response);
        }
        let until = now.saturating_add(ctx.approval_timeout.as_secs());
        match vault.open_declaration_request(&new, until) {
            Ok((id, created)) => {
                if created {
                    let name = vault
                        .declaration_request(id)
                        .map_or_else(String::new, |r| r.basis.title);
                    let _ = vault.record_activity(&NewActivity {
                        agent_id: Some(caller.agent.id),
                        agent_name: caller.agent.name.clone(),
                        item_id: Some(item_id),
                        operation: OPERATION.to_owned(),
                        decision: ActivityDecision::Allow,
                        reason: crate::text::strip_hidden(&format!(
                            "{} asked the owner to declare \"{name}\" as {}, {} risk, {}, {}. It waits for your iPhone.",
                            caller.agent.name,
                            environment.as_str(),
                            risk.as_str(),
                            scope.as_str(),
                            reversibility.as_str()
                        )),
                    });
                }
                id
            }
            Err(DeclarationRefusal::AlreadySet) => return answer(item_id, false),
            Err(why) => return refused(vault, refusal(why, item_id)),
        }
    };
    ctx.approvals.notify_watchers();
    let _waiting = super::operations::waiting();
    let deadline = Instant::now() + ctx.approval_timeout;
    loop {
        let cancelled = super::operations::cancelled();
        let now = Instant::now();
        {
            let mut guard = lock(&ctx.vault);
            let Some(vault) = guard
                .as_mut()
                .filter(|vault| !vault.is_locked() && vault.epoch() == caller.epoch)
            else {
                return super::decide::locked_response();
            };
            match vault.refresh_declaration_request(id) {
                Some(DeclarationRequestState::Applied) => {
                    super::operations::observed_effect();
                    return answer(item_id, true);
                }
                Some(DeclarationRequestState::Denied) => return denied(),
                Some(DeclarationRequestState::Open) if cancelled => {
                    vault.leave_declaration_request(id);
                    return super::operations::cancelled_response();
                }
                Some(DeclarationRequestState::Open) => {
                    if now >= deadline {
                        vault.leave_declaration_request(id);
                        return WireResponse::failure(
                            "declaration_waiting",
                            "The owner did not answer in time. Nothing was saved. Tell the user, or call again.",
                        );
                    }
                }
                Some(DeclarationRequestState::Ended) | None => {
                    return refusal(DeclarationRefusal::Changed, item_id);
                }
            }
        }
        std::thread::sleep(POLL.min(deadline.saturating_duration_since(now)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::relay::membership::new_device_uuid;
    use crate::sync::DeviceKey;

    const TEAM: &str = "t_7k2m5q4x3c";
    const OWN: &str = "t_5n4p6r7t2v";

    fn membership(team: &str, purpose: MembershipPurpose) -> RelayMembership {
        let key = DeviceKey::generate().unwrap();
        RelayMembership {
            team_id: team.to_owned(),
            relay_url: "https://relay.example.test".to_owned(),
            device_id: 1,
            public_key: key.public_key().to_vec(),
            key_pkcs8: key.pkcs8().unwrap().clone(),
            purposes: [purpose].into_iter().collect(),
            created_at: 0,
            pin: None,
            alt: Vec::new(),
        }
    }

    #[test]
    fn an_iphone_with_its_requests_off_is_no_approver() {
        const PASS: &str = "synthetic-approver-pass";
        let dir = tempfile::tempdir().unwrap();
        let mut vault = Vault::create(&dir.path().join("mac.apassy"), PASS).unwrap();
        vault.unlock(PASS).unwrap();
        vault.ensure_question_key().unwrap();
        vault
            .add_relay_membership(&membership(TEAM, MembershipPurpose::Questions))
            .unwrap();
        assert!(!has_approver(&vault));
        let phone = new_device_uuid().unwrap();
        let (relay, answer) = (
            DeviceKey::generate().unwrap(),
            DeviceKey::generate().unwrap(),
        );
        vault
            .register_trusted_device(
                &phone,
                "Synthetic iPhone",
                TrustedDeviceKind::Iphone,
                relay.public_key(),
                Some(answer.public_key()),
            )
            .unwrap();
        vault.set_trusted_device_relay_id(&phone, TEAM, 7).unwrap();
        assert!(has_approver(&vault));
        vault.set_requests_on(&phone, false).unwrap();
        assert!(!has_approver(&vault));
        vault.set_requests_on(&phone, true).unwrap();
        assert!(has_approver(&vault));

        // The own queue of this Mac: only an iPhone with a number there can answer.
        let own = membership(OWN, MembershipPurpose::RequestsMac);
        assert!(!has_approver_in(&vault, &own));
        vault.set_trusted_device_relay_id(&phone, OWN, 8).unwrap();
        assert!(has_approver_in(&vault, &own));
        vault.set_requests_on(&phone, false).unwrap();
        assert!(!has_approver_in(&vault, &own));
    }
}
