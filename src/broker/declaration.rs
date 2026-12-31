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
use crate::vault::declaration_request::{
    DeclarationRefusal, DeclarationRequestState, MAX_DECLARATION_REQUESTS_PER_HOUR,
    NewDeclarationRequest,
};
use crate::vault::{
    ActivityDecision, Declaration, Environment, NewActivity, Reversibility, RiskLevel, Scope,
    TrustedDeviceKind, Vault,
};

const OPERATION: &str = "request a declaration";
const POLL: Duration = Duration::from_millis(100);
/// A denied change is not asked again for this long.
const DENIED_REPEAT_SECONDS: u64 = 3600;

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

/// An iPhone of the vault that can sign an approval: a relay number and an answer key of
/// its own.
fn has_approver(vault: &Vault) -> bool {
    vault.question_key().ok().flatten().is_some()
        && vault.trusted_devices().is_ok_and(|devices| {
            devices.iter().any(|device| {
                device.kind == TrustedDeviceKind::Iphone
                    && !device.relay_devices.is_empty()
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
        let known = vault.declaration_requests();
        let mine = || known.iter().filter(|r| r.agent_id == caller.agent.id);
        let same = |r: &crate::vault::declaration_request::DeclarationRequest| {
            r.basis.item_id == item_id
                && r.after.declaration.environment == environment
                && r.after.declaration.risk == risk
                && r.after.declaration.scope == scope
                && r.after.declaration.reversibility == reversibility
        };
        if mine().any(|r| {
            r.state == DeclarationRequestState::Denied
                && same(r)
                && r.decided_at
                    .is_some_and(|at| at.saturating_add(DENIED_REPEAT_SECONDS) > now)
        }) {
            return denied();
        }
        let joins = mine().any(|r| r.state == DeclarationRequestState::Open && same(r));
        if !joins {
            // One waiting question for each agent (ADR 0025 section 3).
            let busy = mine().any(|r| r.state == DeclarationRequestState::Open)
                || ctx
                    .approvals
                    .pending()
                    .iter()
                    .any(|pending| pending.agent == caller.agent.name);
            if busy {
                let response =
                    WireResponse::failure(codes::QUESTION_WAITING, super::run::QUESTION_WAITING);
                return refused(vault, response);
            }
            if vault.declaration_requests_in_last_hour(caller.agent.id)
                >= MAX_DECLARATION_REQUESTS_PER_HOUR
            {
                let response = WireResponse::failure(
                    codes::TOO_MANY_REQUESTS,
                    format!(
                        "This agent made {MAX_DECLARATION_REQUESTS_PER_HOUR} declaration requests in the last hour. Tell the user."
                    ),
                );
                return refused(vault, response);
            }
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
                        reason: format!(
                            "{} asked the owner to declare \"{name}\" as {}, {} risk, {}, {}. It waits for your iPhone.",
                            caller.agent.name,
                            environment.as_str(),
                            risk.as_str(),
                            scope.as_str(),
                            reversibility.as_str()
                        ),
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
                    vault.end_declaration_request(id, DeclarationRequestState::Ended);
                    return super::operations::cancelled_response();
                }
                Some(DeclarationRequestState::Open) => {
                    // Another call of the agent can wait longer for the same request.
                    if now >= deadline
                        && vault.declaration_request(id).is_none_or(|request| {
                            request.waiting_until <= crate::broker::learning::now()
                        })
                    {
                        vault.end_declaration_request(id, DeclarationRequestState::Ended);
                    }
                    if now >= deadline {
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
