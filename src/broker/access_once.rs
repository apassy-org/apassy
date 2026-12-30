//! Access consent precedes ordinary routing. It never supplies execution consent.
use std::path::Path;
use std::sync::{Arc, Mutex, Weak};

use super::approvals::{OwnerAction, OwnerProof};
use crate::agent::wire::WireResponse;
use crate::questions::access_request::{self as wire, Choice, DeviceKind, Outcome, Receipt};
use crate::relay::membership::{questions_membership, this_device};
use crate::vault::{AgentSummary, EnvDelivery, Vault, VaultErrorKind};

fn fail() -> WireResponse {
    WireResponse::failure(
        "access_once_unavailable",
        "This scoped allowance is unavailable or consumed. Check its status; do not repeat the use.",
    )
}
fn short(s: &str, n: usize) -> String {
    let mut out = String::new();
    for c in wire::display_text(s).chars() {
        if out.len() + c.len_utf8() > n {
            break;
        }
        out.push(c);
    }
    out
}
pub fn create(
    vault: &mut Vault,
    agent: &AgentSummary,
    item: u64,
    reason: &str,
    cwd: Option<&str>,
    scope: &wire::Scope,
) -> WireResponse {
    create_with_source(vault, agent, item, reason, cwd, scope, false)
}

fn create_with_source(
    vault: &mut Vault,
    agent: &AgentSummary,
    item: u64,
    reason: &str,
    cwd: Option<&str>,
    scope: &wire::Scope,
    legacy: bool,
) -> WireResponse {
    let result = (|| {
        let details = vault.details(item).map_err(|e| e.kind())?;
        if !vault
            .agent_view(agent.id)
            .map_err(|e| e.kind())?
            .visible(item)
            || vault.is_archived(item).map_err(|e| e.kind())?
            || vault.needs_review(item).map_err(|e| e.kind())?
        {
            return Err(VaultErrorKind::NotFound);
        }
        let binding = vault
            .process_binding(item)
            .map_err(|e| e.kind())?
            .ok_or(VaultErrorKind::InvalidInput)?;
        let uuid = vault
            .item_uuid(item)
            .map_err(|e| e.kind())?
            .ok_or(VaultErrorKind::InvalidInput)?;
        let canonical = cwd
            .and_then(|s| std::fs::canonicalize(s).ok())
            .filter(|p| p.is_dir());
        let cwd = canonical.as_ref().and_then(|p| p.to_str()).unwrap_or("");
        let project = canonical
            .as_deref()
            .and_then(|p| {
                super::project::project_of(p, std::env::var_os("HOME").as_deref().map(Path::new))
            })
            .filter(|p| {
                std::fs::canonicalize(&p.key)
                    .ok()
                    .as_deref()
                    .and_then(Path::to_str)
                    == Some(p.key.as_str())
                    && p.root.to_str().is_some()
            })
            .map(|p| wire::Project {
                key: p.key,
                label: short(&p.label, 256),
            });
        let mut hosts: Vec<_> = scope
            .hosts
            .iter()
            .map(|h| wire::normal_host(h).ok_or(VaultErrorKind::InvalidInput))
            .collect::<Result<_, _>>()?;
        hosts.sort();
        if !wire::hosts_valid(&hosts) || hosts.len() != scope.hosts.len() {
            return Err(VaultErrorKind::InvalidInput);
        }
        // ADR 0049: the run gets every variable of the item; the card names them all.
        let extra = vault
            .run_extra_bindings(item)
            .map_err(|_| VaultErrorKind::InvalidInput)?;
        let delivery = vault.access_delivery(item).map_err(|e| e.kind())?;
        for binding in std::iter::once(&binding).chain(&extra) {
            let EnvDelivery::Placeholder(allowed) = &binding.delivery else {
                continue;
            };
            for h in &hosts {
                let actual =
                    super::proxy::HostRule::parse(h).map_err(|_| VaultErrorKind::InvalidInput)?;
                if !allowed
                    .iter()
                    .filter_map(|h| super::proxy::HostRule::parse(h).ok())
                    .any(|r| r.covers(actual.host(), actual.port()))
                {
                    return Err(VaultErrorKind::InvalidInput);
                }
            }
        }
        let membership = questions_membership(vault).map_err(|e| e.kind())?;
        let device = membership
            .as_ref()
            .map(|m| this_device(vault, m))
            .transpose()
            .map_err(|e| e.kind())?
            .flatten();
        let key = vault.question_key().map_err(|e| e.kind())?;
        let scoped = !legacy && project.is_some() && !cwd.is_empty() && !hosts.is_empty();
        let complete = scoped && delivery.complete;
        let created_at = crate::vault::access_once::now();
        let ids: Vec<_> = vault
            .item_uuids()
            .map_err(|e| e.kind())?
            .keys()
            .copied()
            .collect();
        let reason = vault
            .command_mask(&ids)
            .map_err(|e| e.kind())?
            .summary(reason, 500);
        let environment = match vault
            .declaration(item)
            .map_err(|e| e.kind())?
            .map(|d| d.environment)
        {
            Some(crate::vault::Environment::Development) => wire::Environment::Development,
            Some(crate::vault::Environment::Staging) => wire::Environment::Staging,
            Some(crate::vault::Environment::Production) => {
                if vault
                    .declaration_sources(item)
                    .map_err(|e| e.kind())?
                    .environment
                    == crate::vault::DeclarationSource::Default
                {
                    wire::Environment::Unconfirmed
                } else {
                    wire::Environment::Production
                }
            }
            None => wire::Environment::Unconfirmed,
            Some(crate::vault::Environment::Local) => return Err(VaultErrorKind::InvalidInput),
        };
        let policy_digest = vault
            .access_policy_digest_for_scope(
                agent.id,
                item,
                cwd,
                project.as_ref().map_or("", |p| p.key.as_str()),
                complete && delivery.delivery == wire::Delivery::Placeholder,
            )
            .map_err(|e| e.kind())?;
        let card=wire::Card {
            vault_id:vault.sync_identity().map_err(|e|e.kind())?.vault_id,
            team_id:membership.as_ref().map_or("local",|m|m.team_id.as_str()).into(),
            qid:crate::questions::envelope::new_qid().ok_or(VaultErrorKind::Storage)?,
            key_id:key.map_or_else(||"0000000000000000".into(),|k|k.key_id()),to:"member".into(),request_id:"1".into(),
            asker:wire::Asker{device:device.as_ref().map_or("00000000-0000-0000-0000-000000000000",|d|d.uuid.as_str()).into(),
                relay_device_id:membership.as_ref().map_or(1,|m|m.device_id),name:device.as_ref().map_or_else(||concat!("this ", crate::computer!()).into(),|d|short(&d.name,64))},
            vault_name:"Vault".into(),agent:wire::Agent{id:agent.id.to_string(),name:short(&agent.name,64),host:None,host_source:wire::HostSource::Unknown},
            item:wire::Item{local_id:item.to_string(),uuid,revision:details.summary.revision.to_string(),name:short(&details.summary.title,128),
                environment,delivery:delivery.delivery,
                binding_name:delivery.binding_name},
            project,cwd:cwd.into(),action:Some(scope.action),hosts,scope_source:if legacy{wire::ScopeSource::LegacyIncomplete}else{wire::ScopeSource::AgentRequestedMacChecked},
            reason:short(&reason,500),policy_digest,created_at,expires_at:created_at+300,
            valid_answers:if complete{vec![Choice::Deny,Choice::AllowOnce]}else{vec![Choice::Deny]},
            local_review_reason:(!complete).then(||if scoped {
                concat!("This credential gives a run more variables than this card can name. Review it on this ", crate::computer!(), ".").into()
            } else {
                "This request does not specify a lossless canonical project, folder and destination hosts.".into()
            }),
        };
        vault
            .create_scoped_access_request(card)
            .map_err(|e| e.kind())
    })();
    match result {
        Ok((id, new)) => {
            let state = vault
                .access_status(agent.id, id)
                .map_or_else(|_| "open".into(), |s| s.state);
            WireResponse::success(serde_json::json!({
                "request_id": id, "new": new, "state": state,
                "note": "The bouncer still checks each command. Check status and attach access_request_id to a matching one-item run. Only a scoped grant can be referenced again."
            }))
        }
        Err(VaultErrorKind::Busy) => {
            let waiting = vault
                .scoped_access_requests()
                .unwrap_or_default()
                .iter()
                .any(|r| {
                    r.card.card.agent.id == agent.id.to_string() && vault.access_request_blocks(r)
                });
            WireResponse::failure(
                if waiting {
                    "access_request_waiting"
                } else {
                    "access_request_rate_limited"
                },
                concat!(
                    "Review on this ",
                    crate::computer!(),
                    ". Another scope is active or the conservative local request budget is exhausted."
                ),
            )
        }
        Err(_) => WireResponse::failure(
            "not_visible",
            concat!(
                "This credential or scope is unavailable to this agent. Review on this ",
                crate::computer!(),
                "."
            ),
        ),
    }
}

/// A remote proof is non-Clone and contains the original signed time. It never touches OwnerWindow.
#[derive(Debug)]
pub struct RemoteAccessAnswer {
    id: u64,
    digest: String,
    answer: wire::Answer,
    device: crate::vault::TrustedDevice,
    epoch: [u8; 32],
}
impl RemoteAccessAnswer {
    pub fn verify(
        vault: &Vault,
        id: u64,
        answer: wire::Answer,
        stamped: u64,
    ) -> Result<Self, wire::Error> {
        let r = vault
            .scoped_access_request(id)
            .map_err(|_| wire::Error::Identity)?;
        if !vault.access_record_live(&r) {
            return Err(wire::Error::Expired);
        }
        let c = &r.card.card;
        let device = vault
            .trusted_device_by_relay_id(&c.team_id, stamped)
            .map_err(|_| wire::Error::Identity)?
            .filter(|device| device.uuid == answer.by && device.uuid != c.asker.device)
            // The owner can turn the requests of a device off (connect-requests-v1).
            .filter(|device| vault.requests_on(&device.uuid).unwrap_or(false))
            .ok_or(wire::Error::Identity)?;
        use crate::vault::TrustedDeviceKind::{Iphone, Mac, Watch};
        let key = match (device.kind, answer.kind) {
            (Mac, _) if c.supports_mac_answers() => &device.sign_key,
            (Mac, _) => return Err(wire::Error::Identity),
            (Iphone | Watch, Choice::Deny) => &device.sign_key,
            (Watch, choice) if choice.reusable() => return Err(wire::Error::Identity),
            (Iphone | Watch, _) => device
                .answer_key
                .as_ref()
                .filter(|key| *key != &device.sign_key)
                .ok_or(wire::Error::Identity)?,
        };
        answer.verify(&r.card, key, crate::vault::access_once::now())?;
        Ok(Self {
            id,
            digest: r.card.digest,
            answer,
            device,
            epoch: vault.epoch(),
        })
    }
    pub fn commit(self, vault: &mut Vault) -> Result<(), wire::Error> {
        if self.epoch != vault.epoch()
            || vault
                .answering_device(&self.device.uuid)
                .ok()
                .flatten()
                .as_ref()
                != Some(&self.device)
        {
            return Err(wire::Error::Identity);
        }
        let r = vault
            .scoped_access_request(self.id)
            .map_err(|_| wire::Error::Identity)?;
        if r.card.digest != self.digest {
            return Err(wire::Error::Identity);
        }
        self.answer
            .check(&r.card, crate::vault::access_once::now())?;
        let receipt = receipt(
            &r,
            self.answer.kind,
            &self.device.uuid,
            &self.device.name,
            receipt_kind(self.device.kind),
        );
        vault
            .commit_access_answer(
                self.id,
                self.answer.kind,
                receipt,
                Some((
                    crate::sync::sha256_hex(
                        if self.answer.kind == Choice::Deny
                            || self.device.kind == crate::vault::TrustedDeviceKind::Mac
                        {
                            &self.device.sign_key
                        } else {
                            self.device
                                .answer_key
                                .as_deref()
                                .ok_or(wire::Error::Identity)?
                        },
                    ),
                    serde_json::to_string(&self.device.relay_devices)
                        .map_err(|_| wire::Error::Identity)?,
                )),
            )
            .map_err(|_| wire::Error::Expired)
    }
}
fn receipt_kind(kind: crate::vault::TrustedDeviceKind) -> DeviceKind {
    match kind {
        crate::vault::TrustedDeviceKind::Iphone => DeviceKind::Iphone,
        crate::vault::TrustedDeviceKind::Watch => DeviceKind::Watch,
        crate::vault::TrustedDeviceKind::Mac => DeviceKind::Mac,
    }
}
fn receipt(
    r: &crate::vault::access_once::AccessRecord,
    choice: Choice,
    by: &str,
    name: &str,
    kind: DeviceKind,
) -> Receipt {
    let c = &r.card.card;
    Receipt {
        vault_id: c.vault_id.clone(),
        team_id: c.team_id.clone(),
        qid: c.qid.clone(),
        request_id: c.request_id.clone(),
        asker: c.asker.device.clone(),
        digest: r.card.digest.clone(),
        outcome: if choice == Choice::Deny {
            Outcome::Denied
        } else if choice.reusable() {
            Outcome::ScopedGrant
        } else {
            Outcome::AllowedOnce
        },
        answered_by: Some(by.into()),
        device_name: Some(short(name, 64)),
        device_kind: Some(kind),
        kind: Some(choice.into()),
        grant_expires_at: None,
        at: crate::vault::access_once::now(),
        expires_at: c.expires_at,
    }
}
pub(crate) fn owner_action(id: u64, digest: String, choice: Choice) -> OwnerAction {
    if choice == Choice::AllowOnce {
        OwnerAction::AllowAccessOnce {
            request_id: id,
            digest,
        }
    } else {
        OwnerAction::GrantScopedAccess {
            request_id: id,
            digest,
            choice,
        }
    }
}

pub fn local_answer(
    vault: &mut Vault,
    id: u64,
    choice: Choice,
    proof: Option<OwnerProof>,
) -> Result<(), String> {
    let r = vault
        .scoped_access_request(id)
        .map_err(|_| "The request is unavailable.")?;
    if choice != Choice::Deny {
        proof
            .ok_or("A fresh owner check is required.")?
            .check(
                &owner_action(id, r.card.digest.clone(), choice),
                &vault.epoch(),
            )
            .map_err(|e| e.message())?;
    }
    let receipt = receipt(
        &r,
        choice,
        &r.card.card.asker.device,
        &r.card.card.asker.name,
        DeviceKind::Mac,
    );
    vault
        .commit_access_answer(id, choice, receipt, None)
        .map_err(|_| "The request was answered, expired or changed.".into())
}

/// A private operation ticket survives downstream waits, but never restores a burned permit.
#[derive(Debug, Clone)]
pub(crate) struct Admission {
    vault: Weak<Mutex<Option<Vault>>>,
    id: u64,
    operation: [u8; 32],
    pub hosts: Vec<String>,
    epoch: [u8; 32],
    reusable: bool,
    deadline: Option<std::time::Duration>,
}
impl Admission {
    pub(crate) fn reusable(&self) -> bool {
        self.reusable
    }

    pub(crate) fn identity(&self) -> &[u8; 32] {
        &self.operation
    }
    pub(crate) fn consume(
        shared: &super::SharedVault,
        id: u64,
        scope: &crate::vault::access_once::CheckedScope<'_>,
    ) -> Result<Self, WireResponse> {
        let mut guard = shared
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let v = guard.as_mut().ok_or_else(fail)?;
        let reusable = v
            .scoped_access_request(id)
            .is_ok_and(|r| r.state == "scoped_grant");
        let operation = if reusable {
            v.admit_scoped_grant(id, scope)
        } else {
            v.consume_access_once(id, scope)
        }
        .map_err(|_| fail())?;
        let deadline = if reusable {
            let remaining = v.scoped_grant_remaining(id);
            if remaining.is_zero() {
                return Err(fail());
            }
            if remaining == std::time::Duration::MAX {
                None
            } else {
                Some(
                    super::approvals::owner_window::sleep_inclusive_now()
                        .and_then(|now| now.checked_add(remaining))
                        .ok_or_else(fail)?,
                )
            }
        } else {
            None
        };
        Ok(Self {
            vault: Arc::downgrade(shared),
            id,
            operation,
            hosts: scope.hosts.into(),
            epoch: v.epoch(),
            reusable,
            deadline,
        })
    }
    pub fn live_in(&self, vault: &Vault) -> bool {
        !vault.is_locked()
            && vault.epoch() == self.epoch
            && self.deadline.is_none_or(|deadline| {
                super::approvals::owner_window::sleep_inclusive_now()
                    .is_some_and(|now| now < deadline)
            })
            && if self.reusable {
                !vault.scoped_grant_remaining(self.id).is_zero()
            } else {
                vault.access_admission_live(self.id, &self.operation)
            }
    }
    pub fn live(&self) -> bool {
        self.vault.upgrade().is_some_and(|v| {
            v.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_ref()
                .is_some_and(|v| self.live_in(v))
        })
    }
    pub fn covers(&self, host: &str, port: u16) -> bool {
        let exact = if port == 443 {
            host.to_owned()
        } else {
            format!("{host}:{port}")
        };
        self.hosts.contains(&exact) && self.live()
    }
    /// Hold the arbiter lock through the actual secret-header handoff. DNS/TLS
    /// connection setup happens first, so its wait cannot extend this allowance.
    pub(crate) fn deliver<T>(
        &self,
        host: &str,
        port: u16,
        action: impl FnOnce() -> T,
    ) -> Option<T> {
        let exact = if port == 443 {
            host.to_owned()
        } else {
            format!("{host}:{port}")
        };
        if !self.hosts.contains(&exact) {
            return None;
        }
        let shared = self.vault.upgrade()?;
        let guard = shared
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let vault = guard.as_ref().filter(|v| self.live_in(v))?;
        vault.delivery_fence().deliver(action)
    }
    pub fn remaining(&self) -> std::time::Duration {
        self.vault
            .upgrade()
            .and_then(|v| {
                v.lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .as_ref()
                    .filter(|v| v.epoch() == self.epoch)
                    .map(|v| {
                        if self.reusable {
                            v.scoped_grant_remaining(self.id)
                        } else {
                            v.access_admission_remaining(self.id, &self.operation)
                        }
                    })
            })
            .unwrap_or(std::time::Duration::ZERO)
    }
}

/// V1 refuses command forms whose destination port cannot be established.
pub(crate) fn exact_run_hosts(command: &[String]) -> Option<Vec<String>> {
    if command.iter().any(|s| {
        [
            "--connect-to",
            "--resolve",
            "--proxy",
            "--socks",
            "--config",
            "--unix-socket",
        ]
        .iter()
        .any(|p| s.starts_with(p))
            || s == "-x"
            || s == "-K"
    }) {
        return None;
    }
    let detected = super::shell_risk::command_hosts(command);
    let mut exact = Vec::new();
    for text in command {
        let mut rest = text.as_str();
        while let Some(pos) = rest.find("://") {
            let scheme = rest[..pos]
                .rsplit(|c: char| !c.is_ascii_alphanumeric())
                .next()?;
            let default = match scheme {
                "https" => 443,
                "http" => 80,
                _ => return None,
            };
            rest = &rest[pos + 3..];
            let authority = rest
                .split(|c: char| c.is_whitespace() || "/?#\"'\u{60}<>();|\\".contains(c))
                .next()?;
            if authority.contains('@') {
                return None;
            }
            let host = if authority.contains(':') || default == 443 {
                authority.to_owned()
            } else {
                format!("{authority}:{default}")
            };
            exact.push(wire::normal_host(&host)?);
        }
    }
    exact.sort();
    exact.dedup();
    if exact.is_empty() || !wire::hosts_valid(&exact) {
        return None;
    }
    let mut names: Vec<_> = exact
        .iter()
        .map(|h| h.split(':').next().unwrap_or("").to_owned())
        .collect();
    names.sort();
    names.dedup();
    let mut detected: Vec<_> = detected
        .iter()
        .map(|h| wire::normal_host(h))
        .collect::<Option<_>>()?;
    detected.sort();
    detected.dedup();
    (names == detected).then_some(exact)
}

/// Explicitly dispatch an old note as a new, fixed-expiry Deny-only incarnation.
/// The original note and its time stay unchanged; migration never calls this.
pub fn dispatch_legacy(vault: &mut Vault, id: u64) -> WireResponse {
    let Some(note) = vault
        .access_requests(true, 1000)
        .unwrap_or_default()
        .into_iter()
        .find(|r| r.id == id && vault.scoped_access_request(id).is_err())
    else {
        return fail();
    };
    let Some(agent) = vault
        .list_agents()
        .unwrap_or_default()
        .into_iter()
        .find(|a| a.id == note.agent_id)
    else {
        return fail();
    };
    create_with_source(
        vault,
        &agent,
        note.item_id,
        &note.reason,
        Some(&note.cwd),
        &wire::Scope {
            action: wire::Action::Read,
            hosts: vec![],
        },
        true,
    )
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::contracts::CredentialKind;
    use crate::relay::membership::{enable_questions, new_device_uuid};
    use crate::sync::{DeviceKey, encode_b64u};
    use crate::vault::{Field, ItemDraft, RelayDevice, SecretValue, TrustedDeviceKind};

    const PASS: &str = "synthetic-access-once-pass";
    const TEAM: &str = "t_7k2m5q4x3c";
    const OTHER_TEAM: &str = "t_aaaaaaaaaa";

    /// A vault whose questions go through `TEAM`, with the trusted devices that `devices`
    /// registers, then one open access request that offers Allow once. Returns the
    /// request ID and what `devices` returns.
    ///
    /// The devices come first: the policy digest of a request covers the
    /// `trusted_device` rows, so a device registered after the request makes it stale
    /// (`Expired`). The working folder is the canonical temporary folder, as the card
    /// stores it (on macOS `/var` is a link to `/private/var`).
    fn open_request<T>(
        dir: &tempfile::TempDir,
        devices: impl FnOnce(&mut Vault) -> T,
    ) -> (Vault, u64, T) {
        let mut vault = Vault::create(&dir.path().join("a.db"), PASS).unwrap();
        vault.unlock(PASS).unwrap();
        let (item, agent) = new_item(&mut vault);
        let mac = DeviceKey::generate().unwrap();
        vault
            .set_relay_device(&RelayDevice {
                relay_url: "https://relay.example.test".to_owned(),
                team_id: TEAM.to_owned(),
                device_id: 2,
                public_key: mac.public_key().to_vec(),
                key_pkcs8: mac.pkcs8().unwrap().clone(),
                created_at: 0,
                account_key: false,
            })
            .unwrap();
        enable_questions(&mut vault, "Synthetic Mac").unwrap();
        let made = devices(&mut vault);
        let id = new_request(&mut vault, dir.path(), item, agent);
        (vault, id, made)
    }

    /// A credential that a new agent may ask for: the item and the agent.
    pub(crate) fn new_item(vault: &mut Vault) -> (u64, u64) {
        let item = vault
            .add(ItemDraft {
                title: "API token".to_owned(),
                kind: CredentialKind::ApiKey,
                notes: String::new(),
                tags: Vec::new(),
                fields: vec![Field {
                    name: "token".to_owned(),
                    value: SecretValue::new("SYNTH-access-once".to_owned()),
                    secret: true,
                }],
            })
            .unwrap()
            .id;
        let agent = vault.register_agent("claude-code").unwrap().0.id;
        vault
            .set_env_binding_with(
                item,
                "API_TOKEN",
                "token",
                &EnvDelivery::Placeholder(vec!["api.example.test".into()]),
            )
            .unwrap();
        vault.set_agent_sees_all(agent, true).unwrap();
        (item, agent)
    }

    /// An open request of `agent` for `item` that offers Allow once, from the folder `cwd`.
    pub(crate) fn new_request(vault: &mut Vault, cwd: &Path, item: u64, agent: u64) -> u64 {
        let summary = vault
            .list_agents()
            .unwrap()
            .into_iter()
            .find(|a| a.id == agent)
            .unwrap();
        let cwd = std::fs::canonicalize(cwd).unwrap();
        let response = create(
            vault,
            &summary,
            item,
            "Synthetic watch request",
            cwd.to_str(),
            &wire::Scope {
                action: wire::Action::Read,
                hosts: vec!["api.example.test".into()],
            },
        );
        assert!(response.ok, "{response:?}");
        let id = response.result.unwrap()["request_id"].as_u64().unwrap();
        let record = vault.scoped_access_request(id).unwrap();
        assert!(record.card.card.valid_answers.contains(&Choice::AllowOnce));
        assert!(vault.access_record_live(&record), "the request is open");
        id
    }

    /// A device of `kind` with the relay key `sign` and the answer key `answer`, number 7
    /// in `team`. Returns its UUID.
    fn device(
        vault: &mut Vault,
        kind: TrustedDeviceKind,
        sign: &DeviceKey,
        answer: &DeviceKey,
        team: &str,
    ) -> String {
        let uuid = new_device_uuid().unwrap();
        vault
            .register_trusted_device(
                &uuid,
                "Synthetic Watch",
                kind,
                sign.public_key(),
                Some(answer.public_key()),
            )
            .unwrap();
        vault.set_trusted_device_relay_id(&uuid, team, 7).unwrap();
        uuid
    }

    fn keys() -> (DeviceKey, DeviceKey) {
        (
            DeviceKey::generate().unwrap(),
            DeviceKey::generate().unwrap(),
        )
    }

    pub(crate) fn signed(
        vault: &Vault,
        id: u64,
        by: &str,
        choice: Choice,
        key: &DeviceKey,
    ) -> wire::Answer {
        let card = vault.scoped_access_request(id).unwrap().card;
        let mut answer =
            wire::Answer::prepare(&card, by, choice, crate::vault::access_once::now()).unwrap();
        answer.signature = encode_b64u(&key.sign(&answer.message(&card).unwrap()).unwrap());
        answer
    }

    #[test]
    fn a_watch_denies_with_its_relay_key() {
        let dir = tempfile::TempDir::new().unwrap();
        let (sign, answer) = keys();
        let (mut vault, id, watch) = open_request(&dir, |v| {
            device(v, TrustedDeviceKind::Watch, &sign, &answer, TEAM)
        });
        // The answer key does not sign a Deny.
        let wrong = signed(&vault, id, &watch, Choice::Deny, &answer);
        assert_eq!(
            RemoteAccessAnswer::verify(&vault, id, wrong, 7).unwrap_err(),
            wire::Error::Signature
        );
        let deny = signed(&vault, id, &watch, Choice::Deny, &sign);
        RemoteAccessAnswer::verify(&vault, id, deny, 7)
            .unwrap()
            .commit(&mut vault)
            .unwrap();
        let receipt = vault.scoped_access_request(id).unwrap().receipt.unwrap();
        assert_eq!(receipt.outcome, Outcome::Denied);
        assert_eq!(receipt.device_kind, Some(DeviceKind::Watch));
        assert_eq!(receipt.answered_by.as_deref(), Some(watch.as_str()));
    }

    #[test]
    fn a_watch_allows_once_with_its_answer_key() {
        let dir = tempfile::TempDir::new().unwrap();
        let (sign, answer) = keys();
        let (mut vault, id, watch) = open_request(&dir, |v| {
            device(v, TrustedDeviceKind::Watch, &sign, &answer, TEAM)
        });
        // The relay key does not sign an Allow once.
        let wrong = signed(&vault, id, &watch, Choice::AllowOnce, &sign);
        assert_eq!(
            RemoteAccessAnswer::verify(&vault, id, wrong, 7).unwrap_err(),
            wire::Error::Signature
        );
        let allow = signed(&vault, id, &watch, Choice::AllowOnce, &answer);
        RemoteAccessAnswer::verify(&vault, id, allow, 7)
            .unwrap()
            .commit(&mut vault)
            .unwrap();
        let receipt = vault.scoped_access_request(id).unwrap().receipt.unwrap();
        assert_eq!(receipt.outcome, Outcome::AllowedOnce);
        assert_eq!(receipt.device_kind, Some(DeviceKind::Watch));
        assert_eq!(receipt.device_name.as_deref(), Some("Synthetic Watch"));
    }

    /// Off refuses each answer of the device to a request that is open for the others, and on
    /// takes the same keys and number again (connect-requests-v1 section 9).
    ///
    /// The switch comes before the request here: it is a record of the vault, and each change
    /// of one ends the open requests (`access_scope_generation`).
    #[test]
    fn a_device_with_its_requests_off_cannot_answer() {
        for on in [false, true] {
            for choice in [Choice::Deny, Choice::AllowOnce] {
                let dir = tempfile::TempDir::new().unwrap();
                let (sign, answer) = keys();
                let (mut vault, id, phone) = open_request(&dir, |v| {
                    let phone = device(v, TrustedDeviceKind::Iphone, &sign, &answer, TEAM);
                    v.set_requests_on(&phone, false).unwrap();
                    if on {
                        v.set_requests_on(&phone, true).unwrap();
                    }
                    phone
                });
                assert!(vault.trusted_device(&phone).unwrap().is_some());
                let key = if choice == Choice::Deny {
                    &sign
                } else {
                    &answer
                };
                let reply = signed(&vault, id, &phone, choice, key);
                let checked = RemoteAccessAnswer::verify(&vault, id, reply, 7);
                if on {
                    checked.unwrap().commit(&mut vault).unwrap();
                    let receipt = vault.scoped_access_request(id).unwrap().receipt.unwrap();
                    assert_eq!(receipt.answered_by.as_deref(), Some(phone.as_str()));
                } else {
                    assert_eq!(checked.unwrap_err(), wire::Error::Identity, "{choice:?}");
                    let record = vault.scoped_access_request(id).unwrap();
                    assert!(vault.access_record_live(&record), "open for the others");
                }
            }
        }
    }

    /// Off between the check of an answer and its commit refuses it for the device, and the
    /// open request ends: on again does not bring it back.
    #[test]
    fn requests_off_refuses_an_answer_that_verified_a_moment_ago() {
        for (choice, back_on) in [
            (Choice::Deny, false),
            (Choice::AllowOnce, false),
            (Choice::Deny, true),
            (Choice::AllowOnce, true),
        ] {
            let dir = tempfile::TempDir::new().unwrap();
            let (sign, answer) = keys();
            let (mut vault, id, phone) = open_request(&dir, |v| {
                device(v, TrustedDeviceKind::Iphone, &sign, &answer, TEAM)
            });
            let key = if choice == Choice::Deny {
                &sign
            } else {
                &answer
            };
            let reply = signed(&vault, id, &phone, choice, key);
            let waiting = RemoteAccessAnswer::verify(&vault, id, reply, 7).unwrap();
            vault.set_requests_on(&phone, false).unwrap();
            if back_on {
                vault.set_requests_on(&phone, true).unwrap();
            }
            let refused = if back_on {
                wire::Error::Expired
            } else {
                wire::Error::Identity
            };
            assert_eq!(waiting.commit(&mut vault).unwrap_err(), refused);
            let record = vault.scoped_access_request(id).unwrap();
            assert!(!vault.access_record_live(&record), "the request ended");
            assert!(
                record
                    .receipt
                    .is_none_or(|receipt| receipt.answered_by.is_none())
            );
        }
    }

    /// A late answer of a watch whose keys the owner revoked: before the check, between the check and
    /// the decision, after Allow once but before a run used it, and the same answer again. Whether
    /// the watch sends it or its iPhone passes it on, the Mac reads the same signed bytes with the
    /// same number, so there is one check for both.
    #[test]
    fn watch_late_answer_after_revoke() {
        let revoke = |vault: &mut Vault, sign: &DeviceKey, answer: &DeviceKey| {
            vault
                .revoke_watch_keys(sign.public_key(), Some(answer.public_key()), &[])
                .unwrap();
        };
        for choice in [Choice::Deny, Choice::AllowOnce] {
            for cleaned in [false, true] {
                let what = format!("{choice:?}, the row is gone: {cleaned}");
                let dir = tempfile::TempDir::new().unwrap();
                let (sign, answer) = keys();
                // The revoke comes before the request, so the request itself is open.
                let (vault, id, watch) = open_request(&dir, |v| {
                    let watch = device(v, TrustedDeviceKind::Watch, &sign, &answer, TEAM);
                    revoke(v, &sign, &answer);
                    if cleaned {
                        assert_eq!(v.remove_revoked_watches().unwrap().len(), 1);
                    }
                    watch
                });
                assert!(vault.access_record_live(&vault.scoped_access_request(id).unwrap()));
                let key = if choice == Choice::Deny {
                    &sign
                } else {
                    &answer
                };
                let late = signed(&vault, id, &watch, choice, key);
                assert_eq!(
                    RemoteAccessAnswer::verify(&vault, id, late, 7).unwrap_err(),
                    wire::Error::Identity,
                    "{what}"
                );

                // Between the check and the decision.
                let dir = tempfile::TempDir::new().unwrap();
                let (sign, answer) = keys();
                let (mut vault, id, watch) = open_request(&dir, |v| {
                    device(v, TrustedDeviceKind::Watch, &sign, &answer, TEAM)
                });
                let key = if choice == Choice::Deny {
                    &sign
                } else {
                    &answer
                };
                let checked = signed(&vault, id, &watch, choice, key);
                let checked = RemoteAccessAnswer::verify(&vault, id, checked, 7).unwrap();
                revoke(&mut vault, &sign, &answer);
                if cleaned {
                    vault.remove_revoked_watches().unwrap();
                }
                assert_eq!(
                    checked.commit(&mut vault).unwrap_err(),
                    wire::Error::Identity,
                    "{what}"
                );
                assert!(vault.scoped_access_request(id).unwrap().receipt.is_none());
                // The same answer once more.
                let again = signed(&vault, id, &watch, choice, key);
                assert!(
                    RemoteAccessAnswer::verify(&vault, id, again, 7).is_err(),
                    "{what}"
                );
            }
        }

        // After Allow once: the allowance ends before a run used it.
        for cleaned in [false, true] {
            let dir = tempfile::TempDir::new().unwrap();
            let (sign, answer) = keys();
            let (mut vault, id, watch) = open_request(&dir, |v| {
                device(v, TrustedDeviceKind::Watch, &sign, &answer, TEAM)
            });
            let reply = signed(&vault, id, &watch, Choice::AllowOnce, &answer);
            RemoteAccessAnswer::verify(&vault, id, reply, 7)
                .unwrap()
                .commit(&mut vault)
                .unwrap();
            let record = vault.scoped_access_request(id).unwrap();
            assert!(vault.access_record_live(&record), "allowed");
            assert!(vault.access_request_blocks(&record), "not used yet");
            revoke(&mut vault, &sign, &answer);
            if cleaned {
                vault.remove_revoked_watches().unwrap();
            }
            let card = record.card.card.clone();
            let scope = crate::vault::access_once::CheckedScope {
                agent: card.agent.id.parse().unwrap(),
                item: card.item.local_id.parse().unwrap(),
                cwd: &card.cwd,
                project: card.project.as_ref().map_or("", |p| p.key.as_str()),
                hosts: &card.hosts,
                action: card.action.unwrap(),
            };
            assert!(!vault.access_record_live(&record), "the allowance ended");
            assert!(vault.consume_access_once(id, &scope).is_err(), "{cleaned}");
        }
    }

    #[test]
    fn a_watch_whose_answer_key_is_its_relay_key_cannot_allow() {
        let dir = tempfile::TempDir::new().unwrap();
        let key = DeviceKey::generate().unwrap();
        let (vault, id, watch) = open_request(&dir, |v| {
            device(v, TrustedDeviceKind::Watch, &key, &key, TEAM)
        });
        // A valid signature by the one key: refused for the identity, not the signature.
        let allow = signed(&vault, id, &watch, Choice::AllowOnce, &key);
        assert_eq!(
            RemoteAccessAnswer::verify(&vault, id, allow, 7).unwrap_err(),
            wire::Error::Identity
        );
        // Deny still verifies with the relay key.
        let deny = signed(&vault, id, &watch, Choice::Deny, &key);
        assert!(RemoteAccessAnswer::verify(&vault, id, deny, 7).is_ok());
    }

    #[test]
    fn a_watch_of_another_number_or_team_is_refused() {
        let dir = tempfile::TempDir::new().unwrap();
        let (sign, answer) = keys();
        let (other_sign, other_answer) = keys();
        let (vault, id, (watch, elsewhere)) = open_request(&dir, |v| {
            (
                device(v, TrustedDeviceKind::Watch, &sign, &answer, TEAM),
                // Number 7 in another team only.
                device(
                    v,
                    TrustedDeviceKind::Watch,
                    &other_sign,
                    &other_answer,
                    OTHER_TEAM,
                ),
            )
        });
        for choice in [Choice::Deny, Choice::AllowOnce] {
            let (key, other_key) = if choice == Choice::Deny {
                (&sign, &other_sign)
            } else {
                (&answer, &other_answer)
            };
            // The right keys, stamped with another number in this team.
            let reply = signed(&vault, id, &watch, choice, key);
            assert_eq!(
                RemoteAccessAnswer::verify(&vault, id, reply, 8).unwrap_err(),
                wire::Error::Identity,
                "{choice:?}"
            );
            // Mapped to another team only.
            let reply = signed(&vault, id, &elsewhere, choice, other_key);
            assert_eq!(
                RemoteAccessAnswer::verify(&vault, id, reply, 7).unwrap_err(),
                wire::Error::Identity,
                "{choice:?}"
            );
        }
        // The same keys with the right number verify: the refusals are the mapping.
        let deny = signed(&vault, id, &watch, Choice::Deny, &sign);
        assert!(RemoteAccessAnswer::verify(&vault, id, deny, 7).is_ok());
    }

    #[test]
    fn only_a_mac_or_iphone_can_send_a_reusable_choice_with_its_own_key() {
        for kind in [
            TrustedDeviceKind::Mac,
            TrustedDeviceKind::Iphone,
            TrustedDeviceKind::Watch,
        ] {
            let dir = tempfile::TempDir::new().unwrap();
            let (sign, answer) = keys();
            let (mut vault, id, by) = open_request(&dir, |v| device(v, kind, &sign, &answer, TEAM));
            let (correct, wrong) = if kind == TrustedDeviceKind::Mac {
                (&sign, &answer)
            } else {
                (&answer, &sign)
            };
            assert!(
                RemoteAccessAnswer::verify(
                    &vault,
                    id,
                    signed(&vault, id, &by, Choice::For24Hours, wrong),
                    7
                )
                .is_err()
            );
            let result = RemoteAccessAnswer::verify(
                &vault,
                id,
                signed(&vault, id, &by, Choice::For24Hours, correct),
                7,
            );
            if kind == TrustedDeviceKind::Watch {
                assert_eq!(result.unwrap_err(), wire::Error::Identity);
            } else {
                result.unwrap().commit(&mut vault).unwrap();
                let receipt = vault.scoped_access_request(id).unwrap().receipt.unwrap();
                assert_eq!(receipt.outcome, Outcome::ScopedGrant);
                assert_eq!(receipt.grant_expires_at, Some(receipt.at + 86400));
                assert_eq!(receipt.device_kind, Some(receipt_kind(kind)));
            }
        }
    }

    #[test]
    fn a_mac_answer_uses_the_mapped_relay_key() {
        let dir = tempfile::TempDir::new().unwrap();
        let (sign, answer) = keys();
        let (vault, id, mac) = open_request(&dir, |v| {
            device(v, TrustedDeviceKind::Mac, &sign, &answer, TEAM)
        });
        let reply = signed(&vault, id, &mac, Choice::AllowOnce, &answer);
        assert_eq!(
            RemoteAccessAnswer::verify(&vault, id, reply, 7).unwrap_err(),
            wire::Error::Signature,
        );
        let reply = signed(&vault, id, &mac, Choice::AllowOnce, &sign);
        assert!(RemoteAccessAnswer::verify(&vault, id, reply, 7).is_ok());
    }
}
