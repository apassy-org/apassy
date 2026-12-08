use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

use super::{QuestionError, Vault, view};
use crate::vault::agent_items::{CredentialRequest, CredentialRequestState, RequestOutcome};
use crate::vault::request_fields::{MIN_SECRET_BYTES, RequestField};
use crate::vault::{ItemSummary, SecretValue, VaultError, VaultErrorKind};

pub(super) const BASE: u64 = 1 << 52;
const MAX_CLOSED: usize = 256;
const MAX_ITEMS: usize = 50;

#[derive(Clone, PartialEq, Eq)]
pub(super) struct Card {
    pub request: CredentialRequest,
    pub until: u64,
    pub fields: Vec<RequestField>,
}

impl Card {
    pub fn live(vault: &Vault, request: CredentialRequest, now: u64) -> Option<Self> {
        let until = vault.request_waiting_until(request.id);
        if request.state != CredentialRequestState::Open || until <= now {
            return None;
        }
        let fields = vault.request_fields(request.id)?;
        (!fields.is_empty()).then_some(Self {
            request,
            until,
            fields,
        })
    }

    pub fn current(&self, vault: &Vault) -> Option<Self> {
        let request = vault.credential_request(self.request.id).ok()?;
        Self::live(vault, request, now())
    }

    pub fn entry(&self, vault: &Vault, id: u64, vault_name: &str) -> Value {
        let request = &self.request;
        let mut place = vec![vault_name.to_owned()];
        if let Some(folder) = &request.folder
            && let Ok(index) = vault.folder_index()
        {
            place.extend(index.path(folder));
        }
        let fields: Vec<_> = self
            .fields
            .iter()
            .map(|field| {
                json!({
                    "label": field.name,
                    "env_name": field.env_name,
                    "secret": field.secret,
                    "kind": field.kind,
                })
            })
            .collect();
        let project =
            (!request.project_label.is_empty()).then(|| json!({"label": request.project_label}));
        json!({
            "id": id,
            "kind": "credential",
            "notification_key": request.id,
            "agent": request.agent_name,
            "title": format!("{} asks for {}", request.agent_name, request.name),
            "name": request.name,
            "purpose": request.purpose,
            "where_to_get": request.where_to_get,
            "where_domain": request.where_domain,
            "project": project,
            "project_text": if project.is_some() { &request.project_label } else { "No project" },
            "save_to": place.join(" › "),
            "fields": fields,
            "answers": {"save": true, "use_existing": true},
            "waiting_for_unlock": false,
        })
    }

    pub fn validate_values(&self, values: &[SecretValue]) -> Result<(), QuestionError> {
        if values.len() != self.fields.len() || values.iter().any(|v| v.expose().trim().is_empty())
        {
            return Err(QuestionError::MissingValues);
        }
        if self
            .fields
            .iter()
            .zip(values)
            .any(|(field, v)| field.secret && v.expose().trim().len() < MIN_SECRET_BYTES)
        {
            return Err(QuestionError::ShortSecret);
        }
        Ok(())
    }

    pub fn items(&self, vault: &Vault, query: &str) -> Result<Value, QuestionError> {
        let agent = vault.agent_view(self.request.agent_id).map_err(error)?;
        let archived = vault.archived_items().map_err(error)?;
        let mut items = vault.search(query.trim()).map_err(error)?;
        items.retain(|item| !archived.contains_key(&item.id) && !agent.never.contains(&item.id));
        items.sort_by_cached_key(|item| (item.title.to_lowercase(), item.id));
        let items: Vec<_> = items
            .iter()
            .take(MAX_ITEMS)
            .map(|item| item_entry(vault, item))
            .collect::<Result<_, _>>()?;
        Ok(json!({"items": items}))
    }

    pub fn offered(&self, vault: &Vault, item: u64) -> Result<String, QuestionError> {
        let agent = vault.agent_view(self.request.agent_id).map_err(error)?;
        if agent.never.contains(&item) || vault.is_archived(item).map_err(error)? {
            return Err(QuestionError::NotOffered);
        }
        vault.item_title(item).map_err(error)
    }
}

fn item_entry(vault: &Vault, item: &ItemSummary) -> Result<Value, QuestionError> {
    let id = item.id;
    let fields = vault.field_envs(id).map_err(error)?;
    let mut env_names: Vec<_> = fields.into_iter().map(|field| field.env_name).collect();
    if env_names.is_empty()
        && let Some(binding) = vault.process_binding(id).map_err(error)?
    {
        env_names.push(binding.env_name);
    }
    let count = vault.field_summaries(id).map_err(error)?.len();
    let unit = if count == 1 { "field" } else { "fields" };
    Ok(json!({
        "id": id,
        "name": item.title,
        "subtitle": format!("{} · {count} {unit}", item.kind.label()),
        "env_names": env_names,
    }))
}

pub(super) enum Response {
    Save(Vec<SecretValue>),
    Link { item: u64, name: String },
    Deny,
}

impl Response {
    pub fn settle(&self, vault: &mut Vault, card: &Card) -> Result<&'static str, QuestionError> {
        let id = card.request.id;
        match self {
            Self::Save(values) => {
                vault
                    .save_fields_for_request(
                        id,
                        &card.fields,
                        values,
                        card.request.folder.as_deref(),
                    )
                    .map_err(|e| match e.kind() {
                        VaultErrorKind::NotFound if card.request.folder.is_some() => {
                            QuestionError::FolderGone
                        }
                        _ => error(e),
                    })?;
                Ok("saved")
            }
            Self::Link { item, name } => {
                if card.offered(vault, *item)? != *name {
                    return Err(QuestionError::Changed);
                }
                vault
                    .settle_credential_request(id, RequestOutcome::Saved { item_id: *item })
                    .map_err(error)?;
                Ok("linked")
            }
            Self::Deny => {
                vault
                    .settle_credential_request(id, RequestOutcome::Dismissed)
                    .map_err(error)?;
                Ok("denied")
            }
        }
    }
}

fn error(e: VaultError) -> QuestionError {
    match e.kind() {
        VaultErrorKind::Locked => QuestionError::Locked,
        VaultErrorKind::Conflict => QuestionError::Conflict,
        VaultErrorKind::NotFound => QuestionError::NotOffered,
        VaultErrorKind::InvalidInput => QuestionError::InvalidInput,
        _ => QuestionError::Unavailable,
    }
}

#[derive(Default)]
pub(super) struct Desk {
    pub cards: BTreeMap<u64, Card>,
    pub closed: VecDeque<Value>,
    pub epoch: Option<[u8; 32]>,
    next_id: u64,
}

impl Desk {
    pub fn refresh(&mut self, vault: Option<&Vault>) -> bool {
        self.refresh_at(vault, now())
    }

    fn refresh_at(&mut self, vault: Option<&Vault>, now: u64) -> bool {
        let epoch = vault.map(Vault::epoch);
        let reset = self.epoch != epoch;
        if reset {
            self.epoch = epoch;
            self.cards.clear();
            self.closed.clear();
        }
        let Some(vault) = vault else { return reset };
        let Ok(requests) = vault.credential_requests(true) else {
            return reset;
        };
        let mut incoming: BTreeMap<_, _> = requests
            .into_iter()
            .filter_map(|r| Card::live(vault, r, now))
            .map(|card| ((card.request.id, card.until), card))
            .collect();
        let mut changed = reset;
        for (id, mut previous) in std::mem::take(&mut self.cards) {
            if let Some(card) = incoming.remove(&(previous.request.id, previous.until)) {
                changed |= card != previous;
                self.cards.insert(id, card);
                continue;
            }
            changed = true;
            if let Ok(request) = vault.credential_request(previous.request.id) {
                previous.request = request;
            }
            let (kind, outcome, at) = match previous.request.state {
                CredentialRequestState::Saved => (
                    "answered_elsewhere",
                    "saved",
                    previous.request.decided_at.unwrap_or(now),
                ),
                CredentialRequestState::Dismissed => (
                    "withdrawn",
                    "withdrawn",
                    previous.request.decided_at.unwrap_or(now),
                ),
                CredentialRequestState::Open if previous.until <= now => {
                    ("expired", "expired", previous.until)
                }
                CredentialRequestState::Open => ("withdrawn", "withdrawn", now),
            };
            self.close(id, &previous, kind, outcome, at);
        }
        for card in incoming.into_values() {
            changed = true;
            self.next_id += 1;
            self.cards.insert(BASE + self.next_id, card);
        }
        changed
    }

    pub fn answered(&mut self, id: u64, card: &Card, outcome: &'static str) {
        self.cards.remove(&id);
        self.close(id, card, "answered_here", outcome, now());
    }

    fn close(&mut self, id: u64, card: &Card, kind: &str, outcome: &str, at: u64) {
        if self.closed.len() == MAX_CLOSED {
            self.closed.pop_front();
        }
        self.closed.push_back(json!({
            "id": id, "agent": card.request.agent_name, "question_kind": "credential",
            "kind": kind, "outcome": outcome, "at": at,
        }));
    }

    pub fn shown(
        &self,
        vault: &Vault,
        id: u64,
        shown: &str,
        vault_name: &str,
    ) -> Result<Card, QuestionError> {
        let card = self
            .cards
            .get(&id)
            .cloned()
            .ok_or(QuestionError::NotWaiting)?;
        if view(&card.entry(vault, id, vault_name)) != shown {
            return Err(QuestionError::Changed);
        }
        Ok(card)
    }
}

pub(super) fn now() -> u64 {
    crate::broker::learning::now()
}

pub(super) fn remaining(until: u64) -> Duration {
    Duration::from_secs(until).saturating_sub(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::agent_items::NewCredentialRequest;
    use crate::vault::request_fields::{FieldKind, RequestFieldSpec, normalize_fields};

    #[test]
    fn credential_dismissed_agent_message() {
        let response = crate::agent::mcp::broker_error("dismissed");
        assert_eq!(
            response["content"][0]["text"],
            "dismissed: The owner declined to add this credential.\nDo not ask again for the same credential now; tell the user."
        );
    }

    #[test]
    fn only_a_live_wait_has_a_card_and_a_retry_gets_a_new_id() {
        let directory = tempfile::tempdir().unwrap();
        let mut vault =
            Vault::create(&directory.path().join("test.apassy"), "Test passphrase").unwrap();
        vault.unlock("Test passphrase").unwrap();
        let (agent, _) = vault.register_agent("Test agent").unwrap();
        let id = vault
            .open_credential_request(&NewCredentialRequest {
                agent_id: agent.id,
                agent_name: agent.name,
                project_key: "test-project".to_owned(),
                project_label: "Test project".to_owned(),
                name: "Test credential".to_owned(),
                purpose: "For a test.".to_owned(),
                where_to_get: String::new(),
                folder: None,
            })
            .unwrap();
        let fields = normalize_fields(&[RequestFieldSpec {
            name: "Token".to_owned(),
            env_name: None,
            secret: true,
            kind: Some(FieldKind::Secret),
        }])
        .unwrap();
        let mut desk = Desk::default();
        assert!(desk.refresh_at(Some(&vault), 100));
        assert!(desk.cards.is_empty());
        vault.remember_request_fields(id, &fields, 110);
        assert!(desk.refresh_at(Some(&vault), 101));
        let first = *desk.cards.keys().next().unwrap();
        assert!(!desk.refresh_at(Some(&vault), 109));
        assert!(desk.refresh_at(Some(&vault), 110));
        assert!(desk.cards.is_empty());
        assert_eq!(desk.closed[0]["outcome"], "expired");
        assert_eq!(desk.closed[0]["at"], 110);

        vault.remember_request_fields(id, &fields, 120);
        assert!(desk.refresh_at(Some(&vault), 111));
        let second = *desk.cards.keys().next().unwrap();
        assert_ne!(first, second);
        vault
            .settle_credential_request(id, RequestOutcome::Dismissed)
            .unwrap();
        assert!(desk.refresh_at(Some(&vault), 112));
        assert_eq!(desk.closed[1]["outcome"], "withdrawn");
        assert!(desk.refresh_at(None, 113));
        assert!(desk.closed.is_empty());
    }
}
