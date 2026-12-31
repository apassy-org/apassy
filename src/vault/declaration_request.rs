//! Declaration requests of agents (ADR 0053, contract relay-declaration-request-v1): an
//! agent asks the owner for one exact declaration of one credential, and an iPhone of the
//! vault approves it with Face ID.
//!
//! The requests live in memory for one vault session: a lock, another vault, or a restart
//! drops them. [`Vault::apply_declaration_request`] is the only write. It stores the
//! declaration, the source of its values, and one history event in one transaction, and
//! only when the credential and its earlier declaration are exactly those of the request.
//! It gives no grant, no evaluation scope, no remembered answer, and no allowance. It takes
//! the remembered answers and the active patterns of the credential away, so an old
//! permission cannot start to count again under the new values.
//!
//! A value that the owner confirmed only gets stricter this way, and a project that is set
//! stays: the owner loosens these on the computer.
//!
//! The caller of the write must have checked the signed answer of the owner. No function
//! here returns or logs a secret value.

use std::collections::BTreeMap;

use rusqlite::{Connection, OptionalExtension, TransactionBehavior};

use super::agents::{Declaration, MAX_PROJECT_BYTES, checked_text, now_unix};
use super::exceptions::Standing;
use super::policy::DeclarationSources;
use super::providers::{self, Fields};
use super::types::{VaultErrorKind, VaultResult, err};
use super::{Vault, to_sql_id};

/// An agent makes at most this many declaration requests in one hour.
pub const MAX_DECLARATION_REQUESTS_PER_HOUR: usize = 5;
/// The longest reason of the agent, in bytes.
pub const MAX_REASON_BYTES: usize = 500;
const HOUR_SECONDS: u64 = 3600;

/// The declaration of a credential as the vault stores it, with its provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclarationState {
    pub declaration: Declaration,
    /// The provider ID, or empty for none.
    pub provider: String,
}

/// Exactly what a request changes. Any difference at the time of the write ends it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclarationBasis {
    pub item_id: u64,
    /// The immutable ID of the credential.
    pub uuid: String,
    pub revision: u64,
    pub title: String,
    /// `None`: the credential has no declaration.
    pub before: Option<(DeclarationState, DeclarationSources)>,
    /// The newest declaration event (0: none), so a change and its undo count as a change.
    pub last_event: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeclarationRequestState {
    Open,
    /// The owner approved, and the declaration is stored.
    Applied,
    Denied,
    /// It ended without an answer: the credential or its declaration changed, the agent
    /// lost it, or the call ended.
    Ended,
}

/// One request of this vault session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclarationRequest {
    pub id: u64,
    pub agent_id: u64,
    pub agent_name: String,
    /// The label of the project of the agent.
    pub project_label: String,
    /// Why, in the words of the agent.
    pub reason: String,
    pub basis: DeclarationBasis,
    pub after: DeclarationState,
    /// What Apassy found in the credential, for the owner.
    pub found: Fields,
    pub created_at: u64,
    pub state: DeclarationRequestState,
    pub decided_at: Option<u64>,
    /// A call of the agent waits until this Unix time.
    pub waiting_until: u64,
    /// The calls of the agent that wait for this request.
    waiters: u32,
}

/// A request to open.
#[derive(Debug, Clone)]
pub struct NewDeclarationRequest {
    pub agent_id: u64,
    pub agent_name: String,
    pub project_label: String,
    pub reason: String,
    pub item_id: u64,
    /// The values to store. The provider is not a choice of the agent.
    pub declaration: Declaration,
}

/// Why a request cannot open, or an approved one cannot be stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeclarationRefusal {
    /// The agent does not see the credential, or it does not exist.
    NotFound,
    Archived,
    /// The credential waits for the review after a restore.
    NeedsReview,
    /// A strong signal of the credential shows a more sensitive value.
    Contradicted,
    /// The owner confirmed a stricter value, or another project.
    OwnerSet,
    /// The declaration already has these values from the owner.
    AlreadySet,
    /// The credential, its declaration, or the agent changed, or the request is not open.
    Changed,
    /// The owner denied the same values for this credential in the last hour.
    Denied,
    /// Another request of the agent is open.
    Busy,
    /// The agent made [`MAX_DECLARATION_REQUESTS_PER_HOUR`] requests in the last hour.
    TooMany,
    Invalid,
    Storage,
}

#[derive(Debug, Default)]
pub(crate) struct DeclarationMemory {
    epoch: [u8; 32],
    next: u64,
    entries: BTreeMap<u64, DeclarationRequest>,
}

fn storage<E>(_: E) -> super::types::VaultError {
    err(VaultErrorKind::Storage)
}

/// The credential and its declaration as `conn` has them now. `None`: no such credential.
fn basis_in(conn: &Connection, item_id: u64) -> VaultResult<Option<DeclarationBasis>> {
    type Row = (
        Option<String>,
        i64,
        String,
        [Option<String>; 6],
        [Option<String>; 4],
        i64,
    );
    let row: Option<Row> = conn
        .query_row(
            "SELECT i.uuid, i.revision, i.title,
                    d.project, d.environment, d.risk, d.scope, d.reversibility, d.provider,
                    s.environment, s.risk, s.scope, s.reversibility,
                    (SELECT COALESCE(MAX(e.id), 0) FROM item_event e
                     WHERE e.item_id = i.id AND e.kind = ?2)
             FROM item i
             LEFT JOIN declaration d ON d.item_id = i.id
             LEFT JOIN declaration_source s ON s.item_id = i.id
             WHERE i.id = ?1",
            (
                to_sql_id(item_id)?,
                super::history::ItemEventKind::Declaration.as_str(),
            ),
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    [
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        row.get(6)?,
                        row.get(7)?,
                        row.get(8)?,
                    ],
                    [row.get(9)?, row.get(10)?, row.get(11)?, row.get(12)?],
                    row.get(13)?,
                ))
            },
        )
        .optional()
        .map_err(storage)?;
    let Some((uuid, revision, title, declared, sources, last_event)) = row else {
        return Ok(None);
    };
    let before = match declared {
        [
            Some(project),
            Some(environment),
            Some(risk),
            Some(scope),
            Some(reversibility),
            Some(provider),
        ] => {
            let sources = match sources {
                [None, None, None, None] => DeclarationSources::default(),
                [Some(a), Some(b), Some(c), Some(d)] => {
                    let parse = |text: &str| {
                        super::policy::DeclarationSource::parse(text)
                            .ok_or_else(|| err(VaultErrorKind::Storage))
                    };
                    DeclarationSources {
                        environment: parse(&a)?,
                        risk: parse(&b)?,
                        scope: parse(&c)?,
                        reversibility: parse(&d)?,
                    }
                }
                _ => return Err(err(VaultErrorKind::Storage)),
            };
            Some((
                DeclarationState {
                    declaration: Declaration {
                        project,
                        environment: super::Environment::parse(&environment).map_err(storage)?,
                        risk: super::RiskLevel::parse(&risk).map_err(storage)?,
                        scope: super::Scope::parse(&scope).map_err(storage)?,
                        reversibility: super::Reversibility::parse(&reversibility)
                            .map_err(storage)?,
                    },
                    provider,
                },
                sources,
            ))
        }
        [None, None, None, None, None, None] => None,
        _ => return Err(err(VaultErrorKind::Storage)),
    };
    Ok(Some(DeclarationBasis {
        item_id,
        // A credential without its immutable ID cannot be named in a signed card.
        uuid: uuid.ok_or_else(|| err(VaultErrorKind::Storage))?,
        revision: u64::try_from(revision).map_err(storage)?,
        title,
        before,
        last_event: u64::try_from(last_event).map_err(storage)?,
    }))
}

/// `after` has a value that is less sensitive than a strong signal of the credential.
fn contradicts(strong: &Fields, after: &Declaration) -> bool {
    strong.environment.is_some_and(|v| after.environment < v)
        || strong.risk.is_some_and(|v| after.risk < v)
        || strong.scope.is_some_and(|v| after.scope < v)
        || strong
            .reversibility
            .is_some_and(|v| after.reversibility < v)
}

/// `after` loosens a value that the owner confirmed in `before`, or changes a project that
/// is set. The credential has these protections from an owner check on the computer.
pub(crate) fn weakens_owner(
    before: &Declaration,
    sources: &DeclarationSources,
    after: &Declaration,
) -> bool {
    use super::policy::DeclarationSource::Owner;
    (sources.environment == Owner && after.environment < before.environment)
        || (sources.risk == Owner && after.risk < before.risk)
        || (sources.scope == Owner && after.scope < before.scope)
        || (sources.reversibility == Owner && after.reversibility < before.reversibility)
        || (!before.project.is_empty() && after.project != before.project)
}

/// Remove the remembered answers of `item` and its patterns that can run by themselves. A
/// blocked pattern stays: it only makes Apassy ask.
fn forget_permissions(tx: &rusqlite::Transaction<'_>, item: i64) -> VaultResult<()> {
    tx.execute("DELETE FROM owner_answer WHERE item_id = ?1", [item])
        .map_err(storage)?;
    let mut remove = Vec::new();
    {
        let mut stmt = tx
            .prepare("SELECT id, items FROM remembered_pattern WHERE blocked = 0")
            .map_err(storage)?;
        let rows = stmt
            .query_map([], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(storage)?;
        for row in rows {
            let (id, items) = row.map_err(storage)?;
            let items: Vec<i64> = serde_json::from_str(&items).map_err(storage)?;
            if items.contains(&item) {
                remove.push(id);
            }
        }
    }
    for id in remove {
        tx.execute("DELETE FROM remembered_pattern WHERE id = ?1", [id])
            .map_err(storage)?;
    }
    Ok(())
}

impl DeclarationBasis {
    /// The owner already set exactly `after`.
    fn has(&self, after: &DeclarationState) -> bool {
        self.before.as_ref().is_some_and(|(state, sources)| {
            state == after && *sources == DeclarationSources::default()
        })
    }
}

impl Vault {
    /// The requests of this vault session. Those of an earlier session are gone.
    fn declaration_memory_mut(&mut self) -> &mut DeclarationMemory {
        let epoch = self.epoch();
        if self.declaration_memory.epoch != epoch {
            self.declaration_memory = DeclarationMemory {
                epoch,
                // An ID is never used again while the app runs.
                next: self.declaration_memory.next,
                entries: BTreeMap::new(),
            };
        }
        &mut self.declaration_memory
    }

    /// The credential `item_id` as it is, when `agent_id` can ask about it now. Reads no
    /// secret value.
    fn declaration_basis(
        &self,
        agent_id: u64,
        item_id: u64,
    ) -> Result<DeclarationBasis, DeclarationRefusal> {
        // Also a revoked agent: it sees nothing.
        match self.agent_item_standing(agent_id, item_id) {
            Ok(Standing::Never) => return Err(DeclarationRefusal::NotFound),
            Ok(_) => {}
            Err(_) => return Err(DeclarationRefusal::Storage),
        }
        let basis = basis_in(
            self.conn_ref().map_err(|_| DeclarationRefusal::Storage)?,
            item_id,
        )
        .map_err(|_| DeclarationRefusal::Storage)?
        .ok_or(DeclarationRefusal::NotFound)?;
        if self.is_archived(item_id).unwrap_or(true) {
            return Err(DeclarationRefusal::Archived);
        }
        if self.needs_review(item_id).unwrap_or(true) {
            return Err(DeclarationRefusal::NeedsReview);
        }
        Ok(basis)
    }

    /// Everything that must hold for `agent_id` to ask for `after` on `item_id`, now.
    /// Returns the credential as it is and what Apassy found in it.
    fn declaration_allowed(
        &self,
        agent_id: u64,
        item_id: u64,
        after: &Declaration,
    ) -> Result<(DeclarationBasis, providers::Suggestion), DeclarationRefusal> {
        let basis = self.declaration_basis(agent_id, item_id)?;
        let suggestion = self
            .suggest_declaration(item_id)
            .map_err(|_| DeclarationRefusal::Storage)?;
        if contradicts(&suggestion.strong, after) {
            return Err(DeclarationRefusal::Contradicted);
        }
        Ok((basis, suggestion))
    }

    /// Open a request, or join the open one of the same agent for the same change. The
    /// `bool` is true for a new request. An agent has one open request, and the limits
    /// count here, under the lock of the vault. Each `Ok` is one waiting call: it ends
    /// with [`Self::leave_declaration_request`]. Stores nothing in the vault file.
    pub fn open_declaration_request(
        &mut self,
        new: &NewDeclarationRequest,
        waiting_until: u64,
    ) -> Result<(u64, bool), DeclarationRefusal> {
        let project = checked_text(new.declaration.project.trim(), MAX_PROJECT_BYTES)
            .map_err(|_| DeclarationRefusal::Invalid)?
            .to_owned();
        let reason = super::usage::clean(&new.reason, MAX_REASON_BYTES);
        // Never cut: the owner reads the whole reason or none.
        if reason.is_empty() || new.reason.trim().len() > MAX_REASON_BYTES {
            return Err(DeclarationRefusal::Invalid);
        }
        let declaration = Declaration {
            project,
            ..new.declaration.clone()
        };
        let (basis, suggestion) =
            self.declaration_allowed(new.agent_id, new.item_id, &declaration)?;
        if let Some((before, sources)) = &basis.before
            && weakens_owner(&before.declaration, sources, &declaration)
        {
            return Err(DeclarationRefusal::OwnerSet);
        }
        let after = DeclarationState {
            declaration,
            // The provider gives known hosts to the analysis, so the agent cannot name it.
            provider: basis
                .before
                .as_ref()
                .map_or_else(String::new, |(state, _)| state.provider.clone()),
        };
        if basis.has(&after) {
            return Err(DeclarationRefusal::AlreadySet);
        }
        let found = Fields {
            environment: suggestion.environment.as_ref().map(|s| s.value),
            risk: suggestion.risk.as_ref().map(|s| s.value),
            scope: suggestion.scope.as_ref().map(|s| s.value),
            reversibility: suggestion.reversibility.as_ref().map(|s| s.value),
        };
        let now = now_unix();
        let recent = |at: u64| at.saturating_add(HOUR_SECONDS) > now;
        let memory = self.declaration_memory_mut();
        // Only what no limit needs any more goes.
        memory.entries.retain(|_, known| {
            known.state == DeclarationRequestState::Open
                || recent(known.created_at)
                || known.decided_at.is_some_and(recent)
        });
        // Another project does not make it another question.
        if memory.entries.values().any(|known| {
            let (denied, asked) = (&known.after.declaration, &after.declaration);
            known.state == DeclarationRequestState::Denied
                && known.agent_id == new.agent_id
                && known.basis.uuid == basis.uuid
                && denied.environment == asked.environment
                && denied.risk == asked.risk
                && denied.scope == asked.scope
                && denied.reversibility == asked.reversibility
                && known.decided_at.is_some_and(recent)
        }) {
            return Err(DeclarationRefusal::Denied);
        }
        if let Some(known) = memory.entries.values_mut().find(|known| {
            known.state == DeclarationRequestState::Open && known.agent_id == new.agent_id
        }) {
            if known.basis != basis || known.after != after {
                return Err(DeclarationRefusal::Busy);
            }
            known.waiting_until = known.waiting_until.max(waiting_until);
            known.waiters = known.waiters.saturating_add(1);
            return Ok((known.id, false));
        }
        if memory
            .entries
            .values()
            .filter(|known| known.agent_id == new.agent_id && recent(known.created_at))
            .count()
            >= MAX_DECLARATION_REQUESTS_PER_HOUR
        {
            return Err(DeclarationRefusal::TooMany);
        }
        memory.next += 1;
        let id = memory.next;
        memory.entries.insert(
            id,
            DeclarationRequest {
                id,
                agent_id: new.agent_id,
                agent_name: new.agent_name.clone(),
                project_label: new.project_label.clone(),
                reason,
                basis,
                after,
                found,
                created_at: now,
                state: DeclarationRequestState::Open,
                decided_at: None,
                waiting_until,
                waiters: 1,
            },
        );
        Ok((id, true))
    }

    /// The requests of this vault session, oldest first. None while the vault is locked.
    pub fn declaration_requests(&self) -> Vec<DeclarationRequest> {
        if self.is_locked() || self.declaration_memory.epoch != self.epoch() {
            return Vec::new();
        }
        self.declaration_memory.entries.values().cloned().collect()
    }

    pub fn declaration_request(&self, id: u64) -> Option<DeclarationRequest> {
        if self.is_locked() || self.declaration_memory.epoch != self.epoch() {
            return None;
        }
        self.declaration_memory.entries.get(&id).cloned()
    }

    /// One call of the agent stops waiting for `id`. The last one ends an open request.
    pub fn leave_declaration_request(&mut self, id: u64) {
        if let Some(known) = self.declaration_memory_mut().entries.get_mut(&id) {
            known.waiters = known.waiters.saturating_sub(1);
            if known.waiters == 0 {
                self.end_declaration_request(id, DeclarationRequestState::Ended);
            }
        }
    }

    /// End an open request without a write. A request that ended stays as it is.
    pub fn end_declaration_request(&mut self, id: u64, state: DeclarationRequestState) -> bool {
        let now = now_unix();
        match self.declaration_memory_mut().entries.get_mut(&id) {
            Some(known) if known.state == DeclarationRequestState::Open => {
                known.state = state;
                known.decided_at = Some(now);
                true
            }
            _ => false,
        }
    }

    /// Look at the open request `id` again: it ends when the credential, its declaration,
    /// or the agent changed. When the owner set exactly these values on this computer, it
    /// ends as applied. It runs often, so it reads no secret value: the signals in the
    /// credential are checked before the question and before the write.
    pub fn refresh_declaration_request(&mut self, id: u64) -> Option<DeclarationRequestState> {
        let request = self.declaration_request(id)?;
        if request.state != DeclarationRequestState::Open {
            return Some(request.state);
        }
        let state = match self.declaration_basis(request.agent_id, request.basis.item_id) {
            Ok(basis) if basis == request.basis => return Some(DeclarationRequestState::Open),
            Ok(basis) if basis.uuid == request.basis.uuid && basis.has(&request.after) => {
                DeclarationRequestState::Applied
            }
            _ => DeclarationRequestState::Ended,
        };
        self.end_declaration_request(id, state);
        Some(state)
    }

    /// Store the declaration of the open request `id`: the owner approved it with a signed
    /// answer that the caller checked. Every condition of the request is checked again,
    /// and the credential, its revision, and its earlier declaration again in the
    /// transaction that writes. A refusal ends the request and writes nothing.
    pub(crate) fn apply_declaration_request(&mut self, id: u64) -> Result<(), DeclarationRefusal> {
        let request = self
            .declaration_request(id)
            .filter(|request| request.state == DeclarationRequestState::Open)
            .ok_or(DeclarationRefusal::Changed)?;
        let done = self.store_requested(&request);
        self.end_declaration_request(
            id,
            if done.is_ok() {
                DeclarationRequestState::Applied
            } else {
                DeclarationRequestState::Ended
            },
        );
        done
    }

    fn store_requested(&mut self, request: &DeclarationRequest) -> Result<(), DeclarationRefusal> {
        let (basis, _) = self.declaration_allowed(
            request.agent_id,
            request.basis.item_id,
            &request.after.declaration,
        )?;
        if basis != request.basis {
            return Err(DeclarationRefusal::Changed);
        }
        let failed = |_| DeclarationRefusal::Storage;
        let item = to_sql_id(request.basis.item_id).map_err(|_| DeclarationRefusal::Storage)?;
        let after = &request.after;
        let tx = self
            .conn_mut()
            .map_err(|_| DeclarationRefusal::Storage)?
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(failed)?;
        if basis_in(&tx, request.basis.item_id).map_err(|_| DeclarationRefusal::Storage)?
            != Some(basis)
        {
            return Err(DeclarationRefusal::Changed);
        }
        tx.execute(
            "INSERT INTO declaration
                 (item_id, project, environment, risk, scope, reversibility, provider)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(item_id) DO UPDATE SET project = excluded.project,
                 environment = excluded.environment, risk = excluded.risk,
                 scope = excluded.scope, reversibility = excluded.reversibility,
                 provider = excluded.provider",
            (
                item,
                after.declaration.project.as_str(),
                after.declaration.environment.as_str(),
                after.declaration.risk.as_str(),
                after.declaration.scope.as_str(),
                after.declaration.reversibility.as_str(),
                after.provider.as_str(),
            ),
        )
        .map_err(failed)?;
        // No row: every value is from the owner, who saw and approved each of them.
        tx.execute("DELETE FROM declaration_source WHERE item_id = ?1", [item])
            .map_err(failed)?;
        forget_permissions(&tx, item).map_err(|_| DeclarationRefusal::Storage)?;
        super::history::record(
            &tx,
            item,
            super::history::ItemEventKind::Declaration,
            &after.declaration.history_detail(Some(&after.provider)),
        )
        .map_err(|_| DeclarationRefusal::Storage)?;
        tx.commit().map_err(failed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::broker::action_kind::ActionKind;
    use crate::contracts::CredentialKind;
    use crate::vault::{
        DeclarationSource, Environment, Field, ItemDraft, Reversibility, RiskLevel, Scope,
        SecretValue,
    };

    const PASS: &str = "synthetic-declaration-pass";

    struct Fixture {
        _dir: tempfile::TempDir,
        vault: Vault,
        agent: u64,
        item: u64,
        revision: u64,
    }

    fn draft(value: &str) -> ItemDraft {
        ItemDraft {
            title: "Synthetic service".to_owned(),
            kind: CredentialKind::ApiKey,
            notes: String::new(),
            tags: Vec::new(),
            fields: vec![Field {
                name: "token".to_owned(),
                value: SecretValue::new(value.to_owned()),
                secret: true,
            }],
        }
    }

    fn fixture_with(value: &str) -> Fixture {
        let dir = tempfile::TempDir::new().unwrap();
        let mut vault = Vault::create(&dir.path().join("declaration.db"), PASS).unwrap();
        vault.unlock(PASS).unwrap();
        let added = vault.add(draft(value)).unwrap();
        let agent = vault.register_agent("Synthetic agent").unwrap().0.id;
        vault.set_agent_sees_all(agent, true).unwrap();
        Fixture {
            _dir: dir,
            vault,
            agent,
            item: added.id,
            revision: added.revision,
        }
    }

    fn fixture() -> Fixture {
        fixture_with("SYNTH-declaration-token")
    }

    fn development() -> Declaration {
        Declaration {
            project: "synthetic-shop".to_owned(),
            environment: Environment::Development,
            risk: RiskLevel::Medium,
            scope: Scope::ReadWrite,
            reversibility: Reversibility::Reversible,
        }
    }

    impl Fixture {
        fn ask(&mut self, declaration: Declaration) -> Result<u64, DeclarationRefusal> {
            let new = NewDeclarationRequest {
                agent_id: self.agent,
                agent_name: "Synthetic agent".to_owned(),
                project_label: "synthetic-shop".to_owned(),
                reason: "Only the synthetic test account.".to_owned(),
                item_id: self.item,
                declaration,
            };
            self.vault
                .open_declaration_request(&new, now_unix() + 300)
                .map(|(id, _)| id)
        }

        fn state(&self, id: u64) -> DeclarationRequestState {
            self.vault.declaration_request(id).unwrap().state
        }

        fn count(&self, table: &str) -> i64 {
            self.vault
                .conn_ref()
                .unwrap()
                .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                    row.get(0)
                })
                .unwrap()
        }

        /// The apply is refused, the request ends, and `before` is still stored.
        fn refused_unchanged(&mut self, id: u64, before: Option<Declaration>, case: &str) {
            assert!(self.vault.apply_declaration_request(id).is_err(), "{case}");
            assert_eq!(self.state(id), DeclarationRequestState::Ended, "{case}");
            assert_eq!(self.vault.declaration(self.item).unwrap(), before, "{case}");
            // It ended: a second approval finds nothing.
            assert_eq!(
                self.vault.apply_declaration_request(id),
                Err(DeclarationRefusal::Changed),
                "{case}"
            );
        }
    }

    #[test]
    fn an_approval_stores_the_exact_values_once_and_gives_nothing_else() {
        let mut f = fixture();
        let id = f.ask(development()).unwrap();
        assert_eq!(
            f.vault.declaration(f.item).unwrap(),
            None,
            "asking changes nothing"
        );
        let tables = [
            "agent",
            "exec_grant",
            "agent_exception",
            "owner_answer",
            "bouncer_scope",
            "remembered_pattern",
            "scoped_access_grant",
            "item",
            "item_policy",
        ];
        let before: Vec<i64> = tables.iter().map(|table| f.count(table)).collect();
        f.vault.apply_declaration_request(id).unwrap();
        assert_eq!(f.state(id), DeclarationRequestState::Applied);
        assert_eq!(f.vault.declaration(f.item).unwrap(), Some(development()));
        assert_eq!(f.vault.declaration_provider(f.item).unwrap(), None);
        assert_eq!(
            f.vault.declaration_sources(f.item).unwrap(),
            DeclarationSources::default(),
            "each value is from the owner"
        );
        for (table, count) in tables.iter().zip(before) {
            assert_eq!(f.count(table), count, "{table}");
        }
        // The same approval again finds an ended request.
        assert_eq!(
            f.vault.apply_declaration_request(id),
            Err(DeclarationRefusal::Changed)
        );
        assert_eq!(f.ask(development()), Err(DeclarationRefusal::AlreadySet));
    }

    #[test]
    fn a_change_after_the_question_stores_nothing() {
        // The credential got a new value.
        let mut f = fixture();
        let id = f.ask(development()).unwrap();
        f.vault
            .update(f.item, f.revision, draft("SYNTH-declaration-other"))
            .unwrap();
        f.refused_unchanged(id, None, "revision");

        // The owner set another declaration, and set it back (A to B to A).
        let mut f = fixture();
        let first = Declaration {
            project: String::new(),
            environment: Environment::Production,
            ..development()
        };
        let unset = DeclarationSources {
            environment: DeclarationSource::Default,
            risk: DeclarationSource::Default,
            scope: DeclarationSource::Default,
            reversibility: DeclarationSource::Default,
        };
        f.vault
            .save_declaration(
                f.item,
                &Declaration {
                    project: "synthetic-shop".into(),
                    ..first.clone()
                },
                None,
                None,
            )
            .unwrap();
        f.vault.set_declaration_sources(f.item, &unset).unwrap();
        let start = f.vault.declaration(f.item).unwrap().unwrap();
        let id = f.ask(development()).unwrap();
        for environment in [Environment::Staging, Environment::Production] {
            let next = Declaration {
                environment,
                ..start.clone()
            };
            f.vault.set_declaration(f.item, &next).unwrap();
        }
        assert_eq!(f.vault.declaration(f.item).unwrap().unwrap(), start);
        f.refused_unchanged(id, Some(start.clone()), "undone change");

        // Only a source changed: the owner confirmed the values.
        let id = f.ask(development()).unwrap();
        f.vault
            .set_declaration_sources(f.item, &DeclarationSources::default())
            .unwrap();
        f.refused_unchanged(id, Some(start), "source");
    }

    #[test]
    fn a_lost_agent_an_archive_or_a_lock_ends_the_request() {
        let mut f = fixture();
        let id = f.ask(development()).unwrap();
        f.vault.revoke_agent(f.agent).unwrap();
        f.refused_unchanged(id, None, "revoked agent");

        let mut f = fixture();
        let id = f.ask(development()).unwrap();
        f.vault.set_archived(f.item, true).unwrap();
        f.refused_unchanged(id, None, "archived");

        let mut f = fixture();
        let id = f.ask(development()).unwrap();
        f.vault.lock().unwrap();
        assert!(f.vault.declaration_requests().is_empty());
        assert!(f.vault.apply_declaration_request(id).is_err());
        f.vault.unlock(PASS).unwrap();
        assert!(f.vault.declaration_request(id).is_none(), "another session");
        assert_eq!(
            f.vault.apply_declaration_request(id),
            Err(DeclarationRefusal::Changed)
        );
        assert_ne!(f.ask(development()).unwrap(), id, "an ID is not used again");
        assert_eq!(f.vault.declaration(f.item).unwrap(), None);
    }

    #[test]
    fn a_failed_write_changes_nothing() {
        let mut f = fixture();
        f.vault
            .allow_production(
                f.item,
                &super::super::answers::ProjectRef {
                    key: "/tmp/synthetic/.git".to_owned(),
                    label: "synthetic".to_owned(),
                },
                ActionKind::Deploy,
                "this Mac",
                &[],
            )
            .unwrap();
        let id = f.ask(development()).unwrap();
        f.vault
            .conn_mut()
            .unwrap()
            .execute_batch(
                "CREATE TEMP TRIGGER fail_event BEFORE INSERT ON item_event
                 BEGIN SELECT RAISE(ABORT, 'synthetic failure'); END;",
            )
            .unwrap();
        f.refused_unchanged(id, None, "late failure");
        assert_eq!(f.count("owner_answer"), 1, "rolled back");
    }

    /// An old permission of the credential never starts to count again under new values.
    #[test]
    fn an_approval_takes_old_permissions_away() {
        let mut f = fixture();
        let other = f.vault.add(draft("SYNTH-other-token")).unwrap().id;
        for item in [f.item, other] {
            f.vault
                .allow_production(
                    item,
                    &super::super::answers::ProjectRef {
                        key: "/tmp/synthetic/.git".to_owned(),
                        label: "synthetic".to_owned(),
                    },
                    ActionKind::Deploy,
                    "this Mac",
                    &[],
                )
                .unwrap();
        }
        let pattern = |items: &str, blocked: i64| {
            format!(
                "INSERT INTO remembered_pattern (agent_id, project_dir, items, policy, cwd_rel,
                     template, display, approvals, blocked, created_at, last_used_at, uses)
                 VALUES (1, '/tmp/synthetic', '{items}', 'p', '', 't{blocked}', 'd', 3, {blocked}, 1, 1, 0);"
            )
        };
        let sql = [
            pattern(&format!("[{}]", f.item), 0),
            pattern(&format!("[{}]", f.item), 1),
            pattern(&format!("[{other}]"), 0),
        ]
        .concat();
        f.vault.conn_mut().unwrap().execute_batch(&sql).unwrap();
        let scope = format!(
            "INSERT INTO bouncer_scope (agent_id, item_id, item_uuid, project_key, project_label,
                 action_kind, revision, hosts, answered_on)
             VALUES ({}, {}, 'u', 'k', 'l', 'read', 1, '[]', 'this Mac');",
            f.agent, f.item
        );
        f.vault.conn_mut().unwrap().execute_batch(&scope).unwrap();
        let id = f.ask(development()).unwrap();
        f.vault.apply_declaration_request(id).unwrap();
        assert_eq!(f.count("bouncer_scope"), 0, "the evaluation permission");
        assert!(f.vault.answers_for_item(f.item).unwrap().is_empty());
        assert_eq!(f.vault.answers_for_item(other).unwrap().len(), 1);
        // The active pattern of the credential went; its blocked one and the other stay.
        assert_eq!(f.count("remembered_pattern"), 2);
        assert_eq!(f.count("remembered_pattern WHERE blocked = 1"), 1);
    }

    #[test]
    fn an_owner_choice_only_gets_stricter() {
        let owner = Declaration {
            environment: Environment::Staging,
            ..development()
        };
        let mut f = fixture();
        f.vault
            .save_declaration(f.item, &owner, None, None)
            .unwrap();
        for looser in [
            development(),
            Declaration {
                risk: RiskLevel::Low,
                ..owner.clone()
            },
            Declaration {
                scope: Scope::ReadOnly,
                ..owner.clone()
            },
            Declaration {
                project: "another-shop".to_owned(),
                environment: Environment::Production,
                ..owner.clone()
            },
        ] {
            assert_eq!(f.ask(looser), Err(DeclarationRefusal::OwnerSet));
        }
        let stricter = Declaration {
            environment: Environment::Production,
            ..owner
        };
        let id = f.ask(stricter.clone()).unwrap();
        f.vault.apply_declaration_request(id).unwrap();
        assert_eq!(f.vault.declaration(f.item).unwrap(), Some(stricter));
    }

    /// One open question, five in an hour, and a denial that another project does not avoid.
    #[test]
    fn the_limits_do_not_depend_on_the_project() {
        let project = |name: &str| Declaration {
            project: name.to_owned(),
            ..development()
        };
        let mut f = fixture();
        let id = f.ask(project("one")).unwrap();
        assert_eq!(f.ask(project("two")), Err(DeclarationRefusal::Busy));
        // Two calls wait: the first that leaves does not end the question of the other.
        assert_eq!(f.ask(project("one")).unwrap(), id);
        f.vault.leave_declaration_request(id);
        assert_eq!(f.state(id), DeclarationRequestState::Open);
        f.vault
            .end_declaration_request(id, DeclarationRequestState::Denied);
        assert_eq!(f.ask(project("two")), Err(DeclarationRefusal::Denied));

        let mut f = fixture();
        for number in 0..MAX_DECLARATION_REQUESTS_PER_HOUR {
            let id = f.ask(project(&format!("p{number}"))).unwrap();
            f.vault.leave_declaration_request(id);
            assert_eq!(f.state(id), DeclarationRequestState::Ended);
        }
        assert_eq!(f.ask(project("last")), Err(DeclarationRefusal::TooMany));
        assert_eq!(
            f.vault.declaration_requests().len(),
            MAX_DECLARATION_REQUESTS_PER_HOUR
        );
    }

    #[test]
    fn a_strong_signal_refuses_a_lower_value() {
        // Built at run time: the repository has no text in the form of a real key.
        let mut f = fixture_with(&format!("sk_{}_{}", "live", "x".repeat(24)));
        assert_eq!(f.ask(development()), Err(DeclarationRefusal::Contradicted));
        assert!(f.vault.declaration_requests().is_empty());
    }

    #[test]
    fn a_hidden_credential_or_a_bad_text_makes_no_request() {
        let mut f = fixture();
        for (project, reason) in [(" ", "why"), (&*"p".repeat(65), "why"), ("p", " ")] {
            let new = NewDeclarationRequest {
                agent_id: f.agent,
                agent_name: "Synthetic agent".to_owned(),
                project_label: String::new(),
                reason: reason.to_owned(),
                item_id: f.item,
                declaration: Declaration {
                    project: project.to_owned(),
                    ..development()
                },
            };
            assert_eq!(
                f.vault.open_declaration_request(&new, u64::MAX),
                Err(DeclarationRefusal::Invalid)
            );
        }
        f.item += 100;
        assert_eq!(f.ask(development()), Err(DeclarationRefusal::NotFound));
        f.item -= 100;
        f.vault.set_agent_sees_all(f.agent, false).unwrap();
        assert_eq!(f.ask(development()), Err(DeclarationRefusal::NotFound));
    }

    #[test]
    fn the_same_values_set_on_the_computer_end_it_as_applied() {
        let mut f = fixture();
        let id = f.ask(development()).unwrap();
        assert_eq!(f.ask(development()).unwrap(), id, "the same call joins");
        assert_eq!(
            f.vault.refresh_declaration_request(id),
            Some(DeclarationRequestState::Open)
        );
        f.vault
            .save_declaration(f.item, &development(), None, None)
            .unwrap();
        assert_eq!(
            f.vault.refresh_declaration_request(id),
            Some(DeclarationRequestState::Applied)
        );
    }
}
