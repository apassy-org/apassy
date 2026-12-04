//! Answers of the owner, remembered for an item, a project, and a kind of action
//! (ADR 0025 §3, §3b, §3c). The table `owner_answer` is in schema 18 (`schema18.rs`).
//!
//! An answer covers every agent in the project; an exception of one agent
//! (`exceptions.rs`) is stronger. A `project` answer lets later uses of the item in the
//! project with the same kind of action start without a question. A `production`
//! answer is the only thing that lets a production item start without the owner
//! (ADR 0010, ADR 0025 §3b).
//!
//! Both writers are `pub(crate)`: only the broker calls them, after an owner answer to a
//! waiting question that passed an owner check (`OwnerAction::ApproveInProject`,
//! `OwnerAction::AllowProduction`). The bouncer, a remembered pattern, and the usage log
//! never write an answer. Removing an answer is stricter and needs no owner check.
//! A restore from a backup removes every answer (`forget_all`).
//!
//! Each answer keeps the destination hosts of the runs that the owner saw (`hosts`, a
//! JSON array): the hosts of the command and the known hosts of the item then. A later
//! run with a host outside them and outside the known hosts of the item asks the owner
//! again (`broker::run`). Password-only answers add hosts only to password authority.
//! Schema 23 records code and stored-value coverage separately. A code-bearing answer
//! replaces destination history; a password-only answer clears code authority.

use ring::digest;
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior};

use super::agents::{from_sql_time, now_unix, require_item, to_sql_time};
use super::types::{VaultErrorKind, VaultResult, err};
use super::{Vault, to_public_id, to_sql_id};
use crate::broker::action_kind::ActionKind;

/// The longest project key (a canonical path), in bytes.
pub const MAX_PROJECT_KEY_BYTES: usize = 4096;
/// The longest project label, in bytes.
pub const MAX_PROJECT_LABEL_BYTES: usize = 256;
/// The longest name of the device that answered, in bytes.
pub const MAX_ANSWERED_ON_BYTES: usize = 64;
/// An answer keeps at most this many destination hosts.
pub const MAX_ANSWER_HOSTS: usize = 64;
/// The longest host name, in bytes.
const MAX_HOST_BYTES: usize = 253;

/// A project as the vault stores it: the key of `broker::project::Project` and its label.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectRef {
    pub key: String,
    pub label: String,
}

/// What an answer covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnswerScope {
    /// A use of a non-production item.
    Project,
    /// A use of a production item (ADR 0025 §3b).
    Production,
}

impl AnswerScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Project => "project",
            Self::Production => "production",
        }
    }

    fn parse(text: &str) -> VaultResult<Self> {
        match text {
            "project" => Ok(Self::Project),
            "production" => Ok(Self::Production),
            _ => Err(err(VaultErrorKind::Storage)),
        }
    }
}

/// How long the owner authorizes future runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnswerDuration {
    UntilLock,
    For24Hours,
    Always,
}

/// When a remembered answer ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnswerExpiry {
    UntilLock,
    At(u64),
    Always,
}

pub(super) const DAY_SECONDS: u64 = 24 * 60 * 60;
const ANSWER_CLOCK_WRITE_INTERVAL_SECS: i64 = 60;

/// One remembered answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnerAnswer {
    pub id: u64,
    pub item_id: u64,
    pub project: ProjectRef,
    pub action: ActionKind,
    pub scope: AnswerScope,
    pub created_at: u64,
    pub expiry: AnswerExpiry,
    /// The device where the owner answered, for example "this Mac".
    pub answered_on: String,
    /// The destination hosts that the answer covers, lowercase, sorted.
    pub hosts: Vec<String>,
    pub includes_codes: bool,
    pub includes_values: bool,
}

/// A host in the form that answers store and compare: lowercase, without a port and a
/// trailing dot. `None` for a text that is no host name.
pub fn normal_host(host: &str) -> Option<String> {
    let host = host.trim().to_ascii_lowercase();
    let host = host.strip_prefix('[').map_or(host.as_str(), |rest| {
        rest.split(']').next().unwrap_or_default()
    });
    // A port goes, but an IPv6 address keeps its colons.
    let host = if host.matches(':').count() == 1 {
        host.split(':').next().unwrap_or_default()
    } else {
        host
    };
    let host = host.trim_end_matches('.');
    let valid = !host.is_empty()
        && host.len() <= MAX_HOST_BYTES
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '*'));
    valid.then(|| host.to_owned())
}

/// Each host of `hosts` in normal form, without doubles, sorted, at most
/// [`MAX_ANSWER_HOSTS`].
fn normal_hosts<'a>(hosts: impl IntoIterator<Item = &'a String>) -> Vec<String> {
    let mut out: Vec<String> = hosts.into_iter().filter_map(|h| normal_host(h)).collect();
    out.sort();
    out.dedup();
    out.truncate(MAX_ANSWER_HOSTS);
    out
}

/// Plain text without control characters, at most `max` bytes. `InvalidInput` when it
/// is empty.
fn checked(text: &str, max: usize) -> VaultResult<String> {
    let text = text.trim();
    if text.is_empty() || text.len() > max || text.chars().any(char::is_control) {
        return Err(err(VaultErrorKind::InvalidInput));
    }
    Ok(text.to_owned())
}

/// Remove every answer. A restore calls it: restored answers would give access without
/// the owner (ADR 0025, goal item V4).
pub(super) fn forget_all(tx: &rusqlite::Transaction<'_>) -> VaultResult<()> {
    tx.execute("DELETE FROM owner_answer", [])
        .map_err(|_| err(VaultErrorKind::Storage))?;
    Ok(())
}

// Commit the deletions and the new clock mark together. On rollback, only
// wall-clock answers lose authority. Until-lock answers use the vault epoch.
fn delete_inactive_timed_answers(tx: &Transaction<'_>, now: u64) -> VaultResult<()> {
    let now = to_sql_time(now)?;
    let high_water: i64 = tx
        .query_row(
            "SELECT high_water FROM answer_clock WHERE id = 1",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(|_| err(VaultErrorKind::Storage))?
        .unwrap_or(0);
    let clock_moved_back = now < high_water;
    tx.execute(
        "DELETE FROM owner_answer
         WHERE expires_at IS NOT NULL AND (?2 OR expires_at <= ?1 OR created_at > ?1)",
        (now, clock_moved_back),
    )
    .map_err(|_| err(VaultErrorKind::Storage))?;
    if clock_moved_back || now - high_water > ANSWER_CLOCK_WRITE_INTERVAL_SECS {
        tx.execute(
            "INSERT INTO answer_clock (id, high_water) VALUES (1, ?1)
             ON CONFLICT(id) DO UPDATE SET high_water = excluded.high_water",
            [now],
        )
        .map_err(|_| err(VaultErrorKind::Storage))?;
    }
    Ok(())
}

pub(super) fn delete_answers_on_unlock(conn: &mut Connection) -> VaultResult<()> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|_| err(VaultErrorKind::Storage))?;
    delete_inactive_timed_answers(&tx, now_unix())?;
    tx.execute("DELETE FROM owner_answer WHERE unlock_id IS NOT NULL", [])
        .map_err(|_| err(VaultErrorKind::Storage))?;
    tx.commit().map_err(|_| err(VaultErrorKind::Storage))
}

impl Vault {
    /// Remember a `project` answer for `item_id`, `project`, and `action`. The same
    /// answer again keeps its row and returns its ID. Only the broker calls it, after
    /// an owner check (`OwnerAction::ApproveInProject`). `NotFound`: no such item.
    pub(crate) fn remember_answer(
        &mut self,
        item_id: u64,
        project: &ProjectRef,
        action: ActionKind,
        answered_on: &str,
        hosts: &[String],
    ) -> VaultResult<u64> {
        self.store_answer(
            item_id,
            project,
            action,
            AnswerScope::Project,
            answered_on,
            hosts,
            false,
            true,
            AnswerDuration::Always,
        )
    }

    /// Allow production for `item_id`, `project`, and `action`. In the app only the
    /// broker calls it, after an owner check (`OwnerAction::AllowProduction`); the
    /// screenshot seed (examples/screenshots.rs) calls it for its synthetic vault.
    /// `NotFound`: no such item.
    pub fn allow_production(
        &mut self,
        item_id: u64,
        project: &ProjectRef,
        action: ActionKind,
        answered_on: &str,
        hosts: &[String],
    ) -> VaultResult<u64> {
        self.store_answer(
            item_id,
            project,
            action,
            AnswerScope::Production,
            answered_on,
            hosts,
            false,
            true,
            AnswerDuration::Always,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn store_answer(
        &mut self,
        item_id: u64,
        project: &ProjectRef,
        action: ActionKind,
        scope: AnswerScope,
        answered_on: &str,
        hosts: &[String],
        includes_codes: bool,
        includes_values: bool,
        duration: AnswerDuration,
    ) -> VaultResult<u64> {
        self.store_answer_at(
            item_id,
            project,
            action,
            scope,
            answered_on,
            hosts,
            includes_codes,
            includes_values,
            duration,
            now_unix(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn store_answer_at(
        &mut self,
        item_id: u64,
        project: &ProjectRef,
        action: ActionKind,
        scope: AnswerScope,
        answered_on: &str,
        hosts: &[String],
        includes_codes: bool,
        includes_values: bool,
        duration: AnswerDuration,
        now: u64,
    ) -> VaultResult<u64> {
        let item = to_sql_id(item_id)?;
        let key = checked(&project.key, MAX_PROJECT_KEY_BYTES)?;
        let label = checked(&project.label, MAX_PROJECT_LABEL_BYTES)?;
        let on = checked(answered_on, MAX_ANSWERED_ON_BYTES)?;
        let at = to_sql_time(now)?;
        let expires_at = match duration {
            AnswerDuration::For24Hours => Some(to_sql_time(
                now.checked_add(DAY_SECONDS)
                    .ok_or_else(|| err(VaultErrorKind::InvalidInput))?,
            )?),
            _ => None,
        };
        let unlock_id = (duration == AnswerDuration::UntilLock).then(|| self.answer_unlock_id());
        let unlock_id = unlock_id.as_ref().map(<[u8; 32]>::as_slice);
        let conn = self.conn_mut()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| err(VaultErrorKind::Storage))?;
        require_item(&tx, item)?;
        delete_inactive_timed_answers(&tx, now)?;
        // A new expiry must not extend authorization for hosts seen only in an older
        // answer. Only Always or the same unlock session can keep prior hosts.
        let same_term = expires_at.is_none();
        let known: Option<(String, bool)> = if same_term {
            tx.query_row(
                "SELECT hosts, includes_codes FROM owner_answer
                 WHERE item_id = ?1 AND project_key = ?2 AND action_kind = ?3 AND scope = ?4
                   AND expires_at IS NULL AND unlock_id IS ?5",
                (
                    item,
                    key.as_str(),
                    action.as_str(),
                    scope.as_str(),
                    unlock_id,
                ),
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|_| err(VaultErrorKind::Storage))?
        } else {
            None
        };
        // Changing code coverage replaces destinations.
        let mut all = match &known {
            Some((hosts, false)) if !includes_codes => parse_hosts(hosts)?,
            _ => Vec::new(),
        };
        all.extend(hosts.iter().cloned());
        let all =
            serde_json::to_string(&normal_hosts(&all)).map_err(|_| err(VaultErrorKind::Storage))?;
        tx.execute(
            "INSERT INTO owner_answer
                 (item_id, project_key, project_label, action_kind, scope, created_at, answered_on,
                  hosts, includes_codes, includes_values, expires_at, unlock_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
             ON CONFLICT(item_id, project_key, action_kind, scope)
             DO UPDATE SET project_label = excluded.project_label, hosts = excluded.hosts,
                 includes_codes = excluded.includes_codes, includes_values = excluded.includes_values,
                 expires_at = excluded.expires_at, unlock_id = excluded.unlock_id,
                 created_at = CASE WHEN ?13 THEN created_at ELSE excluded.created_at END,
                 answered_on = CASE WHEN ?13 THEN answered_on ELSE excluded.answered_on END",
            rusqlite::params![
                item,
                key.as_str(),
                label.as_str(),
                action.as_str(),
                scope.as_str(),
                at,
                on.as_str(),
                all,
                includes_codes,
                includes_values,
                expires_at,
                unlock_id,
                known.is_some(),
            ],
        )
        .map_err(|_| err(VaultErrorKind::Storage))?;
        let id: i64 = tx
            .query_row(
                "SELECT id FROM owner_answer
                 WHERE item_id = ?1 AND project_key = ?2 AND action_kind = ?3 AND scope = ?4",
                (item, key.as_str(), action.as_str(), scope.as_str()),
                |row| row.get(0),
            )
            .map_err(|_| err(VaultErrorKind::Storage))?;
        tx.commit().map_err(|_| err(VaultErrorKind::Storage))?;
        to_public_id(id)
    }

    /// The answer for exactly this item, project key, action, and scope. An answer
    /// for another kind of action does not count.
    pub fn answer_for(
        &self,
        item_id: u64,
        project_key: &str,
        action: ActionKind,
        scope: AnswerScope,
    ) -> VaultResult<Option<OwnerAnswer>> {
        self.answer_for_at(item_id, project_key, action, scope, now_unix())
    }

    /// Use the caller's clock for the same expiry check as the item screen.
    pub(crate) fn answer_for_at(
        &self,
        item_id: u64,
        project_key: &str,
        action: ActionKind,
        scope: AnswerScope,
        now: u64,
    ) -> VaultResult<Option<OwnerAnswer>> {
        let item = to_sql_id(item_id)?;
        let conn = self.answer_conn(now)?;
        let row = conn
            .query_row(
                &format!(
                    "{ANSWER_SELECT}
                 WHERE item_id = ?1 AND project_key = ?2 AND action_kind = ?3 AND scope = ?4"
                ),
                (item, project_key, action.as_str(), scope.as_str()),
                answer_row,
            )
            .optional()
            .map_err(|_| err(VaultErrorKind::Storage))?;
        match row {
            Some(row) => parse_active_answer(row, now, &self.answer_unlock_id()),
            None => Ok(None),
        }
    }

    /// Every active answer for one item, newest first. The item screen lists them.
    pub fn answers_for_item(&self, item_id: u64) -> VaultResult<Vec<OwnerAnswer>> {
        let item = to_sql_id(item_id)?;
        let now = now_unix();
        let conn = self.answer_conn(now)?;
        let mut stmt = conn
            .prepare(&format!(
                "{ANSWER_SELECT} WHERE item_id = ?1 ORDER BY id DESC"
            ))
            .map_err(|_| err(VaultErrorKind::Storage))?;
        let rows = stmt
            .query_map([item], answer_row)
            .map_err(|_| err(VaultErrorKind::Storage))?;
        let unlock_id = self.answer_unlock_id();
        let mut answers = Vec::new();
        for row in rows {
            if let Some(answer) = parse_active_answer(
                row.map_err(|_| err(VaultErrorKind::Storage))?,
                now,
                &unlock_id,
            )? {
                answers.push(answer);
            }
        }
        Ok(answers)
    }

    /// Commit cleanup before a lookup. The unlocked connection is writable.
    fn answer_conn(&self, now: u64) -> VaultResult<&Connection> {
        let conn = self.conn_ref()?;
        let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)
            .map_err(|_| err(VaultErrorKind::Storage))?;
        delete_inactive_timed_answers(&tx, now)?;
        tx.commit().map_err(|_| err(VaultErrorKind::Storage))?;
        Ok(conn)
    }

    /// Fingerprint the random vault epoch for an until-lock answer.
    fn answer_unlock_id(&self) -> [u8; 32] {
        let mut hash = digest::Context::new(&digest::SHA256);
        hash.update(b"Apassy owner answer unlock ID");
        hash.update(&self.epoch());
        let mut fingerprint = [0; 32];
        fingerprint.copy_from_slice(hash.finish().as_ref());
        fingerprint
    }

    /// Remove one answer. It takes authority away and needs no owner check (ADR 0025
    /// §3b). Returns false when there was none.
    pub fn remove_answer(&mut self, id: u64) -> VaultResult<bool> {
        let id = to_sql_id(id)?;
        let removed = self
            .conn_mut()?
            .execute("DELETE FROM owner_answer WHERE id = ?1", [id])
            .map_err(|_| err(VaultErrorKind::Storage))?;
        Ok(removed > 0)
    }
}

const ANSWER_SELECT: &str = "SELECT id, item_id, project_key, project_label, action_kind, scope,
    created_at, answered_on, hosts, includes_codes, includes_values, expires_at, unlock_id
    FROM owner_answer";

type AnswerRow = (
    i64,
    i64,
    String,
    String,
    String,
    String,
    i64,
    String,
    String,
    bool,
    bool,
    Option<i64>,
    Option<Vec<u8>>,
);

fn parse_hosts(text: &str) -> VaultResult<Vec<String>> {
    serde_json::from_str(text).map_err(|_| err(VaultErrorKind::Storage))
}

fn answer_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<AnswerRow> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
        row.get(7)?,
        row.get(8)?,
        row.get(9)?,
        row.get(10)?,
        row.get(11)?,
        row.get(12)?,
    ))
}

fn parse_active_answer(
    row: AnswerRow,
    now: u64,
    unlock_id: &[u8; 32],
) -> VaultResult<Option<OwnerAnswer>> {
    let (
        id,
        item,
        key,
        label,
        action,
        scope,
        at,
        on,
        hosts,
        includes_codes,
        includes_values,
        expires_at,
        stored_unlock_id,
    ) = row;
    let created_at = from_sql_time(at)?;
    let expiry = match (expires_at, stored_unlock_id.as_deref()) {
        (None, None) => AnswerExpiry::Always,
        (None, Some(stored)) => {
            if stored != unlock_id {
                return Ok(None);
            }
            AnswerExpiry::UntilLock
        }
        (Some(at), None) => {
            let at = from_sql_time(at)?;
            if !(created_at..at).contains(&now) {
                return Ok(None);
            }
            AnswerExpiry::At(at)
        }
        (Some(_), Some(_)) => return Err(err(VaultErrorKind::Storage)),
    };
    Ok(Some(OwnerAnswer {
        id: to_public_id(id)?,
        item_id: to_public_id(item)?,
        project: ProjectRef { key, label },
        action: ActionKind::parse(&action).ok_or_else(|| err(VaultErrorKind::Storage))?,
        scope: AnswerScope::parse(&scope)?,
        created_at,
        expiry,
        answered_on: on,
        hosts: parse_hosts(&hosts)?,
        includes_codes,
        includes_values,
    }))
}

/// Schema 23: old password answers never authorize a code.
pub(super) fn add_code_schema(tx: &rusqlite::Transaction<'_>) -> VaultResult<()> {
    tx.execute_batch("ALTER TABLE owner_answer ADD COLUMN includes_codes INTEGER NOT NULL DEFAULT 0 CHECK (includes_codes IN (0,1)); ALTER TABLE owner_answer ADD COLUMN includes_values INTEGER NOT NULL DEFAULT 1 CHECK (includes_values IN (0,1)); UPDATE vault_meta SET schema_version = 23 WHERE id = 1; PRAGMA user_version = 23;")
        .map_err(|_| err(VaultErrorKind::Storage))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contracts::CredentialKind;
    use crate::vault::{Field, ItemDraft, SecretValue};

    const PASS: &str = "synthetic-answers-pass";

    fn seeded(path: &std::path::Path) -> (Vault, u64, ProjectRef) {
        let mut vault = Vault::create(path, PASS).unwrap();
        vault.unlock(PASS).unwrap();
        let item = vault
            .add(ItemDraft {
                title: "Synthetic".to_owned(),
                kind: CredentialKind::ApiKey,
                notes: String::new(),
                tags: Vec::new(),
                fields: vec![Field {
                    name: "token".to_owned(),
                    value: SecretValue::new("SYNTH-answer".to_owned()),
                    secret: true,
                }],
            })
            .unwrap()
            .id;
        let project = ProjectRef {
            key: "/tmp/synthetic/.git".to_owned(),
            label: "synthetic".to_owned(),
        };
        (vault, item, project)
    }

    #[test]
    fn answers_are_exact_and_production_is_separate() {
        let dir = tempfile::tempdir().unwrap();
        let (mut vault, item, project) = seeded(&dir.path().join("answers.db"));
        let id = vault
            .remember_answer(
                item,
                &project,
                ActionKind::Read,
                concat!("this ", crate::computer!()),
                &[],
            )
            .unwrap();
        assert_eq!(
            vault
                .remember_answer(
                    item,
                    &project,
                    ActionKind::Read,
                    concat!("this ", crate::computer!()),
                    &[]
                )
                .unwrap(),
            id,
            "the same answer keeps its row"
        );
        let found = vault
            .answer_for(item, &project.key, ActionKind::Read, AnswerScope::Project)
            .unwrap()
            .unwrap();
        assert_eq!(found.project, project);
        for (action, scope) in [
            (ActionKind::Change, AnswerScope::Project),
            (ActionKind::Read, AnswerScope::Production),
        ] {
            assert!(
                vault
                    .answer_for(item, &project.key, action, scope)
                    .unwrap()
                    .is_none()
            );
        }
        let production = vault
            .allow_production(
                item,
                &project,
                ActionKind::Deploy,
                concat!("this ", crate::computer!()),
                &[],
            )
            .unwrap();
        assert_ne!(production, id);
        assert_eq!(vault.answers_for_item(item).unwrap().len(), 2);
        assert!(vault.remove_answer(production).unwrap());
        assert!(!vault.remove_answer(production).unwrap());
        assert_eq!(
            vault
                .remember_answer(
                    999,
                    &project,
                    ActionKind::Read,
                    concat!("this ", crate::computer!()),
                    &[]
                )
                .unwrap_err()
                .kind(),
            VaultErrorKind::NotFound
        );
        // The hosts of each answer add up, in normal form.
        let hosts = vec!["API.Example.test:443".to_owned(), "bad host".to_owned()];
        vault
            .remember_answer(
                item,
                &project,
                ActionKind::Read,
                concat!("this ", crate::computer!()),
                &hosts,
            )
            .unwrap();
        vault
            .remember_answer(
                item,
                &project,
                ActionKind::Read,
                concat!("this ", crate::computer!()),
                &["db.example.test".to_owned()],
            )
            .unwrap();
        let found = vault
            .answer_for(item, &project.key, ActionKind::Read, AnswerScope::Project)
            .unwrap()
            .unwrap();
        assert_eq!(found.hosts, vec!["api.example.test", "db.example.test"]);
        let empty = ProjectRef {
            key: String::new(),
            label: "x".to_owned(),
        };
        assert_eq!(
            vault
                .remember_answer(
                    item,
                    &empty,
                    ActionKind::Read,
                    concat!("this ", crate::computer!()),
                    &[]
                )
                .unwrap_err()
                .kind(),
            VaultErrorKind::InvalidInput
        );
    }

    #[test]
    fn answer_durations_survive_only_their_intended_lifetime() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("answers.db");
        let (mut vault, item, project) = seeded(&path);
        let now = now_unix();
        let cases = [
            (
                ActionKind::Read,
                AnswerDuration::UntilLock,
                AnswerExpiry::UntilLock,
            ),
            (
                ActionKind::Change,
                AnswerDuration::For24Hours,
                AnswerExpiry::At(now + DAY_SECONDS),
            ),
            (
                ActionKind::Deploy,
                AnswerDuration::Always,
                AnswerExpiry::Always,
            ),
        ];
        for (action, duration, expiry) in cases {
            vault
                .store_answer_at(
                    item,
                    &project,
                    action,
                    AnswerScope::Project,
                    "test",
                    &[],
                    false,
                    true,
                    duration,
                    now,
                )
                .unwrap();
            let found = vault
                .answer_for_at(item, &project.key, action, AnswerScope::Project, now)
                .unwrap()
                .unwrap();
            assert_eq!(found.expiry, expiry);
        }
        assert_eq!(vault.answers_for_item(item).unwrap().len(), 3);

        // A new Vault instance has a different epoch, even without an explicit lock.
        drop(vault);
        let mut vault = Vault::open(&path).unwrap();
        vault.unlock(PASS).unwrap();
        let count = |vault: &Vault| {
            vault
                .conn_ref()
                .unwrap()
                .query_row("SELECT COUNT(*) FROM owner_answer", [], |row| {
                    row.get::<_, i64>(0)
                })
                .unwrap()
        };
        assert_eq!(count(&vault), 2);
        let active = vault.answers_for_item(item).unwrap();
        assert_eq!(
            active.iter().map(|a| a.expiry).collect::<Vec<_>>(),
            [AnswerExpiry::Always, AnswerExpiry::At(now + DAY_SECONDS)]
        );
        let conn = vault.conn_ref().unwrap();
        conn.execute(
            "UPDATE owner_answer SET created_at = 1, expires_at = 2 WHERE action_kind = 'change'",
            [],
        )
        .unwrap();
        let active = vault.answers_for_item(item).unwrap();
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].expiry, AnswerExpiry::Always);
        assert_eq!(count(&vault), 1);
    }

    #[test]
    fn observed_inactive_answers_do_not_revive_after_clock_changes() {
        let dir = tempfile::tempdir().unwrap();
        let (mut vault, item, project) = seeded(&dir.path().join("answers.db"));
        let created_at = 3600;
        let action = ActionKind::Read;
        let scope = AnswerScope::Project;
        for inactive_at in [created_at + 25 * 3600, created_at - 1] {
            let id = vault
                .store_answer_at(
                    item,
                    &project,
                    action,
                    scope,
                    "test",
                    &[],
                    false,
                    true,
                    AnswerDuration::For24Hours,
                    created_at,
                )
                .unwrap();
            let find = |now| vault.answer_for_at(item, &project.key, action, scope, now);
            assert_eq!(find(created_at).unwrap().unwrap().id, id);
            assert!(find(inactive_at).unwrap().is_none());
            assert!(find(created_at + 3600).unwrap().is_none());
            assert!(!vault.remove_answer(id).unwrap());
        }
    }

    #[test]
    fn clock_rollback_removes_active_24_hour_answers() {
        let dir = tempfile::tempdir().unwrap();
        let (mut vault, item, project) = seeded(&dir.path().join("answers.db"));
        let created_at = 3600;
        let scope = AnswerScope::Project;
        for (action, duration) in [
            (ActionKind::Read, AnswerDuration::For24Hours),
            (ActionKind::Change, AnswerDuration::UntilLock),
            (ActionKind::Deploy, AnswerDuration::Always),
        ] {
            vault
                .store_answer_at(
                    item,
                    &project,
                    action,
                    scope,
                    "test",
                    &[],
                    false,
                    true,
                    duration,
                    created_at,
                )
                .unwrap();
        }
        let find = |action, now| vault.answer_for_at(item, &project.key, action, scope, now);
        let timed = find(ActionKind::Read, created_at + 23 * 3600)
            .unwrap()
            .unwrap();
        let rollback = created_at + 3600;
        assert!(find(ActionKind::Read, rollback).unwrap().is_none());
        assert!(find(ActionKind::Change, rollback).unwrap().is_some());
        assert!(find(ActionKind::Deploy, rollback).unwrap().is_some());
        assert!(!vault.remove_answer(timed.id).unwrap());
    }

    #[test]
    fn save_after_rollback_replaces_future_clock_mark() {
        let dir = tempfile::tempdir().unwrap();
        let (mut vault, item, project) = seeded(&dir.path().join("answers.db"));
        let corrected = 3600;
        let future = corrected + 365 * DAY_SECONDS;
        let action = ActionKind::Read;
        let scope = AnswerScope::Project;
        let save = |vault: &mut Vault, now| {
            vault
                .store_answer_at(
                    item,
                    &project,
                    action,
                    scope,
                    "test",
                    &[],
                    false,
                    true,
                    AnswerDuration::For24Hours,
                    now,
                )
                .unwrap()
        };
        save(&mut vault, future);
        let id = save(&mut vault, corrected);
        let answer = vault
            .answer_for_at(item, &project.key, action, scope, corrected + 3600)
            .unwrap()
            .unwrap();
        assert_eq!(answer.id, id);
        assert_eq!(answer.expiry, AnswerExpiry::At(corrected + DAY_SECONDS));
    }

    #[test]
    fn answer_reads_update_clock_mark_only_after_one_minute() {
        let dir = tempfile::tempdir().unwrap();
        let (vault, item, project) = seeded(&dir.path().join("answers.db"));
        let now = now_unix() + 120;
        let conn = vault.conn_ref().unwrap();
        let find = |at| {
            vault
                .answer_for_at(
                    item,
                    &project.key,
                    ActionKind::Read,
                    AnswerScope::Project,
                    at,
                )
                .unwrap()
        };
        assert!(find(now).is_none());
        let changes = conn.total_changes();
        assert!(find(now + 1).is_none());
        assert!(find(now + 60).is_none());
        assert_eq!(conn.total_changes(), changes);
        assert!(find(now + 61).is_none());
        assert_eq!(conn.total_changes(), changes + 1);
    }

    #[test]
    fn unlock_removes_timed_answers_outside_their_lifetime() {
        let dir = tempfile::tempdir().unwrap();
        let (mut vault, item, project) = seeded(&dir.path().join("answers.db"));
        let now = now_unix();
        let actions = [ActionKind::Read, ActionKind::Change];
        for action in actions {
            vault
                .store_answer_at(
                    item,
                    &project,
                    action,
                    AnswerScope::Project,
                    "test",
                    &[],
                    false,
                    true,
                    AnswerDuration::For24Hours,
                    now,
                )
                .unwrap();
        }
        for (action, at) in actions
            .into_iter()
            .zip([now - 2 * DAY_SECONDS, now + 2 * DAY_SECONDS])
        {
            vault
                .conn_ref()
                .unwrap()
                .execute(
                    "UPDATE owner_answer SET created_at = ?1, expires_at = ?2
                     WHERE action_kind = ?3",
                    (
                        to_sql_time(at).unwrap(),
                        to_sql_time(at + DAY_SECONDS).unwrap(),
                        action.as_str(),
                    ),
                )
                .unwrap();
        }
        vault.unlock(PASS).unwrap();
        let count: i64 = vault
            .conn_ref()
            .unwrap()
            .query_row("SELECT COUNT(*) FROM owner_answer", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 0);
    }

    #[test]
    fn schema36_answers_migrate_to_always() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("answers.db");
        let (mut vault, item, project) = seeded(&path);
        let id = vault
            .remember_answer(
                item,
                &project,
                ActionKind::Read,
                "iPhone",
                &["old.example.test".into()],
            )
            .unwrap();
        vault
            .conn_ref()
            .unwrap()
            .execute_batch(&super::super::schema37::downgrade_sql())
            .unwrap();
        drop(vault);

        let mut vault = Vault::open(&path).unwrap();
        vault.unlock(PASS).unwrap();
        let restored = vault
            .answer_for(item, &project.key, ActionKind::Read, AnswerScope::Project)
            .unwrap()
            .unwrap();
        assert_eq!(restored.id, id);
        assert_eq!(restored.expiry, AnswerExpiry::Always);
        assert_eq!(restored.hosts, ["old.example.test"]);
        assert_eq!(restored.answered_on, "iPhone");
        let error = vault
            .conn_ref()
            .unwrap()
            .execute(
                "UPDATE owner_answer SET expires_at = created_at + ?1 WHERE id = ?2",
                (
                    to_sql_time(DAY_SECONDS + 1).unwrap(),
                    to_sql_id(id).unwrap(),
                ),
            )
            .unwrap_err();
        assert_eq!(
            error.sqlite_error_code(),
            Some(rusqlite::ErrorCode::ConstraintViolation)
        );
    }

    #[test]
    fn sync_omits_answers_and_clock_mark_and_merge_keeps_both_local() {
        use crate::vault::merge::SyncScope;

        let dir = tempfile::tempdir().unwrap();
        let (mut local, item, project) = seeded(&dir.path().join("answers.db"));
        for (action, duration) in [
            (ActionKind::Read, AnswerDuration::UntilLock),
            (ActionKind::Change, AnswerDuration::For24Hours),
        ] {
            local
                .store_answer(
                    item,
                    &project,
                    action,
                    AnswerScope::Project,
                    "test",
                    &[],
                    false,
                    true,
                    duration,
                )
                .unwrap();
        }
        let before = local.answers_for_item(item).unwrap();
        let clock_mark = |vault: &Vault| {
            vault
                .conn_ref()
                .unwrap()
                .query_row("SELECT high_water FROM answer_clock", [], |row| {
                    row.get::<_, i64>(0)
                })
                .unwrap()
        };
        let before_mark = clock_mark(&local);
        let snapshot = dir.path().join("outgoing.db");
        local.write_sync_copy(&snapshot, "Local").unwrap();

        let exported = Connection::open_with_flags(&snapshot, super::super::OPEN_READONLY).unwrap();
        super::super::apply_key(&exported, PASS).unwrap();
        let exported_marks: i64 = exported
            .query_row("SELECT COUNT(*) FROM answer_clock", [], |row| row.get(0))
            .unwrap();
        assert_eq!(exported_marks, 0);
        drop(exported);

        let (mut remote, _) =
            Vault::adopt_sync_copy(&snapshot, &dir.path().join("remote.db"), PASS).unwrap();
        remote.unlock(PASS).unwrap();
        let remote_item = remote.search("").unwrap()[0].id;
        assert!(remote.answers_for_item(remote_item).unwrap().is_empty());

        // An Always answer on the other device cannot replace either local duration.
        remote
            .remember_answer(remote_item, &project, ActionKind::Change, "Remote", &[])
            .unwrap();
        let incoming = dir.path().join("incoming.db");
        remote.write_sync_copy(&incoming, "Remote").unwrap();
        local.merge_from(&incoming, &SyncScope::vault()).unwrap();
        assert_eq!(clock_mark(&local), before_mark);
        assert_eq!(local.answers_for_item(item).unwrap(), before);
    }

    #[test]
    fn changing_duration_cannot_extend_prior_hosts() {
        let dir = tempfile::tempdir().unwrap();
        let (mut vault, item, project) = seeded(&dir.path().join("answers.db"));
        let action = ActionKind::Read;
        let scope = AnswerScope::Project;
        for (offset, duration, host) in [
            (0, AnswerDuration::For24Hours, "first.example.test"),
            (30, AnswerDuration::For24Hours, "second.example.test"),
            (60, AnswerDuration::UntilLock, "third.example.test"),
            (90, AnswerDuration::Always, "fourth.example.test"),
        ] {
            let at = 100 + offset;
            vault
                .store_answer_at(
                    item,
                    &project,
                    action,
                    scope,
                    "test",
                    &[host.into()],
                    false,
                    true,
                    duration,
                    at,
                )
                .unwrap();
            let answer = vault
                .answer_for_at(item, &project.key, action, scope, at)
                .unwrap()
                .unwrap();
            assert_eq!(answer.hosts, [host]);
            assert_eq!(answer.created_at, at);
        }
    }
}

#[cfg(test)]
mod code_scope_tests {
    use super::*;
    use crate::contracts::CredentialKind;
    use crate::vault::{Field, ItemDraft, SecretValue};
    #[test]
    fn schema22_answer_migrates_without_code_authority_and_password_hosts_cannot_expand_it() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("synthetic.db");
        let pass = "synthetic-mfa-schema";
        let mut v = Vault::create(&file, pass).unwrap();
        v.unlock(pass).unwrap();
        let item = v
            .add(ItemDraft {
                title: "Synthetic".into(),
                kind: CredentialKind::ApiKey,
                notes: String::new(),
                tags: vec![],
                fields: vec![Field {
                    name: "token".into(),
                    value: SecretValue::new("synthetic-password".into()),
                    secret: true,
                }],
            })
            .unwrap()
            .id;
        let project = ProjectRef {
            key: "/synthetic/.git".into(),
            label: "Synthetic".into(),
        };
        v.remember_answer(
            item,
            &project,
            ActionKind::Change,
            "test",
            &["password.example".into()],
        )
        .unwrap();
        v.lock().unwrap();
        let conn = rusqlite::Connection::open(&file).unwrap();
        conn.pragma_update(None, "key", pass).unwrap();
        #[cfg(feature = "insecure-test-kdf")]
        crate::vault::test_kdf::match_vault_kdf(&conn).unwrap();
        conn.execute_batch(&crate::vault::schema27::downgrade_to_25_sql())
            .unwrap();
        conn.execute_batch("ALTER TABLE owner_answer DROP COLUMN includes_codes; ALTER TABLE owner_answer DROP COLUMN includes_values; UPDATE vault_meta SET schema_version=22; PRAGMA user_version=22;").unwrap();
        conn.close().unwrap();
        v.unlock(pass).unwrap();
        let answer = v
            .answer_for(item, &project.key, ActionKind::Change, AnswerScope::Project)
            .unwrap()
            .unwrap();
        assert!(!answer.includes_codes);
        v.store_answer(
            item,
            &project,
            ActionKind::Change,
            AnswerScope::Project,
            "test",
            &["code.example".into()],
            true,
            false,
            AnswerDuration::Always,
        )
        .unwrap();
        let answer = v
            .answer_for(item, &project.key, ActionKind::Change, AnswerScope::Project)
            .unwrap()
            .unwrap();
        assert!(answer.includes_codes);
        assert!(!answer.includes_values);
        assert_eq!(answer.hosts, vec!["code.example"]);
        v.remember_answer(
            item,
            &project,
            ActionKind::Change,
            "test",
            &["new-password.example".into()],
        )
        .unwrap();
        let answer = v
            .answer_for(item, &project.key, ActionKind::Change, AnswerScope::Project)
            .unwrap()
            .unwrap();
        assert!(!answer.includes_codes);
        assert_eq!(answer.hosts, vec!["new-password.example"]);
    }
}

#[path = "remember.rs"]
pub(crate) mod remember;
