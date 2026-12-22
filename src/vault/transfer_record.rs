//! One credential as a cross-vault transfer reads, compares, and writes it
//! ([`super::transfer`]).
//!
//! The record is the credential as sync defines it, without its folders and shares: the
//! item row, its tags and fields (the passkey fields too), the archive state, "Always
//! ask", the declaration with its sources, the variable, the connector, the short-lived
//! source, and the history of the credential itself. The variable and the short-lived row
//! come along because they make the delivery stricter: without them the vault would give
//! an agent the real value where the owner chose a placeholder or a lease.
//!
//! Every table that names an item is in one of the three lists below. A test compares
//! them with the schema, so a new table cannot be left behind without a decision.

use ring::hmac;
use rusqlite::{Connection, OptionalExtension, Transaction};

use super::history::{self, ItemEventKind};
use super::transfer::{Refusal, TransferError};
use super::types::{
    Field, ItemDraft, SecretValue, VaultError, VaultErrorKind, VaultResult, check_file_budget, err,
    kind_as_str, kind_from_str, validate_draft_with,
};
use super::{MAX_ITEM_EVENTS, add, insert_fields, insert_tags_and_fields, load_tags, passkey};
use crate::contracts::CredentialKind;

/// Tables whose rows a transfer writes for the copy.
#[cfg(test)]
pub(super) const COPIED_TABLES: [&str; 10] = [
    "item_tag",
    "item_field",
    "item_archive",
    "item_policy",
    "declaration",
    "declaration_source",
    "env_binding",
    "destination",
    "short_lived",
    "item_event",
];

/// Tables whose rows refuse a transfer: the credential is not the owner's own, or it
/// waits for a review.
#[cfg(test)]
pub(super) const REFUSED_TABLES: [&str; 3] = ["item_home", "member_key", "restore_review"];

/// Folder links: the copy gets only the chosen folder.
#[cfg(test)]
pub(super) const FOLDER_TABLE: &str = "item_folder";

/// Tables that never move: shares, and what agents may do or did with the credential. A
/// new copy must have no row in any of them.
pub(super) const LEFT_TABLES: [&str; 19] = [
    "item_share",
    "grant_rule",
    "exec_grant",
    "agent_exception",
    "owner_answer",
    "bouncer_scope",
    "access_request",
    "cloud_item",
    "run_log",
    "activity",
    "activity_item",
    "waiting_run",
    "item_use",
    "item_origin",
    "credential_request",
    "correction",
    "suggestion_outcome",
    "item_home",
    "member_key",
];

/// History events of the credential itself. A "moved" event names folders of the source
/// vault, and the local events (reveals, agent access, links) are about that vault.
const COPIED_EVENTS_SQL: &str = "SELECT at, kind, detail, uuid FROM item_event
     WHERE item_id = ?1 AND uuid IS NOT NULL AND kind IN ('created', 'tracked', 'edited',
         'archived', 'unarchived', 'declaration', 'variable', 'variable_removed', 'connector',
         'connector_removed')
     ORDER BY id";

fn storage<E>(_: E) -> VaultError {
    err(VaultErrorKind::Storage)
}

/// A keyed SHA-256 over length-prefixed parts. The key is the random nonce of one plan,
/// so a digest of secret values says nothing outside that plan.
pub(super) struct Seal(hmac::Context);

impl Seal {
    pub(super) fn new(nonce: &[u8; 32], domain: &str) -> Self {
        let key = hmac::Key::new(hmac::HMAC_SHA256, nonce);
        let mut seal = Self(hmac::Context::with_key(&key));
        seal.text(domain);
        seal
    }

    pub(super) fn bytes(&mut self, value: &[u8]) {
        let length = u64::try_from(value.len()).unwrap_or(u64::MAX);
        self.0.update(&length.to_be_bytes());
        self.0.update(value);
    }

    pub(super) fn text(&mut self, value: &str) {
        self.bytes(value.as_bytes());
    }

    pub(super) fn number(&mut self, value: i64) {
        self.bytes(&value.to_be_bytes());
    }

    /// The parts of a row that may be missing, with their count, so a missing row and an
    /// empty one differ.
    fn row<S: AsRef<str>>(&mut self, parts: Option<&[S]>) {
        let parts = parts.unwrap_or_default();
        self.number(i64::try_from(parts.len()).unwrap_or(i64::MAX));
        for part in parts {
            self.text(part.as_ref());
        }
    }

    pub(super) fn finish(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out.copy_from_slice(self.0.sign().as_ref());
        out
    }
}

/// The variable of a credential: its name (empty for the automatic one), the field, and
/// the hosts of a placeholder.
struct Variable {
    name: String,
    field: String,
    hosts: Option<String>,
}

struct ShortLivedRow {
    kind: String,
    settings: String,
    enabled: i64,
    created_at: i64,
    updated_at: i64,
}

struct EventRow {
    at: i64,
    kind: String,
    detail: String,
    uuid: String,
}

/// One credential in memory. The field values erase on drop. It has no `Debug`.
pub(super) struct Record {
    pub(super) id: i64,
    pub(super) uuid: String,
    pub(super) revision: i64,
    pub(super) draft: ItemDraft,
    passkey: Vec<Field>,
    archived_at: Option<i64>,
    pub(super) always_ask: bool,
    declaration: Option<[String; 6]>,
    sources: Option<[String; 4]>,
    variable: Option<Variable>,
    connector: Option<[String; 2]>,
    short_lived: Option<ShortLivedRow>,
    events: Vec<EventRow>,
}

impl Record {
    /// Read the credential `id`. A record that this build cannot write back as it is, is
    /// refused: a kind or a shape that it does not know, or a passkey that does not parse.
    pub(super) fn load(conn: &Connection, id: i64) -> Result<Self, TransferError> {
        let refused = |refusal| TransferError::Refused(vec![refusal]);
        let row: Option<(Option<String>, String, String, String, i64)> = conn
            .query_row(
                "SELECT uuid, title, kind, notes, revision FROM item WHERE id = ?1",
                [id],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .optional()
            .map_err(storage)?;
        let (uuid, title, kind, notes, revision) =
            row.ok_or_else(|| err(VaultErrorKind::NotFound))?;
        let uuid = uuid.ok_or_else(|| refused(Refusal::UnsupportedRecord))?;
        let kind = kind_from_str(&kind).map_err(|_| refused(Refusal::UnsupportedRecord))?;
        let passkey = passkey::stored_fields(conn, id)?;
        let has_passkey = !passkey.is_empty();
        if has_passkey && (kind != CredentialKind::Login || !passkey::is_valid_passkey(&passkey)) {
            return Err(refused(Refusal::UnreadablePasskey));
        }
        let draft = ItemDraft {
            title,
            kind,
            notes,
            tags: load_tags(conn, id)?,
            fields: load_fields(conn, id)?,
        };
        let draft = validate_draft_with(draft, &passkey, has_passkey)
            .map_err(|_| refused(Refusal::UnsupportedRecord))?;
        let archived_at = one(
            conn,
            "SELECT archived_at FROM item_archive WHERE item_id = ?1",
            id,
            |row| row.get(0),
        )?;
        let always_ask: Option<i64> = one(
            conn,
            "SELECT always_ask FROM item_policy WHERE item_id = ?1",
            id,
            |row| row.get(0),
        )?;
        let declaration = one(
            conn,
            "SELECT project, environment, risk, scope, reversibility, provider
             FROM declaration WHERE item_id = ?1",
            id,
            |row| {
                Ok([
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                ])
            },
        )?;
        let sources = one(
            conn,
            "SELECT environment, risk, scope, reversibility
             FROM declaration_source WHERE item_id = ?1",
            id,
            |row| Ok([row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?]),
        )?;
        let variable = one(
            conn,
            "SELECT env_name, field, placeholder_hosts FROM env_binding WHERE item_id = ?1",
            id,
            |row| {
                Ok(Variable {
                    name: row.get(0)?,
                    field: row.get(1)?,
                    hosts: row.get(2)?,
                })
            },
        )?;
        let connector = one(
            conn,
            "SELECT profile, base_url FROM destination WHERE item_id = ?1",
            id,
            |row| Ok([row.get(0)?, row.get(1)?]),
        )?;
        let short_lived = one(
            conn,
            "SELECT kind, settings, enabled, created_at, updated_at
             FROM short_lived WHERE item_id = ?1",
            id,
            |row| {
                Ok(ShortLivedRow {
                    kind: row.get(0)?,
                    settings: row.get(1)?,
                    enabled: row.get(2)?,
                    created_at: row.get(3)?,
                    updated_at: row.get(4)?,
                })
            },
        )?;
        Ok(Self {
            id,
            uuid,
            revision,
            draft,
            passkey,
            archived_at,
            always_ask: always_ask == Some(1),
            declaration,
            sources,
            variable,
            connector,
            short_lived,
            events: load_events(conn, id)?,
        })
    }

    pub(super) fn archived(&self) -> bool {
        self.archived_at.is_some()
    }

    pub(super) fn has_passkey(&self) -> bool {
        !self.passkey.is_empty()
    }

    /// The explicit variable name. `None`: no variable, or the automatic name.
    pub(super) fn variable_name(&self) -> Option<&str> {
        self.variable
            .as_ref()
            .map(|variable| variable.name.as_str())
            .filter(|name| !name.is_empty())
    }

    /// The relying party and the credential ID of the passkey, as stored.
    pub(super) fn passkey_id(&self) -> Option<(&str, &str)> {
        let value = |name: &str| {
            self.passkey
                .iter()
                .find(|field| field.name == name)
                .map(|field| field.value.expose())
        };
        Some((value("passkey_rp_id")?, value("passkey_credential_id")?))
    }

    /// Whether the files of the vault `conn` have room for a new copy of this credential.
    /// Always true for a credential that is no file. Only the budget gives `false`: an
    /// error of the storage stays an error.
    pub(super) fn fits_files(&self, conn: &Connection) -> VaultResult<bool> {
        match check_file_budget(conn, &self.draft, None) {
            Ok(()) => Ok(true),
            Err(error) if error.kind() == VaultErrorKind::InvalidInput => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// The keyed digest of everything that a transfer copies except the history. Two
    /// records with the same digest under one nonce hold the same credential.
    pub(super) fn digest(&self, nonce: &[u8; 32]) -> [u8; 32] {
        let mut seal = Seal::new(nonce, "apassy-transfer-record-v1");
        seal.text(&self.draft.title);
        seal.text(kind_as_str(self.draft.kind));
        seal.text(&self.draft.notes);
        seal.number(i64::try_from(self.draft.tags.len()).unwrap_or(i64::MAX));
        for tag in &self.draft.tags {
            seal.text(tag);
        }
        for fields in [&self.draft.fields, &self.passkey] {
            seal.number(i64::try_from(fields.len()).unwrap_or(i64::MAX));
            for field in fields {
                seal.text(&field.name);
                seal.text(field.value.expose());
                seal.number(i64::from(field.secret));
            }
        }
        seal.number(self.archived_at.unwrap_or(-1));
        seal.number(i64::from(self.always_ask));
        seal.row(self.declaration.as_ref().map(|row| &row[..]));
        seal.row(self.sources.as_ref().map(|row| &row[..]));
        seal.row(self.connector.as_ref().map(|row| &row[..]));
        seal.number(i64::from(self.variable.is_some()));
        if let Some(Variable { name, field, hosts }) = &self.variable {
            seal.text(name);
            seal.text(field);
            // The real value and a placeholder without hosts are not the same delivery.
            seal.number(i64::from(hosts.is_some()));
            seal.text(hosts.as_deref().unwrap_or_default());
        }
        seal.number(i64::from(self.short_lived.is_some()));
        if let Some(row) = &self.short_lived {
            seal.text(&row.kind);
            seal.text(&row.settings);
            seal.number(row.enabled);
            seal.number(row.created_at);
            seal.number(row.updated_at);
        }
        seal.finish()
    }

    /// Write the record as the new credential `uuid`, in `place` or at the top level, and
    /// return its row ID. The caller checked the UUID, the variable name, and the folder
    /// in the same transaction. Nothing that an agent may do or did comes along. A file
    /// that does not fit the budget of this vault is `InvalidInput`, before any change. The
    /// caller refuses it earlier ([`Self::fits_files`]); this check is the backstop.
    pub(super) fn write(
        &self,
        tx: &Transaction<'_>,
        uuid: &str,
        place: Option<&add::Place>,
    ) -> VaultResult<i64> {
        check_file_budget(tx, &self.draft, None)?;
        tx.execute(
            "INSERT INTO item (uuid, title, kind, notes, revision, updated_at, updated_by)
             VALUES (?1, ?2, ?3, ?4, 1, ?5,
                 COALESCE((SELECT device_id FROM sync_device WHERE id = 1), ''))",
            (
                uuid,
                &self.draft.title,
                kind_as_str(self.draft.kind),
                &self.draft.notes,
                now_ms(),
            ),
        )
        .map_err(storage)?;
        let id = tx.last_insert_rowid();
        insert_tags_and_fields(tx, id, &self.draft)?;
        insert_fields(tx, id, self.draft.fields.len(), &self.passkey)?;
        self.write_settings(tx, id)?;
        for event in &self.events {
            tx.execute(
                "INSERT INTO item_event (item_id, at, kind, detail, uuid)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                (
                    id,
                    event.at,
                    &event.kind,
                    &event.detail,
                    super::transfer::derived_uuid(&["event", uuid, &event.uuid]),
                ),
            )
            .map_err(storage)?;
        }
        match place {
            Some(place) => add::place_item(tx, id, place)?,
            None => history::record(tx, id, ItemEventKind::Moved, "")?,
        }
        // Row IDs are never used twice, so no table can hold a rule for this one. A file
        // where one does would give an agent access that the preview did not name.
        for table in LEFT_TABLES {
            let found: bool = tx
                .query_row(
                    &format!("SELECT EXISTS(SELECT 1 FROM {table} WHERE item_id = ?1)"),
                    [id],
                    |row| row.get(0),
                )
                .map_err(storage)?;
            if found {
                return Err(err(VaultErrorKind::Storage));
            }
        }
        Ok(id)
    }

    fn write_settings(&self, tx: &Transaction<'_>, id: i64) -> VaultResult<()> {
        if let Some(at) = self.archived_at {
            tx.execute(
                "INSERT INTO item_archive (item_id, archived_at) VALUES (?1, ?2)",
                (id, at),
            )
            .map_err(storage)?;
        }
        if self.always_ask {
            tx.execute(
                "INSERT INTO item_policy (item_id, always_ask) VALUES (?1, 1)",
                [id],
            )
            .map_err(storage)?;
        }
        if let Some([project, environment, risk, scope, reversibility, provider]) =
            &self.declaration
        {
            tx.execute(
                "INSERT INTO declaration (item_id, project, environment, risk, scope,
                     reversibility, provider) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                (
                    id,
                    project,
                    environment,
                    risk,
                    scope,
                    reversibility,
                    provider,
                ),
            )
            .map_err(storage)?;
        }
        if let Some([environment, risk, scope, reversibility]) = &self.sources {
            tx.execute(
                "INSERT INTO declaration_source
                     (item_id, environment, risk, scope, reversibility)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                (id, environment, risk, scope, reversibility),
            )
            .map_err(storage)?;
        }
        if let Some(Variable { name, field, hosts }) = &self.variable {
            tx.execute(
                "INSERT INTO env_binding (item_id, env_name, field, placeholder_hosts)
                 VALUES (?1, ?2, ?3, ?4)",
                (id, name, field, hosts),
            )
            .map_err(storage)?;
        }
        if let Some([profile, base_url]) = &self.connector {
            tx.execute(
                "INSERT INTO destination (item_id, profile, base_url) VALUES (?1, ?2, ?3)",
                (id, profile, base_url),
            )
            .map_err(storage)?;
        }
        if let Some(row) = &self.short_lived {
            tx.execute(
                "INSERT INTO short_lived
                     (item_id, kind, settings, enabled, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                (
                    id,
                    &row.kind,
                    &row.settings,
                    row.enabled,
                    row.created_at,
                    row.updated_at,
                ),
            )
            .map_err(storage)?;
        }
        Ok(())
    }
}

/// The one row of `sql` for the item `id`, if there is one.
fn one<T>(
    conn: &Connection,
    sql: &str,
    id: i64,
    read: impl FnOnce(&rusqlite::Row<'_>) -> rusqlite::Result<T>,
) -> VaultResult<Option<T>> {
    conn.query_row(sql, [id], read).optional().map_err(storage)
}

/// The fields without those of the passkey, in their order.
fn load_fields(conn: &Connection, id: i64) -> VaultResult<Vec<Field>> {
    let mut stmt = conn
        .prepare(
            "SELECT name, value, secret FROM item_field
             WHERE item_id = ?1 AND substr(name, 1, 8) <> 'passkey_' ORDER BY position, rowid",
        )
        .map_err(storage)?;
    stmt.query_map([id], |row| {
        Ok(Field {
            name: row.get(0)?,
            value: SecretValue::new(row.get(1)?),
            secret: row.get::<_, i64>(2)? != 0,
        })
    })
    .map_err(storage)?
    .collect::<Result<_, _>>()
    .map_err(storage)
}

/// The history that comes along: the first event, which dates the credential, and the
/// newest ones, with room for the "moved" event of the transfer. The details of the first
/// events can name an agent and a project of the source vault, so they go.
fn load_events(conn: &Connection, id: i64) -> VaultResult<Vec<EventRow>> {
    let mut stmt = conn.prepare(COPIED_EVENTS_SQL).map_err(storage)?;
    let mut events: Vec<EventRow> = stmt
        .query_map([id], |row| {
            let kind: String = row.get(1)?;
            let detail = if matches!(kind.as_str(), "created" | "tracked") {
                String::new()
            } else {
                row.get(2)?
            };
            Ok(EventRow {
                at: row.get(0)?,
                kind,
                detail,
                uuid: row.get(3)?,
            })
        })
        .map_err(storage)?
        .collect::<Result<_, _>>()
        .map_err(storage)?;
    let extra = events.len().saturating_sub(MAX_ITEM_EVENTS - 1);
    if extra > 0 {
        events.drain(1..=extra);
    }
    Ok(events)
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_millis()).unwrap_or(i64::MAX)
        })
}
