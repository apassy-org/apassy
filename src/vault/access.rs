//! The access model of ADR 0012 and ADR 0025 §3f: what an agent can see, and access
//! requests.
//!
//! Every connected agent gets a catalog of the items that its exceptions do not hide
//! (`exceptions.rs`): the name, the kind, the folder, and the plain fields of each item
//! that is not archived. The catalog never has a secret field, a hidden custom detail,
//! the setup key of a one-time password, or the notes, which often hold a pasted secret.
//! An agent that sees all items can also ask for process access to one. The owner
//! decides in the app.

use rusqlite::{OptionalExtension, TransactionBehavior};

use super::agents::{
    MAX_PROJECT_DIR_BYTES, checked_text, from_sql_time, now_unix, process_binding_in,
    require_active_agent, require_item, to_sql_time,
};
use super::history::{self, ItemEventKind};
use super::types::{VaultErrorKind, VaultResult, err, kind_from_str};
use super::{Vault, to_public_id, to_sql_id};
use crate::contracts::CredentialKind;

pub const MAX_REQUEST_REASON_BYTES: usize = 500;
/// An agent has at most this many open requests.
pub const MAX_OPEN_REQUESTS: usize = 20;
pub const MAX_CATALOG_ITEMS: usize = 1000;
const MAX_CATALOG_VALUE_CHARS: usize = 200;
/// Custom details of the desktop app are fields named `x_` and the label in hexadecimal.
const DETAIL_PREFIX: &str = "x_";

/// The label of a custom detail field: `x_` and the label in hexadecimal. `None` for
/// another field.
pub fn custom_detail_label(name: &str) -> Option<String> {
    let hex = name.strip_prefix(DETAIL_PREFIX)?;
    if hex.is_empty() || !hex.len().is_multiple_of(2) {
        return None;
    }
    let bytes: Option<Vec<u8>> = (0..hex.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(hex.get(index..index + 2)?, 16).ok())
        .collect();
    String::from_utf8(bytes?).ok()
}

/// The field name of a custom detail with `label`: `x_` and the UTF-8 bytes of the label
/// in lowercase hexadecimal, as the apps write it.
pub fn custom_detail_name(label: &str) -> String {
    let mut name = String::from(DETAIL_PREFIX);
    for byte in label.as_bytes() {
        name.push_str(&format!("{byte:02x}"));
    }
    name
}

/// Whether a stored field holds the setup key of a one-time password, hidden or (as an
/// older Apassy stored it) visible: it is a custom detail with the label of a one-time
/// password, or its value is an explicit `otpauth://totp` link. This is the rule of the
/// owner app. The agent catalog never gets such a value, even from a plain field.
pub(crate) fn is_setup_key_field(name: &str, value: &str) -> bool {
    custom_detail_label(name).is_some_and(|label| crate::otp::is_otp_label(&label))
        || crate::otp::is_totp_uri(value)
}

/// One item as an agent that sees all items gets it. It has no secret value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogEntry {
    pub item_id: u64,
    pub name: String,
    pub kind: CredentialKind,
    /// Plain fields and visible custom details: (name or label, value).
    pub details: Vec<(String, String)>,
    /// The item has a usable process field, so an agent can ask for process access.
    pub can_use_in_process: bool,
    /// The names of the folders from the root to the folder of the item: its first
    /// folder, by the time it was added (schema 35). Empty at the root, and for an item
    /// whose folders are unknown or deleted (schema 18).
    pub folder: Vec<String>,
    /// The paths of the other folders of the item, in the order of adding (schema 35,
    /// ADR 0047 §2). Empty for an item in one folder or none.
    pub more_folders: Vec<Vec<String>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestState {
    Open,
    Granted,
    Denied,
    AllowedOnce,
    Expired,
    Invalidated,
}

impl RequestState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Granted => "granted",
            Self::Denied => "denied",
            Self::AllowedOnce => "allowed_once",
            Self::Expired => "expired",
            Self::Invalidated => "invalidated",
        }
    }

    fn parse(text: &str) -> VaultResult<Self> {
        match text {
            "open" => Ok(Self::Open),
            "granted" => Ok(Self::Granted),
            "denied" => Ok(Self::Denied),
            "allowed_once" => Ok(Self::AllowedOnce),
            "expired" => Ok(Self::Expired),
            "invalidated" => Ok(Self::Invalidated),
            _ => Err(err(VaultErrorKind::Storage)),
        }
    }
}

/// A request of an agent for process access to one item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessRequest {
    pub id: u64,
    pub agent_id: u64,
    pub agent_name: String,
    pub item_id: u64,
    pub item_name: String,
    /// The words of the agent. The owner reads them as a claim.
    pub reason: String,
    /// The working directory that the agent named, or empty.
    pub cwd: String,
    pub created_at: u64,
    pub state: RequestState,
}

/// A denied access request for owner history. It deliberately carries no request
/// reason, working directory, scope hosts, receipt identity, or credential value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessDenial {
    pub id: u64,
    pub at: u64,
    pub agent_id: u64,
    pub agent_name: String,
    pub item_name: String,
    pub project: String,
    /// Only a stored scoped denial receipt establishes an explicit owner answer.
    /// Legacy state also includes automatic denials and has no reliable actor.
    pub owner_answered: bool,
    pub answered_on: String,
}

/// Printable text without control characters, cut at `max` bytes.
fn clean(text: &str, max: usize) -> String {
    let clean: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let clean = clean.trim();
    let mut end = clean.len().min(max);
    while !clean.is_char_boundary(end) {
        end -= 1;
    }
    clean[..end].to_owned()
}

impl Vault {
    /// The agent sees all items without values (ADR 0012).
    pub fn agent_sees_all(&self, agent_id: u64) -> VaultResult<bool> {
        let agent = to_sql_id(agent_id)?;
        let value: Option<i64> = self
            .conn_ref()?
            .query_row(
                "SELECT see_all FROM agent WHERE id = ?1 AND revoked_at IS NULL",
                [agent],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| err(VaultErrorKind::Storage))?;
        Ok(value == Some(1))
    }

    /// Let an active agent see all items without values, or only the items that it can
    /// use. The desktop app asks for the owner check before it turns this on.
    pub fn set_agent_sees_all(&mut self, agent_id: u64, on: bool) -> VaultResult<()> {
        let agent = to_sql_id(agent_id)?;
        let conn = self.conn_mut()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| err(VaultErrorKind::Storage))?;
        require_active_agent(&tx, agent)?;
        tx.execute(
            "UPDATE agent SET see_all = ?1 WHERE id = ?2",
            (i64::from(on), agent),
        )
        .map_err(|_| err(VaultErrorKind::Storage))?;
        // ADR 0025 §3f: "only these items" follows the setting. On removes the exception
        // and its list; off adds its marker, so the agent sees only its listed items.
        if on {
            super::exceptions::unrestrict_in(&tx, agent)?;
        } else {
            super::exceptions::restrict_in(&tx, agent)?;
        }
        if !on {
            // An agent that cannot see the items cannot keep asking for them.
            tx.execute(
                "UPDATE access_request SET state = 'denied', decided_at = ?1
                 WHERE agent_id = ?2 AND state = 'open'
                   AND id NOT IN (SELECT id FROM access_request_v1)",
                (to_sql_time(now_unix())?, agent),
            )
            .map_err(|_| err(VaultErrorKind::Storage))?;
        }
        tx.commit().map_err(|_| err(VaultErrorKind::Storage))?;
        // Scoped cards need an invalidation receipt through their arbiter,
        // rather than the legacy unsigned denial above. Accepted consent stays
        // immutable; its mutation-generation fence revokes any remaining use.
        if !on {
            self.expire_scoped_access_requests()?;
        }
        Ok(())
    }

    /// Each item that is not archived, by name, with its plain fields. No secret field,
    /// no hidden custom detail (it is a secret field), no passkey field, no setup key of
    /// a one-time password (a visible one too), and no notes.
    pub fn catalog(&self) -> VaultResult<Vec<CatalogEntry>> {
        let conn = self.conn_ref()?;
        let mut items = conn
            .prepare(
                "SELECT item.id, item.title, item.kind
                 FROM item
                 WHERE item.id NOT IN (SELECT item_id FROM item_archive)
                 ORDER BY item.title COLLATE NOCASE, item.id
                 LIMIT ?1",
            )
            .map_err(|_| err(VaultErrorKind::Storage))?;
        let limit = i64::try_from(MAX_CATALOG_ITEMS).map_err(|_| err(VaultErrorKind::Storage))?;
        let rows = items
            .query_map([limit], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })
            .map_err(|_| err(VaultErrorKind::Storage))?;
        let mut fields = conn
            .prepare(
                "SELECT name, value FROM item_field
                 WHERE item_id = ?1 AND secret = 0 AND substr(name, 1, 8) <> 'passkey_'
                 ORDER BY position",
            )
            .map_err(|_| err(VaultErrorKind::Storage))?;
        // The folders of every credential in one read of the tree.
        let index = self.folder_index()?;
        let mut catalog = Vec::new();
        for row in rows {
            let (id, name, kind) = row.map_err(|_| err(VaultErrorKind::Storage))?;
            let plain = fields
                .query_map([id], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                })
                .map_err(|_| err(VaultErrorKind::Storage))?;
            let mut details = Vec::new();
            for field in plain {
                let (field_name, value) = field.map_err(|_| err(VaultErrorKind::Storage))?;
                if value.trim().is_empty() || is_setup_key_field(&field_name, &value) {
                    continue;
                }
                let label = custom_detail_label(&field_name).unwrap_or(field_name);
                let value: String = value.chars().take(MAX_CATALOG_VALUE_CHARS).collect();
                details.push((label, value));
            }
            let item_id = to_public_id(id)?;
            let mut paths = index
                .folders(item_id)
                .iter()
                .map(|folder| index.path(folder));
            let folder = paths.next().unwrap_or_default();
            catalog.push(CatalogEntry {
                item_id,
                name,
                kind: kind_from_str(&kind)?,
                details,
                can_use_in_process: process_binding_in(conn, id)?.is_some(),
                folder,
                more_folders: paths.collect(),
            });
        }
        Ok(catalog)
    }

    /// The `host` field of an item (a database), in the form of
    /// [`super::answers::normal_host`]. Only a plain field counts. `None` when the item
    /// has none.
    pub fn item_host_field(&self, item_id: u64) -> VaultResult<Option<String>> {
        let item = to_sql_id(item_id)?;
        let value: Option<String> = self
            .conn_ref()?
            .query_row(
                "SELECT value FROM item_field WHERE item_id = ?1 AND name = 'host' AND secret = 0",
                [item],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| err(VaultErrorKind::Storage))?;
        Ok(value.and_then(|value| super::answers::normal_host(&value)))
    }

    /// The catalog that one agent sees (ADR 0025 §3f): [`Vault::catalog`] without the
    /// items of its `never` exceptions, and for an agent with "only these items", only
    /// its listed items. A revoked agent sees nothing.
    pub fn catalog_for_agent(&self, agent_id: u64) -> VaultResult<Vec<CatalogEntry>> {
        let view = self.agent_view(agent_id)?;
        Ok(self
            .catalog()?
            .into_iter()
            .filter(|entry| view.visible(entry.item_id))
            .collect())
    }

    /// An agent asks for process access to one item. Returns the request ID and
    /// whether the request is new. An open request for the same item is returned again.
    ///
    /// - `NotFound`: the agent does not see all items, or the item is archived or gone.
    /// - `InvalidInput`: the item has no usable process field, or the reason is empty.
    /// - `AlreadyExists`: the agent has process access to the item.
    /// - `Busy`: the agent has [`MAX_OPEN_REQUESTS`] open requests.
    pub fn request_access(
        &mut self,
        agent_id: u64,
        item_id: u64,
        reason: &str,
        cwd: &str,
    ) -> VaultResult<(u64, bool)> {
        let agent = to_sql_id(agent_id)?;
        let item = to_sql_id(item_id)?;
        let reason = clean(reason, MAX_REQUEST_REASON_BYTES);
        if reason.is_empty() {
            return Err(err(VaultErrorKind::InvalidInput));
        }
        let cwd = cwd.trim();
        let cwd = if cwd.is_empty() {
            String::new()
        } else {
            let cwd = checked_text(cwd, MAX_PROJECT_DIR_BYTES)?;
            if !cwd.starts_with('/') {
                return Err(err(VaultErrorKind::InvalidInput));
            }
            cwd.to_owned()
        };
        let at = to_sql_time(now_unix())?;
        let conn = self.conn_mut()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| err(VaultErrorKind::Storage))?;
        require_active_agent(&tx, agent)?;
        let sees_all: i64 = tx
            .query_row("SELECT see_all FROM agent WHERE id = ?1", [agent], |row| {
                row.get(0)
            })
            .map_err(|_| err(VaultErrorKind::Storage))?;
        require_item(&tx, item)?;
        let archived: Option<i64> = tx
            .query_row(
                "SELECT item_id FROM item_archive WHERE item_id = ?1",
                [item],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| err(VaultErrorKind::Storage))?;
        if sees_all != 1
            || archived.is_some()
            || !super::exceptions::view_in(&tx, agent)?.visible(item_id)
        {
            return Err(err(VaultErrorKind::NotFound));
        }
        if process_binding_in(&tx, item)?.is_none() {
            return Err(err(VaultErrorKind::InvalidInput));
        }
        let granted: Option<i64> = tx
            .query_row(
                "SELECT item_id FROM exec_grant WHERE agent_id = ?1 AND item_id = ?2",
                (agent, item),
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| err(VaultErrorKind::Storage))?;
        if granted.is_some() {
            return Err(err(VaultErrorKind::AlreadyExists));
        }
        let open: Option<i64> = tx
            .query_row(
                "SELECT id FROM access_request
                 WHERE agent_id = ?1 AND item_id = ?2 AND state = 'open'",
                (agent, item),
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| err(VaultErrorKind::Storage))?;
        if let Some(id) = open {
            return Ok((to_public_id(id)?, false));
        }
        let open_count: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM access_request WHERE agent_id = ?1 AND state = 'open'",
                [agent],
                |row| row.get(0),
            )
            .map_err(|_| err(VaultErrorKind::Storage))?;
        if usize::try_from(open_count).unwrap_or(usize::MAX) >= MAX_OPEN_REQUESTS {
            return Err(err(VaultErrorKind::Busy));
        }
        tx.execute(
            "INSERT INTO access_request (agent_id, item_id, reason, cwd, created_at, state)
             VALUES (?1, ?2, ?3, ?4, ?5, 'open')",
            (agent, item, reason.as_str(), cwd.as_str(), at),
        )
        .map_err(|_| err(VaultErrorKind::Storage))?;
        let id = to_public_id(tx.last_insert_rowid())?;
        let detail = history::agent_name(&tx, agent)?;
        history::record(&tx, item, ItemEventKind::AccessRequested, &detail)?;
        tx.commit().map_err(|_| err(VaultErrorKind::Storage))?;
        Ok((id, true))
    }

    /// Access requests, newest first. `open_only` leaves out decided ones.
    pub fn access_requests(
        &self,
        open_only: bool,
        limit: usize,
    ) -> VaultResult<Vec<AccessRequest>> {
        self.query_requests(None, open_only, limit)
    }

    /// One bounded page of durable access denials, including old unsigned requests.
    /// Cursor: `(decided_at, request_id)` of the previous page's last row. This reads
    /// existing terminal records; it never appends a second decision or activity.
    pub fn denied_access_requests(
        &self,
        before: Option<(u64, u64)>,
        limit: usize,
    ) -> VaultResult<Vec<AccessDenial>> {
        use crate::questions::access_request::{DeviceKind, Outcome, Receipt, ReceiptChoice};
        let (at, id) = before.map_or(Ok((None, None)), |(at, id)| {
            Ok::<_, super::VaultError>((Some(to_sql_time(at)?), Some(to_sql_id(id)?)))
        })?;
        let limit = i64::try_from(limit.min(super::BOUNCER_LOG_PAGE))
            .map_err(|_| err(VaultErrorKind::InvalidInput))?;
        let mut stmt = self
            .conn_ref()?
            .prepare(
                "SELECT r.id, r.decided_at, r.agent_id, a.name, i.title, v.receipt,
                    CASE WHEN json_valid(CAST(v.card AS TEXT))
                         THEN json_extract(CAST(v.card AS TEXT), '$.project.label') END
             FROM access_request r
             LEFT JOIN agent a ON a.id = r.agent_id
             LEFT JOIN item i ON i.id = r.item_id
             LEFT JOIN access_request_v1 v ON v.id = r.id
             WHERE r.state = 'denied' AND r.decided_at IS NOT NULL
               AND (?1 IS NULL OR r.decided_at < ?1 OR (r.decided_at = ?1 AND r.id < ?2))
             ORDER BY r.decided_at DESC, r.id DESC LIMIT ?3",
            )
            .map_err(|_| err(VaultErrorKind::Storage))?;
        let rows = stmt
            .query_map((at, id, limit), |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, Option<String>>(3)?,
                    row.get::<_, Option<String>>(4)?,
                    row.get::<_, Option<Vec<u8>>>(5)?,
                    row.get::<_, Option<String>>(6)?,
                ))
            })
            .map_err(|_| err(VaultErrorKind::Storage))?;
        rows.map(|row| {
            let (id, at, agent, name, item, receipt, project) =
                row.map_err(|_| err(VaultErrorKind::Storage))?;
            let receipt = receipt
                .as_deref()
                .and_then(|body| serde_json::from_slice::<Receipt>(body).ok())
                .filter(|receipt| {
                    receipt.outcome == Outcome::Denied
                        && receipt.kind == Some(ReceiptChoice::Deny)
                        && receipt.answered_by.is_some()
                        && receipt.device_kind.is_some()
                });
            let answered_on =
                receipt
                    .as_ref()
                    .map_or_else(String::new, |receipt| match receipt.device_kind {
                        Some(DeviceKind::Mac) => String::new(),
                        Some(DeviceKind::Iphone) => receipt
                            .device_name
                            .clone()
                            .unwrap_or_else(|| "iPhone".to_owned()),
                        Some(DeviceKind::Watch) => receipt
                            .device_name
                            .clone()
                            .unwrap_or_else(|| "Apple Watch".to_owned()),
                        None => String::new(),
                    });
            Ok(AccessDenial {
                id: to_public_id(id)?,
                at: from_sql_time(at)?,
                agent_id: to_public_id(agent)?,
                agent_name: name.unwrap_or_else(|| "An agent".to_owned()),
                item_name: item.unwrap_or_else(|| "A deleted credential".to_owned()),
                project: project.unwrap_or_default(),
                owner_answered: receipt.is_some(),
                answered_on,
            })
        })
        .collect()
    }

    /// The requests of one agent, newest first.
    pub fn agent_access_requests(
        &self,
        agent_id: u64,
        limit: usize,
    ) -> VaultResult<Vec<AccessRequest>> {
        self.query_requests(Some(to_sql_id(agent_id)?), false, limit)
    }

    fn query_requests(
        &self,
        agent: Option<i64>,
        open_only: bool,
        limit: usize,
    ) -> VaultResult<Vec<AccessRequest>> {
        let conn = self.conn_ref()?;
        let mut stmt = conn
            .prepare(
                "SELECT access_request.id, access_request.agent_id, agent.name,
                     access_request.item_id, item.title, access_request.reason,
                     access_request.cwd, access_request.created_at, access_request.state
                 FROM access_request
                 JOIN agent ON agent.id = access_request.agent_id
                 JOIN item ON item.id = access_request.item_id
                 WHERE (?1 IS NULL OR access_request.agent_id = ?1)
                     AND (?2 = 0 OR access_request.state = 'open')
                 ORDER BY access_request.id DESC
                 LIMIT ?3",
            )
            .map_err(|_| err(VaultErrorKind::Storage))?;
        let limit = i64::try_from(limit).map_err(|_| err(VaultErrorKind::InvalidInput))?;
        let rows = stmt
            .query_map((agent, i64::from(open_only), limit), |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, i64>(7)?,
                    row.get::<_, String>(8)?,
                ))
            })
            .map_err(|_| err(VaultErrorKind::Storage))?;
        let mut requests = Vec::new();
        for row in rows {
            let (id, agent_id, agent_name, item_id, item_name, reason, cwd, at, state) =
                row.map_err(|_| err(VaultErrorKind::Storage))?;
            requests.push(AccessRequest {
                id: to_public_id(id)?,
                agent_id: to_public_id(agent_id)?,
                agent_name,
                item_id: to_public_id(item_id)?,
                item_name,
                reason,
                cwd,
                created_at: from_sql_time(at)?,
                state: RequestState::parse(&state)?,
            });
        }
        Ok(requests)
    }

    /// Deny an open request. It only takes nothing away, so it needs no owner check.
    pub fn deny_access_request(&mut self, request_id: u64) -> VaultResult<()> {
        if self.scoped_access_request(request_id).is_ok() {
            return crate::broker::access_once::local_answer(
                self,
                request_id,
                crate::questions::access_request::Choice::Deny,
                None,
            )
            .map_err(|_| err(VaultErrorKind::Conflict));
        }
        let id = to_sql_id(request_id)?;
        let at = to_sql_time(now_unix())?;
        let conn = self.conn_mut()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| err(VaultErrorKind::Storage))?;
        let found: Option<(i64, i64)> = tx
            .query_row(
                "SELECT agent_id, item_id FROM access_request WHERE id = ?1 AND state = 'open'",
                [id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|_| err(VaultErrorKind::Storage))?;
        let Some((agent, item)) = found else {
            return Err(err(VaultErrorKind::NotFound));
        };
        tx.execute(
            "UPDATE access_request SET state = 'denied', decided_at = ?1 WHERE id = ?2",
            (at, id),
        )
        .map_err(|_| err(VaultErrorKind::Storage))?;
        let detail = history::agent_name(&tx, agent)?;
        history::record(&tx, item, ItemEventKind::AccessDenied, &detail)?;
        tx.commit().map_err(|_| err(VaultErrorKind::Storage))
    }

    /// The agent and the item of an open request.
    pub fn open_request_target(&self, request_id: u64) -> VaultResult<(u64, u64)> {
        let id = to_sql_id(request_id)?;
        let found: Option<(i64, i64)> = self
            .conn_ref()?
            .query_row(
                "SELECT agent_id, item_id FROM access_request WHERE id = ?1 AND state = 'open'",
                [id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|_| err(VaultErrorKind::Storage))?;
        let (agent, item) = found.ok_or_else(|| err(VaultErrorKind::NotFound))?;
        Ok((to_public_id(agent)?, to_public_id(item)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn custom_detail_labels_decode() {
        assert_eq!(
            custom_detail_label("x_526567696f6e").as_deref(),
            Some("Region")
        );
        assert_eq!(custom_detail_label("username"), None);
        assert_eq!(custom_detail_label("x_5"), None);
        assert_eq!(custom_detail_label("x_zz"), None);
    }

    #[test]
    fn setup_keys_by_label_or_link() {
        const OTP: &str = "x_4f5450"; // "OTP"
        const CODE: &str = "x_4f6e652d74696d6520636f6465"; // "One-time code"
        const REGION: &str = "x_526567696f6e"; // "Region"
        assert!(is_setup_key_field(OTP, "GEZDGNBVGY3TQOJQ"));
        assert!(is_setup_key_field(CODE, "GEZDGNBVGY3TQOJQ"));
        assert!(is_setup_key_field(REGION, " OTPAUTH://TOTP/x?secret=ABC"));
        assert!(is_setup_key_field("website", "otpauth://totp?secret=ABC"));
        assert!(!is_setup_key_field(REGION, "eu-west"));
        assert!(!is_setup_key_field(
            REGION,
            "https://example.test/otpauth-guide"
        ));
        assert!(!is_setup_key_field(REGION, "otpauth://hotp/x?secret=ABC"));
        // Only a custom detail has a label. A field named "otp" is an ordinary field.
        assert!(!is_setup_key_field("otp", "GEZDGNBVGY3TQOJQ"));
    }

    #[test]
    fn reasons_lose_control_characters_and_long_tails() {
        assert_eq!(clean("  a\nb\tc  ", 10), "a b c");
        assert_eq!(clean("ąąą", 3), "ą");
    }

    #[test]
    fn the_catalog_names_the_first_folder_and_the_others() {
        let dir = tempfile::TempDir::new().unwrap();
        let pass = "synthetic-catalog-folders";
        let mut vault = Vault::create(&dir.path().join("c.db"), pass).unwrap();
        vault.unlock(pass).unwrap();
        let item = vault
            .add(crate::vault::ItemDraft {
                title: "Mail".to_owned(),
                kind: CredentialKind::ApiKey,
                notes: String::new(),
                tags: Vec::new(),
                fields: vec![crate::vault::Field {
                    name: "token".to_owned(),
                    value: crate::vault::SecretValue::new("SYNTH-catalog".to_owned()),
                    secret: true,
                }],
            })
            .unwrap()
            .id;
        let work = vault.create_folder(None, "Work").unwrap().uuid;
        let acme = vault.create_folder(Some(&work), "Acme").unwrap().uuid;
        let home = vault.create_folder(None, "Home").unwrap().uuid;
        let entry = |vault: &Vault| vault.catalog().unwrap().remove(0);
        assert!(entry(&vault).folder.is_empty());
        assert!(entry(&vault).more_folders.is_empty());
        vault.add_item_to_folder(item, &acme).unwrap();
        assert_eq!(entry(&vault).folder, ["Work", "Acme"]);
        assert!(entry(&vault).more_folders.is_empty());
        vault.add_item_to_folder(item, &home).unwrap();
        let both = entry(&vault);
        assert_eq!(both.folder, ["Work", "Acme"]);
        assert_eq!(both.more_folders, [vec!["Home".to_owned()]]);
    }
}
