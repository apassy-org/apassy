//! Experimental passphrase SQLCipher vault.
//!
//! This backend is a trusted-process internal. It is not an agent endpoint,
//! a real-secret product, or a complete P2 acceptance claim. Desktop remains
//! a synthetic demo.
//!
//! Paths are normalized to absolute canonical form before SQL open. The build
//! turns off URI file names (`-USQLITE_USE_URI` in `.cargo/config.toml`), and the
//! vault opens without `SQLITE_OPEN_URI`, so a `file:` name is an ordinary file
//! name. Each open checks the build options. The lifetime lock is an adjacent
//! `<canonical-db-path>.lock` sidecar. That lock is advisory only and does
//! not protect against hostile parent-directory replacement or same-user
//! arbitrary SQLite clients.

mod access;
pub(crate) mod access_answer_guard;
pub mod access_once;
mod add;
pub mod agent_items;
mod agents;
pub mod answers;
mod bouncer_host;
pub mod bouncer_scopes;
mod candidate;
mod cloud;
mod companion;
mod connect;
pub mod declaration_request;
mod dedup;
pub mod detect;
pub mod exceptions;
mod folders;
mod history;
mod learning;
mod library;
mod merge;
pub mod mfa;
pub mod overview;
pub mod passkey;
mod policy;
pub mod program_approvals;
pub mod providers;
mod public_link;
pub mod questions;
mod relay_device;
pub mod request_fields;
mod requests;
mod run_bindings;
mod schema18;
mod schema19;
mod schema20;
mod schema24;
mod schema25;
mod schema26;
mod schema27;
mod schema28;
mod schema29;
mod schema32;
mod schema34;
mod schema35;
mod schema36;
mod schema37;
mod schema38;
mod schema39;
mod short_lived;
pub mod stats;
pub use connect::PendingConnect;
mod suggestions;
mod sync;
#[cfg(feature = "insecure-test-kdf")]
pub mod test_kdf;
pub mod transfer;
mod transfer_record;
#[cfg(test)]
mod transfer_tests;
mod trusted_device;
mod types;
pub mod usage;
mod vault_secret;
mod waiting;

use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use rusqlite::config::DbConfig;
use rusqlite::types::ValueRef;
use rusqlite::{Connection, ErrorCode, OpenFlags, OptionalExtension, TransactionBehavior};
use zeroize::Zeroizing;

use crate::contracts::CredentialKind;

pub(crate) use access::is_setup_key_field;
pub use access::{
    AccessRequest, CatalogEntry, MAX_CATALOG_ITEMS, MAX_OPEN_REQUESTS, MAX_REQUEST_REASON_BYTES,
    RequestState, custom_detail_label, custom_detail_name,
};
pub use add::{ItemOrigin, OriginTool};
pub use agents::{
    AGENT_TOKEN_PREFIX, ActivityDecision, ActivityRecord, AgentSummary, AgentToken,
    DEFAULT_TOKEN_LIFETIME_DAYS, Declaration, Destination, EnvBinding, EnvDelivery, Environment,
    ExecGrant, ExecMode, ExecRule, GrantPlace, GrantSummary, MAX_ACTIVITY_ROWS, MAX_GRANT_ITEMS,
    MAX_PLACEHOLDER_HOSTS, MAX_TOKEN_LIFETIME_DAYS, NewActivity, Reversibility, RiskLevel, Scope,
    checked_env_name, format_utc, parse_placeholder_host,
};
pub use bouncer_host::{
    BRAIN_IMAGE, BouncerHost, BouncerHostChange, BouncerHostKind, BouncerHostRole,
    GENERATED_BEARER_BYTES, HOSTING_CONSENT_VERSION, MAX_BEARER_BYTES, MAX_HOST_URL_BYTES,
    MIN_BEARER_BYTES, docker_run_lines, generate_bearer, normalize_url, valid_bearer,
    valid_host_url,
};
pub use candidate::{
    ActivationAction, CandidateOrigin, CandidateRecord, CandidateState, MAX_ACTIVATIONS,
    MAX_CANDIDATES, MAX_MODEL_VERSION, MAX_SHADOW_ROWS, ModelActivation, NewCandidate, OwnerLabel,
    RealOutcome, ShadowAnswer, ShadowEntry, ShadowSummary, THIS_MAC_HOST, model_label,
    valid_model_version,
};
pub use cloud::{
    CLOUD_PORT_MAX, CLOUD_PORT_MIN, CLOUD_TOKEN_DAYS, CloudAgent, CloudNodeSetting, CloudRun,
    ConnectedWith, DEFAULT_CLOUD_TOKEN_DAYS, MAX_CLIENT_ID_BYTES, MAX_CLOUD_AGENT_ITEMS,
    NewCloudRun, TAILNET_PORT_MIN,
};
pub use companion::{
    AddDeviceError, CompanionCertificate, CompanionDevice, CompanionDeviceKeys, CompanionSetting,
    DEFAULT_COMPANION_PORT, MAX_COMPANION_DEVICES, MIN_COMPANION_PORT,
};
pub use dedup::{
    DuplicateGroup, DuplicateMember, MERGED_INTO_DETAIL, MERGED_PREFIX, MergeOutcome, MergeRefusal,
    merged_count,
};
pub use folders::{
    Folder, FolderChange, FolderIndex, ItemFolderMove, MAX_FOLDER_DEPTH, MAX_FOLDER_NAME_BYTES,
};
pub use history::{
    EditChange, FILL_DETAIL_PREFIX, ItemEvent, ItemEventKind, ItemTimes, MAX_ITEM_EVENTS,
};
pub use learning::{
    BouncerCounts, CALIBRATION_CEILING, CALIBRATION_FLOOR, CalibrationRecord, CandidateAgreement,
    DayRate, DecidedBy, DecisionEntry, DecisionMeta, DecisionRecord, DecisionWhy, LoggedDecision,
    MAX_BLOCKED_PATTERNS, MAX_DECISION_ROWS, MAX_KEPT_DENIALS, MAX_PATTERNS,
    PATTERN_APPROVALS_NEEDED, PATTERN_IDLE_DAYS, PatternKey, PatternRecord, PatternState,
    RequestKind, RequestSource,
};
pub use merge::{
    ConflictCopy, LOCAL_TABLES, MergeReport, SYNCED_EVENT_KINDS, SYNCED_TABLES, SyncScope,
    TOMBSTONE_DAYS,
};
pub use passkey::{
    LargeBlobOp, LargeBlobResult, PasskeyAssertion, PasskeyAssertionExtensions, PasskeyCreate,
    PasskeyCreated, PasskeyError, PasskeyExport, PasskeyImport, PasskeyInfo, PasskeyLargeBlob,
    PasskeyPrfInput, PasskeyPrfOutput, PasskeyPrfSecrets, PasskeyTarget,
};
pub use policy::{DeclarationSource, DeclarationSources};
#[cfg(test)]
pub(crate) use public_link::public_link_for_test;
pub use public_link::{LinkRoot, MAX_LINK_ADDRESSES, MAX_LINK_NAME_BYTES, PublicLink};
pub(crate) use public_link::{NewPublicLink, valid_link_origin};
pub use questions::{QUESTION_KEY_NAME, QuestionKey, question_key_id};
pub use relay_device::RelayDevice;
pub(crate) use requests::AllowedDevice;
pub use requests::MAX_REQUESTS_RECORD_BYTES;
pub use run_bindings::{
    AWS_KEY_ID_VARIABLE, AWS_SECRET_VARIABLE, GOOGLE_KEY_VARIABLE, LEASES_IN_RUNS, RunBindingError,
    static_variable, static_variable_names,
};
pub use schema18::ONLY_MARKER_ITEM;
pub use schema39::DeviceSecret;
pub use short_lived::{
    AwsStsSettings, FieldSwap, GithubAppSettings, GithubPermission, GithubPermissions,
    GoogleSettings, KeyManagerKind, KindField, MAX_SETTINGS_BYTES, MemberKey, NewMemberKey,
    OauthClientAuth, OauthSettings, ShortLived, ShortLivedChangeError, ShortLivedKind,
    ShortLivedSettings, ShortLivedSource, check_draft_fields, check_kind_fields, field_value_ok,
    field_value_problem, is_aws_access_key_id, is_aws_region, is_aws_role_arn,
    is_aws_secret_access_key, is_aws_service, is_https_url, is_private_key_pem,
    is_service_account_email, is_service_account_key,
};
pub use stats::{
    ASKS_OFTEN_MIN_RUNS, ASKS_OFTEN_RATE, AgentDay, AgentStats, BOUNCER_LOG_PAGE, BouncerStats,
    DayCount, LocalStats, LogRow, STATS_DAYS, STATS_WINDOW_SECS,
};
pub use suggestions::{DeclarationField, SuggestedDeclaration, SuggestionOutcome, SuggestionStats};
pub use sync::{AdoptedCopy, CopyPassphraseError, MAX_DEVICE_NAME_BYTES, SyncCopy, SyncIdentity};
pub(crate) use sync::{copy_hashing, hash_open_file, sync_dir, to_hex};
pub use trusted_device::{
    ItemHome, MAX_TRUSTED_DEVICE_NAME_BYTES, MembershipPurpose, REQUESTS_ASK_TEAM, RelayMembership,
    TrustedDevice, TrustedDeviceKind,
};
pub(crate) use types::is_passkey_field;
pub use types::{
    Field, FieldSummary, ItemDetails, ItemDraft, ItemSummary, MAX_PASSPHRASE_BYTES,
    MIN_PASSPHRASE_BYTES, PASSKEY_FIELD_PREFIX, SCHEMA_VERSION, SecretValue, VaultError,
    VaultErrorKind, VaultResult,
};
use types::{
    MAX_SEARCH_RESULTS, err, kind_as_str, kind_from_str, validate_create_passphrase,
    validate_draft, validate_draft_with, validate_unlock_passphrase,
};
pub use waiting::{ENDED_BY_RESTART, WaitTicket};

const SQLCIPHER4_KDF_ITER: i64 = 256_000;
const SQLCIPHER4_PAGE_SIZE: i64 = 4096;
const SQLCIPHER4_HMAC: &str = "HMAC_SHA512";
const SQLCIPHER4_KDF: &str = "PBKDF2_HMAC_SHA512";
// The Watch builds bundled SQLCipher without vendored OpenSSL (ADR 0039).
const SQLCIPHER_PROVIDER: &str = if cfg!(all(target_vendor = "apple", not(feature = "openssl"))) {
    "commoncrypto"
} else {
    "openssl"
};

const OPEN_EXISTING: OpenFlags =
    OpenFlags::SQLITE_OPEN_READ_WRITE.union(OpenFlags::SQLITE_OPEN_NO_MUTEX);

const OPEN_READONLY: OpenFlags =
    OpenFlags::SQLITE_OPEN_READ_ONLY.union(OpenFlags::SQLITE_OPEN_NO_MUTEX);

const SCHEMA_SQL: &str = "
CREATE TABLE vault_meta (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    schema_version INTEGER NOT NULL
);
CREATE TABLE item (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    kind TEXT NOT NULL,
    notes TEXT NOT NULL,
    revision INTEGER NOT NULL CHECK (revision >= 1)
);
CREATE TABLE item_tag (
    item_id INTEGER NOT NULL,
    position INTEGER NOT NULL,
    tag TEXT NOT NULL
);
CREATE TABLE item_field (
    item_id INTEGER NOT NULL,
    position INTEGER NOT NULL,
    name TEXT NOT NULL,
    value TEXT NOT NULL,
    secret INTEGER NOT NULL CHECK (secret IN (0, 1))
);
CREATE INDEX item_tag_item_id ON item_tag(item_id);
CREATE INDEX item_field_item_id ON item_field(item_id);
INSERT INTO vault_meta (id, schema_version) VALUES (1, 1);
PRAGMA user_version = 1;
";

/// Older schema versions are migrated to the current version at unlock.
const LEGACY_SCHEMA_VERSION: i64 = 1;
const AGENT_SCHEMA_VERSION: i64 = 2;
const PROCESS_SCHEMA_VERSION: i64 = 3;
const RULE_SCHEMA_VERSION: i64 = 4;
const DECLARATION_SCHEMA_VERSION: i64 = 5;
const TOKEN_SCHEMA_VERSION: i64 = 6;
const LEARNING_SCHEMA_VERSION: i64 = 7;
const SUGGESTION_SCHEMA_VERSION: i64 = 8;
const CANDIDATE_SCHEMA_VERSION: i64 = 9;
const HISTORY_SCHEMA_VERSION: i64 = 10;
const PLACEHOLDER_SCHEMA_VERSION: i64 = 11;
const ACCESS_SCHEMA_VERSION: i64 = 12;
const SYNC_META_SCHEMA_VERSION: i64 = 13;
const RECORD_SYNC_SCHEMA_VERSION: i64 = 14;
const COMPANION_SCHEMA_VERSION: i64 = 15;
const RELAY_DEVICE_SCHEMA_VERSION: i64 = 16;
const PASSKEY_SCHEMA_VERSION: i64 = 17;
const FOLDER_SCHEMA_VERSION: i64 = 18;
const TRUSTED_DEVICE_SCHEMA_VERSION: i64 = 19;

/// Encrypted local vault. Connection state is private. Debug is redacted.
pub struct Vault {
    path: PathBuf,
    /// Advisory exclusive lock on the persistent `<db>.lock` sidecar.
    /// Held for the vault lifetime, including locked state. Never used for
    /// I/O after acquire; drop releases the lock. This is not a security
    /// boundary.
    _lock_file: File,
    conn: Option<Connection>,
    epoch: [u8; 32],
    /// Identity of the current unlock wait, stable across unlock attempts.
    instance: std::sync::Arc<()>,
    delivery: std::sync::Arc<std::sync::RwLock<bool>>,
    access_once: access_once::Runtime,
    /// The field lists of the open credential requests (ADR 0049), in memory.
    request_memory: request_fields::RequestMemory,
    declaration_memory: declaration_request::DeclarationMemory,
    session_cleanup: Vec<Box<dyn FnOnce() + Send + Sync>>,
    #[cfg(feature = "host")]
    access_expiry: Option<std::sync::Arc<dyn Fn() -> bool + Send + Sync>>,
}

/// A session-specific handoff. Ordinary vault operations never take this lock.
/// Lock/rekey/drop revoke it before closing the connection. Delivery never takes
/// the vault mutex, so vault -> delivery cannot form a lock cycle.
pub(crate) struct DeliveryFence {
    live: std::sync::Arc<std::sync::RwLock<bool>>,
    #[cfg(feature = "host")]
    expiry: Option<std::sync::Arc<dyn Fn() -> bool + Send + Sync>>,
}
impl DeliveryFence {
    pub(crate) fn deliver<T>(&self, action: impl FnOnce() -> T) -> Option<T> {
        let live = self
            .live
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !*live {
            return None;
        }
        #[cfg(feature = "host")]
        if self.expiry.as_ref().is_some_and(|expired| expired()) {
            return None;
        }
        Some(action())
    }
}

impl std::fmt::Debug for Vault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Vault")
            .field("locked", &self.is_locked())
            .finish_non_exhaustive()
    }
}

impl Drop for Vault {
    fn drop(&mut self) {
        self.end_delivery();
        if let Some(conn) = self.conn.take() {
            drop(close_conn(conn));
        }
        let _ = self._lock_file.unlock();
    }
}

impl Vault {
    pub fn create(path: &Path, passphrase: &str) -> VaultResult<Self> {
        validate_create_passphrase(passphrase)?;
        let db_path = canonical_new_target(path)?;
        let lock_file = acquire_sidecar_lock(&db_path)?;
        let db_file = exclusive_create(&db_path)?;
        let db_meta = match db_file.metadata() {
            Ok(meta) => meta,
            Err(_) => {
                drop(db_file);
                let _ = fs::remove_file(&db_path);
                return Err(err(VaultErrorKind::Io));
            }
        };
        if let Err(alias_err) = require_unaliased_regular(&db_meta) {
            drop(db_file);
            let _ = fs::remove_file(&db_path);
            return Err(alias_err);
        }
        drop(db_file);
        if let Err(init_err) = initialize_new_db(&db_path, passphrase) {
            let _ = fs::remove_file(&db_path);
            return Err(init_err);
        }
        let epoch = match fresh_epoch() {
            Ok(epoch) => epoch,
            Err(epoch_err) => {
                let _ = fs::remove_file(&db_path);
                return Err(epoch_err);
            }
        };
        Ok(Self {
            path: db_path,
            _lock_file: lock_file,
            conn: None,
            epoch,
            instance: Default::default(),
            delivery: Default::default(),
            access_once: Default::default(),
            request_memory: Default::default(),
            declaration_memory: Default::default(),
            session_cleanup: Vec::new(),
            #[cfg(feature = "host")]
            access_expiry: None,
        })
    }

    pub fn open(path: &Path) -> VaultResult<Self> {
        let db_path = canonical_existing_db(path)?;
        let lock_file = acquire_sidecar_lock(&db_path)?;
        Ok(Self {
            path: db_path,
            _lock_file: lock_file,
            conn: None,
            epoch: fresh_epoch()?,
            instance: Default::default(),
            delivery: Default::default(),
            access_once: Default::default(),
            request_memory: Default::default(),
            declaration_memory: Default::default(),
            session_cleanup: Vec::new(),
            #[cfg(feature = "host")]
            access_expiry: None,
        })
    }

    pub fn unlock(&mut self, passphrase: &str) -> VaultResult<()> {
        // End the previous epoch before any validation, including a refused
        // or incorrect passphrase. No old connection survives an error.
        self.close_session()?;
        validate_unlock_passphrase(passphrase)?;
        let mut conn = open_working_conn_with(&self.path, passphrase, verify_vault_schema)?;
        answers::delete_answers_on_unlock(&mut conn)?;
        access_once::expire_grants_on_unlock(&mut conn)?;
        self.conn = Some(conn);
        self.delivery = std::sync::Arc::new(std::sync::RwLock::new(true));
        // Goal item N3: a run that waited when the process ended or the vault was
        // locked has no final entry. It gets one now. A broker thread that still holds
        // its wait ticket writes its own entry. A failure here does not stop the unlock.
        let _ = self.end_stale_waits();
        Ok(())
    }

    pub fn lock(&mut self) -> VaultResult<()> {
        self.instance = Default::default();
        self.close_session()
    }

    fn close_session(&mut self) -> VaultResult<()> {
        self.end_delivery();
        self.access_once = Default::default();
        #[cfg(feature = "host")]
        {
            self.access_expiry = None;
        }
        let close_result = self.conn.take().map_or(Ok(()), close_conn);
        let epoch_result = fresh_epoch();
        if let Ok(epoch) = epoch_result {
            self.epoch = epoch;
        }
        close_result?;
        epoch_result.map(|_| ())
    }

    /// End the session as a lock does and start another one on the open connection, for a
    /// vault that stops being the active one and stays unlocked. The caller ends the
    /// recorded waits first ([`Self::end_waits`]).
    ///
    /// Nothing of the earlier session works in the new one: no epoch (owner proofs,
    /// workers, open requests), no delivery that a run already prepared, and no answer or
    /// access grant "until the vault locks". The access time of the earlier session does
    /// not go on either. After an error, the vault is locked.
    #[cfg(all(feature = "host", any(target_os = "macos", test)))]
    pub(crate) fn renew_session(&mut self) -> VaultResult<()> {
        let renewed = self.start_next_session();
        if renewed.is_err() {
            // A failed close also drops the connection with its key.
            let _ = self.lock();
        }
        renewed
    }

    #[cfg(all(feature = "host", any(target_os = "macos", test)))]
    fn start_next_session(&mut self) -> VaultResult<()> {
        // Also a session whose access time ended: a new one must not extend it.
        if self.is_locked() {
            return Err(err(VaultErrorKind::Locked));
        }
        self.end_delivery();
        self.instance = Default::default();
        self.access_once = Default::default();
        self.access_expiry = None;
        self.epoch = fresh_epoch()?;
        let conn = self.conn_mut()?;
        answers::delete_answers_on_unlock(conn)?;
        access_once::expire_grants_on_unlock(conn)?;
        self.delivery = std::sync::Arc::new(std::sync::RwLock::new(true));
        Ok(())
    }

    pub fn is_locked(&self) -> bool {
        self.conn.is_none() || self.access_expired()
    }

    /// Read-only access fence, checked under the same mutex as broker secret reads.
    /// The desktop subsequently performs its normal lock and UI cleanup.
    pub(crate) fn access_expired(&self) -> bool {
        #[cfg(feature = "host")]
        {
            self.access_expiry.as_ref().is_some_and(|expired| expired())
        }
        #[cfg(not(feature = "host"))]
        {
            false
        }
    }

    #[cfg(feature = "host")]
    pub(crate) fn set_access_expiry(
        &mut self,
        expiry: Option<std::sync::Arc<dyn Fn() -> bool + Send + Sync>>,
    ) {
        self.access_expiry = expiry;
    }

    /// The end of the access time, for the vault that takes the place of this one.
    #[cfg(all(feature = "host", target_os = "macos"))]
    pub(crate) fn access_expiry(&self) -> Option<std::sync::Arc<dyn Fn() -> bool + Send + Sync>> {
        self.access_expiry.clone()
    }

    /// Register memory-only session state to erase on lock, rekey, or drop.
    pub(crate) fn on_session_end(&mut self, cleanup: impl FnOnce() + Send + Sync + 'static) {
        self.session_cleanup.push(Box::new(cleanup));
    }

    fn end_delivery(&mut self) {
        *self
            .delivery
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = false;
        for cleanup in self.session_cleanup.drain(..) {
            cleanup();
        }
    }

    pub(crate) fn delivery_fence(&self) -> DeliveryFence {
        DeliveryFence {
            live: self.delivery.clone(),
            #[cfg(feature = "host")]
            expiry: self.access_expiry.clone(),
        }
    }

    pub fn epoch(&self) -> [u8; 32] {
        self.epoch
    }

    pub(crate) fn instance(&self) -> &std::sync::Arc<()> {
        &self.instance
    }

    pub fn add(&mut self, draft: ItemDraft) -> VaultResult<ItemSummary> {
        self.add_in_folder(draft, None)
    }

    /// Add an item and its chosen folder in one transaction. A missing or deleted
    /// folder is `NotFound`; failure leaves no new item or history behind.
    pub fn add_in_folder(
        &mut self,
        draft: ItemDraft,
        folder: Option<&str>,
    ) -> VaultResult<ItemSummary> {
        self.require_unlocked()?;
        let draft = validate_draft(draft)?;
        let place = self.add_place(folder)?;
        let conn = self.conn_mut()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| err(VaultErrorKind::Storage))?;
        types::check_file_budget(&tx, &draft, None)?;
        tx.execute(
            "INSERT INTO item (title, kind, notes, revision) VALUES (?1, ?2, ?3, 1)",
            (
                draft.title.as_str(),
                kind_as_str(draft.kind),
                draft.notes.as_str(),
            ),
        )
        .map_err(|_| err(VaultErrorKind::Storage))?;
        let id = tx.last_insert_rowid();
        insert_tags_and_fields(&tx, id, &draft)?;
        policy::protect_new_template(&tx, id, &draft)?;
        history::record(&tx, id, ItemEventKind::Created, "")?;
        if let Some(place) = place {
            add::place_item(&tx, id, &place)?;
        }
        tx.commit().map_err(|_| err(VaultErrorKind::Storage))?;
        summary_from_parts(id, draft.title, draft.kind, 1)
    }

    pub fn update(
        &mut self,
        id: u64,
        expected_revision: u64,
        draft: ItemDraft,
    ) -> VaultResult<ItemSummary> {
        self.require_unlocked()?;
        let sql_id = to_sql_id(id)?;
        let expected = to_sql_revision(expected_revision)?;
        let conn = self.conn_mut()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| err(VaultErrorKind::Storage))?;
        let (current_revision, current_kind) = current_revision_and_kind(&tx, sql_id)?;
        // A draft never has the passkey fields. The item keeps them, and a login with a
        // valid passkey needs no password.
        let kept = passkey::stored_fields(&tx, sql_id)?;
        let has_passkey = current_kind == CredentialKind::Login && passkey::is_valid_passkey(&kept);
        let draft = validate_draft_with(draft, &kept, has_passkey)?;
        if current_kind != draft.kind {
            return Err(err(VaultErrorKind::InvalidInput));
        }
        if current_revision != expected {
            return Err(err(VaultErrorKind::Conflict));
        }
        types::check_file_budget(&tx, &draft, Some(sql_id))?;
        let next = expected
            .checked_add(1)
            .ok_or_else(|| err(VaultErrorKind::Storage))?;
        let changes = edit_changes(&tx, sql_id, &draft)?;
        tx.execute(
            "UPDATE item SET title = ?1, notes = ?2, revision = ?3 WHERE id = ?4",
            (draft.title.as_str(), draft.notes.as_str(), next, sql_id),
        )
        .map_err(|_| err(VaultErrorKind::Storage))?;
        tx.execute("DELETE FROM item_tag WHERE item_id = ?1", [sql_id])
            .map_err(|_| err(VaultErrorKind::Storage))?;
        tx.execute("DELETE FROM item_field WHERE item_id = ?1", [sql_id])
            .map_err(|_| err(VaultErrorKind::Storage))?;
        insert_tags_and_fields(&tx, sql_id, &draft)?;
        insert_fields(&tx, sql_id, draft.fields.len(), &kept)?;
        if !changes.is_empty() {
            history::record(
                &tx,
                sql_id,
                ItemEventKind::Edited,
                &EditChange::detail(&changes),
            )?;
        }
        tx.commit().map_err(|_| err(VaultErrorKind::Storage))?;
        let revision = u64::try_from(next).map_err(|_| err(VaultErrorKind::Storage))?;
        Ok(ItemSummary {
            id,
            title: draft.title,
            kind: draft.kind,
            revision,
        })
    }

    pub fn delete(&mut self, id: u64, expected_revision: u64) -> VaultResult<()> {
        self.require_unlocked()?;
        let sql_id = to_sql_id(id)?;
        let expected = to_sql_revision(expected_revision)?;
        let conn = self.conn_mut()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| err(VaultErrorKind::Storage))?;
        let current = current_revision(&tx, sql_id)?;
        if current != expected {
            return Err(err(VaultErrorKind::Conflict));
        }
        delete_item_rows(&tx, sql_id)?;
        tx.commit().map_err(|_| err(VaultErrorKind::Storage))?;
        Ok(())
    }

    pub fn search(&self, query: &str) -> VaultResult<Vec<ItemSummary>> {
        let conn = self.conn_ref()?;
        search_metadata(conn, query)
    }

    pub(crate) fn item_title(&self, id: u64) -> VaultResult<String> {
        self.conn_ref()?
            .query_row(
                "SELECT title FROM item WHERE id = ?1",
                [to_sql_id(id)?],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| err(VaultErrorKind::Storage))?
            .ok_or_else(|| err(VaultErrorKind::NotFound))
    }

    pub(crate) fn field_summaries(&self, id: u64) -> VaultResult<Vec<FieldSummary>> {
        load_field_summaries(self.conn_ref()?, to_sql_id(id)?)
    }

    pub fn details(&self, id: u64) -> VaultResult<ItemDetails> {
        let conn = self.conn_ref()?;
        let sql_id = to_sql_id(id)?;
        let (title, kind, notes, revision) = conn
            .query_row(
                "SELECT title, kind, notes, revision FROM item WHERE id = ?1",
                [sql_id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, i64>(3)?,
                    ))
                },
            )
            .optional()
            .map_err(|_| err(VaultErrorKind::Storage))?
            .ok_or_else(|| err(VaultErrorKind::NotFound))?;
        let tags = load_tags(conn, sql_id)?;
        let fields = load_field_summaries(conn, sql_id)?;
        Ok(ItemDetails {
            summary: ItemSummary {
                id,
                title,
                kind: kind_from_str(&kind)?,
                revision: to_public_revision(revision)?,
            },
            notes,
            tags,
            fields,
        })
    }

    /// The value of one field. A passkey field is `NotFound`: no generic path gives the
    /// passkey key or its metadata fields.
    pub fn reveal(&self, id: u64, field_name: &str) -> VaultResult<SecretValue> {
        let conn = self.conn_ref()?;
        let sql_id = to_sql_id(id)?;
        if is_passkey_field(field_name) {
            return Err(err(VaultErrorKind::NotFound));
        }
        let value: Option<String> = conn
            .query_row(
                "SELECT value FROM item_field WHERE item_id = ?1 AND name = ?2",
                (sql_id, field_name),
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| err(VaultErrorKind::Storage))?;
        match value {
            Some(value) => Ok(SecretValue::new(value)),
            None => Err(err(VaultErrorKind::NotFound)),
        }
    }

    pub fn backup(&mut self, destination: &Path) -> VaultResult<()> {
        self.require_unlocked()?;
        self.lock()?;
        // All destination failures must leave the source locked, including
        // invalid paths, existing targets, and busy destination sidecars.
        refuse_sqlite_companions(&self.path, VaultErrorKind::InvalidInput)?;
        let dest = canonical_new_target(destination)?;
        let _dest_lock = acquire_sidecar_lock(&dest)?;
        copy_into_new_file(&self.path, &dest)
    }

    pub fn restore(backup: &Path, destination: &Path, passphrase: &str) -> VaultResult<Self> {
        let dest = canonical_new_target(destination)?;
        let dest_lock = acquire_sidecar_lock(&dest)?;
        let source = canonical_existing_db(backup)?;
        let _source_lock = acquire_sidecar_lock(&source)?;
        // Restore accepts a closed single-file backup, not a live WAL or a
        // database that needs journal recovery. Never discard its companions.
        refuse_sqlite_companions(&source, VaultErrorKind::InvalidInput)?;
        validate_encrypted_source_with(&source, passphrase, verify_vault_schema)?;
        copy_into_new_file(&source, &dest)?;
        // Restored agent authority is not trusted. The owner registers agents again and
        // reviews the agent settings of each item (goal item V4).
        if let Err(prepare_err) = prepare_restored(&dest, passphrase) {
            let _ = fs::remove_file(&dest);
            return Err(prepare_err);
        }
        Ok(Self {
            path: dest,
            _lock_file: dest_lock,
            conn: None,
            epoch: fresh_epoch()?,
            instance: Default::default(),
            delivery: Default::default(),
            access_once: Default::default(),
            request_memory: Default::default(),
            declaration_memory: Default::default(),
            session_cleanup: Vec::new(),
            #[cfg(feature = "host")]
            access_expiry: None,
        })
    }

    /// Change the master passphrase with SQLCipher `PRAGMA rekey` (goal item V5).
    ///
    /// The vault must be unlocked, and `current` must open it. `new` follows the create
    /// rules. The KDF, HMAC, and page settings do not change: rekey uses the verified
    /// settings of the open connection, and the new connection checks them again.
    ///
    /// The change ends the vault epoch, like a lock and an unlock. On success, the vault
    /// is unlocked with the new passphrase. A wrong `current` returns `WrongKeyOrCorrupt`
    /// and leaves the vault unlocked and unchanged. After a later failure, the vault is
    /// locked. `Busy` or `Storage` then means that the old passphrase still opens the
    /// file. `WrongKeyOrCorrupt` after the lock means that the check with the old
    /// passphrase also failed.
    pub fn change_passphrase(&mut self, current: &str, new: &str) -> VaultResult<()> {
        self.require_unlocked()?;
        validate_unlock_passphrase(current)?;
        validate_create_passphrase(new)?;
        if current == new {
            return Err(err(VaultErrorKind::InvalidInput));
        }
        // Check the current passphrase on a second, read-only connection first.
        validate_encrypted_source(&self.path, current)?;
        self.rekey_verified(current, new)
    }

    /// The caller verified the current passphrase for this unchanged vault epoch.
    pub(crate) fn rekey_verified(&mut self, current: &str, new: &str) -> VaultResult<()> {
        self.lock()?;
        let conn = open_working_conn(&self.path, current)?;
        let rekeyed = rekey(&conn, &self.path, new);
        // A close error drops the connection. The checks below decide the result.
        let _ = close_conn(conn);
        // SQLCipher answers "ok" also when its rekey transaction rolls back, for example
        // when another connection holds a read lock. Only a new connection with the new
        // passphrase proves the change. A read-write connection also rolls back a
        // journal that a failed rekey left, because the journal has the old pages.
        if rekeyed.is_ok()
            && let Ok(conn) = open_working_conn(&self.path, new)
        {
            self.conn = Some(conn);
            self.delivery = std::sync::Arc::new(std::sync::RwLock::new(true));
            return Ok(());
        }
        // The old passphrase must still open the file.
        match open_working_conn(&self.path, current).and_then(close_conn) {
            Ok(()) => Err(match rekeyed {
                Err(busy) if busy.kind() == VaultErrorKind::Busy => busy,
                _ => err(VaultErrorKind::Storage),
            }),
            Err(_) => Err(err(VaultErrorKind::WrongKeyOrCorrupt)),
        }
    }

    /// The canonical path of the vault file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Check `passphrase` against the vault file at `path` (goal items A2, A4).
    ///
    /// The check opens a second, read-only connection and closes it at once. It does not
    /// change an open vault and does not keep the passphrase. The caller does not need
    /// the vault mutex, so the key derivation does not block the broker. A wrong
    /// passphrase returns `WrongKeyOrCorrupt`.
    pub fn verify_passphrase_at(path: &Path, passphrase: &str) -> VaultResult<()> {
        validate_encrypted_source(path, passphrase)
    }

    fn require_unlocked(&self) -> VaultResult<()> {
        if self.conn.is_none() {
            Err(err(VaultErrorKind::Locked))
        } else {
            Ok(())
        }
    }

    /// The open connection, for a test that makes a write fail.
    #[cfg(test)]
    pub(crate) fn conn_for_test(&mut self) -> &mut Connection {
        self.conn_mut().expect("an open vault")
    }

    fn conn_ref(&self) -> VaultResult<&Connection> {
        self.conn
            .as_ref()
            .ok_or_else(|| err(VaultErrorKind::Locked))
    }

    fn conn_mut(&mut self) -> VaultResult<&mut Connection> {
        self.conn
            .as_mut()
            .ok_or_else(|| err(VaultErrorKind::Locked))
    }
}

fn fresh_epoch() -> VaultResult<[u8; 32]> {
    let mut epoch = [0u8; 32];
    getrandom::fill(&mut epoch).map_err(|_| err(VaultErrorKind::Io))?;
    Ok(epoch)
}

fn sidecar_path(db_path: &Path) -> PathBuf {
    let mut os = db_path.as_os_str().to_os_string();
    os.push(".lock");
    PathBuf::from(os)
}

fn acquire_exclusive(file: &File) -> VaultResult<()> {
    file.try_lock().map_err(|lock_err| {
        let io_err: io::Error = lock_err.into();
        match io_err.kind() {
            ErrorKind::WouldBlock | ErrorKind::ResourceBusy => err(VaultErrorKind::Busy),
            _ => err(VaultErrorKind::Io),
        }
    })
}

fn require_unaliased_regular(meta: &fs::Metadata) -> VaultResult<()> {
    if meta.file_type().is_symlink() || !meta.is_file() || meta.nlink() != 1 {
        Err(err(VaultErrorKind::InvalidInput))
    } else {
        Ok(())
    }
}

fn refuse_existing(path: &Path) -> VaultResult<()> {
    match fs::symlink_metadata(path) {
        Ok(_) => Err(err(VaultErrorKind::AlreadyExists)),
        Err(io_err) if io_err.kind() == ErrorKind::NotFound => Ok(()),
        Err(_) => Err(err(VaultErrorKind::Io)),
    }
}

fn require_database_name(path: &Path) -> VaultResult<()> {
    let name = path
        .file_name()
        .ok_or_else(|| err(VaultErrorKind::InvalidInput))?
        .as_encoded_bytes()
        .to_ascii_lowercase();
    // These names belong to a database or its lifetime lock. Reserving them
    // also prevents another backend instance from creating a vault there.
    if [b".lock".as_slice(), b"-journal", b"-wal", b"-shm"]
        .iter()
        .any(|suffix| name.ends_with(suffix))
    {
        return Err(err(VaultErrorKind::InvalidInput));
    }
    Ok(())
}

fn refuse_sqlite_companions(path: &Path, kind: VaultErrorKind) -> VaultResult<()> {
    for suffix in ["-journal", "-wal", "-shm"] {
        let mut companion = path.as_os_str().to_os_string();
        companion.push(suffix);
        match fs::symlink_metadata(Path::new(&companion)) {
            Ok(_) => return Err(err(kind)),
            Err(io_err) if io_err.kind() == ErrorKind::NotFound => {}
            Err(_) => return Err(err(VaultErrorKind::Io)),
        }
    }
    Ok(())
}

fn parent_for_create(path: &Path) -> VaultResult<&Path> {
    match path.file_name() {
        None => Err(err(VaultErrorKind::InvalidInput)),
        Some(_) => {
            let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
            Ok(parent.unwrap_or(Path::new(".")))
        }
    }
}

fn canonical_new_target(path: &Path) -> VaultResult<PathBuf> {
    refuse_existing(path)?;
    require_database_name(path)?;
    let parent = parent_for_create(path)?;
    let name = path
        .file_name()
        .ok_or_else(|| err(VaultErrorKind::InvalidInput))?;
    let parent_canon = fs::canonicalize(parent).map_err(|_| err(VaultErrorKind::Io))?;
    let dest = parent_canon.join(name);
    refuse_existing(&dest)?;
    refuse_sqlite_companions(&dest, VaultErrorKind::AlreadyExists)?;
    Ok(dest)
}

fn canonical_existing_db(path: &Path) -> VaultResult<PathBuf> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(io_err) if io_err.kind() == ErrorKind::NotFound => {
            return Err(err(VaultErrorKind::NotFound));
        }
        Err(_) => return Err(err(VaultErrorKind::Io)),
    };
    require_unaliased_regular(&meta)?;
    require_database_name(path)?;
    let canonical = fs::canonicalize(path).map_err(|_| err(VaultErrorKind::Io))?;
    let canon_meta = fs::symlink_metadata(&canonical).map_err(|_| err(VaultErrorKind::Io))?;
    require_unaliased_regular(&canon_meta)?;
    Ok(canonical)
}

fn exclusive_create(path: &Path) -> VaultResult<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|io_err| {
            if io_err.kind() == ErrorKind::AlreadyExists {
                err(VaultErrorKind::AlreadyExists)
            } else {
                err(VaultErrorKind::Io)
            }
        })
}

fn open_existing_unaliased(path: &Path) -> VaultResult<File> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(io_err) if io_err.kind() == ErrorKind::NotFound => {
            return Err(err(VaultErrorKind::NotFound));
        }
        Err(_) => return Err(err(VaultErrorKind::Io)),
    };
    require_unaliased_regular(&meta)?;
    OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(|_| err(VaultErrorKind::Io))
}

fn open_or_create_sidecar(lock_path: &Path) -> VaultResult<File> {
    match fs::symlink_metadata(lock_path) {
        Ok(meta) => {
            require_unaliased_regular(&meta)?;
            open_existing_unaliased(lock_path)
        }
        Err(io_err) if io_err.kind() == ErrorKind::NotFound => match exclusive_create(lock_path) {
            Ok(file) => Ok(file),
            Err(create_err) if create_err.kind() == VaultErrorKind::AlreadyExists => {
                open_existing_unaliased(lock_path)
            }
            Err(create_err) => Err(create_err),
        },
        Err(_) => Err(err(VaultErrorKind::Io)),
    }
}

fn acquire_sidecar_lock(db_path: &Path) -> VaultResult<File> {
    let lock_path = sidecar_path(db_path);
    let file = open_or_create_sidecar(&lock_path)?;
    let meta = file.metadata().map_err(|_| err(VaultErrorKind::Io))?;
    require_unaliased_regular(&meta)?;
    acquire_exclusive(&file)?;
    Ok(file)
}

fn copy_into_new_file(source: &Path, dest: &Path) -> VaultResult<()> {
    let mut dest_file = exclusive_create(dest)?;
    let copy_result = File::open(source).and_then(|mut src| {
        io::copy(&mut src, &mut dest_file)?;
        dest_file.sync_all()
    });
    if copy_result.is_err() {
        drop(dest_file);
        let _ = fs::remove_file(dest);
        return Err(err(VaultErrorKind::Io));
    }
    Ok(())
}

fn close_conn(conn: Connection) -> VaultResult<()> {
    conn.close()
        .map_err(|(_conn, _sql_err)| err(VaultErrorKind::Storage))
}

/// SQLite build options that `.cargo/config.toml` sets through `LIBSQLITE3_FLAGS`
/// (V1 review §7 item 2, key-memory review F2).
const REQUIRED_BUILD_OPTIONS: [&str; 2] = ["OMIT_LOAD_EXTENSION", "DEFAULT_LOOKASIDE=0,0"];
/// SQLite build options that the vault refuses: extension loading and URI file names.
const REFUSED_BUILD_OPTIONS: [&str; 2] = ["ENABLE_LOAD_EXTENSION", "USE_URI"];

/// Refuse a SQLite build without the checked-in flags. A build outside the
/// repository directory does not read `.cargo/config.toml`, so it fails closed here.
fn require_build_options(conn: &Connection) -> VaultResult<()> {
    let mut options = Vec::new();
    conn.pragma_query(None, "compile_options", |row| {
        options.push(row.get::<_, String>(0)?);
        Ok(())
    })
    .map_err(|_| err(VaultErrorKind::Storage))?;
    let has = |name: &str| options.iter().any(|option| option == name);
    if REQUIRED_BUILD_OPTIONS.iter().all(|name| has(name))
        && !REFUSED_BUILD_OPTIONS.iter().any(|name| has(name))
    {
        Ok(())
    } else {
        Err(err(VaultErrorKind::Storage))
    }
}

/// Harden a new connection before the key reaches SQLite.
///
/// Defensive mode blocks SQL that can corrupt the file, for example
/// `PRAGMA writable_schema = ON`. `cipher_memory_security` makes SQLCipher lock
/// each SQLite allocation and overwrite it on free: the copies of the key
/// statement, bound values, and the page cache. The setting is process-wide, and
/// SQLCipher cannot turn it off again. It must be on before the first key.
fn harden_connection(conn: &Connection) -> VaultResult<()> {
    require_build_options(conn)?;
    quiet_sqlcipher_log(conn)?;
    let defensive = conn
        .set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)
        .map_err(|_| err(VaultErrorKind::Storage))?;
    if !defensive {
        return Err(err(VaultErrorKind::Storage));
    }
    conn.execute_batch("PRAGMA cipher_memory_security = ON")
        .map_err(|_| err(VaultErrorKind::Storage))?;
    if require_pragma_i64(conn, "cipher_memory_security")? != 1 {
        return Err(err(VaultErrorKind::Storage));
    }
    Ok(())
}

/// Turn off SQLCipher's own log for the process. Since SQLCipher 4.7 it writes WARN
/// and ERROR lines to stderr on platforms without a device log (Linux), so a wrong
/// passphrase printed `ERROR CORE sqlcipher_page_cipher: hmac check failed ...` lines
/// in the owner's terminal before Apassy's own message. The vault error says what
/// went wrong; the internal lines name pages and functions. Apple platforms log to
/// the unified system log instead, so their behavior stays.
fn quiet_sqlcipher_log(conn: &Connection) -> VaultResult<()> {
    if cfg!(target_vendor = "apple") {
        return Ok(());
    }
    let level: String = conn
        .query_row("PRAGMA cipher_log_level = NONE", [], |row| row.get(0))
        .map_err(|_| err(VaultErrorKind::Storage))?;
    if level.eq_ignore_ascii_case("NONE") {
        Ok(())
    } else {
        Err(err(VaultErrorKind::Storage))
    }
}

/// Build `PRAGMA <pragma> = '<passphrase>'` in a buffer that is erased on drop.
///
/// The capacity is exact, so the buffer does not grow and leaves no partial copy
/// in freed memory. Each `'` is doubled, as in rusqlite `pragma_update`, so the
/// key bytes do not change. SQLite does not accept a bound parameter in a PRAGMA,
/// and rusqlite has no key API without `unsafe`. The copies that SQLite makes are
/// erased by `cipher_memory_security`.
fn key_statement(pragma: &'static str, passphrase: &str) -> Zeroizing<String> {
    const PREFIX: &str = "PRAGMA ";
    const EQUALS: &str = " = '";
    let quotes = passphrase.matches('\'').count();
    let capacity = PREFIX.len() + pragma.len() + EQUALS.len() + passphrase.len() + quotes + 1;
    let mut sql = Zeroizing::new(String::with_capacity(capacity));
    sql.push_str(PREFIX);
    sql.push_str(pragma);
    sql.push_str(EQUALS);
    for ch in passphrase.chars() {
        if ch == '\'' {
            sql.push('\'');
        }
        sql.push(ch);
    }
    sql.push('\'');
    sql
}

fn apply_key(conn: &Connection, passphrase: &str) -> VaultResult<()> {
    validate_unlock_passphrase(passphrase)?;
    harden_connection(conn)?;
    conn.execute_batch(&key_statement("key", passphrase))
        .map_err(|_| err(VaultErrorKind::Storage))?;
    #[cfg(feature = "insecure-test-kdf")]
    test_kdf::match_vault_kdf(conn).map_err(|_| err(VaultErrorKind::Storage))?;
    // Keep temporary SQL storage in memory before schema or integrity reads,
    // including read-only validation during restore.
    conn.pragma_update(None, "temp_store", "MEMORY")
        .map_err(|_| err(VaultErrorKind::Storage))?;
    if require_pragma_i64(conn, "temp_store")? != 2 {
        return Err(err(VaultErrorKind::Storage));
    }
    Ok(())
}

/// Re-encrypt every page of the open database with the new passphrase.
///
/// The vault uses DELETE journal mode. `apply_session_pragmas` sets it at unlock, and
/// that also checkpoints and removes a WAL that an external tool left. So no WAL holds
/// pages with the old key after the rekey. The rekey refuses to start when the mode is
/// not DELETE or when a journal, WAL, or SHM file is next to the vault file.
/// The rollback journal of the rekey holds pages with the old key. SQLite deletes the
/// file at the commit, but the file system can keep the old blocks.
///
/// SQLCipher answers "ok" also when the commit of the rekey fails on a lock. So the
/// rekey first takes the exclusive lock one time. A reader of another SQLite client then
/// stops the change with `Busy` before a page changes. The caller still verifies the
/// result with a new connection, because a reader can start between the two steps.
fn rekey(conn: &Connection, path: &Path, new: &str) -> VaultResult<()> {
    validate_create_passphrase(new)?;
    let journal: String = conn
        .pragma_query_value(None, "journal_mode", |row| row.get(0))
        .map_err(|_| err(VaultErrorKind::Storage))?;
    if !journal.eq_ignore_ascii_case("delete") {
        return Err(err(VaultErrorKind::Storage));
    }
    refuse_sqlite_companions(path, VaultErrorKind::Storage)?;
    conn.execute_batch("BEGIN EXCLUSIVE; ROLLBACK;")
        .map_err(|_| err(VaultErrorKind::Busy))?;
    let answer: String = conn
        .query_row(&key_statement("rekey", new), [], |row| row.get(0))
        .map_err(|_| err(VaultErrorKind::Storage))?;
    if answer == "ok" {
        Ok(())
    } else {
        Err(err(VaultErrorKind::Storage))
    }
}

fn require_cipher_version(conn: &Connection) -> VaultResult<String> {
    let version = conn
        .pragma_query_value(None, "cipher_version", |row| {
            row.get::<_, Option<String>>(0)
        })
        .map_err(|_| err(VaultErrorKind::Storage))?;
    match version {
        Some(value) if !value.trim().is_empty() => Ok(value),
        _ => Err(err(VaultErrorKind::Storage)),
    }
}

fn pragma_i64_from_value(value: ValueRef<'_>) -> Result<i64, ()> {
    match value {
        ValueRef::Integer(n) => Ok(n),
        ValueRef::Text(bytes) => {
            let text = std::str::from_utf8(bytes).map_err(|_| ())?;
            text.parse::<i64>().map_err(|_| ())
        }
        ValueRef::Null | ValueRef::Real(_) | ValueRef::Blob(_) => Err(()),
    }
}

fn require_pragma_i64(conn: &Connection, name: &str) -> VaultResult<i64> {
    match conn.pragma_query_value(None, name, |row| {
        let raw = row.get_ref(0)?;
        Ok(pragma_i64_from_value(raw))
    }) {
        Ok(Ok(n)) => Ok(n),
        _ => Err(err(VaultErrorKind::Storage)),
    }
}

fn require_pragma_text(conn: &Connection, name: &str) -> VaultResult<String> {
    let value = conn
        .pragma_query_value(None, name, |row| row.get::<_, Option<String>>(0))
        .map_err(|_| err(VaultErrorKind::Storage))?;
    match value {
        Some(text) if !text.trim().is_empty() => Ok(text),
        _ => Err(err(VaultErrorKind::Storage)),
    }
}

fn verify_cipher_defaults(conn: &Connection) -> VaultResult<()> {
    let _version = require_cipher_version(conn)?;
    let page_size = require_pragma_i64(conn, "cipher_page_size")?;
    let kdf_iter = require_pragma_i64(conn, "kdf_iter")?;
    let hmac_algorithm = require_pragma_text(conn, "cipher_hmac_algorithm")?;
    let kdf_algorithm = require_pragma_text(conn, "cipher_kdf_algorithm")?;
    let use_hmac = require_pragma_i64(conn, "cipher_use_hmac")?;
    let plaintext_header_size = require_pragma_i64(conn, "cipher_plaintext_header_size")?;
    let provider = require_pragma_text(conn, "cipher_provider")?;
    #[cfg(not(feature = "insecure-test-kdf"))]
    let required_kdf_iter = SQLCIPHER4_KDF_ITER;
    #[cfg(feature = "insecure-test-kdf")]
    let required_kdf_iter = test_kdf::kdf_iter(conn);
    if page_size != SQLCIPHER4_PAGE_SIZE
        || kdf_iter != required_kdf_iter
        || hmac_algorithm != SQLCIPHER4_HMAC
        || kdf_algorithm != SQLCIPHER4_KDF
        || use_hmac != 1
        || plaintext_header_size != 0
        || !provider.eq_ignore_ascii_case(SQLCIPHER_PROVIDER)
    {
        return Err(err(VaultErrorKind::Storage));
    }
    Ok(())
}

fn apply_session_pragmas(conn: &Connection) -> VaultResult<()> {
    conn.pragma_update(None, "temp_store", "MEMORY")
        .map_err(|_| err(VaultErrorKind::Storage))?;
    // Do not depend on the linked library's default for freed database cells.
    // This does not erase earlier backups, memory, or filesystem snapshots.
    conn.pragma_update(None, "secure_delete", "ON")
        .map_err(|_| err(VaultErrorKind::Storage))?;
    if require_pragma_i64(conn, "secure_delete")? != 1 {
        return Err(err(VaultErrorKind::Storage));
    }
    let journal: String = conn
        .pragma_update_and_check(None, "journal_mode", "DELETE", |row| row.get(0))
        .map_err(|_| err(VaultErrorKind::Storage))?;
    if !journal.eq_ignore_ascii_case("delete") {
        return Err(err(VaultErrorKind::Storage));
    }
    Ok(())
}

fn read_user_version(conn: &Connection) -> VaultResult<i64> {
    match conn.pragma_query_value(None, "user_version", |row| {
        let raw = row.get_ref(0)?;
        Ok(pragma_i64_from_value(raw))
    }) {
        Ok(Ok(n)) => Ok(n),
        _ => Err(err(VaultErrorKind::WrongKeyOrCorrupt)),
    }
}

fn verify_user_version(conn: &Connection) -> VaultResult<i64> {
    match read_user_version(conn)? {
        version @ (LEGACY_SCHEMA_VERSION
        | AGENT_SCHEMA_VERSION
        | PROCESS_SCHEMA_VERSION
        | RULE_SCHEMA_VERSION
        | DECLARATION_SCHEMA_VERSION
        | TOKEN_SCHEMA_VERSION
        | LEARNING_SCHEMA_VERSION
        | SUGGESTION_SCHEMA_VERSION
        | CANDIDATE_SCHEMA_VERSION
        | HISTORY_SCHEMA_VERSION
        | PLACEHOLDER_SCHEMA_VERSION
        | ACCESS_SCHEMA_VERSION
        | SYNC_META_SCHEMA_VERSION
        | RECORD_SYNC_SCHEMA_VERSION
        | COMPANION_SCHEMA_VERSION
        | RELAY_DEVICE_SCHEMA_VERSION
        | PASSKEY_SCHEMA_VERSION
        | FOLDER_SCHEMA_VERSION
        | TRUSTED_DEVICE_SCHEMA_VERSION
        | 20
        | 21
        | 22
        | 23
        | 24
        | schema25::PASSKEY_EXTENSIONS_SCHEMA_VERSION
        | schema26::CLOUD_SCHEMA_VERSION
        | schema27::STATS_SCHEMA_VERSION
        | schema28::NODE_TRUST_SCHEMA_VERSION
        | schema29::BOUNCER_HOST_SCHEMA_VERSION
        | schema32::SHORT_LIVED_SCHEMA_VERSION
        | schema34::ACCOUNT_KEY_SCHEMA_VERSION
        | schema35::MULTI_FOLDER_SCHEMA_VERSION
        | schema36::PROGRAM_APPROVAL_SCHEMA_VERSION
        | schema37::ANSWER_EXPIRY_SCHEMA_VERSION
        | schema38::VERSION
        | SCHEMA_VERSION) => Ok(version),
        _ => Err(err(VaultErrorKind::UnsupportedSchema)),
    }
}

fn verify_cipher_integrity(conn: &Connection) -> VaultResult<()> {
    // The verified SQLCipher runtime returns no rows on success. Any row,
    // including an unexpected NULL or "ok", must fail closed. Do not expose
    // native diagnostic text through the public error.
    let mut saw_problem = false;
    conn.pragma_query(None, "cipher_integrity_check", |_| {
        saw_problem = true;
        Ok(())
    })
    .map_err(|_| err(VaultErrorKind::WrongKeyOrCorrupt))?;
    if saw_problem {
        Err(err(VaultErrorKind::WrongKeyOrCorrupt))
    } else {
        Ok(())
    }
}

fn verify_sqlite_integrity(conn: &Connection) -> VaultResult<()> {
    let mut saw_ok = false;
    let mut saw_problem = false;
    conn.pragma_query(None, "integrity_check", |row| {
        let text: String = row.get(0)?;
        if text == "ok" && !saw_ok {
            saw_ok = true;
        } else {
            saw_problem = true;
        }
        Ok(())
    })
    .map_err(|_| err(VaultErrorKind::WrongKeyOrCorrupt))?;
    if saw_ok && !saw_problem {
        Ok(())
    } else {
        Err(err(VaultErrorKind::WrongKeyOrCorrupt))
    }
}

fn verify_expected_columns(conn: &Connection, version: i64) -> VaultResult<()> {
    verify_expected_columns_in(conn, "main", version)
}

/// Check the tables and columns of `version` in `schema` (`main`, or an attached copy).
fn verify_expected_columns_in(conn: &Connection, schema: &str, version: i64) -> VaultResult<()> {
    match conn.query_row(
        &format!("SELECT id, schema_version FROM {schema}.vault_meta WHERE id = 1"),
        [],
        |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
    ) {
        Ok((1, stored)) if stored == version => {}
        Ok(_) => return Err(err(VaultErrorKind::UnsupportedSchema)),
        Err(_) => return Err(err(VaultErrorKind::UnsupportedSchema)),
    }
    let v1 = [
        "SELECT id, title, kind, notes, revision FROM item LIMIT 0",
        "SELECT item_id, position, tag FROM item_tag LIMIT 0",
        "SELECT item_id, position, name, value, secret FROM item_field LIMIT 0",
    ];
    let v2: &[&str] = if version >= AGENT_SCHEMA_VERSION {
        &agents::SCHEMA_V2_COLUMNS
    } else {
        &[]
    };
    let v3: &[&str] = if version >= PROCESS_SCHEMA_VERSION {
        &agents::SCHEMA_V3_COLUMNS
    } else {
        &[]
    };
    let v4: &[&str] = if version >= RULE_SCHEMA_VERSION {
        &agents::SCHEMA_V4_COLUMNS
    } else {
        &[]
    };
    let v5: &[&str] = if version >= DECLARATION_SCHEMA_VERSION {
        &agents::SCHEMA_V5_COLUMNS
    } else {
        &[]
    };
    let v6: &[&str] = if version >= TOKEN_SCHEMA_VERSION {
        &agents::SCHEMA_V6_COLUMNS
    } else {
        &[]
    };
    let v7: &[&str] = if version >= LEARNING_SCHEMA_VERSION {
        &learning::SCHEMA_V7_COLUMNS
    } else {
        &[]
    };
    let v8: &[&str] = if version >= SUGGESTION_SCHEMA_VERSION {
        &suggestions::SCHEMA_V8_COLUMNS
    } else {
        &[]
    };
    let v9: &[&str] = if version >= CANDIDATE_SCHEMA_VERSION {
        &candidate::SCHEMA_V9_COLUMNS
    } else {
        &[]
    };
    let v10: &[&str] = if version >= HISTORY_SCHEMA_VERSION {
        &history::SCHEMA_V10_COLUMNS
    } else {
        &[]
    };
    let v11: &[&str] = if version >= PLACEHOLDER_SCHEMA_VERSION {
        &agents::SCHEMA_V11_COLUMNS
    } else {
        &[]
    };
    let v12: &[&str] = if version >= ACCESS_SCHEMA_VERSION {
        &agents::SCHEMA_V12_COLUMNS
    } else {
        &[]
    };
    let v13: &[&str] = if version >= SYNC_META_SCHEMA_VERSION {
        &sync::SCHEMA_V13_COLUMNS
    } else {
        &[]
    };
    let v14: &[&str] = if version >= RECORD_SYNC_SCHEMA_VERSION {
        &merge::SCHEMA_V14_COLUMNS
    } else {
        &[]
    };
    let v15: &[&str] = if version >= COMPANION_SCHEMA_VERSION {
        &companion::SCHEMA_V15_COLUMNS
    } else {
        &[]
    };
    // Schema 19 moves the row of `relay_device` to `relay_membership` and drops it.
    let v16: &[&str] =
        if (RELAY_DEVICE_SCHEMA_VERSION..TRUSTED_DEVICE_SCHEMA_VERSION).contains(&version) {
            &relay_device::SCHEMA_V16_COLUMNS
        } else {
            &[]
        };
    // Schema 17 adds no table and no column: a passkey is an item field.
    let v18: &[&str] = if version >= FOLDER_SCHEMA_VERSION {
        &schema18::SCHEMA_V18_COLUMNS
    } else {
        &[]
    };
    let v19: &[&str] = if version >= TRUSTED_DEVICE_SCHEMA_VERSION {
        &schema19::SCHEMA_V19_COLUMNS
    } else {
        &[]
    };
    let v20: &[&str] = if version >= 20 {
        &schema20::SCHEMA_V20_COLUMNS
    } else {
        &[]
    };
    let v21: &[&str] = if version >= 21 {
        &connect::COLUMNS
    } else {
        &[]
    };
    let v22: &[&str] = if version >= 22 {
        &access_once::COLUMNS
    } else {
        &[]
    };
    let v23: &[&str] = if version >= 23 {
        &["SELECT includes_codes, includes_values FROM owner_answer LIMIT 0"]
    } else {
        &[]
    };
    // Schema 24 adds no table and no column: it widens the kinds of `trusted_device`.
    // Schema 25 adds no table and no column: it adds passkey formats and fields.
    let v26: &[&str] = if version >= schema26::CLOUD_SCHEMA_VERSION {
        &schema26::COLUMNS
    } else {
        &[]
    };
    let v27: &[&str] = if version >= schema27::STATS_SCHEMA_VERSION {
        &schema27::COLUMNS
    } else {
        &[]
    };
    let v28: &[&str] = if version >= schema28::NODE_TRUST_SCHEMA_VERSION {
        &schema28::COLUMNS
    } else {
        &[]
    };
    let v29: &[&str] = if version >= schema29::BOUNCER_HOST_SCHEMA_VERSION {
        &schema29::COLUMNS
    } else {
        &[]
    };
    let v32: &[&str] = if version >= schema32::SHORT_LIVED_SCHEMA_VERSION {
        &schema32::COLUMNS
    } else {
        &[]
    };
    let v34: &[&str] = if version >= schema34::ACCOUNT_KEY_SCHEMA_VERSION {
        &schema34::COLUMNS
    } else {
        &[]
    };
    let v35: &[&str] = if version >= schema35::MULTI_FOLDER_SCHEMA_VERSION {
        &schema35::COLUMNS
    } else {
        &[]
    };
    let v36: &[&str] = if version >= schema36::PROGRAM_APPROVAL_SCHEMA_VERSION {
        &schema36::COLUMNS
    } else {
        &[]
    };
    let v37: &[&str] = if version >= schema37::ANSWER_EXPIRY_SCHEMA_VERSION {
        &schema37::COLUMNS
    } else {
        &[]
    };
    let v38: &[&str] = if version >= schema38::VERSION {
        &schema38::COLUMNS
    } else {
        &[]
    };
    let v39: &[&str] = if version >= schema39::VERSION {
        &schema39::COLUMNS
    } else {
        &[]
    };
    for sql in v1
        .iter()
        .chain(v2)
        .chain(v3)
        .chain(v4)
        .chain(v5)
        .chain(v6)
        .chain(v7)
        .chain(v8)
        .chain(v9)
        .chain(v10)
        .chain(v11)
        .chain(v12)
        .chain(v13)
        .chain(v14)
        .chain(v15)
        .chain(v16)
        .chain(v18)
        .chain(v19)
        .chain(v20)
        .chain(v21)
        .chain(v22)
        .chain(v23)
        .chain(v26)
        .chain(v27)
        .chain(v28)
        .chain(v29)
        .chain(v32)
        .chain(v34)
        .chain(v35)
        .chain(v36)
        .chain(v37)
        .chain(v38)
        .chain(v39)
    {
        let sql = sql.replacen(" FROM ", &format!(" FROM {schema}."), 1);
        drop(
            conn.prepare(&sql)
                .map_err(|_| err(VaultErrorKind::UnsupportedSchema))?,
        );
    }
    Ok(())
}

/// As [`verify_readable_schema`], for the owner's unlock and restore: once the key opens
/// the header (`user_version`), a page that fails a check is `Damaged`, not a wrong
/// passphrase. SQLCipher reads the header first, so a wrong key still fails there. Sync
/// keeps `WrongKeyOrCorrupt` for both: its callers treat it as a changed passphrase.
fn verify_vault_schema(conn: &Connection) -> VaultResult<i64> {
    let version = verify_user_version(conn)?;
    let damaged = |error: VaultError| {
        if error.kind() == VaultErrorKind::WrongKeyOrCorrupt {
            err(VaultErrorKind::Damaged)
        } else {
            error
        }
    };
    verify_cipher_integrity(conn).map_err(damaged)?;
    verify_sqlite_integrity(conn).map_err(damaged)?;
    verify_expected_columns(conn, version)?;
    Ok(version)
}

/// Returns the schema version of a readable file.
fn verify_readable_schema(conn: &Connection) -> VaultResult<i64> {
    let version = verify_user_version(conn)?;
    verify_cipher_integrity(conn)?;
    verify_sqlite_integrity(conn)?;
    verify_expected_columns(conn, version)?;
    Ok(version)
}

/// Add the missing tables in one immediate transaction. Each step runs only for an
/// older file. A failure rolls back every step, so the file keeps its old version.
fn migrate_to_current(conn: &mut Connection, from: i64) -> VaultResult<()> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|_| err(VaultErrorKind::Storage))?;
    if from < AGENT_SCHEMA_VERSION {
        tx.execute_batch(agents::SCHEMA_V2_SQL)
            .map_err(|_| err(VaultErrorKind::Storage))?;
    }
    if from < PROCESS_SCHEMA_VERSION {
        tx.execute_batch(agents::SCHEMA_V3_SQL)
            .map_err(|_| err(VaultErrorKind::Storage))?;
    }
    if from < RULE_SCHEMA_VERSION {
        tx.execute_batch(agents::SCHEMA_V4_SQL)
            .map_err(|_| err(VaultErrorKind::Storage))?;
    }
    if from < DECLARATION_SCHEMA_VERSION {
        tx.execute_batch(agents::SCHEMA_V5_SQL)
            .map_err(|_| err(VaultErrorKind::Storage))?;
    }
    if from < TOKEN_SCHEMA_VERSION {
        tx.execute_batch(agents::SCHEMA_V6_SQL)
            .map_err(|_| err(VaultErrorKind::Storage))?;
    }
    if from < LEARNING_SCHEMA_VERSION {
        tx.execute_batch(learning::SCHEMA_V7_SQL)
            .map_err(|_| err(VaultErrorKind::Storage))?;
    }
    if from < SUGGESTION_SCHEMA_VERSION {
        tx.execute_batch(suggestions::SCHEMA_V8_SQL)
            .map_err(|_| err(VaultErrorKind::Storage))?;
    }
    if from < CANDIDATE_SCHEMA_VERSION {
        tx.execute_batch(candidate::SCHEMA_V9_SQL)
            .map_err(|_| err(VaultErrorKind::Storage))?;
    }
    if from < HISTORY_SCHEMA_VERSION {
        tx.execute_batch(history::SCHEMA_V10_SQL)
            .map_err(|_| err(VaultErrorKind::Storage))?;
    }
    if from < PLACEHOLDER_SCHEMA_VERSION {
        tx.execute_batch(agents::SCHEMA_V11_SQL)
            .map_err(|_| err(VaultErrorKind::Storage))?;
    }
    if from < ACCESS_SCHEMA_VERSION {
        tx.execute_batch(agents::SCHEMA_V12_SQL)
            .map_err(|_| err(VaultErrorKind::Storage))?;
    }
    if from < SYNC_META_SCHEMA_VERSION {
        sync::add_schema_v13(&tx)?;
    }
    if from < RECORD_SYNC_SCHEMA_VERSION {
        merge::add_schema_v14(&tx)?;
    }
    if from < COMPANION_SCHEMA_VERSION {
        tx.execute_batch(companion::SCHEMA_V15_SQL)
            .map_err(|_| err(VaultErrorKind::Storage))?;
    }
    if from < RELAY_DEVICE_SCHEMA_VERSION {
        tx.execute_batch(relay_device::SCHEMA_V16_SQL)
            .map_err(|_| err(VaultErrorKind::Storage))?;
    }
    if from < PASSKEY_SCHEMA_VERSION {
        passkey::add_schema_v17(&tx)?;
    }
    if from < FOLDER_SCHEMA_VERSION {
        schema18::add_schema_v18(&tx)?;
    }
    if from < TRUSTED_DEVICE_SCHEMA_VERSION {
        schema19::add_schema_v19(&tx)?;
    }
    if from < 20 {
        schema20::add_schema_v20(&tx)?;
    }
    if from < 21 {
        connect::add_schema(&tx)?;
    }
    if from < 22 {
        access_once::add_schema(&tx)?;
    }
    if from < 23 {
        answers::add_code_schema(&tx)?;
    }
    if from < schema24::WATCH_SCHEMA_VERSION {
        schema24::add_schema_v24(&tx)?;
    }
    if from < schema25::PASSKEY_EXTENSIONS_SCHEMA_VERSION {
        schema25::add_schema_v25(&tx)?;
    }
    if from < schema26::CLOUD_SCHEMA_VERSION {
        schema26::add_schema_v26(&tx)?;
    }
    if from < schema27::STATS_SCHEMA_VERSION {
        schema27::add_schema_v27(&tx)?;
    }
    if from < schema28::NODE_TRUST_SCHEMA_VERSION {
        schema28::add_schema_v28(&tx)?;
    }
    if from < schema29::BOUNCER_HOST_SCHEMA_VERSION {
        schema29::add_schema_v29(&tx)?;
    }
    if from < schema32::SHORT_LIVED_SCHEMA_VERSION {
        schema32::add_schema_v32(&tx)?;
    }
    if from < schema34::ACCOUNT_KEY_SCHEMA_VERSION {
        schema34::add_schema_v34(&tx)?;
    }
    if from < schema35::MULTI_FOLDER_SCHEMA_VERSION {
        schema35::add_schema_v35(&tx)?;
    }
    if from < schema36::PROGRAM_APPROVAL_SCHEMA_VERSION {
        schema36::add_schema_v36(&tx)?;
    }
    if from < schema37::ANSWER_EXPIRY_SCHEMA_VERSION {
        schema37::add_schema_v37(&tx)?;
    }
    if from < schema38::VERSION {
        schema38::add_schema(&tx)?;
    }
    if from < schema39::VERSION {
        schema39::add_schema(&tx)?;
    }
    tx.commit().map_err(|_| err(VaultErrorKind::Storage))?;
    verify_expected_columns(conn, SCHEMA_VERSION)
}

/// Open the restored copy, migrate it to the current schema, and remove its agent authority.
fn prepare_restored(path: &Path, passphrase: &str) -> VaultResult<()> {
    let mut conn = open_working_conn(path, passphrase)?;
    // A restored file is a new copy: it writes its changes under a new device ID.
    let result = agents::prepare_restored(&mut conn).and_then(|()| merge::new_device(&conn));
    let close_result = close_conn(conn);
    result.and(close_result)
}

fn initialize_new_db(path: &Path, passphrase: &str) -> VaultResult<()> {
    let mut conn = Connection::open_with_flags(path, OPEN_EXISTING).map_err(map_open_err)?;
    apply_key(&conn, passphrase)?;
    verify_cipher_defaults(&conn)?;
    apply_session_pragmas(&conn)?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|_| err(VaultErrorKind::Storage))?;
    tx.execute_batch(SCHEMA_SQL)
        .map_err(|_| err(VaultErrorKind::Storage))?;
    tx.execute_batch(agents::SCHEMA_V2_SQL)
        .map_err(|_| err(VaultErrorKind::Storage))?;
    tx.execute_batch(agents::SCHEMA_V3_SQL)
        .map_err(|_| err(VaultErrorKind::Storage))?;
    tx.execute_batch(agents::SCHEMA_V4_SQL)
        .map_err(|_| err(VaultErrorKind::Storage))?;
    tx.execute_batch(agents::SCHEMA_V5_SQL)
        .map_err(|_| err(VaultErrorKind::Storage))?;
    tx.execute_batch(agents::SCHEMA_V6_SQL)
        .map_err(|_| err(VaultErrorKind::Storage))?;
    tx.execute_batch(learning::SCHEMA_V7_SQL)
        .map_err(|_| err(VaultErrorKind::Storage))?;
    tx.execute_batch(suggestions::SCHEMA_V8_SQL)
        .map_err(|_| err(VaultErrorKind::Storage))?;
    tx.execute_batch(candidate::SCHEMA_V9_SQL)
        .map_err(|_| err(VaultErrorKind::Storage))?;
    tx.execute_batch(history::SCHEMA_V10_SQL)
        .map_err(|_| err(VaultErrorKind::Storage))?;
    tx.execute_batch(agents::SCHEMA_V11_SQL)
        .map_err(|_| err(VaultErrorKind::Storage))?;
    tx.execute_batch(agents::SCHEMA_V12_SQL)
        .map_err(|_| err(VaultErrorKind::Storage))?;
    sync::add_schema_v13(&tx)?;
    merge::add_schema_v14(&tx)?;
    tx.execute_batch(companion::SCHEMA_V15_SQL)
        .map_err(|_| err(VaultErrorKind::Storage))?;
    tx.execute_batch(relay_device::SCHEMA_V16_SQL)
        .map_err(|_| err(VaultErrorKind::Storage))?;
    passkey::add_schema_v17(&tx)?;
    schema18::add_schema_v18(&tx)?;
    schema19::add_schema_v19(&tx)?;
    schema20::add_schema_v20(&tx)?;
    connect::add_schema(&tx)?;
    access_once::add_schema(&tx)?;
    answers::add_code_schema(&tx)?;
    schema24::add_schema_v24(&tx)?;
    schema25::add_schema_v25(&tx)?;
    schema26::add_schema_v26(&tx)?;
    schema27::add_schema_v27(&tx)?;
    schema28::add_schema_v28(&tx)?;
    schema29::add_schema_v29(&tx)?;
    schema32::add_schema_v32(&tx)?;
    schema34::add_schema_v34(&tx)?;
    schema35::add_schema_v35(&tx)?;
    schema36::add_schema_v36(&tx)?;
    schema37::add_schema_v37(&tx)?;
    schema38::add_schema(&tx)?;
    schema39::add_schema(&tx)?;
    tx.commit().map_err(|_| err(VaultErrorKind::Storage))?;
    close_conn(conn)
}

fn open_working_conn(path: &Path, passphrase: &str) -> VaultResult<Connection> {
    open_working_conn_with(path, passphrase, verify_readable_schema)
}

fn open_working_conn_with(
    path: &Path,
    passphrase: &str,
    verify: fn(&Connection) -> VaultResult<i64>,
) -> VaultResult<Connection> {
    let mut conn = Connection::open_with_flags(path, OPEN_EXISTING).map_err(map_open_err)?;
    if let Err(key_err) = apply_key(&conn, passphrase) {
        drop(conn);
        return Err(key_err);
    }
    if let Err(cipher_err) = verify_cipher_defaults(&conn) {
        drop(conn);
        return Err(cipher_err);
    }
    let version = match verify(&conn) {
        Ok(version) => version,
        Err(schema_err) => {
            drop(conn);
            return Err(schema_err);
        }
    };
    if let Err(pragma_err) = apply_session_pragmas(&conn) {
        drop(conn);
        return Err(pragma_err);
    }
    if version < SCHEMA_VERSION
        && let Err(migrate_err) = migrate_to_current(&mut conn, version)
    {
        drop(conn);
        return Err(migrate_err);
    }
    // A vault made from a synced copy has no device row: the copy leaves it out.
    if let Err(device_err) = merge::ensure_device(&conn) {
        drop(conn);
        return Err(device_err);
    }
    Ok(conn)
}

fn validate_encrypted_source(path: &Path, passphrase: &str) -> VaultResult<()> {
    validate_encrypted_source_with(path, passphrase, verify_readable_schema)
}

fn validate_encrypted_source_with(
    path: &Path,
    passphrase: &str,
    verify: fn(&Connection) -> VaultResult<i64>,
) -> VaultResult<()> {
    validate_unlock_passphrase(passphrase)?;
    let conn = Connection::open_with_flags(path, OPEN_READONLY).map_err(map_open_err)?;
    let result = apply_key(&conn, passphrase)
        .and_then(|()| verify_cipher_defaults(&conn))
        .and_then(|()| verify(&conn).map(|_| ()));
    match close_conn(conn) {
        Ok(()) => result,
        Err(close_err) => {
            if result.is_err() {
                result
            } else {
                Err(close_err)
            }
        }
    }
}

fn map_open_err(sql_err: rusqlite::Error) -> VaultError {
    match sql_err {
        rusqlite::Error::SqliteFailure(failure, _) => match failure.code {
            ErrorCode::CannotOpen | ErrorCode::SystemIoFailure | ErrorCode::PermissionDenied => {
                err(VaultErrorKind::Io)
            }
            ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked => err(VaultErrorKind::Busy),
            ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase => {
                err(VaultErrorKind::WrongKeyOrCorrupt)
            }
            _ => err(VaultErrorKind::Storage),
        },
        rusqlite::Error::InvalidPath(_) => err(VaultErrorKind::Io),
        rusqlite::Error::QueryReturnedNoRows => err(VaultErrorKind::NotFound),
        _ => err(VaultErrorKind::Storage),
    }
}

fn insert_tags_and_fields(
    tx: &rusqlite::Transaction<'_>,
    item_id: i64,
    draft: &ItemDraft,
) -> VaultResult<()> {
    for (position, tag) in draft.tags.iter().enumerate() {
        let position = i64::try_from(position).map_err(|_| err(VaultErrorKind::Storage))?;
        tx.execute(
            "INSERT INTO item_tag (item_id, position, tag) VALUES (?1, ?2, ?3)",
            (item_id, position, tag.as_str()),
        )
        .map_err(|_| err(VaultErrorKind::Storage))?;
    }
    insert_fields(tx, item_id, 0, &draft.fields)
}

/// Insert `fields` at the positions from `start`.
fn insert_fields(
    tx: &rusqlite::Transaction<'_>,
    item_id: i64,
    start: usize,
    fields: &[Field],
) -> VaultResult<()> {
    for (offset, field) in fields.iter().enumerate() {
        let position = start
            .checked_add(offset)
            .and_then(|position| i64::try_from(position).ok())
            .ok_or_else(|| err(VaultErrorKind::Storage))?;
        tx.execute(
            "INSERT INTO item_field (item_id, position, name, value, secret)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            (
                item_id,
                position,
                field.name.as_str(),
                field.value.expose(),
                i64::from(field.secret),
            ),
        )
        .map_err(|_| err(VaultErrorKind::Storage))?;
    }
    Ok(())
}

/// Delete an item with its child rows, links, and history.
fn delete_item_rows(tx: &rusqlite::Transaction<'_>, sql_id: i64) -> VaultResult<()> {
    tx.execute("DELETE FROM item_field WHERE item_id = ?1", [sql_id])
        .map_err(|_| err(VaultErrorKind::Storage))?;
    tx.execute("DELETE FROM item_tag WHERE item_id = ?1", [sql_id])
        .map_err(|_| err(VaultErrorKind::Storage))?;
    agents::delete_item_links(tx, sql_id)?;
    schema18::forget_item(tx, sql_id)?;
    schema19::forget_item(tx, sql_id)?;
    schema32::forget_item(tx, sql_id)?;
    history::forget_item(tx, sql_id)?;
    tx.execute("DELETE FROM item WHERE id = ?1", [sql_id])
        .map_err(|_| err(VaultErrorKind::Storage))?;
    Ok(())
}

fn current_revision(tx: &rusqlite::Transaction<'_>, id: i64) -> VaultResult<i64> {
    tx.query_row("SELECT revision FROM item WHERE id = ?1", [id], |row| {
        row.get(0)
    })
    .optional()
    .map_err(|_| err(VaultErrorKind::Storage))?
    .ok_or_else(|| err(VaultErrorKind::NotFound))
}

fn current_revision_and_kind(
    tx: &rusqlite::Transaction<'_>,
    id: i64,
) -> VaultResult<(i64, CredentialKind)> {
    let row = tx
        .query_row(
            "SELECT revision, kind FROM item WHERE id = ?1",
            [id],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?)),
        )
        .optional()
        .map_err(|_| err(VaultErrorKind::Storage))?
        .ok_or_else(|| err(VaultErrorKind::NotFound))?;
    Ok((row.0, kind_from_str(&row.1)?))
}

struct SearchAcc {
    id: i64,
    title: String,
    kind: String,
    notes: String,
    revision: i64,
    tags: Vec<String>,
}

/// Literal case-insensitive match using Unicode simple lowercase mapping
/// (`str::to_lowercase`). This is not locale-aware and is not full Unicode
/// case folding. Field values are never inspected.
fn metadata_matches(title: &str, notes: &str, tags: &[String], needle_lower: &str) -> bool {
    title.to_lowercase().contains(needle_lower)
        || notes.to_lowercase().contains(needle_lower)
        || tags
            .iter()
            .any(|tag| tag.to_lowercase().contains(needle_lower))
}

fn push_search_match(
    matches: &mut Vec<ItemSummary>,
    acc: SearchAcc,
    needle_lower: &str,
) -> VaultResult<()> {
    if !metadata_matches(&acc.title, &acc.notes, &acc.tags, needle_lower) {
        return Ok(());
    }
    if matches.len() >= MAX_SEARCH_RESULTS {
        return Err(err(VaultErrorKind::InvalidInput));
    }
    matches.push(ItemSummary {
        id: to_public_id(acc.id)?,
        title: acc.title,
        kind: kind_from_str(&acc.kind)?,
        revision: to_public_revision(acc.revision)?,
    });
    Ok(())
}

fn search_metadata(conn: &Connection, query: &str) -> VaultResult<Vec<ItemSummary>> {
    let mut stmt = conn
        .prepare(
            "SELECT item.id, item.title, item.kind, item.notes, item.revision, item_tag.tag
             FROM item
             LEFT JOIN item_tag ON item_tag.item_id = item.id
             ORDER BY item.id ASC, item_tag.position ASC",
        )
        .map_err(|_| err(VaultErrorKind::Storage))?;
    let mut rows = stmt.query([]).map_err(|_| err(VaultErrorKind::Storage))?;
    let needle_lower = query.to_lowercase();
    let mut matches = Vec::new();
    let mut current: Option<SearchAcc> = None;
    while let Some(row) = rows.next().map_err(|_| err(VaultErrorKind::Storage))? {
        let id: i64 = row.get(0).map_err(|_| err(VaultErrorKind::Storage))?;
        let title: String = row.get(1).map_err(|_| err(VaultErrorKind::Storage))?;
        let kind: String = row.get(2).map_err(|_| err(VaultErrorKind::Storage))?;
        let notes: String = row.get(3).map_err(|_| err(VaultErrorKind::Storage))?;
        let revision: i64 = row.get(4).map_err(|_| err(VaultErrorKind::Storage))?;
        let tag: Option<String> = row.get(5).map_err(|_| err(VaultErrorKind::Storage))?;
        let start_new = current.as_ref().is_none_or(|acc| acc.id != id);
        if start_new {
            if let Some(acc) = current.take() {
                push_search_match(&mut matches, acc, &needle_lower)?;
            }
            current = Some(SearchAcc {
                id,
                title,
                kind,
                notes,
                revision,
                tags: Vec::new(),
            });
        }
        if let (Some(tag), Some(acc)) = (tag, current.as_mut()) {
            acc.tags.push(tag);
        }
    }
    if let Some(acc) = current.take() {
        push_search_match(&mut matches, acc, &needle_lower)?;
    }
    Ok(matches)
}

/// What an update changes, by name. The values are compared in memory and erased; the
/// history keeps the names only.
fn edit_changes(
    conn: &Connection,
    item_id: i64,
    draft: &ItemDraft,
) -> VaultResult<Vec<EditChange>> {
    let (title, notes): (String, String) = conn
        .query_row(
            "SELECT title, notes FROM item WHERE id = ?1",
            [item_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .map_err(|_| err(VaultErrorKind::Storage))?;
    let mut changes = Vec::new();
    if title != draft.title {
        changes.push(EditChange::Title);
    }
    if notes != draft.notes {
        changes.push(EditChange::Notes);
    }
    if load_tags(conn, item_id)? != draft.tags {
        changes.push(EditChange::Tags);
    }
    let mut stmt = conn
        .prepare(
            "SELECT name, value, secret FROM item_field
             WHERE item_id = ?1 AND substr(name, 1, 8) <> 'passkey_'",
        )
        .map_err(|_| err(VaultErrorKind::Storage))?;
    let rows = stmt
        .query_map([item_id], |row| {
            Ok((
                row.get::<_, String>(0)?,
                Zeroizing::new(row.get::<_, String>(1)?),
                row.get::<_, i64>(2)? == 1,
            ))
        })
        .map_err(|_| err(VaultErrorKind::Storage))?;
    let mut old = Vec::new();
    for row in rows {
        old.push(row.map_err(|_| err(VaultErrorKind::Storage))?);
    }
    let change = |name: &str, secret: bool| {
        if secret {
            EditChange::Secret(name.to_owned())
        } else {
            EditChange::Field(name.to_owned())
        }
    };
    for field in &draft.fields {
        match old.iter().find(|(name, _, _)| *name == field.name) {
            Some((_, value, secret))
                if value.as_str() == field.value.expose() && *secret == field.secret => {}
            Some((_, _, secret)) => changes.push(change(&field.name, field.secret || *secret)),
            None => changes.push(change(&field.name, field.secret)),
        }
    }
    for (name, _, secret) in &old {
        if !draft.fields.iter().any(|field| field.name == *name) {
            changes.push(change(name, *secret));
        }
    }
    Ok(changes)
}

fn load_tags(conn: &Connection, item_id: i64) -> VaultResult<Vec<String>> {
    let mut stmt = conn
        .prepare("SELECT tag FROM item_tag WHERE item_id = ?1 ORDER BY position ASC")
        .map_err(|_| err(VaultErrorKind::Storage))?;
    let rows = stmt
        .query_map([item_id], |row| row.get::<_, String>(0))
        .map_err(|_| err(VaultErrorKind::Storage))?;
    let mut tags = Vec::new();
    for row in rows {
        tags.push(row.map_err(|_| err(VaultErrorKind::Storage))?);
    }
    Ok(tags)
}

fn load_field_summaries(conn: &Connection, item_id: i64) -> VaultResult<Vec<FieldSummary>> {
    let mut stmt = conn
        .prepare(
            "SELECT name, secret FROM item_field
             WHERE item_id = ?1 AND substr(name, 1, 8) <> 'passkey_' ORDER BY position ASC",
        )
        .map_err(|_| err(VaultErrorKind::Storage))?;
    let rows = stmt
        .query_map([item_id], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
        })
        .map_err(|_| err(VaultErrorKind::Storage))?;
    let mut fields = Vec::new();
    for row in rows {
        let (name, secret) = row.map_err(|_| err(VaultErrorKind::Storage))?;
        fields.push(FieldSummary {
            name,
            secret: secret != 0,
        });
    }
    Ok(fields)
}

fn summary_from_parts(
    id: i64,
    title: String,
    kind: CredentialKind,
    revision: u64,
) -> VaultResult<ItemSummary> {
    Ok(ItemSummary {
        id: to_public_id(id)?,
        title,
        kind,
        revision,
    })
}

fn to_sql_id(id: u64) -> VaultResult<i64> {
    if id == 0 {
        return Err(err(VaultErrorKind::InvalidInput));
    }
    i64::try_from(id).map_err(|_| err(VaultErrorKind::InvalidInput))
}

fn to_sql_revision(revision: u64) -> VaultResult<i64> {
    i64::try_from(revision).map_err(|_| err(VaultErrorKind::InvalidInput))
}

fn to_public_id(id: i64) -> VaultResult<u64> {
    if id < 1 {
        return Err(err(VaultErrorKind::Storage));
    }
    u64::try_from(id).map_err(|_| err(VaultErrorKind::Storage))
}

fn to_public_revision(revision: i64) -> VaultResult<u64> {
    if revision < 1 {
        return Err(err(VaultErrorKind::Storage));
    }
    u64::try_from(revision).map_err(|_| err(VaultErrorKind::Storage))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    const PASS: &str = "synthetic-harden-passphrase";

    fn unlocked(dir: &TempDir, passphrase: &str) -> Vault {
        let mut vault = Vault::create(&dir.path().join("harden.db"), passphrase).unwrap();
        vault.unlock(passphrase).unwrap();
        vault
    }

    /// Set by [`a_wrong_passphrase_prints_no_sqlcipher_lines`] for its child.
    const WRONG_PASSPHRASE_CHILD: &str = "APASSY_TEST_WRONG_PASSPHRASE_CHILD";

    /// Child mode of the test below: a wrong passphrase in a fresh process, where
    /// SQLCipher sets up its default log. A no-op in a normal run.
    #[test]
    fn wrong_passphrase_child_process() {
        let Some(dir) = std::env::var_os(WRONG_PASSPHRASE_CHILD) else {
            return;
        };
        let path = Path::new(&dir).join("quiet.db");
        Vault::create(&path, PASS).unwrap();
        let mut vault = Vault::open(&path).unwrap();
        let error = vault.unlock("synthetic-wrong-passphrase").unwrap_err();
        assert_eq!(error.kind(), VaultErrorKind::WrongKeyOrCorrupt);
        assert!(vault.is_locked());
    }

    /// A wrong passphrase printed SQLCipher's `ERROR CORE sqlcipher_page_cipher: hmac
    /// check failed` lines to the terminal on Linux (Linux acceptance, 2026-11-10).
    #[test]
    fn a_wrong_passphrase_prints_no_sqlcipher_lines() {
        let dir = TempDir::new().unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "vault::tests::wrong_passphrase_child_process",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(WRONG_PASSPHRASE_CHILD, dir.path())
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stderr}");
        assert!(dir.path().join("quiet.db").is_file(), "the child ran");
        for internal in ["sqlcipher", "hmac", "ERROR CORE"] {
            assert!(!stderr.contains(internal), "{stderr}");
        }
    }

    /// FLOW-13 review: the right passphrase on a file with a damaged page is `Damaged`
    /// at the unlock and the restore, so the owner is not told the passphrase is wrong.
    /// A wrong passphrase stays `WrongKeyOrCorrupt`.
    #[test]
    fn a_damaged_page_is_damaged_and_a_wrong_passphrase_is_not() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("damaged-page.db");
        drop(Vault::create(&path, PASS).unwrap());
        let mut bytes = std::fs::read(&path).unwrap();
        assert!(
            bytes.len() >= 3 * 4096 && bytes.len().is_multiple_of(4096),
            "{}",
            bytes.len()
        );
        let at = bytes.len() - 2048;
        bytes[at] ^= 0x5a;
        std::fs::write(&path, &bytes).unwrap();

        let mut vault = Vault::open(&path).unwrap();
        assert_eq!(
            vault
                .unlock("synthetic-wrong-passphrase")
                .unwrap_err()
                .kind(),
            VaultErrorKind::WrongKeyOrCorrupt
        );
        assert_eq!(
            vault.unlock(PASS).unwrap_err().kind(),
            VaultErrorKind::Damaged
        );
        assert!(vault.is_locked());
        drop(vault);

        let restored = dir.path().join("restored.db");
        assert_eq!(
            Vault::restore(&path, &restored, PASS).unwrap_err().kind(),
            VaultErrorKind::Damaged
        );
        assert!(!restored.exists(), "a damaged backup makes no file");
        // The passphrase check of sync and of the owner check keep one kind for both.
        assert_eq!(
            Vault::verify_passphrase_at(&path, PASS).unwrap_err().kind(),
            VaultErrorKind::WrongKeyOrCorrupt
        );
    }

    #[test]
    fn delivery_fence_stays_revoked_after_lock_unlock_and_drop() {
        let dir = TempDir::new().unwrap();
        let mut vault = unlocked(&dir, PASS);
        let old = vault.delivery_fence();
        assert_eq!(old.deliver(|| 1), Some(1));
        vault.lock().unwrap();
        assert_eq!(old.deliver(|| 1), None);
        vault.unlock(PASS).unwrap();
        assert_eq!(old.deliver(|| 1), None);
        let current = vault.delivery_fence();
        assert_eq!(current.deliver(|| 1), Some(1));
        drop(vault);
        assert_eq!(current.deliver(|| 1), None);
    }

    #[test]
    fn delivery_does_not_hold_the_vault_mutex_or_serialize_other_deliveries() {
        let dir = TempDir::new().unwrap();
        let shared = std::sync::Mutex::new(unlocked(&dir, PASS));
        let first = shared.lock().unwrap().delivery_fence();
        let second = shared.lock().unwrap().delivery_fence();
        first
            .deliver(|| {
                assert!(!shared.try_lock().unwrap().is_locked());
                assert_eq!(second.deliver(|| 2), Some(2));
            })
            .unwrap();
    }

    #[cfg(feature = "host")]
    #[test]
    fn delivery_rechecks_expiry_after_preparation() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let dir = TempDir::new().unwrap();
        let mut vault = unlocked(&dir, PASS);
        let expired = std::sync::Arc::new(AtomicBool::new(false));
        let signal = expired.clone();
        vault.set_access_expiry(Some(std::sync::Arc::new(move || {
            signal.load(Ordering::Acquire)
        })));
        let delivery = vault.delivery_fence();
        expired.store(true, Ordering::Release);
        assert_eq!(
            delivery.deliver::<()>(|| panic!("expired secret delivered")),
            None
        );
    }

    #[cfg(feature = "host")]
    #[test]
    fn a_renewed_session_keeps_the_vault_open_and_ends_everything_of_the_earlier_one() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let dir = TempDir::new().unwrap();
        let mut vault = unlocked(&dir, PASS);
        let item = vault.add(draft("Synthetic")).unwrap();
        let epoch = vault.epoch();
        let instance = std::sync::Arc::clone(vault.instance());
        let delivery = vault.delivery_fence();
        assert_eq!(delivery.deliver(|| 1), Some(1));
        let ended = std::sync::Arc::new(AtomicUsize::new(0));
        let count = ended.clone();
        vault.on_session_end(move || {
            count.fetch_add(1, Ordering::SeqCst);
        });
        vault.set_access_expiry(Some(std::sync::Arc::new(|| false)));

        vault.renew_session().unwrap();
        assert!(!vault.is_locked());
        assert_eq!(vault.details(item.id).unwrap().summary.title, "Synthetic");
        assert_ne!(vault.epoch(), epoch);
        assert!(!std::sync::Arc::ptr_eq(vault.instance(), &instance));
        assert_eq!(delivery.deliver(|| 1), None, "a prepared delivery ends");
        assert_eq!(vault.delivery_fence().deliver(|| 1), Some(1));
        assert_eq!(ended.load(Ordering::SeqCst), 1);
        assert!(vault.access_expiry.is_none());

        // The memory of the earlier session is erased once, not again at the lock.
        vault.lock().unwrap();
        assert_eq!(ended.load(Ordering::SeqCst), 1);
        assert_eq!(
            vault.renew_session().unwrap_err().kind(),
            VaultErrorKind::Locked
        );
        assert!(vault.is_locked());
    }

    #[cfg(feature = "host")]
    #[test]
    fn a_session_whose_access_time_ended_locks_instead_of_a_renewal() {
        let dir = TempDir::new().unwrap();
        let mut vault = unlocked(&dir, PASS);
        vault.set_access_expiry(Some(std::sync::Arc::new(|| true)));
        assert_eq!(
            vault.renew_session().unwrap_err().kind(),
            VaultErrorKind::Locked
        );
        assert!(vault.conn.is_none(), "the connection is closed too");
        assert!(vault.is_locked());
    }

    #[cfg(feature = "host")]
    #[test]
    fn a_renewed_session_ends_the_access_that_lasts_until_the_vault_locks() {
        use super::answers::{AnswerDuration, AnswerScope, ProjectRef};
        use crate::broker::action_kind::ActionKind;
        let dir = TempDir::new().unwrap();
        let mut vault = unlocked(&dir, PASS);
        let item = vault.add(draft("Synthetic")).unwrap();
        let project = ProjectRef {
            key: "/tmp/synthetic/.git".into(),
            label: "synthetic".into(),
        };
        for (action, duration) in [
            (ActionKind::Read, AnswerDuration::UntilLock),
            (ActionKind::Deploy, AnswerDuration::Always),
        ] {
            vault
                .store_answer(
                    item.id,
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
        // The grants of two scoped requests, by the columns that access_once.rs reads.
        let conn = vault.conn_mut().unwrap();
        for (id, kind) in [(41, "until_lock"), (42, "always")] {
            let receipt = format!(r#"{{"kind":"{kind}"}}"#).into_bytes();
            conn.execute(
                "INSERT INTO access_request_v1 (id, epoch, card, digest, receipt)
                 VALUES (?1, x'00', x'7b7d', 'synthetic', ?2)",
                rusqlite::params![id, receipt],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO scoped_access_grant (id, expires_at) VALUES (?1, NULL)",
                [id],
            )
            .unwrap();
        }

        vault.renew_session().unwrap();
        let answers = vault.answers_for_item(item.id).unwrap();
        assert_eq!(answers.len(), 1);
        assert_eq!(answers[0].action, ActionKind::Deploy);
        let conn = vault.conn_ref().unwrap();
        let grants: Vec<i64> = conn
            .prepare("SELECT id FROM scoped_access_grant ORDER BY id")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(grants, [42]);
    }

    #[cfg(feature = "host")]
    fn draft(title: &str) -> ItemDraft {
        ItemDraft {
            title: title.into(),
            kind: CredentialKind::ApiKey,
            notes: String::new(),
            tags: Vec::new(),
            fields: vec![Field {
                name: "token".into(),
                value: SecretValue::new("SYNTH-renew-0033".into()),
                secret: true,
            }],
        }
    }

    fn compile_options(conn: &Connection) -> Vec<String> {
        let mut options = Vec::new();
        conn.pragma_query(None, "compile_options", |row| {
            options.push(row.get::<_, String>(0)?);
            Ok(())
        })
        .unwrap();
        options
    }

    #[test]
    fn build_uses_the_checked_in_sqlite_flags() {
        let conn = Connection::open_in_memory().unwrap();
        let options = compile_options(&conn);
        assert!(options.iter().any(|option| option == "HAS_CODEC"));
        for required in REQUIRED_BUILD_OPTIONS {
            assert!(
                options.iter().any(|option| option == required),
                "{required}"
            );
        }
        for refused in REFUSED_BUILD_OPTIONS {
            assert!(!options.iter().any(|option| option == refused), "{refused}");
        }
        require_build_options(&conn).unwrap();
        let load = conn
            .query_row("SELECT load_extension('synthetic-missing')", [], |row| {
                row.get::<_, Option<String>>(0)
            })
            .unwrap_err();
        assert!(load.to_string().contains("no such function"), "{load}");
    }

    #[test]
    fn unlocked_connection_has_memory_security_and_defensive_mode() {
        // Not a `.tmp` directory: the SQLCipher 4 KDF also in a test build (test_kdf).
        let dir = tempfile::Builder::new()
            .prefix("apassy-real-kdf-")
            .tempdir()
            .unwrap();
        let vault = unlocked(&dir, PASS);
        let conn = vault.conn_ref().unwrap();
        assert_eq!(
            require_pragma_i64(conn, "cipher_memory_security").unwrap(),
            1
        );
        assert!(conn.db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE).unwrap());
        // Defensive mode ignores a request for a writable schema.
        conn.execute_batch("PRAGMA writable_schema = ON").unwrap();
        assert_eq!(require_pragma_i64(conn, "writable_schema").unwrap(), 0);
        assert!(
            conn.execute("UPDATE sqlite_schema SET sql = sql", [])
                .is_err()
        );
        // The cipher settings stay the SQLCipher 4 values.
        verify_cipher_defaults(conn).unwrap();
        assert_eq!(require_pragma_i64(conn, "kdf_iter").unwrap(), 256_000);
    }

    #[test]
    fn key_statement_doubles_quotes_with_exact_capacity() {
        let sql = key_statement("key", "a'b''c");
        assert_eq!(sql.as_str(), "PRAGMA key = 'a''b''''c'");
        assert_eq!(sql.capacity(), sql.len());
        let sql = key_statement("rekey", "plain");
        assert_eq!(sql.as_str(), "PRAGMA rekey = 'plain'");
        assert_eq!(sql.capacity(), sql.len());
    }

    #[test]
    fn passphrase_with_quotes_keeps_the_same_key() {
        let quoted = "synthetic 'quoted'' pass";
        let dir = TempDir::new().unwrap();
        let mut vault = unlocked(&dir, quoted);
        vault.lock().unwrap();
        for wrong in ["synthetic 'quoted' pass", "synthetic quoted pass"] {
            assert_eq!(
                vault.unlock(wrong).unwrap_err().kind(),
                VaultErrorKind::WrongKeyOrCorrupt
            );
        }
        // rusqlite `pragma_update`, the earlier key path, derives the same key.
        let conn = Connection::open_with_flags(&vault.path, OPEN_READONLY).unwrap();
        conn.pragma_update(None, "key", quoted).unwrap();
        #[cfg(feature = "insecure-test-kdf")]
        test_kdf::match_vault_kdf(&conn).unwrap();
        let tables: i64 = conn
            .query_row("SELECT count(*) FROM sqlite_schema", [], |row| row.get(0))
            .unwrap();
        assert!(tables > 0);
        close_conn(conn).unwrap();
        // Rekey to a new passphrase with quotes, then unlock with it.
        let requoted = "synthetic ''new' pass'";
        vault.unlock(quoted).unwrap();
        vault.change_passphrase(quoted, requoted).unwrap();
        vault.lock().unwrap();
        assert_eq!(
            vault.unlock(quoted).unwrap_err().kind(),
            VaultErrorKind::WrongKeyOrCorrupt
        );
        vault.unlock(requoted).unwrap();
    }
}
