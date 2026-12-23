//! Agent identity, manual grants, connector destinations, and activity (schema v2).
//!
//! These records support the thin agent path in ADR 0004. Manual grants are a
//! temporary substitute for confirmed rules. They are not a policy engine.
//! Agent tokens stay inside the encrypted database. A token is shown to the
//! owner one time at registration.

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OptionalExtension, TransactionBehavior};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::history::{self, ItemEventKind};
use super::types::{MAX_FIELD_VALUE_BYTES, SecretValue, VaultErrorKind, VaultResult, err};
use super::{Vault, fresh_epoch, to_public_id, to_sql_id};

pub const AGENT_TOKEN_PREFIX: &str = "apassy_agt_";
pub const MAX_AGENT_NAME_BYTES: usize = 64;
pub const MAX_OPERATION_BYTES: usize = 64;
pub const MAX_PROFILE_BYTES: usize = 64;
pub const MAX_BASE_URL_BYTES: usize = 256;
pub const MAX_ACTIVITY_REASON_BYTES: usize = 700;
pub const MAX_ACTIVITY_ROWS: usize = 500;
const TOKEN_BYTES: usize = 32;

/// Tables added in schema version 2. The statements run in one transaction.
pub(super) const SCHEMA_V2_SQL: &str = "
CREATE TABLE agent (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    token BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    revoked_at INTEGER
);
CREATE TABLE destination (
    item_id INTEGER PRIMARY KEY,
    profile TEXT NOT NULL,
    base_url TEXT NOT NULL
);
CREATE TABLE grant_rule (
    agent_id INTEGER NOT NULL,
    item_id INTEGER NOT NULL,
    operation TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (agent_id, item_id, operation)
);
CREATE TABLE activity (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at INTEGER NOT NULL,
    agent_id INTEGER,
    agent_name TEXT NOT NULL,
    item_id INTEGER,
    operation TEXT NOT NULL,
    decision TEXT NOT NULL CHECK (decision IN ('allow', 'deny', 'error')),
    reason TEXT NOT NULL
);
CREATE INDEX grant_rule_item_id ON grant_rule(item_id);
UPDATE vault_meta SET schema_version = 2 WHERE id = 1;
PRAGMA user_version = 2;
";

/// Tables added in schema version 3 (ADR 0006): process secrets.
pub(super) const SCHEMA_V3_SQL: &str = "
CREATE TABLE env_binding (
    item_id INTEGER PRIMARY KEY,
    env_name TEXT NOT NULL,
    field TEXT NOT NULL
);
CREATE TABLE exec_grant (
    agent_id INTEGER NOT NULL,
    item_id INTEGER NOT NULL,
    project_dir TEXT NOT NULL,
    mode TEXT NOT NULL CHECK (mode IN ('ask', 'allow')),
    created_at INTEGER NOT NULL,
    PRIMARY KEY (agent_id, item_id)
);
CREATE INDEX exec_grant_item_id ON exec_grant(item_id);
UPDATE vault_meta SET schema_version = 3 WHERE id = 1;
PRAGMA user_version = 3;
";

pub(super) const SCHEMA_V3_COLUMNS: [&str; 2] = [
    "SELECT item_id, env_name, field FROM env_binding LIMIT 0",
    "SELECT agent_id, item_id, project_dir, mode, created_at FROM exec_grant LIMIT 0",
];

/// Tables and columns added in schema version 4 (ADR 0007): rules and a run log.
pub(super) const SCHEMA_V4_SQL: &str = "
ALTER TABLE exec_grant ADD COLUMN rule TEXT NOT NULL DEFAULT '{}';
CREATE TABLE run_log (
    agent_id INTEGER NOT NULL,
    item_id INTEGER NOT NULL,
    at INTEGER NOT NULL
);
CREATE INDEX run_log_agent_item ON run_log(agent_id, item_id, at);
UPDATE vault_meta SET schema_version = 4 WHERE id = 1;
PRAGMA user_version = 4;
";

pub(super) const SCHEMA_V4_COLUMNS: [&str; 2] = [
    "SELECT rule FROM exec_grant LIMIT 0",
    "SELECT agent_id, item_id, at FROM run_log LIMIT 0",
];

/// Table added in schema version 5 (ADR 0008): owner declarations for each item.
pub(super) const SCHEMA_V5_SQL: &str = "
CREATE TABLE declaration (
    item_id INTEGER PRIMARY KEY,
    project TEXT NOT NULL,
    environment TEXT NOT NULL,
    risk TEXT NOT NULL,
    scope TEXT NOT NULL,
    reversibility TEXT NOT NULL
);
UPDATE vault_meta SET schema_version = 5 WHERE id = 1;
PRAGMA user_version = 5;
";

pub(super) const SCHEMA_V5_COLUMNS: [&str; 1] =
    ["SELECT item_id, project, environment, risk, scope, reversibility FROM declaration LIMIT 0"];

/// Columns and a table added in schema version 6: agent token expiry (goal item P1)
/// and the owner review after a restore (goal item V4).
///
/// A migrated token keeps its registration time as its issue time. A token that is
/// older than the default lifetime is expired after the migration. The owner rotates it.
pub(super) const SCHEMA_V6_SQL: &str = "
ALTER TABLE agent ADD COLUMN token_issued_at INTEGER NOT NULL DEFAULT 0;
UPDATE agent SET token_issued_at = created_at;
ALTER TABLE vault_meta ADD COLUMN token_lifetime_days INTEGER NOT NULL DEFAULT 30;
CREATE TABLE restore_review (
    item_id INTEGER PRIMARY KEY,
    restored_at INTEGER NOT NULL
);
UPDATE vault_meta SET schema_version = 6 WHERE id = 1;
PRAGMA user_version = 6;
";

pub(super) const SCHEMA_V6_COLUMNS: [&str; 3] = [
    "SELECT token_issued_at FROM agent LIMIT 0",
    "SELECT token_lifetime_days FROM vault_meta LIMIT 0",
    "SELECT item_id, restored_at FROM restore_review LIMIT 0",
];

/// Column added in schema version 11 (ADR 0011): the hosts of a variable in
/// placeholder mode, one per line. NULL means the process gets the real value.
pub(super) const SCHEMA_V11_SQL: &str = "
ALTER TABLE env_binding ADD COLUMN placeholder_hosts TEXT;
UPDATE vault_meta SET schema_version = 11 WHERE id = 1;
PRAGMA user_version = 11;
";

pub(super) const SCHEMA_V11_COLUMNS: [&str; 1] =
    ["SELECT item_id, env_name, field, placeholder_hosts FROM env_binding LIMIT 0"];

/// A variable in placeholder mode names at most this many hosts.
pub const MAX_PLACEHOLDER_HOSTS: usize = 16;

/// Columns and the table added in schema version 12 (ADR 0012): what an agent can see,
/// grants for any folder, and access requests from agents.
pub(super) const SCHEMA_V12_SQL: &str = "
ALTER TABLE agent ADD COLUMN see_all INTEGER NOT NULL DEFAULT 0 CHECK (see_all IN (0, 1));
ALTER TABLE exec_grant ADD COLUMN any_folder INTEGER NOT NULL DEFAULT 0 CHECK (any_folder IN (0, 1));
CREATE TABLE access_request (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id INTEGER NOT NULL,
    item_id INTEGER NOT NULL,
    reason TEXT NOT NULL,
    cwd TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('open', 'granted', 'denied')),
    decided_at INTEGER
);
CREATE INDEX access_request_state ON access_request(state, id);
UPDATE vault_meta SET schema_version = 12 WHERE id = 1;
PRAGMA user_version = 12;
";

pub(super) const SCHEMA_V12_COLUMNS: [&str; 3] = [
    "SELECT see_all FROM agent LIMIT 0",
    "SELECT any_folder FROM exec_grant LIMIT 0",
    "SELECT id, agent_id, item_id, reason, cwd, created_at, state, decided_at FROM access_request LIMIT 0",
];

/// One process grant covers at most this many items in one change.
pub const MAX_GRANT_ITEMS: usize = 64;

/// A token works for this many days after Apassy issues it, unless the owner changes it.
pub const DEFAULT_TOKEN_LIFETIME_DAYS: u32 = 30;
pub const MAX_TOKEN_LIFETIME_DAYS: u32 = 365;
const DAY_SECONDS: u64 = 86_400;

pub const MAX_PROJECT_BYTES: usize = 64;

pub const MAX_RULE_ENTRIES: usize = 32;
pub const MAX_RULE_ENTRY_BYTES: usize = 128;
pub const MAX_INSTRUCTION_BYTES: usize = 1000;

pub const MAX_ENV_NAME_BYTES: usize = 64;
pub const MAX_PROJECT_DIR_BYTES: usize = 1024;

/// Environment names that an owner cannot bind. They change how programs load or
/// run, or the run proxy sets them (ADR 0011).
const RESERVED_ENV_NAMES: [&str; 26] = [
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "TMPDIR",
    "PWD",
    "IFS",
    "ENV",
    "BASH_ENV",
    "NODE_OPTIONS",
    "PYTHONPATH",
    "HTTPS_PROXY",
    "https_proxy",
    "HTTP_PROXY",
    "http_proxy",
    "ALL_PROXY",
    "all_proxy",
    "NO_PROXY",
    "no_proxy",
    "NODE_USE_ENV_PROXY",
    "NODE_EXTRA_CA_CERTS",
    "SSL_CERT_FILE",
    "CURL_CA_BUNDLE",
    "REQUESTS_CA_BUNDLE",
    "GIT_SSL_CAINFO",
];
const RESERVED_ENV_PREFIXES: [&str; 4] = ["DYLD_", "LD_", "APASSY_", "__CF"];

pub(super) const SCHEMA_V2_COLUMNS: [&str; 4] = [
    "SELECT id, name, token, created_at, revoked_at FROM agent LIMIT 0",
    "SELECT item_id, profile, base_url FROM destination LIMIT 0",
    "SELECT agent_id, item_id, operation, created_at FROM grant_rule LIMIT 0",
    "SELECT id, at, agent_id, agent_name, item_id, operation, decision, reason FROM activity LIMIT 0",
];

/// Agent token text. Debug is redacted. There is no `Serialize` impl.
/// Drop erases the text with `zeroize`.
pub struct AgentToken(String);

impl AgentToken {
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for AgentToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AgentToken([redacted])")
    }
}

impl Drop for AgentToken {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for AgentToken {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentSummary {
    pub id: u64,
    pub name: String,
    pub created_at: u64,
    pub revoked: bool,
    /// Unix time of the registration or of the last rotation.
    pub token_issued_at: u64,
    /// Unix time after which the token does not work: issue time plus the token lifetime.
    pub token_expires_at: u64,
}

impl AgentSummary {
    pub fn token_expired_at(&self, now: u64) -> bool {
        now >= self.token_expires_at
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantSummary {
    pub agent_id: u64,
    pub item_id: u64,
    pub operation: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Destination {
    pub item_id: u64,
    pub profile: String,
    pub base_url: String,
}

/// One vault item bound to one environment variable for agent processes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvBinding {
    pub item_id: u64,
    pub env_name: String,
    pub field: String,
    pub delivery: EnvDelivery,
}

/// What the variable holds in the process (ADR 0011).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum EnvDelivery {
    /// The real value (ADR 0006).
    #[default]
    Value,
    /// A placeholder. The run proxy puts the real value into requests to these hosts
    /// only: `host` (port 443) or `host:port`. A host covers its subdomains.
    Placeholder(Vec<String>),
}

impl EnvDelivery {
    /// The text for the history: "placeholder for api.example.com".
    pub fn history_text(&self) -> Option<String> {
        match self {
            Self::Value => None,
            Self::Placeholder(hosts) => Some(format!("placeholder for {}", hosts.join(", "))),
        }
    }
}

/// `host` or `host:port` of a placeholder variable, lowercase. The host has only
/// letters, digits, dots, and dashes. Returns the host and the port (443 by default).
pub fn parse_placeholder_host(text: &str) -> Option<(String, u16)> {
    let text = text.trim();
    let (host, port) = match text.rsplit_once(':') {
        Some((host, port)) => (host, port.parse::<u16>().ok().filter(|port| *port != 0)?),
        None => (text, 443),
    };
    let valid = !host.is_empty()
        && host.len() <= 253
        && !host.starts_with(['.', '-'])
        && !host.ends_with(['.', '-'])
        && !host.contains("..")
        && host
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-');
    valid.then(|| (host.to_owned(), port))
}

/// The stored text of the hosts: one normalized host per line.
fn checked_placeholder_hosts(hosts: &[String]) -> VaultResult<String> {
    if hosts.is_empty() || hosts.len() > MAX_PLACEHOLDER_HOSTS {
        return Err(err(VaultErrorKind::InvalidInput));
    }
    let mut lines: Vec<String> = Vec::with_capacity(hosts.len());
    for host in hosts {
        let (name, port) = parse_placeholder_host(host).ok_or(err(VaultErrorKind::InvalidInput))?;
        let line = if port == 443 {
            name
        } else {
            format!("{name}:{port}")
        };
        if !lines.contains(&line) {
            lines.push(line);
        }
    }
    Ok(lines.join("\n"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecMode {
    /// The owner approves each run.
    Ask,
    /// The bouncer decides. A clean run starts without a prompt. A risky run,
    /// or a run when the bouncer is unavailable, waits for the owner (ADR 0007).
    Bouncer,
}

impl ExecMode {
    /// Stored text. Schema version 3 stored "allow" for a run without a prompt.
    /// ADR 0007 puts those grants under the bouncer.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ask => "ask",
            Self::Bouncer => "allow",
        }
    }

    fn from_str(text: &str) -> VaultResult<Self> {
        match text {
            "ask" => Ok(Self::Ask),
            "allow" => Ok(Self::Bouncer),
            _ => Err(err(VaultErrorKind::Storage)),
        }
    }
}

macro_rules! declaration_enum {
    ($(#[$meta:meta])* $name:ident { $($variant:ident => $text:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
        pub enum $name { $($variant),+ }

        impl $name {
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];

            pub fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $text),+ }
            }

            pub fn parse(text: &str) -> VaultResult<Self> {
                match text { $($text => Ok(Self::$variant),)+ _ => Err(err(VaultErrorKind::InvalidInput)) }
            }
        }
    };
}

declaration_enum!(
    /// Where the credential acts.
    Environment { Local => "local", Development => "development", Staging => "staging", Production => "production" }
);
declaration_enum!(
    /// How much harm a misuse can do, in the owner's view.
    RiskLevel { Low => "low", Medium => "medium", High => "high" }
);
declaration_enum!(
    /// What the credential permits at the provider.
    Scope { ReadOnly => "read-only", ReadWrite => "read-write", Admin => "admin" }
);
declaration_enum!(
    /// Whether an action with the credential can be undone.
    Reversibility { Reversible => "reversible", Partial => "partial", Irreversible => "irreversible" }
);

/// Owner declaration for one item (ADR 0008). The bouncer uses it for each decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Declaration {
    pub project: String,
    pub environment: Environment,
    pub risk: RiskLevel,
    pub scope: Scope,
    pub reversibility: Reversibility,
}

impl Declaration {
    /// The text of a declaration event in the item history.
    pub(super) fn history_detail(&self, provider: Option<&str>) -> String {
        let mut text = format!(
            "{}, {} risk, {}, {}",
            self.environment.as_str(),
            self.risk.as_str(),
            self.scope.as_str(),
            self.reversibility.as_str()
        );
        if let Some(provider) = provider.filter(|provider| !provider.is_empty()) {
            text.push_str(&format!(", provider {provider}"));
        }
        text
    }

    /// A production credential. Every run with it waits for the owner (ADR 0010).
    pub fn is_production(&self) -> bool {
        self.environment == Environment::Production
    }

    /// Production, high risk, or irreversible: a run must not change state without the owner.
    pub fn is_sensitive(&self) -> bool {
        self.environment == Environment::Production
            || self.risk == RiskLevel::High
            || self.reversibility == Reversibility::Irreversible
    }
}

/// Owner rule for one process grant (ADR 0007). Stored as JSON in the vault.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ExecRule {
    /// The command must start with one of these, at a word boundary. Empty permits any command.
    pub allowed_prefixes: Vec<String>,
    /// A command that contains one of these words, without regard to case, is denied.
    pub forbidden_words: Vec<String>,
    /// Unix time after which the grant does not work.
    pub expires_at: Option<u64>,
    /// Maximum number of runs in one hour.
    pub max_runs_per_hour: Option<u32>,
    /// Owner instruction in plain text. The bouncer checks each request against it.
    pub instruction: String,
}

impl ExecRule {
    /// Trim and check the rule. Empty entries are removed.
    pub fn normalized(mut self) -> VaultResult<Self> {
        let clean = |list: Vec<String>| -> VaultResult<Vec<String>> {
            let list: Vec<String> = list
                .into_iter()
                .map(|entry| entry.trim().to_owned())
                .filter(|entry| !entry.is_empty())
                .collect();
            let bad = list.len() > MAX_RULE_ENTRIES
                || list.iter().any(|entry| {
                    entry.len() > MAX_RULE_ENTRY_BYTES || entry.chars().any(char::is_control)
                });
            if bad {
                Err(err(VaultErrorKind::InvalidInput))
            } else {
                Ok(list)
            }
        };
        self.allowed_prefixes = clean(self.allowed_prefixes)?;
        self.forbidden_words = clean(self.forbidden_words)?;
        self.instruction = self.instruction.trim().to_owned();
        if self.instruction.len() > MAX_INSTRUCTION_BYTES
            || self.instruction.contains('\0')
            || self.max_runs_per_hour == Some(0)
        {
            return Err(err(VaultErrorKind::InvalidInput));
        }
        Ok(self)
    }
}

/// Process access for one agent and one item, in one project directory or in any
/// folder (ADR 0012).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecGrant {
    pub agent_id: u64,
    pub item_id: u64,
    pub place: GrantPlace,
    pub mode: ExecMode,
    pub rule: ExecRule,
}

/// Where a process grant works.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GrantPlace {
    /// In this absolute directory and below it.
    Folder(String),
    /// In any working directory (ADR 0012). With a variable that holds the real
    /// value, each run waits for the owner.
    AnyFolder,
}

impl GrantPlace {
    /// The directory, or `None` for any folder.
    pub fn folder(&self) -> Option<&str> {
        match self {
            Self::Folder(dir) => Some(dir),
            Self::AnyFolder => None,
        }
    }

    /// "any folder" or the directory.
    pub fn describe(&self) -> &str {
        match self {
            Self::Folder(dir) => dir,
            Self::AnyFolder => "any folder",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActivityDecision {
    Allow,
    Deny,
    Error,
}

impl ActivityDecision {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
            Self::Error => "error",
        }
    }

    fn from_str(text: &str) -> VaultResult<Self> {
        match text {
            "allow" => Ok(Self::Allow),
            "deny" => Ok(Self::Deny),
            "error" => Ok(Self::Error),
            _ => Err(err(VaultErrorKind::Storage)),
        }
    }
}

/// One activity entry to store. Text must not contain secret values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewActivity {
    pub agent_id: Option<u64>,
    pub agent_name: String,
    pub item_id: Option<u64>,
    pub operation: String,
    pub decision: ActivityDecision,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivityRecord {
    pub id: u64,
    pub at: u64,
    pub agent_id: Option<u64>,
    pub agent_name: String,
    pub item_id: Option<u64>,
    pub operation: String,
    pub decision: ActivityDecision,
    pub reason: String,
}

impl Vault {
    /// Register an agent. The returned token is the only copy outside the vault.
    pub fn register_agent(&mut self, name: &str) -> VaultResult<(AgentSummary, AgentToken)> {
        let name = checked_text(name.trim(), MAX_AGENT_NAME_BYTES)?.to_owned();
        let token = Zeroizing::new(fresh_epoch()?);
        let at = now_unix();
        let lifetime = self.token_lifetime_days()?;
        let conn = self.conn_mut()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| err(VaultErrorKind::Storage))?;
        tx.execute(
            "INSERT INTO agent (name, token, created_at, revoked_at, token_issued_at)
             VALUES (?1, ?2, ?3, NULL, ?3)",
            (name.as_str(), token.as_slice(), to_sql_time(at)?),
        )
        .map_err(|_| err(VaultErrorKind::Storage))?;
        let id = to_public_id(tx.last_insert_rowid())?;
        tx.commit().map_err(|_| err(VaultErrorKind::Storage))?;
        let summary = AgentSummary {
            id,
            name,
            created_at: at,
            revoked: false,
            token_issued_at: at,
            token_expires_at: expiry(at, lifetime),
        };
        Ok((summary, AgentToken(format_token(&token))))
    }

    pub fn list_agents(&self) -> VaultResult<Vec<AgentSummary>> {
        let lifetime = self.token_lifetime_days()?;
        let conn = self.conn_ref()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, name, created_at, revoked_at, token_issued_at FROM agent ORDER BY id ASC",
            )
            .map_err(|_| err(VaultErrorKind::Storage))?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, Option<i64>>(3)?,
                    row.get::<_, i64>(4)?,
                ))
            })
            .map_err(|_| err(VaultErrorKind::Storage))?;
        let mut agents = Vec::new();
        for row in rows {
            let (id, name, created_at, revoked_at, issued_at) =
                row.map_err(|_| err(VaultErrorKind::Storage))?;
            let issued_at = from_sql_time(issued_at)?;
            agents.push(AgentSummary {
                id: to_public_id(id)?,
                name,
                created_at: from_sql_time(created_at)?,
                revoked: revoked_at.is_some(),
                token_issued_at: issued_at,
                token_expires_at: expiry(issued_at, lifetime),
            });
        }
        Ok(agents)
    }

    /// Days that a token works after Apassy issues it (goal item P1). The default is 30.
    pub fn token_lifetime_days(&self) -> VaultResult<u32> {
        let days: i64 = self
            .conn_ref()?
            .query_row(
                "SELECT token_lifetime_days FROM vault_meta WHERE id = 1",
                [],
                |row| row.get(0),
            )
            .map_err(|_| err(VaultErrorKind::Storage))?;
        u32::try_from(days)
            .ok()
            .filter(|days| (1..=MAX_TOKEN_LIFETIME_DAYS).contains(days))
            .ok_or_else(|| err(VaultErrorKind::Storage))
    }

    /// Change the token lifetime, 1 to 365 days. The new lifetime applies to every
    /// token from its issue time, so a shorter lifetime can end a token at once.
    pub fn set_token_lifetime_days(&mut self, days: u32) -> VaultResult<()> {
        if !(1..=MAX_TOKEN_LIFETIME_DAYS).contains(&days) {
            return Err(err(VaultErrorKind::InvalidInput));
        }
        self.conn_mut()?
            .execute(
                "UPDATE vault_meta SET token_lifetime_days = ?1 WHERE id = 1",
                [i64::from(days)],
            )
            .map_err(|_| err(VaultErrorKind::Storage))?;
        Ok(())
    }

    /// Give an active agent a new token. The old token stops working at once. The
    /// returned token is the only copy outside the vault. An expired agent can rotate.
    /// A cloud agent (schema 26) has no vault token to give: `InvalidInput`; its token is
    /// the node's.
    pub fn rotate_agent_token(&mut self, agent_id: u64) -> VaultResult<AgentToken> {
        let sql_id = to_sql_id(agent_id)?;
        let token = Zeroizing::new(fresh_epoch()?);
        let at = to_sql_time(now_unix())?;
        let conn = self.conn_mut()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| err(VaultErrorKind::Storage))?;
        require_active_agent(&tx, sql_id)?;
        let kind: String = tx
            .query_row("SELECT kind FROM agent WHERE id = ?1", [sql_id], |row| {
                row.get(0)
            })
            .map_err(|_| err(VaultErrorKind::Storage))?;
        if kind != "local" {
            return Err(err(VaultErrorKind::InvalidInput));
        }
        tx.execute(
            "UPDATE agent SET token = ?1, token_issued_at = ?2 WHERE id = ?3 AND revoked_at IS NULL",
            (token.as_slice(), at, sql_id),
        )
        .map_err(|_| err(VaultErrorKind::Storage))?;
        tx.commit().map_err(|_| err(VaultErrorKind::Storage))?;
        Ok(AgentToken(format_token(&token)))
    }

    /// Revoke an agent. Its token stops working at once. Its grants are removed.
    pub fn revoke_agent(&mut self, agent_id: u64) -> VaultResult<()> {
        let sql_id = to_sql_id(agent_id)?;
        let at = to_sql_time(now_unix())?;
        let conn = self.conn_mut()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| err(VaultErrorKind::Storage))?;
        let changed = tx
            .execute(
                "UPDATE agent SET revoked_at = ?1 WHERE id = ?2 AND revoked_at IS NULL",
                (at, sql_id),
            )
            .map_err(|_| err(VaultErrorKind::Storage))?;
        if changed == 0 {
            let exists: Option<i64> = tx
                .query_row("SELECT id FROM agent WHERE id = ?1", [sql_id], |row| {
                    row.get(0)
                })
                .optional()
                .map_err(|_| err(VaultErrorKind::Storage))?;
            if exists.is_none() {
                return Err(err(VaultErrorKind::NotFound));
            }
        }
        tx.execute("DELETE FROM grant_rule WHERE agent_id = ?1", [sql_id])
            .map_err(|_| err(VaultErrorKind::Storage))?;
        tx.execute("DELETE FROM exec_grant WHERE agent_id = ?1", [sql_id])
            .map_err(|_| err(VaultErrorKind::Storage))?;
        tx.execute("UPDATE agent SET see_all = 0 WHERE id = ?1", [sql_id])
            .map_err(|_| err(VaultErrorKind::Storage))?;
        tx.execute("DELETE FROM access_request WHERE agent_id = ?1", [sql_id])
            .map_err(|_| err(VaultErrorKind::Storage))?;
        super::learning::forget_agent(&tx, sql_id)?;
        tx.commit().map_err(|_| err(VaultErrorKind::Storage))
    }

    /// Find the active agent for a token that has not expired. Every stored token is
    /// compared in constant time. An expired token gives [`VaultErrorKind::Expired`].
    pub fn authenticate_agent(&self, token: &str) -> VaultResult<AgentSummary> {
        let agent = self.identify_agent(token)?;
        if agent.token_expired_at(now_unix()) {
            Err(err(VaultErrorKind::Expired))
        } else {
            Ok(agent)
        }
    }

    /// Find the active agent for a token, also when the token expired. The broker uses
    /// it to name the agent in the refusal. Use [`Vault::authenticate_agent`] for access.
    /// Only a local agent has a vault token: the random token of a cloud agent (schema
    /// 26) is never compared.
    pub fn identify_agent(&self, token: &str) -> VaultResult<AgentSummary> {
        let presented =
            Zeroizing::new(parse_token(token).ok_or_else(|| err(VaultErrorKind::NotFound))?);
        let lifetime = self.token_lifetime_days()?;
        let conn = self.conn_ref()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, name, token, created_at, token_issued_at FROM agent
                 WHERE revoked_at IS NULL AND kind = 'local'",
            )
            .map_err(|_| err(VaultErrorKind::Storage))?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, i64>(4)?,
                ))
            })
            .map_err(|_| err(VaultErrorKind::Storage))?;
        let mut found = None;
        for row in rows {
            let (id, name, stored, created_at, issued_at) =
                row.map_err(|_| err(VaultErrorKind::Storage))?;
            let stored = Zeroizing::new(stored);
            if constant_time_eq(&stored, &presented) && found.is_none() {
                let issued_at = from_sql_time(issued_at)?;
                found = Some(AgentSummary {
                    id: to_public_id(id)?,
                    name,
                    created_at: from_sql_time(created_at)?,
                    revoked: false,
                    token_issued_at: issued_at,
                    token_expires_at: expiry(issued_at, lifetime),
                });
            }
        }
        found.ok_or_else(|| err(VaultErrorKind::NotFound))
    }

    /// Permit or remove one named operation for one agent and one item.
    pub fn set_grant(
        &mut self,
        agent_id: u64,
        item_id: u64,
        operation: &str,
        allowed: bool,
    ) -> VaultResult<()> {
        let agent = to_sql_id(agent_id)?;
        let item = to_sql_id(item_id)?;
        let operation = checked_identifier(operation, MAX_OPERATION_BYTES)?;
        let at = to_sql_time(now_unix())?;
        let conn = self.conn_mut()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| err(VaultErrorKind::Storage))?;
        let changed = if allowed {
            require_active_agent(&tx, agent)?;
            require_item(&tx, item)?;
            tx.execute(
                "INSERT OR IGNORE INTO grant_rule (agent_id, item_id, operation, created_at)
                 VALUES (?1, ?2, ?3, ?4)",
                (agent, item, operation, at),
            )
            .map_err(|_| err(VaultErrorKind::Storage))?
        } else {
            tx.execute(
                "DELETE FROM grant_rule WHERE agent_id = ?1 AND item_id = ?2 AND operation = ?3",
                (agent, item, operation),
            )
            .map_err(|_| err(VaultErrorKind::Storage))?
        };
        if changed > 0 {
            let kind = if allowed {
                ItemEventKind::OperationAllowed
            } else {
                ItemEventKind::OperationRemoved
            };
            let detail = format!("{} · {operation}", history::agent_name(&tx, agent)?);
            history::record(&tx, item, kind, &detail)?;
        }
        tx.commit().map_err(|_| err(VaultErrorKind::Storage))
    }

    pub fn grants_for_agent(&self, agent_id: u64) -> VaultResult<Vec<GrantSummary>> {
        let agent = to_sql_id(agent_id)?;
        let conn = self.conn_ref()?;
        let mut stmt = conn
            .prepare(
                "SELECT item_id, operation FROM grant_rule WHERE agent_id = ?1
                 ORDER BY item_id ASC, operation ASC",
            )
            .map_err(|_| err(VaultErrorKind::Storage))?;
        let rows = stmt
            .query_map([agent], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|_| err(VaultErrorKind::Storage))?;
        let mut grants = Vec::new();
        for row in rows {
            let (item_id, operation) = row.map_err(|_| err(VaultErrorKind::Storage))?;
            grants.push(GrantSummary {
                agent_id,
                item_id: to_public_id(item_id)?,
                operation,
            });
        }
        Ok(grants)
    }

    pub fn has_grant(&self, agent_id: u64, item_id: u64, operation: &str) -> VaultResult<bool> {
        let agent = to_sql_id(agent_id)?;
        let item = to_sql_id(item_id)?;
        let conn = self.conn_ref()?;
        let found: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM grant_rule
                 JOIN agent ON agent.id = grant_rule.agent_id
                 WHERE grant_rule.agent_id = ?1 AND grant_rule.item_id = ?2
                   AND grant_rule.operation = ?3 AND agent.revoked_at IS NULL",
                (agent, item, operation),
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| err(VaultErrorKind::Storage))?;
        Ok(found.is_some())
    }

    /// Register the connector destination for an item. The broker checks the profile and URL form.
    pub fn set_destination(
        &mut self,
        item_id: u64,
        profile: &str,
        base_url: &str,
    ) -> VaultResult<()> {
        let item = to_sql_id(item_id)?;
        let profile = checked_identifier(profile, MAX_PROFILE_BYTES)?;
        let base_url = checked_text(base_url.trim(), MAX_BASE_URL_BYTES)?;
        let conn = self.conn_mut()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| err(VaultErrorKind::Storage))?;
        require_item(&tx, item)?;
        tx.execute(
            "INSERT INTO destination (item_id, profile, base_url) VALUES (?1, ?2, ?3)
             ON CONFLICT(item_id) DO UPDATE SET profile = excluded.profile, base_url = excluded.base_url",
            (item, profile, base_url),
        )
        .map_err(|_| err(VaultErrorKind::Storage))?;
        history::record(&tx, item, ItemEventKind::Connector, base_url)?;
        tx.commit().map_err(|_| err(VaultErrorKind::Storage))
    }

    /// Remove the destination and every grant for the item.
    pub fn clear_destination(&mut self, item_id: u64) -> VaultResult<()> {
        let item = to_sql_id(item_id)?;
        let conn = self.conn_mut()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| err(VaultErrorKind::Storage))?;
        let removed = tx
            .execute("DELETE FROM destination WHERE item_id = ?1", [item])
            .map_err(|_| err(VaultErrorKind::Storage))?;
        tx.execute("DELETE FROM grant_rule WHERE item_id = ?1", [item])
            .map_err(|_| err(VaultErrorKind::Storage))?;
        if removed > 0 {
            history::record(&tx, item, ItemEventKind::ConnectorRemoved, "")?;
        }
        tx.commit().map_err(|_| err(VaultErrorKind::Storage))
    }

    pub fn destination(&self, item_id: u64) -> VaultResult<Option<Destination>> {
        let item = to_sql_id(item_id)?;
        let conn = self.conn_ref()?;
        let row = conn
            .query_row(
                "SELECT profile, base_url FROM destination WHERE item_id = ?1",
                [item],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )
            .optional()
            .map_err(|_| err(VaultErrorKind::Storage))?;
        Ok(row.map(|(profile, base_url)| Destination {
            item_id,
            profile,
            base_url,
        }))
    }

    /// Bind an item to an environment variable with the real value. `field` must be
    /// a secret field of the item.
    pub fn set_env_binding(
        &mut self,
        item_id: u64,
        env_name: &str,
        field: &str,
    ) -> VaultResult<()> {
        self.set_env_binding_with(item_id, env_name, field, &EnvDelivery::Value)
    }

    /// Bind an item to an environment variable with a delivery mode (ADR 0011). The
    /// contents of a file are refused, as a passkey field is.
    pub fn set_env_binding_with(
        &mut self,
        item_id: u64,
        env_name: &str,
        field: &str,
        delivery: &EnvDelivery,
    ) -> VaultResult<()> {
        let item = to_sql_id(item_id)?;
        // A passkey field never goes to a process.
        if super::types::is_passkey_field(field) {
            return Err(err(VaultErrorKind::InvalidInput));
        }
        let automatic_name = format!("APASSY_ITEM_{item_id}");
        let env_name = env_name.trim();
        let env_name = if env_name.is_empty() || env_name == automatic_name {
            // An empty stored name means automatic delivery. Item IDs are local
            // to each device, so a synced setting must not store a derived name.
            ""
        } else {
            checked_env_name(env_name)?
        };
        let hosts = match delivery {
            EnvDelivery::Value => None,
            EnvDelivery::Placeholder(hosts) => Some(checked_placeholder_hosts(hosts)?),
        };
        let conn = self.conn_mut()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| err(VaultErrorKind::Storage))?;
        require_item(&tx, item)?;
        let secret: Option<i64> = tx
            .query_row(
                "SELECT secret FROM item_field WHERE item_id = ?1 AND name = ?2",
                (item, field),
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| err(VaultErrorKind::Storage))?;
        // The contents of a file never go to a process.
        if secret != Some(1) || (field == FILE_CONTENTS_FIELD && is_structured_file(&tx, item)?) {
            return Err(err(VaultErrorKind::InvalidInput));
        }
        let taken: Option<i64> = tx
            .query_row(
                "SELECT item_id FROM env_binding
                 WHERE ?1 != '' AND env_name = ?1 AND item_id != ?2",
                (env_name, item),
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| err(VaultErrorKind::Storage))?;
        if taken.is_some() {
            return Err(err(VaultErrorKind::AlreadyExists));
        }
        let changed = tx
            .execute(
                "INSERT INTO env_binding (item_id, env_name, field, placeholder_hosts)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(item_id) DO UPDATE SET env_name = excluded.env_name,
                 field = excluded.field, placeholder_hosts = excluded.placeholder_hosts
             WHERE env_binding.env_name IS NOT excluded.env_name
                OR env_binding.field IS NOT excluded.field
                OR env_binding.placeholder_hosts IS NOT excluded.placeholder_hosts",
                (item, env_name, field, hosts.as_deref()),
            )
            .map_err(|_| err(VaultErrorKind::Storage))?;
        if changed == 0 {
            return Ok(());
        }
        let display_name = if env_name.is_empty() {
            "Automatic"
        } else {
            env_name
        };
        let detail = match &hosts {
            None => display_name.to_owned(),
            Some(hosts) => format!(
                "{display_name}, placeholder for {}",
                hosts.split('\n').collect::<Vec<_>>().join(", ")
            ),
        };
        history::record(&tx, item, ItemEventKind::Variable, &detail)?;
        tx.commit().map_err(|_| err(VaultErrorKind::Storage))
    }

    /// Remove the binding and every process grant for the item.
    pub fn clear_env_binding(&mut self, item_id: u64) -> VaultResult<()> {
        let item = to_sql_id(item_id)?;
        let conn = self.conn_mut()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| err(VaultErrorKind::Storage))?;
        let removed = tx
            .execute("DELETE FROM env_binding WHERE item_id = ?1", [item])
            .map_err(|_| err(VaultErrorKind::Storage))?;
        tx.execute("DELETE FROM exec_grant WHERE item_id = ?1", [item])
            .map_err(|_| err(VaultErrorKind::Storage))?;
        if removed > 0 {
            history::record(&tx, item, ItemEventKind::VariableRemoved, "")?;
        }
        tx.commit().map_err(|_| err(VaultErrorKind::Storage))
    }

    /// The stored binding of the item. A binding of the contents of a file, from an older
    /// version or a synced copy, has no effect ([`Vault::process_binding`]), so it is not
    /// given: no list or form shows a variable that no process gets.
    pub fn env_binding(&self, item_id: u64) -> VaultResult<Option<EnvBinding>> {
        let item = to_sql_id(item_id)?;
        let conn = self.conn_ref()?;
        let row = conn
            .query_row(
                "SELECT env_name, field, placeholder_hosts FROM env_binding WHERE item_id = ?1",
                [item],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, Option<String>>(2)?,
                    ))
                },
            )
            .optional()
            .map_err(|_| err(VaultErrorKind::Storage))?;
        if let Some((_, field, _)) = &row
            && field == FILE_CONTENTS_FIELD
            && is_structured_file(conn, item)?
        {
            return Ok(None);
        }
        Ok(row.map(|(env_name, field, hosts)| EnvBinding {
            item_id,
            env_name: process_env_name(item_id, env_name),
            field,
            delivery: match hosts {
                None => EnvDelivery::Value,
                Some(hosts) => EnvDelivery::Placeholder(hosts.lines().map(str::to_owned).collect()),
            },
        }))
    }

    /// Whether the item is a file of the apps ([`is_structured_file`]). No contents are read.
    pub(crate) fn is_file_item(&self, item_id: u64) -> VaultResult<bool> {
        is_structured_file(self.conn_ref()?, to_sql_id(item_id)?)
    }

    /// Whether `field` holds the contents of a file. No contents are read.
    pub(crate) fn is_file_contents(&self, item_id: u64, field: &str) -> VaultResult<bool> {
        Ok(field == FILE_CONTENTS_FIELD && self.is_file_item(item_id)?)
    }

    /// Whether `field` holds the contents of a file and is longer than each other field may
    /// be ([`MAX_FIELD_VALUE_BYTES`]). `octet_length` takes the length from the header of
    /// the row, so no contents are read.
    pub fn is_long_file_contents(&self, item_id: u64, field: &str) -> VaultResult<bool> {
        if !self.is_file_contents(item_id, field)? {
            return Ok(false);
        }
        let len: i64 = self
            .conn_ref()?
            .query_row(
                "SELECT octet_length(value) FROM item_field
                 WHERE item_id = ?1 AND name = ?2 AND secret = 1",
                (to_sql_id(item_id)?, FILE_CONTENTS_FIELD),
                |row| row.get(0),
            )
            .map_err(|_| err(VaultErrorKind::Storage))?;
        Ok(usize::try_from(len).is_ok_and(|len| len > MAX_FIELD_VALUE_BYTES))
    }

    /// Resolve process metadata without returning values. A usable stored binding
    /// takes precedence; OTP seeds, passkeys, and the contents of a file are excluded even
    /// when selected. Otherwise a supported ordinary secret gets an automatic name. A file
    /// gets none: its other secrets, such as the file name, are not a credential.
    pub fn process_binding(&self, item_id: u64) -> VaultResult<Option<EnvBinding>> {
        process_binding_in(self.conn_ref()?, to_sql_id(item_id)?)
    }

    /// Active credentials with at least one nonempty secret field. The owner can
    /// select a process field for an item that has several possible fields.
    pub fn agent_credentials(&self) -> VaultResult<Vec<(u64, String)>> {
        let mut statement = self
            .conn_ref()?
            .prepare(
                "SELECT id, title FROM item
                 WHERE id NOT IN (SELECT item_id FROM item_archive)
                 AND EXISTS (SELECT 1 FROM item_field
                     WHERE item_id = item.id AND secret = 1 AND length(value) > 0)
                 ORDER BY title COLLATE NOCASE, id",
            )
            .map_err(|_| err(VaultErrorKind::Storage))?;
        let rows = statement
            .query_map([], |row| Ok((row.get::<_, i64>(0)?, row.get(1)?)))
            .map_err(|_| err(VaultErrorKind::Storage))?;
        rows.map(|row| {
            let (id, title) = row.map_err(|_| err(VaultErrorKind::Storage))?;
            Ok((to_public_id(id)?, title))
        })
        .collect()
    }

    /// Give or change process access. `project_dir` must be an absolute path.
    pub fn set_exec_grant(
        &mut self,
        agent_id: u64,
        item_id: u64,
        project_dir: &str,
        mode: ExecMode,
    ) -> VaultResult<()> {
        self.set_exec_grants(
            agent_id,
            &[item_id],
            &GrantPlace::Folder(project_dir.to_owned()),
            mode,
        )
    }

    /// Give or change process access to several items in one transaction (ADR 0012).
    /// Each item needs a usable secret field. When one item fails, no grant changes.
    /// An open access request of the agent for an item is granted with it.
    pub fn set_exec_grants(
        &mut self,
        agent_id: u64,
        item_ids: &[u64],
        place: &GrantPlace,
        mode: ExecMode,
    ) -> VaultResult<()> {
        self.set_exec_grants_for_request(agent_id, item_ids, place, mode, None)
    }

    pub(crate) fn set_exec_grants_for_request(
        &mut self,
        agent_id: u64,
        item_ids: &[u64],
        place: &GrantPlace,
        mode: ExecMode,
        request: Option<u64>,
    ) -> VaultResult<()> {
        let unique: std::collections::BTreeSet<u64> = item_ids.iter().copied().collect();
        if item_ids.is_empty() || item_ids.len() > MAX_GRANT_ITEMS || unique.len() != item_ids.len()
        {
            return Err(err(VaultErrorKind::InvalidInput));
        }
        let agent = to_sql_id(agent_id)?;
        let items = item_ids
            .iter()
            .map(|id| to_sql_id(*id))
            .collect::<VaultResult<Vec<i64>>>()?;
        let (project_dir, any_folder) = match place {
            GrantPlace::Folder(dir) => {
                let dir = checked_text(dir.trim(), MAX_PROJECT_DIR_BYTES)?;
                if !dir.starts_with('/') {
                    return Err(err(VaultErrorKind::InvalidInput));
                }
                (dir.to_owned(), 0i64)
            }
            GrantPlace::AnyFolder => (String::new(), 1i64),
        };
        let at = to_sql_time(now_unix())?;
        self.expire_scoped_access_requests()?;
        let scoped: Vec<_> = self
            .scoped_access_requests()?
            .into_iter()
            .filter(|r| {
                r.state == "open"
                    && r.card.card.agent.id == agent_id.to_string()
                    && r.card
                        .card
                        .item
                        .local_id
                        .parse::<u64>()
                        .is_ok_and(|id| item_ids.contains(&id))
            })
            .collect();
        let conn = self.conn_mut()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| err(VaultErrorKind::Storage))?;
        if let Some(id) = request {
            if item_ids.len() != 1 {
                return Err(err(VaultErrorKind::InvalidInput));
            }
            let open:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM access_request WHERE id=?1 AND agent_id=?2 AND item_id=?3 AND state='open')",
                (to_sql_id(id)?,agent,items[0]),|r|r.get(0)).map_err(|_|err(VaultErrorKind::Storage))?;
            if !open {
                return Err(err(VaultErrorKind::Conflict));
            }
        }
        require_active_agent(&tx, agent)?;
        // ADR 0025: the mode of a grant approves nothing, so the history does not name it.
        let detail = format!(
            "{} · {}",
            history::agent_name(&tx, agent)?,
            place.describe().trim()
        );
        for item in items {
            require_item(&tx, item)?;
            if process_binding_in(&tx, item)?.is_none() {
                return Err(err(VaultErrorKind::InvalidInput));
            }
            tx.execute(
                "INSERT INTO exec_grant (agent_id, item_id, project_dir, mode, created_at, any_folder)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(agent_id, item_id) DO UPDATE SET
                     project_dir = excluded.project_dir, mode = excluded.mode,
                     any_folder = excluded.any_folder",
                (agent, item, project_dir.as_str(), mode.as_str(), at, any_folder),
            )
            .map_err(|_| err(VaultErrorKind::Storage))?;
            tx.execute(
                "UPDATE access_request SET state = 'granted', decided_at = ?1
                 WHERE agent_id = ?2 AND item_id = ?3 AND state = 'open'",
                (at, agent, item),
            )
            .map_err(|_| err(VaultErrorKind::Storage))?;
            history::record(&tx, item, ItemEventKind::AccessGiven, &detail)?;
        }
        for r in scoped {
            use crate::questions::access_request::{DeviceKind, Outcome, Receipt, ReceiptChoice};
            let c = &r.card.card;
            let receipt = Receipt {
                vault_id: c.vault_id.clone(),
                team_id: c.team_id.clone(),
                qid: c.qid.clone(),
                request_id: c.request_id.clone(),
                asker: c.asker.device.clone(),
                digest: r.card.digest.clone(),
                outcome: Outcome::GrantedOnMac,
                answered_by: Some(c.asker.device.clone()),
                device_name: Some(c.asker.name.clone()),
                device_kind: Some(DeviceKind::Mac),
                kind: Some(ReceiptChoice::GrantOnMac),
                grant_expires_at: None,
                at: now_unix(),
                expires_at: c.expires_at,
            };
            tx.execute(
                "UPDATE access_request_v1 SET receipt=?2,check_method='fresh_local_grant' WHERE id=?1",
                (
                    to_sql_id(r.id)?,
                    serde_json::to_vec(&receipt).map_err(|_| err(VaultErrorKind::Storage))?,
                ),
            )
            .map_err(|_| err(VaultErrorKind::Storage))?;
        }
        tx.commit().map_err(|_| err(VaultErrorKind::Storage))
    }

    pub fn remove_exec_grant(&mut self, agent_id: u64, item_id: u64) -> VaultResult<()> {
        let agent = to_sql_id(agent_id)?;
        let item = to_sql_id(item_id)?;
        let conn = self.conn_mut()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| err(VaultErrorKind::Storage))?;
        let removed = tx
            .execute(
                "DELETE FROM exec_grant WHERE agent_id = ?1 AND item_id = ?2",
                (agent, item),
            )
            .map_err(|_| err(VaultErrorKind::Storage))?;
        if removed > 0 {
            let detail = history::agent_name(&tx, agent)?;
            history::record(&tx, item, ItemEventKind::AccessRemoved, &detail)?;
        }
        tx.commit().map_err(|_| err(VaultErrorKind::Storage))
    }

    /// Process grants of an active agent. A revoked agent has none.
    pub fn exec_grants_for_agent(&self, agent_id: u64) -> VaultResult<Vec<ExecGrant>> {
        let agent = to_sql_id(agent_id)?;
        let conn = self.conn_ref()?;
        let mut stmt = conn
            .prepare(
                "SELECT exec_grant.item_id, exec_grant.project_dir, exec_grant.mode, exec_grant.rule,
                     exec_grant.any_folder
                 FROM exec_grant JOIN agent ON agent.id = exec_grant.agent_id
                 WHERE exec_grant.agent_id = ?1 AND agent.revoked_at IS NULL
                 ORDER BY exec_grant.item_id ASC",
            )
            .map_err(|_| err(VaultErrorKind::Storage))?;
        let rows = stmt
            .query_map([agent], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, i64>(4)?,
                ))
            })
            .map_err(|_| err(VaultErrorKind::Storage))?;
        let mut grants = Vec::new();
        for row in rows {
            let (item_id, project_dir, mode, rule, any_folder) =
                row.map_err(|_| err(VaultErrorKind::Storage))?;
            grants.push(ExecGrant {
                agent_id,
                item_id: to_public_id(item_id)?,
                place: if any_folder == 1 {
                    GrantPlace::AnyFolder
                } else {
                    GrantPlace::Folder(project_dir)
                },
                mode: ExecMode::from_str(&mode)?,
                rule: serde_json::from_str(&rule).map_err(|_| err(VaultErrorKind::Storage))?,
            });
        }
        Ok(grants)
    }

    /// Set or replace the declaration of an item.
    pub fn set_declaration(&mut self, item_id: u64, declaration: &Declaration) -> VaultResult<()> {
        let item = to_sql_id(item_id)?;
        let project = checked_text(declaration.project.trim(), MAX_PROJECT_BYTES)?;
        let conn = self.conn_mut()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| err(VaultErrorKind::Storage))?;
        require_item(&tx, item)?;
        tx.execute(
            "INSERT INTO declaration (item_id, project, environment, risk, scope, reversibility)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(item_id) DO UPDATE SET project = excluded.project,
                 environment = excluded.environment, risk = excluded.risk,
                 scope = excluded.scope, reversibility = excluded.reversibility",
            (
                item,
                project,
                declaration.environment.as_str(),
                declaration.risk.as_str(),
                declaration.scope.as_str(),
                declaration.reversibility.as_str(),
            ),
        )
        .map_err(|_| err(VaultErrorKind::Storage))?;
        history::record(
            &tx,
            item,
            ItemEventKind::Declaration,
            &declaration.history_detail(None),
        )?;
        tx.commit().map_err(|_| err(VaultErrorKind::Storage))
    }

    pub fn declaration(&self, item_id: u64) -> VaultResult<Option<Declaration>> {
        let item = to_sql_id(item_id)?;
        let row = self
            .conn_ref()?
            .query_row(
                "SELECT project, environment, risk, scope, reversibility FROM declaration WHERE item_id = ?1",
                [item],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                    ))
                },
            )
            .optional()
            .map_err(|_| err(VaultErrorKind::Storage))?;
        let Some((project, environment, risk, scope, reversibility)) = row else {
            return Ok(None);
        };
        let storage = |_| err(VaultErrorKind::Storage);
        Ok(Some(Declaration {
            project,
            environment: Environment::parse(&environment).map_err(storage)?,
            risk: RiskLevel::parse(&risk).map_err(storage)?,
            scope: Scope::parse(&scope).map_err(storage)?,
            reversibility: Reversibility::parse(&reversibility).map_err(storage)?,
        }))
    }

    /// Replace the rule of a process grant. The grant must exist.
    pub fn set_exec_rule(
        &mut self,
        agent_id: u64,
        item_id: u64,
        rule: ExecRule,
    ) -> VaultResult<()> {
        let agent = to_sql_id(agent_id)?;
        let item = to_sql_id(item_id)?;
        let rule =
            serde_json::to_string(&rule.normalized()?).map_err(|_| err(VaultErrorKind::Storage))?;
        let conn = self.conn_mut()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| err(VaultErrorKind::Storage))?;
        let changed = tx
            .execute(
                "UPDATE exec_grant SET rule = ?1 WHERE agent_id = ?2 AND item_id = ?3",
                (rule, agent, item),
            )
            .map_err(|_| err(VaultErrorKind::Storage))?;
        if changed == 0 {
            return Err(err(VaultErrorKind::NotFound));
        }
        let detail = history::agent_name(&tx, agent)?;
        history::record(&tx, item, ItemEventKind::RuleChanged, &detail)?;
        tx.commit().map_err(|_| err(VaultErrorKind::Storage))
    }

    /// Items from a restored backup whose agent settings the owner did not confirm yet
    /// (goal item V4). Ascending item IDs.
    pub fn items_needing_review(&self) -> VaultResult<Vec<u64>> {
        let conn = self.conn_ref()?;
        let mut stmt = conn
            .prepare("SELECT item_id FROM restore_review ORDER BY item_id ASC")
            .map_err(|_| err(VaultErrorKind::Storage))?;
        let rows = stmt
            .query_map([], |row| row.get::<_, i64>(0))
            .map_err(|_| err(VaultErrorKind::Storage))?;
        let mut items = Vec::new();
        for row in rows {
            items.push(to_public_id(
                row.map_err(|_| err(VaultErrorKind::Storage))?,
            )?);
        }
        Ok(items)
    }

    /// The item came from a restored backup, and the owner did not confirm its agent settings.
    pub fn needs_review(&self, item_id: u64) -> VaultResult<bool> {
        let item = to_sql_id(item_id)?;
        let found: Option<i64> = self
            .conn_ref()?
            .query_row(
                "SELECT item_id FROM restore_review WHERE item_id = ?1",
                [item],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| err(VaultErrorKind::Storage))?;
        Ok(found.is_some())
    }

    /// The owner confirms the declaration, the environment variable, and the connector of
    /// a restored item. Agents can use the item again. A second call changes nothing.
    pub fn confirm_review(&mut self, item_id: u64) -> VaultResult<()> {
        let item = to_sql_id(item_id)?;
        let conn = self.conn_mut()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| err(VaultErrorKind::Storage))?;
        require_item(&tx, item)?;
        let confirmed = tx
            .execute("DELETE FROM restore_review WHERE item_id = ?1", [item])
            .map_err(|_| err(VaultErrorKind::Storage))?;
        if confirmed > 0 {
            history::record(&tx, item, ItemEventKind::ReviewConfirmed, "")?;
        }
        tx.commit().map_err(|_| err(VaultErrorKind::Storage))
    }

    /// Record that a run started. The hourly limit counts these entries.
    pub fn record_run(&mut self, agent_id: u64, item_id: u64) -> VaultResult<()> {
        let agent = to_sql_id(agent_id)?;
        let item = to_sql_id(item_id)?;
        let at = to_sql_time(now_unix())?;
        let conn = self.conn_mut()?;
        conn.execute(
            "INSERT INTO run_log (agent_id, item_id, at) VALUES (?1, ?2, ?3)",
            (agent, item, at),
        )
        .map_err(|_| err(VaultErrorKind::Storage))?;
        conn.execute("DELETE FROM run_log WHERE at < ?1", [at - 7200])
            .map_err(|_| err(VaultErrorKind::Storage))?;
        Ok(())
    }

    /// Runs in the last hour for one agent and one item.
    pub fn runs_in_last_hour(&self, agent_id: u64, item_id: u64) -> VaultResult<u32> {
        let agent = to_sql_id(agent_id)?;
        let item = to_sql_id(item_id)?;
        let since = to_sql_time(now_unix())? - 3600;
        let count: i64 = self
            .conn_ref()?
            .query_row(
                "SELECT COUNT(*) FROM run_log WHERE agent_id = ?1 AND item_id = ?2 AND at > ?3",
                (agent, item, since),
                |row| row.get(0),
            )
            .map_err(|_| err(VaultErrorKind::Storage))?;
        u32::try_from(count).map_err(|_| err(VaultErrorKind::Storage))
    }

    pub fn record_activity(&mut self, entry: &NewActivity) -> VaultResult<()> {
        self.record_activity_for_items(entry, &[])
    }

    /// Record an entry for a request with several items. `entry.item_id` is the first
    /// item. `extra_items` are the others: the history of each item shows the entry.
    pub fn record_activity_for_items(
        &mut self,
        entry: &NewActivity,
        extra_items: &[u64],
    ) -> VaultResult<()> {
        let agent_id = entry.agent_id.map(to_sql_id).transpose()?;
        let item_id = entry.item_id.map(to_sql_id).transpose()?;
        let agent_name = truncate_text(&entry.agent_name, MAX_AGENT_NAME_BYTES);
        let operation = truncate_text(&entry.operation, MAX_OPERATION_BYTES);
        let reason = truncate_text(&entry.reason, MAX_ACTIVITY_REASON_BYTES);
        let at = to_sql_time(now_unix())?;
        let conn = self.conn_mut()?;
        conn.execute(
            "INSERT INTO activity (at, agent_id, agent_name, item_id, operation, decision, reason)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            (
                at,
                agent_id,
                agent_name,
                item_id,
                operation,
                entry.decision.as_str(),
                reason,
            ),
        )
        .map_err(|_| err(VaultErrorKind::Storage))?;
        history::link_activity(conn, conn.last_insert_rowid(), extra_items)?;
        conn.execute(
            "DELETE FROM activity WHERE id NOT IN
             (SELECT id FROM activity ORDER BY id DESC LIMIT ?1)",
            [i64::try_from(MAX_ACTIVITY_ROWS).map_err(|_| err(VaultErrorKind::Storage))?],
        )
        .map_err(|_| err(VaultErrorKind::Storage))?;
        history::prune_activity_links(conn)
    }

    /// Newest entries first.
    pub fn recent_activity(&self, limit: usize) -> VaultResult<Vec<ActivityRecord>> {
        let limit = i64::try_from(limit.min(MAX_ACTIVITY_ROWS))
            .map_err(|_| err(VaultErrorKind::InvalidInput))?;
        query_activity(
            self.conn_ref()?,
            "SELECT id, at, agent_id, agent_name, item_id, operation, decision, reason
             FROM activity ORDER BY id DESC LIMIT ?1",
            [limit],
        )
    }
}

/// Activity rows from `sql`, which selects the columns of [`ActivityRecord`] in order.
pub(super) fn query_activity(
    conn: &Connection,
    sql: &str,
    params: impl rusqlite::Params,
) -> VaultResult<Vec<ActivityRecord>> {
    let mut stmt = conn
        .prepare(sql)
        .map_err(|_| err(VaultErrorKind::Storage))?;
    let rows = stmt
        .query_map(params, |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, Option<i64>>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, Option<i64>>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, String>(6)?,
                row.get::<_, String>(7)?,
            ))
        })
        .map_err(|_| err(VaultErrorKind::Storage))?;
    let mut records = Vec::new();
    for row in rows {
        let (id, at, agent_id, agent_name, item_id, operation, decision, reason) =
            row.map_err(|_| err(VaultErrorKind::Storage))?;
        records.push(ActivityRecord {
            id: to_public_id(id)?,
            at: from_sql_time(at)?,
            agent_id: agent_id.map(to_public_id).transpose()?,
            agent_name,
            item_id: item_id.map(to_public_id).transpose()?,
            operation,
            decision: ActivityDecision::from_str(&decision)?,
            reason,
        });
    }
    Ok(records)
}

/// Restore calls this before the restored vault is used, in one transaction:
///
/// - Revoke every active agent. The owner registers the agents again.
/// - Remove every grant and every rule of a process grant.
/// - Remove every paired iPhone and the certificate of the companion listener, and turn
///   the companion setting off.
/// - Mark each item with agent settings (declaration, environment variable, or
///   connector) for an owner review (goal item V4). The broker refuses an agent
///   request with a marked item until the owner confirms the settings.
pub(super) fn prepare_restored(conn: &mut Connection) -> VaultResult<()> {
    let at = to_sql_time(now_unix())?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|_| err(VaultErrorKind::Storage))?;
    // Automatic delivery has no env_binding row. Preserve the review requirement
    // before the restored process grants are removed.
    tx.execute(
        "INSERT OR REPLACE INTO restore_review (item_id, restored_at)
         SELECT item_id, ?1 FROM exec_grant",
        [at],
    )
    .map_err(|_| err(VaultErrorKind::Storage))?;
    tx.execute(
        "UPDATE agent SET revoked_at = ?1 WHERE revoked_at IS NULL",
        [at],
    )
    .map_err(|_| err(VaultErrorKind::Storage))?;
    tx.execute("DELETE FROM grant_rule", [])
        .map_err(|_| err(VaultErrorKind::Storage))?;
    tx.execute("DELETE FROM exec_grant", [])
        .map_err(|_| err(VaultErrorKind::Storage))?;
    tx.execute("UPDATE agent SET see_all = 0", [])
        .map_err(|_| err(VaultErrorKind::Storage))?;
    tx.execute("DELETE FROM access_request", [])
        .map_err(|_| err(VaultErrorKind::Storage))?;
    super::learning::forget_all_patterns(&tx)?;
    // ADR 0025: a restored answer or production allowance would let a run start
    // without the owner. The owner answers again.
    super::answers::forget_all(&tx)?;
    tx.execute("DELETE FROM scoped_access_grant", [])
        .map_err(|_| err(VaultErrorKind::Storage))?;
    tx.execute("DELETE FROM bouncer_scope", [])
        .map_err(|_| err(VaultErrorKind::Storage))?;
    // The programs that the owner allowed for a capture: the owner allows them again.
    tx.execute("DELETE FROM program_approval", [])
        .map_err(|_| err(VaultErrorKind::Storage))?;
    // A restored device is not trusted either. The owner pairs each iPhone again, and
    // the listener gets a new certificate and starts off (ADR 0020).
    super::companion::prepare_restored(&tx)?;
    // The node of the original vault is not the node of this copy (schema 26).
    super::cloud::prepare_restored(&tx)?;
    tx.execute(
        "INSERT OR REPLACE INTO restore_review (item_id, restored_at)
         SELECT id, ?1 FROM item WHERE id IN (
             SELECT item_id FROM declaration
             UNION SELECT item_id FROM env_binding
             UNION SELECT item_id FROM destination)",
        [at],
    )
    .map_err(|_| err(VaultErrorKind::Storage))?;
    history::record_restore(&tx)?;
    tx.commit().map_err(|_| err(VaultErrorKind::Storage))
}

/// Remove the grants and the destination of a deleted item in the same transaction.
pub(super) fn delete_item_links(tx: &rusqlite::Transaction<'_>, item_id: i64) -> VaultResult<()> {
    tx.execute("DELETE FROM grant_rule WHERE item_id = ?1", [item_id])
        .map_err(|_| err(VaultErrorKind::Storage))?;
    tx.execute("DELETE FROM destination WHERE item_id = ?1", [item_id])
        .map_err(|_| err(VaultErrorKind::Storage))?;
    tx.execute("DELETE FROM env_binding WHERE item_id = ?1", [item_id])
        .map_err(|_| err(VaultErrorKind::Storage))?;
    tx.execute("DELETE FROM exec_grant WHERE item_id = ?1", [item_id])
        .map_err(|_| err(VaultErrorKind::Storage))?;
    tx.execute("DELETE FROM declaration WHERE item_id = ?1", [item_id])
        .map_err(|_| err(VaultErrorKind::Storage))?;
    tx.execute("DELETE FROM restore_review WHERE item_id = ?1", [item_id])
        .map_err(|_| err(VaultErrorKind::Storage))?;
    tx.execute("DELETE FROM access_request WHERE item_id = ?1", [item_id])
        .map_err(|_| err(VaultErrorKind::Storage))?;
    tx.execute("DELETE FROM cloud_item WHERE item_id = ?1", [item_id])
        .map_err(|_| err(VaultErrorKind::Storage))?;
    super::suggestions::forget_item(tx, item_id)?;
    super::learning::forget_item(tx, item_id)
}

pub(super) fn require_active_agent(tx: &rusqlite::Transaction<'_>, agent: i64) -> VaultResult<()> {
    let row: Option<Option<i64>> = tx
        .query_row(
            "SELECT revoked_at FROM agent WHERE id = ?1",
            [agent],
            |row| row.get(0),
        )
        .optional()
        .map_err(|_| err(VaultErrorKind::Storage))?;
    match row {
        Some(None) => Ok(()),
        Some(Some(_)) => Err(err(VaultErrorKind::InvalidInput)),
        None => Err(err(VaultErrorKind::NotFound)),
    }
}

pub(super) fn require_item(tx: &rusqlite::Transaction<'_>, item: i64) -> VaultResult<()> {
    let found: Option<i64> = tx
        .query_row("SELECT id FROM item WHERE id = ?1", [item], |row| {
            row.get(0)
        })
        .optional()
        .map_err(|_| err(VaultErrorKind::Storage))?;
    found
        .map(|_| ())
        .ok_or_else(|| err(VaultErrorKind::NotFound))
}

/// Shared metadata resolver for reads and grant/request transactions. SQL tests
/// whether a secret has a value. Candidate values are inspected only to recognize
/// OTP setup links, including legacy explicit choices; each copy erases on drop.
pub(super) fn process_binding_in(conn: &Connection, item: i64) -> VaultResult<Option<EnvBinding>> {
    let kind: Option<String> = conn
        .query_row(
            "SELECT kind FROM item WHERE id = ?1
             AND id NOT IN (SELECT item_id FROM item_archive)",
            [item],
            |row| row.get(0),
        )
        .optional()
        .map_err(|_| err(VaultErrorKind::Storage))?;
    let Some(kind) = kind else { return Ok(None) };
    let item_id = to_public_id(item)?;
    let stored = conn
        .query_row(
            "SELECT env_name, field, placeholder_hosts FROM env_binding WHERE item_id = ?1",
            [item],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Option<String>>(2)?,
                ))
            },
        )
        .optional()
        .map_err(|_| err(VaultErrorKind::Storage))?;
    let file = is_structured_file(conn, item)?;
    let binding = if let Some((env_name, field, hosts)) = stored {
        // Also a binding of an older version, of a synced copy, or from before the item
        // became a file. The check is before the read of the value, which can be large.
        if file && field == FILE_CONTENTS_FIELD {
            return Ok(None);
        }
        // Passkeys and OTP seeds never go to agents, including old explicit bindings.
        // ADR 0034 delivers only a generated code through its separate selector.
        if super::types::is_passkey_field(&field) || !automatic_field_allowed(conn, item, &field)? {
            return Ok(None);
        }
        EnvBinding {
            item_id,
            env_name: process_env_name(item_id, env_name),
            field,
            delivery: hosts.map_or(EnvDelivery::Value, |hosts| {
                EnvDelivery::Placeholder(hosts.lines().map(str::to_owned).collect())
            }),
        }
    } else if file {
        return Ok(None);
    } else {
        let builtin = match super::types::kind_from_str(&kind)? {
            crate::contracts::CredentialKind::ApiKey => Some("token"),
            crate::contracts::CredentialKind::Login
            | crate::contracts::CredentialKind::Database => Some("password"),
            crate::contracts::CredentialKind::SshKey => Some("private_key"),
            crate::contracts::CredentialKind::Custom => None,
        };
        // Only an ordinary secret is chosen without the owner: not a passkey field and
        // not the setup key of a one-time password, even in a built-in field.
        let field = if let Some(name) = builtin {
            if !automatic_field_allowed(conn, item, name)? {
                return Ok(None);
            }
            name.to_owned()
        } else {
            let mut statement = conn
                .prepare(
                    "SELECT name FROM item_field
                     WHERE item_id = ?1 AND secret = 1 AND length(value) > 0
                     ORDER BY position",
                )
                .map_err(|_| err(VaultErrorKind::Storage))?;
            let names = statement
                .query_map([item], |row| row.get::<_, String>(0))
                .map_err(|_| err(VaultErrorKind::Storage))?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| err(VaultErrorKind::Storage))?;
            let mut chosen = None;
            for name in names {
                if automatic_field_allowed(conn, item, &name)? && chosen.replace(name).is_some() {
                    return Ok(None);
                }
            }
            let Some(field) = chosen else { return Ok(None) };
            field
        };
        EnvBinding {
            item_id,
            env_name: format!("APASSY_ITEM_{item_id}"),
            field,
            delivery: EnvDelivery::Value,
        }
    };
    let usable: bool = conn
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM item_field
             WHERE item_id = ?1 AND name = ?2 AND secret = 1 AND length(value) > 0)",
            (item, binding.field.as_str()),
            |row| row.get(0),
        )
        .map_err(|_| err(VaultErrorKind::Storage))?;
    Ok(usable.then_some(binding))
}

/// The secret field with the contents of a file (`types/file_item.rs`).
const FILE_CONTENTS_FIELD: &str = "file_data";

/// Whether the item is a file of the apps (design R9): the kind Custom, the plain field
/// `service` with exactly the marker `File`, and the secret field `file_data`. The field
/// name alone or the marker alone decides nothing, so an item that the owner made with one
/// of them keeps its bindings. No contents are read.
fn is_structured_file(conn: &Connection, item: i64) -> VaultResult<bool> {
    conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM item WHERE id = ?1 AND kind = 'custom')
            AND EXISTS (SELECT 1 FROM item_field
                WHERE item_id = ?1 AND name = 'service' AND secret = 0 AND value = 'File')
            AND EXISTS (SELECT 1 FROM item_field
                WHERE item_id = ?1 AND name = ?2 AND secret = 1)",
        (item, FILE_CONTENTS_FIELD),
        |row| row.get(0),
    )
    .map_err(|_| err(VaultErrorKind::Storage))
}

/// Whether Apassy may choose this field by itself. A passkey field or the setup key of
/// a one-time password (the rule of the vault access model) is never delivered,
/// even with an explicit binding. The value is read only when the name alone does not decide, and it is
/// erased on drop.
fn automatic_field_allowed(conn: &Connection, item: i64, name: &str) -> VaultResult<bool> {
    if super::types::is_passkey_field(name) {
        return Ok(false);
    }
    if super::access::is_setup_key_field(name, "") {
        return Ok(false);
    }
    let value: Option<SecretValue> = conn
        .query_row(
            "SELECT value FROM item_field WHERE item_id = ?1 AND name = ?2 AND secret = 1
             AND length(value) > 0 ORDER BY position LIMIT 1",
            (item, name),
            |row| row.get::<_, String>(0).map(SecretValue::new),
        )
        .optional()
        .map_err(|_| err(VaultErrorKind::Storage))?;
    Ok(value.is_none_or(|value| !super::access::is_setup_key_field(name, value.expose())))
}

fn process_env_name(item_id: u64, stored_name: String) -> String {
    if stored_name.is_empty() {
        format!("APASSY_ITEM_{item_id}")
    } else {
        stored_name
    }
}

pub(super) fn checked_text(text: &str, max: usize) -> VaultResult<&str> {
    if text.is_empty() || text.len() > max || text.chars().any(char::is_control) {
        Err(err(VaultErrorKind::InvalidInput))
    } else {
        Ok(text)
    }
}

fn checked_identifier(text: &str, max: usize) -> VaultResult<&str> {
    let valid = !text.is_empty()
        && text.len() <= max
        && text
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-');
    if valid {
        Ok(text)
    } else {
        Err(err(VaultErrorKind::InvalidInput))
    }
}

/// `[A-Z_][A-Z0-9_]*`, at most 64 bytes, and not a reserved name.
pub fn checked_env_name(name: &str) -> VaultResult<&str> {
    let mut bytes = name.bytes();
    let first_ok = bytes
        .next()
        .is_some_and(|b| b.is_ascii_uppercase() || b == b'_');
    let rest_ok = bytes.all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
    let reserved = RESERVED_ENV_NAMES.contains(&name)
        || RESERVED_ENV_PREFIXES
            .iter()
            .any(|prefix| name.starts_with(prefix));
    if first_ok && rest_ok && name.len() <= MAX_ENV_NAME_BYTES && !reserved {
        Ok(name)
    } else {
        Err(err(VaultErrorKind::InvalidInput))
    }
}

fn truncate_text(text: &str, max: usize) -> String {
    let clean: String = text.chars().filter(|c| !c.is_control()).collect();
    if clean.len() <= max {
        return clean;
    }
    let mut end = max;
    while !clean.is_char_boundary(end) {
        end -= 1;
    }
    clean[..end].to_owned()
}

fn format_token(bytes: &[u8; TOKEN_BYTES]) -> String {
    let mut text = String::with_capacity(AGENT_TOKEN_PREFIX.len() + TOKEN_BYTES * 2);
    text.push_str(AGENT_TOKEN_PREFIX);
    for byte in bytes {
        text.push(hex_digit(byte >> 4));
        text.push(hex_digit(byte & 0x0f));
    }
    text
}

fn hex_digit(nibble: u8) -> char {
    char::from(b"0123456789abcdef"[usize::from(nibble & 0x0f)])
}

fn parse_token(text: &str) -> Option<[u8; TOKEN_BYTES]> {
    let hex = text.trim().strip_prefix(AGENT_TOKEN_PREFIX)?.as_bytes();
    if hex.len() != TOKEN_BYTES * 2 {
        return None;
    }
    let mut out = [0u8; TOKEN_BYTES];
    for (slot, pair) in out.iter_mut().zip(hex.chunks_exact(2)) {
        *slot = (hex_value(pair[0])? << 4) | hex_value(pair[1])?;
    }
    Some(out)
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn constant_time_eq(stored: &[u8], presented: &[u8; TOKEN_BYTES]) -> bool {
    if stored.len() != TOKEN_BYTES {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in stored.iter().zip(presented.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

pub(super) fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

fn expiry(issued_at: u64, lifetime_days: u32) -> u64 {
    issued_at.saturating_add(u64::from(lifetime_days) * DAY_SECONDS)
}

/// UTC time as `YYYY-MM-DD HH:MM:SS UTC`. Uses the civil-from-days method.
pub fn format_utc(unix: u64) -> String {
    let days = unix / DAY_SECONDS;
    let rem = unix % DAY_SECONDS;
    let (hour, minute, second) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let z = i64::try_from(days).unwrap_or(0) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02} UTC")
}

pub(super) fn to_sql_time(at: u64) -> VaultResult<i64> {
    i64::try_from(at).map_err(|_| err(VaultErrorKind::Storage))
}

pub(super) fn from_sql_time(at: i64) -> VaultResult<u64> {
    u64::try_from(at).map_err(|_| err(VaultErrorKind::Storage))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn requires_zeroize_on_drop<T: ZeroizeOnDrop>() {}

    #[test]
    fn agent_token_is_zeroize_on_drop() {
        // Compile-time check. Safe Rust cannot read freed memory to prove the erase.
        requires_zeroize_on_drop::<AgentToken>();
    }

    #[test]
    fn token_round_trip_and_rejects_bad_text() {
        let bytes = [0xabu8; TOKEN_BYTES];
        let text = format_token(&bytes);
        assert!(text.starts_with(AGENT_TOKEN_PREFIX));
        assert_eq!(parse_token(&text), Some(bytes));
        assert_eq!(parse_token("apassy_agt_zz"), None);
        assert_eq!(parse_token(&text.to_uppercase()), None);
        assert_eq!(parse_token(&text[AGENT_TOKEN_PREFIX.len()..]), None);
    }

    #[test]
    fn constant_time_eq_checks_length_and_value() {
        let presented = [1u8; TOKEN_BYTES];
        assert!(constant_time_eq(&[1u8; TOKEN_BYTES], &presented));
        assert!(!constant_time_eq(&[2u8; TOKEN_BYTES], &presented));
        assert!(!constant_time_eq(&[1u8; 16], &presented));
    }

    #[test]
    fn a_stored_passkey_binding_is_denied_even_in_corrupted_metadata() {
        use crate::contracts::CredentialKind;
        use crate::vault::{Field, ItemDraft, SecretValue, Vault};

        let dir = tempfile::TempDir::new().unwrap();
        let mut vault =
            Vault::create(&dir.path().join("vault.db"), "agents-unit-synthetic").unwrap();
        vault.unlock("agents-unit-synthetic").unwrap();
        let item = vault
            .add(ItemDraft {
                title: "Synthetic".into(),
                kind: CredentialKind::Custom,
                notes: String::new(),
                tags: Vec::new(),
                fields: vec![Field {
                    name: "api_secret".into(),
                    value: SecretValue::new("FAKE-ordinary-secret".into()),
                    secret: true,
                }],
            })
            .unwrap()
            .id;
        let conn = vault.conn_ref().unwrap();
        conn.execute(
            "INSERT INTO item_field (item_id, position, name, value, secret)
             VALUES (?1, 9, 'passkey_key', 'FAKE-passkey-material', 1)",
            [to_sql_id(item).unwrap()],
        )
        .unwrap();
        // The passkey field alone is never chosen; the ordinary secret still is.
        assert_eq!(
            vault.process_binding(item).unwrap().unwrap().field,
            "api_secret"
        );
        conn.execute(
            "INSERT INTO env_binding (item_id, env_name, field) VALUES (?1, '', 'passkey_key')",
            [to_sql_id(item).unwrap()],
        )
        .unwrap();
        assert!(vault.process_binding(item).unwrap().is_none());
    }

    /// The custom detail "File name", as the apps store it.
    const FILE_NAME_FIELD: &str = "x_46696c65206e616d65";

    fn item_vault(dir: &tempfile::TempDir) -> Vault {
        let mut vault =
            Vault::create(&dir.path().join("vault.db"), "agents-unit-synthetic").unwrap();
        vault.unlock("agents-unit-synthetic").unwrap();
        vault
    }

    fn custom_item(vault: &mut Vault, fields: &[(&str, &str, bool)]) -> u64 {
        use crate::vault::{Field, ItemDraft};
        vault
            .add(ItemDraft {
                title: "Synthetic".into(),
                kind: crate::contracts::CredentialKind::Custom,
                notes: String::new(),
                tags: Vec::new(),
                fields: fields
                    .iter()
                    .map(|(name, value, secret)| Field {
                        name: (*name).into(),
                        value: SecretValue::new((*value).into()),
                        secret: *secret,
                    })
                    .collect(),
            })
            .unwrap()
            .id
    }

    #[test]
    fn file_contents_never_get_a_process_binding() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut vault = item_vault(&dir);
        let item = custom_item(
            &mut vault,
            &[
                ("service", "File", false),
                (FILE_CONTENTS_FIELD, "c3ludGhldGlj", true),
                (FILE_NAME_FIELD, "synthetic.txt", true),
            ],
        );
        // Not the contents, and not the hidden file name in their place.
        assert!(vault.process_binding(item).unwrap().is_none());
        for delivery in [
            EnvDelivery::Value,
            EnvDelivery::Placeholder(vec!["example.com".into()]),
        ] {
            let error = vault
                .set_env_binding_with(item, "FILE_DATA", FILE_CONTENTS_FIELD, &delivery)
                .unwrap_err();
            assert_eq!(error.kind(), VaultErrorKind::InvalidInput);
        }
        assert!(vault.env_binding(item).unwrap().is_none());

        // An older version or a synced copy can have the binding already.
        vault
            .conn_ref()
            .unwrap()
            .execute(
                "INSERT INTO env_binding (item_id, env_name, field) VALUES (?1, 'FILE_DATA', ?2)",
                (to_sql_id(item).unwrap(), FILE_CONTENTS_FIELD),
            )
            .unwrap();
        assert!(vault.process_binding(item).unwrap().is_none());
        // It has no effect, so no list or form shows its variable.
        assert!(vault.env_binding(item).unwrap().is_none());

        // The owner can still choose another secret of the item.
        vault
            .set_env_binding(item, "FILE_NAME", FILE_NAME_FIELD)
            .unwrap();
        assert_eq!(
            vault.process_binding(item).unwrap().unwrap().field,
            FILE_NAME_FIELD
        );
    }

    #[test]
    fn an_item_that_only_looks_like_a_file_keeps_its_binding() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut vault = item_vault(&dir);
        let value = "FAKE-ordinary-secret";
        for (index, (fields, field)) in [
            (
                vec![(FILE_CONTENTS_FIELD, value, true)],
                FILE_CONTENTS_FIELD,
            ),
            (
                vec![
                    ("service", "Files", false),
                    (FILE_CONTENTS_FIELD, value, true),
                ],
                FILE_CONTENTS_FIELD,
            ),
            (
                vec![("service", "File", false), ("api_secret", value, true)],
                "api_secret",
            ),
            (
                vec![
                    ("service", "File", false),
                    (FILE_CONTENTS_FIELD, "synthetic", false),
                    ("api_secret", value, true),
                ],
                "api_secret",
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let item = custom_item(&mut vault, &fields);
            let automatic = vault.process_binding(item).unwrap().unwrap();
            assert_eq!(automatic.field, field);
            let name = format!("LEGACY_{index}");
            vault.set_env_binding(item, &name, field).unwrap();
            let stored = vault.process_binding(item).unwrap().unwrap();
            assert_eq!((stored.env_name, stored.field.as_str()), (name, field));
            assert_eq!(vault.env_binding(item).unwrap().unwrap().field, field);
            assert!(!vault.is_file_contents(item, field).unwrap());
            assert!(!vault.is_file_item(item).unwrap());
        }
    }

    #[test]
    fn env_names() {
        assert!(checked_env_name("SUPABASE_SERVICE_KEY").is_ok());
        assert!(checked_env_name("_X1").is_ok());
        for bad in [
            "",
            "path",
            "PATH",
            "DYLD_INSERT_LIBRARIES",
            "LD_PRELOAD",
            "APASSY_X",
            "1ABC",
            "A-B",
            "NODE_OPTIONS",
        ] {
            assert!(checked_env_name(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn truncate_keeps_char_boundaries_and_drops_controls() {
        assert_eq!(truncate_text("a\nb", 10), "ab");
        assert_eq!(truncate_text("ąąą", 3), "ą");
    }
}
