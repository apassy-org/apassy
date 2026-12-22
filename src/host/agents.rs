//! Local agents and their setup state for the native owner shell.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use zeroize::Zeroizing;

use super::{
    BrokerState, Host, Topic, Waker,
    owner_prompt::{OwnerPrompt, PromptContext, authorize_prompted},
};
use crate::agent_hosts::{
    AgentHost, HostDirs, SetupHost, SetupPaths, host_health,
    write::{self, WrapperOwner},
};
use crate::broker::{
    SharedVault,
    approvals::{ApprovalQueue, OwnerAction, OwnerAuthError, OwnerGate, OwnerProof},
};
use crate::decision_log::{self, DecisionOutcome};
use crate::native::AuthCancel;
use crate::owner::{owner_store::OwnerSession, wire::SecretText};
use crate::vault::{
    AgentSummary, Declaration, Environment, Field, ItemDraft, MAX_DECISION_ROWS, Reversibility,
    RiskLevel, Scope, SecretValue, Vault, VaultError, VaultErrorKind, stats,
};

const SANDBOX: &str = "apassy-sandbox";
const SANDBOX_TITLE: &str = "Sandbox test";
const SANDBOX_NOTES: &str = "Synthetic value for the Apassy setup test.";
const SANDBOX_ENV: &str = "SANDBOX_TEST_TOKEN";
const POLL_INTERVAL: Duration = Duration::from_secs(2);
const POLL_LIMIT: Duration = Duration::from_secs(15 * 60);
const TOKEN_LIMIT: Duration = Duration::from_secs(10 * 60);
/// The most local days in one [`AgentDesk::report`].
const REPORT_DAYS: usize = 31;

type Result<T> = std::result::Result<T, AgentError>;

#[derive(Clone, Debug, Serialize)]
pub struct AgentError {
    pub code: &'static str,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
    /// The digest of the wrappers that the owner can replace after `other_vault`.
    #[serde(skip)]
    replace: Option<[u8; 32]>,
}

impl AgentError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            reason: None,
            replace: None,
        }
    }

    fn not_found() -> Self {
        Self::new("not_found", "The agent is no longer available.")
    }

    fn unavailable(message: impl Into<String>) -> Self {
        Self::new("unavailable", message)
    }

    fn sandbox_failure() -> Self {
        Self::new("setup_failed", "Cannot prepare the Apassy sandbox test.")
    }
}

impl From<VaultError> for AgentError {
    fn from(error: VaultError) -> Self {
        match error.kind() {
            VaultErrorKind::Locked => Self::new("locked", "Unlock the vault first."),
            VaultErrorKind::NotFound => Self::not_found(),
            VaultErrorKind::InvalidInput => Self::new("invalid_input", "The request is invalid."),
            _ => Self::new("internal", "Cannot read or change the agent."),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum AgentState {
    SettingUp,
    Ready,
    NeedsAttention,
    TokenExpired,
}

#[derive(Serialize)]
pub struct AgentRow {
    id: u64,
    name: String,
    host: AgentHost,
    state: AgentState,
    last_request_at: Option<u64>,
}

#[derive(Serialize)]
struct HostOption {
    host: AgentHost,
    available: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
}

#[derive(Serialize)]
pub struct AgentList {
    agents: Vec<AgentRow>,
    hosts: Vec<HostOption>,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum CheckState {
    Done,
    Waiting,
    Seen,
    Failed,
}

#[derive(Serialize)]
struct Check {
    step: &'static str,
    state: CheckState,
    reason: Option<&'static str>,
    at: Option<u64>,
}

impl Check {
    fn required(step: &'static str, present: bool, reason: &'static str) -> Self {
        Self {
            step,
            state: if present {
                CheckState::Done
            } else {
                CheckState::Failed
            },
            reason: (!present).then_some(reason),
            at: None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum RequestOutcome {
    Allowed,
    Denied,
    Expired,
}

#[derive(Serialize)]
struct FirstRequest {
    at: u64,
    credential: String,
    outcome: RequestOutcome,
    log_at: Option<u64>,
}

#[derive(Default, Serialize)]
struct ProjectRow {
    label: String,
    requests_today: usize,
    last_at: u64,
}

#[derive(Serialize)]
struct ExceptionRow {
    credential: String,
    item_id: u64,
    revision: u64,
    rule: &'static str,
}

#[derive(Serialize)]
pub struct AgentDetail {
    id: u64,
    name: String,
    host: AgentHost,
    state: AgentState,
    added_at: u64,
    token_expires_at: u64,
    config_path: Option<String>,
    checklist: Vec<Check>,
    first_request: Option<FirstRequest>,
    prompt: String,
    projects: Vec<ProjectRow>,
    exceptions: Vec<ExceptionRow>,
}

/// Where an agent of a report belongs. The report counts every run that this Mac decided,
/// so the owner shell can keep remote agents apart from the agents of this Mac.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum ReportSource {
    /// An active agent of [`AgentDesk::list`].
    Local,
    /// A cloud agent, also one that the owner removed.
    Remote,
    /// An agent of this Mac that the owner removed.
    Removed,
}

#[derive(Serialize)]
struct ReportAgent {
    id: u64,
    name: String,
    source: ReportSource,
    runs: u64,
    asked: u64,
    denied: u64,
    allowed_without_asking: u64,
}

/// The decisions about runs in `[since, until)`. They are decisions, not uses: a final
/// access check can still refuse a run that was allowed.
#[derive(Serialize)]
struct ReportPeriod {
    since: u64,
    until: u64,
    /// False when the vault has removed old decisions, so the figures can be too low.
    complete: bool,
    runs: u64,
    /// The runs that asked the owner.
    asked: u64,
    /// Denied by the owner, by a rule, or without an answer.
    denied: u64,
    allowed_without_asking: u64,
    /// The median time to an answer of the owner. `None`: no such answer.
    median_answer_ms: Option<u64>,
    owner_answers: u64,
    agents: Vec<ReportAgent>,
}

#[derive(Serialize)]
pub struct AgentReport {
    total: ReportPeriod,
    /// One entry for each requested local day, in the order of the request.
    days: Vec<ReportPeriod>,
}

struct Snapshot {
    agents: Vec<AgentSummary>,
    activity: BTreeMap<u64, Activity>,
    epoch: [u8; 32],
    vault_id: String,
}

#[derive(Default)]
struct Activity {
    last_at: Option<u64>,
    first: Option<FirstRequest>,
    projects: BTreeMap<String, ProjectRow>,
}

impl Activity {
    fn record(&mut self, row: stats::LogRow, today: u64) {
        let outcome = row.outcome_kind();
        self.last_at = Some(self.last_at.map_or(row.at, |previous| previous.max(row.at)));
        if !row.project.is_empty() {
            let project = self.projects.entry(row.project.clone()).or_default();
            project.label = row.project;
            project.last_at = project.last_at.max(row.at);
            project.requests_today += usize::from(row.at >= today);
        }
        let outcome = match outcome {
            // The durable use can still refuse a request after the owner approved it.
            DecisionOutcome::Allowed => RequestOutcome::Allowed,
            DecisionOutcome::Denied | DecisionOutcome::Refused => RequestOutcome::Denied,
            DecisionOutcome::TimedOut => RequestOutcome::Expired,
            _ => return,
        };
        let earlier = self.first.as_ref().is_none_or(|first| {
            if outcome == first.outcome {
                row.at <= first.at
            } else {
                outcome == RequestOutcome::Allowed
                    || (first.outcome != RequestOutcome::Allowed && row.at <= first.at)
            }
        });
        if earlier {
            self.first = Some(FirstRequest {
                at: row.at,
                credential: row.item_name,
                outcome,
                log_at: None,
            });
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum SetupPhase {
    Checking,
    Writing,
    Done,
    Failed,
    Cancelled,
}

#[derive(Serialize)]
pub struct SetupStarted {
    setup: String,
    state: SetupPhase,
}

#[derive(Serialize)]
pub struct SetupStatus {
    state: SetupPhase,
    agent_id: Option<u64>,
    error: Option<AgentError>,
    #[serde(skip)]
    pub token: Option<Zeroizing<String>>,
    mcp_command: Option<PathBuf>,
}

#[derive(Serialize)]
pub struct Removed {
    removed: u64,
    denied: usize,
}

#[derive(Default)]
struct Setups {
    slot: Option<SetupSlot>,
    worker: Option<JoinHandle<()>>,
    stopping: bool,
}

struct SetupSlot {
    id: String,
    epoch: [u8; 32],
    cancel: AuthCancel,
    phase: SetupPhase,
    agent_id: Option<u64>,
    error: Option<AgentError>,
    token: Option<Zeroizing<String>>,
    token_until: Option<Instant>,
    mcp_command: Option<PathBuf>,
    finished: bool,
    /// After `other_vault`: the host and the wrappers that the owner saw.
    replace: Option<(Option<SetupHost>, [u8; 32])>,
}

#[derive(Default)]
struct Poll {
    epoch: Option<[u8; 32]>,
    until: Option<Instant>,
    next: Option<Instant>,
    changes: Option<PollChanges>,
    incomplete: bool,
}

#[derive(PartialEq, Eq)]
struct PollChanges {
    latest: Option<(u64, Option<DecisionOutcome>)>,
    receipts: [Option<SystemTime>; 2],
}

/// The installed app explicitly selects Real. All other callers use a temporary home.
pub enum HostHome {
    Temporary,
    Under(PathBuf),
    Real,
}

impl HostHome {
    fn resolve(self, temporary: Option<&Path>) -> Option<PathBuf> {
        match self {
            Self::Temporary => temporary.and_then(temporary_path),
            Self::Under(path) => temporary_path(&path),
            Self::Real => {
                #[cfg(any(test, feature = "insecure-test-kdf"))]
                panic!("Agent setup tests cannot use the real home.");
                #[cfg(not(any(test, feature = "insecure-test-kdf")))]
                {
                    let home = PathBuf::from(std::env::var_os("HOME")?);
                    if !home.is_absolute() {
                        return None;
                    }
                    fs::canonicalize(home)
                        .ok()
                        .filter(|home| home.is_dir() && home.parent().is_some())
                }
            }
        }
    }
}

/// Uses its own vault reference, so checks and file writes never lock the host.
pub struct AgentDesk {
    log_cache: Mutex<DecisionLogCache>,
    _temporary_home: Option<tempfile::TempDir>,
    vault: SharedVault,
    prompt: Arc<OwnerPrompt>,
    gate: OwnerGate,
    approvals: Option<Arc<ApprovalQueue>>,
    paths: Option<SetupPaths>,
    confined_home: bool,
    sandbox: PathBuf,
    socket: Option<PathBuf>,
    waker: Waker,
    setups: Arc<Mutex<Setups>>,
    poll: Arc<Mutex<Poll>>,
}

impl AgentDesk {
    pub fn new(host: &Host, prompt: Arc<OwnerPrompt>, host_home: HostHome) -> Self {
        let confined_home = !matches!(host_home, HostHome::Real);
        let temporary_home = matches!(host_home, HostHome::Temporary)
            .then(|| {
                tempfile::Builder::new()
                    .prefix("apassy-host-")
                    .permissions(fs::Permissions::from_mode(0o700))
                    .tempdir()
                    .ok()
            })
            .flatten();
        let home = host_home.resolve(temporary_home.as_ref().map(tempfile::TempDir::path));
        let paths = home.and_then(|home| {
            let program = program_directory()?;
            let paths = SetupPaths::in_home(home, program);
            Some(if confined_home {
                paths
            } else {
                paths.with_host_overrides()
            })
        });
        let waker = Arc::clone(&host.waker);
        let approvals = host.approvals();
        if let Some(queue) = &approvals {
            let wake = Arc::clone(&waker);
            queue.watch(move || wake(Topic::Agents));
        }
        let socket = match &host.broker {
            BrokerState::Running(handle) => Some(handle.socket_path().to_path_buf()),
            _ => None,
        };
        Self {
            _temporary_home: temporary_home,
            log_cache: Mutex::default(),
            vault: host.session.shared_vault(),
            prompt,
            gate: host.owner_gate(),
            approvals,
            paths,
            confined_home,
            sandbox: host.vault_list.data_dir.join(SANDBOX),
            socket,
            waker,
            setups: Arc::default(),
            poll: Arc::default(),
        }
    }

    pub fn list(&self) -> Result<AgentList> {
        let Snapshot {
            agents,
            mut activity,
            epoch,
            vault_id,
        } = self.read(None, None)?;
        let connections = Connections::read(self.paths.as_ref());
        let agents: Vec<_> = agents
            .into_iter()
            .map(|agent| {
                let (host, legacy) = connections.host(&agent, &vault_id);
                let activity = activity.remove(&agent.id).unwrap_or_default();
                let checklist = self.checklist(&agent, host, legacy, activity.first.as_ref());
                AgentRow {
                    state: state(&agent, &checklist),
                    id: agent.id,
                    name: agent.name,
                    host,
                    last_request_at: activity.last_at,
                }
            })
            .collect();

        let mut poll = lock(&self.poll);
        if poll.epoch != Some(epoch) {
            poll.begin(epoch);
        }
        poll.incomplete = agents.iter().any(|agent| {
            matches!(
                agent.state,
                AgentState::SettingUp | AgentState::NeedsAttention
            )
        });
        drop(poll);

        let hosts = AgentHost::ALL
            .into_iter()
            .map(|host| {
                let reason = self.helpers(host).err().map(|error| error.message);
                HostOption {
                    host,
                    available: reason.is_none(),
                    reason,
                }
            })
            .collect();
        Ok(AgentList { agents, hosts })
    }

    pub fn detail(&self, id: u64, since: Option<u64>) -> Result<AgentDetail> {
        let Snapshot {
            agents,
            mut activity,
            epoch,
            vault_id,
        } = self.read(Some(id), since)?;
        let agent = agents
            .into_iter()
            .next()
            .ok_or_else(AgentError::not_found)?;
        let (host, legacy) = Connections::read(self.paths.as_ref()).host(&agent, &vault_id);
        let mut activity = activity.remove(&id).unwrap_or_default();
        let checklist = self.checklist(&agent, host, legacy, activity.first.as_ref());
        if let Some(first) = &mut activity.first {
            first.log_at = lock(&self.log_cache)
                .contains_run(id, first.at)
                .then_some(first.at);
        }

        let exceptions = with_vault(&self.vault, |vault| {
            if vault.epoch() != epoch {
                return Err(AgentError::new("cancelled", "The open vault changed."));
            }
            vault
                .agent_exceptions(id)?
                .into_iter()
                .map(|exception| {
                    let item = vault.details(exception.item_id)?.summary;
                    Ok(ExceptionRow {
                        credential: item.title,
                        item_id: item.id,
                        revision: item.revision,
                        rule: exception.kind.as_str(),
                    })
                })
                .collect::<Result<Vec<_>>>()
        })?;
        let mut projects: Vec<_> = activity.projects.into_values().collect();
        projects.sort_by(|a, b| {
            b.last_at
                .cmp(&a.last_at)
                .then_with(|| a.label.cmp(&b.label))
        });
        let config_path = host.setup().zip(self.paths.as_ref()).map(|(host, paths)| {
            let (path, _) = paths.config_files(host);
            let relative = path.strip_prefix(&paths.home).unwrap_or(&path);
            Path::new("~").join(relative).display().to_string()
        });
        Ok(AgentDetail {
            id,
            name: agent.name.clone(),
            host,
            state: state(&agent, &checklist),
            added_at: agent.created_at,
            token_expires_at: agent.token_expires_at,
            config_path,
            checklist,
            first_request: activity.first,
            prompt: format!(
                "Run the Apassy sandbox test: in the folder {}, use apassy_run_with_secrets with the credential \"Sandbox test\" and run: test -n \"$SANDBOX_TEST_TOKEN\" && echo ok",
                self.sandbox.display(),
            ),
            projects,
            exceptions,
        })
    }

    /// The Bouncer figures of this Mac. `days` has the start of each local day, oldest
    /// first; the last day ends at `until`. The caller knows the time zone.
    pub fn report(&self, days: &[u64], until: u64) -> Result<AgentReport> {
        read_report(&self.vault, days, until)
    }

    pub fn remove(&self, id: u64) -> Result<Removed> {
        let mut setups = lock(&self.setups);
        if setups
            .slot
            .as_ref()
            .is_some_and(|slot| slot.phase == SetupPhase::Writing)
        {
            return Err(AgentError::new("busy", "An agent setup is active."));
        }
        let epoch = with_vault(&self.vault, |vault| {
            if !local_agents(vault)?.iter().any(|agent| agent.id == id) {
                return Err(AgentError::not_found());
            }
            vault.revoke_agent(id)?;
            Ok(vault.epoch())
        })?;
        // A token that has not been read must not be shown after revocation.
        if let Some(slot) = setups
            .slot
            .as_mut()
            .filter(|slot| slot.agent_id == Some(id) && slot.epoch == epoch)
        {
            slot.token = None;
        }
        drop(setups);
        let denied = self
            .approvals
            .as_ref()
            .map_or(0, |queue| queue.deny_agent(id, epoch));
        (self.waker)(Topic::Agents);
        Ok(Removed {
            removed: id,
            denied,
        })
    }

    /// Start a setup. With `replace`, the setup may replace the wrappers of another
    /// vault, but only the exact wrappers of the last `other_vault` refusal.
    pub fn add(&self, host: AgentHost, name: Option<&str>, replace: bool) -> Result<SetupStarted> {
        let epoch = with_vault(&self.vault, |vault| Ok(vault.epoch()))?;
        let name = name.unwrap_or_else(|| host.agent_name()).trim();
        if name.is_empty() || name.len() > 64 || name.chars().any(char::is_control) {
            return Err(AgentError::new("invalid_input", "Type a valid agent name."));
        }
        let mut setups = lock(&self.setups);
        if let Some(slot) = &mut setups.slot {
            slot.expire_token(&self.vault, Instant::now());
        }
        if setups.stopping
            || setups
                .worker
                .as_ref()
                .is_some_and(|worker| !worker.is_finished())
            || setups.slot.as_ref().is_some_and(|slot| {
                slot.token.is_some() && slot.token_until.is_some_and(|until| Instant::now() < until)
            })
            || self.prompt.busy()
        {
            return Err(AgentError::new(
                "busy",
                "An owner check or agent setup is active.",
            ));
        }
        self.helpers(host)?;
        let replace = if replace {
            let shown = setups
                .slot
                .as_ref()
                .filter(|slot| slot.epoch == epoch && slot.phase == SetupPhase::Failed)
                .and_then(|slot| slot.replace)
                .filter(|(shown, _)| host.setup().is_some() && *shown == host.setup())
                .map(|(_, digest)| digest);
            Some(shown.ok_or_else(|| {
                AgentError::new(
                    "invalid_input",
                    "There is no connection to replace. Start the setup again.",
                )
            })?)
        } else {
            None
        };
        let mut bytes = [0; 16];
        getrandom::fill(&mut bytes)
            .map_err(|_| AgentError::new("internal", "Cannot start agent setup."))?;
        let id = crate::companion::crypto::hex(&bytes);
        let cancel = AuthCancel::new();
        let work = SetupWork {
            id: id.clone(),
            host,
            name: name.to_owned(),
            epoch,
            attempt: u64::from_le_bytes(bytes[..8].try_into().expect("8 bytes")) >> 12,
            cancel: cancel.clone(),
            gate: self.gate.clone(),
            prompt: Arc::clone(&self.prompt),
            vault: Arc::clone(&self.vault),
            paths: self.paths.clone(),
            confined_home: self.confined_home,
            replace,
            sandbox: self.sandbox.clone(),
            socket: self.socket.clone(),
            setups: Arc::clone(&self.setups),
            poll: Arc::clone(&self.poll),
            waker: Arc::clone(&self.waker),
        };
        setups.slot = Some(SetupSlot {
            id: id.clone(),
            epoch,
            cancel,
            phase: SetupPhase::Checking,
            agent_id: None,
            error: None,
            token: None,
            token_until: None,
            mcp_command: None,
            finished: false,
            replace: None,
        });
        let worker = thread::Builder::new()
            .name("apassy-agent-setup".into())
            .spawn(move || work.run());
        match worker {
            Ok(worker) => setups.worker = Some(worker),
            Err(_) => {
                setups.slot = None;
                return Err(AgentError::new("internal", "Cannot start agent setup."));
            }
        }
        drop(setups);
        (self.waker)(Topic::Agents);
        Ok(SetupStarted {
            setup: id,
            state: SetupPhase::Checking,
        })
    }

    pub fn setup(&self, id: &str) -> Result<SetupStatus> {
        let mut setups = lock(&self.setups);
        let slot = setups
            .slot
            .as_mut()
            .filter(|slot| slot.id == id)
            .ok_or_else(|| {
                AgentError::new("not_found", "This agent setup is no longer available.")
            })?;
        slot.expire_token(&self.vault, Instant::now());
        if slot.token.is_some()
            && !lock(&self.vault)
                .as_ref()
                .is_some_and(|vault| !vault.is_locked() && vault.epoch() == slot.epoch)
        {
            slot.token = None;
        }
        Ok(SetupStatus {
            state: slot.phase,
            agent_id: slot.agent_id,
            error: slot.error.clone(),
            token: slot.token.take(),
            mcp_command: slot.mcp_command.clone(),
        })
    }

    pub fn finish(&self, id: &str) {
        let mut setups = lock(&self.setups);
        if let Some(slot) = setups.slot.as_mut().filter(|slot| slot.id == id) {
            slot.finished = true;
            slot.discard_unread(&self.vault);
            if slot.phase == SetupPhase::Checking {
                slot.cancel.cancel();
                slot.phase = SetupPhase::Cancelled;
            }
        }
        drop(setups);
        (self.waker)(Topic::Agents);
    }

    pub fn shutdown(&self) {
        let worker = {
            let mut setups = lock(&self.setups);
            setups.stopping = true;
            if let Some(slot) = &mut setups.slot {
                slot.cancel.cancel();
                slot.finished = true;
                slot.discard_unread(&self.vault);
            }
            setups.worker.take()
        };
        if let Some(worker) = worker {
            let _ = worker.join();
        }
    }

    pub fn tick(&self) {
        let now = Instant::now();
        let expired = lock(&self.setups)
            .slot
            .as_mut()
            .is_some_and(|slot| slot.expire_token(&self.vault, now));
        if expired {
            (self.waker)(Topic::Agents);
        }
        {
            let mut poll = lock(&self.poll);
            if !poll.incomplete
                || poll.until.is_none_or(|until| now >= until)
                || poll.next.is_some_and(|next| now < next)
            {
                return;
            }
            poll.next = Some(now + POLL_INTERVAL);
        }
        let latest = with_vault(&self.vault, |vault| {
            Ok(vault
                .bouncer_log(None, 1, None)?
                .into_iter()
                .next()
                .map(|row| (row.decision_log_id, row.use_outcome)))
        });
        let Ok(latest) = latest else { return };
        let receipts = [SetupHost::Claude, SetupHost::Codex].map(|host| {
            self.paths
                .as_ref()
                .and_then(|paths| fs::metadata(paths.hook_receipt(host)).ok())
                .and_then(|file| file.modified().ok())
        });
        let changes = PollChanges { latest, receipts };
        let mut poll = lock(&self.poll);
        if poll.changes.as_ref() != Some(&changes) {
            poll.changes = Some(changes);
            drop(poll);
            (self.waker)(Topic::Agents);
        }
    }

    fn helpers(&self, host: AgentHost) -> Result<()> {
        // Other can use a manually installed MCP server.
        if host == AgentHost::Other {
            return Ok(());
        }
        let paths = self
            .paths
            .as_ref()
            .ok_or_else(|| AgentError::unavailable("Cannot prepare the temporary host folder."))?;
        for name in ["apassy-mcp", "apassy-hook"] {
            if !fs::metadata(paths.program_dir.join(name))
                .is_ok_and(|file| file.is_file() && file.permissions().mode() & 0o111 != 0)
            {
                return Err(AgentError::unavailable(format!(
                    "The app needs the executable {name}."
                )));
            }
        }
        Ok(())
    }

    fn read(&self, only: Option<u64>, since: Option<u64>) -> Result<Snapshot> {
        let (agents, epoch, vault_id) = with_vault(&self.vault, |vault| {
            let mut agents = local_agents(vault)?;
            agents.retain(|agent| only.is_none_or(|id| id == agent.id));
            Ok((agents, vault.epoch(), vault.sync_identity()?.vault_id))
        })?;
        if agents.is_empty() {
            return Ok(Snapshot {
                agents,
                activity: BTreeMap::new(),
                epoch,
                vault_id,
            });
        }
        let created: BTreeMap<_, _> = agents
            .iter()
            .map(|agent| (agent.id, agent.created_at))
            .collect();
        let today = since.unwrap_or_else(|| {
            let now = unix_now();
            now - now % 86_400
        });
        let mut before = None;
        let mut activity = BTreeMap::<_, Activity>::new();
        loop {
            let rows = with_vault(&self.vault, |vault| {
                if vault.epoch() != epoch {
                    return Err(AgentError::new("cancelled", "The open vault changed."));
                }
                Ok(vault.bouncer_log(before, stats::BOUNCER_LOG_PAGE, None)?)
            })?;
            let Some(last) = rows.last() else { break };
            before = Some(last.decision_log_id);
            for row in rows {
                if row.request == "run"
                    && created.get(&row.agent_id).is_some_and(|at| row.at >= *at)
                {
                    activity.entry(row.agent_id).or_default().record(row, today);
                }
            }
        }
        Ok(Snapshot {
            agents,
            activity,
            epoch,
            vault_id,
        })
    }

    fn checklist(
        &self,
        agent: &AgentSummary,
        host: AgentHost,
        legacy: bool,
        first: Option<&FirstRequest>,
    ) -> Vec<Check> {
        let mut checks = Vec::new();
        let mut legacy_ready = false;
        if let Some((host, paths)) = host.setup().zip(self.paths.as_ref()) {
            let health = host_health(&HostDirs::from(paths), host);
            checks.push(Check::required(
                "mcp_server",
                health.mcp && health.mcp_executable,
                "mcp_missing",
            ));
            legacy_ready = legacy
                && health.mcp
                && health.mcp_executable
                && health.hook
                && health.hook_executable
                && !health.hooks_disabled;
            let at = health.broker_ack_at.filter(|at| *at >= agent.created_at);
            let (state, reason) = if health.hooks_disabled {
                (CheckState::Failed, Some("hooks_disabled"))
            } else if !health.hook || !health.hook_executable {
                (CheckState::Failed, Some("hook_missing"))
            } else if at.is_some() || legacy_ready {
                (CheckState::Done, None)
            } else if host == SetupHost::Codex {
                (CheckState::Waiting, Some("hook_untrusted"))
            } else {
                (CheckState::Waiting, None)
            };
            checks.push(Check {
                step: "prompt_hook",
                state,
                reason,
                at,
            });
        } else {
            checks.push(Check {
                step: "token",
                state: CheckState::Done,
                reason: None,
                at: Some(agent.token_issued_at),
            });
        }
        if legacy_ready {
            // The previous app did not require a recorded sandbox request.
            return checks;
        }
        let (state, at) = match first {
            None => (CheckState::Waiting, None),
            Some(first) if first.outcome == RequestOutcome::Allowed => {
                (CheckState::Done, Some(first.at))
            }
            Some(first) => (CheckState::Seen, Some(first.at)),
        };
        checks.push(Check {
            step: "first_request",
            state,
            at,
            reason: None,
        });
        checks
    }
}

impl SetupSlot {
    fn complete(&mut self, vault: &SharedVault, id: u64, token: Option<Zeroizing<String>>) {
        if token.is_some() && self.finished {
            self.revoke_unclaimed(vault, id);
            return;
        }
        self.phase = SetupPhase::Done;
        self.agent_id = Some(id);
        self.token_until = token.as_ref().map(|_| Instant::now() + TOKEN_LIMIT);
        self.token = token;
    }

    fn expire_token(&mut self, vault: &SharedVault, now: Instant) -> bool {
        if self.token.is_some() && self.token_until.is_some_and(|until| now >= until) {
            self.discard_unread(vault);
            return true;
        }
        false
    }

    fn discard_unread(&mut self, vault: &SharedVault) {
        if self.token.take().is_some()
            && let Some(id) = self.agent_id
        {
            self.revoke_unclaimed(vault, id);
        }
    }

    fn revoke_unclaimed(&mut self, vault: &SharedVault, id: u64) {
        self.token_until = None;
        self.agent_id = None;
        self.phase = SetupPhase::Cancelled;
        if let Err(error) = revoke_in_epoch(vault, self.epoch, id) {
            self.phase = SetupPhase::Failed;
            self.error = Some(error);
        }
    }
}

fn revoke_in_epoch(vault: &SharedVault, epoch: [u8; 32], id: u64) -> Result<()> {
    with_vault(vault, |vault| {
        if vault.epoch() != epoch {
            return Err(cancelled());
        }
        Ok(vault.revoke_agent(id)?)
    })
}

#[derive(Default)]
struct DecisionLogCache {
    path: Option<PathBuf>,
    stamps: [Option<(u64, SystemTime)>; 2],
    runs: BTreeSet<(u64, u64)>,
}

impl DecisionLogCache {
    fn contains_run(&mut self, id: u64, at: u64) -> bool {
        let Some(path) = decision_log::enabled_path().map(Path::to_path_buf) else {
            *self = Self::default();
            return false;
        };
        let stamps = [path.clone(), decision_log::rotated(&path)].map(|file| {
            let metadata = fs::symlink_metadata(file).ok()?;
            Some((metadata.len(), metadata.modified().ok()?))
        });
        if self.path.as_ref() != Some(&path) || self.stamps != stamps {
            self.runs = decision_log::read(&path)
                .into_iter()
                .filter(|line| line.request == "run")
                .map(|line| (line.agent_id, line.at))
                .collect();
            self.path = Some(path);
            self.stamps = stamps;
        }
        self.runs.contains(&(id, at))
    }
}

impl Poll {
    fn begin(&mut self, epoch: [u8; 32]) {
        self.epoch = Some(epoch);
        self.incomplete = true;
        self.until = Some(Instant::now() + POLL_LIMIT);
        self.next = None;
        self.changes = None;
    }
}

struct Connection {
    id: u64,
    host: AgentHost,
    legacy: bool,
    vault_id: Option<String>,
}

struct Connections {
    claude: Option<Connection>,
    codex: Option<Connection>,
}

impl Connections {
    fn read(paths: Option<&SetupPaths>) -> Self {
        let read = |host: SetupHost| {
            let raw = fs::read(paths?.connection(host)).ok()?;
            let value: serde_json::Value = serde_json::from_slice(&raw).ok()?;
            if value["host"] != host.id() {
                return None;
            }
            let id = value["agent_id"]
                .as_u64()
                .or_else(|| value["agent_id"].as_str()?.parse().ok())?;
            let native_host = serde_json::from_value::<AgentHost>(value["native_host"].clone())
                .ok()
                .filter(|native| native.setup() == Some(host));
            let default = match host {
                SetupHost::Claude => AgentHost::ClaudeCode,
                SetupHost::Codex => AgentHost::Codex,
            };
            let legacy = value.get("native_host").is_none();
            Some(Connection {
                id,
                host: if legacy { default } else { native_host? },
                legacy,
                vault_id: value["vault_id"].as_str().map(str::to_owned),
            })
        };
        Self {
            claude: read(SetupHost::Claude),
            codex: read(SetupHost::Codex),
        }
    }

    fn host(&self, agent: &AgentSummary, vault_id: &str) -> (AgentHost, bool) {
        for connection in [self.codex.as_ref(), self.claude.as_ref()]
            .into_iter()
            .flatten()
        {
            if connection.id == agent.id
                && connection
                    .vault_id
                    .as_deref()
                    .is_none_or(|id| id == vault_id)
            {
                let host = if connection.legacy
                    && connection.host == AgentHost::ClaudeCode
                    && AgentHost::guess(&agent.name) == AgentHost::T3Code
                {
                    AgentHost::T3Code
                } else {
                    connection.host
                };
                return (host, connection.legacy);
            }
        }
        (AgentHost::Other, false)
    }
}

fn state(agent: &AgentSummary, checklist: &[Check]) -> AgentState {
    if agent.token_expired_at(unix_now()) {
        AgentState::TokenExpired
    } else if checklist
        .iter()
        .any(|check| matches!(check.state, CheckState::Failed | CheckState::Seen))
    {
        AgentState::NeedsAttention
    } else if checklist
        .iter()
        .all(|check| check.state == CheckState::Done)
    {
        AgentState::Ready
    } else {
        AgentState::SettingUp
    }
}

fn read_report(vault: &SharedVault, days: &[u64], until: u64) -> Result<AgentReport> {
    let mut ends = days.iter().skip(1).copied().chain([until]);
    let (Some(&since), true) = (
        days.first(),
        days.len() <= REPORT_DAYS
            && i64::try_from(until).is_ok()
            && days
                .iter()
                .all(|start| ends.next().is_some_and(|end| *start < end)),
    ) else {
        return Err(AgentError::new("invalid_input", "The request is invalid."));
    };
    let (epoch, local, remote, pruned) = with_vault(vault, |vault| {
        let local: BTreeSet<_> = local_agents(vault)?.iter().map(|agent| agent.id).collect();
        // The vault keeps the newest decisions. The identifiers grow by one, so no
        // decision is gone while the newest identifier is within the limit.
        let pruned = vault
            .bouncer_log(None, 1, None)?
            .first()
            .is_some_and(|row| row.decision_log_id > MAX_DECISION_ROWS as u64)
            // An allowed run from before the report means that all newer ones are kept. The
            // vault keeps denials of the owner longer, so they show nothing here.
            && !vault
                .bouncer_stats(0, since, None)
                .is_ok_and(|stats| stats.runs > stats.denied);
        Ok((vault.epoch(), local, vault.cloud_agent_ids()?, pruned))
    })?;
    let read = |since: u64, until: u64| -> Result<ReportPeriod> {
        // Release the vault between the days: a request of an agent must not wait for all.
        let stats = with_vault(vault, |vault| {
            if vault.epoch() != epoch {
                return Err(AgentError::new("cancelled", "The open vault changed."));
            }
            Ok(vault.bouncer_stats(since, until, None)?)
        })?;
        Ok(ReportPeriod {
            since,
            until,
            complete: true,
            runs: stats.runs,
            asked: stats.asked,
            denied: stats.denied,
            allowed_without_asking: stats.allowed_by_bouncer,
            median_answer_ms: stats.answer_p50_ms,
            owner_answers: stats.owner_answers,
            agents: stats
                .agents
                .into_iter()
                .map(|agent| ReportAgent {
                    source: if local.contains(&agent.agent_id) {
                        ReportSource::Local
                    } else if remote.contains(&agent.agent_id) {
                        ReportSource::Remote
                    } else {
                        ReportSource::Removed
                    },
                    id: agent.agent_id,
                    name: agent.name,
                    runs: agent.runs,
                    asked: agent.asked,
                    denied: agent.not_allowed,
                    allowed_without_asking: agent.allowed_by_bouncer,
                })
                .collect(),
        })
    };
    let ends = days.iter().skip(1).copied().chain([until]);
    let mut periods = days
        .iter()
        .zip(ends)
        .map(|(start, end)| read(*start, end))
        .collect::<Result<Vec<_>>>()?;
    let mut total = read(since, until)?;
    if pruned {
        total.complete = false;
        // The day of the oldest allowed run can have lost its first decisions.
        let oldest = periods.iter().position(|day| day.runs > day.denied);
        let partial = oldest.map_or(periods.len(), |day| day + 1);
        for day in &mut periods[..partial] {
            day.complete = false;
        }
    }
    Ok(AgentReport {
        total,
        days: periods,
    })
}

fn local_agents(vault: &Vault) -> Result<Vec<AgentSummary>> {
    let cloud: BTreeSet<_> = vault
        .cloud_agents()?
        .into_iter()
        .map(|agent| agent.agent_id)
        .collect();
    Ok(vault
        .list_agents()?
        .into_iter()
        .filter(|agent| !agent.revoked && !cloud.contains(&agent.id))
        .collect())
}

fn with_vault<T>(slot: &SharedVault, call: impl FnOnce(&mut Vault) -> Result<T>) -> Result<T> {
    let mut slot = lock(slot);
    let vault = slot
        .as_mut()
        .ok_or_else(|| AgentError::new("no_vault", "No vault is open."))?;
    if vault.is_locked() {
        return Err(AgentError::new("locked", "Unlock the vault first."));
    }
    call(vault)
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// The time of the owner check. The FFI fixture moves it some days forward, so a
/// token of the fixture has expired; the file is read only in a test build, whose
/// setup refuses the real home.
fn check_time(paths: &SetupPaths) -> u64 {
    #[cfg(feature = "insecure-test-kdf")]
    if let Some(days) = fs::read_to_string(paths.home.join(".apassy-test-days-later"))
        .ok()
        .and_then(|days| days.trim().parse::<u64>().ok())
    {
        return unix_now().saturating_add(days.saturating_mul(86_400));
    }
    let _ = paths;
    unix_now()
}

struct SetupWork {
    id: String,
    host: AgentHost,
    name: String,
    epoch: [u8; 32],
    attempt: u64,
    cancel: AuthCancel,
    gate: OwnerGate,
    prompt: Arc<OwnerPrompt>,
    vault: SharedVault,
    paths: Option<SetupPaths>,
    confined_home: bool,
    replace: Option<[u8; 32]>,
    sandbox: PathBuf,
    socket: Option<PathBuf>,
    setups: Arc<Mutex<Setups>>,
    poll: Arc<Mutex<Poll>>,
    waker: Waker,
}

impl SetupWork {
    fn run(self) {
        let result = self.perform();
        let start_poll = result.is_ok();
        let mut setups = lock(&self.setups);
        if let Some(slot) = setups.slot.as_mut().filter(|slot| slot.id == self.id) {
            match result {
                Ok((id, token)) => {
                    slot.complete(&self.vault, id, token);
                    if self.host == AgentHost::Other && slot.phase == SetupPhase::Done {
                        slot.mcp_command = self
                            .paths
                            .as_ref()
                            .map(|paths| paths.program_dir.join("apassy-mcp"));
                    }
                }
                Err(error) if error.code == "cancelled" => slot.phase = SetupPhase::Cancelled,
                Err(error) => {
                    slot.phase = SetupPhase::Failed;
                    slot.replace = error.replace.map(|digest| (self.host.setup(), digest));
                    slot.error = Some(error);
                }
            }
        }
        drop(setups);
        if start_poll {
            lock(&self.poll).begin(self.epoch);
            (self.waker)(Topic::Items);
        }
        (self.waker)(Topic::Agents);
    }

    fn perform(&self) -> Result<(u64, Option<Zeroizing<String>>)> {
        let managed = self.host.setup().zip(self.paths.as_ref());
        managed
            .map(|(host, paths)| {
                self.check_conflict(host, paths)?;
                write::plan_settings(paths, host, self.confined_home)
                    .map(|_| ())
                    .map_err(|error| self.config_error(error))
            })
            .transpose()?;
        let action = OwnerAction::RegisterSetupAgent {
            name: self.name.clone(),
        };
        let vault = Arc::clone(&self.vault);
        let epoch = self.epoch;
        let context = Arc::new(PromptContext {
            attempt: self.attempt,
            subject: "agent_setup",
            question: None,
            item: None,
            deadline: self.prompt.deadline(),
            still_shown: Box::new(move || {
                lock(&vault)
                    .as_ref()
                    .is_some_and(|vault| !vault.is_locked() && vault.epoch() == epoch)
            }),
        });
        let proof = authorize_prompted(
            &self.prompt,
            &self.gate,
            &action,
            context,
            false,
            &self.cancel,
            || Ok(()),
        )
        .map_err(|error| match error {
            OwnerAuthError::Cancelled
            | OwnerAuthError::TouchIdCancelled
            | OwnerAuthError::SessionChanged => cancelled(),
            OwnerAuthError::VaultLocked => AgentError::new("locked", "Unlock the vault first."),
            _ if self.prompt.busy() => AgentError::new("busy", "An owner check is active."),
            _ => AgentError::new("setup_failed", error.message()),
        })?;

        {
            let mut setups = lock(&self.setups);
            let slot = setups
                .slot
                .as_mut()
                .filter(|slot| slot.id == self.id && !slot.finished)
                .ok_or_else(cancelled)?;
            if self.cancel.is_cancelled() {
                return Err(cancelled());
            }
            slot.phase = SetupPhase::Writing;
        }
        (self.waker)(Topic::Agents);

        let mut proof = Some(proof);
        for attempt in 1..=3 {
            let result = (|| {
                let prepared = managed
                    .map(|(host, paths)| {
                        let wrappers = self.check_conflict(host, paths)?;
                        write::plan_settings(paths, host, self.confined_home)
                            .and_then(write::SettingsPlan::prepare)
                            .map(|settings| (settings, wrappers))
                            .map_err(|error| self.config_error(error))
                    })
                    .transpose()?;
                prepare_sandbox_folder(&self.sandbox)?;
                self.register_and_write(managed.map(|(_, paths)| paths).zip(prepared), &mut proof)
            })();
            if attempt == 3
                || proof.is_none()
                || !matches!(&result, Err(error) if error.reason == Some("config_changed"))
            {
                return result;
            }
        }
        unreachable!("the last attempt returns its result")
    }

    fn register_and_write(
        &self,
        managed: Option<(&SetupPaths, (write::PreparedSettings, [u8; 32]))>,
        proof: &mut Option<OwnerProof>,
    ) -> Result<(u64, Option<Zeroizing<String>>)> {
        // Keeping this vault session open through commit makes rollback independent of
        // a lock or vault switch. The host mutex is not needed for this work.
        with_vault(&self.vault, |vault| {
            if vault.epoch() != self.epoch || self.cancel.is_cancelled() {
                return Err(cancelled());
            }
            if let Some((_, (settings, _))) = &managed {
                settings
                    .verify()
                    .map_err(|error| self.config_error(error))?;
            }
            let vault_id = vault.sync_identity()?.vault_id;
            let proof = proof.take().expect("proof before registration");
            let (agent, token) =
                OwnerSession::register_setup_agent_in(vault, &self.name, true, proof)
                    .map_err(|error| AgentError::new("setup_failed", error.message))?;
            let result = if let Some((paths, (prepared, wrappers))) = managed {
                let token = SecretText::new(token.expose().to_owned());
                let mut sandbox_error = None;
                write::stage_native(
                    paths,
                    self.host,
                    self.socket.as_deref(),
                    prepared,
                    &token,
                    (agent.id, &vault_id),
                    wrappers,
                    || {
                        ensure_sandbox(vault).map_err(|error| {
                            sandbox_error = Some(error);
                            crate::agent_hosts::SetupError::new("Cannot prepare the sandbox.")
                                .at_stage("sandbox_failed")
                        })
                    },
                )
                .map(|()| None)
                .map_err(|error| {
                    let reason = error.code.unwrap_or("failed");
                    if reason == "sandbox_failed" {
                        sandbox_error.unwrap_or_else(AgentError::sandbox_failure)
                    } else {
                        self.config_error(error)
                    }
                })
            } else {
                ensure_sandbox(vault).map(|()| Some(Zeroizing::new(token.expose().to_owned())))
            };
            match result {
                Ok(token) => Ok((agent.id, token)),
                Err(error) => {
                    vault.revoke_agent(agent.id)?;
                    Err(error)
                }
            }
        })
    }

    /// Decide who owns the installed wrappers, by their tokens in the open vault.
    /// Returns the digest of the wrappers that this setup may replace.
    fn check_conflict(&self, host: SetupHost, paths: &SetupPaths) -> Result<[u8; 32]> {
        let wrappers = write::inspect_wrappers(paths, host);
        let connections = Connections::read(Some(paths));
        let connection = match host {
            SetupHost::Claude => connections.claude,
            SetupHost::Codex => connections.codex,
        };
        let failure = |reason, detail: Option<&Path>| host_failure(reason, host, paths, detail);
        let tokens = match &wrappers.owner {
            // A script of the owner is never replaced, also not on request.
            WrapperOwner::Foreign(path) => return Err(failure("wrapper_foreign", Some(path))),
            WrapperOwner::Managed(tokens) => tokens.as_slice(),
            WrapperOwner::Absent | WrapperOwner::Unreadable => &[],
        };
        if self.replace.is_some_and(|shown| shown != wrappers.digest) {
            return Err(AgentError {
                reason: Some("config_changed"),
                ..failure("wrappers_changed", None)
            });
        }
        // Some(true): this vault wrote the connection; Some(false): another vault did;
        // None: the connection does not name a vault (egui, the command line, or none).
        let (owner, written_here) = with_vault(&self.vault, |vault| {
            if vault.epoch() != self.epoch {
                return Err(cancelled());
            }
            let written_here = match connection.as_ref().and_then(|c| c.vault_id.as_deref()) {
                Some(id) => Some(id == vault.sync_identity()?.vault_id.as_str()),
                None => None,
            };
            if matches!(wrappers.owner, WrapperOwner::Unreadable) {
                return Ok((Owner::Unknown, written_here));
            }
            let mut found = Vec::new();
            for token in tokens {
                // Constant-time comparison in the vault. The token is never logged.
                found.push(match vault.identify_agent(token.expose()) {
                    Ok(agent) => Some(agent),
                    Err(error) if error.kind() == VaultErrorKind::NotFound => None,
                    Err(error) => return Err(error.into()),
                });
            }
            // The vault finds no revoked agent by its token. A connection that this
            // vault wrote names its agent and vault, so it can identify a removed agent.
            let removed_here = match &connection {
                Some(connection) if written_here == Some(true) => vault
                    .list_agents()?
                    .iter()
                    .any(|agent| agent.id == connection.id && agent.revoked),
                _ => false,
            };
            Ok((
                wrapper_owner(&found, removed_here, check_time(paths)),
                written_here,
            ))
        })?;
        match owner {
            Owner::Replaceable => Ok(wrappers.digest),
            Owner::Active(name) => Err(AgentError {
                message: format!(
                    "{} is already connected as \u{201c}{name}\u{201d}. Remove that agent first.",
                    host.default_name()
                ),
                ..failure("already_connected", None)
            }),
            Owner::Unknown if self.replace.is_some() => Ok(wrappers.digest),
            // Only a connection that names another vault is called one. Without a
            // vault in the connection, the text names only the unknown token.
            Owner::Unknown => Err(AgentError {
                reason: Some("other_vault"),
                replace: Some(wrappers.digest),
                ..failure(
                    if written_here == Some(false) {
                        "other_vault"
                    } else {
                        "unknown_token"
                    },
                    None,
                )
            }),
        }
    }

    fn config_error(&self, error: crate::agent_hosts::SetupError) -> AgentError {
        let reason = error.code.unwrap_or("failed");
        match (self.host.setup(), &self.paths) {
            (Some(host), Some(paths)) => {
                let mut failure = host_failure(reason, host, paths, None);
                if reason == "json_ambiguous" {
                    // The message names the file and the problem, never a value.
                    let (config, hooks) = paths.config_files(host);
                    for file in [config, hooks] {
                        if let Some(name) = file.file_name().and_then(|name| name.to_str())
                            && let Some(problem) = error.message.strip_prefix(name)
                        {
                            failure.message = format!("{}{problem}", shown(paths, &file));
                        }
                    }
                }
                failure
            }
            _ => AgentError {
                code: "setup_failed",
                message: "Cannot set up the agent. Try again.".into(),
                reason: Some(reason),
                replace: None,
            },
        }
    }
}

/// The owner of installed wrappers, from the agents of the open vault.
#[derive(Debug, PartialEq, Eq)]
enum Owner {
    /// No wrapper, or the wrappers of a revoked or expired agent of this vault.
    Replaceable,
    /// An agent of this vault that can still use the wrappers.
    Active(String),
    /// Another vault, or wrappers that cannot be read. The owner decides.
    Unknown,
}

fn wrapper_owner(found: &[Option<AgentSummary>], removed_here: bool, now: u64) -> Owner {
    if let Some(agent) = found
        .iter()
        .flatten()
        .find(|agent| !agent.token_expired_at(now))
    {
        Owner::Active(agent.name.clone())
    } else if found.iter().any(Option::is_none) && !removed_here {
        Owner::Unknown
    } else {
        Owner::Replaceable
    }
}

fn cancelled() -> AgentError {
    AgentError::new("cancelled", "Agent setup was cancelled.")
}

/// A path for a message: below the home it starts with `~`, so no user name is shown.
fn shown(paths: &SetupPaths, path: &Path) -> String {
    match path.strip_prefix(&paths.home) {
        Ok(rest) => format!("~/{}", rest.display()),
        Err(_) => path.display().to_string(),
    }
}

/// The text of a setup failure in the native app. It names the file and the next
/// step. `failure_message` stays the text of egui and the command line.
fn host_failure(
    reason: &'static str,
    host: SetupHost,
    paths: &SetupPaths,
    detail: Option<&Path>,
) -> AgentError {
    let (config, hooks) = paths.config_files(host);
    let (config, hooks) = (shown(paths, &config), shown(paths, &hooks));
    let folder = shown(paths, &paths.wrapper_dir);
    let name = host.default_name();
    let format = match host {
        SetupHost::Claude => "JSON",
        SetupHost::Codex => "TOML",
    };
    let message = match reason {
        "config_read" => format!("Cannot read {config}. Check its permissions, then try again."),
        "config_invalid" => format!("{config} is not valid {format}. Correct it, then try again."),
        "config_conflict" => format!(
            "{config} has another server with the name apassy. Remove it there, then try again."
        ),
        "config_write" => format!(
            "Cannot save {config}. Make sure that it is a file you can change, then try again."
        ),
        "config_changed" => format!("{config} or {hooks} changed during setup. Try again."),
        "hooks_read" => format!("Cannot read {hooks}. Check its permissions, then try again."),
        "hooks_invalid" => format!("{hooks} is not valid JSON. Correct it, then try again."),
        "hooks_disabled" => format!(
            "{hooks} turns off all hooks with disableAllHooks. Remove that setting, then try again."
        ),
        "hooks_write" => format!(
            "Cannot save {hooks}. Make sure that it is a file you can change, then try again."
        ),
        "wrapper_write" => format!(
            "Cannot save the Apassy files in {folder}. Check the permissions of the folder, then try again."
        ),
        "wrapper_foreign" => format!(
            "{} is not an Apassy file. Move it to another folder, then try again.",
            detail.map_or(folder.clone(), |path| shown(paths, path))
        ),
        "wrappers_changed" => {
            format!("The {name} connection in {folder} changed. Add the agent again.")
        }
        "other_vault" => format!(
            "{name} is connected to another vault. If you replace the connection, {name} stops using that vault."
        ),
        "unknown_token" => format!(
            "{name} is connected with a token that this vault does not know. If you replace the connection, {name} stops using that token."
        ),
        "already_connected" => format!("{name} is already connected. Remove that agent first."),
        "rollback_failed" => format!(
            "Setup failed, and Apassy cannot undo all its changes. Compare {config} and {hooks} with their .before-apassy copies."
        ),
        "json_ambiguous" => {
            format!(
                "{config} or {hooks} has a value that Apassy cannot save without a change. Correct it, then try again."
            )
        }
        _ => format!("Cannot set up {name}. Try again."),
    };
    AgentError {
        code: "setup_failed",
        message,
        reason: Some(reason),
        replace: None,
    }
}

fn prepare_sandbox_folder(folder: &Path) -> Result<()> {
    let bad = |_| AgentError::sandbox_failure();
    match fs::DirBuilder::new().mode(0o700).create(folder) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(bad(error)),
    }
    let folder_metadata = fs::symlink_metadata(folder).map_err(bad)?;
    if !folder_metadata.is_dir() {
        return Err(AgentError::sandbox_failure());
    }
    if folder_metadata.permissions().mode() & 0o777 != 0o700 {
        fs::set_permissions(folder, fs::Permissions::from_mode(0o700)).map_err(bad)?;
    }
    Ok(())
}

fn ensure_sandbox(vault: &mut Vault) -> Result<()> {
    let mut existing = vault
        .search(SANDBOX_TITLE)?
        .into_iter()
        .filter(|item| item.title == SANDBOX_TITLE);
    if let Some(item) = existing.next() {
        // Never ask the owner to run the test with an unrelated credential of the same name.
        if existing.next().is_none()
            && item.kind == crate::contracts::CredentialKind::ApiKey
            && vault.details(item.id)?.notes == SANDBOX_NOTES
            && vault
                .declaration(item.id)?
                .is_some_and(|details| details.project == SANDBOX)
            && vault
                .env_binding(item.id)?
                .is_some_and(|binding| binding.env_name == SANDBOX_ENV)
        {
            return Ok(());
        }
        return Err(AgentError::new(
            "setup_failed",
            "The vault already has a different credential named Sandbox test.",
        ));
    }

    let mut random = Zeroizing::new([0; 16]);
    getrandom::fill(random.as_mut()).map_err(|_| AgentError::sandbox_failure())?;
    let hex = Zeroizing::new(crate::companion::crypto::hex(random.as_ref()));
    let mut value = String::with_capacity("sandbox-".len() + hex.len());
    value.push_str("sandbox-");
    value.push_str(&hex);
    let item = vault.add(ItemDraft {
        title: SANDBOX_TITLE.into(),
        kind: crate::contracts::CredentialKind::ApiKey,
        notes: SANDBOX_NOTES.into(),
        tags: Vec::new(),
        fields: vec![Field {
            name: "token".into(),
            secret: true,
            value: SecretValue::new(value),
        }],
    })?;
    let configured = vault
        .set_env_binding(item.id, SANDBOX_ENV, "token")
        .and_then(|()| {
            vault
                .save_declaration(
                    item.id,
                    &Declaration {
                        project: SANDBOX.into(),
                        environment: Environment::Local,
                        risk: RiskLevel::Low,
                        scope: Scope::ReadOnly,
                        reversibility: Reversibility::Reversible,
                    },
                    None,
                    None,
                )
                .map(|_| ())
        });
    if let Err(error) = configured {
        let item = vault.details(item.id)?.summary;
        vault.delete(item.id, item.revision)?;
        return Err(error.into());
    }
    Ok(())
}

/// Test writes are confined to an existing temporary directory.
/// Canonicalization rejects a symlink that redirects the selected home out of it.
fn temporary_path(home: &Path) -> Option<PathBuf> {
    let home = fs::canonicalize(home).ok()?;
    [std::env::temp_dir(), PathBuf::from("/tmp")]
        .iter()
        .any(|root| fs::canonicalize(root).is_ok_and(|root| home != root && home.starts_with(root)))
        .then_some(home)
}

fn program_directory() -> Option<PathBuf> {
    // The FFI integration tests provide synthetic helpers in their own temporary
    // home. This is absent from release builds.
    #[cfg(all(debug_assertions, feature = "insecure-test-kdf"))]
    if let Some(path) = std::env::var_os("APASSY_TEST_AGENT_PROGRAM_DIR") {
        return temporary_path(Path::new(&path));
    }
    crate::agent_hosts::program_dir()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contracts::CredentialKind;
    use crate::vault::{
        DecidedBy, DecisionEntry, DecisionMeta, LoggedDecision, RequestKind, RequestSource,
    };

    #[test]
    #[should_panic(expected = "Agent setup tests cannot use the real home.")]
    fn real_home_is_unavailable_in_tests() {
        HostHome::Real.resolve(None);
    }

    #[test]
    fn cancelled_write_and_expired_other_token_revoke_the_agent() {
        const PASSPHRASE: &str = "synthetic passphrase";
        let directory = tempfile::tempdir().unwrap();
        let mut vault = Vault::create(&directory.path().join("test.apassy"), PASSPHRASE).unwrap();
        vault.unlock(PASSPHRASE).unwrap();
        let (cancelled, cancelled_token) = vault.register_agent("cancelled setup").unwrap();
        let (expired, expired_token) = vault.register_agent("expired setup").unwrap();
        let epoch = vault.epoch();
        let vault = Arc::new(Mutex::new(Some(vault)));
        let mut slot = SetupSlot {
            id: String::new(),
            epoch,
            cancel: AuthCancel::new(),
            phase: SetupPhase::Writing,
            agent_id: None,
            error: None,
            token: None,
            token_until: None,
            mcp_command: None,
            finished: true,
            replace: None,
        };
        slot.complete(
            &vault,
            cancelled.id,
            Some(Zeroizing::new(cancelled_token.expose().to_owned())),
        );
        assert!(slot.phase == SetupPhase::Cancelled && slot.token.is_none());
        assert!(
            with_vault(&vault, |vault| Ok(vault
                .list_agents()?
                .iter()
                .any(|agent| agent.id == cancelled.id && agent.revoked)))
            .unwrap()
        );

        slot.finished = false;
        slot.phase = SetupPhase::Writing;
        slot.complete(
            &vault,
            expired.id,
            Some(Zeroizing::new(expired_token.expose().to_owned())),
        );
        assert!(slot.phase == SetupPhase::Done && slot.token.is_some());
        assert!(slot.expire_token(&vault, slot.token_until.unwrap()));
        assert!(slot.phase == SetupPhase::Cancelled && slot.token.is_none());
        assert!(
            with_vault(&vault, |vault| Ok(vault
                .list_agents()?
                .iter()
                .all(|agent| agent.revoked)))
            .unwrap()
        );
    }

    const NOON: u64 = 1_800_014_400;
    const DAY: u64 = 86_400;

    fn decide(vault: &mut Vault, agent: u64, at: u64, asked: Option<u64>, allow: bool) {
        vault
            .record_decision_with(
                &DecisionEntry {
                    at,
                    agent_id: agent,
                    agent_name: format!("Agent {agent}"),
                    project_dir: String::new(),
                    cwd_rel: String::new(),
                    items: Vec::new(),
                    user_request: String::new(),
                    user_request_source: RequestSource::None,
                    command: vec!["true".into()],
                    purpose: "synthetic".into(),
                    env_names: Vec::new(),
                    declarations: Vec::new(),
                    rule_flags: Vec::new(),
                    known_safe: false,
                    model_facts: Vec::new(),
                    pattern: String::new(),
                    grant_asks: false,
                    asked: asked.is_some(),
                    decision: if allow {
                        LoggedDecision::Allow
                    } else {
                        LoggedDecision::Deny
                    },
                    decided_by: match (asked, allow) {
                        (Some(_), _) => DecidedBy::Owner,
                        (None, true) => DecidedBy::Model,
                        (None, false) => DecidedBy::Rule,
                    },
                    remembered: false,
                    policy: String::new(),
                    note: String::new(),
                    instruction: String::new(),
                },
                &DecisionMeta {
                    request: RequestKind::Run,
                    wait_ms: asked,
                },
            )
            .unwrap();
    }

    #[test]
    fn report_counts_decisions_by_day_and_names_the_source_of_each_agent() {
        const PASSPHRASE: &str = "synthetic passphrase";
        let directory = tempfile::tempdir().unwrap();
        let mut vault = Vault::create(&directory.path().join("test.apassy"), PASSPHRASE).unwrap();
        vault.unlock(PASSPHRASE).unwrap();
        let (local, _) = vault.register_agent("local").unwrap();
        let (removed, _) = vault.register_agent("removed").unwrap();
        let item = vault
            .add(ItemDraft {
                title: "Synthetic".into(),
                kind: CredentialKind::ApiKey,
                notes: String::new(),
                tags: Vec::new(),
                fields: vec![Field {
                    name: "token".into(),
                    value: SecretValue::new("synthetic-report-value".into()),
                    secret: true,
                }],
            })
            .unwrap()
            .id;
        let remote = vault
            .add_cloud_agent("remote", &[item], 1, NOON + DAY)
            .unwrap();
        vault.revoke_agent(removed.id).unwrap();
        decide(&mut vault, local.id, NOON - DAY - 1, None, true); // Before the report.
        decide(&mut vault, local.id, NOON - DAY, None, true);
        decide(&mut vault, local.id, NOON - 1, Some(4_000), true);
        decide(&mut vault, local.id, NOON, Some(10_000), false);
        decide(&mut vault, removed.id, NOON + 1, None, false);
        decide(&mut vault, remote, NOON + 2, None, true);
        decide(&mut vault, local.id, NOON + 60, None, true); // The end is open.
        let vault = Arc::new(Mutex::new(Some(vault)));

        let report = read_report(&vault, &[NOON - DAY, NOON], NOON + 60).unwrap();
        let figures = |period: &ReportPeriod| {
            (
                period.runs,
                period.asked,
                period.denied,
                period.allowed_without_asking,
                period.median_answer_ms,
            )
        };
        assert_eq!(figures(&report.total), (5, 2, 2, 2, Some(7_000)));
        assert_eq!(figures(&report.days[0]), (2, 1, 0, 1, Some(4_000)));
        assert_eq!(figures(&report.days[1]), (3, 1, 2, 1, Some(10_000)));
        assert!(report.total.complete && report.days.iter().all(|day| day.complete));
        assert_eq!(
            (report.days[0].until, report.days[1].until),
            (NOON, NOON + 60)
        );
        let sources: BTreeMap<_, _> = report
            .total
            .agents
            .iter()
            .map(|agent| (agent.id, (agent.source, agent.runs)))
            .collect();
        assert_eq!(sources[&local.id], (ReportSource::Local, 3));
        assert_eq!(sources[&removed.id], (ReportSource::Removed, 1));
        assert_eq!(sources[&remote], (ReportSource::Remote, 1));

        // A day without runs has true zeros and no median.
        let empty = read_report(&vault, &[NOON + DAY], NOON + 2 * DAY).unwrap();
        assert_eq!(figures(&empty.total), (0, 0, 0, 0, None));
        assert!(empty.total.complete);
    }

    #[test]
    fn report_refuses_invalid_days_and_a_locked_vault() {
        const PASSPHRASE: &str = "synthetic passphrase";
        let directory = tempfile::tempdir().unwrap();
        let mut vault = Vault::create(&directory.path().join("test.apassy"), PASSPHRASE).unwrap();
        vault.unlock(PASSPHRASE).unwrap();
        let vault = Arc::new(Mutex::new(Some(vault)));
        let many: Vec<_> = (0..=REPORT_DAYS as u64).collect();
        for (days, until) in [
            (&[][..], NOON),
            (&[NOON][..], NOON),
            (&[NOON, NOON][..], NOON + 1),
            (&[NOON, NOON - 1][..], NOON + 1),
            (&[NOON][..], u64::MAX),
            (&many[..], NOON),
        ] {
            let error = read_report(&vault, days, until).err().unwrap();
            assert_eq!(error.code, "invalid_input");
        }
        lock(&vault).as_mut().unwrap().lock().unwrap();
        let error = read_report(&vault, &[NOON], NOON + 1).err().unwrap();
        assert_eq!(error.code, "locked");
        *lock(&vault) = None;
        let error = read_report(&vault, &[NOON], NOON + 1).err().unwrap();
        assert_eq!(error.code, "no_vault");
    }

    fn agent(name: &str, expires_at: u64) -> AgentSummary {
        AgentSummary {
            id: 7,
            name: name.into(),
            created_at: 0,
            revoked: false,
            token_issued_at: 0,
            token_expires_at: expires_at,
        }
    }

    #[test]
    fn wrapper_tokens_decide_the_owner_of_a_connection() {
        let now = 1_000;
        let active = Some(agent("Claude Code", now + 1));
        let expired = Some(agent("Old Claude Code", now));
        assert_eq!(wrapper_owner(&[], false, now), Owner::Replaceable);
        assert_eq!(
            wrapper_owner(&[expired.clone(), active.clone()], false, now),
            Owner::Active("Claude Code".into())
        );
        assert_eq!(
            wrapper_owner(&[None, active], true, now),
            Owner::Active("Claude Code".into())
        );
        // An expired agent of this vault is replaced without a question.
        assert_eq!(
            wrapper_owner(&[expired.clone(), expired.clone()], false, now),
            Owner::Replaceable
        );
        // A token that this vault does not know belongs to another vault, unless
        // this vault wrote the connection for an agent that it removed.
        assert_eq!(wrapper_owner(&[None, None], false, now), Owner::Unknown);
        assert_eq!(wrapper_owner(&[expired, None], false, now), Owner::Unknown);
        assert_eq!(wrapper_owner(&[None, None], true, now), Owner::Replaceable);
    }

    #[test]
    fn native_setup_texts_name_the_file_and_never_egui() {
        let paths =
            SetupPaths::in_home("/Users/someone", "/Applications/Apassy.app/Contents/MacOS");
        let reasons = [
            "config_read",
            "config_invalid",
            "config_conflict",
            "config_write",
            "config_changed",
            "hooks_read",
            "hooks_invalid",
            "hooks_disabled",
            "hooks_write",
            "wrapper_write",
            "wrapper_foreign",
            "wrappers_changed",
            "other_vault",
            "unknown_token",
            "already_connected",
            "rollback_failed",
            "json_ambiguous",
            "failed",
        ];
        for host in [SetupHost::Claude, SetupHost::Codex] {
            let mut messages = BTreeSet::new();
            for reason in reasons {
                let failure = host_failure(reason, host, &paths, None);
                let message = failure.message;
                assert_eq!(failure.reason, Some(reason));
                assert!(!message.contains("Advanced"), "{reason}: {message}");
                assert!(!message.contains("someone"), "{reason}: {message}");
                assert!(
                    message.contains("~/")
                        || matches!(
                            reason,
                            "other_vault" | "unknown_token" | "already_connected" | "failed"
                        ),
                    "{reason}: {message}"
                );
                assert!(messages.insert(message), "{reason} repeats a text");
            }
        }
        let claude = host_failure("config_conflict", SetupHost::Claude, &paths, None);
        assert_eq!(
            claude.message,
            "~/.claude.json has another server with the name apassy. Remove it there, then try again."
        );
        let codex = host_failure("hooks_invalid", SetupHost::Codex, &paths, None);
        assert_eq!(
            codex.message,
            "~/.codex/hooks.json is not valid JSON. Correct it, then try again."
        );
        let other = host_failure("other_vault", SetupHost::Claude, &paths, None);
        assert_eq!(
            other.message,
            "Claude Code is connected to another vault. If you replace the connection, Claude Code stops using that vault."
        );
        let unknown = host_failure("unknown_token", SetupHost::Codex, &paths, None);
        assert!(!unknown.message.contains("vault."), "{}", unknown.message);
        let foreign = host_failure(
            "wrapper_foreign",
            SetupHost::Claude,
            &paths,
            Some(&paths.wrapper(SetupHost::Claude, "mcp")),
        );
        assert!(
            foreign
                .message
                .starts_with("~/.config/apassy/apassy-mcp-claude.sh is not")
        );
    }
}
