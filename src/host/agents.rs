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
    AgentHost, HostDirs, SetupHost, SetupPaths, failure_message, host_health, write,
};
use crate::broker::{
    SharedVault,
    approvals::{ApprovalQueue, OwnerAction, OwnerAuthError, OwnerGate, OwnerProof},
};
use crate::decision_log::{self, DecisionOutcome};
use crate::native::AuthCancel;
use crate::owner::{owner_store::OwnerSession, wire::SecretText};
use crate::vault::{
    AgentSummary, Declaration, Environment, Field, ItemDraft, Reversibility, RiskLevel, Scope,
    SecretValue, Vault, VaultError, VaultErrorKind, stats,
};

const SANDBOX: &str = "apassy-sandbox";
const SANDBOX_TITLE: &str = "Sandbox test";
const SANDBOX_NOTES: &str = "Synthetic value for the Apassy setup test.";
const SANDBOX_ENV: &str = "SANDBOX_TEST_TOKEN";
const POLL_INTERVAL: Duration = Duration::from_secs(2);
const POLL_LIMIT: Duration = Duration::from_secs(15 * 60);
const TOKEN_LIMIT: Duration = Duration::from_secs(10 * 60);

type Result<T> = std::result::Result<T, AgentError>;

#[derive(Clone, Debug, Serialize)]
pub struct AgentError {
    pub code: &'static str,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
}

impl AgentError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            reason: None,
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

    pub fn add(&self, host: AgentHost, name: Option<&str>) -> Result<SetupStarted> {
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
                    .map_err(config_error)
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
                        self.check_conflict(host, paths)?;
                        write::plan_settings(paths, host, self.confined_home)
                            .and_then(write::SettingsPlan::prepare)
                            .map_err(config_error)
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
        managed: Option<(&SetupPaths, write::PreparedSettings)>,
        proof: &mut Option<OwnerProof>,
    ) -> Result<(u64, Option<Zeroizing<String>>)> {
        // Keeping this vault session open through commit makes rollback independent of
        // a lock or vault switch. The host mutex is not needed for this work.
        with_vault(&self.vault, |vault| {
            if vault.epoch() != self.epoch || self.cancel.is_cancelled() {
                return Err(cancelled());
            }
            if let Some((_, settings)) = &managed {
                settings.verify().map_err(config_error)?;
            }
            let vault_id = vault.sync_identity()?.vault_id;
            let proof = proof.take().expect("proof before registration");
            let (agent, token) =
                OwnerSession::register_setup_agent_in(vault, &self.name, true, proof)
                    .map_err(|error| AgentError::new("setup_failed", error.message))?;
            let result = if let Some((paths, prepared)) = managed {
                let token = SecretText::new(token.expose().to_owned());
                let mut sandbox_error = None;
                write::stage_native(
                    paths,
                    self.host,
                    self.socket.as_deref(),
                    prepared,
                    &token,
                    (agent.id, &vault_id),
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
                        config_error(error)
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

    fn check_conflict(&self, host: SetupHost, paths: &SetupPaths) -> Result<()> {
        let connections = Connections::read(Some(paths));
        let current = match host {
            SetupHost::Claude => connections.claude,
            SetupHost::Codex => connections.codex,
        };
        with_vault(&self.vault, |vault| {
            if vault.epoch() != self.epoch {
                return Err(cancelled());
            }
            let vault_id = vault.sync_identity()?.vault_id;
            if let Some(connection) = &current {
                if connection
                    .vault_id
                    .as_deref()
                    .is_some_and(|id| id != vault_id)
                    || vault
                        .list_agents()?
                        .iter()
                        .any(|agent| agent.id == connection.id && !agent.revoked)
                {
                    return Err(config_failure("config_conflict"));
                }
            }
            if current
                .as_ref()
                .and_then(|connection| connection.vault_id.as_ref())
                .is_none()
                && ["mcp", "hook"]
                    .into_iter()
                    .any(|tool| fs::symlink_metadata(paths.wrapper(host, tool)).is_ok())
            {
                return Err(config_failure("config_conflict"));
            }
            Ok(())
        })
    }
}

fn cancelled() -> AgentError {
    AgentError::new("cancelled", "Agent setup was cancelled.")
}

fn config_error(error: crate::agent_hosts::SetupError) -> AgentError {
    let code = error.code.unwrap_or("failed");
    if code == "json_ambiguous" {
        return AgentError {
            code: "setup_failed",
            message: error.message,
            reason: Some(code),
        };
    }
    config_failure(code)
}

fn config_failure(reason: &'static str) -> AgentError {
    AgentError {
        code: "setup_failed",
        message: failure_message(reason.as_bytes()).into(),
        reason: Some(reason),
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
}
