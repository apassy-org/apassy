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

use super::{BrokerState, Host, Topic, Waker, owner_prompt::OwnerPrompt};
use crate::agent_hosts::{AgentHost, HostDirs, SetupHost, SetupPaths, host_health};
use crate::broker::{ApprovalQueue, SharedVault};
use crate::decision_log::{self, DecisionOutcome};
use crate::vault::{AgentSummary, Vault, VaultError, VaultErrorKind, stats};

const SANDBOX: &str = "apassy-sandbox";
const SANDBOX_TITLE: &str = "Sandbox test";
const SANDBOX_NOTES: &str = "Synthetic value for the Apassy setup test.";
const SANDBOX_ENV: &str = "APASSY_SANDBOX_TEST";
const POLL_INTERVAL: Duration = Duration::from_secs(2);
const POLL_LIMIT: Duration = Duration::from_secs(15 * 60);
const TOKEN_LIMIT: Duration = Duration::from_secs(10 * 60);

type Result<T> = std::result::Result<T, AgentError>;

#[derive(Debug, Serialize)]
pub struct AgentError {
    pub code: &'static str,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
}

impl AgentError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self { code, message: message.into(), reason: None }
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
            _ => Self::new("internal", "Cannot read or change the agent.")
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
            state: if present { CheckState::Done } else { CheckState::Failed },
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

#[derive(Default)]
struct Activity {
    last_at: Option<u64>,
    first: Option<FirstRequest>,
    projects: BTreeMap<String, ProjectRow>,
}

impl Activity {
    fn record(&mut self, row: stats::LogRow, today: u64) {
        self.last_at = Some(self.last_at.map_or(row.at, |previous| previous.max(row.at)));
        if !row.project.is_empty() {
            let project = self.projects.entry(row.project.clone()).or_default();
            project.label = row.project;
            project.last_at = project.last_at.max(row.at);
            project.requests_today += usize::from(row.at >= today);
        }
        let outcome = match row.outcome_kind() {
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
                outcome == RequestOutcome::Allowed || (
                    first.outcome != RequestOutcome::Allowed && row.at <= first.at
                )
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
    cancel: crate::native::AuthCancel,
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

/// Uses its own vault reference, so checks and file writes never lock the host.
pub struct AgentDesk {
    vault: SharedVault,
    prompt: Arc<OwnerPrompt>,
    approvals: Option<Arc<ApprovalQueue>>,
    paths: Option<SetupPaths>,
    sandbox: PathBuf,
    socket: Option<PathBuf>,
    waker: Waker,
    setups: Arc<Mutex<Setups>>,
    poll: Arc<Mutex<Poll>>,
}

impl AgentDesk {
    pub fn new(host: &Host, prompt: Arc<OwnerPrompt>, paths: Option<SetupPaths>) -> Self {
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
            vault: host.session.shared_vault(),
            prompt,
            approvals,
            paths,
            sandbox: host.vault_list.data_dir.join(SANDBOX),
            socket,
            waker,
            setups: Arc::default(),
            poll: Arc::default(),
        }
    }

    pub fn list(&self) -> Result<AgentList> {
        let (agents, mut activity, epoch) = self.read(None)?;
        let connections = Connections::read(self.paths.as_ref());
        let agents: Vec<_> = agents.into_iter().map(|agent| {
            let host = connections.host(&agent);
            let activity = activity.remove(&agent.id).unwrap_or_default();
            let checklist = self.checklist(&agent, host, activity.first.as_ref());
            AgentRow {
                state: state(&agent, &checklist),
                id: agent.id,
                name: agent.name,
                host,
                last_request_at: activity.last_at,
            }
        }).collect();

        let mut poll = lock(&self.poll);
        if poll.epoch != Some(epoch) {
            poll.begin(epoch);
        }
        poll.incomplete = agents.iter().any(|agent| {
            matches!(agent.state, AgentState::SettingUp | AgentState::NeedsAttention)
        });
        drop(poll);

        let hosts = AgentHost::ALL.into_iter().map(|host| {
            let reason = self.helpers(host).err().map(|error| error.message);
            HostOption { host, available: reason.is_none(), reason }
        }).collect();
        Ok(AgentList { agents, hosts })
    }

    pub fn detail(&self, id: u64) -> Result<AgentDetail> {
        let (agents, mut activity, epoch) = self.read(Some(id))?;
        let agent = agents.into_iter().next().ok_or_else(AgentError::not_found)?;
        let host = Connections::read(self.paths.as_ref()).host(&agent);
        let mut activity = activity.remove(&id).unwrap_or_default();
        let checklist = self.checklist(&agent, host, activity.first.as_ref());
        if let Some(first) = &mut activity.first {
            first.log_at = decision_log::enabled_path()
                .map(decision_log::read)
                .unwrap_or_default()
                .iter()
                .any(|line| line.agent_id == id && line.at == first.at && line.request == "run")
                .then_some(first.at);
        }

        let exceptions = with_vault(&self.vault, |vault| {
            if vault.epoch() != epoch {
                return Err(AgentError::new("cancelled", "The open vault changed."));
            }
            vault.agent_exceptions(id)?.into_iter().filter(|exception| {
                exception.kind != crate::vault::ExceptionKind::Only
            }).map(|exception| {
                Ok(ExceptionRow {
                    credential: vault.details(exception.item_id)?.summary.title,
                    rule: exception.kind.as_str(),
                })
            }).collect::<Result<Vec<_>>>()
        })?;
        let mut projects: Vec<_> = activity.projects.into_values().collect();
        projects.sort_by(|a, b| b.last_at.cmp(&a.last_at).then_with(|| a.label.cmp(&b.label)));
        let config_path = host.setup().zip(self.paths.as_ref()).map(|(host, paths)| {
            let (path, _) = paths.config_files(host);
            path.strip_prefix(&paths.home)
                .map(|relative| format!("~/{}", relative.display()))
                .unwrap_or_else(|_| path.display().to_string())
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
                "Run the Apassy sandbox test: in the folder {}, use apassy_run_with_secrets with the credential \"Sandbox test\" and run: test -n \"$APASSY_SANDBOX_TEST\" && echo ok",
                self.sandbox.display(),
            ),
            projects,
            exceptions,
        })
    }

    pub fn remove(&self, id: u64) -> Result<Removed> {
        let epoch = with_vault(&self.vault, |vault| {
            if !local_agents(vault)?.iter().any(|agent| agent.id == id) {
                return Err(AgentError::not_found());
            }
            vault.revoke_agent(id)?;
            Ok(vault.epoch())
        })?;
        let denied = self.approvals.as_ref().map_or(0, |queue| queue.deny_agent(id, epoch));
        // A token that has not been read must not be shown after revocation.
        if let Some(slot) = lock(&self.setups).slot.as_mut().filter(|slot| slot.agent_id == Some(id)) {
            slot.token = None;
        }
        (self.waker)(Topic::Agents);
        Ok(Removed { removed: id, denied })
    }

    pub fn setup(&self, id: &str) -> Result<SetupStatus> {
        let mut setups = lock(&self.setups);
        let slot = setups.slot.as_mut().filter(|slot| slot.id == id).ok_or_else(|| {
            AgentError::new("not_found", "This agent setup is no longer available.")
        })?;
        slot.expire_token();
        Ok(SetupStatus {
            state: slot.phase,
            agent_id: slot.agent_id,
            error: slot.error.as_ref().map(|error| AgentError {
                code: error.code,
                message: error.message.clone(),
                reason: error.reason,
            }),
            token: slot.token.take(),
            mcp_command: slot.mcp_command.clone(),
        })
    }

    pub fn finish(&self, id: &str) {
        let mut setups = lock(&self.setups);
        if let Some(slot) = setups.slot.as_mut().filter(|slot| slot.id == id) {
            slot.finished = true;
            slot.token = None;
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
                slot.token = None;
            }
            setups.worker.take()
        };
        if let Some(worker) = worker {
            let _ = worker.join();
        }
    }

    pub fn tick(&self) {
        if let Some(slot) = &mut lock(&self.setups).slot {
            slot.expire_token();
        }
        let now = Instant::now();
        {
            let mut poll = lock(&self.poll);
            if !poll.incomplete || poll.until.is_none_or(|until| now >= until)
                || poll.next.is_some_and(|next| now < next)
            {
                return;
            }
            poll.next = Some(now + POLL_INTERVAL);
        }
        let latest = with_vault(&self.vault, |vault| {
            Ok(vault.bouncer_log(None, 1, None)?.into_iter().next()
                .map(|row| (row.decision_log_id, row.use_outcome)))
        });
        let Ok(latest) = latest else { return };
        let receipts = [SetupHost::Claude, SetupHost::Codex].map(|host| {
            self.paths.as_ref()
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

    fn helpers(&self, host: AgentHost) -> Result<Option<(&Path, Option<&Path>)>> {
        // Other can use a manually installed MCP server.
        if host == AgentHost::Other {
            return Ok(None);
        }
        let paths = self.paths.as_ref().ok_or_else(|| {
            AgentError::unavailable("Cannot prepare the temporary host folder.")
        })?;
        for name in ["apassy-mcp", "apassy-hook"] {
            if !fs::metadata(paths.program_dir.join(name)).is_ok_and(|file| {
                file.is_file() && file.permissions().mode() & 0o111 != 0
            }) {
                return Err(AgentError::unavailable(format!("The app needs the executable {name}.")));
            }
        }
        Ok(Some((&paths.program_dir, self.socket.as_deref())))
    }

    fn read(&self, only: Option<u64>) -> Result<(Vec<AgentSummary>, BTreeMap<u64, Activity>, [u8; 32])> {
        let (agents, epoch) = with_vault(&self.vault, |vault| {
            let mut agents = local_agents(vault)?;
            agents.retain(|agent| only.is_none_or(|id| id == agent.id));
            Ok((agents, vault.epoch()))
        })?;
        if agents.is_empty() {
            return Ok((agents, BTreeMap::new(), epoch));
        }
        let created: BTreeMap<_, _> = agents.iter().map(|agent| (agent.id, agent.created_at)).collect();
        let now = unix_now();
        let offset = stats::local_offset(now);
        let local = i64::try_from(now).unwrap_or(i64::MAX).saturating_add(offset);
        let today = u64::try_from(local - local.rem_euclid(86_400) - offset).unwrap_or(0);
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
                if row.request == "run" && created.get(&row.agent_id).is_some_and(|at| row.at >= *at) {
                    activity.entry(row.agent_id).or_default().record(row, today);
                }
            }
        }
        Ok((agents, activity, epoch))
    }

    fn checklist(&self, agent: &AgentSummary, host: AgentHost, first: Option<&FirstRequest>) -> Vec<Check> {
        let mut checks = Vec::new();
        if let Some((host, paths)) = host.setup().zip(self.paths.as_ref()) {
            let health = host_health(&HostDirs::from(paths), host);
            checks.push(Check::required("mcp_server", health.mcp && health.mcp_executable, "mcp_missing"));
            let at = health.broker_ack_at.filter(|at| *at >= agent.created_at);
            let (state, reason) = if health.hooks_disabled {
                (CheckState::Failed, Some("hooks_disabled"))
            } else if !health.hook || !health.hook_executable {
                (CheckState::Failed, Some("hook_missing"))
            } else if at.is_some() {
                (CheckState::Done, None)
            } else if host == SetupHost::Codex {
                (CheckState::Waiting, Some("hook_untrusted"))
            } else {
                (CheckState::Waiting, None)
            };
            checks.push(Check { step: "prompt_hook", state, reason, at });
        } else {
            checks.push(Check {
                step: "token",
                state: CheckState::Done,
                reason: None,
                at: Some(agent.token_issued_at),
            });
        }
        let (state, at) = match first {
            None => (CheckState::Waiting, None),
            Some(first) if first.outcome == RequestOutcome::Allowed => (CheckState::Done, Some(first.at)),
            Some(first) => (CheckState::Seen, Some(first.at)),
        };
        checks.push(Check { step: "first_request", state, at, reason: None });
        checks
    }
}

impl SetupSlot {
    fn expire_token(&mut self) {
        if self.token_until.is_some_and(|until| Instant::now() >= until) {
            self.token = None;
        }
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

struct Connections {
    claude: Option<u64>,
    codex: Option<u64>,
}

impl Connections {
    fn read(paths: Option<&SetupPaths>) -> Self {
        let read = |host| {
            let raw = fs::read(paths?.connection(host)).ok()?;
            let value: serde_json::Value = serde_json::from_slice(&raw).ok()?;
            value["agent_id"].as_u64().or_else(|| value["agent_id"].as_str()?.parse().ok())
        };
        Self { claude: read(SetupHost::Claude), codex: read(SetupHost::Codex) }
    }

    fn host(&self, agent: &AgentSummary) -> AgentHost {
        if self.codex == Some(agent.id) {
            AgentHost::Codex
        } else if self.claude == Some(agent.id) {
            if AgentHost::guess(&agent.name) == AgentHost::T3Code {
                AgentHost::T3Code
            } else {
                AgentHost::ClaudeCode
            }
        } else {
            AgentHost::Other
        }
    }
}

fn state(agent: &AgentSummary, checklist: &[Check]) -> AgentState {
    if agent.token_expired_at(unix_now()) {
        AgentState::TokenExpired
    } else if checklist.iter().any(|check| matches!(check.state, CheckState::Failed | CheckState::Seen)) {
        AgentState::NeedsAttention
    } else if checklist.iter().all(|check| check.state == CheckState::Done) {
        AgentState::Ready
    } else {
        AgentState::SettingUp
    }
}

fn local_agents(vault: &Vault) -> Result<Vec<AgentSummary>> {
    let cloud: BTreeSet<_> = vault.cloud_agents()?.into_iter().map(|agent| agent.agent_id).collect();
    Ok(vault.list_agents()?.into_iter().filter(|agent| !agent.revoked && !cloud.contains(&agent.id)).collect())
}

fn with_vault<T>(slot: &SharedVault, call: impl FnOnce(&mut Vault) -> Result<T>) -> Result<T> {
    let mut slot = lock(slot);
    let vault = slot.as_mut().ok_or_else(|| AgentError::new("no_vault", "No vault is open."))?;
    if vault.is_locked() {
        return Err(AgentError::new("locked", "Unlock the vault first."));
    }
    call(vault)
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}
