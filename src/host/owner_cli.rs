//! Owner socket, command sessions, and UI-free command logic (ADR 0017).

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use zeroize::{Zeroize, Zeroizing};

use super::cards::{Card, CardEnd, CardTicket, PeerGone};
use super::notices::{NoticeKind, NoticePoster};
use super::service_request::{OwnerRequest, VariableBinding};
use super::task::{Task, TaskPoll};
use super::{BrokerState, Host, Topic, Waker, service_inbox::ServiceInbox};
use crate::broker::approvals::{LocalWindowSource, OwnerAction, OwnerProof, PROOF_LIFETIME};
use crate::contracts::CredentialKind;
use crate::owner::model::{DetailDraft, ItemDraft, ModelError, ModelResult};
#[cfg(target_os = "macos")]
use crate::owner::owner_store::OwnerSession;
use crate::owner::owner_store::{
    DETAIL_PREFIX, MAX_DETAILS, OwnerDetails, OwnerSummary, OwnerWorker, RuleForm, SecretForm,
    detail_field_name,
};
use crate::owner::wire::{
    ActivityRow, AddedRow, AgentRow, AgentView, BindingRow, Command, Data, DeclarationInput,
    DeclarationView, DetailView, EventRow, GrantMode, GrantRow, ItemInput, ItemRow, ItemView,
    OWNER_WIRE_VERSION, OperationRow, PatternRow, Request, RequestRow, Response, RuleInput,
    RuleView, RunRow, SecretText, StatusView, VariableInput, VariableView, VaultState,
};
use crate::vault::{
    AccessRequest, AgentSummary, EnvDelivery, Environment, ExecMode, GrantPlace, PatternState,
    RequestState, Reversibility, RiskLevel, Scope, VaultErrorKind, checked_env_name,
};

use crate::owner::socket::{self as owner_socket, Envelope, LineWire, OwnerSocket};

/// A session ends after this time without a request.
pub const SESSION_IDLE: Duration = Duration::from_secs(30 * 60);
/// A session ends this long after the owner check, also when it is in use.
pub const SESSION_MAX: Duration = Duration::from_secs(12 * 60 * 60);
/// The first characters of a session token.
pub const SESSION_PREFIX: &str = "apassy_cli_";
/// At most this many sessions at one time. A new session ends the oldest.
const MAX_SESSIONS: usize = 8;
const MAX_CONNECTIONS: usize = 8;
const DEFAULT_LIMIT: u32 = 50;
const MAX_LIMIT: u32 = 1000;
/// At most this many variables in one batch binding (ADR 0017, D1).
const MAX_BIND_VARIABLES: usize = 200;
/// The card desk refuses a card with more facts than this, so a batch card never shows
/// a shortened list. A batch card has one fact for each variable and at most three more.
const CARD_FACT_LIMIT: usize = 256;
const _: () = assert!(MAX_BIND_VARIABLES + 3 <= CARD_FACT_LIMIT);
/// The text for a variable name that the vault does not take.
const INVALID_VARIABLE: &str = "The name is not valid: use A-Z, 0-9, and _, start with a letter or _, and no system name such as PATH.";
const EXPLICIT_SETUP_KEY: &str = "Bind this setup key separately with apassy item env. Select the setup-key field explicitly. Programs can make one-time codes for this account.";

/// The note in the owner check dialog for a request from the command line.
pub(crate) const CLI_ORIGIN_NOTE: &str = "The command line asked for this (apassy). If you did not run an apassy command just now, click Cancel.";

/// The way back to one command-line request. A ticket that drops without an answer
/// tells the client that nothing happened: for example when the owner closes the owner
/// check dialog.
pub(crate) struct CliTicket {
    reply: Option<Sender<Response>>,
    /// What the answer carries after the owner check.
    #[cfg(feature = "desktop")]
    pub(crate) after: After,
}

#[cfg(feature = "desktop")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum After {
    Message,
    Code,
    Export,
    RegisterAgent,
    /// A remote agent of the node: its token and the MCP address.
    RemoteToken,
    Session,
    Token {
        agent_id: u64,
    },
    /// A batch binding. `refused` has the variables that the app refused before the
    /// owner check.
    Bindings {
        refused: Vec<BindingRow>,
    },
}

impl CliTicket {
    pub(crate) fn new(reply: Sender<Response>) -> Self {
        Self {
            reply: Some(reply),
            #[cfg(feature = "desktop")]
            after: After::Message,
        }
    }

    pub(crate) fn send(self, response: Response) {
        self.try_send(response);
    }

    fn try_send(mut self, response: Response) -> bool {
        self.reply
            .take()
            .is_some_and(|reply| reply.send(response).is_ok())
    }
}

impl Drop for CliTicket {
    fn drop(&mut self) {
        if let Some(reply) = self.reply.take() {
            let _ = reply.send(Response::error("cancelled", CANCELLED));
        }
    }
}

/// The result of one command. The shell handles controls and owner checks.
pub(crate) enum Step {
    Reply(Response),
    Lock,
    Show(Response),
    Restore(PathBuf),
    ChangePassphrase {
        current: SecretText,
        new: SecretText,
    },
    /// Ask the owner, then do the request.
    Check(OwnerRequest),
    /// Ask the owner for a batch binding. `refused` goes into the answer.
    Bind {
        request: OwnerRequest,
        refused: Vec<BindingRow>,
    },
}

/// A command that the app refuses. It becomes an error [`Response`].
#[derive(Debug)]
pub(crate) struct Refusal {
    code: &'static str,
    message: String,
}

impl From<ModelError> for Refusal {
    fn from(err: ModelError) -> Self {
        Self {
            code: err.code,
            message: err.message,
        }
    }
}

impl From<Refusal> for Response {
    fn from(refusal: Refusal) -> Self {
        Response::error(refusal.code, refusal.message)
    }
}

fn refuse(code: &'static str, message: impl Into<String>) -> Refusal {
    Refusal {
        code,
        message: message.into(),
    }
}

type Run = Result<Step, Refusal>;

fn invalid(message: impl Into<String>) -> Refusal {
    refuse("invalid_input", message)
}

fn done(message: impl Into<String>) -> Run {
    Ok(Step::Reply(Response::ok(message, Data::None)))
}

fn data(message: impl Into<String>, data: Data) -> Run {
    Ok(Step::Reply(Response::ok(message, data)))
}

pub(crate) fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

fn sha256(text: &str) -> [u8; 32] {
    let digest = ring::digest::digest(&ring::digest::SHA256, text.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The owner socket, the requests that wait, and the open sessions.
#[derive(Default)]
pub(crate) struct CliHost {
    pub(crate) socket: Option<OwnerSocket>,
    inbox: Option<ServiceInbox<Envelope>>,
    native: NativeCli,
    /// Why the owner socket did not start.
    pub(crate) problem: Option<String>,
    pub(crate) sessions: Vec<CliSession>,
    /// The token of the session that the last owner check opened, for its ticket.
    pub(crate) issued: Option<SecretText>,
    /// The rows of the last batch binding, for its ticket.
    pub(crate) bound: Option<Vec<BindingRow>>,
    pub(crate) fresh_export: Option<String>,
    pub(crate) fresh_code: Option<(
        SecretText,
        u64,
        bool,
        crate::broker::approvals::OwnerDeliveryFence,
    )>,
    pub(crate) fresh_agent: Option<(AgentRow, SecretText)>,
    /// A new remote agent, its token, and the MCP address, for its ticket.
    pub(crate) fresh_remote: Option<(AgentRow, SecretText, String)>,
}

impl CliHost {
    pub(crate) fn start(&mut self, socket: &std::path::Path, waker: &Waker, services: bool) {
        let wake = waker.clone();
        let result = if services {
            owner_socket::start_line::<NativeWire>(socket, move || wake(Topic::Questions)).map(
                |(handle, inbox)| {
                    self.native.inbox = Some(inbox);
                    handle
                },
            )
        } else {
            owner_socket::start(socket, move || wake(Topic::Questions)).map(|(handle, inbox)| {
                self.inbox = Some(ServiceInbox::new(inbox, false));
                handle
            })
        };
        match result {
            Ok(handle) => {
                self.socket = Some(handle);
                self.problem = None;
            }
            Err(err) => {
                self.problem = Some(format!(
                    "The command line socket did not start at {}: {err}",
                    socket.display()
                ));
            }
        }
    }

    #[cfg(feature = "desktop")]
    pub(crate) fn window_inbox(&self) -> Option<&Receiver<Envelope>> {
        self.inbox.as_ref()?.for_window()
    }

    /// A command line request is in progress: an open connection, a card, or native work.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub(crate) fn update_busy(&self) -> bool {
        self.socket.as_ref().is_some_and(OwnerSocket::update_busy)
            || self.native.card.is_some()
            || !self.native.work.is_empty()
    }
    #[cfg(feature = "desktop")]
    pub(crate) fn socket_path(&self) -> Option<&std::path::Path> {
        self.socket.as_ref().map(OwnerSocket::socket_path)
    }

    /// Stop the socket and end every session. Waiting requests get "stopped".
    pub(crate) fn stop(&mut self) {
        drop(self.inbox.take());
        self.native.stop();
        if let Some(mut socket) = self.socket.take() {
            socket.stop();
        }
        self.sessions.clear();
        self.clear_fresh();
    }

    pub(crate) fn clear_fresh(&mut self) {
        self.issued = None;
        self.bound = None;
        if let Some(mut export) = self.fresh_export.take() {
            export.zeroize();
        }
        self.fresh_code = None;
        self.fresh_agent = None;
        self.fresh_remote = None;
    }

    #[cfg(all(test, feature = "desktop"))]
    pub(crate) fn session_count(&self) -> usize {
        self.sessions.len()
    }

    /// The token of a new remote agent went to its ticket: none waits in the window.
    #[cfg(all(test, feature = "desktop"))]
    pub(crate) fn fresh_remote_is_empty(&self) -> bool {
        self.fresh_remote.is_none()
    }
}

pub(crate) struct CliSession {
    pub(crate) digest: [u8; 32],
    pub(crate) epoch: [u8; 32],
    pub(crate) opened: Instant,
    pub(crate) used: Instant,
}

impl CliHost {
    pub(crate) fn new_cli_session(
        &mut self,
        epoch: Option<[u8; 32]>,
        proof: &OwnerProof,
    ) -> ModelResult<SecretText> {
        let epoch = epoch.ok_or(ModelError {
            code: "vault_locked",
            message: "The vault is locked. Unlock it first.".to_owned(),
        })?;
        proof
            .check(&OwnerAction::OpenCliSession, &epoch)
            .map_err(|refusal| ModelError {
                code: "owner_check_invalid",
                message: refusal.message().to_owned(),
            })?;
        let mut bytes = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *bytes).map_err(|_| ModelError {
            code: "io",
            message: "Apassy could not make a random session token.".to_owned(),
        })?;
        let token = SecretText::new(format!("{SESSION_PREFIX}{}", hex(&*bytes)));
        let now = Instant::now();
        self.prune_cli_sessions(Some(epoch), now);
        if self.sessions.len() >= MAX_SESSIONS {
            self.sessions.remove(0);
        }
        self.sessions.push(CliSession {
            digest: sha256(token.expose()),
            epoch,
            opened: now,
            used: now,
        });
        Ok(token)
    }

    pub(crate) fn prune_cli_sessions(&mut self, epoch: Option<[u8; 32]>, now: Instant) {
        self.sessions.retain(|session| {
            Some(session.epoch) == epoch
                && now.saturating_duration_since(session.used) < SESSION_IDLE
                && now.saturating_duration_since(session.opened) < SESSION_MAX
        });
    }

    /// True when `token` names an open session of this vault session. A valid request
    /// keeps the session alive.
    fn cli_session_valid(&mut self, epoch: Option<[u8; 32]>, token: Option<&SecretText>) -> bool {
        let Some(token) = token.filter(|token| token.expose().starts_with(SESSION_PREFIX)) else {
            return false;
        };
        let now = Instant::now();
        self.prune_cli_sessions(epoch, now);
        let digest = sha256(token.expose());
        match self
            .sessions
            .iter_mut()
            .find(|session| digest_eq(&session.digest, &digest))
        {
            Some(session) => {
                session.used = now;
                true
            }
            None => false,
        }
    }
}

const CANCELLED: &str = "The owner check closed before it passed. Apassy did nothing.";
pub(crate) const BUSY: &str = "Another owner check is open in Apassy. Finish it, then try again.";
pub(crate) const SESSION_OPEN: &str = "A command-line session is open. It ends after 30 idle minutes, after 12 hours, or when the vault locks.";
pub(crate) const LOCKED: &str = "The vault is locked. Every command-line session ended.";
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) const PASSPHRASE_CHANGED: &str = "The passphrase is changed. Old backups still need the old passphrase. Start a new session with apassy login.";

#[derive(Clone, Copy)]
pub(crate) enum ItemChange {
    Deleted(u64),
    Edited(u64),
    Archived(u64),
}

impl ItemChange {
    pub(crate) fn id(self) -> u64 {
        match self {
            Self::Deleted(id) | Self::Edited(id) | Self::Archived(id) => id,
        }
    }
}

#[derive(Default)]
pub(crate) struct CliEffects {
    pub(crate) notice: Option<String>,
    pub(crate) item_change: Option<ItemChange>,
    account: Option<String>,
}

pub(crate) struct Invocation {
    work: Work,
}

// Keep immediate socket replies and session actions on the stack.
#[allow(clippy::large_enum_variant)]
enum Work {
    Immediate(Step),
    Status(Status),
    Command(Box<CliService>, Command),
}

impl Invocation {
    pub(crate) fn run(self) -> (Step, CliEffects) {
        let mut effects = CliEffects::default();
        let step = match self.work {
            Work::Immediate(step) => Ok(step),
            Work::Status(status) => status.run(),
            Work::Command(mut service, command) => {
                let step = service.cli_command(command);
                effects = CliEffects {
                    notice: service.notice,
                    item_change: service.item_change,
                    account: service.account,
                };
                step
            }
        };
        (
            step.unwrap_or_else(|refusal| Step::Reply(refusal.into())),
            effects,
        )
    }
}

/// Shared command logic. Each vault call uses the epoch-bound worker view.
struct CliService {
    session: OwnerWorker,
    approvals: Option<Arc<crate::broker::approvals::ApprovalQueue>>,
    node_running: bool,
    notice: Option<String>,
    item_change: Option<ItemChange>,
    account: Option<String>,
}

impl Host {
    pub(crate) fn cli_touch_id_ready(&self) -> bool {
        self.helper.is_some()
            && self.native_state().and_then(|state| state.biometry)
                == Some(crate::native::Biometry::Available)
    }

    pub(crate) fn prepare_cli(&mut self, request: Request) -> Result<Invocation, Refusal> {
        let Request {
            v,
            session,
            command,
        } = request;
        if v != OWNER_WIRE_VERSION {
            return Err(refuse(
                "bad_version",
                "This apassy command line does not match the app. Use the apassy program of the same Apassy.app.",
            ));
        }
        let epoch = self.session.epoch();
        let needs_session = command.needs_session();
        let valid = (needs_session || matches!(command, Command::Status))
            && self.cli.cli_session_valid(epoch, session.as_ref());
        if needs_session && !valid {
            return Err(refuse(
                "session_required",
                "Start a session first: eval \"$(apassy login)\". A session ends after 30 idle minutes and when the vault locks.",
            ));
        }
        let locked = epoch.is_none();
        let has_file = self.session.location().is_some();
        let work = match command {
            Command::Status => {
                let (broker, broker_socket) = match &self.broker {
                    BrokerState::Running(handle) => (
                        "running".to_owned(),
                        Some(handle.socket_path().display().to_string()),
                    ),
                    BrokerState::Failed(message) => (message.clone(), None),
                    BrokerState::NotStarted => ("not started".to_owned(), None),
                };
                Work::Status(Status {
                    vault: if !has_file {
                        VaultState::None
                    } else if locked {
                        VaultState::Locked
                    } else {
                        VaultState::Unlocked
                    },
                    vault_path: self
                        .session
                        .vault_path()
                        .map(|path| path.display().to_string()),
                    broker,
                    broker_socket,
                    touch_id: self.cli_touch_id_ready(),
                    valid,
                    approvals: self.approvals(),
                    worker: if valid {
                        Some(self.session.worker()?)
                    } else {
                        None
                    },
                })
            }
            Command::Login if locked => {
                return Err(refuse(
                    "vault_locked",
                    "The vault is locked. Run apassy unlock, unlock it in the window, then run apassy login again.",
                ));
            }
            Command::Login => Work::Immediate(Step::Check(OwnerRequest::OpenCliSession)),
            Command::Logout => {
                if let Some(token) = session {
                    let digest = sha256(token.expose());
                    self.cli
                        .sessions
                        .retain(|session| !digest_eq(&session.digest, &digest));
                }
                Work::Immediate(Step::Reply(Response::ok(
                    "The session is closed.",
                    Data::None,
                )))
            }
            Command::Lock if locked => Work::Immediate(Step::Reply(Response::ok(
                "The vault is already locked.",
                Data::None,
            ))),
            Command::Lock => Work::Immediate(Step::Lock),
            Command::Show => Work::Immediate(Step::Show(Response::ok(
                if locked {
                    "Apassy is in front. Unlock the vault there."
                } else {
                    "Apassy is in front."
                },
                Data::None,
            ))),
            Command::ChangePassphrase { current, new } => {
                Work::Immediate(Step::ChangePassphrase { current, new })
            }
            command => Work::Command(
                Box::new(CliService {
                    session: self.session.worker()?,
                    approvals: self.approvals(),
                    node_running: self.node_running(),
                    notice: None,
                    item_change: None,
                    account: None,
                }),
                command,
            ),
        };
        Ok(Invocation { work })
    }
}
pub(crate) fn agent_row(agent: AgentSummary, sees_all: bool) -> AgentRow {
    AgentRow {
        id: agent.id,
        token_expired: agent.token_expired_at(now_unix()),
        name: agent.name,
        created_at: agent.created_at,
        revoked: agent.revoked,
        token_expires_at: agent.token_expires_at,
        sees_all,
    }
}

impl CliService {
    // ---- Lookups ----

    fn agent_row(&self, agent: AgentSummary) -> AgentRow {
        let sees_all = self.session.agent_sees_all(agent.id).unwrap_or(false);
        agent_row(agent, sees_all)
    }

    fn find_item(&self, reference: &str) -> Result<OwnerSummary, Refusal> {
        let items = self.session.search("")?;
        let reference = reference.trim();
        if let Ok(id) = reference.parse::<u64>()
            && let Some(item) = items.iter().find(|item| item.id == id)
        {
            return Ok(item.clone());
        }
        let wanted = reference.to_lowercase();
        let mut found: Vec<OwnerSummary> = items
            .into_iter()
            .filter(|item| item.name.to_lowercase() == wanted)
            .collect();
        match found.len() {
            0 => Err(refuse(
                "not_found",
                format!("No credential has the ID or the name \"{reference}\"."),
            )),
            1 => Ok(found.remove(0)),
            _ => Err(refuse(
                "ambiguous",
                format!(
                    "More than one credential has the name \"{reference}\". Use an ID: {}.",
                    found
                        .iter()
                        .map(|item| item.id.to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            )),
        }
    }

    fn find_agent(&self, reference: &str) -> Result<AgentSummary, Refusal> {
        let agents = self.session.agents()?;
        let reference = reference.trim();
        if let Ok(id) = reference.parse::<u64>()
            && let Some(agent) = agents.iter().find(|agent| agent.id == id)
        {
            return Ok(agent.clone());
        }
        let wanted = reference.to_lowercase();
        let named: Vec<&AgentSummary> = agents
            .iter()
            .filter(|agent| agent.name.to_lowercase() == wanted)
            .collect();
        // A revoked agent keeps its name. Prefer the active one.
        let active: Vec<&&AgentSummary> = named.iter().filter(|agent| !agent.revoked).collect();
        match (named.len(), active.len()) {
            (0, _) => Err(refuse(
                "not_found",
                format!("No agent has the ID or the name \"{reference}\"."),
            )),
            (1, _) => Ok(named[0].clone()),
            (_, 1) => Ok((*active[0]).clone()),
            _ => Err(refuse(
                "ambiguous",
                format!(
                    "More than one agent has the name \"{reference}\". Use an ID: {}.",
                    named
                        .iter()
                        .map(|agent| agent.id.to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            )),
        }
    }

    /// A write from the command line shows in the app too, so the owner sees it.
    fn cli_wrote(&mut self, message: &str) -> Run {
        self.notice = Some(format!("Command line: {message}"));
        done(message)
    }

    // ---- Commands ----

    fn cli_command(&mut self, command: Command) -> Run {
        match command {
            Command::Add {
                secret,
                folder,
                create_folder,
            } => self.cli_add(secret, folder.as_deref(), create_folder),
            Command::ItemList { query, archived } => self.cli_item_list(&query, archived),
            Command::Code { item, copy } => {
                let found = self.find_item(&item)?;
                let id = found.id;
                let field = self.session.cli_code_field(id)?;
                self.account = Some(format!("Credential: {}", found.name));
                Ok(Step::Check(OwnerRequest::CliCode {
                    item_id: id,
                    field,
                    copy,
                }))
            }
            Command::ItemShow { item } => {
                let id = self.find_item(&item)?.id;
                let view = self.item_view(id)?;
                data(view.name.clone(), Data::Item(Box::new(view)))
            }
            Command::ItemAdd { item } => self.cli_item_add(item),
            Command::ItemEdit {
                item,
                revision,
                changes,
            } => self.cli_item_edit(&item, revision, changes),
            Command::ItemDelete { item, revision } => {
                let found = self.find_item(&item)?;
                let revision = revision.unwrap_or(found.revision);
                self.session.delete(found.id, revision)?;
                self.item_change = Some(ItemChange::Deleted(found.id));
                self.cli_wrote(&format!("{} is deleted.", found.name))
            }
            Command::ItemArchive { item } => {
                let found = self.find_item(&item)?;
                self.session.archive(found.id)?;
                self.item_change = Some(ItemChange::Archived(found.id));
                self.cli_wrote(&format!(
                    "{} is archived. Agents cannot use it.",
                    found.name
                ))
            }
            Command::ItemUnarchive { item } => {
                let found = self.find_item(&item)?;
                if !self.session.is_archived(found.id)? {
                    return done(format!("{} is not archived.", found.name));
                }
                Ok(Step::Check(OwnerRequest::Unarchive {
                    item_id: found.id,
                    name: found.name,
                }))
            }
            Command::ItemHistory { item, limit } => {
                let id = self.find_item(&item)?.id;
                let limit = limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT) as usize;
                let events = self
                    .session
                    .item_events(id, limit)?
                    .into_iter()
                    .map(|event| EventRow {
                        id: event.id,
                        at: event.at,
                        kind: event.kind.as_str().to_owned(),
                        detail: event.detail,
                    })
                    .collect::<Vec<_>>();
                data(format!("{} events", events.len()), Data::Events { events })
            }
            Command::ItemSetVariable {
                item,
                name,
                field,
                hosts,
            } => self.cli_set_variable(&item, &name, field.as_deref(), hosts),
            Command::ItemBindVariables { variables } => self.cli_bind_variables(variables),
            Command::ItemClearVariable { item } => {
                let found = self.find_item(&item)?;
                self.session.clear_env_binding(found.id)?;
                self.cli_wrote(&format!(
                    "{} has no variable now. Its process grants are removed.",
                    found.name
                ))
            }
            Command::ItemSetDeclaration { item, declaration } => {
                self.cli_set_declaration(&item, declaration)
            }
            Command::ItemSetConnector { item, base_url } => {
                let found = self.find_item(&item)?;
                if found.kind != CredentialKind::ApiKey {
                    return Err(invalid("A connector needs an API key item."));
                }
                crate::broker::http::parse_destination(&base_url).map_err(invalid)?;
                Ok(Step::Check(OwnerRequest::SaveConnector {
                    item_id: found.id,
                    base_url: base_url.trim().to_owned(),
                }))
            }
            Command::ItemClearConnector { item } => {
                let found = self.find_item(&item)?;
                self.session.clear_connector(found.id)?;
                self.cli_wrote(&format!(
                    "{} has no connector now. Its operation grants are removed.",
                    found.name
                ))
            }
            Command::ItemConfirmReview { item } => {
                let found = self.find_item(&item)?;
                if !self.session.needs_review(found.id)? {
                    return done(format!("{} does not wait for a review.", found.name));
                }
                Ok(Step::Check(OwnerRequest::ConfirmReview {
                    item_id: found.id,
                }))
            }
            Command::AgentList => {
                let agents = self
                    .session
                    .agents()?
                    .into_iter()
                    .map(|agent| self.agent_row(agent))
                    .collect::<Vec<_>>();
                data(format!("{} agents", agents.len()), Data::Agents { agents })
            }
            Command::AgentShow { agent } => {
                let agent = self.find_agent(&agent)?;
                let view = self.agent_view(agent)?;
                data(view.agent.name.clone(), Data::Agent(Box::new(view)))
            }
            Command::AgentAdd { name } => {
                if name.trim().is_empty() {
                    return Err(invalid("Type a name for the agent."));
                }
                Ok(Step::Check(OwnerRequest::RegisterAgent { name }))
            }
            Command::AgentAddRemote { name, days } => self.cli_add_remote(&name, days),
            Command::AgentConnect { name } => {
                let name = name.trim().to_owned();
                if name.is_empty() {
                    return Err(invalid("Type a name for the agent."));
                }
                let existing = self
                    .session
                    .agents()?
                    .into_iter()
                    .find(|agent| !agent.revoked && agent.name == name);
                if existing.is_some() {
                    return Err(invalid(
                        "This agent already exists. Repair its managed wrappers or use --token-stdin with its existing token. Setup does not rotate existing credentials.",
                    ));
                }
                Ok(Step::Check(OwnerRequest::RegisterSetupAgent { name }))
            }

            Command::AgentRevoke { agent } => {
                let agent = self.find_agent(&agent)?;
                if agent.revoked {
                    return done(format!("{} is already revoked.", agent.name));
                }
                self.session.revoke_agent(agent.id)?;
                self.cli_wrote(&format!(
                    "{} is revoked. Its token does not work.",
                    agent.name
                ))
            }
            Command::AgentRotate { agent } => {
                let agent = self.find_agent(&agent)?;
                if agent.revoked {
                    return Err(invalid(
                        "A revoked agent cannot get a new token. Register the agent again.",
                    ));
                }
                Ok(Step::Check(OwnerRequest::RotateToken {
                    agent_id: agent.id,
                    agent_name: agent.name,
                }))
            }
            Command::AgentSeeAll { agent, on } => {
                let agent = self.find_agent(&agent)?;
                if on {
                    return Ok(Step::Check(OwnerRequest::ShowAllCredentials {
                        agent_id: agent.id,
                        agent_name: agent.name,
                    }));
                }
                self.session.set_agent_sees_all(agent.id, false, None)?;
                self.cli_wrote(&format!(
                    "{} has \"Only these items\" now: it sees only its listed credentials. Its open requests are denied.",
                    agent.name
                ))
            }
            Command::TokenLifetime { days } => match days {
                None => {
                    let days = self.session.token_lifetime_days()?;
                    data(
                        format!("A token works for {days} days after Apassy issues it."),
                        Data::Lifetime { days },
                    )
                }
                Some(days) => {
                    let text = days.to_string();
                    crate::owner::owner_store::parse_lifetime_days(&text)?;
                    Ok(Step::Check(OwnerRequest::SetTokenLifetime { days: text }))
                }
            },
            Command::GrantSet {
                agent,
                items,
                folder,
                mode,
            } => self.cli_grant_set(&agent, &items, folder, mode),
            Command::GrantRemove { agent, item } => {
                let agent = self.find_agent(&agent)?;
                let found = self.find_item(&item)?;
                self.session.remove_exec_grant(agent.id, found.id)?;
                self.cli_wrote(&format!(
                    "{} has no process grant for {} now.",
                    agent.name, found.name
                ))
            }
            Command::GrantRule { agent, item, rule } => self.cli_grant_rule(&agent, &item, rule),
            Command::OperationAllow {
                agent,
                item,
                operation,
            } => {
                let agent = self.find_agent(&agent)?;
                let found = self.find_item(&item)?;
                let known = self
                    .session
                    .connectors()?
                    .into_iter()
                    .find(|row| row.item_id == found.id)
                    .ok_or_else(|| {
                        invalid(format!(
                            "{} has no connector. Set one first: apassy item connector.",
                            found.name
                        ))
                    })?;
                if !known.operations.iter().any(|(name, _)| *name == operation) {
                    return Err(invalid(format!(
                        "The connector of {} has the operations {}.",
                        found.name,
                        known
                            .operations
                            .iter()
                            .map(|(name, _)| *name)
                            .collect::<Vec<_>>()
                            .join(", ")
                    )));
                }
                Ok(Step::Check(OwnerRequest::AllowOperation {
                    agent_id: agent.id,
                    item_id: found.id,
                    operation,
                }))
            }
            Command::OperationRemove {
                agent,
                item,
                operation,
            } => {
                let agent = self.find_agent(&agent)?;
                let found = self.find_item(&item)?;
                self.session
                    .remove_operation(agent.id, found.id, &operation)?;
                self.cli_wrote(&format!(
                    "{} cannot use {operation} of {} now.",
                    agent.name, found.name
                ))
            }
            Command::RequestList { all } => {
                let requests = self
                    .session
                    .access_requests(!all)?
                    .into_iter()
                    .map(request_row)
                    .collect::<Vec<_>>();
                data(
                    format!("{} requests", requests.len()),
                    Data::Requests { requests },
                )
            }
            Command::RequestGrant {
                request,
                folder,
                mode,
            } => {
                let open = self
                    .session
                    .access_requests(true)?
                    .into_iter()
                    .find(|row| row.id == request)
                    .ok_or_else(|| refuse("not_found", "The request is not open any more."))?;
                if self.session.process_binding(open.item_id)?.is_none() {
                    return Err(invalid(format!(
                        "Select a secret field for {} in Command settings.",
                        open.item_name
                    )));
                }
                Ok(Step::Check(OwnerRequest::GrantRequest {
                    request_id: open.id,
                    agent_id: open.agent_id,
                    item_id: open.item_id,
                    agent_name: open.agent_name,
                    item_name: open.item_name,
                    place: place(folder)?,
                    mode: exec_mode(mode),
                }))
            }
            Command::RequestDeny { request } => {
                self.session.deny_access_request(request)?;
                self.cli_wrote("The request is denied.")
            }
            Command::RunList => {
                let runs = self
                    .approvals
                    .clone()
                    .map(|queue| queue.pending_with_age())
                    .unwrap_or_default()
                    .into_iter()
                    .map(|(run, age)| RunRow {
                        id: run.id,
                        can_remember: run.remember.is_some(),
                        agent: run.agent,
                        command: run.command,
                        cwd: run.cwd,
                        variables: run.env_names,
                        purpose: run.purpose,
                        risk: run.risk,
                        user_request: run.user_request,
                        request_source: run.request_source,
                        waiting_secs: age.as_secs(),
                    })
                    .collect::<Vec<_>>();
                data(format!("{} runs wait", runs.len()), Data::Runs { runs })
            }
            Command::RunApprove { run, remember } => {
                let queue = self
                    .approvals
                    .clone()
                    .ok_or_else(|| refuse("broker_stopped", "The broker is not running."))?;
                let waiting = queue
                    .pending()
                    .into_iter()
                    .find(|pending| pending.id == run)
                    .ok_or_else(|| refuse("not_found", "The run no longer waits."))?;
                if remember {
                    if waiting.remember.is_none() {
                        return Err(invalid(
                            "This run cannot teach a pattern. Approve it once without --remember.",
                        ));
                    }
                    Ok(Step::Check(OwnerRequest::ApproveAndRemember(waiting)))
                } else {
                    Ok(Step::Check(OwnerRequest::ApproveRun(waiting)))
                }
            }
            Command::RunDeny { run } => match self.approvals.clone() {
                Some(queue) if queue.deny(run) => self.cli_wrote("The run is denied."),
                _ => Err(refuse("not_found", "The run no longer waits.")),
            },
            Command::PatternList => {
                let now = now_unix();
                let patterns = self
                    .session
                    .patterns()?
                    .into_iter()
                    .map(|pattern| PatternRow {
                        state: match pattern.state(now) {
                            PatternState::Active => "active".to_owned(),
                            PatternState::Learning { approvals } => {
                                format!("learning ({approvals} approvals)")
                            }
                            PatternState::Blocked => "blocked".to_owned(),
                            PatternState::Expired => "expired".to_owned(),
                        },
                        id: pattern.id,
                        display: pattern.display,
                        approvals: pattern.approvals,
                        uses: pattern.uses,
                        last_used_at: pattern.last_used_at,
                    })
                    .collect::<Vec<_>>();
                data(
                    format!("{} patterns", patterns.len()),
                    Data::Patterns { patterns },
                )
            }
            Command::PatternRemove { pattern } => {
                self.session.remove_pattern(pattern)?;
                self.cli_wrote("The pattern is removed. Matching runs ask you again.")
            }
            Command::Activity { limit, agent, item } => {
                let limit = limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT) as usize;
                let item = item.map(|item| self.find_item(&item)).transpose()?;
                let rows = match (agent, &item) {
                    (Some(agent), item) => {
                        let agent = self.find_agent(&agent)?;
                        let rows = self.session.agent_activity(agent.id, limit)?;
                        match item {
                            Some(item) => rows
                                .into_iter()
                                .filter(|row| row.item == item.name)
                                .collect(),
                            None => rows,
                        }
                    }
                    (None, Some(item)) => self.session.item_activity(item.id, limit)?,
                    (None, None) => self.session.activity(limit)?,
                };
                let entries = rows
                    .into_iter()
                    .map(|row| ActivityRow {
                        id: row.id,
                        at: row.at,
                        agent: row.agent,
                        item: row.item,
                        operation: row.operation,
                        decision: row.decision.as_str().to_owned(),
                        reason: row.reason,
                    })
                    .collect::<Vec<_>>();
                data(
                    format!("{} entries", entries.len()),
                    Data::Activity { entries },
                )
            }
            Command::DecisionExport => Ok(Step::Check(OwnerRequest::ExportDecisions)),
            Command::Backup { path } => {
                let path = std::path::PathBuf::from(path.trim());
                if !path.is_absolute() {
                    return Err(invalid("Use an absolute path for the backup file."));
                }
                Ok(Step::Check(OwnerRequest::BackupVault { path }))
            }
            Command::Restore { backup } => {
                let path = std::path::PathBuf::from(backup.trim());
                if !path.is_absolute() || !path.is_file() {
                    return Err(invalid(
                        "Name an existing backup file with an absolute path.",
                    ));
                }
                Ok(Step::Restore(path))
            }
            Command::Status
            | Command::Login
            | Command::Logout
            | Command::Lock
            | Command::Show
            | Command::ChangePassphrase { .. } => {
                unreachable!("handled before vault commands")
            }
        }
    }

    fn cli_item_list(&self, query: &str, with_archived: bool) -> Run {
        let session = &self.session;
        let archived = session.archived()?;
        let variables: BTreeMap<u64, String> = session
            .env_bound_items()?
            .into_iter()
            .map(|(id, _, name)| (id, name))
            .collect();
        let mut items: Vec<ItemRow> = session
            .search(query.trim())?
            .into_iter()
            .filter(|item| with_archived || !archived.contains_key(&item.id))
            .map(|item| ItemRow {
                archived: archived.contains_key(&item.id),
                variable: variables.get(&item.id).cloned(),
                id: item.id,
                name: item.name,
                kind: item.kind,
                service: item.service,
                project: item.project,
                revision: item.revision,
            })
            .collect();
        items.sort_by(|a, b| {
            a.name
                .to_lowercase()
                .cmp(&b.name.to_lowercase())
                .then(a.id.cmp(&b.id))
        });
        data(
            format!("{} credentials", items.len()),
            Data::Items { items },
        )
    }

    fn item_view(&self, id: u64) -> Result<ItemView, Refusal> {
        let session = &self.session;
        let details: OwnerDetails = session.details(id)?;
        if details.hidden {
            return Err(refuse("vault_locked", details.message));
        }
        let variable = session.env_binding(id)?.map(|binding| VariableView {
            name: binding.env_name,
            field: binding.field,
            placeholder_hosts: match binding.delivery {
                EnvDelivery::Value => Vec::new(),
                EnvDelivery::Placeholder(hosts) => hosts,
            },
        });
        let form = session.declaration_form(id)?;
        let times = session.item_times()?.remove(&id);
        let secret_fields = session
            .secret_fields(id)?
            .into_iter()
            .filter(|name| !name.starts_with(DETAIL_PREFIX))
            .collect();
        Ok(ItemView {
            id,
            name: details.name,
            kind: details.kind,
            service: details.service,
            project: details.project,
            notes: details.notes,
            username: details.username,
            host: details.host,
            database: details.database_name,
            field_name: details.field_name,
            public_key: details.public_label,
            revision: details.revision,
            archived: details.archived,
            secret_fields,
            details: details
                .details
                .into_iter()
                .map(|detail| DetailView {
                    label: detail.label,
                    value: detail.value,
                    hidden: detail.hidden,
                })
                .collect(),
            variable,
            declaration: DeclarationView {
                project: form.project.clone(),
                environment: form.environment.as_str().to_owned(),
                risk: form.risk.as_str().to_owned(),
                scope: form.scope.as_str().to_owned(),
                reversibility: form.reversibility.as_str().to_owned(),
                provider: form.provider.clone(),
                suggested: !form.stored,
            },
            connector: session
                .connector(id)?
                .map(|destination| destination.base_url),
            needs_review: session.needs_review(id)?,
            added: times.as_ref().and_then(|times| times.added),
            changed: times.as_ref().and_then(|times| times.changed),
            used: times.and_then(|times| times.used),
        })
    }

    fn cli_item_add(&mut self, input: ItemInput) -> Run {
        let kind = input.kind.ok_or_else(|| {
            invalid("Name the kind: api_key, login, ssh_key, database, or custom.")
        })?;
        let mut draft = ItemDraft {
            kind,
            ..ItemDraft::default()
        };
        let mut secrets = SecretForm::default();
        apply_input(&mut draft, &mut secrets, input)?;
        let summary = self.session.add(&draft, &secrets)?;
        drop(secrets);
        let row = ItemRow {
            id: summary.id,
            name: summary.name.clone(),
            kind: summary.kind,
            service: summary.service,
            project: summary.project,
            revision: summary.revision,
            archived: false,
            variable: None,
        };
        self.notice = Some(format!("Command line: {} is added.", summary.name));
        data(
            format!("{} is added with ID {}.", summary.name, summary.id),
            Data::Items { items: vec![row] },
        )
    }

    /// `apassy add`: the credentials of a pasted text, with their variables, declarations,
    /// and folder, in one transaction. A session and no owner check, as `item add`: a
    /// new credential moves no authority (ADR 0025 §4).
    fn cli_add(&mut self, text: SecretText, folder: Option<&str>, create_folder: bool) -> Run {
        let folder = match folder.map(str::trim).filter(|path| !path.is_empty()) {
            Some(path) => self.session.folder_by_path(path, create_folder)?,
            None => None,
        };
        let added = self
            .session
            .add_detected(text.expose(), folder.as_deref())?;
        drop(text);
        // The add committed. A lock may prevent the follow-up metadata read.
        let Ok(details) = self.session.added_credentials(&added) else {
            return self.cli_wrote(&format!("{} credentials are added.", added.len()));
        };
        let items: Vec<AddedRow> = details
            .into_iter()
            .map(|credential| AddedRow {
                summary: credential.line(),
                id: credential.summary.id,
                name: credential.summary.title,
                kind: credential.summary.kind,
                variable: credential.variable,
                environment: credential.environment.as_str().to_owned(),
                folder: credential.folder.join(" / "),
            })
            .collect();
        let message = match items.as_slice() {
            [one] => format!("{} is added.", one.summary),
            many => format!("{} credentials are added.", many.len()),
        };
        self.notice = Some(format!("Command line: {message}"));
        data(message, Data::Added { items })
    }

    fn cli_item_edit(&mut self, item: &str, revision: Option<u64>, changes: ItemInput) -> Run {
        let found = self.find_item(item)?;
        let details = self.session.details(found.id)?;
        if details.hidden {
            return Err(refuse("vault_locked", details.message));
        }
        let revision = revision.unwrap_or(details.revision);
        let mut draft = details.to_draft();
        let mut secrets = SecretForm::default();
        apply_input(&mut draft, &mut secrets, changes)?;
        if self.session.is_unchanged(found.id, &draft, &secrets)? {
            return done(format!("{} is unchanged.", found.name));
        }
        let summary = self.session.update(found.id, revision, &draft, &secrets)?;
        drop(secrets);
        self.item_change = Some(ItemChange::Edited(found.id));
        self.cli_wrote(&format!(
            "{} is saved (revision {}).",
            summary.name, summary.revision
        ))
    }

    fn cli_set_variable(
        &mut self,
        item: &str,
        name: &str,
        field: Option<&str>,
        hosts: Vec<String>,
    ) -> Run {
        let found = self.find_item(item)?;
        let env_name = name.trim().to_owned();
        checked_env_name(&env_name).map_err(|_| {
            invalid(
                "Use A-Z, 0-9, and _ for the variable, and start with a letter or _. System names such as PATH or DYLD_* are not permitted.",
            )
        })?;
        let fields = self.session.secret_fields(found.id)?;
        let field = match field.map(str::trim).filter(|field| !field.is_empty()) {
            None => fields
                .iter()
                .find(|name| !name.starts_with(DETAIL_PREFIX))
                .or_else(|| fields.first())
                .cloned()
                .ok_or_else(|| invalid("This credential has no secret field."))?,
            Some(wanted) => {
                let as_detail = detail_field_name(wanted);
                fields
                    .iter()
                    .find(|name| name.as_str() == wanted || **name == as_detail)
                    .cloned()
                    .ok_or_else(|| {
                        invalid(format!(
                            "{} has no secret field \"{wanted}\". Its secret fields: {}.",
                            found.name,
                            fields
                                .iter()
                                .map(|name| crate::owner::owner_store::field_label(name))
                                .collect::<Vec<_>>()
                                .join(", ")
                        ))
                    })?
            }
        };
        let delivery = if hosts.is_empty() {
            EnvDelivery::Value
        } else {
            EnvDelivery::Placeholder(
                hosts
                    .into_iter()
                    .map(|host| host.trim().to_lowercase())
                    .filter(|host| !host.is_empty())
                    .collect(),
            )
        };
        let setup_key = self.session.holds_setup_key(found.id, &field)?;
        Ok(Step::Check(OwnerRequest::ConfirmVariable {
            item_id: found.id,
            env_name,
            field,
            delivery,
            setup_key,
        }))
    }

    /// Check each variable of a batch binding before the owner check (ADR 0017, D1). A
    /// refused variable gets a row with the reason. The dialog lists the others.
    fn cli_bind_variables(&mut self, variables: Vec<VariableInput>) -> Run {
        if variables.is_empty() {
            return Err(invalid("Name at least one variable."));
        }
        if variables.len() > MAX_BIND_VARIABLES {
            return Err(split_batch());
        }
        let session = &self.session;
        let names: BTreeMap<u64, String> = session
            .search("")?
            .into_iter()
            .map(|item| (item.id, item.name))
            .collect();
        let mut by_item = BTreeMap::new();
        let mut by_name = BTreeMap::new();
        for (item_id, item_name, env_name) in session.env_bound_items()? {
            by_item.insert(item_id, env_name.clone());
            by_name.insert(env_name, item_name);
        }
        let mut refused = Vec::new();
        let mut accepted: Vec<VariableBinding> = Vec::new();
        for VariableInput { item_id, name } in variables {
            let env_name = name.trim().to_owned();
            let reason = if !names.contains_key(&item_id) {
                Some(format!("No credential has the ID {item_id}."))
            } else if checked_env_name(&env_name).is_err() {
                Some(INVALID_VARIABLE.to_owned())
            } else if let Some(current) = by_item.get(&item_id) {
                Some(format!(
                    "The credential has the variable {current}. Change it with apassy item env."
                ))
            } else if let Some(other) = by_name.get(&env_name) {
                Some(format!("{other} uses this variable."))
            } else if accepted.iter().any(|binding| binding.item_id == item_id) {
                Some("The credential is named twice.".to_owned())
            } else if accepted.iter().any(|binding| binding.env_name == env_name) {
                Some("Another credential of this request has this variable.".to_owned())
            } else {
                None
            };
            if let Some(reason) = reason {
                refused.push(BindingRow {
                    item_id,
                    name: env_name,
                    bound: false,
                    reason,
                });
                continue;
            }
            // An empty secret is never stored, so an item without its main secret
            // field has no value to bind.
            let field = session
                .secret_fields(item_id)?
                .into_iter()
                .find(|field| !field.starts_with(DETAIL_PREFIX));
            let Some(field) = field else {
                refused.push(BindingRow {
                    item_id,
                    name: env_name,
                    bound: false,
                    reason: "The credential has no secret value.".to_owned(),
                });
                continue;
            };
            if session.holds_setup_key(item_id, &field)? {
                refused.push(BindingRow {
                    item_id,
                    name: env_name,
                    bound: false,
                    reason: EXPLICIT_SETUP_KEY.to_owned(),
                });
                continue;
            }
            accepted.push(VariableBinding {
                item_id,
                item_name: names[&item_id].clone(),
                env_name,
                field,
            });
        }
        if accepted.is_empty() {
            return data(
                "No variable can be bound. Apassy did nothing.",
                Data::Bindings { results: refused },
            );
        }
        Ok(Step::Bind {
            request: OwnerRequest::BindVariables {
                variables: accepted,
            },
            refused,
        })
    }

    fn cli_set_declaration(&mut self, item: &str, input: DeclarationInput) -> Run {
        let found = self.find_item(item)?;
        let mut form = self.session.declaration_form(found.id)?;
        if let Some(project) = input.project {
            form.project = project;
        }
        if let Some(text) = input.environment {
            form.environment = Environment::parse(text.trim()).map_err(|_| {
                invalid("The environment is local, development, staging, or production.")
            })?;
        }
        if let Some(text) = input.risk {
            form.risk = RiskLevel::parse(text.trim())
                .map_err(|_| invalid("The risk is low, medium, or high."))?;
        }
        if let Some(text) = input.scope {
            form.scope = Scope::parse(text.trim())
                .map_err(|_| invalid("The scope is read-only, read-write, or admin."))?;
        }
        if let Some(text) = input.reversibility {
            form.reversibility = Reversibility::parse(text.trim()).map_err(|_| {
                invalid("The reversibility is reversible, partial, or irreversible.")
            })?;
        }
        if let Some(provider) = input.provider {
            let provider = provider.trim();
            form.provider = if provider.is_empty() {
                None
            } else if crate::vault::providers::find(provider).is_some() {
                Some(provider.to_owned())
            } else {
                return Err(invalid(format!(
                    "The provider \"{provider}\" is not known."
                )));
            };
        }
        if form.project.trim().is_empty() {
            return Err(invalid("Name the project: --project NAME."));
        }
        Ok(Step::Check(OwnerRequest::SaveDeclaration {
            item_id: found.id,
            form,
        }))
    }

    fn cli_grant_set(
        &mut self,
        agent: &str,
        items: &[String],
        folder: Option<String>,
        mode: GrantMode,
    ) -> Run {
        let agent = self.find_agent(agent)?;
        if agent.revoked {
            return Err(invalid("The agent is revoked. Register it again."));
        }
        if items.is_empty() {
            return Err(invalid("Name at least one credential."));
        }
        let mut ids = Vec::new();
        let mut seen = BTreeSet::new();
        for item in items {
            let found = self.find_item(item)?;
            if self.session.process_binding(found.id)?.is_none() {
                return Err(invalid(format!(
                    "Select a secret field for {} in Command settings.",
                    found.name
                )));
            }
            if seen.insert(found.id) {
                ids.push(found.id);
            }
        }
        let place = place(folder)?;
        let mode = exec_mode(mode);
        if let [item_id] = ids[..] {
            return Ok(Step::Check(OwnerRequest::SetProcessAccess {
                agent_id: agent.id,
                item_id,
                place,
                mode,
            }));
        }
        Ok(Step::Check(OwnerRequest::GrantMany {
            agent_id: agent.id,
            item_ids: ids,
            place,
            mode,
        }))
    }

    fn cli_grant_rule(&mut self, agent: &str, item: &str, rule: RuleInput) -> Run {
        let agent = self.find_agent(agent)?;
        let found = self.find_item(item)?;
        let has_grant = self
            .session
            .exec_grants(agent.id)?
            .iter()
            .any(|grant| grant.item_id == found.id);
        if !has_grant {
            return Err(invalid(format!(
                "{} has no process grant for {}. Save one first: apassy grant set.",
                agent.name, found.name
            )));
        }
        let form = RuleForm {
            prefixes: rule.allow.join("\n"),
            forbidden: rule.forbid.join("\n"),
            expires_hours: rule
                .expires_hours
                .map(|hours| hours.to_string())
                .unwrap_or_default(),
            max_runs: rule
                .max_runs_per_hour
                .map(|runs| runs.to_string())
                .unwrap_or_default(),
            instruction: rule.instruction,
        };
        let rule = form.to_rule(now_unix()).map_err(invalid)?;
        Ok(Step::Check(OwnerRequest::SaveRule {
            agent_id: agent.id,
            item_id: found.id,
            rule,
        }))
    }

    fn agent_view(&self, agent: AgentSummary) -> Result<AgentView, Refusal> {
        let session = &self.session;
        let names: BTreeMap<u64, String> = session
            .search("")?
            .into_iter()
            .map(|item| (item.id, item.name))
            .collect();
        let name_of = |id: u64| {
            names
                .get(&id)
                .cloned()
                .unwrap_or_else(|| format!("Item {id}"))
        };
        let grants = session
            .exec_grants(agent.id)?
            .into_iter()
            .map(|grant| GrantRow {
                item_name: name_of(grant.item_id),
                item_id: grant.item_id,
                folder: grant.place.folder().map(str::to_owned),
                mode: match grant.mode {
                    ExecMode::Ask => GrantMode::Ask,
                    ExecMode::Bouncer => GrantMode::Bouncer,
                },
                rule: RuleView {
                    allow: grant.rule.allowed_prefixes,
                    forbid: grant.rule.forbidden_words,
                    expires_at: grant.rule.expires_at,
                    max_runs_per_hour: grant.rule.max_runs_per_hour,
                    instruction: grant.rule.instruction,
                },
            })
            .collect();
        let operations = session
            .grants(agent.id)?
            .into_iter()
            .map(|(item_id, operation)| OperationRow {
                item_name: name_of(item_id),
                item_id,
                operation,
            })
            .collect();
        let requests = session
            .access_requests(false)?
            .into_iter()
            .filter(|request| request.agent_id == agent.id)
            .map(request_row)
            .collect();
        Ok(AgentView {
            agent: self.agent_row(agent),
            grants,
            operations,
            requests,
        })
    }
    /// `agent_add_remote`: checks before the owner check. The node must run (remote
    /// access on), so the check never waits for a start on the UI thread.
    fn cli_add_remote(&self, name: &str, days: Option<u32>) -> Run {
        let name = name.trim().to_owned();
        if name.is_empty() {
            return Err(invalid("Name the remote agent."));
        }
        let days = days.unwrap_or(crate::vault::DEFAULT_CLOUD_TOKEN_DAYS);
        if !crate::node::REMOTE_TOKEN_DAYS.contains(&days) {
            return Err(invalid("The token lifetime is 1 to 365 days."));
        }
        if !self.node_running {
            return Err(refuse(
                "remote_access_off",
                "Remote access is not running. Turn it on in Apassy (Bouncer > Agents), then try again.",
            ));
        }
        Ok(Step::Check(OwnerRequest::AddRemoteAgent { name, days }))
    }
}
/// Bind the variables of a passed batch check (ADR 0017, D1). The proof is checked
/// once, with the vault mutex held, for exactly the variables of the dialog. Then
/// each variable binds on its own, and the answer has a row for each.
pub(crate) fn bind_variables(
    shared: crate::broker::SharedVault,
    variables: Vec<VariableBinding>,
    proof: OwnerProof,
    live: impl FnOnce() -> bool,
) -> Result<(String, Vec<BindingRow>), String> {
    let action = OwnerAction::BindVariables {
        variables: variables
            .iter()
            .map(|binding| (binding.item_id, binding.env_name.clone()))
            .collect(),
    };
    let result = {
        let mut slot = shared.lock().unwrap_or_else(PoisonError::into_inner);
        if !live() {
            return Err("The command line request ended. No variable is bound.".to_owned());
        }
        match slot.as_mut() {
            Some(vault) if !vault.is_locked() => match proof.check(&action, &vault.epoch()) {
                Ok(()) => Ok(variables
                    .into_iter()
                    .map(|binding| {
                        // A sync or another owner action can change the value
                        // while the batch dialog is open. A setup key always
                        // needs its own field-specific owner check.
                        let setup_key =
                            vault
                                .reveal(binding.item_id, &binding.field)
                                .is_ok_and(|value| {
                                    crate::vault::is_setup_key_field(&binding.field, value.expose())
                                });
                        let result = if setup_key {
                            Err(crate::vault::VaultError::new(VaultErrorKind::InvalidInput))
                        } else {
                            vault.set_env_binding_with(
                                binding.item_id,
                                &binding.env_name,
                                &binding.field,
                                &EnvDelivery::Value,
                            )
                        };
                        BindingRow {
                            item_id: binding.item_id,
                            name: binding.env_name,
                            bound: result.is_ok(),
                            reason: match result {
                                Ok(()) => String::new(),
                                Err(err) => match err.kind() {
                                    VaultErrorKind::AlreadyExists => {
                                        "Another credential uses this variable now.".to_owned()
                                    }
                                    VaultErrorKind::NotFound => {
                                        "The credential or its secret is gone.".to_owned()
                                    }
                                    VaultErrorKind::InvalidInput if setup_key => {
                                        EXPLICIT_SETUP_KEY.to_owned()
                                    }
                                    VaultErrorKind::InvalidInput => INVALID_VARIABLE.to_owned(),
                                    _ => format!("The vault did not save it ({err})."),
                                },
                            },
                        }
                    })
                    .collect::<Vec<_>>()),
                Err(refusal) => Err(refusal.message().to_owned()),
            },
            _ => Err("The vault is locked. No variable is bound.".to_owned()),
        }
    };
    drop(proof);
    match result {
        Ok(rows) => {
            let bound = rows.iter().filter(|row| row.bound).count();
            let message = match (bound, rows.len()) {
                (1, 1) => "Command line: 1 variable is bound.".to_owned(),
                (bound, total) if bound == total => {
                    format!("Command line: {bound} variables are bound.")
                }
                (bound, total) => {
                    format!("Command line: {bound} of {total} variables are bound.")
                }
            };
            Ok((message, rows))
        }
        Err(message) => Err(message),
    }
}

struct Status {
    vault: VaultState,
    vault_path: Option<String>,
    broker: String,
    broker_socket: Option<String>,
    touch_id: bool,
    valid: bool,
    approvals: Option<Arc<crate::broker::approvals::ApprovalQueue>>,
    worker: Option<OwnerWorker>,
}

impl Status {
    fn run(self) -> Run {
        let Self {
            vault,
            vault_path,
            broker,
            broker_socket,
            touch_id,
            valid,
            approvals,
            worker,
        } = self;
        let counts = valid && vault == VaultState::Unlocked;
        let view = StatusView {
            version: env!("CARGO_PKG_VERSION").to_owned(),
            vault,
            vault_path,
            broker,
            broker_socket,
            touch_id,
            session: valid,
            waiting_runs: counts.then(|| approvals.map_or(0, |queue| queue.pending().len())),
            open_requests: if counts {
                Some(
                    worker
                        .as_ref()
                        .expect("unlocked status")
                        .access_requests(true)?
                        .len(),
                )
            } else {
                None
            },
            items_to_review: if counts {
                Some(
                    worker
                        .as_ref()
                        .expect("unlocked status")
                        .items_needing_review()?
                        .len(),
                )
            } else {
                None
            },
        };
        data("Apassy is running.", Data::Status(view))
    }
}
/// Constant-time comparison of two digests.
fn digest_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn request_row(request: AccessRequest) -> RequestRow {
    RequestRow {
        id: request.id,
        agent_id: request.agent_id,
        agent_name: request.agent_name,
        item_id: request.item_id,
        item_name: request.item_name,
        reason: request.reason,
        cwd: request.cwd,
        created_at: request.created_at,
        state: match request.state {
            RequestState::Open => "open",
            RequestState::Granted => "granted",
            RequestState::Denied => "denied",
            RequestState::AllowedOnce => "allowed_once",
            RequestState::Expired => "expired",
            RequestState::Invalidated => "invalidated",
        }
        .to_owned(),
    }
}

/// The place of a grant. The check runs before the owner check, so the dialog shows the
/// canonical folder.
fn place(folder: Option<String>) -> Result<GrantPlace, Refusal> {
    match folder.map(|folder| folder.trim().to_owned()) {
        None => Ok(GrantPlace::AnyFolder),
        Some(folder) if folder.is_empty() => Ok(GrantPlace::AnyFolder),
        Some(folder) => {
            if !std::path::Path::new(&folder).is_absolute() {
                return Err(invalid("Use an absolute path for the project folder."));
            }
            Ok(crate::owner::owner_store::checked_place(
                &GrantPlace::Folder(folder),
            )?)
        }
    }
}

fn exec_mode(mode: GrantMode) -> ExecMode {
    match mode {
        GrantMode::Ask => ExecMode::Ask,
        GrantMode::Bouncer => ExecMode::Bouncer,
    }
}

/// Copy `value` into `slot`. The slot keeps the only copy in the app.
fn put_secret(slot: &mut String, value: &SecretText) {
    slot.zeroize();
    slot.push_str(value.expose());
}

/// Apply the input to a draft and a secret form. The form starts blank, so a secret
/// that the input does not name keeps its stored value.
fn apply_input(
    draft: &mut ItemDraft,
    secrets: &mut SecretForm,
    input: ItemInput,
) -> Result<(), Refusal> {
    let ItemInput {
        name,
        kind,
        service,
        project,
        notes,
        username,
        host,
        database,
        field_name,
        public_key,
        secret,
        key_passphrase,
        details,
        remove_details,
    } = input;
    if let Some(kind) = kind
        && kind != draft.kind
    {
        return Err(refuse(
            "category_locked",
            "The item category cannot change. Delete the item and add a new one.",
        ));
    }
    let plain = [
        (name, &mut draft.name),
        (service, &mut draft.service),
        (project, &mut draft.project),
        (notes, &mut draft.notes),
        (username, &mut draft.username),
        (host, &mut draft.host),
        (database, &mut draft.database_name),
        (field_name, &mut draft.field_name),
        (public_key, &mut draft.public_label),
    ];
    for (value, slot) in plain {
        if let Some(value) = value {
            *slot = value;
        }
    }
    for label in &remove_details {
        let label = label.trim().to_lowercase();
        let Some(index) = draft
            .details
            .iter()
            .position(|detail| detail.label.trim().to_lowercase() == label)
        else {
            return Err(invalid(format!(
                "The credential has no detail \"{label}\"."
            )));
        };
        draft.details.remove(index);
        secrets.remove_detail(index);
    }
    for detail in details {
        let wanted = detail.label.trim().to_lowercase();
        let index = match draft
            .details
            .iter()
            .position(|existing| existing.label.trim().to_lowercase() == wanted)
        {
            Some(index) => index,
            None => {
                if draft.details.len() >= MAX_DETAILS {
                    return Err(invalid(format!(
                        "A credential can have at most {MAX_DETAILS} custom details."
                    )));
                }
                draft.details.push(DetailDraft::default());
                draft.details.len() - 1
            }
        };
        let slot = &mut draft.details[index];
        slot.label = detail.label.trim().to_owned();
        slot.hidden = detail.hidden;
        if detail.hidden {
            slot.value.clear();
            put_secret(&mut secrets.details[index], &detail.value);
        } else {
            slot.stored = None;
            slot.value = detail.value.expose().to_owned();
        }
    }
    if let Some(secret) = secret {
        let slot = match draft.kind {
            CredentialKind::ApiKey => &mut secrets.token,
            CredentialKind::Login | CredentialKind::Database => &mut secrets.password,
            CredentialKind::SshKey => &mut secrets.private_key,
            CredentialKind::Custom => &mut secrets.custom_value,
        };
        put_secret(slot, &secret);
    }
    if let Some(passphrase) = key_passphrase {
        if draft.kind != CredentialKind::SshKey {
            return Err(invalid("Only an SSH key has a key passphrase."));
        }
        put_secret(&mut secrets.key_passphrase, &passphrase);
    }
    Ok(())
}

/// The native socket uses the same JSON as egui, with the line server's
/// disconnect watch. The peer flag stays with the request and its card.
struct NativeWire;

struct NativeRequest {
    request: Request,
    deadline: Instant,
    peer: PeerGone,
}

impl LineWire for NativeWire {
    type Request = NativeRequest;
    type Response = Response;
    const NAME: &'static str = "owner";
    const MAX_REQUEST_BYTES: usize = crate::owner::wire::MAX_REQUEST_BYTES;
    const MAX_CONNECTIONS: usize = MAX_CONNECTIONS;
    const BUSY: &'static str = "Apassy has too many command-line connections.";

    fn parse(line: &[u8]) -> Result<NativeRequest, Response> {
        use owner_socket::OwnerWire;
        Ok(NativeRequest {
            request: OwnerWire::parse(line)?,
            deadline: Instant::now() + owner_socket::REPLY_TIMEOUT - Duration::from_secs(5),
            peer: PeerGone::default(),
        })
    }

    fn error(code: &'static str, message: &'static str) -> Response {
        Response::error(
            code,
            match code {
                "timeout" => "Apassy did not answer the command in time. The result is unknown.",
                "stopped" => "Apassy stopped before the command answered. The result is unknown.",
                _ => message,
            },
        )
    }

    fn watch(request: &NativeRequest) -> Option<PeerGone> {
        Some(request.peer.clone())
    }
}

type NativeEnvelope = owner_socket::WireEnvelope<NativeWire>;

#[derive(Clone)]
struct Liveness {
    deadline: Instant,
    peer: PeerGone,
}

impl Liveness {
    fn refusal(&self) -> Option<Refusal> {
        if self.peer.is_set() {
            Some(refuse("cancelled", CANCELLED))
        } else if Instant::now() >= self.deadline {
            Some(expired())
        } else {
            None
        }
    }
}

struct NativeTicket {
    reply: CliTicket,
    live: Liveness,
    epoch: Option<[u8; 32]>,
    digest: Option<[u8; 32]>,
    checked: bool,
    maintenance: bool,
    reused: Option<WindowUse>,
    notices: NoticePoster,
}

impl NativeTicket {
    fn check(&self, host: &Host) -> Result<(), Refusal> {
        if let Some(refusal) = self.live.refusal() {
            return Err(refusal);
        }
        let epoch = host.session.epoch();
        if self.epoch.is_some() && self.epoch != epoch {
            return Err(locked_check());
        }
        if let Some(digest) = &self.digest
            && !host
                .cli
                .sessions
                .iter()
                .any(|session| Some(session.epoch) == epoch && digest_eq(&session.digest, digest))
        {
            return Err(refuse(
                "session_required",
                "The command-line session ended. Run apassy login again.",
            ));
        }
        if self.reused.as_ref().is_some_and(|window| {
            window.started.elapsed() > PROOF_LIFETIME
                || host.session.owner_window.generation() != window.generation
                || !epoch.is_some_and(|epoch| host.session.owner_window.covers(epoch))
        }) {
            return Err(stale_owner_check());
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct WindowUse {
    generation: u64,
    started: Instant,
}

struct PendingCard {
    ticket: NativeTicket,
    stage: CheckStage,
    request: OwnerRequest,
    refused: Vec<BindingRow>,
}

enum CheckStage {
    Reuse {
        card: Card,
        task: Task<Option<OwnerProof>>,
        window: WindowUse,
    },
    Card(CardTicket),
}

struct PendingWork {
    ticket: NativeTicket,
    task: Task<WorkResult>,
}

#[allow(clippy::large_enum_variant)]
enum WorkResult {
    Invocation(Step, CliEffects),
    Checked(CheckedResult),
    #[cfg(target_os = "macos")]
    Rekey {
        path: PathBuf,
        current: SecretText,
        new: SecretText,
    },
    #[cfg(target_os = "macos")]
    TouchId {
        result: ModelResult<bool>,
        path: PathBuf,
        epoch: Option<[u8; 32]>,
    },
}

struct CheckedResult {
    response: Response,
    handoff: Option<SecretHandoff>,
    copied: Option<ClipboardExpiry>,
    token: Option<SavedToken>,
}

struct SecretHandoff {
    proof: Option<crate::broker::approvals::OwnerDeliveryFence>,
    delivery: crate::vault::DeliveryFence,
}

struct SavedToken {
    warning: String,
    notices: NoticePoster,
    remote: Option<crate::node::PendingRemoteAgent>,
    handed_over: bool,
}

impl SavedToken {
    fn new(
        notices: &NoticePoster,
        warning: String,
        remote: Option<crate::node::PendingRemoteAgent>,
    ) -> Self {
        Self {
            warning,
            notices: notices.clone(),
            remote,
            handed_over: false,
        }
    }

    fn refusal(&self) -> Response {
        Response::error("token_undelivered", self.warning.clone())
    }

    fn hand_over(&mut self, send: impl FnOnce() -> bool) -> bool {
        self.handed_over = if let Some(remote) = &mut self.remote {
            remote.hand_over(send)
        } else {
            send()
        };
        self.handed_over
    }
}

impl Drop for SavedToken {
    fn drop(&mut self) {
        if !self.handed_over {
            self.notices.post(
                "cli",
                NoticeKind::Warning,
                format!("Command line: {}", self.warning),
            );
        }
    }
}

fn vault_delivery(
    vault: &crate::broker::SharedVault,
    epoch: [u8; 32],
) -> Option<crate::vault::DeliveryFence> {
    vault
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .as_ref()
        .filter(|vault| !vault.is_locked() && vault.epoch() == epoch)
        .map(crate::vault::Vault::delivery_fence)
}

#[derive(Default)]
struct NativeCli {
    inbox: Option<Receiver<NativeEnvelope>>,
    work: Vec<PendingWork>,
    card: Option<PendingCard>,
    checking: bool,
    maintenance: bool,
    clipboard: Arc<Mutex<CliClipboard>>,
    clipboard_due: Option<ClipboardExpiry>,
    clearing: Option<(ClipboardExpiry, Task<Option<Duration>>)>,
}

impl NativeCli {
    fn stop(&mut self) {
        let clear = self.checking || self.clipboard_due.is_some() || self.clearing.is_some();
        self.inbox = None;
        if let Some(card) = self.card.take() {
            card.ticket.live.peer.set();
            card.ticket.reply.send(Response::error(
                "stopped",
                "Apassy stopped the owner check.",
            ));
        }
        for work in self.work.drain(..) {
            work.ticket.live.peer.set();
            stop_work(work);
        }
        self.checking = false;
        self.maintenance = false;
        self.clipboard_due = None;
        self.clearing = None;
        if clear {
            let clipboard = Arc::clone(&self.clipboard);
            let (done, cleared) = std::sync::mpsc::channel();
            Task::spawn_with(None, move || {
                clipboard
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .code
                    .end_session();
                let _ = done.send(());
            });
            // A write and its failure cleanup take up to 3 s. Clearing takes up to 2 s.
            if cleared.recv_timeout(Duration::from_secs(6)).is_err() {
                tracing::warn!("The clipboard clear did not finish before Apassy stopped.");
            }
        }
    }
}

fn stopped_work() -> Response {
    Response::error(
        "stopped",
        "Apassy stopped before the command answered. The result is unknown.",
    )
}

fn stop_work(work: PendingWork) {
    let response = match work.task.poll() {
        TaskPoll::Done(WorkResult::Invocation(Step::Reply(response), effects))
            if effects.notice.is_some() =>
        {
            response
        }
        TaskPoll::Done(WorkResult::Checked(CheckedResult {
            token: Some(token), ..
        })) => token.refusal(),
        TaskPoll::Done(WorkResult::Checked(CheckedResult {
            response,
            handoff: None,
            copied: None,
            ..
        })) => response,
        _ => stopped_work(),
    };
    work.ticket.reply.send(response);
}

fn expired() -> Refusal {
    refuse("expired", "The owner check expired. Apassy did nothing.")
}

fn locked_check() -> Refusal {
    refuse(
        "vault_locked",
        "The vault was locked or changed after the command-line request.",
    )
}

fn stale_owner_check() -> Refusal {
    refuse(
        "refused",
        "The owner check expired or the vault was locked.",
    )
}

fn finish_native(host: &mut Host, ticket: NativeTicket, response: Response) {
    release_native(host, &ticket);
    ticket.reply.send(response);
}

fn release_native(host: &mut Host, ticket: &NativeTicket) {
    if ticket.checked {
        host.cli.native.checking = false;
    }
    if ticket.maintenance {
        host.cli.native.maintenance = false;
    }
}

fn finish_saved(host: &mut Host, ticket: NativeTicket, response: Response) {
    release_native(host, &ticket);
    if !ticket.reply.try_send(response) {
        ticket.notices.post(
            "cli",
            NoticeKind::Warning,
            "Command line: Apassy saved the change, but the command did not get the answer.",
        );
    }
}

fn start_work(
    host: &mut Host,
    ticket: NativeTicket,
    work: impl FnOnce() -> WorkResult + Send + 'static,
) {
    let task = Task::spawn_waking(&host.waker, Topic::Questions, work);
    host.cli.native.work.push(PendingWork { ticket, task });
}

fn accept_native(host: &mut Host, envelope: NativeEnvelope) {
    let Envelope {
        request:
            NativeRequest {
                request,
                deadline,
                peer,
            },
        reply,
    } = envelope;
    let live = Liveness { deadline, peer };
    let reply = CliTicket::new(reply);
    if let Some(refusal) = live.refusal() {
        return reply.send(refusal.into());
    }
    let maintenance = matches!(
        request.command,
        Command::Backup { .. } | Command::ChangePassphrase { .. }
    );
    let needs_digest =
        request.command.needs_session() && !matches!(request.command, Command::Logout);
    let digest = request.session.as_ref().map(|token| sha256(token.expose()));
    let invocation = match host.prepare_cli(request) {
        Ok(invocation) => invocation,
        Err(refusal) => return reply.send(refusal.into()),
    };
    let session_status = matches!(&invocation.work, Work::Status(Status { valid: true, .. }));
    let digest = if needs_digest || session_status {
        digest
    } else {
        None
    };
    if maintenance && host.cli.native.maintenance {
        return reply.send(Response::error(
            "busy",
            "Another vault operation is active in Apassy.",
        ));
    }
    if !matches!(invocation.work, Work::Immediate(_))
        && host.cli.native.work.len() >= MAX_CONNECTIONS
    {
        return reply.send(Response::error("busy", NativeWire::BUSY));
    }
    if maintenance {
        host.cli.native.maintenance = true;
    }
    let ticket = NativeTicket {
        reply,
        live,
        epoch: host.session.epoch(),
        digest,
        checked: false,
        maintenance,
        reused: None,
        notices: host.notices().at_epoch(),
    };
    match invocation.work {
        Work::Immediate(step) => apply_step(host, ticket, step, CliEffects::default()),
        _ => {
            let live = ticket.live.clone();
            start_work(host, ticket, move || {
                let (step, effects) = match live.refusal() {
                    Some(refusal) => (Step::Reply(refusal.into()), CliEffects::default()),
                    None => invocation.run(),
                };
                WorkResult::Invocation(step, effects)
            });
        }
    }
}

fn apply_step(host: &mut Host, ticket: NativeTicket, step: Step, effects: CliEffects) {
    if let Some(change) = effects.item_change
        && host.session.epoch() == ticket.epoch
    {
        host.session.item_changed_by_worker(change.id());
    }
    if effects.notice.is_some() || effects.item_change.is_some() {
        wake_vault_changes(host);
    }
    if let Some(text) = effects.notice {
        ticket.notices.post("cli", NoticeKind::Info, text);
        if let Step::Reply(response) = step {
            return finish_saved(host, ticket, response);
        }
    }
    if let Err(refusal) = ticket.check(host) {
        return finish_native(host, ticket, refusal.into());
    }
    let response = match step {
        Step::Reply(response) => response,
        Step::Show(response) => {
            (host.waker)(Topic::ShowMain);
            response
        }
        Step::Lock => {
            let result = host.lock();
            host.cli.sessions.clear();
            host.cli.clear_fresh();
            match result {
                Ok(()) => Response::ok(LOCKED, Data::None),
                Err(err) => Refusal::from(err).into(),
            }
        }
        Step::Restore(path) => restore_sheet(host, path),
        Step::Check(request) => {
            return post_card(host, ticket, request, Vec::new(), effects.account);
        }
        Step::Bind { request, refused } => return post_card(host, ticket, request, refused, None),
        Step::ChangePassphrase { current, new } => {
            return prepare_rekey(host, ticket, current, new);
        }
    };
    finish_native(host, ticket, response);
}

/// The native app shows the Restore sheet with the backup path. The vault does not
/// change until the owner submits the sheet with the passphrase of the backup.
#[cfg(target_os = "macos")]
fn restore_sheet(host: &Host, path: PathBuf) -> Response {
    match host.request_restore_sheet(path) {
        Ok(()) => {
            (host.waker)(Topic::ShowMain);
            Response::ok(
                "The Restore sheet is open in Apassy. Type the passphrase of the backup there. A restore revokes every agent.",
                Data::None,
            )
        }
        Err(err) => Refusal::from(err).into(),
    }
}

/// Without a native window the owner restores in Settings.
#[cfg(not(target_os = "macos"))]
fn restore_sheet(host: &Host, path: PathBuf) -> Response {
    (host.waker)(Topic::ShowMain);
    Response::ok(
        format!(
            "Open Settings, then Restore…, and select the backup at {}. A restore revokes every agent.",
            path.display()
        ),
        Data::None,
    )
}

/// The refusal of a batch that is too large for one owner check.
fn split_batch() -> Refusal {
    invalid(format!(
        "Split the batch into groups of at most {MAX_BIND_VARIABLES} variables."
    ))
}

/// The card title names the command line as the source, as the titles of agent cards
/// name the agent. The purpose text has no secret value and no command.
fn cli_card_title(action: &OwnerAction) -> String {
    format!("The command line asks to {}", action.reason())
}

fn post_card(
    host: &mut Host,
    mut ticket: NativeTicket,
    request: OwnerRequest,
    refused: Vec<BindingRow>,
    account: Option<String>,
) {
    if host.cli.native.checking || host.cards().is_busy() {
        return finish_native(host, ticket, Response::error("busy", BUSY));
    }
    if !request.is_ready() || ticket.epoch.is_none() {
        return finish_native(host, ticket, locked_check().into());
    }
    let (Some(action), Some(reason)) = (request.service_action(), request.service_reason()) else {
        return finish_native(
            host,
            ticket,
            invalid("The owner request is not available.").into(),
        );
    };
    let mut facts = vec![CLI_ORIGIN_NOTE.to_owned(), reason];
    facts.extend(account);
    if let OwnerRequest::BindVariables { variables } = &request {
        facts.extend(
            variables
                .iter()
                .map(|binding| format!("{} → {}", binding.item_name, binding.env_name)),
        );
    }
    if facts.len() > CARD_FACT_LIMIT {
        // The desk would refuse the card. Never show a shortened list.
        return finish_native(host, ticket, split_batch().into());
    }
    let can_reuse = !action.needs_fresh_local_check();
    let card = Card {
        source: "cli",
        title: cli_card_title(&action),
        facts,
        // The socket tries reuse before it posts. A visible card asks again.
        fresh: true,
        action,
        deadline: ticket.live.deadline,
        peer_gone: Some(ticket.live.peer.clone()),
    };
    let stage = if can_reuse {
        let gate = host.owner_gate();
        let action = card.action.clone();
        let live = ticket.live.clone();
        let window = WindowUse {
            generation: host.session.owner_window.generation(),
            started: Instant::now(),
        };
        // Reusing a window can call the lifecycle helper.
        let task = Task::spawn_waking(&host.waker, Topic::Cards, move || {
            if live.refusal().is_some() {
                return None;
            }
            gate.reuse_local(action, LocalWindowSource::LocalOwner)
        });
        CheckStage::Reuse { card, task, window }
    } else {
        CheckStage::Card(host.cards().post(card))
    };
    ticket.checked = true;
    host.cli.native.checking = true;
    host.cli.native.card = Some(PendingCard {
        ticket,
        stage,
        request,
        refused,
    });
    (host.waker)(Topic::Cards);
}

fn poll_card(host: &mut Host) {
    let Some(mut pending) = host.cli.native.card.take() else {
        return;
    };
    let PendingCard { ticket, stage, .. } = &mut pending;
    if let Err(refusal) = ticket.check(host) {
        return finish_native(host, pending.ticket, refusal.into());
    }
    let result = match stage {
        CheckStage::Reuse { card, task, window } => match task.poll() {
            TaskPoll::Waiting => None,
            _ if host.cards().is_busy() => Some(CardEnd::Busy),
            TaskPoll::Done(Some(proof))
                if host.session.owner_window.generation() == window.generation =>
            {
                ticket.reused = Some(*window);
                Some(CardEnd::Passed(proof))
            }
            TaskPoll::Done(_) | TaskPoll::Lost => {
                *stage = CheckStage::Card(host.cards().post(card.clone()));
                (host.waker)(Topic::Cards);
                None
            }
        },
        CheckStage::Card(card) => card.try_take(),
    };
    match result {
        None => host.cli.native.card = Some(pending),
        Some(CardEnd::Passed(proof)) => {
            let PendingCard {
                ticket,
                request,
                refused,
                ..
            } = pending;
            complete_card(host, ticket, request, refused, proof);
        }
        Some(end) => {
            let response = match end {
                CardEnd::Denied | CardEnd::PeerGone => Response::error("cancelled", CANCELLED),
                CardEnd::Expired => expired().into(),
                CardEnd::Locked => locked_check().into(),
                CardEnd::Busy => Response::error("busy", BUSY),
                CardEnd::Passed(_) => unreachable!(),
            };
            finish_native(host, pending.ticket, response);
        }
    }
}

fn complete_card(
    host: &mut Host,
    ticket: NativeTicket,
    request: OwnerRequest,
    refused: Vec<BindingRow>,
    proof: OwnerProof,
) {
    if let Err(refusal) = ticket.check(host) {
        return finish_native(host, ticket, refusal.into());
    }
    let epoch = ticket.epoch.expect("a posted card has an epoch");
    let Some(action) = request.service_action() else {
        return finish_native(
            host,
            ticket,
            invalid("The owner request is not available.").into(),
        );
    };
    match request {
        OwnerRequest::OpenCliSession => {
            let Some(delivery) = vault_delivery(&host.session.shared_vault(), epoch) else {
                return finish_native(host, ticket, locked_check().into());
            };
            let response = match host.cli.new_cli_session(Some(epoch), &proof) {
                Ok(token) => Response::ok(
                    SESSION_OPEN,
                    Data::Session {
                        token,
                        idle_minutes: SESSION_IDLE.as_secs() / 60,
                    },
                ),
                Err(err) => Response::error("refused", err.message),
            };
            finish_checked(
                host,
                ticket,
                CheckedResult {
                    response,
                    handoff: Some(SecretHandoff {
                        proof: None,
                        delivery,
                    }),
                    copied: None,
                    token: None,
                },
            );
        }
        #[cfg(any(target_os = "macos", feature = "desktop"))]
        OwnerRequest::BackupVault { path } => {
            let result = host.complete_checked_backup(&path, proof);
            if host.session.is_locked() {
                if let Err(err) = host.lock() {
                    tracing::warn!(code = err.code, "Could not finish the lock after a backup.");
                }
                (host.waker)(Topic::Settings);
            }
            let response = match result {
                Ok(()) => Response::ok(BACKUP_WRITTEN, Data::None),
                Err(err) => Response::error("refused", err.message),
            };
            finish_native(host, ticket, response);
        }
        request => {
            let worker = match host.session.worker() {
                Ok(worker) => worker,
                Err(err) => return finish_native(host, ticket, Refusal::from(err).into()),
            };
            let context = match &host.broker {
                BrokerState::Running(handle) => Some(handle.context()),
                _ => None,
            };
            let completion = CheckedWork {
                worker,
                vault: host.session.shared_vault(),
                approvals: host.approvals(),
                node: host.cloud_node().zip(context),
                clipboard: Arc::clone(&host.cli.native.clipboard),
                epoch,
                live: ticket.live.clone(),
                reused: ticket.reused.is_some(),
                notices: ticket.notices.clone(),
                token: None,
            };
            start_work(host, ticket, move || {
                completion.run(request, action, refused, proof)
            });
        }
    }
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
const BACKUP_WRITTEN: &str =
    "The backup is written. The vault is locked, and the command-line session ended.";

struct CheckedWork {
    worker: OwnerWorker,
    vault: crate::broker::SharedVault,
    approvals: Option<Arc<crate::broker::approvals::ApprovalQueue>>,
    node: Option<(Arc<crate::node::Node>, crate::broker::decide::BrokerContext)>,
    clipboard: Arc<Mutex<CliClipboard>>,
    epoch: [u8; 32],
    live: Liveness,
    reused: bool,
    notices: NoticePoster,
    token: Option<SavedToken>,
}

impl CheckedWork {
    fn run(
        mut self,
        request: OwnerRequest,
        action: OwnerAction,
        refused: Vec<BindingRow>,
        proof: OwnerProof,
    ) -> WorkResult {
        let fence = proof.delivery_fence(self.vault.clone());
        let delivery = vault_delivery(&self.vault, self.epoch);
        let reply = (|| {
            let delivery = delivery.as_ref().ok_or_else(locked_check)?;
            if let Some(refusal) = self.live.refusal() {
                return Err(refusal);
            }
            proof
                .check(&action, &self.epoch)
                .map_err(|refusal| refuse("refused", refusal.message()))?;
            if let Some(refusal) = self.live.refusal() {
                return Err(refusal);
            }
            self.complete(request, refused, proof, delivery)
        })();
        let (mut response, mut copied) = match reply {
            Ok(reply) => reply,
            Err(refusal) => (refusal.into(), None),
        };
        let protected = matches!(
            response.data,
            Data::Code { .. } | Data::Token { .. } | Data::RemoteToken { .. } | Data::Export { .. }
        );
        // Recheck the live window before a secret reply on the worker. The tick
        // checks its generation, deadline, vault epoch and session before sending.
        if protected && self.reused && !fence.valid() {
            if let Some(copy) = &mut copied {
                copy.force = true;
            }
            if let Data::Export { jsonl } = &mut response.data {
                jsonl.zeroize();
            }
            response = stale_owner_check().into();
        }
        let handoff = if protected && response.ok {
            delivery.map(|delivery| SecretHandoff {
                proof: (!self.reused).then_some(fence),
                delivery,
            })
        } else {
            None
        };
        WorkResult::Checked(CheckedResult {
            response,
            handoff,
            copied,
            token: self.token.take(),
        })
    }

    fn complete(
        &mut self,
        request: OwnerRequest,
        mut refused: Vec<BindingRow>,
        proof: OwnerProof,
        delivery: &crate::vault::DeliveryFence,
    ) -> Result<(Response, Option<ClipboardExpiry>), Refusal> {
        let success = |message| Ok((Response::ok(message, Data::None), None));
        let reply = |message, data| Ok((Response::ok(message, data), None));
        let convert = |err: ModelError| refuse("refused", err.message);
        let session = &mut self.worker;
        match request {
            OwnerRequest::CliCode {
                item_id,
                field,
                copy,
            } => {
                if session.cli_code_field(item_id).map_err(convert)? != field {
                    return Err(refuse(
                        "refused",
                        "The one-time password field changed. Run the command again.",
                    ));
                }
                let fence = proof.delivery_fence(self.vault.clone());
                let code = session
                    .cli_code_at(item_id, &field, copy, proof, now_unix())
                    .map_err(convert)?;
                if let Some(refusal) = self.live.refusal() {
                    return Err(refusal);
                }
                if !fence.valid() {
                    return Err(refuse(
                        "refused",
                        "The owner code check expired or the vault was locked.",
                    ));
                }
                let seconds_left = code.left;
                if copy {
                    let mut clipboard = self
                        .clipboard
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    if self.live.refusal().is_some() || !fence.valid() {
                        return Err(refuse(
                            "refused",
                            "The owner code check expired or the vault was locked.",
                        ));
                    }
                    #[cfg(test)]
                    if let Some(before_copy) = clipboard.before_copy.take() {
                        before_copy();
                    }
                    let now = Instant::now();
                    let delay = delivery
                        .deliver(|| {
                            if let Some(refusal) = self.live.refusal() {
                                return Err(refusal);
                            }
                            clipboard
                                .code
                                .copy(code.digits, seconds_left, self.epoch, now)
                                .map_err(|err| refuse("refused", err.message()))
                        })
                        .ok_or_else(locked_check)??;
                    clipboard.write = Some(now);
                    let stale = self.live.refusal().is_some() || !fence.valid();
                    let response = if stale {
                        Response::error(
                            "refused",
                            "The owner code check expired or the vault was locked.",
                        )
                    } else {
                        Response::ok(
                            "The code is copied with its expiry.",
                            Data::Code {
                                code: None,
                                seconds_left,
                                copied: true,
                            },
                        )
                    };
                    Ok((
                        response,
                        Some(ClipboardExpiry {
                            write: now,
                            due: now + delay,
                            epoch: Some(self.epoch),
                            force: stale,
                        }),
                    ))
                } else {
                    Ok((
                        Response::ok(
                            "The current one-time code is ready for the command line.",
                            Data::Code {
                                code: Some(SecretText::new(code.digits.to_string())),
                                seconds_left,
                                copied: false,
                            },
                        ),
                        None,
                    ))
                }
            }
            OwnerRequest::ExportDecisions => {
                let jsonl = session.export_decisions_checked(proof).map_err(convert)?;
                reply(
                    format!("Exported {} decisions.", jsonl.lines().count()),
                    Data::Export { jsonl },
                )
            }
            OwnerRequest::RegisterAgent { name } | OwnerRequest::RegisterSetupAgent { name } => {
                let show_all = matches!(proof.action(), OwnerAction::RegisterSetupAgent { .. });
                let (agent, token) = session
                    .register_setup_agent_checked(&name, show_all, proof)
                    .map_err(convert)?;
                self.token = Some(SavedToken::new(
                    &self.notices,
                    format!(
                        "Apassy saved agent {}, but the command did not get its token. Rotate it again.",
                        agent.name
                    ),
                    None,
                ));
                let sees_all = session.agent_sees_all(agent.id).unwrap_or(false);
                let agent = agent_row(agent, sees_all);
                let message = format!(
                    "{} is registered. The command line got its token.",
                    agent.name
                );
                reply(
                    message,
                    Data::Token {
                        agent,
                        token: SecretText::new(token.expose().to_owned()),
                    },
                )
            }
            OwnerRequest::AddRemoteAgent { name, days } => {
                let (node, context) = self
                    .node
                    .take()
                    .filter(|(node, _)| node.is_running())
                    .ok_or_else(|| {
                        refuse(
                            "refused",
                            "Remote access is not running. No agent was made.",
                        )
                    })?;
                let (added, pending) = node
                    .add_remote_agent_for_cli(&self.vault, context, &name, days, self.epoch, || {
                        self.live.refusal().is_none() && proof.is_fresh()
                    })
                    .map_err(|err| refuse("refused", err.message))?;
                self.notices.post(
                    "cli",
                    NoticeKind::Info,
                    format!("Command line: remote agent {} is added.", added.name),
                );
                self.token = Some(SavedToken::new(
                    &self.notices,
                    format!(
                        "The command did not get the token of remote agent {}. Apassy will revoke the registration.",
                        added.name
                    ),
                    Some(pending),
                ));
                let (message, agent, token, mcp_url) = remote_reply(added);
                reply(
                    message,
                    Data::RemoteToken {
                        agent,
                        token,
                        mcp_url,
                    },
                )
            }
            OwnerRequest::ApproveRun(run) | OwnerRequest::ApproveAndRemember(run) => {
                let remember = matches!(proof.action(), OwnerAction::ApproveAndRemember(_));
                let queue = self.approvals.as_ref().ok_or_else(|| {
                    refuse(
                        "refused",
                        "The broker is not running. Nothing was approved.",
                    )
                })?;
                queue
                    .approve(proof)
                    .map_err(|err| refuse("refused", err.message()))?;
                let message = if remember {
                    format!(
                        "The run of {} is approved. Its pattern has one more approval.",
                        run.agent
                    )
                } else {
                    format!(
                        "The run of {} is approved once. A new request needs a new approval.",
                        run.agent
                    )
                };
                reply(message, Data::None)
            }
            OwnerRequest::AllowOperation {
                agent_id,
                item_id,
                operation,
            } => {
                session
                    .allow_operation(agent_id, item_id, &operation, proof)
                    .map_err(convert)?;
                reply(format!("The agent can now use {operation}."), Data::None)
            }
            OwnerRequest::SetProcessAccess {
                agent_id,
                item_id,
                place,
                mode,
            } => {
                session
                    .set_exec_grant(agent_id, item_id, &place, mode, proof)
                    .map_err(convert)?;
                success(
                    "The process grant is saved. It approves no run: the bouncer decides each use, and asks you in Decisions when it is not sure.",
                )
            }
            OwnerRequest::GrantMany {
                agent_id,
                item_ids,
                place,
                mode,
            } => {
                session
                    .set_exec_grants(agent_id, &item_ids, &place, mode, proof)
                    .map_err(convert)?;
                reply(
                    format!(
                        "Process grants for {} credentials are saved. The bouncer decides each use.",
                        item_ids.len()
                    ),
                    Data::None,
                )
            }
            OwnerRequest::ShowAllCredentials { agent_id, .. } => {
                session
                    .set_agent_sees_all(agent_id, true, Some(proof))
                    .map_err(convert)?;
                success(
                    "\"Only these items\" is removed. The agent sees all credentials without values, and the bouncer decides each use.",
                )
            }
            OwnerRequest::GrantRequest {
                request_id,
                item_name,
                place,
                mode,
                ..
            } => {
                session
                    .grant_access_request(request_id, &place, mode, proof)
                    .map_err(convert)?;
                reply(
                    format!(
                        "The process grant for {item_name} is saved, and the request is closed. The bouncer decides each use."
                    ),
                    Data::None,
                )
            }
            OwnerRequest::SaveRule {
                agent_id,
                item_id,
                rule,
            } => {
                session
                    .set_exec_rule(agent_id, item_id, rule, proof)
                    .map_err(convert)?;
                success("The rule is saved.")
            }
            OwnerRequest::SaveDeclaration { item_id, form } => {
                session
                    .set_declaration(item_id, &form, proof)
                    .map_err(convert)?;
                let mut slot = self.vault.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(vault) = slot
                    .as_mut()
                    .filter(|vault| !vault.is_locked() && vault.epoch() == self.epoch)
                {
                    let _ = vault.set_declaration_sources(item_id, &Default::default());
                }
                success("The declaration is saved.")
            }
            OwnerRequest::SaveVariable {
                item_id,
                env_name,
                field,
                delivery,
            }
            | OwnerRequest::ConfirmVariable {
                item_id,
                env_name,
                field,
                delivery,
                ..
            } => {
                session
                    .set_env_binding(item_id, &env_name, &field, &delivery, proof)
                    .map_err(convert)?;
                reply(format!("The item is bound to {env_name}."), Data::None)
            }
            OwnerRequest::SaveConnector { item_id, base_url } => {
                session
                    .set_connector(
                        item_id,
                        crate::broker::profile::REPORTING_API_V0.id,
                        &base_url,
                        proof,
                    )
                    .map_err(convert)?;
                success("The connector is saved.")
            }
            OwnerRequest::Unarchive { item_id, name } => {
                session.unarchive(item_id, proof).map_err(convert)?;
                reply(
                    format!(
                        "{name} is back from the archive. Agents can use it again; the bouncer decides each use."
                    ),
                    Data::None,
                )
            }
            OwnerRequest::ConfirmReview { item_id } => {
                session.confirm_review(item_id, proof).map_err(convert)?;
                success(
                    "The agent settings are confirmed. Agents can use the item again; the bouncer decides each use.",
                )
            }
            OwnerRequest::RotateToken {
                agent_id,
                agent_name,
            }
            | OwnerRequest::ConnectAgent {
                agent_id,
                agent_name,
                ..
            } => {
                let token = match proof.action() {
                    OwnerAction::ConnectAgent { show_all, .. } => {
                        session.connect_agent(agent_id, *show_all, proof)
                    }
                    _ => session.rotate_agent_token(agent_id, proof),
                }
                .map_err(convert)?;
                self.token = Some(SavedToken::new(
                    &self.notices,
                    format!(
                        "Apassy replaced the token of {agent_name}, but the command did not get it. Rotate it again."
                    ),
                    None,
                ));
                let agent = session
                    .agents()?
                    .into_iter()
                    .find(|agent| agent.id == agent_id)
                    .ok_or_else(|| refuse("refused", "The agent is gone."))?;
                reply(
                    format!(
                        "{agent_name} has a new token. Connect your host to save it. The old token does not work."
                    ),
                    Data::Token {
                        agent: agent_row(agent, session.agent_sees_all(agent_id).unwrap_or(false)),
                        token: SecretText::new(token.expose().to_owned()),
                    },
                )
            }
            OwnerRequest::SetTokenLifetime { days } => {
                let days = session
                    .set_token_lifetime_days(&days, proof)
                    .map_err(convert)?;
                reply(
                    format!("Tokens now work for {days} days after issue."),
                    Data::None,
                )
            }
            OwnerRequest::BindVariables { variables } => {
                let (message, rows) = bind_variables(self.vault.clone(), variables, proof, || {
                    self.live.refusal().is_none()
                })
                .map_err(|message| refuse("refused", message))?;
                refused.extend(rows);
                reply(message, Data::Bindings { results: refused })
            }
            _ => Err(invalid(
                "The command line cannot complete this owner request.",
            )),
        }
    }
}

pub(crate) fn remote_reply(
    added: crate::node::AddedAgent,
) -> (String, AgentRow, SecretText, String) {
    let row = AgentRow {
        id: added.agent_id,
        name: added.name.clone(),
        created_at: now_unix(),
        revoked: false,
        token_expires_at: added.expires_at,
        token_expired: false,
        sees_all: false,
    };
    (
        format!(
            "{} is added as a remote agent. The command line got its token.",
            added.name
        ),
        row,
        SecretText::new(added.token.expose().to_owned()),
        added.url,
    )
}

#[cfg(target_os = "macos")]
fn prepare_rekey(host: &mut Host, ticket: NativeTicket, current: SecretText, new: SecretText) {
    host.session.owner_window.invalidate();
    if let Err(err) =
        OwnerSession::validate_passphrase_change(current.expose(), new.expose(), new.expose())
    {
        return finish_native(host, ticket, Refusal::from(err).into());
    }
    let Some(path) = host.session.vault_path() else {
        return finish_native(host, ticket, locked_check().into());
    };
    let live = ticket.live.clone();
    start_work(host, ticket, move || {
        let result = if let Some(refusal) = live.refusal() {
            Err(refusal)
        } else {
            OwnerSession::verify_change_passphrase(&path, current.expose()).map_err(Refusal::from)
        };
        match result {
            Ok(()) => WorkResult::Rekey { path, current, new },
            Err(refusal) => {
                WorkResult::Invocation(Step::Reply(refusal.into()), CliEffects::default())
            }
        }
    });
}

#[cfg(not(target_os = "macos"))]
fn prepare_rekey(host: &mut Host, ticket: NativeTicket, _current: SecretText, _new: SecretText) {
    finish_native(
        host,
        ticket,
        Response::error("unavailable", "Change the passphrase in Apassy Settings."),
    );
}

#[cfg(target_os = "macos")]
fn commit_rekey(
    host: &mut Host,
    mut ticket: NativeTicket,
    path: PathBuf,
    current: SecretText,
    new: SecretText,
) {
    // The Settings operation uses the same commit against the open vault. The
    // read-only passphrase verification and Keychain work run on workers.
    host.session.owner_window.invalidate();
    let result = host.session.rekey_verified(current.expose(), new.expose());
    drop((current, new));
    if host.session.is_locked()
        && let Err(err) = host.lock()
    {
        return finish_native(host, ticket, Refusal::from(err).into());
    }
    if let Err(err) = result {
        return finish_native(host, ticket, Refusal::from(err).into());
    }
    host.cli.sessions.clear();
    host.finish_passphrase_change();
    let Some(helper) = host.helper.clone() else {
        return finish_native(host, ticket, Response::ok(PASSPHRASE_CHANGED, Data::None));
    };
    let enabled = host.touch_id_unlock_enabled();
    let epoch = host.session.epoch();
    ticket.epoch = None;
    ticket.digest = None;
    start_work(host, ticket, move || {
        let remove = enabled
            || super::unlock::read_setting(&helper, &path).method
                == super::unlock::UnlockMethod::TouchId;
        let result = if remove {
            super::settings::remove_touch_id_key(&helper, &path)
                .map(|()| true)
                .map_err(|_| ModelError {
                    code: "unavailable",
                    message: "The passphrase changed. Apassy could not remove the old Touch ID unlock key.".to_owned(),
                })
        } else {
            Ok(false)
        };
        WorkResult::TouchId {
            result,
            path,
            epoch,
        }
    });
}

fn wake_vault_changes(host: &Host) {
    for topic in [
        Topic::Items,
        Topic::Agents,
        Topic::History,
        Topic::Questions,
        Topic::Review,
        Topic::Settings,
    ] {
        (host.waker)(topic);
    }
}

fn poll_work(host: &mut Host) {
    for work in std::mem::take(&mut host.cli.native.work) {
        let PendingWork { ticket, task } = work;
        let result = match task.poll() {
            TaskPoll::Waiting => {
                host.cli.native.work.push(PendingWork { ticket, task });
                continue;
            }
            TaskPoll::Done(result) => result,
            TaskPoll::Lost => {
                finish_native(host, ticket, stopped_work());
                continue;
            }
        };
        // Every arm answers the ticket itself: on Linux only the first two arms exist.
        match result {
            WorkResult::Invocation(step, effects) => apply_step(host, ticket, step, effects),
            WorkResult::Checked(result) => finish_checked(host, ticket, result),
            #[cfg(target_os = "macos")]
            WorkResult::Rekey { path, current, new } => match ticket.check(host) {
                Ok(()) => commit_rekey(host, ticket, path, current, new),
                Err(refusal) => finish_native(host, ticket, refusal.into()),
            },
            #[cfg(target_os = "macos")]
            WorkResult::TouchId {
                result,
                path,
                epoch,
            } => {
                let response = match result {
                    Ok(removed) => {
                        if removed {
                            if host.session.location() == Some(path.as_path())
                                && host.session.epoch() == epoch
                            {
                                host.note_touch_id_setting(false);
                                (host.waker)(Topic::Settings);
                            } else {
                                host.refresh_touch_id_setting();
                            }
                        }
                        Response::ok(PASSPHRASE_CHANGED, Data::None)
                    }
                    Err(err) => Refusal::from(err).into(),
                };
                finish_native(host, ticket, response);
            }
        }
    }
}

fn finish_checked(host: &mut Host, ticket: NativeTicket, result: CheckedResult) {
    let CheckedResult {
        response,
        handoff,
        copied,
        mut token,
    } = result;
    if response.ok || token.is_some() {
        wake_vault_changes(host);
    }
    if response.ok && handoff.is_none() {
        return finish_saved(host, ticket, response);
    }
    let check = ticket.check(host);
    release_native(host, &ticket);
    let mut reply = Some(ticket.reply);
    let mut response = Some(response);
    let mut sent = false;
    let fallback = match (check, handoff) {
        (Ok(()), Some(handoff)) if handoff.proof.as_ref().is_none_or(|proof| proof.valid()) => {
            sent = handoff
                .delivery
                .deliver(|| {
                    if ticket.live.refusal().is_some() {
                        return false;
                    }
                    let mut send = || reply.take().unwrap().try_send(response.take().unwrap());
                    if let Some(token) = &mut token {
                        token.hand_over(send)
                    } else {
                        send()
                    }
                })
                .unwrap_or(false);
            Some(stale_owner_check())
        }
        (Ok(()), Some(_)) => Some(stale_owner_check()),
        (Ok(()), None) => None,
        (Err(refusal), _) => Some(refusal),
    };
    if let Some(mut copied) = copied {
        copied.force |= !sent;
        if copied.force {
            copied.due = Instant::now();
        }
        host.cli.native.clipboard_due = Some(copied);
    }
    if let Some(reply) = reply {
        let error = token
            .as_ref()
            .map(SavedToken::refusal)
            .or_else(|| fallback.map(Into::into));
        if let Some(error) = error {
            if let Some(Response {
                data: Data::Export { jsonl },
                ..
            }) = &mut response
            {
                jsonl.zeroize();
            }
            reply.send(error);
        } else if let Some(response) = response {
            reply.send(response);
        }
    }
}

#[derive(Default)]
struct CliClipboard {
    code: crate::clipboard::CodeClipboard,
    write: Option<Instant>,
    #[cfg(test)]
    before_copy: Option<Box<dyn FnOnce() + Send>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct ClipboardExpiry {
    write: Instant,
    due: Instant,
    epoch: Option<[u8; 32]>,
    force: bool,
}

fn poll_clipboard(host: &mut Host, epoch: Option<[u8; 32]>) {
    let state = &mut host.cli.native;
    if let Some((started, task)) = &state.clearing {
        match task.poll() {
            TaskPoll::Waiting => return,
            TaskPoll::Done(retry) => {
                if state.clipboard_due == Some(*started) {
                    state.clipboard_due = retry.map(|delay| ClipboardExpiry {
                        due: Instant::now() + delay,
                        epoch,
                        ..*started
                    });
                }
                state.clearing = None;
            }
            TaskPoll::Lost => state.clearing = None,
        }
    }
    if let Some(copy) = state.clipboard_due
        && (Instant::now() >= copy.due || epoch != copy.epoch)
    {
        let clipboard = Arc::clone(&state.clipboard);
        let vault = host.session.shared_vault();
        let task = Task::spawn_waking(&host.waker, Topic::Questions, move || {
            let mut clipboard = clipboard.lock().unwrap_or_else(PoisonError::into_inner);
            if clipboard.write != Some(copy.write) {
                return None;
            }
            let epoch = if copy.force {
                None
            } else {
                vault
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .as_ref()
                    .filter(|vault| !vault.is_locked())
                    .map(crate::vault::Vault::epoch)
            };
            clipboard.code.tick(Instant::now(), epoch)
        });
        state.clearing = Some((copy, task));
    }
}

/// Drain the native socket and advance its tickets. The egui receiver belongs to
/// the window. Only the existing Settings maintenance commits take the Host lock.
pub(super) fn service_tick(host: &mut Host) {
    let epoch = host.session.epoch();
    host.cli.prune_cli_sessions(epoch, Instant::now());
    let Some(inbox) = &host.cli.native.inbox else {
        return;
    };
    let envelopes: Vec<_> = inbox.try_iter().take(MAX_CONNECTIONS).collect();
    for envelope in envelopes {
        accept_native(host, envelope);
    }
    poll_card(host);
    poll_work(host);
    let epoch = host.session.epoch();
    poll_clipboard(host, epoch);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::broker::approvals::{OwnerCheck, OwnerFrequency, owner_window::LifecycleProbe};
    use crate::clipboard::{
        CodeClipboard, Pasteboard, PasteboardError, WriteIdentity, memory::MemoryBoard,
    };
    use crate::host::cards::{CardAnswer, CardDesk};
    use crate::host::owner_prompt::{OwnerPrompt, OwnerPromptEvent};
    use std::{fs::Permissions, os::unix::fs::PermissionsExt, thread};

    const PASS: &str = "synthetic CLI test vault passphrase";
    const WAIT: Duration = Duration::from_secs(8);

    fn test_host() -> (tempfile::TempDir, Host) {
        let dir = tempfile::Builder::new()
            .permissions(Permissions::from_mode(0o700))
            .tempdir_in("/tmp")
            .unwrap();
        let mut host = Host::idle();
        host.session
            .create_file(&dir.path().join("v.apassy"), PASS)
            .unwrap();
        host.session.unlock(PASS).unwrap();
        host.notices().set_epoch(host.session.epoch());
        (dir, host)
    }

    fn ticket(host: &Host, reply: Sender<Response>) -> NativeTicket {
        NativeTicket {
            reply: CliTicket::new(reply),
            live: Liveness {
                deadline: Instant::now() + WAIT,
                peer: PeerGone::default(),
            },
            epoch: host.session.epoch(),
            digest: None,
            checked: false,
            maintenance: false,
            reused: None,
            notices: host.notices().at_epoch(),
        }
    }

    fn proof(host: &Host, request: &OwnerRequest) -> OwnerProof {
        host.owner_gate()
            .authorize(
                request.service_action().unwrap(),
                OwnerCheck::passphrase(PASS),
            )
            .unwrap()
    }

    fn settle_work(host: &mut Host) {
        let deadline = Instant::now() + WAIT;
        while !host.cli.native.work.is_empty() {
            poll_work(host);
            assert!(Instant::now() < deadline, "the CLI work did not finish");
            thread::sleep(Duration::from_millis(5));
        }
    }

    fn take_work_result(host: &mut Host) -> WorkResult {
        let deadline = Instant::now() + WAIT;
        loop {
            match host.cli.native.work[0].task.poll() {
                TaskPoll::Done(result) => return result,
                TaskPoll::Waiting => (),
                TaskPoll::Lost => panic!("the CLI worker did not answer"),
            }
            assert!(Instant::now() < deadline, "the CLI work did not finish");
            thread::sleep(Duration::from_millis(5));
        }
    }

    fn save_cli_item(host: &mut Host) -> (Step, CliEffects) {
        let login = proof(host, &OwnerRequest::OpenCliSession);
        let session = host
            .cli
            .new_cli_session(host.session.epoch(), &login)
            .unwrap();
        host.prepare_cli(Request {
            v: OWNER_WIRE_VERSION,
            session: Some(session),
            command: Command::ItemAdd {
                item: ItemInput {
                    name: Some("Saved CLI credential".into()),
                    kind: Some(CredentialKind::ApiKey),
                    secret: Some(SecretText::new("synthetic-cli-key".into())),
                    ..ItemInput::default()
                },
            },
        })
        .unwrap()
        .run()
    }

    #[test]
    fn cli_posts_the_saved_item_notice() {
        let (_dir, mut host) = test_host();
        let (step, effects) = save_cli_item(&mut host);
        let (reply, result) = std::sync::mpsc::channel();
        let ticket = ticket(&host, reply);
        apply_step(&mut host, ticket, step, effects);
        assert!(result.try_recv().unwrap().ok);
        let notices = host.notices().list();
        assert_eq!(notices[0].kind, NoticeKind::Info);
        assert_eq!(
            notices[0].text,
            "Command line: Saved CLI credential is added."
        );
    }

    #[cfg(target_os = "macos")]
    fn restore_host() -> (
        tempfile::TempDir,
        Host,
        crate::host::settings::RestoreInbox,
        std::sync::mpsc::Receiver<Topic>,
    ) {
        let (dir, mut host) = test_host();
        let (send, topics) = std::sync::mpsc::channel();
        host.set_waker(Arc::new(move |topic| {
            let _ = send.send(topic);
        }));
        let inbox = crate::host::settings::RestoreInbox::register(&host);
        (dir, host, inbox, topics)
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn cli_restore_opens_the_restore_sheet_with_the_backup_path() {
        let (dir, mut host, inbox, topics) = restore_host();
        let backup = dir.path().join("synthetic.apassy-backup");
        let (reply, result) = std::sync::mpsc::channel();
        let ticket = ticket(&host, reply);
        apply_step(
            &mut host,
            ticket,
            Step::Restore(backup.clone()),
            CliEffects::default(),
        );
        let response = result.try_recv().unwrap();
        assert!(response.ok);
        assert_eq!(
            response.message,
            "The Restore sheet is open in Apassy. Type the passphrase of the backup there. A restore revokes every agent."
        );
        assert_eq!(inbox.take(), Some(backup));
        let topics: Vec<Topic> = topics.try_iter().collect();
        assert!(topics.contains(&Topic::Tools));
        assert!(topics.contains(&Topic::ShowMain));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn cli_restore_refusal_shows_no_window() {
        let (_dir, mut host, inbox, topics) = restore_host();
        let (reply, result) = std::sync::mpsc::channel();
        let ticket = ticket(&host, reply);
        let relative = PathBuf::from("synthetic.apassy-backup");
        apply_step(
            &mut host,
            ticket,
            Step::Restore(relative),
            CliEffects::default(),
        );
        let response = result.try_recv().unwrap();
        assert!(!response.ok);
        assert_eq!(response.code, "invalid_input");
        assert_eq!(inbox.take(), None);
        assert!(!topics.try_iter().any(|topic| topic == Topic::ShowMain));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn cli_restore_without_the_native_app_is_refused() {
        let (dir, mut host) = test_host();
        let (send, topics) = std::sync::mpsc::channel();
        host.set_waker(Arc::new(move |topic| {
            let _ = send.send(topic);
        }));
        let (reply, result) = std::sync::mpsc::channel();
        let ticket = ticket(&host, reply);
        let backup = dir.path().join("synthetic.apassy-backup");
        apply_step(
            &mut host,
            ticket,
            Step::Restore(backup),
            CliEffects::default(),
        );
        let response = result.try_recv().unwrap();
        assert!(!response.ok);
        assert_eq!(response.code, "unavailable");
        assert!(!topics.try_iter().any(|topic| topic == Topic::ShowMain));
    }

    #[test]
    fn cli_saved_item_reply_survives_a_lock() {
        let (_dir, mut host) = test_host();
        let (step, effects) = save_cli_item(&mut host);
        let (reply, result) = std::sync::mpsc::channel();
        let ticket = ticket(&host, reply);
        // Change the real vault epoch after the save, before the service sees the reply.
        host.lock().unwrap();
        apply_step(&mut host, ticket, step, effects);
        assert!(result.try_recv().unwrap().ok);
        assert!(host.notices().list().is_empty());
        host.session.unlock(PASS).unwrap();
        assert_eq!(
            host.session.search("Saved CLI credential").unwrap().len(),
            1
        );
    }

    #[test]
    fn cli_closed_connection_after_rotation_posts_a_warning_without_the_token() {
        use std::{io::Write, os::unix::net::UnixStream};

        let (dir, mut host) = test_host();
        let (agent, _old) = host.session.register_agent("Build agent").unwrap();
        let login = proof(&host, &OwnerRequest::OpenCliSession);
        let session = host
            .cli
            .new_cli_session(host.session.epoch(), &login)
            .unwrap();
        let path = dir.path().join("owner.sock");
        host.cli.start(&path, &host.waker, true);
        let mut client = UnixStream::connect(&path).unwrap();
        let mut line = Zeroizing::new(
            serde_json::to_vec(&Request {
                v: OWNER_WIRE_VERSION,
                session: Some(session),
                command: Command::AgentRotate {
                    agent: agent.name.clone(),
                },
            })
            .unwrap(),
        );
        line.push(b'\n');
        client.write_all(&line).unwrap();
        let envelope = host
            .cli
            .native
            .inbox
            .as_ref()
            .unwrap()
            .recv_timeout(WAIT)
            .unwrap();
        let mut request_ticket = ticket(&host, envelope.reply);
        request_ticket.live.peer = envelope.request.peer;
        let peer = request_ticket.live.peer.clone();
        let request = OwnerRequest::RotateToken {
            agent_id: agent.id,
            agent_name: agent.name,
        };
        let proof = proof(&host, &request);
        complete_card(&mut host, request_ticket, request, Vec::new(), proof);
        let saved = take_work_result(&mut host);
        assert!(
            matches!(&saved, WorkResult::Checked(result) if result.response.ok && result.token.is_some())
        );
        host.cli.native.work[0].task = Task::ready(saved);
        drop(client);
        let deadline = Instant::now() + WAIT;
        while !peer.is_set() {
            assert!(
                Instant::now() < deadline,
                "the socket did not see the disconnect"
            );
            thread::sleep(Duration::from_millis(5));
        }
        poll_work(&mut host);
        let notices = host.notices().list();
        assert_eq!(notices.len(), 1);
        assert_eq!(notices[0].kind, NoticeKind::Warning);
        assert_eq!(
            notices[0].text,
            "Command line: Apassy replaced the token of Build agent, but the command did not get it. Rotate it again."
        );
        host.cli.stop();
    }

    fn batch_card(count: usize) -> serde_json::Value {
        let (_dir, mut host) = test_host();
        let desk = CardDesk::attach_panel(
            &host,
            Arc::new(OwnerPrompt::new(None::<fn(OwnerPromptEvent<'_>)>)),
        );
        desk.set_epoch(host.session.epoch());
        let (reply, _result) = std::sync::mpsc::channel();
        let ticket = ticket(&host, reply);
        let variables = (0..count)
            .map(|id| VariableBinding {
                item_id: id as u64,
                item_name: if id == 0 {
                    "Credential\n0".into()
                } else {
                    format!("Credential {id}")
                },
                env_name: format!("CREDENTIAL_{id}"),
                field: "password".into(),
            })
            .collect();
        post_card(
            &mut host,
            ticket,
            OwnerRequest::BindVariables { variables },
            Vec::new(),
            None,
        );
        let deadline = Instant::now() + WAIT;
        while !desk.is_busy() {
            poll_card(&mut host);
            assert!(Instant::now() < deadline, "the batch card did not open");
            thread::sleep(Duration::from_millis(5));
        }
        serde_json::to_value(desk.snapshot()).unwrap()["questions"][0].clone()
    }

    #[test]
    fn cli_batch_card_names_credentials_and_variables() {
        let card = batch_card(2);
        let facts = card["facts"].as_array().unwrap();
        assert!(
            facts
                .iter()
                .any(|fact| fact == "Credential\\u{a}0 → CREDENTIAL_0")
        );
        assert!(
            facts
                .iter()
                .any(|fact| fact == "Credential 1 → CREDENTIAL_1")
        );
    }

    #[test]
    fn cli_batch_card_displays_all_200_pairs_and_waits_for_a_click() {
        let card = batch_card(MAX_BIND_VARIABLES);
        assert_eq!(card["source"], "cli");
        assert_eq!(
            card["title"],
            format!("The command line asks to bind {MAX_BIND_VARIABLES} environment variables")
        );
        let facts = card["facts"].as_array().unwrap();
        assert_eq!(facts.len(), MAX_BIND_VARIABLES + 2);
        for id in 0..MAX_BIND_VARIABLES {
            let name = if id == 0 {
                "Credential\\u{a}0".into()
            } else {
                format!("Credential {id}")
            };
            let expected = format!("{name} → CREDENTIAL_{id}");
            assert!(
                facts
                    .iter()
                    .any(|fact| fact.as_str() == Some(expected.as_str()))
            );
        }
        assert_eq!(card["auto_start"], false);
    }

    fn code_request(host: &Host) -> OwnerRequest {
        use crate::vault::{Field, ItemDraft, SecretValue};

        let field = detail_field_name("OTP");
        let slot = host.session.shared_vault();
        let id = slot
            .lock()
            .unwrap()
            .as_mut()
            .unwrap()
            .add(ItemDraft {
                title: "Synthetic code credential".into(),
                kind: CredentialKind::Login,
                notes: String::new(),
                tags: Vec::new(),
                fields: vec![
                    Field {
                        name: "username".into(),
                        value: SecretValue::new("test@example.invalid".into()),
                        secret: false,
                    },
                    Field {
                        name: "password".into(),
                        value: SecretValue::new("synthetic-login-password".into()),
                        secret: true,
                    },
                    Field {
                        name: field.clone(),
                        value: SecretValue::new("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into()),
                        secret: true,
                    },
                ],
            })
            .unwrap()
            .id;
        OwnerRequest::CliCode {
            item_id: id,
            field,
            copy: true,
        }
    }

    #[test]
    fn cli_copy_cannot_write_after_the_vault_locks() {
        let (_dir, mut host) = test_host();
        let board = MemoryBoard::default();
        let (entered, wait) = std::sync::mpsc::channel();
        let (release, proceed) = std::sync::mpsc::channel();
        {
            let mut clipboard = host.cli.native.clipboard.lock().unwrap();
            clipboard.code = CodeClipboard::with_board(Box::new(board.clone()));
            clipboard.before_copy = Some(Box::new(move || {
                entered.send(()).unwrap();
                proceed.recv_timeout(WAIT).unwrap();
            }));
        }
        let (reply, result) = std::sync::mpsc::channel();
        let ticket = ticket(&host, reply);
        let request = code_request(&host);
        let proof = proof(&host, &request);
        complete_card(&mut host, ticket, request, Vec::new(), proof);
        wait.recv_timeout(WAIT).unwrap();
        host.lock().unwrap();
        release.send(()).unwrap();
        settle_work(&mut host);
        assert_eq!(result.try_recv().unwrap().code, "vault_locked");
        assert_eq!(board.with(|board| board.writes), 0);
    }

    struct PausedPasteboard {
        board: MemoryBoard,
        written: Sender<()>,
        stop: PeerGone,
    }

    impl Pasteboard for PausedPasteboard {
        fn write_concealed(&mut self, text: &str) -> Result<WriteIdentity, PasteboardError> {
            let identity = self.board.write_concealed(text)?;
            self.written.send(()).unwrap();
            let deadline = Instant::now() + WAIT;
            while !self.stop.is_set() {
                assert!(
                    Instant::now() < deadline,
                    "shutdown did not cancel the copy"
                );
                thread::sleep(Duration::from_millis(5));
            }
            Ok(identity)
        }

        fn clear_if_unchanged(&mut self, identity: &WriteIdentity) -> Result<(), PasteboardError> {
            self.board.clear_if_unchanged(identity)
        }
    }

    #[test]
    fn cli_quit_waits_for_a_copy_in_progress_to_clear() {
        let (_dir, mut host) = test_host();
        let board = MemoryBoard::default();
        let (written, wait) = std::sync::mpsc::channel();
        let (reply, result) = std::sync::mpsc::channel();
        let mut ticket = ticket(&host, reply);
        ticket.checked = true;
        host.cli.native.checking = true;
        host.cli.native.clipboard.lock().unwrap().code =
            CodeClipboard::with_board(Box::new(PausedPasteboard {
                board: board.clone(),
                written,
                stop: ticket.live.peer.clone(),
            }));
        let request = code_request(&host);
        let proof = proof(&host, &request);
        complete_card(&mut host, ticket, request, Vec::new(), proof);
        wait.recv_timeout(WAIT).unwrap();
        host.cli.stop();
        let reply = result.try_recv().unwrap();
        assert_eq!(reply.code, "stopped");
        assert!(reply.message.contains("result is unknown"));
        assert_eq!(board.with(|board| (board.writes, board.clears)), (1, 1));
        assert!(board.with(|board| board.text.is_none()));
    }

    fn tick_until(host: &mut Host, ready: impl Fn() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            service_tick(host);
            if ready() {
                return;
            }
            assert!(Instant::now() < deadline, "the CLI request did not advance");
            thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn cli_socket_reuses_only_an_open_owner_window() {
        let dir = tempfile::Builder::new()
            .permissions(Permissions::from_mode(0o700))
            .tempdir_in("/tmp")
            .unwrap();
        let mut host = Host::idle();
        let passphrase = "synthetic CLI owner window passphrase";
        host.session
            .create_file(&dir.path().join("v.apassy"), passphrase)
            .unwrap();
        host.session.unlock(passphrase).unwrap();
        let epoch = host.session.epoch();
        let desk = CardDesk::attach_panel(
            &host,
            Arc::new(OwnerPrompt::new(None::<fn(OwnerPromptEvent<'_>)>)),
        );
        desk.set_epoch(epoch);
        let window = host.session.owner_window.clone();
        window.configure(OwnerFrequency::UntilLock);
        let main_thread = thread::current().id();
        window.set_probe(LifecycleProbe(Arc::new(move || {
            assert_ne!(thread::current().id(), main_thread);
            true
        })));
        window.observe(true);
        let gate = host.owner_gate();
        let proof = thread::spawn(move || {
            gate.authorize(
                OwnerAction::OpenCliSession,
                OwnerCheck::passphrase(passphrase),
            )
        })
        .join()
        .unwrap()
        .unwrap();
        let session = Arc::new(host.cli.new_cli_session(epoch, &proof).unwrap());

        let socket = dir.path().join("owner.sock");
        host.cli.start(&socket, &host.waker, true);
        let send = |session: Option<Arc<SecretText>>, command| {
            let socket = socket.clone();
            thread::spawn(move || {
                crate::owner::client::send(&socket, session.as_deref(), command).unwrap()
            })
        };
        let visible_card = |host: &mut Host| {
            tick_until(host, || desk.is_busy());
            let snapshot = serde_json::to_value(desk.snapshot()).unwrap();
            snapshot["questions"][0].clone()
        };
        let a = send(
            Some(session.clone()),
            Command::AgentAdd {
                name: "With a window".into(),
            },
        );
        tick_until(&mut host, || a.is_finished());
        assert!(matches!(a.join().unwrap().data, Data::Token { .. }));
        assert!(!desk.is_busy());

        let login = send(None, Command::Login);
        let shown = visible_card(&mut host);
        assert_eq!(
            shown["title"],
            "The command line asks to start a command-line session"
        );
        let id = shown["id"].as_u64().unwrap();
        desk.answer(host.owner_gate(), id, CardAnswer::Deny)
            .unwrap();
        tick_until(&mut host, || login.is_finished());
        assert_eq!(login.join().unwrap().code, "cancelled");

        window.invalidate();
        let b = send(
            Some(session),
            Command::AgentAdd {
                name: "Without a window".into(),
            },
        );
        let shown = visible_card(&mut host);
        assert!(!b.is_finished());
        assert_eq!(shown["source"], "cli");
        let id = shown["id"].as_u64().unwrap();
        desk.answer(host.owner_gate(), id, CardAnswer::Deny)
            .unwrap();
        tick_until(&mut host, || b.is_finished());
        assert_eq!(b.join().unwrap().code, "cancelled");
        host.cli.stop();
    }
}
