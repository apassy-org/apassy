//! Folder changes, public link steps, and the people of a shared vault for the native owner shell.
//!
//! A public link is a copy from the time it was made. A person of a shared vault has synced
//! access to the whole vault (contract connect-account-v1, section 16). Connect has no synced
//! access to one folder or one credential yet (ADR 0047, release B).

use std::collections::{BTreeMap, BTreeSet};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use zeroize::Zeroizing;

use crate::broker::SharedVault;
use crate::broker::approvals::{OwnerAction, OwnerGate, OwnerProof};
use crate::clipboard::CodeClipboard;
use crate::connect::ConnectError;
use crate::connect::account::{AccountState, ConnectAccount};
use crate::connect::link::{
    LinkCreated, LinkError, LinkKept, LinkList, LinkOptions, LinkTarget, LinkView, PendingLink,
    link_text,
};
use crate::connect::session::{AccountSession, SessionState};
use crate::connect::{PeerPin, ShareNames, ShareStatus};
use crate::native::AuthCancel;
use crate::owner::model::{ModelError, ModelResult};
use crate::vault::{
    Folder, FolderChange, ItemFolderMove, LinkRoot, MAX_FOLDER_DEPTH, MAX_FOLDER_NAME_BYTES,
    PublicLink, Vault, VaultError, VaultErrorKind, VaultResult,
};

use super::owner_prompt::{OwnerPrompt, PromptContext, authorize_prompted};
use super::{Host, Topic, Waker};

type Epoch = [u8; 32];
type CreateResult = Result<LinkKept, (LinkError, Option<Box<PendingLink>>)>;
const NO_LINKS_AGAIN: Duration = Duration::from_secs(600);
/// How often an open share code asks Connect for its answer.
const ANSWER_POLL: Duration = Duration::from_secs(5);
/// How soon a waiting people step sees a cancel or the answer of the owner.
const STEP_TICK: Duration = Duration::from_millis(100);

#[derive(Serialize)]
pub struct Folders {
    folders: Vec<FolderRow>,
    max_depth: usize,
    max_name_bytes: usize,
}

#[derive(Serialize)]
struct FolderRow {
    uuid: String,
    parent: Option<String>,
    name: String,
    position: i64,
    count: usize,
    link: bool,
}

#[derive(Serialize)]
pub struct ItemFolder {
    uuid: String,
    path: Vec<String>,
}

#[derive(Serialize)]
pub struct FolderChanges {
    changed: usize,
    undo: Option<u64>,
}

#[derive(Serialize)]
pub struct Links {
    account: &'static str,
    connect: Option<ConnectLinks>,
    links: Vec<LinkRow>,
    unknown: Vec<UnknownLink>,
}

#[derive(Serialize)]
struct UnknownLink {
    link_id: String,
    created_at: u64,
    expires_at: u64,
    one_time: bool,
    access: &'static str,
    addresses: u64,
    state: &'static str,
    opens: u64,
    last_opened_at: Option<u64>,
}

impl From<&LinkView> for UnknownLink {
    fn from(view: &LinkView) -> Self {
        Self {
            link_id: view.link_id.clone(),
            created_at: view.created_at,
            expires_at: view.expires_at,
            one_time: view.one_time,
            access: if view.access == "emails" {
                "emails"
            } else {
                "anyone"
            },
            addresses: view.addresses,
            state: if view.state == "opened" {
                "opened"
            } else {
                "live"
            },
            opens: view.opens,
            last_opened_at: view.last_opened_at,
        }
    }
}

#[derive(Serialize)]
struct ConnectLinks {
    live: u64,
    limit: Option<u64>,
    mail: bool,
    no_links: bool,
    asked_at: u64,
}

#[derive(Serialize)]
struct LinkRow {
    uuid: String,
    root: Root,
    name: String,
    created_at: u64,
    expires_at: u64,
    one_time: bool,
    access: &'static str,
    addresses: Vec<String>,
    mine: bool,
    state: &'static str,
    opens: u64,
    last_opened_at: Option<u64>,
}

#[derive(Serialize)]
struct Root {
    kind: &'static str,
    uuid: String,
}

#[derive(Serialize)]
pub struct LinkAttempt {
    attempt: u64,
    action: &'static str,
    state: &'static str,
    outcome: Option<&'static str>,
    link: Option<String>,
    retry: bool,
    code: Option<&'static str>,
    message: Option<String>,
}

/// The people with synced access to the open vault.
#[derive(Serialize)]
pub struct People {
    /// As in [`Links`].
    account: &'static str,
    /// `none`: the vault has no store of this account. `own`: this account shares it.
    /// `joined`: another account shares it with this one.
    scope: &'static str,
    /// When this device last read the lists of the people. `None`: only the account file.
    checked_at: Option<u64>,
    refreshing: bool,
    /// Why the last read failed.
    error: Option<String>,
    people: Vec<PersonRow>,
    /// The people of the family or team that this vault is not shared with. `None` before
    /// the first read, and for a vault of another account.
    invite: Option<Vec<Invitee>>,
    /// The vaults that other accounts offer to this one.
    offers: Vec<VaultOffer>,
    step: Option<PeopleStep>,
}

#[derive(Debug, Serialize)]
struct PersonRow {
    account_id: String,
    /// The name that the person's signed device list gives; empty before it verified here.
    name: String,
    /// The name at Connect: a hint, not verified.
    hint: String,
    you: bool,
    /// `owner` or `member`.
    role: &'static str,
    /// `joined`, `not_joined`, `not_accepted`, `reset`, or `unknown`.
    state: &'static str,
    can_stop: bool,
}

#[derive(Debug, Serialize)]
struct Invitee {
    account_id: String,
    name: String,
    /// The people compared the words before: an invitation needs no code.
    known: bool,
}

#[derive(Debug, Serialize)]
struct VaultOffer {
    team_id: String,
    owner: String,
    owner_name: String,
    vault_name: Option<String>,
}

/// One step with a person. It never holds the code: [`SharingDesk::people_copy_code`]
/// copies that.
#[derive(Serialize)]
pub struct PeopleStep {
    attempt: u64,
    /// `share`, `stop`, `accept`, or `join`.
    action: &'static str,
    person: String,
    /// `working`, `code`, `words`, `checking`, `sending`, `done`, or `failed`.
    state: &'static str,
    expires_at: Option<u64>,
    words: Option<Vec<String>>,
    device: Option<String>,
    code: Option<&'static str>,
    message: Option<String>,
}

pub enum RevokeLink {
    Vault(String),
    Connect(String),
}

struct Attempt {
    number: u64,
    epoch: Epoch,
    account: AccountKey,
    action: &'static str,
    cancel: AuthCancel,
    phase: Phase,
}

enum Phase {
    Checking,
    Sending,
    Done(Option<String>),
    Failed(ModelError, Option<Retry>),
}

enum Retry {
    Create(Box<PendingLink>),
    Revoke(RevokeLink),
}

#[derive(Clone, PartialEq, Eq)]
struct AccountKey {
    id: String,
    origin: String,
}

impl From<&AccountState> for AccountKey {
    fn from(state: &AccountState) -> Self {
        Self {
            id: state.account_id.clone(),
            origin: state.origin.clone(),
        }
    }
}

struct LinkCache {
    epoch: Epoch,
    account: AccountKey,
    result: Cached,
}

enum Cached {
    List(LinkList),
    NoLinks { at: Instant, asked_at: u64 },
}

struct PeopleCache {
    epoch: Epoch,
    account: AccountKey,
    status: Box<ShareStatus>,
    asked_at: u64,
}

struct PersonStep {
    number: u64,
    epoch: Epoch,
    action: &'static str,
    person: String,
    cancel: AuthCancel,
    /// Whether the words match, once the owner says so.
    answer: Option<bool>,
    phase: StepPhase,
}

enum StepPhase {
    Working,
    Code {
        code: Zeroizing<String>,
        expires_at: u64,
    },
    Words {
        words: String,
        person: String,
        device: String,
        expires_at: u64,
    },
    Checking,
    Sending,
    Done,
    Failed(ModelError),
}

/// The stores that the vaults of this computer sync with the account.
#[derive(Default)]
struct LocalStores {
    names: BTreeMap<String, String>,
    /// Those that sync with the key of this device.
    own: Vec<String>,
}

impl LocalStores {
    fn teams(&self) -> Vec<String> {
        self.names.keys().cloned().collect()
    }
}

#[derive(Default)]
struct DeskState {
    next: u64,
    epoch: Option<Epoch>,
    undo: BTreeMap<u64, Vec<ItemFolderMove>>,
    cache: Option<LinkCache>,
    current: Option<Attempt>,
    refreshing: bool,
    attempting: bool,
    people: Option<PeopleCache>,
    people_error: Option<String>,
    reading_people: bool,
    person_step: Option<PersonStep>,
    stepping: bool,
    cache_revision: u64,
    workers: Vec<JoinHandle<()>>,
    stopped: bool,
}

pub struct SharingDesk {
    prompt: Arc<OwnerPrompt>,
    state: Arc<Mutex<DeskState>>,
    clipboard: Mutex<CodeClipboard>,
    wake: Waker,
}

impl Host {
    pub fn folder_create(&mut self, parent: Option<&str>, name: &str) -> ModelResult<Folder> {
        self.change_folder(|vault| vault.create_folder(parent, name))
    }

    pub fn folder_rename(&mut self, uuid: &str, name: &str) -> ModelResult<()> {
        self.change_folder(|vault| vault.rename_folder(uuid, name))
    }

    pub fn folder_move(&mut self, uuid: &str, parent: Option<&str>) -> ModelResult<()> {
        self.change_folder(|vault| vault.move_folder(uuid, parent))
    }

    pub fn folder_delete(&mut self, uuid: &str) -> ModelResult<usize> {
        self.change_folder(|vault| vault.delete_folder(uuid))
    }

    pub fn item_folders(&self, id: u64) -> ModelResult<Vec<ItemFolder>> {
        self.sharing_vault(|vault| {
            let folders = vault.item_folders(id)?;
            folders
                .into_iter()
                .map(|uuid| {
                    let path = vault.folder_path(Some(&uuid))?;
                    Ok(ItemFolder { uuid, path })
                })
                .collect()
        })
    }

    pub fn folder_members(&self, uuid: &str) -> BTreeSet<u64> {
        self.sharing_vault(|vault| vault.items_in_folder(Some(uuid), true))
            .unwrap_or_default()
            .into_iter()
            .collect()
    }

    fn sharing_vault<T>(&self, work: impl FnOnce(&mut Vault) -> VaultResult<T>) -> ModelResult<T> {
        epoch(self)?;
        self.session
            .with_vault(work)
            .ok_or_else(locked)?
            .map_err(vault_error)
    }

    fn change_folder<T>(
        &mut self,
        work: impl FnOnce(&mut Vault) -> VaultResult<T>,
    ) -> ModelResult<T> {
        let result = self.sharing_vault(work)?;
        (self.waker)(Topic::Items);
        Ok(result)
    }
}

impl SharingDesk {
    pub fn new(host: &Host, prompt: Arc<OwnerPrompt>) -> Self {
        Self {
            prompt,
            state: Arc::new(Mutex::new(DeskState::default())),
            clipboard: Mutex::new(CodeClipboard::default()),
            wake: Arc::clone(&host.waker),
        }
    }

    pub fn tick(&self, host: &Host) {
        let epoch = host.session.epoch();
        guard(&self.clipboard).tick(Instant::now(), epoch);
        let mut state = guard(&self.state);
        state.follow(epoch);
        if state.refreshing || state.attempting || state.stopped {
            return;
        }
        let Some(LinkCache {
            epoch,
            account,
            result: Cached::NoLinks { at, .. },
        }) = &state.cache
        else {
            return;
        };
        let connect = host.connect_session();
        if at.elapsed() >= NO_LINKS_AGAIN
            && connect.is_open()
            && connect
                .account_state()
                .as_ref()
                .map(AccountKey::from)
                .as_ref()
                == Some(account)
        {
            let (epoch, account) = (*epoch, account.clone());
            let _ = self.start_refresh(&mut state, connect, epoch, account);
        }
    }

    pub fn shutdown(&self) {
        let workers = {
            let mut state = guard(&self.state);
            state.stopped = true;
            if let Some(attempt) = &state.current {
                attempt.cancel.cancel();
            }
            state.follow(None);
            std::mem::take(&mut state.workers)
        };
        for worker in workers {
            let _ = worker.join();
        }
        guard(&self.clipboard).end_session();
    }

    pub fn folders(&self, host: &Host) -> ModelResult<Folders> {
        let epoch = epoch(host)?;
        let account = host
            .connect_session()
            .account_state()
            .as_ref()
            .map(AccountKey::from);
        let state = guard(&self.state);
        let list = state.list(epoch, account.as_ref());
        let folders = host.sharing_vault(|vault| {
            let folders = vault.folders()?;
            let parents: BTreeMap<_, _> = folders
                .iter()
                .map(|folder| (folder.uuid.as_str(), folder.parent.as_deref()))
                .collect();
            let index = vault.folder_index()?;
            let mut counts = BTreeMap::new();
            for placements in index.credentials().values() {
                let mut ancestors = BTreeSet::new();
                for placement in placements {
                    let mut current = Some(placement.as_str());
                    while let Some(uuid) = current {
                        if !ancestors.insert(uuid) {
                            break;
                        }
                        current = parents.get(uuid).copied().flatten();
                    }
                }
                for uuid in ancestors {
                    *counts.entry(uuid.to_owned()).or_default() += 1;
                }
            }
            let now = now();
            let linked: BTreeSet<_> = vault
                .public_links()?
                .into_iter()
                .filter_map(|row| {
                    let mine = made_by(&row, account.as_ref());
                    (link_status(&row, list, mine, now).0 == "live").then_some(row.root)
                })
                .collect();
            Ok(folders
                .into_iter()
                .map(|folder| FolderRow {
                    count: counts.remove(&folder.uuid).unwrap_or_default(),
                    link: linked.contains(&LinkRoot::Folder(folder.uuid.clone())),
                    uuid: folder.uuid,
                    parent: folder.parent,
                    name: folder.name,
                    position: folder.position,
                })
                .collect())
        })?;
        Ok(Folders {
            folders,
            max_depth: MAX_FOLDER_DEPTH,
            max_name_bytes: MAX_FOLDER_NAME_BYTES,
        })
    }

    pub fn folder_items_change(
        &self,
        host: &mut Host,
        changes: &[(u64, FolderChange)],
    ) -> ModelResult<FolderChanges> {
        let epoch = epoch(host)?;
        let moves = host.sharing_vault(|vault| vault.change_items_folders(changes))?;
        let changed = moves.len();
        let undo = if changed == 0 {
            None
        } else {
            let mut state = guard(&self.state);
            state.follow(Some(epoch));
            let id = state.next_id();
            state.undo.insert(id, moves);
            Some(id)
        };
        if undo.is_some() {
            (self.wake)(Topic::Items);
        }
        Ok(FolderChanges { changed, undo })
    }

    pub fn folder_undo(&self, host: &mut Host, undo: u64) -> ModelResult<()> {
        let mut state = guard(&self.state);
        state.follow(host.session.epoch());
        let moves = state.undo.get(&undo).ok_or_else(not_found)?;
        host.sharing_vault(|vault| vault.undo_item_folder_moves(moves))?;
        state.undo.remove(&undo);
        drop(state);
        (self.wake)(Topic::Items);
        Ok(())
    }

    pub fn links(&self, host: &Host, target: Option<LinkTarget>) -> ModelResult<Links> {
        let epoch = epoch(host)?;
        let connect = host.connect_session();
        let account = connect.account_state().as_ref().map(AccountKey::from);
        let state = guard(&self.state);
        let cached = state.cached(epoch, account.as_ref());
        let list = state.list(epoch, account.as_ref());
        let (links, unknown) = host.sharing_vault(|vault| {
            let rows = match &target {
                None => vault.public_links()?,
                Some(LinkTarget::Folder(uuid)) => {
                    vault.public_links_of(&LinkRoot::Folder(uuid.clone()))?
                }
                Some(LinkTarget::Item(id)) => match vault.item_uuid(*id)? {
                    Some(uuid) => vault.public_links_of(&LinkRoot::Item(uuid))?,
                    None => Vec::new(),
                },
            };
            let unknown = if target.is_none() {
                list.into_iter()
                    .flat_map(|list| &list.links)
                    .filter(|view| !rows.iter().any(|row| row.link_id == view.link_id))
                    .map(UnknownLink::from)
                    .collect()
            } else {
                Vec::new()
            };
            let now = now();
            let links = rows
                .into_iter()
                .map(|row| {
                    let mine = made_by(&row, account.as_ref());
                    let (state, view) = link_status(&row, list, mine, now);
                    LinkRow {
                        uuid: row.uuid,
                        root: Root {
                            kind: row.root.kind(),
                            uuid: row.root.uuid().to_owned(),
                        },
                        name: row.name,
                        created_at: row.created_at,
                        expires_at: row.expires_at,
                        one_time: row.one_time,
                        access: if row.addresses.is_empty() {
                            "anyone"
                        } else {
                            "emails"
                        },
                        addresses: row.addresses,
                        mine,
                        state,
                        opens: view.map_or(0, |view| view.opens),
                        last_opened_at: view.and_then(|view| view.last_opened_at),
                    }
                })
                .collect();
            Ok((links, unknown))
        })?;
        let connect_state = account_label(&connect, account.is_some());
        let summary = cached.map(|cached| match cached {
            Cached::List(list) => ConnectLinks {
                live: list.live,
                limit: list.limit,
                mail: list.mail,
                no_links: false,
                asked_at: list.asked_at,
            },
            Cached::NoLinks { asked_at, .. } => ConnectLinks {
                live: 0,
                limit: None,
                mail: false,
                no_links: true,
                asked_at: *asked_at,
            },
        });
        Ok(Links {
            account: connect_state,
            connect: summary,
            links,
            unknown,
        })
    }

    pub fn refresh(&self, host: &Host) -> ModelResult<()> {
        let epoch = epoch(host)?;
        let connect = host.connect_session();
        let mut state = guard(&self.state);
        state.ready(Some(epoch))?;
        if state.refreshing {
            return Err(busy());
        }
        let account = open_account(&connect)?;
        if let Some(Cached::NoLinks { at, .. }) = state.cached(epoch, Some(&account))
            && at.elapsed() < NO_LINKS_AGAIN
        {
            return Ok(());
        }
        self.start_refresh(&mut state, connect, epoch, account)
    }

    fn start_refresh(
        &self,
        state: &mut DeskState,
        connect: Arc<AccountSession>,
        epoch: Epoch,
        account: AccountKey,
    ) -> ModelResult<()> {
        let expected = account.clone();
        let cache_revision = state.cache_revision;
        self.spawn(state, WorkKind::Refresh, move || WorkResult::Refresh {
            epoch,
            account,
            cache_revision,
            result: with_account(&connect, &expected, LinkError::from, |account| {
                account.public_links()
            }),
        })
    }

    pub fn create(
        &self,
        host: &Host,
        target: LinkTarget,
        options: LinkOptions,
    ) -> ModelResult<LinkAttempt> {
        let epoch = epoch(host)?;
        let mut state = guard(&self.state);
        state.ready(Some(epoch))?;
        let connect = host.connect_session();
        let account = open_account(&connect)?;
        match state.cached(epoch, Some(&account)) {
            Some(Cached::NoLinks { .. }) => return Err(link_error(LinkError::NoLinks)),
            Some(Cached::List(list)) if list.at_limit() => {
                return Err(link_error(LinkError::LinkLimit));
            }
            Some(Cached::List(list)) if options.emails.is_some() && !list.mail => {
                return Err(link_error(LinkError::MailUnavailable));
            }
            _ => {}
        }
        let pending = host
            .session
            .with_vault(|vault| {
                PendingLink::prepare(
                    vault,
                    &target,
                    &account.origin,
                    &account.id,
                    &options,
                    now(),
                )
            })
            .ok_or_else(locked)?
            .map_err(link_error)?;
        if self.prompt.busy() {
            return Err(busy());
        }
        let gate = host.owner_gate();
        let vault = host.session.shared_vault();
        let prompt = Arc::clone(&self.prompt);
        let attempt = state.new_attempt(epoch, account.clone(), "create", Phase::Checking);
        let number = attempt.number;
        let cancel = attempt.cancel.clone();
        let shared = Arc::clone(&self.state);
        let wake = Arc::clone(&self.wake);
        self.start_attempt(&mut state, attempt, move || {
            let item = match target {
                LinkTarget::Item(id) => Some(id),
                LinkTarget::Folder(_) => None,
            };
            let visible = cancel.clone();
            let context = Arc::new(PromptContext {
                attempt: number,
                subject: "sharing",
                question: None,
                item,
                deadline: prompt.deadline(),
                still_shown: Box::new(move || !visible.is_cancelled()),
            });
            let proof = match authorize_prompted(
                &prompt,
                &gate,
                &pending.action(),
                context,
                false,
                &cancel,
                || Ok(()),
            ) {
                Ok(proof) => proof,
                Err(error) => return Step::Failed(owner_error(error), None),
            };
            {
                let mut state = guard(&shared);
                if cancel.is_cancelled() || state.epoch != Some(epoch) {
                    return Step::Failed(cancelled(), None);
                }
                if let Some(attempt) = &mut state.current {
                    attempt.phase = Phase::Sending;
                }
            }
            wake(Topic::Items);
            send_link(&connect, &account, &vault, epoch, move |account| {
                account.create_public_link(pending, proof, &epoch)
            })
        })
    }

    pub fn revoke(&self, host: &Host, target: RevokeLink) -> ModelResult<LinkAttempt> {
        let epoch = epoch(host)?;
        let mut state = guard(&self.state);
        state.ready(Some(epoch))?;
        let connect = host.connect_session();
        let account = open_account(&connect)?;
        let work = revoke_work(host, connect, account.clone(), epoch, target)?;
        let attempt = state.new_attempt(epoch, account, "revoke", Phase::Sending);
        self.start_attempt(&mut state, attempt, work)
    }

    pub fn retry(&self, host: &Host, number: u64) -> ModelResult<LinkAttempt> {
        let epoch = epoch(host)?;
        let mut state = guard(&self.state);
        state.ready(Some(epoch))?;
        let (connect, account) = (
            host.connect_session(),
            state
                .current
                .as_ref()
                .filter(|attempt| attempt.number == number && attempt.epoch == epoch)
                .map(|attempt| attempt.account.clone())
                .ok_or_else(not_found)?,
        );
        if account != open_account(&connect)? {
            return Err(not_found());
        }
        let attempt = state.current.as_mut().expect("checked above");
        let Phase::Failed(_, retry) = &mut attempt.phase else {
            return Err(not_found());
        };
        let retry = retry.take().ok_or_else(not_found)?;
        let action = attempt.action;
        let work: Box<dyn FnOnce() -> Step + Send> = match retry {
            Retry::Create(pending) => {
                let vault = host.session.shared_vault();
                let expected = account.clone();
                Box::new(move || {
                    send_link(&connect, &expected, &vault, epoch, |account| {
                        account.send_public_link(*pending)
                    })
                })
            }
            Retry::Revoke(target) => {
                Box::new(revoke_work(host, connect, account.clone(), epoch, target)?)
            }
        };
        let mut attempt = state.new_attempt(epoch, account, action, Phase::Sending);
        attempt.number = number;
        self.start_attempt(&mut state, attempt, work)
    }

    pub fn cancel(&self, host: &Host, number: u64) -> ModelResult<()> {
        let mut state = guard(&self.state);
        state.follow(host.session.epoch());
        let attempt = state
            .current
            .as_mut()
            .filter(|attempt| attempt.number == number)
            .ok_or_else(not_found)?;
        match &attempt.phase {
            Phase::Sending => return Err(busy()),
            Phase::Checking | Phase::Failed(_, Some(_)) => {
                attempt.cancel.cancel();
                attempt.phase = Phase::Failed(cancelled(), None);
            }
            _ => return Ok(()),
        }
        drop(state);
        (self.wake)(Topic::Items);
        Ok(())
    }

    pub fn attempt(&self, host: &Host, number: u64) -> ModelResult<LinkAttempt> {
        let mut state = guard(&self.state);
        state.follow(host.session.epoch());
        let attempt = state
            .current
            .as_ref()
            .filter(|attempt| attempt.number == number)
            .ok_or_else(not_found)?;
        Ok(attempt.view(host.session.epoch() == Some(attempt.epoch)))
    }

    pub fn copy(&self, host: &Host, uuid: &str) -> ModelResult<u64> {
        let epoch = epoch(host)?;
        let account = host
            .connect_session()
            .account_state()
            .as_ref()
            .map(AccountKey::from);
        let row = host
            .sharing_vault(|vault| vault.public_link(uuid))?
            .ok_or_else(not_found)?;
        let state = guard(&self.state);
        let list = state.list(epoch, account.as_ref());
        if link_status(&row, list, made_by(&row, account.as_ref()), now()).0 != "live" {
            return Err(not_found());
        }
        let key = row.key().ok_or_else(not_found)?;
        let link = link_text(&row.origin, key);
        drop(state);
        guard(&self.clipboard)
            .copy_link(link, epoch, Instant::now())
            .map(|duration| duration.as_secs())
            .map_err(|_| error("clipboard_unavailable", "Apassy could not copy the link."))
    }

    fn start_attempt(
        &self,
        state: &mut DeskState,
        attempt: Attempt,
        work: impl FnOnce() -> Step + Send + 'static,
    ) -> ModelResult<LinkAttempt> {
        let view = attempt.view(true);
        state.current = Some(attempt);
        self.spawn(
            state,
            WorkKind::Attempt,
            move || WorkResult::Attempt(work()),
        )?;
        Ok(view)
    }

    fn spawn(
        &self,
        state: &mut DeskState,
        kind: WorkKind,
        work: impl FnOnce() -> WorkResult + Send + 'static,
    ) -> ModelResult<()> {
        let shared = Arc::clone(&self.state);
        let wake = Arc::clone(&self.wake);
        state.workers.retain(|worker| !worker.is_finished());
        let worker = thread::Builder::new()
            .name("apassy-sharing".into())
            .spawn(move || {
                let topic = kind.topic();
                let result = catch_unwind(AssertUnwindSafe(work));
                let mut state = guard(&shared);
                *kind.running_flag(&mut state) = false;
                match result {
                    Ok(result) => state.complete(result),
                    Err(_) => kind.fail_attempt(&mut state),
                }
                drop(state);
                wake(topic);
            })
            .map_err(|_| {
                kind.fail_attempt(state);
                internal()
            })?;
        *kind.running_flag(state) = true;
        state.workers.push(worker);
        Ok(())
    }
}

/// The people of a shared vault.
impl SharingDesk {
    pub fn people(&self, host: &Host) -> ModelResult<People> {
        let epoch = epoch(host)?;
        let connect = host.connect_session();
        let file = connect.account_state();
        let mut state = guard(&self.state);
        state.follow(Some(epoch));
        let mut view = People {
            account: account_label(&connect, file.is_some()),
            scope: "none",
            checked_at: None,
            refreshing: state.reading_people,
            error: state.people_error.clone(),
            people: Vec::new(),
            invite: None,
            offers: Vec::new(),
            step: state
                .person_step
                .as_ref()
                .filter(|step| step.epoch == epoch)
                .map(PersonStep::view),
        };
        let Some(file) = file else {
            return Ok(view);
        };
        let account = AccountKey::from(&file);
        let cache = state
            .people
            .as_ref()
            .filter(|cache| cache.epoch == epoch && cache.account == account);
        let status = cache.map(|cache| &*cache.status);
        view.checked_at = cache.map(|cache| cache.asked_at);
        view.offers = status.map(vault_offers).unwrap_or_default();
        if let Some(team) = current_team(host, &file) {
            view.scope = if joined_from(&file, &team).is_some() {
                "joined"
            } else {
                "own"
            };
            view.people = person_rows(&file, &team, status);
            if view.scope == "own" {
                view.invite = status.and_then(|status| invitees(&file, &view.people, status));
            }
        }
        Ok(view)
    }

    /// Read the lists of the people again. A read that runs already is enough.
    pub fn people_refresh(&self, host: &Host) -> ModelResult<()> {
        let epoch = epoch(host)?;
        let connect = host.connect_session();
        let file = open_file(&connect)?;
        let mut state = guard(&self.state);
        state.follow(Some(epoch));
        if state.stopped {
            return Err(busy());
        }
        if state.reading_people || state.stepping {
            return Ok(());
        }
        let account = AccountKey::from(&file);
        let expected = account.clone();
        let local = local_stores(host, &file);
        let vault = host.session.shared_vault();
        self.spawn(&mut state, WorkKind::People, move || WorkResult::People {
            epoch,
            account,
            result: with_account(
                &connect,
                &expected,
                |error| error,
                |account| {
                    if !is_current(&vault, &epoch) {
                        return Err(ConnectError::Cancelled);
                    }
                    account
                        .refresh_shares_with(&local.teams(), &local.own)
                        .map(Box::new)
                },
            ),
        })
    }

    /// Share the open vault with a member of the family or team. The first time, the other
    /// person enters a code and both compare six words.
    pub fn people_share(&self, host: &Host, peer: &str) -> ModelResult<PeopleStep> {
        let file = open_file(&host.connect_session())?;
        let team = own_team(host, &file)?;
        let peer = peer.to_owned();
        self.start_step(host, file, "share", Some(peer.clone()), move |work| {
            work.share(&team, &peer)
        })
    }

    /// End the access of one person to the open vault.
    pub fn people_stop(&self, host: &Host, peer: &str) -> ModelResult<PeopleStep> {
        let file = open_file(&host.connect_session())?;
        let team = own_team(host, &file)?;
        let shared = file
            .stores
            .iter()
            .any(|store| store.team_id == team && store.members.iter().any(|held| held == peer));
        if !shared {
            return Err(person_gone());
        }
        let peer = peer.to_owned();
        self.start_step(host, file, "stop", Some(peer.clone()), move |work| {
            work.stop(&team, &peer)
        })
    }

    /// Answer a share code of another account. Its vaults show as offers afterwards.
    pub fn people_accept(&self, host: &Host, code: Zeroizing<String>) -> ModelResult<PeopleStep> {
        let file = open_file(&host.connect_session())?;
        self.start_step(host, file, "accept", None, move |work| work.accept(&code))
    }

    /// Join a vault that another account offers. The owner opens its copy from Connect after.
    pub fn people_join(&self, host: &Host, team: &str, owner: &str) -> ModelResult<PeopleStep> {
        let file = open_file(&host.connect_session())?;
        let local = local_stores(host, &file).teams();
        let (team, peer) = (team.to_owned(), owner.to_owned());
        self.start_step(host, file, "join", Some(peer.clone()), move |work| {
            work.join(&team, &peer, &local)
        })
    }

    /// Say whether both devices show the same words. The owner check comes after a yes.
    pub fn people_confirm(&self, host: &Host, number: u64, matches: bool) -> ModelResult<()> {
        let mut state = guard(&self.state);
        state.follow(host.session.epoch());
        let step = state.person_step(number)?;
        if !matches!(step.phase, StepPhase::Words { .. }) {
            return Err(not_found());
        }
        step.answer = Some(matches);
        step.phase = StepPhase::Working;
        drop(state);
        (self.wake)(Topic::Connect);
        Ok(())
    }

    pub fn people_cancel(&self, host: &Host, number: u64) -> ModelResult<()> {
        let mut state = guard(&self.state);
        state.follow(host.session.epoch());
        let step = state.person_step(number)?;
        match step.phase {
            StepPhase::Sending => return Err(busy()),
            StepPhase::Done | StepPhase::Failed(_) => return Ok(()),
            _ => step.cancel.cancel(),
        }
        Ok(())
    }

    /// Copy the share code of the step, as [`Self::copy`] copies a link.
    pub fn people_copy_code(&self, host: &Host, number: u64) -> ModelResult<u64> {
        let epoch = epoch(host)?;
        let code = {
            let mut state = guard(&self.state);
            state.follow(Some(epoch));
            match &state.person_step(number)?.phase {
                StepPhase::Code { code, expires_at } if *expires_at > now() => code.clone(),
                _ => return Err(not_found()),
            }
        };
        guard(&self.clipboard)
            .copy_link(code, epoch, Instant::now())
            .map(|duration| duration.as_secs())
            .map_err(|_| error("clipboard_unavailable", "Apassy could not copy the code."))
    }

    fn start_step(
        &self,
        host: &Host,
        file: AccountState,
        action: &'static str,
        peer: Option<String>,
        work: impl FnOnce(&PeopleWork) -> ModelResult<()> + Send + 'static,
    ) -> ModelResult<PeopleStep> {
        let epoch = epoch(host)?;
        if self.prompt.busy() {
            return Err(busy());
        }
        let local = local_stores(host, &file);
        let account = AccountKey::from(&file);
        let mut state = guard(&self.state);
        state.ready(Some(epoch))?;
        let status = state
            .people
            .as_ref()
            .filter(|cache| cache.epoch == epoch && cache.account == account)
            .map(|cache| &*cache.status);
        let names = ShareNames {
            vaults: local.names.clone(),
            stores: status
                .and_then(|status| status.vault_stores.as_ref())
                .into_iter()
                .flatten()
                .map(|store| (store.team_id.clone(), store.name.clone()))
                .collect(),
            people: status.map(ShareStatus::hints).unwrap_or_default(),
        };
        let person = peer
            .map(|peer| person_name(&file, &peer, &names.hint(&peer)))
            .unwrap_or_default();
        let step = PersonStep {
            number: state.next_id(),
            epoch,
            action,
            person,
            cancel: AuthCancel::new(),
            answer: None,
            phase: StepPhase::Working,
        };
        let view = step.view();
        let runner = PeopleWork {
            connect: host.connect_session(),
            account,
            vault: host.session.shared_vault(),
            epoch,
            state: Arc::clone(&self.state),
            wake: Arc::clone(&self.wake),
            prompt: Arc::clone(&self.prompt),
            gate: host.owner_gate(),
            number: step.number,
            cancel: step.cancel.clone(),
            names,
        };
        state.person_step = Some(step);
        self.spawn(&mut state, WorkKind::Person, move || {
            let result = work(&runner);
            // The rows after the step. Without an answer the next read brings them.
            let status = result.is_ok().then(|| {
                runner
                    .call(|account| account.refresh_shares_with(&local.teams(), &local.own))
                    .ok()
                    .map(Box::new)
            });
            WorkResult::Person {
                number: runner.number,
                epoch,
                account: runner.account.clone(),
                result,
                status: status.flatten(),
            }
        })?;
        Ok(view)
    }
}

/// One step with a person on its worker. Each call to Connect checks first that the vault
/// session that started the step is still open and that the owner did not cancel.
struct PeopleWork {
    connect: Arc<AccountSession>,
    account: AccountKey,
    vault: SharedVault,
    epoch: Epoch,
    state: Arc<Mutex<DeskState>>,
    wake: Waker,
    prompt: Arc<OwnerPrompt>,
    gate: OwnerGate,
    number: u64,
    cancel: AuthCancel,
    names: ShareNames,
}

impl PeopleWork {
    fn share(&self, team: &str, peer: &str) -> ModelResult<()> {
        let needs_code = self
            .call(|account| match account.needs_share_code(peer) {
                Err(ConnectError::NotVerified) => Ok(true),
                result => result,
            })
            .map_err(share_error)?;
        if !needs_code {
            let action = self
                .call(|account| account.share_again_action(team, peer, &self.names))
                .map_err(share_error)?;
            let proof = self.authorize(&action)?;
            return self
                .call(|account| account.share_again(team, peer, &self.names, proof, &self.epoch))
                .map(drop)
                .map_err(share_error);
        }

        let link = self
            .call(|account| account.start_share(peer, team))
            .map_err(share_error)?;
        self.show(StepPhase::Code {
            code: Zeroizing::new(link.code().to_owned()),
            expires_at: link.expires_at(),
        });
        let request = loop {
            if now() >= link.expires_at() {
                return Err(code_expired());
            }
            match self.call(|account| account.share_requests(&link)) {
                Ok(requests) => {
                    if let Some(request) = requests.into_iter().next() {
                        break request;
                    }
                }
                // The code stays valid while Connect is away.
                Err(
                    ConnectError::Offline | ConnectError::Broken | ConnectError::RateLimited(_),
                ) => {}
                Err(error) => return Err(share_error(error)),
            }
            self.pause(ANSWER_POLL)?;
        };
        let same = self.compare(
            &request.words,
            shown_name(&request.root_name, &request.name),
            &request.device_name,
            request.expires_at,
        )?;
        if !same {
            let _ = self.call(|account| account.refuse_share_request(&request));
            return Err(words_differ());
        }
        let action = self
            .call(|account| account.share_action(&link, &request, &self.names))
            .map_err(share_error)?;
        let proof = self.authorize(&action)?;
        self.call(|account| account.confirm_share(&link, &request, &self.names, proof, &self.epoch))
            .map(drop)
            .map_err(share_error)
    }

    fn stop(&self, team: &str, peer: &str) -> ModelResult<()> {
        let action = self
            .call(|account| Ok(account.end_share_action(team, peer, &self.names, false)))
            .map_err(share_error)?;
        let proof = self.authorize(&action)?;
        self.call(|account| account.stop_sharing(team, peer, &self.names, proof, &self.epoch))
            .map_err(share_error)
    }

    fn accept(&self, code: &str) -> ModelResult<()> {
        let answer = self
            .call(|account| account.accept_code(code))
            .map_err(share_error)?;
        let same = self.compare(
            &answer.words,
            shown_name(&answer.root_name, &answer.name),
            &answer.device_name,
            answer.expires_at,
        )?;
        if !same {
            let _ = self.call(|account| account.cancel_share_answer(answer));
            return Err(words_differ());
        }
        let action = self
            .call(|account| account.accept_action(&answer, &self.names))
            .map_err(share_error)?;
        let proof = self.authorize(&action)?;
        self.call(|account| account.accept_share(&answer, &self.names, proof, &self.epoch))
            .map_err(share_error)
    }

    fn join(&self, team: &str, owner: &str, local: &[String]) -> ModelResult<()> {
        let action = self
            .call(|account| Ok(account.join_action(team, owner, &self.names)))
            .map_err(share_error)?;
        let proof = self.authorize(&action)?;
        self.call(|account| {
            account.join_shared_store(team, owner, local, &self.names, proof, &self.epoch)
        })
        .map_err(share_error)
    }

    fn call<T>(
        &self,
        work: impl FnOnce(&mut ConnectAccount) -> Result<T, ConnectError>,
    ) -> Result<T, ConnectError> {
        with_account(
            &self.connect,
            &self.account,
            |error| error,
            |account| {
                if self.cancel.is_cancelled() || !is_current(&self.vault, &self.epoch) {
                    return Err(ConnectError::Cancelled);
                }
                work(account)
            },
        )
    }

    fn show(&self, phase: StepPhase) {
        if let Ok(step) = guard(&self.state).person_step(self.number) {
            step.phase = phase;
        }
        (self.wake)(Topic::Connect);
    }

    fn check(&self) -> ModelResult<()> {
        if self.cancel.is_cancelled() {
            Err(cancelled())
        } else {
            Ok(())
        }
    }

    fn pause(&self, time: Duration) -> ModelResult<()> {
        let end = Instant::now() + time;
        loop {
            self.check()?;
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(());
            }
            thread::sleep(left.min(STEP_TICK));
        }
    }

    /// Show the words and wait until the owner says whether both devices show the same.
    fn compare(
        &self,
        words: &str,
        person: String,
        device: &str,
        expires_at: u64,
    ) -> ModelResult<bool> {
        self.show(StepPhase::Words {
            words: words.to_owned(),
            person,
            device: plain(device),
            expires_at,
        });
        while now() < expires_at {
            let answer = guard(&self.state)
                .person_step(self.number)
                .ok()
                .and_then(|step| step.answer.take());
            if let Some(answer) = answer {
                return Ok(answer);
            }
            self.pause(STEP_TICK)?;
        }
        Err(code_expired())
    }

    /// Every step that gives or ends access takes a fresh owner check for its exact action.
    fn authorize(&self, action: &OwnerAction) -> ModelResult<OwnerProof> {
        self.check()?;
        self.show(StepPhase::Checking);
        let visible = self.cancel.clone();
        let context = Arc::new(PromptContext {
            attempt: self.number,
            subject: "sharing",
            question: None,
            item: None,
            deadline: self.prompt.deadline(),
            still_shown: Box::new(move || !visible.is_cancelled()),
        });
        let proof = authorize_prompted(
            &self.prompt,
            &self.gate,
            action,
            context,
            false,
            &self.cancel,
            || Ok(()),
        )
        .map_err(owner_error)?;
        // A cancel and the start of the send exclude each other under the desk lock.
        {
            let mut state = guard(&self.state);
            let current = state.epoch == Some(self.epoch);
            let step = state.person_step(self.number)?;
            if !current || step.cancel.is_cancelled() {
                return Err(cancelled());
            }
            step.phase = StepPhase::Sending;
        }
        (self.wake)(Topic::Connect);
        Ok(proof)
    }
}

impl PersonStep {
    fn view(&self) -> PeopleStep {
        let mut view = PeopleStep {
            attempt: self.number,
            action: self.action,
            person: self.person.clone(),
            state: "working",
            expires_at: None,
            words: None,
            device: None,
            code: None,
            message: None,
        };
        match &self.phase {
            StepPhase::Working => {}
            StepPhase::Code { expires_at, .. } => {
                view.state = "code";
                view.expires_at = Some(*expires_at);
            }
            StepPhase::Words {
                words,
                person,
                device,
                expires_at,
            } => {
                view.state = "words";
                view.words = Some(words.split_whitespace().map(str::to_owned).collect());
                view.person.clone_from(person);
                view.device = Some(device.clone());
                view.expires_at = Some(*expires_at);
            }
            StepPhase::Checking => view.state = "checking",
            StepPhase::Sending => view.state = "sending",
            StepPhase::Done => view.state = "done",
            StepPhase::Failed(error) => {
                view.state = "failed";
                view.code = Some(error.code);
                view.message = Some(error.message.clone());
            }
        }
        view
    }
}

#[derive(Clone, Copy)]
enum WorkKind {
    Refresh,
    Attempt,
    People,
    Person,
}

impl WorkKind {
    fn topic(self) -> Topic {
        match self {
            Self::Refresh | Self::Attempt => Topic::Items,
            Self::People | Self::Person => Topic::Connect,
        }
    }

    fn running_flag(self, state: &mut DeskState) -> &mut bool {
        match self {
            Self::Refresh => &mut state.refreshing,
            Self::Attempt => &mut state.attempting,
            Self::People => &mut state.reading_people,
            Self::Person => &mut state.stepping,
        }
    }

    fn fail_attempt(self, state: &mut DeskState) {
        if matches!(self, Self::Attempt)
            && let Some(attempt) = &mut state.current
        {
            attempt.phase = Phase::Failed(internal(), None);
        }
        if matches!(self, Self::Person)
            && let Some(step) = &mut state.person_step
        {
            step.phase = StepPhase::Failed(internal());
        }
    }
}

enum WorkResult {
    Refresh {
        epoch: Epoch,
        account: AccountKey,
        cache_revision: u64,
        result: Result<LinkList, LinkError>,
    },
    Attempt(Step),
    People {
        epoch: Epoch,
        account: AccountKey,
        result: Result<Box<ShareStatus>, ConnectError>,
    },
    Person {
        number: u64,
        epoch: Epoch,
        account: AccountKey,
        result: ModelResult<()>,
        status: Option<Box<ShareStatus>>,
    },
}

enum Step {
    Created { uuid: String, view: LinkView },
    Revoked(String),
    Failed(ModelError, Option<Retry>),
}

impl DeskState {
    fn follow(&mut self, epoch: Option<Epoch>) {
        if self.epoch == epoch {
            return;
        }
        self.epoch = epoch;
        self.undo.clear();
        self.cache = None;
        self.people = None;
        self.people_error = None;
        if let Some(step) = &mut self.person_step {
            step.cancel.cancel();
        }
        if let Some(attempt) = &mut self.current {
            attempt.cancel.cancel();
            if let Phase::Failed(_, retry) = &mut attempt.phase {
                *retry = None;
            }
        }
    }

    fn ready(&mut self, epoch: Option<Epoch>) -> ModelResult<()> {
        self.follow(epoch);
        if self.attempting || self.stepping || self.stopped {
            Err(busy())
        } else {
            Ok(())
        }
    }

    fn person_step(&mut self, number: u64) -> ModelResult<&mut PersonStep> {
        self.person_step
            .as_mut()
            .filter(|step| step.number == number)
            .ok_or_else(not_found)
    }

    fn keep_people(&mut self, epoch: Epoch, account: AccountKey, status: Box<ShareStatus>) {
        self.people_error = None;
        self.people = Some(PeopleCache {
            epoch,
            account,
            status,
            asked_at: now(),
        });
    }

    fn next_id(&mut self) -> u64 {
        self.next += 1;
        self.next
    }

    fn new_attempt(
        &mut self,
        epoch: Epoch,
        account: AccountKey,
        action: &'static str,
        phase: Phase,
    ) -> Attempt {
        Attempt {
            number: self.next_id(),
            epoch,
            account,
            action,
            cancel: AuthCancel::new(),
            phase,
        }
    }

    fn cached(&self, epoch: Epoch, account: Option<&AccountKey>) -> Option<&Cached> {
        self.cache
            .as_ref()
            .filter(|cache| cache.epoch == epoch && Some(&cache.account) == account)
            .map(|cache| &cache.result)
    }

    fn list(&self, epoch: Epoch, account: Option<&AccountKey>) -> Option<&LinkList> {
        match self.cached(epoch, account) {
            Some(Cached::List(list)) => Some(list),
            _ => None,
        }
    }

    fn complete(&mut self, result: WorkResult) {
        match result {
            WorkResult::Refresh {
                epoch,
                account,
                cache_revision,
                result,
            } if self.epoch == Some(epoch) && self.cache_revision == cache_revision => {
                let result = match result {
                    Ok(list) => Cached::List(list),
                    Err(LinkError::NoLinks) => Cached::NoLinks {
                        at: Instant::now(),
                        asked_at: now(),
                    },
                    Err(_) => {
                        // Keep the last list. Back off again if this was a capability recheck.
                        if let Some(LinkCache {
                            result: Cached::NoLinks { at, .. },
                            ..
                        }) = &mut self.cache
                        {
                            *at = Instant::now();
                        }
                        return;
                    }
                };
                self.cache = Some(LinkCache {
                    epoch,
                    account,
                    result,
                });
            }
            WorkResult::Refresh { .. } => {}
            WorkResult::People {
                epoch,
                account,
                result,
            } if self.epoch == Some(epoch) => match result {
                Ok(status) => self.keep_people(epoch, account, status),
                // The rows of the last read stay, with the reason beside them.
                Err(error) => self.people_error = Some(share_error(error).message),
            },
            WorkResult::People { .. } => {}
            WorkResult::Person {
                number,
                epoch,
                account,
                result,
                status,
            } => {
                if let Ok(step) = self.person_step(number) {
                    step.phase = match result {
                        Ok(()) => StepPhase::Done,
                        Err(error) => StepPhase::Failed(error),
                    };
                }
                if self.epoch == Some(epoch)
                    && let Some(status) = status
                {
                    self.keep_people(epoch, account, status);
                }
            }
            WorkResult::Attempt(step) => {
                let Some(attempt) = &mut self.current else {
                    return;
                };
                let current = self.epoch == Some(attempt.epoch) && !attempt.cancel.is_cancelled();
                let cache = self
                    .cache
                    .as_mut()
                    .filter(|cache| current && cache.account == attempt.account);
                attempt.phase = match step {
                    Step::Created { uuid, view } => {
                        self.cache_revision += 1;
                        if let Some(LinkCache {
                            result: Cached::List(list),
                            ..
                        }) = cache
                            && !list.links.iter().any(|item| item.link_id == view.link_id)
                        {
                            if view.state == "live" {
                                list.live += 1;
                            }
                            list.links.insert(0, view);
                        }
                        Phase::Done(current.then_some(uuid))
                    }
                    Step::Revoked(id) => {
                        self.cache_revision += 1;
                        if let Some(LinkCache {
                            result: Cached::List(list),
                            ..
                        }) = cache
                        {
                            list.links.retain(|view| {
                                if view.link_id != id {
                                    return true;
                                }
                                if view.state == "live" {
                                    list.live = list.live.saturating_sub(1);
                                }
                                false
                            });
                        }
                        Phase::Done(None)
                    }
                    Step::Failed(error, retry) => {
                        if current && error.code == "no_links" {
                            self.cache_revision += 1;
                            self.cache = Some(LinkCache {
                                epoch: attempt.epoch,
                                account: attempt.account.clone(),
                                result: Cached::NoLinks {
                                    at: Instant::now(),
                                    asked_at: now(),
                                },
                            });
                        }
                        Phase::Failed(error, if current { retry } else { None })
                    }
                };
            }
        }
    }
}

impl Attempt {
    fn view(&self, current: bool) -> LinkAttempt {
        let mut view = LinkAttempt {
            attempt: self.number,
            action: self.action,
            state: "checking",
            outcome: None,
            link: None,
            retry: false,
            code: None,
            message: None,
        };
        match &self.phase {
            Phase::Checking => {}
            Phase::Sending => view.state = "sending",
            Phase::Done(link) => {
                view.state = "done";
                view.outcome = Some(if self.action == "create" {
                    "created"
                } else {
                    "revoked"
                });
                if current {
                    view.link.clone_from(link);
                }
            }
            Phase::Failed(error, retry) => {
                view.state = "failed";
                view.code = Some(error.code);
                view.message = Some(error.message.clone());
                view.retry = current && retry.is_some();
            }
        }
        view
    }
}

fn send_link(
    connect: &AccountSession,
    expected: &AccountKey,
    vault: &SharedVault,
    epoch: Epoch,
    send: impl FnOnce(&mut ConnectAccount) -> Result<LinkCreated, (LinkError, Option<Box<PendingLink>>)>,
) -> Step {
    let result = with_account(
        connect,
        expected,
        |error| (LinkError::from(error), None),
        |account| -> CreateResult {
            if !is_current(vault, &epoch) {
                return Err((LinkError::Connect(ConnectError::Cancelled), None));
            }
            let created = send(account)?;
            account
                .keep_or_revoke(created, |created| write_row(vault, &epoch, created))
                .map_err(|error| (error, None))
        },
    );
    match result {
        Ok(kept) => Step::Created {
            uuid: kept.row.uuid,
            view: kept.view,
        },
        Err((failure, pending)) => {
            let retry = pending
                .filter(|pending| pending.is_approved() && failure.can_retry())
                .map(Retry::Create);
            Step::Failed(link_error(failure), retry)
        }
    }
}

fn revoke_work(
    host: &Host,
    connect: Arc<AccountSession>,
    account: AccountKey,
    epoch: Epoch,
    target: RevokeLink,
) -> ModelResult<impl FnOnce() -> Step + Send + 'static> {
    let row = match &target {
        RevokeLink::Vault(uuid) => {
            let row = host
                .sharing_vault(|vault| vault.public_link(uuid))?
                .ok_or_else(not_found)?;
            if !made_by(&row, Some(&account)) {
                return Err(link_error(LinkError::NotMaker));
            }
            Some(row)
        }
        RevokeLink::Connect(id) => {
            if id.len() != 32
                || !id
                    .bytes()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
            {
                return Err(error("invalid_input", "The link ID is invalid."));
            }
            None
        }
    };
    let vault = host.session.shared_vault();
    Ok(move || {
        let result = with_account(&connect, &account, LinkError::from, |account| {
            if !is_current(&vault, &epoch) {
                return Err(LinkError::Connect(ConnectError::Cancelled));
            }
            match (&target, row) {
                (RevokeLink::Vault(_), Some(row)) => {
                    let receipt = account.revoke_public_link(&row)?;
                    in_epoch(&vault, &epoch, |open| receipt.apply(open))?;
                    Ok(row.link_id)
                }
                (RevokeLink::Connect(id), _) => {
                    account.revoke_unknown_link(id)?;
                    Ok(id.clone())
                }
                _ => Err(LinkError::Vault),
            }
        });
        match result {
            Ok(id) => Step::Revoked(id),
            Err(failure) => {
                let retry = failure.can_retry().then_some(Retry::Revoke(target));
                Step::Failed(link_error(failure), retry)
            }
        }
    })
}

/// The row belongs to the same unlocked session that approved the link.
pub(crate) fn write_row(
    vault: &SharedVault,
    epoch: &Epoch,
    created: &LinkCreated,
) -> Result<PublicLink, LinkError> {
    in_epoch(vault, epoch, |open| created.apply(open))
}

fn in_epoch<T>(
    vault: &SharedVault,
    epoch: &Epoch,
    work: impl FnOnce(&mut Vault) -> Result<T, LinkError>,
) -> Result<T, LinkError> {
    match guard(vault).as_mut() {
        Some(open) if !open.is_locked() && open.epoch() == *epoch => work(open),
        _ => Err(LinkError::Vault),
    }
}

fn is_current(vault: &SharedVault, epoch: &Epoch) -> bool {
    in_epoch(vault, epoch, |_| Ok(())).is_ok()
}

fn with_account<T, E>(
    connect: &AccountSession,
    expected: &AccountKey,
    map_error: impl FnOnce(ConnectError) -> E,
    work: impl FnOnce(&mut ConnectAccount) -> Result<T, E>,
) -> Result<T, E> {
    let mut result = None;
    connect
        .with_account(|account| {
            if &AccountKey::from(account.state()) != expected {
                return Err(ConnectError::SignedOut);
            }
            result = Some(work(account));
            Ok(())
        })
        .map_err(map_error)?;
    result.expect("the account call produced a result")
}

fn open_account(connect: &AccountSession) -> ModelResult<AccountKey> {
    let account = connect
        .account_state()
        .ok_or_else(|| link_error(LinkError::Connect(ConnectError::NoAccount)))?;
    match connect.state() {
        SessionState::Open => Ok(AccountKey::from(&account)),
        SessionState::Removed(error) => Err(link_error(LinkError::Connect(error))),
        SessionState::Opening | SessionState::Closed | SessionState::SignedOut(_) => {
            Err(link_error(LinkError::Connect(ConnectError::SignedOut)))
        }
    }
}

fn open_file(connect: &AccountSession) -> ModelResult<AccountState> {
    open_account(connect)?;
    connect
        .account_state()
        .ok_or_else(|| link_error(LinkError::Connect(ConnectError::NoAccount)))
}

fn account_label(connect: &AccountSession, has_account: bool) -> &'static str {
    match connect.state() {
        SessionState::Open => "open",
        SessionState::Opening => "opening",
        SessionState::Removed(_) => "removed",
        SessionState::Closed | SessionState::SignedOut(_) if !has_account => "none",
        SessionState::Closed | SessionState::SignedOut(_) => "signed_out",
    }
}

/// The store that the open vault syncs with the account, or `None`.
fn current_team(host: &Host, file: &AccountState) -> Option<String> {
    let id = host.vault_list.current.as_deref()?;
    let link = host.registry().get(id)?.sync_relay()?;
    (link.connect && link.pin.is_none() && link.url.trim_end_matches('/') == file.origin)
        .then(|| link.team_id.clone())
}

fn own_team(host: &Host, file: &AccountState) -> ModelResult<String> {
    let team = current_team(host, file).ok_or_else(|| {
        error(
            "not_synced",
            "Sync this vault with Apassy Connect before you share it.",
        )
    })?;
    if joined_from(file, &team).is_some() {
        return Err(error(
            "not_owner",
            "Only the person who shared this vault can change who has access.",
        ));
    }
    Ok(team)
}

/// The account that shares `team` with this one, when another account made it.
fn joined_from<'a>(file: &'a AccountState, team: &str) -> Option<&'a str> {
    file.stores
        .iter()
        .find(|store| store.team_id == team && !store.is_own())
        .map(|store| store.owner.as_str())
}

fn local_stores(host: &Host, file: &AccountState) -> LocalStores {
    let mut stores = LocalStores::default();
    for entry in host.registry().entries() {
        let Some(link) = entry.sync_relay() else {
            continue;
        };
        if link.url.trim_end_matches('/') != file.origin || link.pin.is_some() {
            continue;
        }
        let Some(relay) = host.relay_of(&entry.id) else {
            continue;
        };
        let Some(state) = relay.state().ok().flatten() else {
            continue;
        };
        if state.relay_url.as_deref() != Some(file.origin.as_str())
            || state.team_id.as_deref() != Some(link.team_id.as_str())
            || !(link.connect || relay.uses_account_key() || state.store_key.is_some())
        {
            continue;
        }
        if state.store_key.as_deref() == Some(file.public_key.as_str())
            && state.store_account.as_deref() == Some(file.account_id.as_str())
        {
            stores.own.push(link.team_id.clone());
        }
        stores
            .names
            .insert(link.team_id.clone(), entry.name.clone());
    }
    stores
}

/// The pin of `account` that the account `via` gave, else the one of this account.
fn pin_of<'a>(file: &'a AccountState, account: &str, via: Option<&str>) -> Option<&'a PeerPin> {
    let find = |via: Option<&str>| {
        file.peers
            .iter()
            .find(|pin| pin.account_id == account && pin.via.as_deref() == via)
    };
    find(via).or_else(|| find(None))
}

/// Everyone with synced access to `team`: this account first, then the owner and the
/// members, in the order of the signed list.
fn person_rows(file: &AccountState, team: &str, status: Option<&ShareStatus>) -> Vec<PersonRow> {
    let owner = joined_from(file, team);
    let mut rows = vec![PersonRow {
        account_id: file.account_id.clone(),
        name: file.name.as_deref().map(plain).unwrap_or_default(),
        hint: String::new(),
        you: true,
        role: if owner.is_some() { "member" } else { "owner" },
        state: "joined",
        can_stop: false,
    }];
    let row = |account: &str, role: &'static str| {
        let pin = pin_of(file, account, owner.filter(|owner| *owner != account));
        let member = status
            .and_then(|status| status.stores.iter().find(|store| store.team_id == team))
            .and_then(|store| store.members.iter().find(|held| held.account_id == account));
        let state = match member {
            _ if pin.is_some_and(|pin| pin.suspended) => "reset",
            Some(member) if member.suspended => "reset",
            Some(member) if member.joined => "joined",
            Some(member) if !member.accepted => "not_accepted",
            Some(_) => "not_joined",
            None if role == "owner" => "joined",
            None => "unknown",
        };
        PersonRow {
            account_id: account.to_owned(),
            name: pin.map(|pin| plain(&pin.name)).unwrap_or_default(),
            hint: status
                .and_then(|status| status.names.get(account))
                .map(|name| plain(name))
                .unwrap_or_default(),
            you: false,
            role,
            state,
            can_stop: owner.is_none(),
        }
    };
    rows.extend(owner.map(|owner| row(owner, "owner")));
    let members = file
        .stores
        .iter()
        .find(|store| store.team_id == team)
        .map(|store| store.members.as_slice())
        .unwrap_or_default();
    rows.extend(
        members
            .iter()
            .filter(|member| **member != file.account_id && Some(member.as_str()) != owner)
            .map(|member| row(member, "member")),
    );
    rows
}

/// The confirmed people of the family or team without access to the vault of `rows`.
fn invitees(file: &AccountState, rows: &[PersonRow], status: &ShareStatus) -> Option<Vec<Invitee>> {
    let mut people: Vec<_> = status
        .group
        .as_ref()?
        .iter()
        .filter(|member| {
            member.state == "active" && !rows.iter().any(|row| row.account_id == member.account_id)
        })
        .map(|member| Invitee {
            account_id: member.account_id.clone(),
            name: person_name(file, &member.account_id, &member.name),
            known: pin_of(file, &member.account_id, None)
                .is_some_and(|pin| !pin.suspended && pin.list_version > 0),
        })
        .collect();
    people.sort_by(|a, b| {
        (a.name.to_lowercase(), &a.account_id).cmp(&(b.name.to_lowercase(), &b.account_id))
    });
    Some(people)
}

fn vault_offers(status: &ShareStatus) -> Vec<VaultOffer> {
    status
        .offers
        .iter()
        .map(|offer| VaultOffer {
            team_id: offer.team_id.clone(),
            owner: offer.owner.clone(),
            owner_name: plain(&offer.owner_name),
            vault_name: offer.vault_name.as_deref().map(plain),
        })
        .collect()
}

fn person_name(file: &AccountState, account: &str, hint: &str) -> String {
    shown_name(
        pin_of(file, account, None).map_or("", |pin| pin.name.as_str()),
        hint,
    )
}

/// The name at Connect is the name of the person. The verified name is that of a device.
fn shown_name(verified: &str, hint: &str) -> String {
    let name = if hint.trim().is_empty() {
        verified
    } else {
        hint
    };
    let name = plain(name);
    if name.is_empty() {
        "A person of your family or team".to_owned()
    } else {
        name
    }
}

/// A name of another person without characters that hide or turn text.
fn plain(text: &str) -> String {
    text.trim()
        .chars()
        .filter(|character| !crate::browser::wire::hides_text(*character))
        .take(160)
        .collect()
}

fn made_by(row: &PublicLink, account: Option<&AccountKey>) -> bool {
    account.is_some_and(|account| account.id == row.account_id && account.origin == row.origin)
}

fn link_status<'a>(
    row: &PublicLink,
    list: Option<&'a LinkList>,
    mine: bool,
    now: u64,
) -> (&'static str, Option<&'a LinkView>) {
    let list = list.filter(|_| mine);
    let view = list.and_then(|list| list.links.iter().find(|view| view.link_id == row.link_id));
    let state = if !row.is_live(now) {
        "expired"
    } else if view.is_some_and(|view| view.state == "opened") {
        "opened"
    } else if view.is_none()
        && list.is_some_and(|list| {
            row.created_at < list.asked_at && (!list.links.is_empty() || list.live == 0)
        })
    {
        "not_listed"
    } else {
        "live"
    };
    (state, view)
}

fn epoch(host: &Host) -> ModelResult<Epoch> {
    if !host.session.has_file() {
        return Err(error("no_vault", "Open a vault first."));
    }
    host.session.epoch().ok_or_else(locked)
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn guard<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn error(code: &'static str, message: impl Into<String>) -> ModelError {
    ModelError {
        code,
        message: message.into(),
    }
}

fn locked() -> ModelError {
    error("locked", "Unlock the vault first.")
}
fn busy() -> ModelError {
    error("busy", "Wait for the current step to finish.")
}
fn cancelled() -> ModelError {
    error("cancelled", "The step was canceled.")
}
fn not_found() -> ModelError {
    error("not_found", "This folder, credential, or step is gone.")
}
fn internal() -> ModelError {
    error("internal", "Apassy could not complete the step.")
}

fn person_gone() -> ModelError {
    error("not_found", "This person has no access to the vault.")
}
fn code_expired() -> ModelError {
    error(
        "expired",
        "The code expired. Start again to get a new code.",
    )
}
fn words_differ() -> ModelError {
    error(
        "words_mismatch",
        "The words did not match, so nothing was shared.",
    )
}

fn share_error(failure: ConnectError) -> ModelError {
    let code = match failure {
        ConnectError::Invalid => {
            return error(
                "invalid_code",
                "This code or vault cannot be used. Ask for a new code.",
            );
        }
        ConnectError::Cancelled => return cancelled(),
        ConnectError::ShareMismatch => "invalid_code",
        ConnectError::WordsMismatch => "words_mismatch",
        ConnectError::PlanRequired => "plan_required",
        ConnectError::NotInGroup => "not_in_group",
        ConnectError::Conflict => "conflict",
        other => return link_error(LinkError::Connect(other)),
    };
    error(code, failure.to_string())
}

fn vault_error(failure: VaultError) -> ModelError {
    match failure.kind() {
        VaultErrorKind::Locked => locked(),
        VaultErrorKind::AlreadyExists => error("exists", "That name is already in this folder."),
        VaultErrorKind::NotFound => not_found(),
        VaultErrorKind::Conflict => error("conflict", "The folders changed elsewhere. Try again."),
        VaultErrorKind::InvalidInput => error("invalid_input", "The folder or name is invalid."),
        VaultErrorKind::Busy => busy(),
        _ => internal(),
    }
}

fn owner_error(failure: crate::broker::approvals::OwnerAuthError) -> ModelError {
    use crate::broker::approvals::OwnerAuthError;
    match failure {
        OwnerAuthError::Cancelled | OwnerAuthError::TouchIdCancelled => cancelled(),
        OwnerAuthError::VaultLocked | OwnerAuthError::SessionChanged => locked(),
        _ => error("internal", "Apassy could not complete the owner check."),
    }
}

fn link_error(failure: LinkError) -> ModelError {
    let code = match failure {
        LinkError::Origin => "origin",
        LinkError::Empty => "empty",
        LinkError::Archived => "archived",
        LinkError::Received => "received",
        LinkError::NotFound => "not_found",
        LinkError::TooLarge { .. } => "too_large",
        LinkError::Expiry => "invalid_input",
        LinkError::AddressCount => "address_count",
        LinkError::BadAddress(_) => "bad_address",
        LinkError::LinkLimit => "link_limit",
        LinkError::CreateLimit => "create_limit",
        LinkError::MailUnavailable => "mail_unavailable",
        LinkError::NoLinks => "no_links",
        LinkError::NotSaved { .. } => "not_saved",
        LinkError::NotMade => "not_made",
        LinkError::NotMaker => "not_maker",
        LinkError::NotConfirmed => "not_confirmed",
        LinkError::Vault => "internal",
        LinkError::Connect(ConnectError::NoAccount) => "no_account",
        LinkError::Connect(
            ConnectError::SignedOut | ConnectError::Revoked | ConnectError::KeyLost,
        ) => "signed_out",
        LinkError::Connect(ConnectError::Offline | ConnectError::Broken) => "offline",
        LinkError::Connect(ConnectError::Cancelled) => "cancelled",
        LinkError::Connect(_) => "connect",
    };
    let message = failure.to_string();
    let message = if message.contains("#v1.") {
        if code == "bad_address" {
            "Enter a valid e-mail address."
        } else {
            "Apassy Connect refused this step."
        }
        .to_owned()
    } else {
        message
    };
    error(code, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clipboard::memory::MemoryBoard;
    use crate::connect::StoreShare;
    use crate::connect::share::MemberStatus;
    use crate::connect::share::StoreStatus;

    fn account(stores: Vec<StoreShare>, peers: &[(&str, Option<&str>, &str)]) -> AccountState {
        let peers: Vec<_> = peers
            .iter()
            .map(|(account, via, name)| {
                serde_json::json!({
                    "account_id": account, "root": "", "via": via, "name": name,
                    "list_version": 1, "list_head": "", "known": [], "left": [],
                    "suspended": false
                })
            })
            .collect();
        serde_json::from_value(serde_json::json!({
            "v": 4, "origin": "https://connect.example.test", "account_id": "me",
            "device_id": "d1", "name": "Alex Reed", "device_name": "Test Mac",
            "public_key": "", "created_at": 1, "root": "", "list_version": 1,
            "list_head": "", "known": [], "left": [], "peers": peers, "stores": stores
        }))
        .unwrap()
    }

    fn store(owner: &str, members: &[&str]) -> StoreShare {
        StoreShare {
            team_id: "t1".into(),
            owner: owner.into(),
            members: members.iter().map(|member| (*member).into()).collect(),
            ended: Vec::new(),
        }
    }

    #[test]
    fn people_of_an_own_vault_come_from_the_signed_list_and_the_last_read() {
        let file = account(
            vec![store(crate::connect::share::OWNER_SELF, &["ola", "jan"])],
            &[("ola", None, "Ola's MacBook"), ("jan", None, "Jan's Mac")],
        );
        let before = person_rows(&file, "t1", None);
        assert_eq!(before.len(), 3);
        assert!(before[0].you && before[0].role == "owner" && !before[0].can_stop);
        assert_eq!(before[1].name, "Ola's MacBook");
        assert_eq!(before[1].state, "unknown");
        assert!(before[1].can_stop);

        let member = |account: &str, joined, accepted| MemberStatus {
            account_id: account.into(),
            name: String::new(),
            joined,
            suspended: false,
            accepted,
        };
        let status = ShareStatus {
            stores: vec![StoreStatus {
                team_id: "t1".into(),
                owner: None,
                owner_name: None,
                members: vec![member("ola", true, true), member("jan", false, false)],
                ended_members: Vec::new(),
                accounts: Vec::new(),
                unverified: Vec::new(),
                waits_for: Vec::new(),
                ended: false,
                void: false,
                owner_suspended: false,
            }],
            names: [("ola".to_owned(), "Ola Nowak".to_owned())].into(),
            ..ShareStatus::default()
        };
        let after = person_rows(&file, "t1", Some(&status));
        assert_eq!(
            (after[1].hint.as_str(), after[1].state),
            ("Ola Nowak", "joined")
        );
        assert_eq!(after[2].state, "not_accepted");
    }

    #[test]
    fn a_member_of_a_joined_vault_cannot_stop_other_people() {
        let file = account(
            vec![store("ola", &["me", "jan"])],
            &[
                ("ola", None, "Ola's MacBook"),
                ("jan", Some("ola"), "Jan's Mac"),
            ],
        );
        let rows = person_rows(&file, "t1", None);
        let roles: Vec<_> = rows
            .iter()
            .map(|row| (row.account_id.as_str(), row.role))
            .collect();
        assert_eq!(
            roles,
            [("me", "member"), ("ola", "owner"), ("jan", "member")]
        );
        assert_eq!(rows[2].name, "Jan's Mac");
        assert!(rows.iter().all(|row| !row.can_stop));
    }

    #[test]
    fn a_step_never_shows_its_code() {
        let step = PersonStep {
            number: 7,
            epoch: [1; 32],
            action: "share",
            person: "Ola Nowak".into(),
            cancel: AuthCancel::new(),
            answer: None,
            phase: StepPhase::Code {
                code: Zeroizing::new("synthetic-code".into()),
                expires_at: 9,
            },
        };
        let wire = serde_json::to_string(&step.view()).unwrap();
        assert!(wire.contains("\"state\":\"code\"") && !wire.contains("synthetic-code"));
    }

    #[test]
    fn host_sharing_copy_clears_after_two_minutes_or_an_epoch_change() {
        let board = MemoryBoard::default();
        let mut clipboard = CodeClipboard::with_board(Box::new(board.clone()));
        let start = Instant::now();
        let epoch = [1; 32];
        let value = || link_text("http://127.0.0.1:1234", &[2; 32]);
        assert_eq!(
            clipboard
                .copy_link(value(), epoch, start)
                .unwrap()
                .as_secs(),
            120
        );
        clipboard.tick(start + Duration::from_secs(119), Some(epoch));
        assert!(board.with(|state| state.text.is_some() && state.concealed));
        clipboard.tick(start + Duration::from_secs(120), Some(epoch));
        assert!(board.with(|state| state.text.is_none()));
        clipboard.copy_link(value(), epoch, start).unwrap();
        clipboard.tick(start, Some([3; 32]));
        assert!(board.with(|state| state.text.is_none()));
    }
}
