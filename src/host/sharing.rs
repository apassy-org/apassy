//! Folder changes and public link steps for the native owner shell.

use std::collections::{BTreeMap, BTreeSet};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Serialize;

use crate::broker::SharedVault;
use crate::clipboard::CodeClipboard;
use crate::connect::ConnectError;
use crate::connect::account::{AccountState, ConnectAccount};
use crate::connect::link::{
    LinkCreated, LinkError, LinkKept, LinkList, LinkOptions, LinkTarget, LinkView, PendingLink,
    link_text,
};
use crate::connect::session::{AccountSession, SessionState};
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

#[derive(Default)]
struct DeskState {
    next: u64,
    epoch: Option<Epoch>,
    undo: BTreeMap<u64, Vec<ItemFolderMove>>,
    cache: Option<LinkCache>,
    current: Option<Attempt>,
    refreshing: bool,
    attempting: bool,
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
        let connect_state = match connect.state() {
            SessionState::Open => "open",
            SessionState::Opening => "opening",
            SessionState::Removed(_) => "removed",
            SessionState::Closed | SessionState::SignedOut(_) if account.is_none() => "none",
            SessionState::Closed | SessionState::SignedOut(_) => "signed_out",
        };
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
                let result = catch_unwind(AssertUnwindSafe(work));
                let mut state = guard(&shared);
                *kind.running_flag(&mut state) = false;
                match result {
                    Ok(result) => state.complete(result),
                    Err(_) => kind.fail_attempt(&mut state),
                }
                drop(state);
                wake(Topic::Items);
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

#[derive(Clone, Copy)]
enum WorkKind {
    Refresh,
    Attempt,
}

impl WorkKind {
    fn running_flag(self, state: &mut DeskState) -> &mut bool {
        match self {
            Self::Refresh => &mut state.refreshing,
            Self::Attempt => &mut state.attempting,
        }
    }

    fn fail_attempt(self, state: &mut DeskState) {
        if matches!(self, Self::Attempt)
            && let Some(attempt) = &mut state.current
        {
            attempt.phase = Phase::Failed(internal(), None);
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
        if let Some(attempt) = &mut self.current {
            attempt.cancel.cancel();
            if let Phase::Failed(_, retry) = &mut attempt.phase {
                *retry = None;
            }
        }
    }

    fn ready(&mut self, epoch: Option<Epoch>) -> ModelResult<()> {
        self.follow(epoch);
        if self.attempting || self.stopped {
            Err(busy())
        } else {
            Ok(())
        }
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
