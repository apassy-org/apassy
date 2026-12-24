use std::path::{Path, PathBuf};

use crate::broker::approvals::{OwnerAction, OwnerGate, OwnerProof};
use crate::connect::{
    AccountSigner, AccountState, CheckoutRequest, ConnectAccount, ConnectClient, DeviceKeyStore,
    DeviceLink, DeviceView, Follow, Forgotten, JoinPoll, JoinRequest, TypedRecovery,
    drop_account_rows, forget_old_account_file, forget_this_device, forget_without_key,
    read_recovery, step_in_other_vault,
};
use crate::host::owner_prompt::{PromptContext, authorize_prompted};
use crate::host::sync::controls::sync_before_sign_out;

use super::super::AccountJoin;
use super::*;

const TICK: Duration = Duration::from_millis(100);
const CHECKOUT_POLL: Duration = Duration::from_secs(3);
const JOIN_POLL: Duration = Duration::from_secs(5);
const REFRESH: Duration = Duration::from_secs(30 * 60);
const RETRY: Duration = Duration::from_secs(60);
// The feed refreshes often while another device can join or confirm.
const WATCH_OTHER_DEVICE: Duration = Duration::from_secs(30 * 60);

pub(super) fn run(shared: Arc<Shared>, receiver: mpsc::Receiver<Message>) {
    let mut worker = Worker {
        shared,
        generation: None,
        resumed: false,
        suppress_resume: false,
        next_refresh: Instant::now(),
        join: None,
        link: None,
        checkout: None,
        open: false,
        last_join_hash: None,
    };
    loop {
        match receiver.recv_timeout(TICK) {
            Ok(Message::Stop) | Err(mpsc::RecvTimeoutError::Disconnected) => return,
            Ok(Message::Work(job)) => worker.execute(*job),
            Ok(Message::Wake) | Err(mpsc::RecvTimeoutError::Timeout) => worker.maintain(),
        }
    }
}

struct Worker {
    shared: Arc<Shared>,
    generation: Option<u64>,
    resumed: bool,
    // An explicit cancel stops background resume for this process. A subsequent
    // account_join starts a new attempt on the same pending file or with a new code.
    suppress_resume: bool,
    next_refresh: Instant,
    join: Option<Watching<JoinRequest>>,
    link: Option<Watching<DeviceLink>>,
    checkout: Option<(u64, CheckoutPoll)>,
    open: bool,
    last_join_hash: Option<String>,
}

struct Watching<T> {
    attempt: u64,
    generation: u64,
    next_poll: Instant,
    value: T,
}

impl<T> Watching<T> {
    fn new(attempt: &Attempt, value: T) -> Self {
        Self {
            attempt: attempt.id,
            generation: attempt.scope.generation,
            next_poll: Instant::now(),
            value,
        }
    }
}

#[derive(Clone, Copy)]
struct CheckoutPoll {
    deadline: Instant,
    next_poll: Instant,
    expires_at: u64,
}

impl CheckoutPoll {
    fn new(expires_at: u64) -> Self {
        let now = Instant::now();
        Self {
            deadline: now + CHECKOUT_LIMIT,
            next_poll: now + CHECKOUT_POLL,
            expires_at,
        }
    }

    fn expired(&self, now: Instant, wall: u64) -> bool {
        now >= self.deadline || wall >= self.expires_at
    }
}

#[derive(Clone, Copy)]
struct Generation {
    generation: u64,
    scope: Scope,
}

impl Generation {
    fn matches(self, state: &State) -> bool {
        !state.stopped && self.generation == state.generation && self.scope == state.scope
    }

    fn live(self, shared: &Shared) -> bool {
        let vault = lock(&shared.vault);
        let current = match self.scope {
            Scope::Vault(epoch) => vault
                .as_ref()
                .is_some_and(|vault| !vault.is_locked() && vault.epoch() == epoch),
            Scope::FirstRun => vault.is_none(),
            Scope::Locked => false,
        };
        drop(vault);
        current && self.matches(&shared.state())
    }

    fn session_live(self, shared: &Shared) -> bool {
        let epoch = shared.session.epoch();
        let same = match self.scope {
            Scope::Vault(expected) => epoch == Some(expected),
            Scope::FirstRun => epoch.is_some() && shared.session.start_epoch() == epoch,
            Scope::Locked => false,
        };
        same && self.matches(&shared.state())
    }

    fn check(self, shared: &Shared) -> Result<()> {
        if self.live(shared) {
            Ok(())
        } else {
            Err(DeskError::changed())
        }
    }
}

#[derive(Clone)]
struct Attempt {
    shared: Arc<Shared>,
    scope: Generation,
    id: u64,
}

impl Attempt {
    fn active(&self, state: &State) -> bool {
        self.scope.matches(state)
            && state
                .flow
                .as_ref()
                .is_some_and(|flow| flow.wire.attempt == self.id)
    }

    fn check(&self) -> Result<()> {
        self.scope.check(&self.shared)?;
        if self.active(&self.shared.state()) {
            Ok(())
        } else {
            Err(DeskError::cancelled())
        }
    }

    fn change(&self, change: impl FnOnce(&mut Flow)) -> bool {
        let mut state = self.shared.state();
        if !self.active(&state) {
            return false;
        }
        change(state.flow.as_mut().expect("active flow"));
        drop(state);
        self.shared.changed();
        true
    }

    fn complete(&self, result: Result<()>) {
        self.change(|flow| flow.finish(result));
    }

    fn commit(&self) -> Result<()> {
        self.check()?;
        let mut state = self.shared.state();
        if !self.active(&state) {
            return Err(DeskError::cancelled());
        }
        let flow = state.flow.as_mut().expect("active flow");
        flow.committing = true;
        flow.step("working");
        drop(state);
        self.shared.changed();
        Ok(())
    }

    fn authorize(
        &self,
        gate: &OwnerGate,
        action: &OwnerAction,
        waiting: &[String],
    ) -> Result<OwnerProof> {
        let deadline = check_deadline(&self.shared.prompt);
        let epoch = self.scope.scope.epoch()?;
        self.check()?;
        let cancel = {
            let mut state = self.shared.state();
            if !self.active(&state) {
                return Err(DeskError::cancelled());
            }
            let flow = state.flow.as_mut().expect("active flow");
            flow.step("owner_check");
            flow.wire.waiting_change_vault = waiting.first().map(|name| view::plain(name));
            flow.wire.waiting_change_count = (!waiting.is_empty()).then_some(waiting.len() as u64);
            flow.cancel.clone()
        };
        self.shared.changed();
        let attempt = self.clone();
        let result = authorize_prompted(
            &self.shared.prompt,
            gate,
            action,
            Arc::new(PromptContext {
                attempt: self.id,
                subject: "account",
                question: None,
                item: None,
                deadline,
                still_shown: Box::new(move || attempt.check().is_ok()),
            }),
            true,
            &cancel,
            || Ok(()),
        );
        self.check()?;
        let proof = result.map_err(|error| {
            // The prompt ends a check at its deadline as a cancel. Tell the two apart.
            let timed_out = crate::broker::approvals::owner_window::sleep_inclusive_now()
                .is_some_and(|now| now >= deadline);
            if timed_out
                && matches!(
                    error,
                    OwnerAuthError::Cancelled | OwnerAuthError::TouchIdCancelled
                )
            {
                DeskError::expired()
            } else {
                error.into()
            }
        })?;
        proof
            .check(action, &epoch)
            .map_err(ConnectError::OwnerCheck)?;
        Ok(proof)
    }

    fn show_code(
        &self,
        kind: SecretKind,
        code: Zeroizing<String>,
        expires_at: u64,
        deleted: Option<u64>,
    ) {
        self.change(|flow| {
            flow.committing = false;
            flow.step("show_code");
            flow.wire.expires_at = Some(expires_at);
            flow.wire.deleted_copies = deleted;
            flow.secret = Some(Secret {
                kind,
                deadline: Instant::now()
                    + CODE_LIFETIME.min(Duration::from_secs(expires_at.saturating_sub(unix_now()))),
                code,
            });
        });
    }
}

struct Local {
    store: Arc<dyn DeviceKeyStore>,
    path: PathBuf,
}

impl Local {
    fn of(session: &AccountSession) -> Result<Self> {
        let store = session.store().ok_or(ConnectError::KeychainUnavailable)?;
        let path = session.path().ok_or(ConnectError::Local)?;
        Ok(Self { store, path })
    }

    fn check_file(&self, expected: &FileState) -> Result<()> {
        if FileState::read(&self.path) == *expected {
            Ok(())
        } else {
            Err(DeskError::changed())
        }
    }
}

impl Worker {
    fn generation(&self) -> Generation {
        let state = self.shared.state();
        Generation {
            generation: state.generation,
            scope: state.scope,
        }
    }

    fn attempt(&self, scope: Generation, id: u64) -> Attempt {
        Attempt {
            shared: Arc::clone(&self.shared),
            scope,
            id,
        }
    }

    fn client(&self) -> Result<ConnectClient> {
        match self.shared.origin.as_deref() {
            Some(origin) => ConnectClient::new(origin),
            None => ConnectClient::configured(),
        }
        .map_err(Into::into)
    }

    fn execute(&mut self, job: Job) {
        let scope = Generation {
            generation: job.generation,
            scope: job.scope,
        };
        *lock(&self.shared.host) = Arc::downgrade(&job.host);
        self.reconcile(scope);
        if scope.check(&self.shared).is_err() {
            self.clear_auxiliary(&job.command);
            return;
        }

        // If a join was cancelled just before another request started, send its
        // best-effort cancellation first. Only the worker makes account requests.
        self.retire_join(scope);
        match job.command {
            Command::Begin(id, action) => {
                let attempt = self.attempt(scope, id);
                let changes_account = !matches!(
                    action,
                    Action::Plans | Action::Checkout { .. } | Action::Portal | Action::Join { .. }
                );
                match attempt
                    .check()
                    .and_then(|()| self.begin(&job.host, &attempt, action))
                {
                    Ok(()) if changes_account => self.feed(|feed| feed.wake()),
                    Ok(()) => {}
                    Err(error) => attempt.complete(Err(error)),
                }
            }
            Command::Decide {
                attempt,
                join,
                confirm,
            } => {
                let attempt = self.attempt(scope, attempt);
                let result = self.decide(&job.host, &attempt, &join, confirm);
                self.link = None;
                let woke = result.is_ok();
                attempt.complete(result);
                self.next_refresh = Instant::now();
                if woke {
                    self.feed(|feed| feed.wake());
                }
            }
            Command::Seen(id) => {
                let attempt = id.map(|id| self.attempt(scope, id));
                let result = self.seen(scope, attempt.as_ref());
                self.shared.state().auxiliary_pending = false;
                if let Some(attempt) = attempt {
                    attempt.complete(result);
                } else {
                    self.shared.changed();
                }
            }
            Command::Refresh { sign_in } => {
                if sign_in && let Some(ticket) = self.shared.session.retry() {
                    self.shared.changed();
                    if scope.live(&self.shared) {
                        self.shared.session.open_now(ticket);
                    }
                }
                self.refresh(scope);
                self.shared.state().auxiliary_pending = false;
                self.shared.changed();
            }
        }
    }

    /// Change the schedule of the account feed. Only the Host lock is taken.
    fn feed(&self, change: impl FnOnce(&mut super::super::feed::Feed)) {
        let Some(host) = lock(&self.shared.host).upgrade() else {
            return;
        };
        let mut host = lock(&host);
        if let Some(feed) = host.account_feed() {
            change(feed);
        }
        drop(host);
    }

    fn clear_auxiliary(&self, command: &Command) {
        if matches!(command, Command::Seen(_) | Command::Refresh { .. }) {
            self.shared.state().auxiliary_pending = false;
        }
    }

    fn reconcile(&mut self, scope: Generation) {
        if self.generation == Some(scope.generation) {
            return;
        }
        self.generation = Some(scope.generation);
        self.show_step_elsewhere(scope, false);
        self.join = None;
        self.link = None;
        self.checkout = None;
        self.resumed = false;
        self.open = false;
        self.next_refresh = Instant::now();
        if scope.live(&self.shared)
            && let Ok(local) = Local::of(&self.shared.session)
        {
            self.read_file(scope, &local.path);
        }
    }

    fn maintain(&mut self) {
        let scope = self.generation();
        self.reconcile(scope);
        if !scope.live(&self.shared) {
            return;
        }
        self.retire_join(scope);
        if self.shared.state().expire_secret() {
            self.shared.changed();
        }
        if self.join.is_some() {
            self.poll_join(scope);
            return;
        }
        if self.link.is_some() {
            self.poll_link(scope);
            return;
        }
        if self.checkout.is_some() {
            self.poll_checkout(scope);
            return;
        }
        if !self.resumed && self.shared.state().flow.is_none() {
            self.resumed = true;
            self.resume(scope);
        }
        let open = self.shared.session.is_open();
        if open && (!self.open || self.next_refresh <= Instant::now()) {
            self.refresh(scope);
        } else if open != self.open {
            self.shared.changed();
        }
        self.open = open;
    }

    fn retire_join(&mut self, scope: Generation) {
        let retired = self.join.as_ref().is_some_and(|join| {
            !self
                .attempt(scope, join.attempt)
                .active(&self.shared.state())
        });
        if retired
            && let Some(join) = self.join.take()
            && join.generation == scope.generation
            && scope.live(&self.shared)
        {
            self.suppress_resume = true;
            let _ = join.value.cancel();
            self.shared.session.end_start();
        }
    }

    fn read_file(&self, scope: Generation, path: &Path) {
        if !scope.live(&self.shared) {
            return;
        }
        let actual = FileState::read(path);
        let mut state = self.shared.state();
        if !scope.matches(&state) || actual == state.file {
            return;
        }
        let same_account = actual
            .local()
            .zip(state.file.local())
            .is_some_and(|(new, old)| {
                new.account_id == old.account_id
                    && new.device_id == old.device_id
                    && new.public_key == old.public_key
            });
        if !same_account {
            state.view = None;
            state.unreachable = false;
        }
        state.file = actual;
        drop(state);
        self.shared.changed();
    }

    fn refresh(&mut self, scope: Generation) {
        self.next_refresh = Instant::now() + RETRY;
        let Ok(local) = Local::of(&self.shared.session) else {
            return;
        };
        self.read_file(scope, &local.path);
        if !self.shared.session.is_open() {
            if !self.suppress_resume {
                self.resume(scope);
            }
            return;
        }
        let checked_at = unix_now();
        let result = self.with_account(scope, |account| account.view());
        self.read_file(scope, &local.path);
        let mut state = self.shared.state();
        if !scope.matches(&state) {
            return;
        }
        match result {
            Ok(account) => {
                self.next_refresh = Instant::now() + REFRESH;
                state.view = Some(View {
                    account,
                    checked_at,
                });
                state.unreachable = false;
            }
            Err(_) => state.unreachable = true,
        }
        drop(state);
        self.shared.changed();
    }

    fn with_account<T>(
        &self,
        scope: Generation,
        work: impl FnOnce(&mut ConnectAccount) -> std::result::Result<T, ConnectError>,
    ) -> Result<T> {
        scope.check(&self.shared)?;
        self.shared
            .session
            .with_account(|account| {
                // The account slot is held here. The before-lock push can hold
                // the vault slot, so use the session marker without taking that slot.
                if !scope.session_live(&self.shared) {
                    return Err(ConnectError::Cancelled);
                }
                work(account)
            })
            .map_err(Into::into)
    }

    fn with_attempt<T>(
        &self,
        attempt: &Attempt,
        work: impl FnOnce(&mut ConnectAccount) -> std::result::Result<T, ConnectError>,
    ) -> Result<T> {
        attempt.check()?;
        self.with_account(attempt.scope, |account| {
            if !attempt.active(&self.shared.state()) {
                return Err(ConnectError::Cancelled);
            }
            work(account)
        })
    }

    fn install(&self, scope: Generation, local: &Local, account: ConnectAccount, epoch: [u8; 32]) {
        if scope.live(&self.shared) {
            self.shared.session.install(account, Some(epoch));
            self.read_file(scope, &local.path);
        }
    }

    fn session_epoch(&self, scope: Generation) -> Result<[u8; 32]> {
        scope.check(&self.shared)?;
        let epoch = match scope.scope {
            Scope::Vault(epoch) => {
                if self.shared.session.epoch() != Some(epoch) {
                    // Host normally follows on its poll tick. No account is read here;
                    // a pending creation or join has no account file to open.
                    if let Follow::Read(ticket) = self.shared.session.follow(Some(epoch)) {
                        self.shared.session.open_now(ticket);
                    }
                }
                Some(epoch)
            }
            Scope::FirstRun => {
                // The empty vault slot of a lock click that pushes looks like a first
                // run. The start step would close the account session of that push.
                let host = lock(&self.shared.host).upgrade();
                if host.is_some_and(|host| Scope::of(&lock(&host)) != Scope::FirstRun) {
                    return Err(DeskError::changed());
                }
                if let Follow::Read(ticket) = self.shared.session.open_for_start() {
                    self.shared.session.open_now(ticket);
                }
                self.shared.session.start_epoch()
            }
            Scope::Locked => None,
        };
        let epoch = epoch.ok_or_else(DeskError::locked)?;
        if scope.live(&self.shared) && self.shared.session.epoch() == Some(epoch) {
            Ok(epoch)
        } else {
            // A lock or vault open took priority over the start step.
            self.shared.session.end_start();
            Err(DeskError::changed())
        }
    }

    fn resume(&mut self, scope: Generation) {
        if self
            .shared
            .state()
            .flow
            .as_ref()
            .is_some_and(|flow| !flow.terminal())
        {
            return;
        }
        let Ok(local) = Local::of(&self.shared.session) else {
            return;
        };
        if !scope.live(&self.shared) || self.shared.state().file != FileState::Empty {
            return;
        }
        // A step whose key is in another vault waits for that vault, without a failure here.
        if local.store.missing() == ConnectError::KeyInOtherVault
            && let Ok(signer) = AccountSigner::open(local.store.as_ref())
        {
            let elsewhere = matches!(scope.scope, Scope::Vault(_))
                && step_in_other_vault(local.store.as_ref(), &local.path, signer.as_ref());
            self.show_step_elsewhere(scope, elsewhere);
            if elsewhere || signer.is_none() {
                return;
            }
        }
        if !self.suppress_resume && crate::connect::has_pending_join(&local.path) {
            if let Some(attempt) = self.resume_attempt(scope, "join") {
                let result = self.resume_join(&attempt, &local);
                if let Err(error) = result {
                    attempt.complete(Err(error));
                }
            }
        } else if matches!(scope.scope, Scope::Vault(_))
            && crate::connect::has_pending_recovery(&local.path)
            && let Some(attempt) = self.resume_attempt(scope, "recover")
        {
            let result = self.resume_recovery(&attempt, &local);
            if let Err(error) = result {
                attempt.complete(Err(error));
            }
        }
    }

    fn show_step_elsewhere(&self, scope: Generation, elsewhere: bool) {
        let mut state = self.shared.state();
        if scope.matches(&state) && state.step_elsewhere != elsewhere {
            state.step_elsewhere = elsewhere;
            drop(state);
            self.shared.changed();
        }
    }

    /// Whether the key of the account, or of a step that waits without an account `file`,
    /// is in another vault.
    fn key_elsewhere(&self, file: &FileState, local: &Local) -> bool {
        match file {
            FileState::Current(_) => {
                self.shared.session.state() == SessionState::Removed(ConnectError::KeyInOtherVault)
            }
            FileState::Empty => AccountSigner::open(local.store.as_ref()).is_ok_and(|signer| {
                step_in_other_vault(local.store.as_ref(), &local.path, signer.as_ref())
            }),
            _ => false,
        }
    }

    fn resume_attempt(&self, scope: Generation, kind: &str) -> Option<Attempt> {
        let mut state = self.shared.state();
        if !scope.matches(&state) || state.flow.as_ref().is_some_and(|flow| !flow.terminal()) {
            return None;
        }
        let id = state.reserve(kind);
        drop(state);
        self.shared.changed();
        Some(self.attempt(scope, id))
    }
}

impl Worker {
    fn begin(&mut self, host: &Arc<Mutex<Host>>, attempt: &Attempt, action: Action) -> Result<()> {
        let local = Local::of(&self.shared.session)?;
        let result = self.run_action(host, attempt, &local, action);
        self.read_file(attempt.scope, &local.path);
        result
    }

    fn run_action(
        &mut self,
        host: &Arc<Mutex<Host>>,
        attempt: &Attempt,
        local: &Local,
        action: Action,
    ) -> Result<()> {
        match action {
            Action::Create { name, device } => {
                let epoch = self.session_epoch(attempt.scope)?;
                let client = self.client()?;
                attempt.commit()?;
                let (account, code) =
                    create(client, local.store.as_ref(), &local.path, &name, &device)?;
                self.install(attempt.scope, local, account, epoch);
                attempt.show_code(
                    SecretKind::Recovery,
                    code.words(),
                    unix_now() + CODE_LIFETIME.as_secs(),
                    None,
                );
            }
            Action::Join { code, device } => {
                let hash = crate::connect::LinkCode::parse(&code).map(|code| code.link_hash());
                let same = hash.is_some() && hash == self.last_join_hash;
                self.suppress_resume = false;
                if (same || code.trim().is_empty()) && crate::connect::has_pending_join(&local.path)
                {
                    self.resume_join(attempt, local)?;
                } else {
                    self.session_epoch(attempt.scope)?;
                    let client = self.client()?;
                    attempt.check()?;
                    let request =
                        start_join(client, local.store.as_ref(), &local.path, &code, &device)?;
                    self.last_join_hash = hash;
                    self.watch_join(attempt, request);
                }
            }
            Action::Recover {
                account_id,
                code,
                device,
            } => {
                let epoch = self.session_epoch(attempt.scope)?;
                let client = self.client()?;
                let file = FileState::read(&local.path);
                if file != FileState::Empty {
                    return Err(ConnectError::AccountExists.into());
                }
                let account_id = account_id.trim().to_ascii_lowercase();
                if !crate::connect::words::valid_account_id(&account_id) {
                    return Err(ConnectError::Invalid.into());
                }
                let TypedRecovery::Ready(code) = read_recovery(&code) else {
                    return Err(ConnectError::Invalid.into());
                };
                let action = ConnectAccount::recover_action(&account_id);
                let gate = lock(host).owner_gate();
                let mut proof = attempt.authorize(&gate, &action, &[])?;
                local.check_file(&file)?;
                attempt.commit()?;
                let seed = proof.take_window_seed();
                let (account, recovery, deleted) = ConnectAccount::recover(
                    client,
                    local.store.as_ref(),
                    &local.path,
                    &account_id,
                    &code,
                    &device,
                    proof,
                    &epoch,
                )
                .map_err(recover_error)?;
                self.install(attempt.scope, local, account, epoch);
                attempt.show_code(
                    SecretKind::Recovery,
                    recovery.words(),
                    unix_now() + CODE_LIFETIME.as_secs(),
                    deleted,
                );
                if attempt.check().is_ok()
                    && let Some(seed) = seed
                {
                    seed.apply();
                }
            }
            Action::Plans => {
                let plans = self.with_attempt(attempt, |account| account.client().plans())?;
                attempt.change(|flow| {
                    flow.step("choose");
                    flow.wire.plans = Some(view::offers(&plans));
                });
            }
            Action::Checkout { plan, interval } => {
                let request = CheckoutRequest::new(&plan, &interval, 1);
                let answer = self.with_attempt(attempt, |account| account.checkout(&request))?;
                let expires_at = answer.expires_at.min(unix_now() + CHECKOUT_LIMIT.as_secs());
                let url = https_url(answer.url)?;
                if attempt.change(|flow| {
                    flow.step("open_url");
                    flow.wire.url = Some(url);
                    flow.wire.expires_at = Some(expires_at);
                }) {
                    self.checkout = Some((attempt.id, CheckoutPoll::new(expires_at)));
                }
            }
            Action::Portal => {
                let answer = self.with_attempt(attempt, |account| account.portal())?;
                let url = https_url(answer.url)?;
                attempt.change(|flow| {
                    flow.step("open_url");
                    flow.wire.url = Some(url);
                });
            }
            Action::Link => {
                let link = self.with_attempt(attempt, ConnectAccount::start_link)?;
                let code = Zeroizing::new(link.code().to_owned());
                let expires_at = link.expires_at();
                attempt.show_code(SecretKind::Link, code, expires_at, None);
                if attempt.active(&self.shared.state()) {
                    self.link = Some(Watching::new(attempt, link));
                    self.feed(|feed| feed.watch_for(WATCH_OTHER_DEVICE));
                }
            }
            Action::Remove { device } => self.revoke(host, attempt, local, Some(&device))?,
            Action::SignOut => self.revoke(host, attempt, local, None)?,
            Action::NewCode => self.new_code(host, attempt, local)?,
            Action::Delete => self.delete(host, attempt, local)?,
            Action::Forget => self.forget(host, attempt, local)?,
        }
        Ok(())
    }

    fn resume_join(&mut self, attempt: &Attempt, local: &Local) -> Result<()> {
        self.session_epoch(attempt.scope)?;
        attempt.check()?;
        let request = JoinRequest::resume(local.store.as_ref(), &local.path)?
            .ok_or(ConnectError::JoinRefused)?;
        self.watch_join(attempt, request);
        Ok(())
    }

    fn resume_recovery(&self, attempt: &Attempt, local: &Local) -> Result<()> {
        let epoch = self.session_epoch(attempt.scope)?;
        attempt.commit()?;
        let recovered = ConnectAccount::resume_recovery(local.store.as_ref(), &local.path)?;
        match recovered {
            Some((account, code, deleted)) => {
                self.install(attempt.scope, local, account, epoch);
                if let Some(code) = code {
                    attempt.show_code(
                        SecretKind::Recovery,
                        code.words(),
                        unix_now() + CODE_LIFETIME.as_secs(),
                        deleted,
                    );
                } else {
                    attempt.change(|flow| {
                        flow.wire.deleted_copies = deleted;
                        flow.finish(Ok(()));
                    });
                }
            }
            None => attempt.complete(Ok(())),
        }
        Ok(())
    }

    fn watch_join(&mut self, attempt: &Attempt, request: JoinRequest) {
        attempt.change(|flow| {
            flow.step(if request.words().is_empty() {
                "waiting"
            } else {
                "compare"
            });
            flow.wire.words = (!request.words().is_empty()).then(|| words(request.words()));
            flow.wire.expires_at = Some(request.expires_at());
        });
        // Keep the worker's request until it observes any cancel that arrived
        // during start. It can then send a best-effort cancellation.
        self.join = Some(Watching::new(attempt, request));
        self.feed(|feed| feed.watch_for(WATCH_OTHER_DEVICE));
    }

    fn poll_join(&mut self, scope: Generation) {
        let Some(mut pending) = self.join.take() else {
            return;
        };
        let attempt = self.attempt(scope, pending.attempt);
        if !attempt.active(&self.shared.state()) {
            self.join = Some(pending);
            self.retire_join(scope);
            return;
        }
        if pending.next_poll > Instant::now() {
            self.join = Some(pending);
            return;
        }
        if pending.value.expires_at() <= unix_now() && !pending.value.already_in_account() {
            attempt.complete(Err(DeskError::expired()));
            self.join = Some(pending);
            self.retire_join(scope);
            return;
        }
        // Keep the request for the next round when the session is not ready now.
        let Ok(local) = Local::of(&self.shared.session) else {
            self.join = Some(pending);
            return;
        };
        let Some(epoch) = self.shared.session.epoch() else {
            self.join = Some(pending);
            return;
        };
        if !scope.live(&self.shared) {
            self.join = Some(pending);
            return;
        }
        self.shared
            .polling_join
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let polled = pending.value.poll();
        self.shared
            .polling_join
            .store(false, std::sync::atomic::Ordering::SeqCst);
        match polled {
            Ok(JoinPoll::Confirmed(account)) => {
                // The other device confirmed first. Install the verified account, even
                // if the local UI cancelled while this poll was in progress.
                self.install(scope, &local, *account, epoch);
                self.refresh(scope);
                self.feed(|feed| feed.wake());
                if attempt.check().is_ok() {
                    let has_remote = self.remote_vaults(&attempt);
                    attempt.change(|flow| {
                        flow.wire.has_remote_vaults = Some(has_remote);
                        flow.finish(Ok(()));
                    });
                }
            }
            Ok(JoinPoll::Refused) => attempt.complete(Err(ConnectError::JoinRefused.into())),
            polled => {
                if !attempt.active(&self.shared.state()) {
                    self.join = Some(pending);
                    self.retire_join(scope);
                } else if let Err(error) = polled
                    && !unreachable(&error)
                {
                    attempt.complete(Err(error.into()));
                } else {
                    pending.next_poll = Instant::now() + JOIN_POLL;
                    self.join = Some(pending);
                }
            }
        }
    }

    fn remote_vaults(&self, attempt: &Attempt) -> bool {
        let stores = self.with_attempt(attempt, |account| {
            let origin = account.state().origin.clone();
            account.vault_stores().map(|stores| (origin, stores))
        });
        let Ok((origin, stores)) = stores else {
            return false;
        };
        let Some(host) = lock(&self.shared.host).upgrade() else {
            return false;
        };
        let host = lock(&host);
        let local = view::connect_links(&host, &origin);
        let local: std::collections::BTreeSet<_> =
            local.map(|link| link.team_id.as_str()).collect();
        stores
            .iter()
            .any(|store| !local.contains(store.team_id.as_str()))
    }

    fn poll_link(&mut self, scope: Generation) {
        let Some(link) = self.link.as_ref() else {
            return;
        };
        let attempt = self.attempt(scope, link.attempt);
        if !attempt.active(&self.shared.state()) {
            self.link = None;
            return;
        }
        if link.value.expires_at() <= unix_now() {
            self.link = None;
            attempt.complete(Err(DeskError::expired()));
            return;
        }
        if link.next_poll > Instant::now() {
            return;
        }
        if !self.shared.state().flow.as_ref().is_some_and(|flow| {
            matches!(flow.wire.step.as_str(), "show_code" | "compare" | "waiting")
        }) {
            return;
        }
        let result = self.with_attempt(&attempt, |account| account.pending_joins(&link.value));
        if let Some(link) = self.link.as_mut() {
            link.next_poll = Instant::now() + JOIN_POLL;
        }
        let pending = match result {
            Ok(pending) => pending
                .into_iter()
                .find(|join| join.expires_at > unix_now()),
            Err(error) if matches!(error.code, "network" | "limit" | "unavailable") => return,
            Err(error) => {
                self.link = None;
                attempt.complete(Err(error));
                return;
            }
        };
        let mut state = self.shared.state();
        if !attempt.active(&state) {
            return;
        }
        let flow = state.flow.as_mut().expect("active link");
        // Preserve the row the owner clicked if the command arrived during the poll.
        if !matches!(flow.wire.step.as_str(), "show_code" | "compare" | "waiting")
            || flow.pending == pending
        {
            return;
        }
        if let Some(join) = pending.as_ref() {
            flow.wire.words = Some(words(&join.words));
            flow.wire.join = Some(AccountJoin {
                id: join.join_id.to_string(),
                device: view::plain(&join.device_name),
            });
            flow.step("compare");
        } else {
            flow.wire.words = None;
            flow.wire.join = None;
            flow.step("waiting");
        }
        flow.pending = pending;
        drop(state);
        self.shared.changed();
    }

    fn poll_checkout(&mut self, scope: Generation) {
        let Some((id, poll)) = self.checkout.as_mut() else {
            return;
        };
        let attempt = Attempt {
            shared: Arc::clone(&self.shared),
            scope,
            id: *id,
        };
        if poll.expired(Instant::now(), unix_now()) {
            self.checkout = None;
            attempt.complete(Err(DeskError::expired()));
            return;
        }
        let mut state = self.shared.state();
        if !attempt.active(&state) {
            drop(state);
            self.checkout = None;
            return;
        }
        let flow = state.flow.as_mut().expect("active checkout");
        let observed = flow.wire.step == "open_url" && flow.url_observed;
        if observed {
            flow.step("waiting");
        }
        drop(state);
        if observed {
            self.shared.changed();
        }
        if poll.next_poll > Instant::now() {
            return;
        }
        poll.next_poll = Instant::now() + CHECKOUT_POLL;
        self.refresh(scope);
        if self.shared.state().view.as_ref().is_some_and(|view| {
            view.account.plan.plan.as_deref() == Some("personal")
                && matches!(view.account.plan.status.as_str(), "active" | "trialing")
        }) {
            self.checkout = None;
            attempt.complete(Ok(()));
        }
    }
}

fn sign_out_offline() -> DeskError {
    DeskError::new(
        "network",
        "Apassy Connect cannot be reached. This Mac is still signed in. Try again when you are online.",
    )
}

fn words(words: &str) -> Vec<String> {
    words.split_whitespace().map(str::to_owned).collect()
}

fn https_url(url: String) -> Result<String> {
    if url.starts_with("https://") {
        Ok(url)
    } else {
        Err(ConnectError::BadAnswer.into())
    }
}

pub(super) fn unreachable(error: &ConnectError) -> bool {
    matches!(
        error,
        ConnectError::Offline | ConnectError::Broken | ConnectError::RateLimited(_)
    ) || matches!(error, ConnectError::Refused { status, .. } if *status >= 500)
}

pub fn create(
    client: ConnectClient,
    store: &dyn DeviceKeyStore,
    path: &Path,
    name: &str,
    device: &str,
) -> std::result::Result<(ConnectAccount, crate::connect::RecoveryCode), ConnectError> {
    ConnectAccount::create(client, store, path, name, device)
}

pub fn start_join(
    client: ConnectClient,
    store: &dyn DeviceKeyStore,
    path: &Path,
    code: &str,
    device: &str,
) -> std::result::Result<JoinRequest, ConnectError> {
    JoinRequest::start(client, store, path, code, device)
}

impl Worker {
    fn decide(
        &self,
        host: &Mutex<Host>,
        attempt: &Attempt,
        join: &PendingJoin,
        confirm: bool,
    ) -> Result<()> {
        let local = Local::of(&self.shared.session)?;
        let link = self
            .link
            .as_ref()
            .filter(|link| link.attempt == attempt.id)
            .ok_or_else(DeskError::missing)?;
        if !confirm {
            attempt.commit()?;
            return self.with_attempt(attempt, |account| account.refuse_join(join.join_id));
        }
        let epoch = attempt.scope.scope.epoch()?;
        let file = FileState::read(&local.path);
        let account_id = file
            .local()
            .ok_or(ConnectError::NoAccount)?
            .account_id
            .clone();
        let action = join.owner_action(&account_id);
        let gate = lock(host).owner_gate();
        let mut proof = attempt.authorize(&gate, &action, &[])?;
        local.check_file(&file)?;
        let actual = self.with_attempt(attempt, |account| account.pending_joins(&link.value))?;
        if !actual.iter().any(|candidate| candidate == join)
            || join.expires_at <= unix_now()
            || link.value.expires_at() <= unix_now()
        {
            return Err(DeskError::changed());
        }
        proof
            .check(&action, &epoch)
            .map_err(ConnectError::OwnerCheck)?;
        local.check_file(&file)?;
        attempt.commit()?;
        let seed = proof.take_window_seed();
        self.with_attempt(attempt, |account| {
            if file.local() != Some(account.state()) {
                return Err(ConnectError::NotVerified);
            }
            confirm_join(account, &link.value, join, proof, &epoch)
        })?;
        if attempt.check().is_ok()
            && let Some(seed) = seed
        {
            seed.apply();
        }
        Ok(())
    }

    fn revoke(
        &mut self,
        host: &Mutex<Host>,
        attempt: &Attempt,
        local: &Local,
        target: Option<&str>,
    ) -> Result<()> {
        let epoch = attempt.scope.scope.epoch()?;
        let file = FileState::read(&local.path);
        let current = file.local().ok_or(ConnectError::NoAccount)?;
        let device_id = target.unwrap_or(&current.device_id);
        if target.is_some() && device_id == current.device_id {
            return Err(ConnectError::Invalid.into());
        }
        let device = match self.verified_device(current, device_id) {
            Ok(device) => device,
            Err(error) => {
                // No verified device list yet, for example offline since the start:
                // read it once now.
                self.refresh(attempt.scope);
                match self.verified_device(current, device_id) {
                    Ok(device) => device,
                    Err(_) if self.shared.state().unreachable => {
                        return Err(if target.is_none() {
                            sign_out_offline()
                        } else {
                            DeskError::new(
                                "network",
                                "Apassy Connect cannot be reached. Try again when you are online.",
                            )
                        });
                    }
                    Err(_) => return Err(error),
                }
            }
        };
        if target.is_none() != (device.public_key == current.public_key) {
            return Err(DeskError::changed());
        }
        let waiting = if target.is_none() {
            let cancel = {
                let state = self.shared.state();
                if !attempt.active(&state) {
                    return Err(DeskError::cancelled());
                }
                state.flow.as_ref().expect("active sign out").cancel.clone()
            };
            sync_before_sign_out(host, &current.account_id, &cancel, &self.shared.running)
                .map_err(|error| DeskError::new(error.code, error.message))?
        } else {
            Vec::new()
        };
        let action = self.with_attempt(attempt, |account| {
            if account.state().account_id != current.account_id
                || account.state().device_id != current.device_id
            {
                return Err(ConnectError::NotVerified);
            }
            Ok(account.revoke_action(&device))
        })?;
        let gate = lock(host).owner_gate();
        let mut proof = attempt.authorize(&gate, &action, &waiting)?;
        local.check_file(&file)?;
        if action
            != self.with_attempt(attempt, |account| {
                Ok(account.revoke_action(
                    &self
                        .verified_device(current, device_id)
                        .map_err(|_| ConnectError::NotVerified)?,
                ))
            })?
        {
            return Err(DeskError::changed());
        }
        attempt.commit()?;
        let seed = proof.take_window_seed();
        let result = self.with_attempt(attempt, |account| {
            if file.local() != Some(account.state()) {
                return Err(ConnectError::NotVerified);
            }
            revoke_device(account, &device, proof, &epoch)
        });
        let this = match result {
            Err(error) if target.is_none() && error.code == "network" => {
                return Err(sign_out_offline());
            }
            result => result?,
        };
        if this {
            // The account engine has verified the revoke of this Mac. A server
            // removal or authentication refusal follows the error path above.
            self.shared.session.note(&ConnectError::Revoked);
            attempt.check()?;
            self.shared.session.take_any();
            let forgotten = forget_this_device(local.store.as_ref(), &local.path)?;
            self.forgot(attempt, local, &forgotten)?;
        }
        if attempt.check().is_ok()
            && let Some(seed) = seed
        {
            seed.apply();
        }
        attempt.complete(Ok(()));
        self.next_refresh = Instant::now();
        Ok(())
    }

    fn verified_device(&self, current: &AccountState, device_id: &str) -> Result<DeviceView> {
        self.shared
            .state()
            .view
            .as_ref()
            .filter(|view| {
                view.account.account_id == current.account_id && view.account.list_verified
            })
            .and_then(|view| {
                view.account
                    .devices
                    .iter()
                    .find(|device| {
                        device.device_id == device_id
                            && device.verified
                            && current.known.contains(&device.public_key)
                    })
                    .cloned()
            })
            .ok_or_else(|| {
                DeskError::new("not_ready", "Check the account device list and try again.")
            })
    }

    fn new_code(&mut self, host: &Mutex<Host>, attempt: &Attempt, local: &Local) -> Result<()> {
        let epoch = attempt.scope.scope.epoch()?;
        let file = FileState::read(&local.path);
        let action =
            self.with_attempt(attempt, |account| Ok(account.new_recovery_code_action()))?;
        let gate = lock(host).owner_gate();
        let mut proof = attempt.authorize(&gate, &action, &[])?;
        local.check_file(&file)?;
        attempt.commit()?;
        let seed = proof.take_window_seed();
        let code = self.with_attempt(attempt, |account| {
            if file.local() != Some(account.state()) || account.new_recovery_code_action() != action
            {
                return Err(ConnectError::NotVerified);
            }
            account.new_recovery_code(proof, &epoch)
        })?;
        if attempt.check().is_ok()
            && let Some(seed) = seed
        {
            seed.apply();
        }
        attempt.show_code(
            SecretKind::Recovery,
            code.code.words(),
            unix_now() + CODE_LIFETIME.as_secs(),
            None,
        );
        self.next_refresh = Instant::now();
        Ok(())
    }

    fn delete(&mut self, host: &Mutex<Host>, attempt: &Attempt, local: &Local) -> Result<()> {
        let epoch = attempt.scope.scope.epoch()?;
        let file = FileState::read(&local.path);
        let action = self.with_attempt(attempt, |account| {
            if file.local() != Some(account.state()) {
                return Err(ConnectError::NotVerified);
            }
            Ok(account.delete_action())
        })?;
        let current = file.local().ok_or(ConnectError::NoAccount)?;
        // Other people block the deletion: a vault of the account that is shared, or a
        // vault of another account shared with it (on any device of the account).
        if current
            .stores
            .iter()
            .any(|store| !store.is_own() || !store.members.is_empty())
        {
            return Err(DeskError::new(
                "group_not_empty",
                "This vault is shared. You cannot change this here yet.",
            ));
        }
        let has_group = self.shared.state().view.as_ref().is_some_and(|view| {
            view.account.account_id == current.account_id && view.account.group.is_some()
        });
        if has_group
            && self
                .with_attempt(attempt, ConnectAccount::group)?
                .is_some_and(|group| {
                    group
                        .members
                        .iter()
                        .any(|member| member.account_id != current.account_id)
                })
        {
            return Err(DeskError::new(
                "group_not_empty",
                "Remove the other people first.",
            ));
        }
        let gate = lock(host).owner_gate();
        let mut proof = attempt.authorize(&gate, &action, &[])?;
        local.check_file(&file)?;
        attempt.commit()?;
        let account = self.shared.session.take().ok_or(ConnectError::SignedOut)?;
        if let Err(error) = attempt.check() {
            let _ = self.shared.session.install(account, Some(epoch));
            return Err(error);
        }
        if file.local() != Some(account.state()) || action != account.delete_action() {
            let _ = self.shared.session.install(account, Some(epoch));
            return Err(DeskError::changed());
        }
        let seed = proof.take_window_seed();
        let forgotten = match delete_account(account, local.store.as_ref(), proof, &epoch) {
            Ok(forgotten) => forgotten,
            Err(error) => {
                // The engine used up the account. While the account file and key stay
                // (Connect did not take the delete), open them again for this session.
                self.reopen(attempt.scope, local);
                return Err(error.into());
            }
        };
        self.forgot(attempt, local, &forgotten)?;
        if attempt.check().is_ok()
            && let Some(seed) = seed
        {
            seed.apply();
        }
        attempt.complete(Ok(()));
        Ok(())
    }

    /// Open the account again after a step took it from the session and failed.
    fn reopen(&mut self, scope: Generation, local: &Local) {
        if scope.live(&self.shared)
            && matches!(FileState::read(&local.path), FileState::Current(_))
            && let Some(ticket) = self.shared.session.retry()
        {
            self.shared.session.open_now(ticket);
        }
        self.read_file(scope, &local.path);
        self.next_refresh = Instant::now();
        self.shared.changed();
    }

    fn forget(&mut self, host: &Mutex<Host>, attempt: &Attempt, local: &Local) -> Result<()> {
        let epoch = attempt.scope.scope.epoch()?;
        let file = FileState::read(&local.path);
        let forgotten = match &file {
            FileState::Old(_) => {
                let gate = lock(host).owner_gate();
                let mut proof =
                    attempt.authorize(&gate, &OwnerAction::ForgetOldConnectAccount, &[])?;
                local.check_file(&file)?;
                attempt.commit()?;
                self.shared.session.take_any();
                attempt.check()?;
                let seed = proof.take_window_seed();
                let forgotten =
                    forget_old_account_file(local.store.as_ref(), &local.path, proof, &epoch)?;
                if attempt.check().is_ok()
                    && let Some(seed) = seed
                {
                    seed.apply();
                }
                forgotten
            }
            // Connect did not remove this Mac: only a fresh owner check forgets the account.
            _ if self.key_elsewhere(&file, local) => {
                let gate = lock(host).owner_gate();
                let mut proof =
                    attempt.authorize(&gate, &OwnerAction::ForgetOldConnectAccount, &[])?;
                local.check_file(&file)?;
                if !self.key_elsewhere(&file, local) {
                    return Err(DeskError::changed());
                }
                attempt.commit()?;
                let seed = proof.take_window_seed();
                let forgotten =
                    forget_without_key(local.store.as_ref(), &local.path, proof, &epoch)?;
                if attempt.check().is_ok()
                    && let Some(seed) = seed
                {
                    seed.apply();
                }
                self.show_step_elsewhere(attempt.scope, false);
                forgotten
            }
            FileState::Current(_)
                if matches!(self.shared.session.state(), SessionState::Removed(_)) =>
            {
                attempt.commit()?;
                self.shared.session.take_any();
                attempt.check()?;
                if !matches!(self.shared.session.state(), SessionState::Removed(_)) {
                    return Err(DeskError::changed());
                }
                local.check_file(&file)?;
                forget_this_device(local.store.as_ref(), &local.path)?
            }
            _ => return Err(ConnectError::Invalid.into()),
        };
        self.forgot(attempt, local, &forgotten)?;
        attempt.complete(Ok(()));
        Ok(())
    }

    fn forgot(&self, attempt: &Attempt, local: &Local, forgotten: &Forgotten) -> Result<()> {
        attempt.check()?;
        self.shared.session.forget();
        let mut vault = lock(&self.shared.vault);
        let epoch = attempt.scope.scope.epoch()?;
        if let Some(vault) = vault
            .as_mut()
            .filter(|vault| !vault.is_locked() && vault.epoch() == epoch)
        {
            drop_account_rows(vault, forgotten).map_err(|_| ConnectError::Local)?;
        }
        drop(vault);
        self.read_file(attempt.scope, &local.path);
        (self.shared.wake)(Topic::Devices);
        (self.shared.wake)(Topic::Sync);
        Ok(())
    }

    fn seen(&mut self, scope: Generation, attempt: Option<&Attempt>) -> Result<()> {
        let local = Local::of(&self.shared.session)?;
        if let Some(attempt) = attempt {
            attempt.commit()?;
            self.with_attempt(attempt, ConnectAccount::recovery_code_seen)?;
        } else {
            let key = self
                .shared
                .state()
                .view
                .as_ref()
                .and_then(|view| view.account.recovery_changed.as_ref())
                .map(|changed| changed.recovery_key.clone())
                .ok_or_else(DeskError::missing)?;
            self.with_account(scope, |account| account.recovery_change_seen(&key))?;
        }
        self.read_file(scope, &local.path);
        self.next_refresh = Instant::now();
        Ok(())
    }
}

pub fn confirm_join(
    account: &mut ConnectAccount,
    link: &DeviceLink,
    join: &PendingJoin,
    proof: OwnerProof,
    epoch: &[u8; 32],
) -> std::result::Result<String, ConnectError> {
    account
        .confirm_join(link, join, proof, epoch)
        .map(|device| device.name)
}

pub fn revoke_device(
    account: &mut ConnectAccount,
    device: &DeviceView,
    proof: OwnerProof,
    epoch: &[u8; 32],
) -> std::result::Result<bool, ConnectError> {
    account
        .revoke(device, proof, epoch)
        .map(|outcome| outcome.this_device)
}

pub fn delete_account(
    account: ConnectAccount,
    store: &dyn DeviceKeyStore,
    proof: OwnerProof,
    epoch: &[u8; 32],
) -> std::result::Result<Forgotten, ConnectError> {
    account
        .delete(store, proof, epoch)
        .map(|(_, forgotten)| forgotten)
}

/// Connect answers `403` to a recovery with a wrong account ID or recovery code, and
/// while a device of the account is still live. The owner corrects the input: it is
/// `invalid_input`, not `unavailable`.
fn recover_error(error: ConnectError) -> DeskError {
    match error {
        ConnectError::Forbidden => DeskError::new(
            "invalid_input",
            "Apassy Connect refused the recovery. Check the account ID and the recovery code. A recovery works only when no device of the account is left.",
        ),
        other => other.into(),
    }
}
