//! Supplies the native sync worker with the open account's verified policy.
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, PoisonError, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::connect::{AccountSession, ConnectAccount, ConnectError, ListedSigners, ShareStatus};
use crate::host::devices::sync_words::problem;
use crate::host::sync::notices::ShareNotice;
use crate::host::sync_worker::UiStatus;
use crate::host::{Host, Topic, Waker};
use crate::sync::{RelaySync, StoreDeleted, StorePlan, SyncError};
use crate::vaults::RelayLink;

use super::shared::{self, HeadChecks, is_unlisted_signer};

const REFRESH: Duration = Duration::from_secs(30 * 60);
const WATCH: Duration = Duration::from_secs(15);
const RETRY: Duration = Duration::from_secs(60);
/// The shares are read at most this often while an owner window is visible (egui reads
/// them every minute only while Settings › Connect shows; any visible window counts here).
const VISIBLE_SHARES: Duration = Duration::from_secs(5 * 60);

#[derive(Clone, PartialEq, Eq)]
struct Session {
    epoch: [u8; 32],
    key: String,
}

impl Session {
    fn is_current(&self, account: &AccountSession) -> bool {
        account.epoch() == Some(self.epoch)
            && account
                .signer()
                .is_some_and(|signer| signer.public_key_b64u() == self.key)
    }
}

#[derive(Clone)]
struct Linked {
    id: String,
    link: RelayLink,
    relay: RelaySync,
}

struct Job {
    session: Session,
    relays: Vec<Linked>,
    refresh: bool,
    shares: bool,
    /// Set by [`Feed::clear`] (a lock, another session): no further request of this job.
    cancel: Arc<AtomicBool>,
}

struct Prepared {
    targets: Vec<Target>,
    listed: ListedSigners,
    signed_endings: Vec<String>,
    seen: u64,
}

struct Target {
    linked: Linked,
    deleted: Option<StoreDeleted>,
    foreign_store: bool,
}

impl Prepared {
    /// What [`Feed::poll`] hands to the relays is the same as in `other`. Each job sends
    /// one, also a plain read of the shares, and the same again changes nothing.
    fn same_as(&self, other: &Self) -> bool {
        self.listed == other.listed
            && self.signed_endings == other.signed_endings
            && self.targets.len() == other.targets.len()
            && self.targets.iter().zip(&other.targets).all(|(a, b)| {
                a.linked.id == b.linked.id
                    && a.linked.link == b.linked.link
                    && a.deleted == b.deleted
                    && a.foreign_store == b.foreign_store
            })
    }
}

enum Reply {
    Prepared(Session, Prepared),
    Done {
        session: Session,
        plan: Result<Option<StorePlan>, ConnectError>,
        shares: Option<Box<ShareStatus>>,
    },
}

/// A refresh can wait for Connect while the host continues to serve requests.
pub struct Feed {
    requests: mpsc::Sender<Job>,
    replies: mpsc::Receiver<Reply>,
    thread: JoinHandle<()>,
    active: bool,
    session: Option<Session>,
    prepared: Option<Prepared>,
    listed: Option<ListedSigners>,
    seen: u64,
    plan: Option<StorePlan>,
    next: Option<Instant>,
    next_shares: Option<Instant>,
    shares_at: Option<Instant>,
    watched_until: Option<Instant>,
    visible: bool,
    /// The cancel flag of the jobs of this session ([`Job::cancel`]).
    cancel: Arc<AtomicBool>,
    needs_refresh: bool,
    relays: BTreeMap<String, RelayLink>,
    checks: HeadChecks,
    shares: Option<Box<ShareStatus>>,
    /// How many share reads [`Self::poll`] took. For tests.
    share_reads: u64,
}

impl Feed {
    pub(crate) fn spawn(account: Arc<AccountSession>, wake: Waker) -> Self {
        let (requests, jobs) = mpsc::channel::<Job>();
        let (send, replies) = mpsc::channel();
        let thread = thread::Builder::new()
            .name("apassy-connect-feed".into())
            .spawn(move || {
                for job in jobs {
                    let session = job.session.clone();
                    let reply = |value| {
                        if send.send(value).is_ok() {
                            wake(Topic::Connect);
                        }
                    };
                    let (plan, shares) = run(&account, job, &reply);
                    reply(Reply::Done {
                        session,
                        plan,
                        shares,
                    });
                }
            })
            .expect("start Connect feed");
        Self {
            requests,
            replies,
            thread,
            active: false,
            session: None,
            prepared: None,
            listed: None,
            seen: 0,
            plan: None,
            next: None,
            next_shares: None,
            shares_at: None,
            watched_until: None,
            visible: false,
            cancel: Arc::new(AtomicBool::new(false)),
            needs_refresh: false,
            relays: BTreeMap::new(),
            checks: HeadChecks::default(),
            shares: None,
            share_reads: 0,
        }
    }

    /// How many share reads the feed took. For tests.
    #[doc(hidden)]
    pub fn share_reads(&self) -> u64 {
        self.share_reads
    }

    /// No job of the feed runs or waits: the last poll took its answer and started none.
    /// For tests.
    #[doc(hidden)]
    pub fn is_idle(&self) -> bool {
        !self.active
    }

    /// Ask the feed to refresh on its next poll.
    pub fn wake(&mut self) {
        self.next = None;
        self.next_shares = None;
    }

    /// Refresh the account every 15 seconds for the duration of a device action.
    pub fn watch_for(&mut self, duration: Duration) {
        self.watched_until = Some(Instant::now() + duration);
        self.wake();
    }

    /// Select how often the feed reads shares: every 5 minutes while an owner window is
    /// visible, every 30 minutes otherwise. A window that appears brings the next read
    /// forward, but never to less than 5 minutes after the last one, so windows that
    /// flicker send no requests.
    pub(crate) fn set_visible(&mut self, visible: bool) -> bool {
        if self.visible == visible {
            return false;
        }
        self.visible = visible;
        if visible {
            self.next_shares = self
                .next_shares
                .zip(self.shares_at)
                .map(|(next, at)| next.min(at + VISIBLE_SHARES));
        }
        true
    }

    pub(crate) fn stop(self) -> JoinHandle<()> {
        self.thread
    }

    pub(crate) fn clear(&mut self, host: &Host) {
        // The job on its way sends no further request; the next session gets a new flag.
        self.cancel.store(true, Ordering::SeqCst);
        self.cancel = Arc::new(AtomicBool::new(false));
        let relays = host
            .sync
            .relay_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for relay in relays.values() {
            if relay.uses_account_key() {
                relay.forget();
            }
            relay.set_account_signers(None);
            relay.set_account_signer(None);
            relay.set_store_plan(None);
        }
        host.sync.worker.set_account(None);
        self.session = None;
        self.prepared = None;
        self.listed = None;
        self.plan = None;
        self.shares = None;
        self.relays.clear();
        // Keep the quiet time for a head across locks.
        self.wake();
    }

    /// The replies of the jobs: whether the relays need the account again, whether that
    /// starts the sync schedule again, and whether the shares were read.
    fn take_replies(&mut self) -> Taken {
        let mut taken = Taken::default();
        while let Ok(reply) = self.replies.try_recv() {
            match reply {
                Reply::Prepared(session, prepared) if Some(&session) == self.session.as_ref() => {
                    // Start with the account in the slot, after any earlier
                    // session finished. Its last published policy can be stale.
                    if self.prepared.is_none() {
                        self.seen = prepared.seen;
                        self.listed = Some(prepared.listed.clone());
                    }
                    // Each job sends one: the relays get it again, but the same one does
                    // not start the schedule again.
                    taken.changed = true;
                    taken.restart |= !self
                        .prepared
                        .as_ref()
                        .is_some_and(|before| before.same_as(&prepared));
                    self.prepared = Some(prepared);
                }
                Reply::Done {
                    session,
                    plan,
                    shares,
                } => {
                    self.active = false;
                    if Some(&session) != self.session.as_ref() {
                        continue;
                    }
                    match plan {
                        Ok(Some(plan)) => {
                            let new = self.plan != Some(plan);
                            taken.changed |= new;
                            taken.restart |= new;
                            self.plan = Some(plan);
                        }
                        Err(_) => {
                            let retry = Instant::now() + RETRY;
                            self.next = self.next.map(|next| next.min(retry));
                            self.next_shares = self.next_shares.map(|next| next.min(retry));
                        }
                        Ok(None) => {}
                    }
                    if let Some(shares) = shares {
                        taken.shares_read = true;
                        taken.changed |= self.shares.as_ref() != Some(&shares);
                        // Each read has new read times; only other news restarts.
                        taken.restart |= !self
                            .shares
                            .as_ref()
                            .is_some_and(|before| same_shares(before, &shares));
                        self.shares = Some(shares);
                    }
                }
                Reply::Prepared(..) => {}
            }
        }
        taken
    }

    pub(crate) fn poll(&mut self, host: &mut Host) {
        let account = host.connect_session();
        let epoch = host.sync_epoch().or_else(|| account.start_epoch());
        let signer = account.signer().filter(|_| account.epoch() == epoch);
        let session = epoch.zip(signer.as_ref()).map(|(epoch, signer)| Session {
            epoch,
            key: signer.public_key_b64u(),
        });
        if self.session.is_some() && self.session != session {
            self.clear(host);
        }
        self.session = session;
        let Taken {
            mut changed,
            mut restart,
            shares_read,
        } = self.take_replies();
        self.share_reads += u64::from(shares_read);
        let Some(session) = self.session.clone() else {
            return;
        };
        let Some(signer) = signer else {
            return;
        };
        let mut newer_list = false;
        if self.prepared.is_some()
            && let Some(listed) = account.signers_after(&mut self.seen)
        {
            changed |= self.listed.as_ref() != Some(&listed);
            restart |= self.listed.as_ref().map(|before| &before.policy) != Some(&listed.policy);
            newer_list =
                self.listed.as_ref().map(|before| before.verified_at) != Some(listed.verified_at);
            self.listed = Some(listed);
        }

        let statuses = host.sync.worker.statuses();
        // A newer list matters to a store that waits for a signer the list lacks.
        restart |= newer_list && statuses.values().any(is_unlisted_signer);
        let now = Instant::now();
        let mut check_due = false;
        let mut asked_list = false;
        let mut ended = Vec::new();
        if let (Some(prepared), Some(listed)) = (&self.prepared, &self.listed) {
            for Target {
                linked,
                deleted,
                foreign_store,
            } in &prepared.targets
            {
                let Linked { id, link, relay } = linked;
                if host.registry().get(id).and_then(|entry| entry.sync_relay()) != Some(link)
                    || host
                        .relay_of(id)
                        .is_none_or(|current| current.config() != relay.config())
                {
                    continue;
                }
                let team = &link.team_id;
                if prepared.signed_endings.contains(team)
                    || self
                        .shares
                        .as_ref()
                        .is_some_and(|status| shared::ended(status, team))
                {
                    ended.push(linked.clone());
                    continue;
                }
                let status = statuses.get(id);
                let unlisted = status.is_some_and(is_unlisted_signer);
                let head = relay.unlisted_head();
                let has_store_policy = listed
                    .policy
                    .stores
                    .iter()
                    .any(|store| store.team_id == *team);
                let shared = *foreign_store
                    || has_store_policy
                    || self
                        .shares
                        .as_ref()
                        .is_some_and(|s| s.stores.iter().any(|store| store.team_id == *team));
                if changed {
                    relay.set_store_deleted(*deleted);
                    if shared && !has_store_policy {
                        relay.set_account_signers(None);
                        relay.set_account_signer(None);
                    } else {
                        relay.set_account_signers(Some(listed.policy.clone()));
                        relay.set_store_plan(self.plan);
                        relay.set_account_signer(Some(Arc::clone(&signer)));
                    }
                }
                let notice = if shared {
                    if unlisted && let Some(head) = &head {
                        check_due |= self.checks.due(team, head, now);
                    } else if matches!(status, Some(UiStatus::UpToDate(_))) {
                        self.checks.passed(team);
                    }
                    let quiet = head
                        .as_ref()
                        .is_some_and(|head| self.checks.quiet(team, head, now));
                    let asked = if unlisted && shares_read && !quiet {
                        self.shares.as_ref().and_then(|s| s.asked_for(team))
                    } else {
                        None
                    };
                    asked_list |= asked.is_some();
                    note_list(relay, shared, listed.verified_at, asked);
                    Some(if unlisted && quiet {
                        ShareNotice::Checking
                    } else if !has_store_policy
                        || matches!(status, Some(UiStatus::Problem(text))
                        if problem(text) == Some(SyncError::WaitsForAccountDevice))
                    {
                        ShareNotice::Waiting
                    } else {
                        ShareNotice::Shared
                    })
                } else {
                    if changed {
                        note_list(relay, shared, listed.verified_at, None);
                    }
                    None
                };
                if host.sync.notices.set_share(id, notice) {
                    (host.waker)(Topic::Sync);
                }
            }
            host.sync.worker.set_account(Some(account.slot()));
            // A new policy or plan, or the list that a shared store waited for, starts the
            // schedule again. A plain read of the shares does not: it would end the
            // worker's backoff and waits each time.
            if restarts_sync(restart, asked_list) {
                host.sync.worker.reset();
            }
        }
        for Linked { id, link, relay } in ended {
            shared::stop_syncing(host, &id, &link, &relay);
        }

        let needs_refresh = statuses.values().any(|status| matches!(status, UiStatus::Problem(text)
            if matches!(problem(text), Some(SyncError::ChecksDeviceList | SyncError::WaitsForAccountDevice | SyncError::RemovedFromRelay))));
        if needs_refresh && !self.needs_refresh {
            self.next = self.next.map(|next| next.min(now + RETRY));
        }
        self.needs_refresh = needs_refresh;
        if check_due {
            self.next_shares = None;
        }
        if self.active {
            return;
        }

        let relays: Vec<_> = host
            .registry()
            .entries()
            .iter()
            .filter_map(|entry| {
                Some(Linked {
                    id: entry.id.clone(),
                    link: entry.sync_relay()?.clone(),
                    relay: host.relay_of(&entry.id)?,
                })
            })
            .collect();
        let links = relays
            .iter()
            .map(|r| (r.id.clone(), r.link.clone()))
            .collect();
        let new_links = links != self.relays;
        let refresh = self.next.is_none_or(|next| now >= next);
        let refresh_shares = self.next_shares.is_none_or(|next| now >= next) || new_links;
        if !refresh && !refresh_shares {
            return;
        }
        if refresh {
            let every = if self.watched_until.is_some_and(|until| now < until) {
                WATCH
            } else {
                REFRESH
            };
            self.next = Some(now + every);
        }
        if refresh_shares {
            self.shares_at = Some(now);
            self.next_shares = Some(
                now + if self.visible {
                    VISIBLE_SHARES
                } else {
                    REFRESH
                },
            );
        }
        self.relays = links;
        self.active = self
            .requests
            .send(Job {
                session,
                relays,
                refresh,
                shares: refresh_shares,
                cancel: Arc::clone(&self.cancel),
            })
            .is_ok();
    }
}

fn prepare(
    open: &ConnectAccount,
    job: &Job,
    account: &AccountSession,
) -> (Prepared, Vec<String>, Vec<String>) {
    let file = open.state();
    let mut local = Vec::new();
    let mut own = Vec::new();
    let mut targets = Vec::new();
    for linked in &job.relays {
        let Linked { link, relay, .. } = linked;
        if link.url != file.origin || link.pin.is_some() {
            continue;
        }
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
            own.push(link.team_id.clone());
        }
        local.push(link.team_id.clone());
        targets.push(Target {
            linked: linked.clone(),
            deleted: crate::sync::store_deleted(file, &state),
            foreign_store: state
                .store_account
                .as_deref()
                .is_some_and(|owner| owner != file.account_id),
        });
    }
    let signed_endings = file
        .stores
        .iter()
        .filter(|store| !store.is_own() && store.ended.contains(&file.account_id))
        .map(|store| store.team_id.clone())
        .collect();
    let mut seen = 0;
    let _ = account.signers_after(&mut seen);
    let listed = ListedSigners {
        policy: crate::connect::signer_policy(file),
        verified_at: None,
    };
    (
        Prepared {
            targets,
            listed,
            signed_endings,
            seen,
        },
        local,
        own,
    )
}

/// Whether a round of the feed starts the sync schedule again: news (a new policy, plan,
/// store or share), or the list that a store waited for. Not a plain read of the shares,
/// which comes every 5 minutes while a window shows and would end the worker's backoff
/// and waits.
fn restarts_sync(news: bool, asked_list: bool) -> bool {
    news || asked_list
}

fn list_time(shared: bool, plain: Option<Instant>, share: Option<Instant>) -> Option<Instant> {
    if shared { share } else { plain }
}

/// What [`Feed::take_replies`] found.
#[derive(Default)]
struct Taken {
    changed: bool,
    restart: bool,
    shares_read: bool,
}

/// The shares are the same but for when the lists were asked: a plain read again.
fn same_shares(before: &ShareStatus, after: &ShareStatus) -> bool {
    let unread = |status: &ShareStatus| ShareStatus {
        read: BTreeMap::new(),
        own_read: None,
        ..status.clone()
    };
    unread(before) == unread(after)
}

fn note_list(relay: &RelaySync, shared: bool, plain: Option<Instant>, share: Option<Instant>) {
    if let Some(asked) = list_time(shared, plain, share) {
        relay.note_device_list(asked);
    }
}

fn run(
    account: &AccountSession,
    job: Job,
    reply: &impl Fn(Reply),
) -> (
    Result<Option<StorePlan>, ConnectError>,
    Option<Box<ShareStatus>>,
) {
    let mut shares = None;
    // A lock or another session ends the job before each request (also between the
    // requests of one share read). The Connect client cannot stop a request on its way
    // (each call has its own deadline).
    let current = || !job.cancel.load(Ordering::SeqCst) && job.session.is_current(account);
    let plan = account.with_account(|open| {
        if !current() {
            return Err(ConnectError::SignedOut);
        }
        // The share read sends several requests: the flag ends it between two of them.
        open.set_stop(Some(Arc::clone(&job.cancel)));
        let work = (|| {
            let (prepared, local, own) = prepare(open, &job, account);
            reply(Reply::Prepared(job.session.clone(), prepared));
            let plan = if job.refresh && current() {
                Some(StorePlan::from_view(&open.view()?.plan))
            } else {
                None
            };
            if job.shares && current() {
                shares = open.refresh_shares_with(&local, &own).ok().map(Box::new);
            }
            Ok(plan)
        })();
        open.set_stop(None);
        work
    });
    (plan, shares)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_shared_heads_quiet_time_survives_lock() {
        let host = Host::idle();
        let mut feed = Feed::spawn(host.connect_session(), Arc::new(|_| {}));
        let first = Instant::now();
        assert!(feed.checks.due("shared", "head", first));
        feed.clear(&host);
        let after_lock = first + Duration::from_secs(31);
        assert!(feed.checks.quiet("shared", "head", after_lock));
        assert!(feed.checks.due("shared", "head", after_lock));
        assert!(
            !feed
                .checks
                .quiet("shared", "head", first + Duration::from_secs(600))
        );
        feed.stop().join().unwrap();
    }

    #[test]
    fn a_visible_window_reads_shares_sooner_but_at_most_every_five_minutes() {
        let host = Host::idle();
        let mut feed = Feed::spawn(host.connect_session(), Arc::new(|_| {}));
        // Without a signal the feed uses the hidden rate.
        assert!(!feed.visible);
        assert!(!feed.set_visible(false));

        // No read yet: the next poll reads at once in both states.
        assert!(feed.set_visible(true));
        assert_eq!(feed.next_shares, None);
        assert!(feed.set_visible(false));

        let read = Instant::now();
        feed.shares_at = Some(read);
        feed.next_shares = Some(read + REFRESH);
        assert!(feed.set_visible(true));
        assert_eq!(feed.next_shares, Some(read + VISIBLE_SHARES));
        // Hiding keeps the time; showing again does not bring it forward.
        assert!(feed.set_visible(false));
        assert_eq!(feed.next_shares, Some(read + VISIBLE_SHARES));
        assert!(feed.set_visible(true));
        assert_eq!(feed.next_shares, Some(read + VISIBLE_SHARES));
        assert!(!feed.set_visible(true));

        // An earlier time, for example a retry after an error, stays.
        feed.set_visible(false);
        feed.next_shares = Some(read + Duration::from_secs(5));
        feed.set_visible(true);
        assert_eq!(feed.next_shares, Some(read + Duration::from_secs(5)));
        feed.stop().join().unwrap();
    }

    #[test]
    fn a_plain_read_of_the_shares_keeps_the_sync_schedule() {
        assert!(!restarts_sync(false, false));
        assert!(restarts_sync(true, false));
        assert!(restarts_sync(false, true));
    }

    #[test]
    fn a_plain_device_list_does_not_count_for_a_shared_store() {
        let asked = Instant::now();
        assert_eq!(list_time(true, Some(asked), None), None);
        assert_eq!(list_time(false, Some(asked), None), Some(asked));
        assert_eq!(list_time(true, None, Some(asked)), Some(asked));
    }
}
