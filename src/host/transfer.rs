//! The host side of a move between two unlocked vaults (design R9): who shares each vault,
//! read fresh from the signed account lists, and the owner check for one exact plan.
//!
//! The engine is [`crate::vault::transfer`]. The bridge keeps the plan and holds the vaults.
//! [`TransferGuard::read_audiences`] and [`TransferGuard::authorize`] wait for the network and
//! for the owner: call them from a worker thread that holds no lock.
//!
//! **Who has a vault.** Only a vault that never left this Mac, or a vault store of the account
//! whose signed lists name everyone, has a complete list. A synced folder and a relay without
//! accounts do not: a device can read the vault there and never say so. Such a vault is
//! [`TransferError::Audience`], never an empty list.
//!
//! **Sync after the move.** The sync worker follows the active vault only. Without more, it
//! would send the deletion of the source while the copy is on this Mac alone. So
//! [`Host::hold_transfer`] stops every sync of a synced source before the commit, until the
//! destination synced ([`Host::release_transfer`]). [`TransferSync`] syncs an additional vault,
//! and only looks at the active one, which the worker syncs. A hold is in memory: a new start
//! of the app has none.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, PoisonError};
use std::time::{Duration, Instant};

use crate::broker::SharedVault;
use crate::broker::approvals::{OwnerAction, OwnerAuthError, OwnerGate, OwnerProof};
use crate::connect::account::AccountState;
use crate::connect::session::AccountSession;
use crate::connect::share::ListShares;
use crate::connect::{ConnectError, ShareStatus};
use crate::native::AuthCancel;
use crate::owner::model::{ModelError, ModelResult};
use crate::owner::owner_store::OwnerSession;
use crate::sync::{RelaySync, waits_for_account};
use crate::vault::Vault;
use crate::vault::transfer::{
    PersonRole, Side, TransferAudiences, TransferError, VaultAudience, VaultPerson,
};

use super::owner_prompt::{OwnerPrompt, PromptContext, authorize_prompted};
use super::sync::controls::RelayWatch;
use super::{Host, Topic, Waker};

type Epoch = [u8; 32];

/// The relay calls of one sync after a move end within this time.
const SYNC_LIMIT: Duration = Duration::from_secs(60);

/// How one unlocked vault syncs, read under its lock before the network is asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferStore(Link);

#[derive(Debug, Clone, PartialEq, Eq)]
enum Link {
    /// The vault does not sync. The engine names the devices of an earlier sync.
    Local,
    /// A vault store of an Apassy Connect account.
    Account {
        team: String,
        origin: String,
        vault_id: String,
    },
    /// Nobody can name everyone with this vault: a synced folder, a relay without accounts, or
    /// a vault that does not agree with the vault list.
    Incomplete,
}

/// The people of both vaults, and the account whose lists named them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferPeople {
    pub audiences: TransferAudiences,
    /// The account ID and its origin. `None` when neither vault is a store of an account.
    pub account: Option<(String, String)>,
}

/// What the owner check of a transfer names, exactly as the preview showed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferSubject {
    pub digest: String,
    pub title: String,
    pub source: String,
    pub destination: String,
    pub finishes_earlier: bool,
}

impl TransferSubject {
    fn action(&self) -> OwnerAction {
        OwnerAction::TransferItem {
            digest: self.digest.clone(),
            title: self.title.clone(),
            source: self.source.clone(),
            destination: self.destination.clone(),
            finishes_earlier: self.finishes_earlier,
        }
    }
}

/// One passed owner check for one [`TransferSubject`]. [`Self::spend`] uses it up.
pub struct TransferApproval(OwnerProof);

impl TransferApproval {
    /// Whether the check was for `subject`, in the active session `epoch`, and is still
    /// fresh. Call it with the host locked, right before the commit.
    pub fn spend(self, subject: &TransferSubject, epoch: &Epoch) -> bool {
        self.0.check(&subject.action(), epoch).is_ok()
    }
}

impl Host {
    /// How the vault `id` of the vault list syncs. `vault` is that vault, unlocked.
    pub fn transfer_store(&self, id: &str, vault: &Vault) -> TransferStore {
        let Some(entry) = self.registry().get(id) else {
            return TransferStore(Link::Incomplete);
        };
        TransferStore(match (vault.relay_device(), entry.sync_relay()) {
            (Ok(None), None) if entry.sync_state().is_none() => Link::Local,
            (Ok(Some(device)), Some(link))
                if link.team_id == device.team_id && (device.account_key || link.connect) =>
            {
                match vault.sync_identity() {
                    Ok(identity) => Link::Account {
                        origin: device.relay_url.trim_end_matches('/').to_owned(),
                        team: device.team_id,
                        vault_id: identity.vault_id,
                    },
                    Err(_) => Link::Incomplete,
                }
            }
            _ => Link::Incomplete,
        })
    }

    /// Whether the vault `id` of the vault list syncs with a relay.
    pub fn transfer_syncs(&self, id: &str) -> bool {
        self.registry()
            .get(id)
            .is_some_and(|entry| entry.sync_relay().is_some())
    }

    /// Before the commit of the transfer `ticket`: stop every sync of `source` until
    /// [`Self::release_transfer`], when both vaults sync. No network call.
    pub fn hold_transfer(&mut self, ticket: u64, source: &str, destination: &str) {
        if self.transfer_syncs(source) && self.transfer_syncs(destination) {
            self.sync.transfer_holds.insert(ticket, source.to_owned());
            self.keep_transfer_holds();
        }
    }

    /// The destination of the transfer `ticket` synced, or nothing was moved. The source
    /// syncs again, unless another transfer holds it.
    pub fn release_transfer(&mut self, ticket: u64) {
        let Some(source) = self.sync.transfer_holds.remove(&ticket) else {
            return;
        };
        if !self.transfer_is_held(&source)
            && let Some(relay) = self.relay_of(&source)
        {
            // The pause dropped the account key. The worker would wait for a sign-in.
            relay.set_account_signer(self.connect_session().signer());
            relay.resume();
        }
    }

    /// The vault `id` lost a credential in a transfer whose destination did not sync yet.
    pub fn transfer_is_held(&self, id: &str) -> bool {
        self.sync.transfer_holds.values().any(|held| held == id)
    }

    /// Stop the syncs of each held source again: a change of its sync setting can start them.
    pub fn keep_transfer_holds(&self) {
        let held: BTreeSet<&String> = self.sync.transfer_holds.values().collect();
        for relay in held.into_iter().filter_map(|id| self.relay_of(id)) {
            relay.pause();
        }
    }

    /// The next sync of the vault `id` after a transfer. `session` is that vault, active or
    /// not. `None` when it is locked or does not sync with a relay.
    pub fn transfer_sync(&self, id: &str, session: &OwnerSession) -> Option<TransferSync> {
        let sync = TransferSync {
            epoch: session.epoch()?,
            relay: self.relay_of(id)?,
            slot: session.shared_vault(),
            active: self.is_active(id),
        };
        if !sync.active {
            sync.relay
                .set_account_signer(self.connect_session().signer());
        }
        Some(sync)
    }

    /// A sync of the additional vault `id` ended: its keys leave the memory. A vault that
    /// became the active one keeps them for the worker.
    pub fn end_transfer_sync(&self, id: &str) {
        if !self.is_active(id)
            && let Some(relay) = self.relay_of(id)
        {
            relay.forget();
        }
    }

    fn is_active(&self, id: &str) -> bool {
        self.vault_list.current.as_deref() == Some(id)
    }

    /// A transfer deleted the credential `id` of the active vault. Forget its shown values.
    pub fn transferred_from_active(&mut self, id: u64) {
        self.session.item_changed_by_worker(id);
    }
}

/// One sync of one vault after a transfer. Take it with the Host locked and call
/// [`Self::run`] with no lock.
pub struct TransferSync {
    relay: RelaySync,
    slot: SharedVault,
    epoch: Epoch,
    active: bool,
}

/// What [`TransferSync::run`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransferSynced {
    /// The relay has every change of the vault up to the start of this call.
    Synced,
    /// The worker of the active vault did not send the change yet.
    Worker,
    /// The sync failed. The text is for the owner.
    Failed(String),
}

impl TransferSync {
    /// Sync an additional vault now, or look whether the worker synced the active one. The
    /// vault is held for local steps only. `watch` and `cancelled` end the relay calls.
    pub fn run(&self, watch: &RelayWatch, cancelled: impl Fn() -> bool) -> TransferSynced {
        let accept = |vault: &Vault| !vault.is_locked() && vault.epoch() == self.epoch;
        if self.active {
            let slot = self.slot.lock().unwrap_or_else(PoisonError::into_inner);
            let sent = slot
                .as_ref()
                .filter(|vault| accept(vault))
                .is_some_and(|vault| self.relay.local_changed(vault) == Ok(false));
            return if sent {
                TransferSynced::Synced
            } else {
                TransferSynced::Worker
            };
        }
        let result = watch.watching(&self.relay, cancelled, || {
            self.relay
                .sync_shared_within(&self.slot, accept, SYNC_LIMIT)
        });
        TransferSynced::Failed(match result {
            Some(Ok(_)) => return TransferSynced::Synced,
            Some(Err(error)) if waits_for_account(&self.relay, error) => {
                "Sign in to Apassy Connect to sync this vault.".to_owned()
            }
            Some(Err(error)) => format!("Sync: {error}."),
            None => "The sync stopped.".to_owned(),
        })
    }
}

/// The services of one transfer step, bound to the active vault session that started it.
pub struct TransferGuard {
    connect: Arc<AccountSession>,
    prompt: Arc<OwnerPrompt>,
    gate: OwnerGate,
    vault: SharedVault,
    epoch: Epoch,
    teams: Vec<String>,
    wake: Waker,
}

impl TransferGuard {
    /// `None` while the active vault is locked.
    pub fn new(host: &Host, prompt: &Arc<OwnerPrompt>) -> Option<Self> {
        Some(Self {
            connect: host.connect_session(),
            prompt: Arc::clone(prompt),
            gate: host.owner_gate(),
            vault: host.session.shared_vault(),
            epoch: host.session.epoch()?,
            teams: host
                .registry()
                .entries()
                .iter()
                .filter_map(|entry| entry.sync_relay())
                .map(|link| link.team_id.clone())
                .collect(),
            wake: Arc::clone(&host.waker),
        })
    }

    /// Whether another owner check is on screen.
    pub fn owner_busy(&self) -> bool {
        self.prompt.busy()
    }

    /// Tell the shell that the credentials changed.
    pub fn announce(&self) {
        (self.wake)(Topic::Items);
    }

    /// Ask Connect for the signed lists now and name every other person of both vaults. A
    /// list that is missing, old, or not verified is [`TransferError::Audience`]: nothing
    /// here falls back to what an earlier read said. Two local vaults need no network.
    pub fn read_audiences(
        &self,
        source: &TransferStore,
        destination: &TransferStore,
        cancel: &AuthCancel,
    ) -> Result<TransferPeople, TransferError> {
        let sides = [(Side::Source, source), (Side::Destination, destination)];
        if let Some((side, _)) = sides.iter().find(|(_, store)| store.0 == Link::Incomplete) {
            return Err(TransferError::Audience(*side));
        }
        let shared = sides
            .iter()
            .find(|(_, store)| matches!(store.0, Link::Account { .. }));
        let lists = match shared {
            None => None,
            Some((side, _)) => Some(
                self.read_lists(cancel)
                    .map_err(|_| TransferError::Audience(*side))?,
            ),
        };
        let audience = |side: Side, store: &TransferStore| match &store.0 {
            Link::Local => Ok(VaultAudience::default()),
            Link::Account {
                team,
                origin,
                vault_id,
            } => lists
                .as_ref()
                .and_then(|lists| lists.everyone(team, origin, vault_id))
                .map(|people| VaultAudience {
                    team_id: Some(team.clone()),
                    people,
                })
                .ok_or(TransferError::Audience(side)),
            Link::Incomplete => Err(TransferError::Audience(side)),
        };
        Ok(TransferPeople {
            audiences: TransferAudiences {
                source: audience(Side::Source, source)?,
                destination: audience(Side::Destination, destination)?,
            },
            account: lists.map(|lists| (lists.file.account_id, lists.file.origin)),
        })
    }

    fn read_lists(&self, cancel: &AuthCancel) -> Result<Lists, ConnectError> {
        self.connect.with_account(|account| {
            if cancel.is_cancelled() || !is_current(&self.vault, &self.epoch) {
                return Err(ConnectError::Cancelled);
            }
            let asked = Instant::now();
            // No own team: a transfer never makes this device claim a store.
            let status = account.refresh_shares_with(&self.teams, &[])?;
            Ok(Lists {
                file: account.state().clone(),
                own: account
                    .verified_list()
                    .map(|list| list.shares.clone())
                    .ok_or(ConnectError::NotVerified)?,
                status,
                asked,
            })
        })
    }

    /// Ask the owner for `subject` on this Mac now. The owner window never answers it.
    /// `cancel` ends the check, and so does the end of the active vault session.
    pub fn authorize(
        &self,
        attempt: u64,
        subject: &TransferSubject,
        cancel: &AuthCancel,
    ) -> ModelResult<TransferApproval> {
        let (visible, vault, epoch) = (cancel.clone(), Arc::clone(&self.vault), self.epoch);
        let context = Arc::new(PromptContext {
            attempt,
            subject: "transfer",
            question: None,
            // The number of an item names no vault.
            item: None,
            deadline: self.prompt.deadline(),
            still_shown: Box::new(move || !visible.is_cancelled() && is_current(&vault, &epoch)),
        });
        authorize_prompted(
            &self.prompt,
            &self.gate,
            &subject.action(),
            context,
            false,
            cancel,
            || Ok(()),
        )
        .map(TransferApproval)
        .map_err(|error| {
            let (code, message) = match error {
                OwnerAuthError::Cancelled | OwnerAuthError::TouchIdCancelled => {
                    ("cancelled", "The owner check stopped. Nothing was moved.")
                }
                OwnerAuthError::VaultLocked | OwnerAuthError::SessionChanged => {
                    ("vault_locked", "The vault was locked. Nothing was moved.")
                }
                _ => ("internal", "The owner check failed. Nothing was moved."),
            };
            ModelError {
                code,
                message: message.to_owned(),
            }
        })
    }
}

/// One fresh read of the account lists.
struct Lists {
    file: AccountState,
    own: ListShares,
    status: ShareStatus,
    asked: Instant,
}

impl Lists {
    /// Every other person of the vault `vault_id`, which this Mac syncs through `team`.
    /// Another device can keep the same vault in one more store, so each store of the vault
    /// must name its people.
    fn everyone(&self, team: &str, origin: &str, vault_id: &str) -> Option<Vec<VaultPerson>> {
        let stores: Vec<&str> = self
            .status
            .vault_stores
            .as_ref()?
            .iter()
            .filter(|store| store.vault_id == vault_id)
            .map(|store| store.team_id.as_str())
            .collect();
        if !stores.contains(&team) {
            return None;
        }
        let mut everyone: BTreeMap<String, VaultPerson> = BTreeMap::new();
        for store in stores {
            for person in self.people(store, origin)? {
                let known = everyone
                    .entry(person.account_id.clone())
                    .or_insert_with(|| person.clone());
                // The wider access comes first in the order of the roles.
                known.role = known.role.min(person.role);
            }
        }
        Some(everyone.into_values().collect())
    }

    /// Every other person of the store `team` at `origin`, or `None` when this read does not
    /// name them all.
    fn people(&self, team: &str, origin: &str) -> Option<Vec<VaultPerson>> {
        let (file, status, me) = (&self.file, &self.status, &self.file.account_id);
        if file.origin.trim_end_matches('/') != origin
            || status.own_read.is_none_or(|read| read < self.asked)
            || status.contested.iter().any(|held| held == team)
            || status.left.iter().any(|left| left.team_id == team)
            || status.unpinned.iter().any(|(held, _)| held == team)
            // Shares that wait for "Confirm…" count for nobody yet, and could at any time.
            || (!self.own.made(team) && self.own.shares.iter().any(|(held, _)| held == team))
        {
            return None;
        }
        let listed = status
            .vault_stores
            .as_ref()?
            .iter()
            .find(|store| store.team_id == team)?;
        if !listed.void.is_empty() {
            return None;
        }
        let mut people = Vec::new();
        match file.stores.iter().find(|store| store.team_id == team) {
            None if listed.account_id == *me => {}
            None => return None,
            Some(store) => {
                let state = status.stores.iter().find(|held| held.team_id == team)?;
                if state.ended
                    || state.void
                    || state.owner_suspended
                    || !state.unverified.is_empty()
                    || status.asked_for(team).is_none_or(|read| read < self.asked)
                {
                    return None;
                }
                if !store.is_own() {
                    people.push(self.person(&store.owner, PersonRole::Owner)?);
                }
                for member in store.members.iter().filter(|member| *member != me) {
                    let role = if !store.is_own() {
                        // The owner's list does not say who joined. Name the wider access.
                        PersonRole::Member
                    } else if state
                        .members
                        .iter()
                        .find(|held| held.account_id == *member)?
                        .joined
                    {
                        PersonRole::Member
                    } else {
                        PersonRole::Invited
                    };
                    people.push(self.person(member, role)?);
                }
            }
        }
        // What Connect says can only refuse: someone it lists and no signed list names.
        let known: BTreeSet<&str> = people
            .iter()
            .map(|person| person.account_id.as_str())
            .chain([me.as_str()])
            .collect();
        if (listed.shared && people.is_empty())
            || listed
                .devices
                .iter()
                .any(|device| !known.contains(device.account_id.as_str()))
        {
            return None;
        }
        Some(people)
    }

    fn person(&self, account: &str, role: PersonRole) -> Option<VaultPerson> {
        let person = self.status.people.get(account)?;
        let shown = |text: &str| -> String {
            text.chars()
                .filter(|character| !crate::browser::wire::hides_text(*character))
                .collect()
        };
        // A hint of Connect alone names nobody.
        if shown(&person.name).trim().is_empty() {
            return None;
        }
        Some(VaultPerson {
            account_id: account.to_owned(),
            name: shown(&person.label()),
            role,
        })
    }
}

fn is_current(vault: &SharedVault, epoch: &Epoch) -> bool {
    vault
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .as_ref()
        .is_some_and(|vault| !vault.is_locked() && vault.epoch() == *epoch)
}

#[cfg(test)]
#[path = "transfer_tests.rs"]
mod tests;
