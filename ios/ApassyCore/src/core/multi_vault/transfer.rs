//! Moving one credential between two open vaults (design R9): the bridge of the iPhone to
//! `apassy::vault::transfer`. The values are those of `docs/contracts/vault-transfer.md`.
//!
//! - `vault_transfer_preview` `{source_vault, destination_vault, item_id, revision, folder}`
//!   answers `{"preview": …, "expires_in": seconds}` and keeps the plan.
//! - `vault_transfer_commit` `{digest}` answers `{"outcome": …}`.
//! - `vault_transfer_cancel` `{digest}` drops the plan of that digest; without a digest, any.
//!
//! The first two answer `{"failure": …}` for every failure of the engine. An error answer
//! means that the engine did not start: nothing changed.
//!
//! **Owner check.** The app does it, as for a reveal: after the owner read the preview, and
//! for exactly its digest. This module cannot see it. AutoFill and the watch are refused.
//!
//! **One plan, one use.** The core keeps one plan. A new preview, a commit (also one that
//! fails), a cancel, the end of [`TTL`], and a close of the vaults end it. The plan is bound
//! to the unlock of both vaults, so a vault that closed and opened again needs a new preview.
//!
//! **The open vaults, both held.** The engine runs in [`Core::with_two_open`], and the plan is
//! set and taken there, under the vault mutex. A close of a vault drops the plan under the same
//! mutex, so a commit never runs on a plan that a close ended. No file is opened. Connect is
//! asked before, with no vault held.
//!
//! **The people.** Only a vault that never left this iPhone, or a vault store of this account
//! whose signed list names everyone, has a complete list. All else is a refusal (`audience`),
//! never an empty list, as on the Mac (`src/host/transfer.rs`):
//!
//! - Refused with no request to Connect ([`Link::Incomplete`]): a vault in a synced folder
//!   such as iCloud Drive and a relay without accounts, where a device can read the vault and
//!   never say so, and a vault that does not agree with the vault list. Then a store of
//!   another Connect than the one of this account.
//! - Refused after the lists were read again for this step: no verified list, a store that
//!   Connect does not list for this vault, a store that another account made (its other
//!   members are in the list of that account), a void share, a device of an account that no
//!   signed share names, and a person without a name.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant, SystemTime};

use serde::Deserialize;
use serde_json::json;

use apassy::connect::share::{self, ListShares};
use apassy::connect::{ConnectAccount, ConnectError, VaultStoreView};
use apassy::vault::transfer::{
    PersonRole, Side, TransferAudiences, TransferError, TransferPlan, TransferRequest,
    VaultAudience, VaultPerson, wire,
};
use apassy::vault::{RelayDevice, Vault, VaultError};

use super::super::config::VaultEntry;
use super::super::errors::{CoreError, CoreResult};
use super::super::wire::{Empty, ok, params};
use super::super::{Core, guard};
use super::not_here;

/// How long the owner can read a preview and do the owner check.
const TTL: Duration = Duration::from_secs(300);

#[derive(Deserialize)]
struct PreviewIn {
    source_vault: String,
    destination_vault: String,
    item_id: u64,
    /// The revision that the owner sees.
    revision: u64,
    /// A folder of the destination vault; null: no folder.
    #[serde(default)]
    folder: Option<String>,
}

#[derive(Deserialize)]
struct CommitIn {
    digest: String,
}

#[derive(Deserialize)]
struct CancelIn {
    #[serde(default)]
    digest: Option<String>,
}

/// The plan that waits for the owner. It holds no secret, and its random key is erased on drop.
pub(in crate::core) struct Pending {
    plan: TransferPlan,
    source: String,
    destination: String,
    deadline: Deadline,
}

impl Pending {
    fn is_for(&self, digest: &str) -> bool {
        self.plan.digest() == digest && !self.deadline.passed()
    }
}

/// The end of a preview by two clocks: the monotonic one stops while the iPhone sleeps, and
/// the owner can set the other one.
#[derive(Clone, Copy)]
struct Deadline {
    from: SystemTime,
    until: Instant,
}

impl Deadline {
    fn new() -> Self {
        Self {
            from: SystemTime::now(),
            until: Instant::now() + TTL,
        }
    }

    fn passed(&self) -> bool {
        self.passed_at(Instant::now(), SystemTime::now())
    }

    /// A clock that was set back ends the preview too.
    fn passed_at(&self, now: Instant, wall: SystemTime) -> bool {
        now >= self.until
            || wall
                .duration_since(self.from)
                .map_or(true, |age| age >= TTL)
    }
}

/// Why a step ended.
enum Stop {
    /// The engine did not start.
    Core(CoreError),
    Transfer(TransferError),
}

impl From<CoreError> for Stop {
    fn from(error: CoreError) -> Self {
        Self::Core(error)
    }
}

impl From<TransferError> for Stop {
    fn from(error: TransferError) -> Self {
        Self::Transfer(error)
    }
}

impl From<VaultError> for Stop {
    fn from(error: VaultError) -> Self {
        Self::Transfer(error.into())
    }
}

/// How an open vault syncs, which decides who can have it.
#[derive(Debug, PartialEq, Eq)]
enum Link {
    /// The vault was never synced from this iPhone. The engine names the devices of an
    /// earlier sync.
    Local,
    /// A vault store of an Apassy Connect account.
    Account {
        team: String,
        origin: String,
        vault_id: String,
    },
    /// Nobody can name everyone with this vault.
    Incomplete,
}

impl Link {
    fn read(vault: &Vault, entry: &VaultEntry) -> Result<Self, VaultError> {
        let device = vault.relay_device()?;
        Ok(Self::of(
            device.as_ref(),
            entry,
            vault.sync_identity()?.vault_id,
        ))
    }

    /// The vault and its entry in the vault list must say the same.
    fn of(device: Option<&RelayDevice>, entry: &VaultEntry, vault_id: String) -> Self {
        match (device, entry.sync_source.as_deref()) {
            (None, None)
                if entry.relay_url.is_none()
                    && entry.team_id.is_none()
                    && entry.device_id.is_none() =>
            {
                Self::Local
            }
            // A row with a key of its own is a device of a relay without accounts: a store
            // takes the account key only.
            (Some(device), None | Some("relay"))
                if device.account_key
                    && entry.team_id.as_deref() == Some(device.team_id.as_str())
                    && entry.relay_url.as_deref().map(origin_of)
                        == Some(origin_of(&device.relay_url)) =>
            {
                Self::Account {
                    team: device.team_id.clone(),
                    origin: origin_of(&device.relay_url).to_owned(),
                    vault_id,
                }
            }
            _ => Self::Incomplete,
        }
    }

    /// Whether the account at `origin` can have this vault, or none has to.
    fn fits(&self, account: &str) -> bool {
        match self {
            Self::Local => true,
            Self::Account { origin, .. } => origin == origin_of(account),
            Self::Incomplete => false,
        }
    }
}

fn origin_of(url: &str) -> &str {
    url.trim_end_matches('/')
}

/// What the account says, all of it read for this step.
struct Account<'a> {
    id: &'a str,
    /// From the signed list, verified on this iPhone.
    shares: &'a ListShares,
    /// What Connect lists. It can only refuse: it never says that nobody has a vault that the
    /// signed list shares.
    stores: &'a [VaultStoreView],
    /// Account ID → the name to show.
    names: &'a BTreeMap<String, String>,
}

/// Everyone else with the vault, or `None` when the list is not complete.
fn audience(link: &Link, account: Option<&Account<'_>>) -> Option<VaultAudience> {
    let (team, vault_id) = match link {
        Link::Local => return Some(VaultAudience::default()),
        Link::Account { team, vault_id, .. } => (team, vault_id),
        Link::Incomplete => return None,
    };
    let account = account?;
    // Another device of the owner can keep the vault in one more store.
    let stores: Vec<&VaultStoreView> = account
        .stores
        .iter()
        .filter(|store| store.vault_id == *vault_id)
        .collect();
    if !stores.iter().any(|store| store.team_id == *team) {
        return None;
    }
    let mut people = BTreeSet::new();
    for store in stores {
        people.extend(members(store, account)?);
    }
    let people = people
        .into_iter()
        .map(|member| {
            Some(VaultPerson {
                name: account
                    .names
                    .get(&member)
                    .filter(|name| !name.trim().is_empty())?
                    .clone(),
                account_id: member,
                // This iPhone does not read the lists of the others, so it cannot say that a
                // person did not join yet. It says the wider access.
                role: PersonRole::Member,
            })
        })
        .collect::<Option<Vec<_>>>()?;
    Some(VaultAudience {
        team_id: Some(team.clone()),
        people,
    })
}

/// The other accounts of one store, or `None` when the signed list does not name them all.
fn members(store: &VaultStoreView, account: &Account<'_>) -> Option<BTreeSet<String>> {
    let (team, shares) = (&store.team_id, account.shares);
    if store.account_id != account.id || !store.void.is_empty() {
        return None;
    }
    // A store from before the `store` entry is complete only when no entry shares or joins it.
    if !shares.made(team)
        && (shares.holds_store(team) || shares.ops.iter().any(|op| op.team == *team))
    {
        return None;
    }
    let mut people: BTreeSet<String> = shares.members_of(team).into_iter().collect();
    people.remove(account.id);
    // What Connect says can only refuse: someone it knows and the signed list does not name.
    let unnamed = |id: &str| id != account.id && !people.contains(id);
    if (store.shared && people.is_empty())
        || store
            .devices
            .iter()
            .any(|device| unnamed(&device.account_id))
    {
        return None;
    }
    Some(people)
}

/// The people of both vaults, or the first one whose list is not complete.
type Found = Result<TransferAudiences, Side>;

fn both(source: &Link, destination: &Link, account: Option<&Account<'_>>) -> Found {
    Ok(TransferAudiences {
        source: audience(source, account).ok_or(Side::Source)?,
        destination: audience(destination, account).ok_or(Side::Destination)?,
    })
}

/// The first vault that `fits` refuses.
fn misfit(source: &Link, destination: &Link, fits: impl Fn(&Link) -> bool) -> Option<Side> {
    [(Side::Source, source), (Side::Destination, destination)]
        .into_iter()
        .find(|(_, link)| !fits(link))
        .map(|(side, _)| side)
}

/// Read the account again and name the people of both vaults. It signs nothing.
fn read_people(
    account: &mut ConnectAccount,
    source: &Link,
    destination: &Link,
) -> Result<Found, ConnectError> {
    // No list of this account names the people of a store at another Connect.
    if let Some(side) = misfit(source, destination, |link| {
        link.fits(&account.state().origin)
    }) {
        return Ok(Err(side));
    }
    let view = account.view()?;
    let stores = account.vault_stores()?;
    let group = account.group()?;
    let shares = account
        .verified_list()
        .filter(|_| view.list_verified)
        .map(|list| list.shares.clone());
    let Some(shares) = shares else {
        return Ok(both(source, destination, None));
    };
    let hints: BTreeMap<String, String> = group
        .map(|group| group.members)
        .unwrap_or_default()
        .into_iter()
        .map(|member| (member.account_id, member.name))
        .collect();
    // The verified name with the one of Connect beside it, or the latter marked as not
    // verified, as the Mac shows a person. Without either there is no name.
    let names: BTreeMap<String, String> = shares
        .shares
        .iter()
        .map(|(_, member)| {
            let (verified, _) = account.person_of(member);
            let hint = hints.get(member).map_or("", |name| name.trim());
            let name = if verified.trim().is_empty() && hint.is_empty() {
                String::new()
            } else {
                share::label(verified.trim(), hint)
            };
            (member.clone(), name)
        })
        .collect();
    let read = Account {
        id: &account.state().account_id,
        shares: &shares,
        stores: &stores,
        names: &names,
    };
    Ok(both(source, destination, Some(&read)))
}

/// Connect gave no list, so the transfer did not start.
fn account_error(error: &ConnectError) -> CoreError {
    match error {
        ConnectError::Offline | ConnectError::Broken => CoreError::new(
            "relay_unreachable",
            "Apassy Connect could not be reached, so Apassy does not know who has these vaults. Nothing was moved.",
        ),
        ConnectError::RateLimited(seconds) => CoreError::new(
            "rate_limited",
            format!("Apassy Connect asks to wait {seconds} seconds. Nothing was moved."),
        ),
        ConnectError::Revoked | ConnectError::KeyLost => CoreError::new(
            "removed",
            "This iPhone is not on its Apassy Connect account any more. Nothing was moved.",
        ),
        ConnectError::OriginMismatch | ConnectError::BadAnswer => CoreError::new(
            "damaged",
            "Apassy Connect gave an answer that Apassy does not accept. Nothing was moved.",
        ),
        _ => CoreError::new(
            "not_allowed",
            "Apassy could not read who has these vaults from Apassy Connect. Nothing was moved.",
        ),
    }
}

impl Core {
    pub(in crate::core) fn vault_transfer_call(
        &self,
        op: &str,
        request: &str,
    ) -> CoreResult<String> {
        self.require_app()?;
        let done = match op {
            "vault_transfer_preview" => self.transfer_preview(params(request)?),
            "vault_transfer_commit" => self.transfer_commit(&params(request)?),
            "vault_transfer_cancel" => {
                let CancelIn { digest } = params(request)?;
                self.transfer_cancel(digest.as_deref());
                return Ok(ok(&Empty {}));
            }
            _ => return Err(CoreError::invalid("This call is not known.")),
        };
        match done {
            Ok(answer) => Ok(ok(&answer)),
            Err(Stop::Transfer(error)) => Ok(ok(&json!({ "failure": wire::failure(&error) }))),
            Err(Stop::Core(error)) => Err(error),
        }
    }

    fn transfer_preview(&self, request: PreviewIn) -> Result<serde_json::Value, Stop> {
        // The preview that the owner saw before is over, also when this one fails.
        self.transfer_cancel(None);
        let PreviewIn {
            source_vault,
            destination_vault,
            item_id,
            revision,
            folder,
        } = request;
        let audiences = self.transfer_audiences(&source_vault, &destination_vault)?;
        let request = TransferRequest {
            item_id,
            expected_revision: revision,
            folder: folder.filter(|folder| !folder.is_empty()),
        };
        let preview = self.with_two_open(&source_vault, &destination_vault, |from, to| {
            let plan = TransferPlan::prepare(from, to, request, &audiences)?;
            let preview = wire::preview(&plan);
            *guard(&self.transfer) = Some(Pending {
                plan,
                source: source_vault.clone(),
                destination: destination_vault.clone(),
                deadline: Deadline::new(),
            });
            Ok::<_, TransferError>(preview)
        })??;
        Ok(json!({ "preview": preview, "expires_in": TTL.as_secs() }))
    }

    fn transfer_commit(&self, request: &CommitIn) -> Result<serde_json::Value, Stop> {
        let done = self.commit_plan(&request.digest);
        if done.is_err() {
            // One owner check, one try: also when Connect did not answer. A plan of a newer
            // preview has another digest and stays.
            self.transfer_cancel(Some(&request.digest));
        }
        done
    }

    fn commit_plan(&self, digest: &str) -> Result<serde_json::Value, Stop> {
        let (source, destination) = {
            let mut slot = guard(&self.transfer);
            match slot.as_ref().filter(|pending| pending.is_for(digest)) {
                Some(pending) => (pending.source.clone(), pending.destination.clone()),
                None => {
                    // Too old, or not what the owner confirmed.
                    *slot = None;
                    return Err(TransferError::Changed.into());
                }
            }
        };
        // The people again, after the owner check.
        let audiences = self.transfer_audiences(&source, &destination)?;
        let outcome = self.with_two_open(&source, &destination, |from, to| {
            // A cancel, a close, another commit, or a new preview can have come meanwhile.
            let pending = guard(&self.transfer)
                .take_if(|pending| pending.is_for(digest))
                .ok_or(TransferError::Changed)?;
            pending.plan.approve(digest)?.commit(from, to, &audiences)
        })??;
        Ok(json!({ "outcome": wire::outcome(&outcome) }))
    }

    /// With a digest, a late cancel does not end a newer preview.
    fn transfer_cancel(&self, digest: Option<&str>) {
        let mut slot = guard(&self.transfer);
        if slot.as_ref().is_some_and(|pending| {
            pending.deadline.passed() || digest.is_none_or(|digest| pending.plan.digest() == digest)
        }) {
            *slot = None;
        }
    }

    /// The people of both vaults, read now. No vault is held while Connect answers; the
    /// engine compares the relay team again.
    fn transfer_audiences(
        &self,
        source: &str,
        destination: &str,
    ) -> Result<TransferAudiences, Stop> {
        if source == destination {
            return Err(TransferError::SameVault.into());
        }
        let (from, to) = {
            let list = guard(&self.list);
            let entry = |id: &str| list.get(id).cloned().ok_or_else(not_here);
            (entry(source)?, entry(destination)?)
        };
        let (from, to) = self.with_two_open(source, destination, |source, destination| {
            Ok::<_, VaultError>((Link::read(source, &from)?, Link::read(destination, &to)?))
        })??;
        // No answer of Connect can complete these, so it is not asked.
        if let Some(side) = misfit(&from, &to, |link| *link != Link::Incomplete) {
            return Err(TransferError::Audience(side).into());
        }
        let found = if from == Link::Local && to == Link::Local {
            both(&from, &to, None)
        } else {
            self.connect
                .with_account(|account| read_people(account, &from, &to))
                .map_err(|error| account_error(&error))?
                .unwrap_or_else(|| both(&from, &to, None))
        };
        found.map_err(|side| TransferError::Audience(side).into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use apassy::connect::StoreDevice;
    use apassy::connect::share::StoreOp;
    use zeroize::Zeroizing;

    const VAULT: &str = "4f1c0a2b-9d8e-4f6a-8b4c-3d2e1f0a9b8c";
    const TEAM: &str = "t_7k2m5q4x3c";
    const OTHER_TEAM: &str = "t_9x8c7v6b5n";
    const ORIGIN: &str = "https://connect.example.test";

    fn link() -> Link {
        Link::Account {
            team: TEAM.to_owned(),
            origin: ORIGIN.to_owned(),
            vault_id: VAULT.to_owned(),
        }
    }

    fn entry(source: Option<&str>, team: Option<&str>) -> VaultEntry {
        VaultEntry {
            id: VAULT.to_owned(),
            name: "Studio".to_owned(),
            sync_source: source.map(str::to_owned),
            relay_url: team.map(|_| ORIGIN.to_owned()),
            team_id: team.map(str::to_owned),
            device_id: team.map(|_| 2),
            added_at: 1,
            pin: None,
            alt: Vec::new(),
            node_name: None,
        }
    }

    fn row(account_key: bool) -> RelayDevice {
        RelayDevice {
            relay_url: format!("{ORIGIN}/"),
            team_id: TEAM.to_owned(),
            device_id: 2,
            public_key: Vec::new(),
            key_pkcs8: Zeroizing::new(Vec::new()),
            created_at: 1,
            account_key,
        }
    }

    fn device(account: &str) -> StoreDevice {
        StoreDevice {
            store_device_id: 1,
            device_id: format!("{account}-device"),
            account_id: account.to_owned(),
        }
    }

    fn store(account: &str, shared: bool) -> VaultStoreView {
        VaultStoreView {
            team_id: TEAM.to_owned(),
            vault_id: VAULT.to_owned(),
            name: "Studio".to_owned(),
            account_id: account.to_owned(),
            created_at: 1,
            shared,
            devices: vec![device(account)],
            void: Vec::new(),
        }
    }

    fn shared_with(member: &str) -> ListShares {
        ListShares {
            stores: vec![TEAM.to_owned()],
            shares: vec![(TEAM.to_owned(), member.to_owned())],
            ..ListShares::default()
        }
    }

    fn find(
        link: &Link,
        shares: &ListShares,
        stores: &[VaultStoreView],
        names: &[(&str, &str)],
    ) -> Option<VaultAudience> {
        let names = names
            .iter()
            .map(|(id, name)| ((*id).to_owned(), (*name).to_owned()))
            .collect();
        audience(
            link,
            Some(&Account {
                id: "me",
                shares,
                stores,
                names: &names,
            }),
        )
    }

    #[test]
    fn only_a_local_vault_or_an_account_store_can_name_its_people() {
        let of = |device: Option<&RelayDevice>, entry: &VaultEntry| {
            Link::of(device, entry, VAULT.to_owned())
        };
        assert_eq!(of(None, &entry(None, None)), Link::Local);
        let store = row(true);
        assert_eq!(of(Some(&store), &entry(None, Some(TEAM))), link());
        assert_eq!(of(Some(&store), &entry(Some("relay"), Some(TEAM))), link());

        let mut elsewhere = entry(None, Some(TEAM));
        elsewhere.relay_url = Some("https://other.example.test".to_owned());
        let refused = [
            ("a synced folder", None, entry(Some("icloud"), None)),
            ("an unknown sync", None, entry(Some("folder"), None)),
            (
                "a folder and a store",
                Some(row(true)),
                entry(Some("icloud"), Some(TEAM)),
            ),
            (
                "a relay without accounts",
                Some(row(false)),
                entry(None, Some(TEAM)),
            ),
            (
                "another team in the list",
                Some(row(true)),
                entry(None, Some(OTHER_TEAM)),
            ),
            ("another address in the list", Some(row(true)), elsewhere),
            (
                "a team only in the vault",
                Some(row(true)),
                entry(None, None),
            ),
            ("a team only in the list", None, entry(None, Some(TEAM))),
        ];
        for (what, device, entry) in refused {
            assert_eq!(of(device.as_ref(), &entry), Link::Incomplete, "{what}");
        }
    }

    #[test]
    fn an_account_names_nobody_of_a_store_at_another_connect() {
        assert!(link().fits(ORIGIN));
        assert!(link().fits(&format!("{ORIGIN}/")));
        assert!(!link().fits("https://other.example.test"));
        assert!(Link::Local.fits(ORIGIN));
        assert!(!Link::Incomplete.fits(ORIGIN));
    }

    #[test]
    fn a_vault_that_no_list_covers_is_never_empty() {
        // Also with a verified list and no store of this vault at Connect.
        let none = ListShares::default();
        assert!(audience(&Link::Incomplete, None).is_none());
        assert!(find(&Link::Incomplete, &none, &[], &[]).is_none());
        assert!(find(&Link::Incomplete, &none, &[store("me", false)], &[]).is_none());
        assert_eq!(
            both(&Link::Local, &Link::Incomplete, None),
            Err(Side::Destination)
        );
        assert_eq!(
            both(&Link::Incomplete, &Link::Local, None),
            Err(Side::Source)
        );
    }

    #[test]
    fn a_shared_store_of_this_account_names_every_member() {
        let shares = shared_with("ola");
        let mut stores = [store("me", true)];
        stores[0].devices.push(device("ola"));
        let found = find(&link(), &shares, &stores, &[("ola", "Ola")]).unwrap();
        assert_eq!(found.team_id.as_deref(), Some(TEAM));
        assert_eq!(found.people.len(), 1);
        assert_eq!(found.people[0].account_id, "ola");
        assert_eq!(found.people[0].name, "Ola");
        assert_eq!(found.people[0].role, PersonRole::Member);
        // Without a name the owner cannot know who it is.
        assert!(find(&link(), &shares, &stores, &[]).is_none());
        assert!(find(&link(), &shares, &stores, &[("ola", " ")]).is_none());
    }

    #[test]
    fn a_list_that_is_not_complete_is_no_list() {
        let none = ListShares::default();
        // No account, and a store that Connect does not list, or lists for another vault.
        assert!(audience(&link(), None).is_none());
        assert!(find(&link(), &none, &[], &[]).is_none());
        assert!(find(&link(), &shared_with("ola"), &[], &[("ola", "Ola")]).is_none());
        let mut other = store("me", false);
        other.vault_id = "another vault".to_owned();
        assert!(find(&link(), &none, &[other], &[]).is_none());
        // Connect calls it shared, or a store of another account.
        assert!(find(&link(), &none, &[store("me", true)], &[]).is_none());
        assert!(find(&link(), &none, &[store("ola", false)], &[]).is_none());
        // A void share, and a device of an account that no signed share names.
        let mut void = store("me", false);
        void.void.push("ola".to_owned());
        assert!(find(&link(), &none, &[void], &[]).is_none());
        let mut unknown = store("me", true);
        unknown.devices.push(device("mallory"));
        assert!(find(&link(), &shared_with("ola"), &[unknown], &[("ola", "Ola")]).is_none());
        // The other members of a joined store are in the list of its owner.
        let joined = ListShares {
            joins: vec![(TEAM.to_owned(), "ola".to_owned())],
            ..ListShares::default()
        };
        assert!(find(&link(), &joined, &[store("me", false)], &[]).is_none());
        // A signed share without the `store` entry.
        let unclaimed = ListShares {
            ops: vec![StoreOp {
                op: share::SHARE.to_owned(),
                team: TEAM.to_owned(),
                account: "ola".to_owned(),
                by: String::new(),
                share: None,
            }],
            ..ListShares::default()
        };
        assert!(find(&link(), &unclaimed, &[store("me", false)], &[]).is_none());
    }

    #[test]
    fn every_store_of_the_vault_must_name_its_people() {
        let shares = shared_with("ola");
        let mut second = store("me", false);
        second.team_id = OTHER_TEAM.to_owned();
        let mut stores = [store("me", true), second];
        let names = [("ola", "Ola")];
        assert_eq!(
            find(&link(), &shares, &stores, &names)
                .unwrap()
                .people
                .len(),
            1
        );
        stores[1].shared = true;
        assert!(find(&link(), &shares, &stores, &names).is_none());
    }

    #[test]
    fn a_vault_that_nobody_shares_has_no_people() {
        let none = ListShares::default();
        let own = find(&link(), &none, &[store("me", false)], &[]).unwrap();
        assert_eq!(own.team_id.as_deref(), Some(TEAM));
        assert!(own.people.is_empty());
        assert_eq!(audience(&Link::Local, None), Some(VaultAudience::default()));
    }

    #[test]
    fn a_preview_ends_by_either_clock() {
        let deadline = Deadline::new();
        let start = deadline.until - TTL;
        let second = Duration::from_secs(1);
        assert!(!deadline.passed_at(start + second, deadline.from + second));
        assert!(deadline.passed_at(deadline.until, deadline.from + second));
        assert!(deadline.passed_at(start + second, deadline.from + TTL));
        assert!(deadline.passed_at(start + second, deadline.from - second));
    }
}
