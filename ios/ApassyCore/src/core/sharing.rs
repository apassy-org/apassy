//! Who can open a vault, a folder, or a credential, the end of a public link, and "Move" of
//! one folder of a credential with a review (design R9, ADR 0047, contracts connect-share-v1
//! and connect-account-v1 section 16).
//!
//! What exists, and nothing more, is what this module answers:
//!
//! - **People have whole vaults.** Another account of the family or team syncs a vault, with
//!   every folder and credential in it. A share of one folder or one credential with a person
//!   (ADR 0047, release B) is not built, so no answer has one.
//! - **A public link is a copy.** It holds what the folder or the credential held when it was
//!   made. No later change, and no move, reaches it.
//! - **The iPhone makes neither** (ADR 0047 section 9): both need the owner check of a Mac
//!   (`OwnerProof`). It lists, and it ends a link: an end takes access away and needs no owner
//!   check (section 1, rule 5).
//!
//! The members come from the signed list of this account, which the core verifies; a name is
//! what Connect calls the account, a hint only. The iPhone does not read the lists of other
//! accounts: `ConnectAccount::refresh_shares` signs entries and adds devices, which is the work
//! of a computer that syncs the store. So for a vault that another account shares, the answer
//! says that the people are not complete.
//!
//! No answer holds the key or the text of a link.
//!
//! Every call names its vault: a call for a vault that is not the open one changes nothing
//! (`wrong_vault`). No vault mutex is held while Connect answers.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use apassy::connect::link::{LinkError, LinkList, LinkView};
use apassy::connect::share::ListShares;
use apassy::connect::{ConnectAccount, ConnectError, GroupMember, VaultStoreView, key_fingerprint};
use apassy::vault::{Folder, LinkRoot, PublicLink, Vault, VaultErrorKind};

use super::errors::{CoreError, CoreResult};
use super::organize::{bad_name, folder_error, list_out_of_date, place, require_folder};
use super::wire::{ok, params};
use super::{Core, now};

// ---- Requests ----

/// What the owner looks at.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum Target {
    Vault,
    Folder { uuid: String },
    Item { id: u64 },
}

/// `sharing`. With `connect` the core asks Connect for the people and the state of the links.
#[derive(Deserialize)]
struct SharingIn {
    vault_id: String,
    target: Target,
    #[serde(default)]
    connect: bool,
}

/// `link_revoke`: the `uuid` of a link of `sharing`.
#[derive(Deserialize)]
struct RevokeIn {
    vault_id: String,
    uuid: String,
}

/// `item_move_review`. `from`: the one folder that the credential leaves (null only for a
/// credential without a folder). `to`: the folder that takes its place (null: it only leaves).
#[derive(Deserialize)]
struct MoveIn {
    vault_id: String,
    id: u64,
    #[serde(default)]
    from: Option<String>,
    #[serde(default)]
    to: Option<String>,
}

/// `item_move_apply`: the move of a review, with the `expected` folders of that review.
#[derive(Deserialize)]
struct ApplyIn {
    vault_id: String,
    id: u64,
    #[serde(default)]
    from: Option<String>,
    #[serde(default)]
    to: Option<String>,
    expected: Vec<String>,
}

// ---- Answers ----

#[derive(Debug, Serialize)]
struct SharingOut {
    vault_id: String,
    vault_name: String,
    name: String,
    /// The credentials that are not archived: in the vault, or in the folder and below it. 1
    /// for a credential.
    count: usize,
    /// The folders of the credential of the target; empty for another target.
    places: Vec<Place>,
    links: Vec<LinkOut>,
    connect: ConnectOut,
}

/// A folder with the names from the top level to it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct Place {
    uuid: String,
    path: Vec<String>,
}

/// How a link reaches the target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
enum Relation {
    /// The link shows the target itself.
    Direct,
    /// The link shows a folder that the target is in now. It holds the target only when the
    /// target was there when the link was made.
    Inherited,
    /// The link shows something in the target.
    Inside,
}

#[derive(Debug, Serialize)]
struct LinkOut {
    uuid: String,
    /// `item` or `folder`.
    root_kind: &'static str,
    /// The name when the link was made.
    name: String,
    /// The folder of a folder link now; null when it is gone, and for a credential.
    path: Option<Vec<String>>,
    relation: Relation,
    created_at: u64,
    expires_at: u64,
    one_time: bool,
    /// The e-mail addresses that may open it; empty for "Anyone with the link".
    addresses: Vec<String>,
    /// The account of this iPhone made it, so it can revoke it. Null when it is not known.
    mine: Option<bool>,
    /// `live`, `expired`, `opened` (a one-time link after its open), or `not_listed` (Connect
    /// has it no more).
    state: &'static str,
    /// The count of opens that Connect gave; null when it did not say.
    opens: Option<u64>,
    last_opened_at: Option<u64>,
}

/// What Connect said. `state`: `not_asked`, `none` (this iPhone is on no account), `account`,
/// `removed`, `join_again`, `offline`, or `unavailable`.
#[derive(Debug, Serialize)]
struct ConnectOut {
    state: &'static str,
    message: Option<String>,
    /// When Connect gave the state of the links of this account; null when it did not.
    links_checked_at: Option<u64>,
    /// Why there is no state of the links, although Connect answered.
    links_message: Option<String>,
    /// Null when Connect did not say.
    vault: Option<VaultShareOut>,
}

/// The people of the vault through Apassy Connect.
#[derive(Debug, PartialEq, Eq, Serialize)]
struct VaultShareOut {
    /// `not_shared`, `owner` (this account shares it), `member` (another account shares it with
    /// this one), or `unverified` (the signed list does not verify, or does not name a store
    /// that Connect calls shared).
    state: &'static str,
    people: Vec<PersonOut>,
    /// False when there can be more people than `people`.
    complete: bool,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
struct PersonOut {
    account_id: String,
    /// What Connect calls the account; empty when it did not say.
    name: String,
    /// `owner` or `member`. Both read and change every credential of the vault.
    role: &'static str,
    /// The account of this iPhone.
    this: bool,
    /// Connect counts the share as ended: a computer of the owner signs the end.
    ending: bool,
    /// The fingerprint of the account key that the signed list pins.
    fingerprint: Option<String>,
}

#[derive(Serialize)]
struct Revoked {
    revoked: bool,
}

/// How a live link stands to a move. A link is a copy, so the move changes none of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
enum MoveRelation {
    /// The link shows the credential itself.
    Item,
    /// The credential leaves the folder of the link.
    Leaves,
    /// The credential comes into the folder of the link.
    Enters,
    /// The credential is in the folder of the link before and after.
    Stays,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
struct MoveLink {
    uuid: String,
    name: String,
    relation: MoveRelation,
    created_at: u64,
    expires_at: u64,
}

#[derive(Debug, Serialize)]
struct MoveReview {
    id: u64,
    title: String,
    vault_name: String,
    from: Option<Place>,
    to: Option<Place>,
    /// The folders that the move does not touch.
    stays: Vec<Place>,
    /// The folders after the move; empty: no folder.
    after: Vec<Place>,
    /// The folders now, for `item_move_apply`.
    expected: Vec<String>,
    links: Vec<MoveLink>,
}

#[derive(Serialize)]
struct Moved {
    folders: Vec<String>,
}

// ---- Errors ----

fn link_gone() -> CoreError {
    CoreError::new(
        "not_found",
        "This link is not in the vault any more. Another device may have revoked it.",
    )
}

/// A Connect failure of this module, in the words of the iPhone.
fn connect_error(error: &ConnectError) -> CoreError {
    match error {
        ConnectError::Offline | ConnectError::Broken => CoreError::new(
            "relay_unreachable",
            "Apassy Connect could not be reached. Check the internet connection and try again.",
        ),
        ConnectError::RateLimited(seconds) => CoreError::new(
            "rate_limited",
            format!("Apassy Connect asks to wait {seconds} seconds."),
        ),
        ConnectError::Revoked => CoreError::new(
            "removed",
            "A Mac removed this iPhone from its Apassy Connect account.",
        ),
        ConnectError::KeyLost => CoreError::new(
            "removed",
            "The Apassy Connect key of this iPhone is gone. Forget the account on this iPhone, then add it again from your Mac.",
        ),
        ConnectError::OldAccountFile => CoreError::new(
            "not_allowed",
            "This iPhone must join its Apassy Connect account again. Use Settings > Devices.",
        ),
        ConnectError::KeychainUnavailable | ConnectError::NoDeviceKey => CoreError::new(
            "not_allowed",
            "The Keychain of this iPhone is not available to Apassy now. Unlock the iPhone and try again.",
        ),
        ConnectError::NoAccount => no_account(),
        ConnectError::OriginMismatch | ConnectError::BadAnswer => CoreError::new(
            "damaged",
            "Apassy Connect gave an answer that Apassy does not accept.",
        ),
        // A status and a code of Connect, never a purchase hint.
        ConnectError::Refused { status, code } => CoreError::internal(format!(
            "Apassy Connect refused this step ({status} {code})."
        )),
        _ => CoreError::internal("Apassy Connect refused this step."),
    }
}

fn no_account() -> CoreError {
    CoreError::new(
        "not_allowed",
        "This iPhone is not on your Apassy Connect account. Revoke the link on your Mac, or add this iPhone in Settings > Devices.",
    )
}

/// Why a link was not revoked. Nothing was written.
fn revoke_error(error: &LinkError) -> CoreError {
    match error {
        LinkError::NotMaker => CoreError::new("not_allowed", error.to_string()),
        LinkError::NotConfirmed => CoreError::new("relay_unreachable", error.to_string()),
        LinkError::Connect(ConnectError::OriginMismatch) => CoreError::new(
            "not_allowed",
            "This link was made at another Apassy Connect address. Revoke it on the Mac that made it.",
        ),
        LinkError::Connect(error) => connect_error(error),
        _ => CoreError::new("storage", error.to_string()),
    }
}

fn place_needed() -> CoreError {
    CoreError::invalid("Choose the folder that the item leaves and the folder that it goes to.")
}

fn review_again() -> CoreError {
    CoreError::new(
        "conflict",
        "The folders of this item changed on another device. Review the move again.",
    )
}

// ---- The vault ----

/// The open vault is the one that the app named. A call that waited behind a change of the
/// vault must not reach another one: the IDs of credentials repeat between vaults.
fn require_vault(vault: &Vault, vault_id: &str) -> CoreResult<()> {
    if vault.sync_identity()?.vault_id == vault_id {
        Ok(())
    } else {
        Err(CoreError::new(
            "wrong_vault",
            "Another vault is open now. Nothing was changed.",
        ))
    }
}

/// `uuid` and every folder above it.
fn chain<'a>(folders: &'a [Folder], uuid: &'a str) -> BTreeSet<&'a str> {
    let mut found = BTreeSet::new();
    let mut at = Some(uuid);
    while let Some(folder) = at.and_then(|uuid| folders.iter().find(|f| f.uuid == uuid)) {
        // Two devices can make a cycle: each folder counts once.
        if !found.insert(folder.uuid.as_str()) {
            break;
        }
        at = folder.parent.as_deref();
    }
    found
}

/// The folders of `uuids` and every folder above them.
fn chains<'a>(folders: &'a [Folder], uuids: &'a [String]) -> BTreeSet<&'a str> {
    uuids.iter().flat_map(|uuid| chain(folders, uuid)).collect()
}

fn place_of(vault: &Vault, uuid: &str) -> CoreResult<Place> {
    Ok(Place {
        uuid: uuid.to_owned(),
        path: vault.folder_path(Some(uuid))?,
    })
}

fn places(vault: &Vault, uuids: &[String]) -> CoreResult<Vec<Place>> {
    uuids.iter().map(|uuid| place_of(vault, uuid)).collect()
}

/// How the link of `root` reaches `target`; `None`: it does not. `item_folders`: the folders of
/// the credential of the target; `inside`: the sync UUIDs of the credentials in the folder of
/// the target and below it.
fn relation(
    root: &LinkRoot,
    target: &Target,
    item_uuid: Option<&str>,
    item_folders: &[String],
    inside: &BTreeSet<String>,
    folders: &[Folder],
) -> Option<Relation> {
    match (target, root) {
        (Target::Vault, _) => Some(Relation::Inside),
        (Target::Item { .. }, LinkRoot::Item(uuid)) => {
            (item_uuid == Some(uuid.as_str())).then_some(Relation::Direct)
        }
        (Target::Item { .. }, LinkRoot::Folder(uuid)) => chains(folders, item_folders)
            .contains(uuid.as_str())
            .then_some(Relation::Inherited),
        (Target::Folder { uuid: target }, LinkRoot::Folder(uuid)) => {
            if uuid == target {
                Some(Relation::Direct)
            } else if chain(folders, target).contains(uuid.as_str()) {
                Some(Relation::Inherited)
            } else if chain(folders, uuid).contains(target.as_str()) {
                Some(Relation::Inside)
            } else {
                None
            }
        }
        (Target::Folder { .. }, LinkRoot::Item(uuid)) => {
            inside.contains(uuid).then_some(Relation::Inside)
        }
    }
}

/// The state of a link, by the rule of the Mac (`src/host/sharing.rs`, `link_status`). `list`:
/// what Connect lists for the account that made the link.
fn link_state<'a>(
    row: &PublicLink,
    list: Option<&'a LinkList>,
    now: u64,
) -> (&'static str, Option<&'a LinkView>) {
    let view = list.and_then(|list| list.links.iter().find(|view| view.link_id == row.link_id));
    (
        state_of(
            row.is_live(now),
            row.created_at,
            view.map(|v| v.state.as_str()),
            list,
        ),
        view,
    )
}

fn state_of(
    live: bool,
    created_at: u64,
    view: Option<&str>,
    list: Option<&LinkList>,
) -> &'static str {
    if !live {
        return "expired";
    }
    match (view, list) {
        (Some("opened"), _) => "opened",
        (Some(_), _) | (None, None) => "live",
        // The list speaks only for links made before it was asked for, and an empty list of an
        // account with live links says nothing.
        (None, Some(list))
            if created_at < list.asked_at && (!list.links.is_empty() || list.live == 0) =>
        {
            "not_listed"
        }
        (None, Some(_)) => "live",
    }
}

fn read_sharing(
    vault: &Vault,
    vault_name: String,
    target: &Target,
    read: ConnectRead,
) -> CoreResult<SharingOut> {
    let folders = vault.folders()?;
    let archived = vault.archived_items()?;
    let mut item_uuid = None;
    let mut item_folders = Vec::new();
    let mut inside = BTreeSet::new();
    let (name, count) = match target {
        Target::Vault => {
            let all = vault.items_in_folder(None, true)?;
            let count = all.iter().filter(|id| !archived.contains_key(id)).count();
            (vault_name.clone(), count)
        }
        Target::Folder { uuid } => {
            require_folder(vault, uuid)?;
            let ids = vault.items_in_folder(Some(uuid), true)?;
            for id in &ids {
                inside.extend(vault.item_uuid(*id)?);
            }
            let name = folders
                .iter()
                .find(|folder| folder.uuid == *uuid)
                .map(|folder| folder.name.clone())
                .unwrap_or_default();
            let count = ids.iter().filter(|id| !archived.contains_key(id)).count();
            (name, count)
        }
        Target::Item { id } => {
            let title = vault.details(*id)?.summary.title;
            item_uuid = vault.item_uuid(*id)?;
            item_folders = vault.item_folders(*id)?;
            (title, 1)
        }
    };
    let now = now();
    let mut links = Vec::new();
    for row in vault.public_links()? {
        let Some(relation) = relation(
            &row.root,
            target,
            item_uuid.as_deref(),
            &item_folders,
            &inside,
            &folders,
        ) else {
            continue;
        };
        let mine = read.maker.as_ref().map(|maker| maker.made(&row));
        let list = read.links.as_ref().filter(|_| mine == Some(true));
        let (state, view) = link_state(&row, list, now);
        let path = match &row.root {
            LinkRoot::Folder(uuid) if folders.iter().any(|folder| folder.uuid == *uuid) => {
                Some(vault.folder_path(Some(uuid))?)
            }
            _ => None,
        };
        links.push(LinkOut {
            root_kind: row.root.kind(),
            path,
            relation,
            mine,
            state,
            opens: view.map(|view| view.opens),
            last_opened_at: view.and_then(|view| view.last_opened_at),
            uuid: row.uuid,
            name: row.name,
            created_at: row.created_at,
            expires_at: row.expires_at,
            one_time: row.one_time,
            addresses: row.addresses,
        });
    }
    // The nearest first; the newest first in each group, as the vault gives them.
    links.sort_by_key(|link| link.relation);
    Ok(SharingOut {
        vault_id: vault.sync_identity()?.vault_id,
        vault_name,
        name,
        count,
        places: places(vault, &item_folders)?,
        links,
        connect: read.out,
    })
}

// ---- Connect ----

/// The account that this iPhone is on, to know its links.
struct Maker {
    account_id: String,
    origin: String,
}

impl Maker {
    fn made(&self, row: &PublicLink) -> bool {
        row.account_id == self.account_id && row.origin == self.origin
    }
}

struct ConnectRead {
    out: ConnectOut,
    maker: Option<Maker>,
    links: Option<LinkList>,
}

impl ConnectRead {
    fn without(state: &'static str, message: Option<String>) -> Self {
        Self {
            out: ConnectOut {
                state,
                message,
                links_checked_at: None,
                links_message: None,
                vault: None,
            },
            maker: None,
            links: None,
        }
    }

    fn failed(error: &ConnectError) -> Self {
        let state = match error {
            ConnectError::Offline | ConnectError::Broken | ConnectError::RateLimited(_) => {
                "offline"
            }
            ConnectError::Revoked | ConnectError::KeyLost => "removed",
            ConnectError::OldAccountFile => "join_again",
            _ => "unavailable",
        };
        Self::without(state, Some(connect_error(error).message))
    }
}

/// Read what Connect knows of the vault `vault_id` and of the links of the account. It signs no
/// entry and adds no device.
fn read_account(account: &mut ConnectAccount, vault_id: &str) -> Result<ConnectRead, ConnectError> {
    let view = account.view()?;
    let stores = match account.vault_stores() {
        Ok(stores) => Some(stores),
        Err(ConnectError::Revoked) => return Err(ConnectError::Revoked),
        Err(_) => None,
    };
    let group = match account.group() {
        Ok(group) => group.map(|group| group.members).unwrap_or_default(),
        Err(ConnectError::Revoked) => return Err(ConnectError::Revoked),
        // Without the group the people have no names.
        Err(_) => Vec::new(),
    };
    let (links, links_message) = match account.public_links() {
        Ok(list) => (Some(list), None),
        Err(LinkError::Connect(ConnectError::Revoked)) => return Err(ConnectError::Revoked),
        Err(LinkError::Connect(error)) => (None, Some(connect_error(&error).message)),
        Err(error) => (None, Some(error.to_string())),
    };
    let shares = account
        .verified_list()
        .filter(|_| view.list_verified)
        .map(|list| &list.shares);
    let me = Me {
        account_id: &account.state().account_id,
        name: &view.name,
    };
    let vault = stores.map(|stores| vault_share(&me, shares, &stores, &group, vault_id));
    Ok(ConnectRead {
        out: ConnectOut {
            state: "account",
            message: None,
            links_checked_at: links.as_ref().map(|list| list.asked_at),
            links_message,
            vault,
        },
        maker: Some(Maker {
            account_id: account.state().account_id.clone(),
            origin: account.client().origin().to_owned(),
        }),
        links,
    })
}

struct Me<'a> {
    account_id: &'a str,
    name: &'a str,
}

/// The people of the vault: who may read it comes from the signed list `shares` alone, never
/// from the `shared` flag or the device rows of Connect (contract section 16).
fn vault_share(
    me: &Me<'_>,
    shares: Option<&ListShares>,
    stores: &[VaultStoreView],
    group: &[GroupMember],
    vault_id: &str,
) -> VaultShareOut {
    let stores: Vec<&VaultStoreView> = stores
        .iter()
        .filter(|store| store.vault_id == vault_id)
        .collect();
    let without = |state, complete| VaultShareOut {
        state,
        people: Vec::new(),
        complete,
    };
    if stores.is_empty() {
        return without("not_shared", true);
    }
    let Some(shares) = shares else {
        return without("unverified", false);
    };
    let person = |account: &str, role, ending| PersonOut {
        account_id: account.to_owned(),
        name: if account == me.account_id {
            me.name.to_owned()
        } else {
            group
                .iter()
                .find(|member| member.account_id == account)
                .map(|member| member.name.clone())
                .unwrap_or_default()
        },
        role,
        this: account == me.account_id,
        ending,
        fingerprint: shares.root_of(account).map(key_fingerprint),
    };
    for store in &stores {
        let members = shares.members_of(&store.team_id);
        if members.is_empty() {
            continue;
        }
        let mut people = vec![person(me.account_id, "owner", false)];
        people.extend(
            members
                .iter()
                .map(|account| person(account, "member", store.void.contains(account))),
        );
        return VaultShareOut {
            state: "owner",
            people,
            complete: true,
        };
    }
    for store in &stores {
        if let Some(owner) = shares.owner_of(&store.team_id) {
            let ending = store.void.iter().any(|account| account == me.account_id);
            return VaultShareOut {
                state: "member",
                people: vec![
                    person(owner, "owner", false),
                    person(me.account_id, "member", ending),
                ],
                complete: false,
            };
        }
    }
    // Connect calls a store shared that the signed list says nothing of: do not say that
    // nobody else has it.
    if stores
        .iter()
        .any(|store| store.shared && !shares.made(&store.team_id))
    {
        return without("unverified", false);
    }
    without("not_shared", true)
}

// ---- The move ----

/// The folders of the credential before and after a move of one of them.
#[derive(Debug, PartialEq, Eq)]
struct Plan {
    before: Vec<String>,
    after: Vec<String>,
}

/// Change one folder of `before`: `to` takes the place of `from`, and the others stay.
fn plan(before: Vec<String>, from: Option<&str>, to: Option<&str>) -> CoreResult<Plan> {
    if to.is_some_and(|to| before.iter().any(|folder| folder == to)) {
        return Err(CoreError::invalid("The item is in this folder already."));
    }
    let after = match (from, to) {
        (Some(from), to) => {
            if !before.iter().any(|folder| folder == from) {
                return Err(list_out_of_date());
            }
            before
                .iter()
                .filter_map(|folder| {
                    if folder == from {
                        to.map(str::to_owned)
                    } else {
                        Some(folder.clone())
                    }
                })
                .collect()
        }
        // Without `from` the vault would replace every folder. Only a credential without a
        // folder moves this way.
        (None, Some(to)) if before.is_empty() => vec![to.to_owned()],
        (None, Some(_)) => return Err(review_again()),
        (None, None) => return Err(place_needed()),
    };
    Ok(Plan { before, after })
}

fn plan_move(vault: &Vault, id: u64, from: Option<&str>, to: Option<&str>) -> CoreResult<Plan> {
    let before = vault.item_folders(id)?;
    for folder in [from, to].into_iter().flatten() {
        require_folder(vault, folder)?;
    }
    plan(before, from, to)
}

/// How a link of the folder `root` stands to a move; `None`: it has nothing to do with it.
fn move_relation(before: bool, after: bool) -> Option<MoveRelation> {
    match (before, after) {
        (true, true) => Some(MoveRelation::Stays),
        (true, false) => Some(MoveRelation::Leaves),
        (false, true) => Some(MoveRelation::Enters),
        (false, false) => None,
    }
}

/// The live links that show the credential, or a folder that it leaves, enters, or stays in.
fn move_links(vault: &Vault, id: u64, plan: &Plan) -> CoreResult<Vec<MoveLink>> {
    let folders = vault.folders()?;
    let before = chains(&folders, &plan.before);
    let after = chains(&folders, &plan.after);
    let item = vault.item_uuid(id)?;
    let now = now();
    let mut links = Vec::new();
    for row in vault.public_links()? {
        if !row.is_live(now) {
            continue;
        }
        let relation = match &row.root {
            LinkRoot::Item(uuid) => {
                (item.as_deref() == Some(uuid.as_str())).then_some(MoveRelation::Item)
            }
            LinkRoot::Folder(uuid) => move_relation(
                before.contains(uuid.as_str()),
                after.contains(uuid.as_str()),
            ),
        };
        if let Some(relation) = relation {
            links.push(MoveLink {
                uuid: row.uuid,
                name: row.name,
                relation,
                created_at: row.created_at,
                expires_at: row.expires_at,
            });
        }
    }
    links.sort_by_key(|link| link.relation);
    Ok(links)
}

fn review(vault: &Vault, vault_name: String, request: MoveIn) -> CoreResult<MoveReview> {
    let (id, from, to) = (request.id, place(request.from), place(request.to));
    let title = vault.details(id)?.summary.title;
    let plan = plan_move(vault, id, from.as_deref(), to.as_deref())?;
    let links = move_links(vault, id, &plan)?;
    let stays: Vec<String> = plan
        .before
        .iter()
        .filter(|folder| Some(folder.as_str()) != from.as_deref())
        .cloned()
        .collect();
    Ok(MoveReview {
        id,
        title,
        vault_name,
        from: from.map(|uuid| place_of(vault, &uuid)).transpose()?,
        to: to.map(|uuid| place_of(vault, &uuid)).transpose()?,
        stays: places(vault, &stays)?,
        after: places(vault, &plan.after)?,
        expected: plan.before,
        links,
    })
}

/// Do a move that the owner reviewed. The folders must still be those of the review: another
/// device can move the credential between the two calls.
fn apply(vault: &mut Vault, request: ApplyIn) -> CoreResult<Moved> {
    let (id, from, to) = (request.id, place(request.from), place(request.to));
    let now: BTreeSet<String> = vault.item_folders(id)?.into_iter().collect();
    if now != request.expected.into_iter().collect() {
        return Err(review_again());
    }
    plan_move(vault, id, from.as_deref(), to.as_deref())?;
    let result = match (&from, &to) {
        (Some(from), to) => vault.move_item(id, Some(from), to.as_deref()),
        (None, Some(to)) => vault.add_item_to_folder(id, to),
        (None, None) => return Err(place_needed()),
    };
    result.map_err(|error| match error.kind() {
        VaultErrorKind::Conflict => review_again(),
        _ => folder_error(error, bad_name),
    })?;
    Ok(Moved {
        folders: vault.item_folders(id)?,
    })
}

impl Core {
    pub(super) fn sharing_call(&self, op: &str, request: &str) -> CoreResult<String> {
        self.require_app()?;
        match op {
            "sharing" => Ok(ok(&self.sharing(&params(request)?)?)),
            "link_revoke" => {
                let RevokeIn { vault_id, uuid } = params(request)?;
                self.link_revoke(&vault_id, &uuid)?;
                Ok(ok(&Revoked { revoked: true }))
            }
            "item_move_review" => {
                let request: MoveIn = params(request)?;
                let name = self.selected()?.name;
                self.with_vault(|vault| {
                    require_vault(vault, &request.vault_id)?;
                    Ok(ok(&review(vault, name, request)?))
                })
            }
            "item_move_apply" => {
                let request: ApplyIn = params(request)?;
                self.with_vault_mut(|vault| {
                    require_vault(vault, &request.vault_id)?;
                    Ok(ok(&apply(vault, request)?))
                })
            }
            _ => Err(CoreError::invalid("This call is not known.")),
        }
    }

    fn sharing(&self, request: &SharingIn) -> CoreResult<SharingOut> {
        // Before the network: a locked vault and another vault ask Connect nothing.
        self.with_vault(|vault| require_vault(vault, &request.vault_id))?;
        let read = if request.connect {
            match self
                .connect
                .with_account(|account| read_account(account, &request.vault_id))
            {
                Ok(Some(read)) => read,
                Ok(None) => ConnectRead::without("none", None),
                Err(error) => ConnectRead::failed(&error),
            }
        } else {
            ConnectRead::without("not_asked", None)
        };
        // The vault may be locked, or another one open, since Connect was asked.
        let name = self.selected()?.name;
        self.with_vault(|vault| {
            require_vault(vault, &request.vault_id)?;
            read_sharing(vault, name, &request.target, read)
        })
    }

    /// End a public link: first at Connect, then in the vault with the receipt. When the vault
    /// closes between the two, the link is over and the row still names it: the next `sharing`
    /// says `not_listed`, and a second revoke gets the receipt again.
    fn link_revoke(&self, vault_id: &str, uuid: &str) -> CoreResult<()> {
        let row = self.with_vault(|vault| {
            require_vault(vault, vault_id)?;
            vault.public_link(uuid)?.ok_or_else(link_gone)
        })?;
        if row.revoked_at.is_some() {
            return Ok(());
        }
        let receipt = self
            .connect
            .with_account(|account| Ok(account.revoke_public_link(&row)))
            .map_err(|error| connect_error(&error))?
            .ok_or_else(no_account)?
            .map_err(|error| revoke_error(&error))?;
        self.with_vault_mut(|vault| {
            require_vault(vault, vault_id)?;
            // False: another device wrote the revoke meanwhile. The link is over either way.
            receipt.apply(vault).map_err(|error| revoke_error(&error))?;
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VAULT: &str = "4f1c0a2b9d8e7f6a5b4c3d2e1f0a9b8c";

    fn folder(uuid: &str, parent: Option<&str>) -> Folder {
        Folder {
            uuid: uuid.to_owned(),
            parent: parent.map(str::to_owned),
            name: uuid.to_uppercase(),
            position: 0,
        }
    }

    fn tree() -> Vec<Folder> {
        vec![
            folder("atlas", None),
            folder("billing", Some("atlas")),
            folder("infra", Some("atlas")),
            folder("launch", None),
        ]
    }

    fn owned(folders: &[&str]) -> Vec<String> {
        folders.iter().map(|folder| (*folder).to_owned()).collect()
    }

    fn list(ids: &[(&str, &str)], live: u64) -> LinkList {
        LinkList {
            links: ids
                .iter()
                .map(|(id, state)| LinkView {
                    link_id: (*id).to_owned(),
                    created_at: 10,
                    expires_at: 1000,
                    one_time: false,
                    access: "anyone".to_owned(),
                    addresses: 0,
                    state: (*state).to_owned(),
                    opens: 0,
                    last_opened_at: None,
                })
                .collect(),
            live,
            limit: Some(25),
            mail: true,
            asked_at: 100,
        }
    }

    fn store(team: &str, maker: &str, shared: bool, void: &[&str]) -> VaultStoreView {
        VaultStoreView {
            team_id: team.to_owned(),
            vault_id: VAULT.to_owned(),
            name: "Studio".to_owned(),
            account_id: maker.to_owned(),
            created_at: 1,
            shared,
            devices: Vec::new(),
            void: owned(void),
        }
    }

    fn member(account: &str, name: &str) -> GroupMember {
        GroupMember {
            account_id: account.to_owned(),
            name: name.to_owned(),
            role: "member".to_owned(),
            state: "active".to_owned(),
            joined_at: None,
        }
    }

    const ME: Me<'static> = Me {
        account_id: "acc_me",
        name: "Alex",
    };

    #[test]
    fn a_move_changes_one_folder_and_keeps_the_others() {
        let both = owned(&["billing", "launch"]);
        let moved = plan(both.clone(), Some("billing"), Some("infra")).unwrap();
        assert_eq!(moved.after, owned(&["infra", "launch"]));
        let left = plan(both.clone(), Some("billing"), None).unwrap();
        assert_eq!(left.after, owned(&["launch"]));
        let alone = plan(owned(&["launch"]), Some("launch"), None).unwrap();
        assert_eq!(alone.after, Vec::<String>::new());
        let first = plan(Vec::new(), None, Some("infra")).unwrap();
        assert_eq!(first.after, owned(&["infra"]));
    }

    #[test]
    fn a_move_without_its_folder_never_replaces_every_folder() {
        let both = owned(&["billing", "launch"]);
        let code = |from, to| plan(both.clone(), from, to).unwrap_err().code;
        assert_eq!(code(None, Some("infra")), "conflict");
        assert_eq!(code(None, None), "invalid_input");
        assert_eq!(code(Some("infra"), Some("atlas")), "conflict");
        // A folder that it is in already: the move would only remove the other one.
        assert_eq!(code(Some("billing"), Some("launch")), "invalid_input");
        assert_eq!(code(Some("billing"), Some("billing")), "invalid_input");
    }

    #[test]
    fn a_folder_counts_with_the_folders_above_it() {
        let folders = tree();
        assert_eq!(
            chain(&folders, "billing"),
            BTreeSet::from(["atlas", "billing"])
        );
        assert_eq!(chain(&folders, "gone"), BTreeSet::new());
        // Two moves on two devices can make a cycle.
        let cycle = vec![folder("a", Some("b")), folder("b", Some("a"))];
        assert_eq!(chain(&cycle, "a"), BTreeSet::from(["a", "b"]));
    }

    #[test]
    fn a_link_is_direct_inherited_or_inside() {
        let folders = tree();
        let inside = BTreeSet::from(["uuid-in-billing".to_owned()]);
        let to_item = |root: LinkRoot| {
            relation(
                &root,
                &Target::Item { id: 1 },
                Some("uuid-item"),
                &owned(&["billing"]),
                &BTreeSet::new(),
                &folders,
            )
        };
        assert_eq!(
            to_item(LinkRoot::Item("uuid-item".into())),
            Some(Relation::Direct)
        );
        assert_eq!(to_item(LinkRoot::Item("uuid-other".into())), None);
        assert_eq!(
            to_item(LinkRoot::Folder("atlas".into())),
            Some(Relation::Inherited)
        );
        assert_eq!(to_item(LinkRoot::Folder("infra".into())), None);
        let to_folder = |target: &str, root: LinkRoot| {
            let target = Target::Folder {
                uuid: target.to_owned(),
            };
            relation(&root, &target, None, &[], &inside, &folders)
        };
        assert_eq!(
            to_folder("billing", LinkRoot::Folder("billing".into())),
            Some(Relation::Direct)
        );
        assert_eq!(
            to_folder("billing", LinkRoot::Folder("atlas".into())),
            Some(Relation::Inherited)
        );
        assert_eq!(
            to_folder("atlas", LinkRoot::Folder("billing".into())),
            Some(Relation::Inside)
        );
        assert_eq!(
            to_folder("atlas", LinkRoot::Item("uuid-in-billing".into())),
            Some(Relation::Inside)
        );
        assert_eq!(to_folder("atlas", LinkRoot::Folder("launch".into())), None);
    }

    #[test]
    fn connect_decides_the_state_of_a_live_link_only() {
        assert_eq!(state_of(false, 10, Some("live"), None), "expired");
        assert_eq!(state_of(true, 10, None, None), "live");
        let some = list(&[("other", "live")], 1);
        assert_eq!(state_of(true, 10, Some("opened"), Some(&some)), "opened");
        assert_eq!(state_of(true, 10, Some("live"), Some(&some)), "live");
        assert_eq!(state_of(true, 10, None, Some(&some)), "not_listed");
        // Made after the list was asked for, and a list that contradicts itself.
        assert_eq!(state_of(true, 200, None, Some(&some)), "live");
        assert_eq!(state_of(true, 10, None, Some(&list(&[], 3))), "live");
        assert_eq!(state_of(true, 10, None, Some(&list(&[], 0))), "not_listed");
    }

    #[test]
    fn the_people_come_from_the_signed_list() {
        let shares = ListShares {
            peers: vec![("acc_ola".to_owned(), vec![4; 65])],
            stores: owned(&["t_own"]),
            shares: vec![("t_own".to_owned(), "acc_ola".to_owned())],
            ..ListShares::default()
        };
        let group = [member("acc_ola", "Ola"), member("acc_jan", "Jan")];
        let stores = [store("t_own", "acc_me", true, &[])];
        let share = vault_share(&ME, Some(&shares), &stores, &group, VAULT);
        assert_eq!((share.state, share.complete), ("owner", true));
        // Jan is in the group and has no share: only the signed list gives access.
        let people: Vec<_> = share
            .people
            .iter()
            .map(|p| (p.name.as_str(), p.role, p.this, p.fingerprint.is_some()))
            .collect();
        assert_eq!(
            people,
            [
                ("Alex", "owner", true, false),
                ("Ola", "member", false, true)
            ]
        );
        // Connect counts the share as void: it ends.
        let void = [store("t_own", "acc_me", true, &["acc_ola"])];
        assert!(vault_share(&ME, Some(&shares), &void, &group, VAULT).people[1].ending);
        // Another vault of the account.
        let other = vault_share(&ME, Some(&shares), &stores, &group, "another");
        assert_eq!((other.state, other.people.len()), ("not_shared", 0));
    }

    #[test]
    fn a_vault_of_another_account_is_not_complete() {
        let shares = ListShares {
            peers: vec![("acc_ola".to_owned(), vec![4; 65])],
            joins: vec![("t_ola".to_owned(), "acc_ola".to_owned())],
            ..ListShares::default()
        };
        let stores = [store("t_ola", "acc_ola", true, &[])];
        let share = vault_share(&ME, Some(&shares), &stores, &[], VAULT);
        assert_eq!((share.state, share.complete), ("member", false));
        assert_eq!(share.people[0].account_id, "acc_ola");
        assert_eq!(share.people[0].name, "", "no name is made up");
        assert!(share.people[1].this);
    }

    #[test]
    fn an_answer_that_does_not_verify_never_says_that_nobody_has_the_vault() {
        let stores = [store("t_x", "acc_ola", true, &[])];
        let unverified = vault_share(&ME, None, &stores, &[], VAULT);
        assert_eq!(
            (unverified.state, unverified.complete),
            ("unverified", false)
        );
        let unnamed = vault_share(&ME, Some(&ListShares::default()), &stores, &[], VAULT);
        assert_eq!(unnamed.state, "unverified");
        // A store of this account without a share.
        let own = ListShares {
            stores: owned(&["t_own"]),
            ..ListShares::default()
        };
        let stores = [store("t_own", "acc_me", false, &[])];
        assert_eq!(
            vault_share(&ME, Some(&own), &stores, &[], VAULT).state,
            "not_shared"
        );
    }
}
