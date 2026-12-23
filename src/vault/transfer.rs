//! Moving one credential, with every secret, to another unlocked vault (design R9).
//!
//! The steps, for the bridge of a native app:
//!
//! 1. Unlock both vaults. Read who shares each vault as a whole ([`VaultAudience`]).
//! 2. [`TransferPlan::prepare`] checks the credential and the target and names the access
//!    before and after ([`TransferPreview`]). It writes nothing.
//! 3. Show the preview. Do the owner check for exactly [`TransferPlan::digest`].
//! 4. [`TransferPlan::approve`] takes the digest that the owner confirmed.
//! 5. Read the audiences again and call [`ApprovedTransfer::commit`].
//!
//! This module does no owner check: it has no channel to the owner. A caller without a
//! fresh proof for the digest must not call `commit`.
//!
//! **Handles.** Every call takes the two vaults that the app holds unlocked already. It uses
//! their open connections under the file locks that they hold. It opens no file, attaches
//! none, and needs no passphrase. With each vault behind a mutex, lock both for the whole
//! call, always in the same order (the active vault first), and give `as_mut()` of the slots.
//!
//! **What moves.** The credential as sync defines it: name, kind, notes, tags, every field
//! with the passkey, the archive state, "Always ask me", the declaration, the variable, the
//! connector, the short-lived source, and its own history. It gets the chosen folder or none.
//!
//! **What does not move.** Its folders, its shares, and everything about agents: grants,
//! exceptions, answers, scopes, requests, uses, and origin. They end with the credential in
//! the source vault. "Always ask me", a placeholder, and a lease only make the use by agents
//! stricter, so they stay on.
//!
//! **No single commit over two vaults.** Each vault is a SQLCipher file with its own key, and
//! no transaction spans both. `commit` holds both files exclusively and prepares both
//! changes. It then makes the copy durable, and only after that deletes the source. So the
//! credential is in one vault or in both, never in none. An interruption between the two
//! steps leaves it in both, with only access that the owner saw: the old access, and the
//! access of the preview.
//!
//! **Retry.** The UUID of the copy comes from the two vault IDs and the UUID of the
//! credential. A second transfer finds the copy of an interrupted one, on every device, and
//! only deletes the source ([`TransferPreview::finishes_earlier`]). It refuses when the two
//! differ ([`Refusal::CopyDiffers`]), so no edit is lost. [`pending_transfers`] lists them.
//!
//! No text, error, or `Debug` output of this module holds a field value or notes.

pub mod wire;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use ring::digest;
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior};
use zeroize::Zeroizing;

use super::agents::now_unix;
use super::exceptions::Standing;
use super::transfer_record::{Record, Seal};
use super::types::{FieldSummary, VaultError, VaultErrorKind, VaultResult, err};
use super::{
    LinkRoot, Vault, delete_item_rows, fresh_epoch, map_open_err, require_pragma_i64, to_hex,
    to_public_id, to_public_revision, to_sql_id, to_sql_revision,
};
use crate::contracts::CredentialKind;

/// How many deleted copies of one credential a target vault can remember.
const MAX_GENERATIONS: u32 = 1000;
/// `PRAGMA synchronous = EXTRA`.
const SYNCHRONOUS_EXTRA: i64 = 3;

fn storage<E>(_: E) -> VaultError {
    err(VaultErrorKind::Storage)
}

/// One of the two vaults of a transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Source,
    Destination,
}

/// What a person may do with a vault that is shared as a whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PersonRole {
    /// The account that made the vault store.
    Owner,
    /// An account that joined.
    Member,
    /// An account with an active share that did not join yet. It can join at any time.
    Invited,
}

/// One other person with a whole vault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultPerson {
    pub account_id: String,
    /// The verified name that the app shows for the account.
    pub name: String,
    pub role: PersonRole,
}

/// The people who share a whole vault, as the bridge read them from the signed account
/// lists. The vault does not know them, so the bridge must say what it read: without a
/// complete list there is no transfer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VaultAudience {
    /// The relay team whose list was read: [`super::RelayDevice::team_id`]. `None` only for
    /// a vault without relay sync. Another value is [`TransferError::Audience`].
    pub team_id: Option<String>,
    /// Every other person, also one who did not join yet. Not this account.
    pub people: Vec<VaultPerson>,
}

/// The people of both vaults.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TransferAudiences {
    pub source: VaultAudience,
    pub destination: VaultAudience,
}

/// What the owner chose.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferRequest {
    pub item_id: u64,
    /// The revision in the view of the owner. Another one is [`TransferError::Changed`].
    pub expected_revision: u64,
    /// A folder of the destination vault. `None`: no folder.
    pub folder: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PartyKind {
    /// An account that shares the whole vault.
    Person,
    /// Another device with a copy of the vault through sync.
    Device,
    /// A trusted device that answers the questions of the vault.
    ApprovalDevice,
    /// A connected agent.
    Agent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PartyAccess {
    /// Reads every secret of the vault.
    ReadsVault,
    /// Reads every secret of the vault after it joins.
    MayJoin,
    /// Allows or denies the use by agents.
    AnswersRequests,
    /// The bouncer decides each use.
    BouncerDecides,
    /// Each use waits for the owner.
    AlwaysAsk,
    /// No use while the credential is archived.
    Archived,
}

/// Someone or something with access to the credential in one of the vaults.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Party {
    pub kind: PartyKind,
    /// The account ID, the device ID, or the number of the agent in its vault.
    pub id: String,
    /// Empty for a device that gave no name.
    pub name: String,
    pub access: PartyAccess,
}

impl Party {
    /// The same party in the other vault. Agents have numbers of their own in each vault.
    fn is(&self, other: &Self) -> bool {
        self.kind != PartyKind::Agent && self.kind == other.kind && self.id == other.id
    }
}

/// Who has access after the transfer, compared with before.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccessChange {
    pub gains: Vec<Party>,
    /// In both vaults, with the access of the destination vault.
    pub keeps: Vec<Party>,
    /// These lose the credential. What they saw, copied, or did not sync yet stays theirs.
    pub loses: Vec<Party>,
}

impl AccessChange {
    fn between(before: Vec<Party>, after: Vec<Party>) -> Self {
        let loses = before
            .iter()
            .filter(|old| !after.iter().any(|new| new.is(old)))
            .cloned()
            .collect();
        let (keeps, gains) = after
            .into_iter()
            .partition(|new| before.iter().any(|old| old.is(new)));
        Self {
            gains,
            keeps,
            loses,
        }
    }
}

/// What the owner must know besides the access.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Notice {
    /// This many credentials of the destination vault have the same name.
    SameTitle(usize),
    /// A public link to a folder shows, or can show, an old copy of the credential until it
    /// ends. The transfer cannot take it back.
    FolderLink { name: String, expires_at: u64 },
    /// The shares of the credential itself with these shared vaults end.
    SharesEnd(Vec<String>),
    /// An agent replaced this field, and the value before it can still be put back. That
    /// value does not move and is gone after the transfer.
    PreviousValueLost { field: String },
}

/// What the owner sees and confirms. It has no secret value and no notes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferPreview {
    pub title: String,
    pub kind: CredentialKind,
    pub revision: u64,
    /// Every field that moves, by name, without the reserved passkey fields.
    pub fields: Vec<FieldSummary>,
    pub has_passkey: bool,
    pub archived: bool,
    pub always_ask: bool,
    /// The folder in the destination vault. When the transfer finishes an earlier one, the
    /// folder where the copy is now, not the one of the request.
    pub folder: Option<String>,
    /// The names from the top level to [`Self::folder`].
    pub folder_path: Vec<String>,
    pub access: AccessChange,
    pub notices: Vec<Notice>,
    /// The copy is in the destination vault already. The transfer only deletes the source.
    pub finishes_earlier: bool,
}

/// Why a credential cannot move. The owner can do something about most of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// A kind, a size, or a field that this version cannot write back as it is.
    UnsupportedRecord,
    /// The stored passkey does not parse.
    UnreadablePasskey,
    /// A read-only mirror of a credential of a shared vault.
    Mirror,
    /// A key that a team host made for one member.
    MemberKey,
    /// Keys of members come from this credential.
    HasMemberKeys,
    /// It came from a restored backup, and its agent settings wait for a review.
    NeedsReview,
    /// A copy that sync kept for a conflict.
    ConflictCopy,
    /// Copies that sync kept for a conflict still hold its secrets in the source vault.
    HasConflictCopies,
    /// These public links to the credential are open. Revoke them first: only Connect ends
    /// a link, and the vault must not forget one that still opens.
    PublicLinks(Vec<String>),
    /// Another credential of the destination vault has this variable name.
    VariableTaken(String),
    /// This credential of the destination vault has the same passkey.
    PasskeyTaken { title: String },
    /// The copy of an earlier transfer is in the destination vault, and one of the two
    /// changed since. The owner keeps one and deletes the other.
    CopyDiffers,
    /// The credential is a file, and the files of the destination vault have no room for it
    /// (`check_file_budget`).
    FilesFull,
}

/// Why nothing was moved. Only [`TransferError::Unconfirmed`] can leave a change behind.
#[derive(Debug)]
pub enum TransferError {
    /// The vault is locked, or its unlock time is over.
    Locked(Side),
    /// Both are copies of one vault.
    SameVault,
    /// The chosen folder is not in the destination vault.
    FolderGone,
    /// The bridge gave no complete list of the people of this vault.
    Audience(Side),
    /// The credential cannot move as it is now.
    Refused(Vec<Refusal>),
    /// The credential, the target, or the access is not the one of the preview, or a vault
    /// was locked since. Prepare again and show the new preview.
    Changed,
    /// A write failed, and the vault did not say if it took effect. The credential is in at
    /// least one of the vaults. Unlock both again; [`pending_transfers`] tells the rest.
    Unconfirmed,
    Vault(VaultError),
}

impl From<VaultError> for TransferError {
    fn from(error: VaultError) -> Self {
        Self::Vault(error)
    }
}

impl fmt::Display for TransferError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Locked(Side::Source) => f.write_str("the source vault is locked"),
            Self::Locked(Side::Destination) => f.write_str("the destination vault is locked"),
            Self::SameVault => f.write_str("both files are the same vault"),
            Self::FolderGone => f.write_str("the folder is not in the destination vault"),
            Self::Audience(_) => f.write_str("the people of a shared vault are not known"),
            Self::Refused(_) => f.write_str("the credential cannot move as it is"),
            Self::Changed => f.write_str("the preview is out of date"),
            Self::Unconfirmed => f.write_str("the result of the transfer is not known"),
            Self::Vault(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for TransferError {}

pub type TransferResult<T> = Result<T, TransferError>;

/// The credential in the destination vault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transferred {
    pub item_id: u64,
    pub uuid: String,
}

/// The result of a commit. Both cases have the credential in the destination vault.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransferOutcome {
    /// The source is deleted.
    Moved(Transferred),
    /// The copy is durable, and the source is still there: its delete failed. The old access
    /// stays until the owner transfers the credential again, which only deletes the source.
    SourceRemains(Transferred),
}

/// A credential that an interrupted transfer left in both vaults.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingTransfer {
    /// The credential in the source vault.
    pub item_id: u64,
    pub title: String,
    pub revision: u64,
    /// The copy in the destination vault.
    pub copy_id: u64,
}

/// A checked transfer that waits for the owner. It holds no secret and ends with the unlock
/// of either vault.
pub struct TransferPlan {
    request: TransferRequest,
    preview: TransferPreview,
    digest: [u8; 32],
    nonce: Zeroizing<[u8; 32]>,
    epochs: ([u8; 32], [u8; 32]),
}

impl fmt::Debug for TransferPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TransferPlan")
            .field("request", &self.request)
            .finish_non_exhaustive()
    }
}

/// A plan whose digest the owner confirmed.
#[derive(Debug)]
pub struct ApprovedTransfer(TransferPlan);

impl TransferPlan {
    /// Check the transfer and name its access. Nothing is written.
    pub fn prepare(
        source: &Vault,
        destination: &Vault,
        request: TransferRequest,
        audiences: &TransferAudiences,
    ) -> TransferResult<Self> {
        require_open(source, destination)?;
        let nonce = Zeroizing::new(fresh_epoch()?);
        let facts = Facts::gather(source, destination, &request, audiences, &nonce)?;
        Ok(Self {
            request,
            preview: facts.preview,
            digest: facts.digest,
            nonce,
            epochs: (source.epoch(), destination.epoch()),
        })
    }

    pub fn preview(&self) -> &TransferPreview {
        &self.preview
    }

    /// The digest that the owner check binds: 64 hexadecimal characters over the two vaults,
    /// the content of the credential, the folder, the access, and the notices. A random key
    /// of this plan is in it, so it says nothing about a secret and is never valid twice.
    pub fn digest(&self) -> String {
        to_hex(&self.digest)
    }

    /// The owner confirmed `digest`. Another digest is [`TransferError::Changed`].
    pub fn approve(self, digest: &str) -> TransferResult<ApprovedTransfer> {
        if digest == self.digest() {
            Ok(ApprovedTransfer(self))
        } else {
            Err(TransferError::Changed)
        }
    }
}

impl ApprovedTransfer {
    pub fn preview(&self) -> &TransferPreview {
        self.0.preview()
    }

    /// Move the credential. `audiences` must be read again after the owner check. Every fact
    /// of the preview is read again while both files are held. Any difference writes nothing:
    /// it is [`TransferError::Changed`], or the more exact error, for example a new
    /// [`Refusal`].
    pub fn commit(
        &self,
        source: &mut Vault,
        destination: &mut Vault,
        audiences: &TransferAudiences,
    ) -> TransferResult<TransferOutcome> {
        self.commit_with(source, destination, audiences, finish)
    }

    /// [`Self::commit`] with the last step as `finish`, so a test can stop between the two
    /// commits.
    pub(super) fn commit_with(
        &self,
        source: &mut Vault,
        destination: &mut Vault,
        audiences: &TransferAudiences,
        finish: impl FnOnce(Transaction<'_>, Transaction<'_>) -> bool,
    ) -> TransferResult<TransferOutcome> {
        let plan = &self.0;
        require_open(source, destination)?;
        if plan.epochs != (source.epoch(), destination.epoch()) {
            return Err(TransferError::Changed);
        }
        // The exclusive borrows last to the end; the reads below use the connection of the
        // transaction.
        let (source, destination) = (&*source, &*destination);
        let (from, to) = (source.conn_ref()?, destination.conn_ref()?);
        // Set before the transactions, and set back after they end.
        let _durable = (Durable::on(from)?, Durable::on(to)?);
        let to_tx = begin(to)?;
        let from_tx = begin(from)?;
        let facts = Facts::gather(source, destination, &plan.request, audiences, &plan.nonce)?;
        if facts.digest != plan.digest {
            return Err(TransferError::Changed);
        }
        let record = facts.record;
        let (copy, uuid) = match facts.copy {
            Target::New(uuid) => {
                let place = destination.add_place(plan.request.folder.as_deref())?;
                let id = record.write(&to_tx, &uuid, place.as_ref())?;
                let written = Record::load(&to_tx, id)?;
                if written.digest(&plan.nonce) != record.digest(&plan.nonce) {
                    return Err(err(VaultErrorKind::Storage).into());
                }
                (id, uuid)
            }
            // The facts hold only when the copy is equal to the source.
            Target::Kept { id, uuid } => (id, uuid),
        };
        let moved = Transferred {
            item_id: to_public_id(copy)?,
            uuid,
        };
        delete_item_rows(&from_tx, record.id)?;
        // An unlock time that ended while the owner read the preview stops both commits.
        let fences = (source.delivery_fence(), destination.delivery_fence());
        let finished = fences
            .0
            .deliver(|| fences.1.deliver(|| finish(to_tx, from_tx)));
        match finished {
            None => return Err(TransferError::Locked(Side::Source)),
            Some(None) => return Err(TransferError::Locked(Side::Destination)),
            Some(Some(true)) => return Ok(TransferOutcome::Moved(moved)),
            Some(Some(false)) => {}
        }
        // A commit that reports an error can still have taken effect. Read what is there.
        match (has_item(to, &moved.uuid), has_item(from, &record.uuid)) {
            (Ok(true), Ok(true)) => Ok(TransferOutcome::SourceRemains(moved)),
            (Ok(true), Ok(false)) => Ok(TransferOutcome::Moved(moved)),
            (Ok(false), Ok(true)) => Err(err(VaultErrorKind::Storage).into()),
            _ => Err(TransferError::Unconfirmed),
        }
    }
}

/// The credentials that an interrupted transfer from `source` left in both vaults. Finish
/// each with a new [`TransferPlan`].
pub fn pending_transfers(
    source: &Vault,
    destination: &Vault,
) -> TransferResult<Vec<PendingTransfer>> {
    require_open(source, destination)?;
    let (from, to) = vault_ids(source, destination)?;
    let mut pending = Vec::new();
    for (item_id, uuid) in source.item_uuids()? {
        if let Target::Kept { id, .. } = find_copy(destination.conn_ref()?, &from, &uuid, &to)? {
            let summary = source.details(item_id)?.summary;
            pending.push(PendingTransfer {
                item_id,
                title: summary.title,
                revision: summary.revision,
                copy_id: to_public_id(id)?,
            });
        }
    }
    Ok(pending)
}

/// Commit the copy, then the delete. The order is the guarantee of this module: the source
/// goes only after the copy is durable.
fn finish(to: Transaction<'_>, from: Transaction<'_>) -> bool {
    // A failed first commit drops `from`, which rolls the delete back.
    to.commit().is_ok() && from.commit().is_ok()
}

fn require_open(source: &Vault, destination: &Vault) -> TransferResult<()> {
    if source.is_locked() {
        return Err(TransferError::Locked(Side::Source));
    }
    if destination.is_locked() {
        return Err(TransferError::Locked(Side::Destination));
    }
    Ok(())
}

fn vault_ids(source: &Vault, destination: &Vault) -> TransferResult<(String, String)> {
    let from = source.sync_identity()?.vault_id;
    let to = destination.sync_identity()?.vault_id;
    if from == to {
        return Err(TransferError::SameVault);
    }
    Ok((from, to))
}

/// Hold the file: no other connection reads or writes it until the end, so a commit cannot
/// fail because of a reader.
fn begin(conn: &Connection) -> VaultResult<Transaction<'_>> {
    Transaction::new_unchecked(conn, TransactionBehavior::Exclusive).map_err(map_open_err)
}

/// The strongest commit of SQLite while it lives. The usual one can lose the last commit in
/// a power loss: the directory can still name the rollback journal, which then undoes it.
/// Here that would undo the copy after the source is gone. `EXTRA` syncs the directory, and
/// `fullfsync` empties the write cache of the drive on Apple platforms.
struct Durable<'a> {
    conn: &'a Connection,
    synchronous: i64,
    fullfsync: i64,
}

impl<'a> Durable<'a> {
    fn on(conn: &'a Connection) -> VaultResult<Self> {
        let durable = Self {
            conn,
            synchronous: require_pragma_i64(conn, "synchronous")?,
            fullfsync: require_pragma_i64(conn, "fullfsync")?,
        };
        durable.set(SYNCHRONOUS_EXTRA, 1)?;
        if require_pragma_i64(conn, "synchronous")? != SYNCHRONOUS_EXTRA
            || require_pragma_i64(conn, "fullfsync")? != 1
        {
            return Err(err(VaultErrorKind::Storage));
        }
        Ok(durable)
    }

    fn set(&self, synchronous: i64, fullfsync: i64) -> VaultResult<()> {
        self.conn
            .pragma_update(None, "synchronous", synchronous)
            .and_then(|()| self.conn.pragma_update(None, "fullfsync", fullfsync))
            .map_err(storage)
    }
}

impl Drop for Durable<'_> {
    fn drop(&mut self) {
        // A failure leaves the stronger setting on until the vault locks.
        let _ = self.set(self.synchronous, self.fullfsync);
    }
}

/// The first 16 bytes of a SHA-256 over `parts`, as the UUIDs of the vault are written.
pub(super) fn derived_uuid(parts: &[&str]) -> String {
    let mut hash = digest::Context::new(&digest::SHA256);
    hash.update(b"apassy-transfer-v1");
    for part in parts {
        hash.update(&u64::try_from(part.len()).unwrap_or(u64::MAX).to_be_bytes());
        hash.update(part.as_bytes());
    }
    to_hex(&hash.finish().as_ref()[..16])
}

/// The copy in the destination vault: the UUID that it gets, or the one that is there.
enum Target {
    New(String),
    Kept { id: i64, uuid: String },
}

/// The copy of the credential `item` of the vault `from` in the vault `to`. A copy that was
/// deleted there stays deleted for sync, so the next copy gets another UUID.
fn find_copy(conn: &Connection, from: &str, item: &str, to: &str) -> VaultResult<Target> {
    for generation in 0..MAX_GENERATIONS {
        let uuid = derived_uuid(&["item", from, item, to, &generation.to_string()]);
        let id: Option<i64> = conn
            .query_row("SELECT id FROM item WHERE uuid = ?1", [&uuid], |row| {
                row.get(0)
            })
            .optional()
            .map_err(storage)?;
        if let Some(id) = id {
            return Ok(Target::Kept { id, uuid });
        }
        let deleted: bool = exists(
            conn,
            "SELECT EXISTS(SELECT 1 FROM sync_tombstone WHERE uuid = ?1)",
            &uuid,
        )?;
        if !deleted {
            return Ok(Target::New(uuid));
        }
    }
    Err(err(VaultErrorKind::Storage))
}

fn exists(conn: &Connection, sql: &str, value: &str) -> VaultResult<bool> {
    conn.query_row(sql, [value], |row| row.get(0))
        .map_err(storage)
}

fn has_item(conn: &Connection, uuid: &str) -> VaultResult<bool> {
    exists(
        conn,
        "SELECT EXISTS(SELECT 1 FROM item WHERE uuid = ?1)",
        uuid,
    )
}

/// Everything that the owner confirms, read once from both vaults.
struct Facts {
    preview: TransferPreview,
    digest: [u8; 32],
    record: Record,
    copy: Target,
}

impl Facts {
    fn gather(
        source: &Vault,
        destination: &Vault,
        request: &TransferRequest,
        audiences: &TransferAudiences,
        nonce: &[u8; 32],
    ) -> TransferResult<Self> {
        let (from_id, to_id) = vault_ids(source, destination)?;
        let (from, to) = (source.conn_ref()?, destination.conn_ref()?);
        let record = Record::load(from, to_sql_id(request.item_id)?)?;
        if record.revision != to_sql_revision(request.expected_revision)? {
            return Err(TransferError::Changed);
        }
        let content = record.digest(nonce);
        let copy = find_copy(to, &from_id, &record.uuid, &to_id)?;
        let kept = match &copy {
            Target::New(_) => None,
            Target::Kept { id, .. } => Some(*id),
        };

        let mut refusals = source_refusals(source, request.item_id, &record)?;
        refusals.extend(destination_refusals(to, &record, kept)?);
        if let Some(id) = kept {
            let equal = match Record::load(to, id) {
                Ok(copy) => copy.digest(nonce) == content,
                Err(TransferError::Refused(_)) => false,
                Err(error) => return Err(error),
            };
            if !equal {
                refusals.push(Refusal::CopyDiffers);
            }
        }
        if !refusals.is_empty() {
            return Err(TransferError::Refused(refusals));
        }

        let copy_id = kept.map(to_public_id).transpose()?;
        let folder = match copy_id {
            Some(id) => destination.item_folders(id)?.into_iter().next(),
            None => request.folder.clone(),
        };
        let folder_path =
            destination
                .folder_path(folder.as_deref())
                .map_err(|error| match error.kind() {
                    VaultErrorKind::NotFound => TransferError::FolderGone,
                    _ => error.into(),
                })?;
        let preview = TransferPreview {
            title: record.draft.title.clone(),
            kind: record.draft.kind,
            revision: to_public_revision(record.revision)?,
            fields: record
                .draft
                .fields
                .iter()
                .map(|field| FieldSummary {
                    name: field.name.clone(),
                    secret: field.secret,
                })
                .collect(),
            has_passkey: record.has_passkey(),
            archived: record.archived(),
            always_ask: record.always_ask,
            folder,
            folder_path,
            access: AccessChange::between(
                parties(
                    source,
                    Side::Source,
                    &audiences.source,
                    Some(request.item_id),
                    &record,
                )?,
                parties(
                    destination,
                    Side::Destination,
                    &audiences.destination,
                    copy_id,
                    &record,
                )?,
            ),
            notices: notices(source, to, request.item_id, &record, kept)?,
            finishes_earlier: kept.is_some(),
        };

        let mut seal = Seal::new(nonce, "apassy-transfer-plan-v1");
        for part in [&from_id, &to_id, &record.uuid] {
            seal.text(part);
        }
        match &copy {
            Target::New(uuid) | Target::Kept { uuid, .. } => seal.text(uuid),
        }
        seal.bytes(&content);
        // The digest never leaves this session, so the derived text form is stable enough.
        // It names every field, so a new one of the preview is in the digest too.
        seal.text(&format!("{preview:?}"));
        Ok(Self {
            preview,
            digest: seal.finish(),
            record,
            copy,
        })
    }
}

/// What in the source vault stops the transfer.
fn source_refusals(vault: &Vault, item: u64, record: &Record) -> VaultResult<Vec<Refusal>> {
    let conn = vault.conn_ref()?;
    let mut refusals = Vec::new();
    if vault.item_home(item)?.is_some() {
        refusals.push(Refusal::Mirror);
    }
    let member_key: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM member_key WHERE item_id = ?1)",
            [record.id],
            |row| row.get(0),
        )
        .map_err(storage)?;
    if member_key {
        refusals.push(Refusal::MemberKey);
    }
    if exists(
        conn,
        "SELECT EXISTS(SELECT 1 FROM member_key WHERE source_uuid = ?1)",
        &record.uuid,
    )? {
        refusals.push(Refusal::HasMemberKeys);
    }
    if vault.needs_review(item)? {
        refusals.push(Refusal::NeedsReview);
    }
    let copies = vault.conflict_copies()?;
    if copies.contains_key(&item) {
        refusals.push(Refusal::ConflictCopy);
    }
    if copies.values().any(|origin| *origin == Some(item)) {
        refusals.push(Refusal::HasConflictCopies);
    }
    let now = now_unix();
    let links: Vec<String> = vault
        .public_links_of(&LinkRoot::Item(record.uuid.clone()))?
        .into_iter()
        .filter(|link| link.is_live(now))
        .map(|link| link.name)
        .collect();
    if !links.is_empty() {
        refusals.push(Refusal::PublicLinks(links));
    }
    Ok(refusals)
}

/// What in the destination vault stops the transfer. `kept` is the copy of an earlier one.
fn destination_refusals(
    conn: &Connection,
    record: &Record,
    kept: Option<i64>,
) -> VaultResult<Vec<Refusal>> {
    let mut refusals = Vec::new();
    let has_copy = kept.is_some();
    // No row has the ID 0.
    let kept = kept.unwrap_or(0);
    if let Some(name) = record.variable_name() {
        let taken: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM env_binding WHERE env_name = ?1 AND item_id <> ?2)",
                (name, kept),
                |row| row.get(0),
            )
            .map_err(storage)?;
        if taken {
            refusals.push(Refusal::VariableTaken(name.to_owned()));
        }
    }
    if let Some((rp_id, credential_id)) = record.passkey_id() {
        let title: Option<String> = conn
            .query_row(
                "SELECT i.title FROM item i
                 JOIN item_field c ON c.item_id = i.id AND c.name = 'passkey_credential_id'
                 JOIN item_field r ON r.item_id = i.id AND r.name = 'passkey_rp_id'
                 WHERE c.value = ?1 AND r.value = ?2 AND i.id <> ?3 ORDER BY i.id LIMIT 1",
                (credential_id, rp_id, kept),
                |row| row.get(0),
            )
            .optional()
            .map_err(storage)?;
        if let Some(title) = title {
            refusals.push(Refusal::PasskeyTaken { title });
        }
    }
    // A copy that is there already takes no more room, so the transfer can always finish.
    if !has_copy && !record.fits_files(conn)? {
        refusals.push(Refusal::FilesFull);
    }
    Ok(refusals)
}

/// Everyone with access to the credential in `vault`: the people and devices that hold the
/// whole vault, the devices that answer for it, and the agents that see the credential.
/// `item` is its ID there, `None` while it is not there yet.
fn parties(
    vault: &Vault,
    side: Side,
    audience: &VaultAudience,
    item: Option<u64>,
    record: &Record,
) -> TransferResult<Vec<Party>> {
    let team = vault.relay_device()?.map(|device| device.team_id);
    let mut accounts = BTreeSet::new();
    if audience.team_id != team
        || audience.people.iter().any(|person| {
            person.account_id.trim().is_empty()
                || person.name.trim().is_empty()
                || !accounts.insert(&person.account_id)
        })
    {
        return Err(TransferError::Audience(side));
    }
    let mut parties: Vec<Party> = audience
        .people
        .iter()
        .map(|person| Party {
            kind: PartyKind::Person,
            id: person.account_id.clone(),
            name: person.name.clone(),
            access: match person.role {
                PersonRole::Owner | PersonRole::Member => PartyAccess::ReadsVault,
                PersonRole::Invited => PartyAccess::MayJoin,
            },
        })
        .collect();
    parties.extend(synced_devices(vault.conn_ref()?)?);
    for device in vault.trusted_devices()? {
        parties.push(Party {
            kind: PartyKind::ApprovalDevice,
            id: device.uuid,
            name: device.name,
            access: PartyAccess::AnswersRequests,
        });
    }
    for agent in vault.list_agents()? {
        if agent.revoked {
            continue;
        }
        let view = vault.agent_view(agent.id)?;
        // An agent that is restricted to a list does not see a new credential.
        let standing = match item {
            Some(item) => view.standing(item),
            None if view.restricted => Standing::Never,
            None => Standing::Normal,
        };
        let access = match standing {
            Standing::Never => continue,
            _ if record.archived() => PartyAccess::Archived,
            Standing::AlwaysAsk => PartyAccess::AlwaysAsk,
            Standing::Normal if record.always_ask => PartyAccess::AlwaysAsk,
            Standing::Normal => PartyAccess::BouncerDecides,
        };
        parties.push(Party {
            kind: PartyKind::Agent,
            id: agent.id.to_string(),
            name: agent.name,
            access,
        });
    }
    // The order of the lists of the bridge is no change of the access.
    parties.sort_by(|a, b| (a.kind, &a.name, &a.id).cmp(&(b.kind, &b.name, &b.id)));
    Ok(parties)
}

/// The other devices that wrote this vault through a folder or a relay.
fn synced_devices(conn: &Connection) -> VaultResult<Vec<Party>> {
    let mut stmt = conn
        .prepare(
            "SELECT device_id, name FROM sync_peer
             WHERE device_id NOT IN (SELECT device_id FROM sync_device)",
        )
        .map_err(storage)?;
    stmt.query_map([], |row| {
        Ok(Party {
            kind: PartyKind::Device,
            id: row.get(0)?,
            name: row.get(1)?,
            access: PartyAccess::ReadsVault,
        })
    })
    .map_err(storage)?
    .collect::<Result<_, _>>()
    .map_err(storage)
}

fn notices(
    source: &Vault,
    destination: &Connection,
    item: u64,
    record: &Record,
    kept: Option<i64>,
) -> VaultResult<Vec<Notice>> {
    let mut notices = Vec::new();
    let title = record.draft.title.to_lowercase();
    let same = {
        let mut stmt = destination
            .prepare("SELECT title FROM item WHERE id <> ?1")
            .map_err(storage)?;
        let titles = stmt
            .query_map([kept.unwrap_or(0)], |row| row.get::<_, String>(0))
            .map_err(storage)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(storage)?;
        titles
            .iter()
            .filter(|other| other.to_lowercase() == title)
            .count()
    };
    if same > 0 {
        notices.push(Notice::SameTitle(same));
    }
    notices.extend(folder_links(source, item, record.id)?);
    let shares: Vec<String> = {
        let mut stmt = source
            .conn_ref()?
            .prepare(
                "SELECT COALESCE(v.name, s.shared_vault_uuid) FROM item_share s
                 LEFT JOIN shared_vault v ON v.uuid = s.shared_vault_uuid
                 WHERE s.item_id = ?1 ORDER BY 1",
            )
            .map_err(storage)?;
        stmt.query_map([record.id], |row| row.get(0))
            .map_err(storage)?
            .collect::<Result<_, _>>()
            .map_err(storage)?
    };
    if !shares.is_empty() {
        notices.push(Notice::SharesEnd(shares));
    }
    if let Some(previous) = source.previous_value(item)? {
        notices.push(Notice::PreviousValueLost {
            field: previous.field,
        });
    }
    Ok(notices)
}

/// The open links to a folder that show the credential: a folder that it is in now, one
/// above it, or a link whose making is in its history. A link that another device made
/// before the credential left the folder leaves no trace here.
fn folder_links(vault: &Vault, item: u64, row: i64) -> VaultResult<Vec<Notice>> {
    let now = now_unix();
    let mut links = vault.public_links()?;
    links.retain(|link| link.is_live(now) && matches!(link.root, LinkRoot::Folder(_)));
    if links.is_empty() {
        return Ok(Vec::new());
    }
    let parents: BTreeMap<String, Option<String>> = vault
        .folders()?
        .into_iter()
        .map(|folder| (folder.uuid, folder.parent))
        .collect();
    let mut around = BTreeSet::new();
    for folder in vault.item_folders(item)? {
        let mut at = Some(folder);
        while let Some(folder) = at {
            at = parents.get(&folder).cloned().flatten();
            if !around.insert(folder) {
                break;
            }
        }
    }
    let made: BTreeSet<String> = {
        let mut stmt = vault
            .conn_ref()?
            .prepare("SELECT detail FROM item_event WHERE item_id = ?1 AND kind = 'link_created'")
            .map_err(storage)?;
        stmt.query_map([row], |row| row.get(0))
            .map_err(storage)?
            .collect::<Result<_, _>>()
            .map_err(storage)?
    };
    Ok(links
        .into_iter()
        .filter(|link| around.contains(link.root.uuid()) || made.contains(&link.name))
        .map(|link| Notice::FolderLink {
            name: link.name,
            expires_at: link.expires_at,
        })
        .collect())
}
