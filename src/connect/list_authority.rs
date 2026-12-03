//! Post-quantum authority for the existing, identity-preserving Connect list.
//!
//! The root is supplied by the creating device or an owner-confirmed transfer, never
//! learned from the relay. A checkpoint authenticates an already locally verified
//! prefix. Every later operation, including sharing, carries a chained ML-DSA proof.
//! P-256 keys remain device identities; they no longer confer authority by themselves.

use serde::{Deserialize, Serialize};

use super::{device_key, share, trust};
use crate::sync::{decode_b64u, encode_b64u};

pub const TAG: &[u8] = b"apassy-connect list-authority v2\0";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceBinding {
    pub identity: String,
    pub public_key: String,
}

/// The other account's independently confirmed PQ root and authority epoch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerRoot {
    pub account_id: String,
    pub identity: String,
    pub public_key: String,
    pub epoch: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    pub epoch: u64,
    pub version: u64,
    pub head: String,
    pub by: String,
    pub devices: Vec<DeviceBinding>,
    pub peers: Vec<PeerRoot>,
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntryProof {
    pub epoch: u64,
    pub version: u64,
    /// Present exactly on `add`; the key the owner confirmed for the new device.
    pub public_key: Option<String>,
    /// Present exactly on `peer`; authenticated by that peer's owner ceremony.
    pub peer: Option<PeerRoot>,
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Authority {
    pub checkpoint: Checkpoint,
    pub entries: Vec<EntryProof>,
}

/// Durable local pin. Its root and checkpoint must be chosen locally, never copied
/// from an unverified server answer. Head prevents both rollback and same-height forks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pin {
    pub epoch: u64,
    pub root_identity: String,
    pub root_public_key: String,
    pub checkpoint: String,
    pub version: u64,
    pub head: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    pub list: trust::Verified,
    pub pin: Pin,
    pub live: Vec<DeviceBinding>,
    pub removed: Vec<DeviceBinding>,
    pub peers: Vec<PeerRoot>,
}

fn public_key(text: &str) -> Option<Vec<u8>> {
    let bytes = decode_b64u(text)?;
    (bytes.len() == device_key::LOGIN_PQ_PUBLIC_BYTES && encode_b64u(&bytes) == text)
        .then_some(bytes)
}

fn identity(text: &str) -> bool {
    trust::point(text).is_some_and(|bytes| encode_b64u(&bytes) == text)
}

fn signature(public: &str, message: &[u8], signature: &str) -> bool {
    public_key(public)
        .zip(decode_b64u(signature))
        .is_some_and(|(key, proof)| device_key::verify_login_pq(&key, message, &proof))
}

/// Length-prefixed fields avoid delimiter ambiguity, including in canonical messages.
fn field(message: &mut Vec<u8>, value: &[u8]) {
    message.extend_from_slice(&(value.len() as u64).to_be_bytes());
    message.extend_from_slice(value);
}

fn base(role: &[u8], origin: &str, account: &str, epoch: u64) -> Vec<u8> {
    let mut message = TAG.to_vec();
    for value in [
        role,
        origin.as_bytes(),
        account.as_bytes(),
        &epoch.to_be_bytes(),
    ] {
        field(&mut message, value);
    }
    message
}

fn peer_fields(message: &mut Vec<u8>, peer: &PeerRoot) {
    for value in [
        peer.account_id.as_bytes(),
        peer.identity.as_bytes(),
        peer.public_key.as_bytes(),
        &peer.epoch.to_be_bytes(),
    ] {
        field(message, value);
    }
}

pub fn checkpoint_message(origin: &str, account: &str, checkpoint: &Checkpoint) -> Vec<u8> {
    let mut message = base(b"checkpoint", origin, account, checkpoint.epoch);
    for value in [
        &checkpoint.version.to_be_bytes()[..],
        checkpoint.head.as_bytes(),
        checkpoint.by.as_bytes(),
        &(checkpoint.devices.len() as u64).to_be_bytes(),
    ] {
        field(&mut message, value);
    }
    for device in &checkpoint.devices {
        field(&mut message, device.identity.as_bytes());
        field(&mut message, device.public_key.as_bytes());
    }
    field(&mut message, &(checkpoint.peers.len() as u64).to_be_bytes());
    for peer in &checkpoint.peers {
        peer_fields(&mut message, peer);
    }
    message
}

pub fn entry_message(
    origin: &str,
    account: &str,
    previous: &str,
    legacy: &[u8],
    proof: &EntryProof,
) -> Vec<u8> {
    let mut message = base(b"entry", origin, account, proof.epoch);
    for value in [
        &proof.version.to_be_bytes()[..],
        previous.as_bytes(),
        legacy,
        proof.public_key.as_deref().unwrap_or("").as_bytes(),
    ] {
        field(&mut message, value);
    }
    field(&mut message, &[u8::from(proof.peer.is_some())]);
    if let Some(peer) = &proof.peer {
        peer_fields(&mut message, peer);
    }
    message
}

pub fn legacy_message(
    origin: &str,
    account: &str,
    previous: &str,
    entry: &trust::ListEntry,
) -> Option<Vec<u8>> {
    if share::is_share_op(&entry.op) {
        share::entry_message(origin, account, entry.version, previous, entry)
    } else {
        Some(device_key::list_message(
            origin,
            account,
            entry.version,
            previous,
            &entry.op,
            entry.key.as_deref()?,
            entry.link_hash.as_deref().unwrap_or(device_key::LIST_NONE),
            entry.name.as_deref().unwrap_or(device_key::LIST_NONE),
            &entry.by,
        ))
    }
}

fn valid_peer(peer: &PeerRoot) -> bool {
    super::words::valid_account_id(&peer.account_id)
        && identity(&peer.identity)
        && public_key(&peer.public_key).is_some()
        && peer.epoch > 0
}

/// Make a local pin only after the caller has independently authorized `root_public`.
/// `local` must be the previously pinned/verified prefix, not an arbitrary relay list.
/// Migration keeps all account/device/store identifiers and does not run recovery.
pub fn pin_checkpoint(
    origin: &str,
    account: &str,
    local: &trust::Verified,
    checkpoint: &Checkpoint,
    root_identity: &str,
    root_public: &str,
) -> Option<Pin> {
    if checkpoint.epoch == 0
        || checkpoint.version != local.version
        || checkpoint.head != local.head()
        || checkpoint.by != root_identity
        || !local.live.contains(&trust::point(root_identity)?)
        || checkpoint.devices.len() != local.live.len()
        || checkpoint.peers.len() != local.shares.peers.len()
    {
        return None;
    }
    for (index, device) in checkpoint.devices.iter().enumerate() {
        if !identity(&device.identity)
            || public_key(&device.public_key).is_none()
            || checkpoint.devices[..index]
                .iter()
                .any(|old| old.identity == device.identity || old.public_key == device.public_key)
            || !local.live.contains(&trust::point(&device.identity)?)
        {
            return None;
        }
    }
    if !checkpoint
        .devices
        .iter()
        .any(|device| device.identity == root_identity && device.public_key == root_public)
    {
        return None;
    }
    for (index, peer) in checkpoint.peers.iter().enumerate() {
        if !valid_peer(peer)
            || checkpoint.peers[..index]
                .iter()
                .any(|old| old.account_id == peer.account_id)
            || local.shares.root_of(&peer.account_id)
                != Some(trust::point(&peer.identity)?.as_slice())
        {
            return None;
        }
    }
    let message = checkpoint_message(origin, account, checkpoint);
    if !signature(root_public, &message, &checkpoint.signature) {
        return None;
    }
    let hash = device_key::list_hash(&message);
    Some(Pin {
        epoch: checkpoint.epoch,
        root_identity: root_identity.to_owned(),
        root_public_key: root_public.to_owned(),
        checkpoint: hash.clone(),
        version: checkpoint.version,
        head: hash,
    })
}

/// Verify the entire current list against the durable local PQ pin. A stripped proof,
/// replaced key, omitted operation, removed signer, old epoch, or divergent prefix fails.
pub fn verify(
    origin: &str,
    account: &str,
    legacy_root: &[u8],
    entries: &[trust::ListEntry],
    authority: &Authority,
    pin: &Pin,
) -> Option<Verified> {
    let checkpoint = &authority.checkpoint;
    let prefix = usize::try_from(checkpoint.version).ok()?;
    if prefix == 0
        || prefix > entries.len()
        || entries.len() > trust::MAX_LIST
        || checkpoint.epoch != pin.epoch
        || authority.entries.len() != entries.len() - prefix
    {
        return None;
    }
    let local = trust::verify_list(origin, account, legacy_root, &entries[..prefix])?;
    let initial = pin_checkpoint(
        origin,
        account,
        &local,
        checkpoint,
        &pin.root_identity,
        &pin.root_public_key,
    )?;
    if initial.checkpoint != pin.checkpoint || pin.version < checkpoint.version {
        return None;
    }
    let list = trust::verify_list(origin, account, legacy_root, entries)?;
    let mut live = checkpoint.devices.clone();
    let mut removed = Vec::new();
    let mut peers = checkpoint.peers.clone();
    let mut head = initial.head;
    let mut matched = pin.version == checkpoint.version && pin.head == head;
    for (entry, proof) in entries[prefix..].iter().zip(&authority.entries) {
        if proof.epoch != pin.epoch || proof.version != entry.version {
            return None;
        }
        let signer = live.iter().find(|device| device.identity == entry.by)?;
        let previous = list.hashes.get(usize::try_from(entry.version - 2).ok()?)?;
        let legacy = legacy_message(origin, account, previous, entry)?;
        let message = entry_message(origin, account, &head, &legacy, proof);
        if !signature(&signer.public_key, &message, &proof.signature)
            || (entry.op == "add") != proof.public_key.is_some()
            || (entry.op == "peer") != proof.peer.is_some()
        {
            return None;
        }
        match entry.op.as_str() {
            "add" => {
                let binding = DeviceBinding {
                    identity: entry.key.clone()?,
                    public_key: proof.public_key.clone()?,
                };
                if public_key(&binding.public_key).is_none()
                    || live
                        .iter()
                        .chain(&removed)
                        .any(|old: &DeviceBinding| old.public_key == binding.public_key)
                {
                    return None;
                }
                live.push(binding);
            }
            "remove" => {
                let at = live
                    .iter()
                    .position(|device| Some(&device.identity) == entry.key.as_ref())?;
                removed.push(live.remove(at));
            }
            "peer" => {
                let peer = proof.peer.clone()?;
                if !valid_peer(&peer)
                    || Some(&peer.account_id) != entry.account_id.as_ref()
                    || Some(&peer.identity) != entry.root.as_ref()
                {
                    return None;
                }
                peers.retain(|old| old.account_id != peer.account_id);
                peers.push(peer);
            }
            "unpeer" => peers.retain(|peer| Some(&peer.account_id) != entry.account_id.as_ref()),
            _ => {}
        }
        head = device_key::list_hash(&message);
        if entry.version == pin.version {
            matched = head == pin.head;
        }
    }
    if !matched || list.version < pin.version {
        return None;
    }
    let next = Pin {
        version: list.version,
        head,
        ..pin.clone()
    };
    Some(Verified {
        list,
        pin: next,
        live,
        removed,
        peers,
    })
}

/// Public-only durable trust cache, written atomically with the classical list pin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    pub pin: Pin,
    pub checkpoint: Checkpoint,
    pub live: Vec<DeviceBinding>,
    pub removed: Vec<DeviceBinding>,
    pub peers: Vec<PeerRoot>,
}

impl State {
    pub fn from_verified(verified: &Verified, checkpoint: Checkpoint) -> Self {
        Self {
            pin: verified.pin.clone(),
            checkpoint,
            live: verified.live.clone(),
            removed: verified
                .removed
                .iter()
                .rev()
                .take(trust::MAX_LEFT)
                .rev()
                .cloned()
                .collect(),
            peers: verified.peers.clone(),
        }
    }

    /// Public-cache shape and root proof. Live membership is established only by
    /// `verify`; this check prevents inconsistent persisted pins from being reopened.
    pub fn is_valid(&self, origin: &str, account: &str) -> bool {
        if self.checkpoint.version == 0
            || self.pin.epoch == 0
            || self.pin.epoch != self.checkpoint.epoch
            || self.pin.root_identity != self.checkpoint.by
            || self.pin.version < self.checkpoint.version
            || self.pin.version > trust::MAX_LIST as u64
            || !trust::valid_list_hash(&self.pin.head)
            || !trust::valid_list_hash(&self.checkpoint.head)
            || self.live.len() > trust::MAX_LIVE
            || self.removed.len() > trust::MAX_LEFT
            || self.peers.len() > share::MAX_PEERS
            || self.checkpoint.devices.len() > trust::MAX_LIVE
            || self.checkpoint.peers.len() > share::MAX_PEERS
        {
            return false;
        }
        let message = checkpoint_message(origin, account, &self.checkpoint);
        if device_key::list_hash(&message) != self.pin.checkpoint
            || !signature(
                &self.pin.root_public_key,
                &message,
                &self.checkpoint.signature,
            )
        {
            return false;
        }
        let bindings: Vec<_> = self.live.iter().chain(&self.removed).collect();
        bindings.iter().enumerate().all(|(index, binding)| {
            identity(&binding.identity)
                && public_key(&binding.public_key).is_some()
                && !bindings[..index].iter().any(|other| {
                    other.identity == binding.identity || other.public_key == binding.public_key
                })
        }) && self.peers.iter().enumerate().all(|(index, peer)| {
            valid_peer(peer)
                && !self.peers[..index]
                    .iter()
                    .any(|other| other.account_id == peer.account_id)
        })
    }

    pub fn signer_keys(&self) -> Vec<crate::sync::SyncSignerKey> {
        self.live
            .iter()
            .chain(&self.removed)
            .filter_map(|binding| {
                Some(crate::sync::SyncSignerKey {
                    identity: trust::point(&binding.identity)?,
                    public_key: public_key(&binding.public_key)?,
                })
            })
            .collect()
    }
}

/// The exact next list operation staged before its existing account mutation.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Stage {
    pub entry: trust::ListEntry,
    pub proof: EntryProof,
}

/// Joining device's proof, also binding the displayed name and one-use link.
pub fn join_message(
    origin: &str,
    account: &str,
    link_hash: &str,
    identity: &str,
    public: &str,
    name: &str,
) -> Vec<u8> {
    let mut message = base(b"join", origin, account, 0);
    for value in [link_hash, identity, public, name] {
        field(&mut message, value.as_bytes());
    }
    message
}

/// The link code's fingerprint commits to both authority roots and the confirmer's
/// immutable signing key. An old P-256-only code cannot authenticate this transcript.
pub fn link_root(pin: &Pin, legacy_root: &[u8]) -> Vec<u8> {
    let mut message = TAG.to_vec();
    field(&mut message, b"link-root");
    field(&mut message, legacy_root);
    field(&mut message, pin.root_identity.as_bytes());
    field(&mut message, pin.root_public_key.as_bytes());
    field(&mut message, &pin.epoch.to_be_bytes());
    field(&mut message, pin.checkpoint.as_bytes());
    message
}

pub fn link_device(identity: &[u8], public: &str) -> Vec<u8> {
    let mut message = TAG.to_vec();
    field(&mut message, b"link-device");
    field(&mut message, identity);
    field(&mut message, public.as_bytes());
    message
}

impl State {
    /// Update the cache only for the exact operation the client signed and the server
    /// committed. The accompanying classical pin is persisted in the same file write.
    pub fn advance(
        &mut self,
        entry: &trust::ListEntry,
        proof: &EntryProof,
        head: &str,
    ) -> Option<()> {
        if proof.epoch != self.pin.epoch
            || proof.version != self.pin.version.checked_add(1)?
            || proof.version != entry.version
        {
            return None;
        }
        match entry.op.as_str() {
            "add" => self.live.push(DeviceBinding {
                identity: entry.key.clone()?,
                public_key: proof.public_key.clone()?,
            }),
            "remove" => {
                let at = self
                    .live
                    .iter()
                    .position(|binding| Some(&binding.identity) == entry.key.as_ref())?;
                self.removed.push(self.live.remove(at));
            }
            "peer" => {
                let peer = proof.peer.clone()?;
                self.peers.retain(|old| old.account_id != peer.account_id);
                self.peers.push(peer);
            }
            "unpeer" => self
                .peers
                .retain(|peer| Some(&peer.account_id) != entry.account_id.as_ref()),
            _ => {}
        }
        if self.removed.len() > trust::MAX_LEFT {
            self.removed.drain(..self.removed.len() - trust::MAX_LEFT);
        }
        self.pin.version = entry.version;
        self.pin.head = head.to_owned();
        Some(())
    }
}

/// Verify a root transfer only after its complete transcript matches the fingerprint
/// physically carried by the owner's link code.
pub fn verify_link(
    origin: &str,
    account: &str,
    legacy_root: &[u8],
    entries: &[trust::ListEntry],
    authority: &Authority,
    confirmer: &[u8],
    fingerprint: &str,
) -> Option<Verified> {
    let prefix = usize::try_from(authority.checkpoint.version).ok()?;
    if prefix == 0 || prefix > entries.len() {
        return None;
    }
    let local = trust::verify_list(origin, account, legacy_root, &entries[..prefix])?;
    let root = authority
        .checkpoint
        .devices
        .iter()
        .find(|binding| binding.identity == authority.checkpoint.by)?;
    let pin = pin_checkpoint(
        origin,
        account,
        &local,
        &authority.checkpoint,
        &root.identity,
        &root.public_key,
    )?;
    let verified = verify(origin, account, legacy_root, entries, authority, &pin)?;
    let confirmer_key = verified
        .live
        .iter()
        .find(|binding| trust::point(&binding.identity).as_deref() == Some(confirmer))?;
    let transcript = link_root(&pin, legacy_root);
    let confirmer_transcript = link_device(confirmer, &confirmer_key.public_key);
    (super::words::link_fingerprint_v2(&transcript, &confirmer_transcript) == fingerprint)
        .then_some(verified)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connect::{AccountSigner, MemoryKeyStore};

    const ORIGIN: &str = "https://connect.example.test";
    const ACCOUNT: &str = "acc_k7m2q4x3ca";

    fn signer() -> AccountSigner {
        let store = MemoryKeyStore::new();
        let key = AccountSigner::open_or_create(&store).unwrap();
        AccountSigner::stage_login_pq(&store, &key.public_key_b64u()).unwrap()
    }

    fn root(signer: &AccountSigner) -> (Vec<trust::ListEntry>, Authority, Pin) {
        let (signature, head) = signer.sign_root(ORIGIN, ACCOUNT, "Root").unwrap();
        let entries = vec![trust::ListEntry {
            version: 1,
            op: "root".into(),
            key: Some(signer.public_key_b64u()),
            link_hash: None,
            name: Some("Root".into()),
            by: signer.public_key_b64u(),
            signature: Some(encode_b64u(&signature)),
            account_id: None,
            root: None,
            team_id: None,
        }];
        let public = signer.login_pq_public_key().unwrap();
        let mut checkpoint = Checkpoint {
            epoch: 1,
            version: 1,
            head,
            by: signer.public_key_b64u(),
            devices: vec![DeviceBinding {
                identity: signer.public_key_b64u(),
                public_key: public.clone(),
            }],
            peers: Vec::new(),
            signature: String::new(),
        };
        checkpoint.signature = encode_b64u(
            &signer
                .sign_list_authority(&checkpoint_message(ORIGIN, ACCOUNT, &checkpoint))
                .unwrap(),
        );
        let local = trust::verify_list(ORIGIN, ACCOUNT, signer.public_key(), &entries).unwrap();
        let pin = pin_checkpoint(
            ORIGIN,
            ACCOUNT,
            &local,
            &checkpoint,
            &signer.public_key_b64u(),
            &public,
        )
        .unwrap();
        (
            entries,
            Authority {
                checkpoint,
                entries: Vec::new(),
            },
            pin,
        )
    }

    fn append(
        entries: &mut Vec<trust::ListEntry>,
        authority: &mut Authority,
        pin: &Pin,
        root: &AccountSigner,
        by: &AccountSigner,
        target: &AccountSigner,
        op: &str,
    ) {
        let checked = verify(ORIGIN, ACCOUNT, root.public_key(), entries, authority, pin).unwrap();
        let version = entries.len() as u64 + 1;
        let link = (op == "add").then(|| encode_b64u(&[7; 32]));
        let name = (op == "add").then_some("Another device");
        let (legacy_signature, _) = by
            .sign_list_entry(
                ORIGIN,
                ACCOUNT,
                (version, checked.list.head()),
                op,
                &target.public_key_b64u(),
                link.as_deref(),
                name,
            )
            .unwrap();
        let entry = trust::ListEntry {
            version,
            op: op.to_owned(),
            key: Some(target.public_key_b64u()),
            link_hash: link,
            name: name.map(str::to_owned),
            by: by.public_key_b64u(),
            signature: Some(encode_b64u(&legacy_signature)),
            account_id: None,
            root: None,
            team_id: None,
        };
        let mut proof = EntryProof {
            epoch: pin.epoch,
            version,
            public_key: (op == "add").then(|| target.login_pq_public_key().unwrap()),
            peer: None,
            signature: String::new(),
        };
        let legacy = legacy_message(ORIGIN, ACCOUNT, checked.list.head(), &entry).unwrap();
        proof.signature = encode_b64u(
            &by.sign_list_authority(&entry_message(
                ORIGIN,
                ACCOUNT,
                &checked.pin.head,
                &legacy,
                &proof,
            ))
            .unwrap(),
        );
        entries.push(entry);
        authority.entries.push(proof);
    }

    #[test]
    fn root_is_locally_pinned_and_every_future_device_is_authenticated() {
        let root_key = signer();
        let second = signer();
        let (mut entries, mut authority, pin) = root(&root_key);
        append(
            &mut entries,
            &mut authority,
            &pin,
            &root_key,
            &root_key,
            &second,
            "add",
        );
        let checked = verify(
            ORIGIN,
            ACCOUNT,
            root_key.public_key(),
            &entries,
            &authority,
            &pin,
        )
        .unwrap();
        assert_eq!(checked.live.len(), 2);
        assert_eq!(
            checked.live[1].public_key,
            second.login_pq_public_key().unwrap()
        );
        assert_eq!(checked.pin.version, 2);
        let replacement = signer();
        let mut replaced = authority.clone();
        replaced.entries[0].public_key = replacement.login_pq_public_key();
        assert!(
            verify(
                ORIGIN,
                ACCOUNT,
                root_key.public_key(),
                &entries,
                &replaced,
                &pin
            )
            .is_none()
        );
        replaced = authority.clone();
        replaced.entries[0].signature.clear();
        assert!(
            verify(
                ORIGIN,
                ACCOUNT,
                root_key.public_key(),
                &entries,
                &replaced,
                &pin
            )
            .is_none()
        );
        replaced = authority.clone();
        replaced.entries.clear();
        assert!(
            verify(
                ORIGIN,
                ACCOUNT,
                root_key.public_key(),
                &entries,
                &replaced,
                &pin
            )
            .is_none()
        );
        replaced = authority.clone();
        replaced.entries[0].epoch += 1;
        assert!(
            verify(
                ORIGIN,
                ACCOUNT,
                root_key.public_key(),
                &entries,
                &replaced,
                &pin
            )
            .is_none()
        );
        let mut wrong_pin = pin.clone();
        wrong_pin.root_public_key = replacement.login_pq_public_key().unwrap();
        assert!(
            verify(
                ORIGIN,
                ACCOUNT,
                root_key.public_key(),
                &entries,
                &authority,
                &wrong_pin
            )
            .is_none()
        );
        assert!(
            verify(
                "https://other.invalid",
                ACCOUNT,
                root_key.public_key(),
                &entries,
                &authority,
                &pin
            )
            .is_none()
        );
    }

    #[test]
    fn rollback_and_classical_forgery_by_removed_device_are_refused() {
        let root_key = signer();
        let second = signer();
        let third = signer();
        let (mut entries, mut authority, pin) = root(&root_key);
        append(
            &mut entries,
            &mut authority,
            &pin,
            &root_key,
            &root_key,
            &second,
            "add",
        );
        let old_entries = entries.clone();
        let old_authority = authority.clone();
        append(
            &mut entries,
            &mut authority,
            &pin,
            &root_key,
            &root_key,
            &second,
            "remove",
        );
        let checked = verify(
            ORIGIN,
            ACCOUNT,
            root_key.public_key(),
            &entries,
            &authority,
            &pin,
        )
        .unwrap();
        assert_eq!(checked.live.len(), 1);
        assert_eq!(checked.removed[0].identity, second.public_key_b64u());
        assert!(
            verify(
                ORIGIN,
                ACCOUNT,
                root_key.public_key(),
                &old_entries,
                &old_authority,
                &checked.pin
            )
            .is_none()
        );
        // A forged classical signature can claim the root signed this addition, but
        // the removed device's ML-DSA key still cannot authorize it.
        append(
            &mut entries,
            &mut authority,
            &pin,
            &root_key,
            &root_key,
            &third,
            "add",
        );
        let proof = authority.entries.last_mut().unwrap();
        let legacy = legacy_message(
            ORIGIN,
            ACCOUNT,
            checked.list.head(),
            entries.last().unwrap(),
        )
        .unwrap();
        proof.signature = encode_b64u(
            &second
                .sign_list_authority(&entry_message(
                    ORIGIN,
                    ACCOUNT,
                    &checked.pin.head,
                    &legacy,
                    proof,
                ))
                .unwrap(),
        );
        assert!(trust::verify_list(ORIGIN, ACCOUNT, root_key.public_key(), &entries).is_some());
        assert!(
            verify(
                ORIGIN,
                ACCOUNT,
                root_key.public_key(),
                &entries,
                &authority,
                &pin
            )
            .is_none()
        );
    }

    #[test]
    fn physical_link_binds_pq_root_and_confirmer_and_refuses_legacy_fingerprint() {
        let root_key = signer();
        let (entries, authority, pin) = root(&root_key);
        let public = root_key.login_pq_public_key().unwrap();
        let code = crate::connect::words::LinkCode::generate_v2(
            ACCOUNT,
            &link_root(&pin, root_key.public_key()),
            &link_device(root_key.public_key(), &public),
        )
        .unwrap();
        assert_eq!(code.fingerprint().len(), 64);
        assert_eq!(
            crate::connect::words::LinkCode::parse(code.expose())
                .unwrap()
                .fingerprint(),
            code.fingerprint()
        );
        let fingerprint = crate::connect::words::link_fingerprint_v2(
            &link_root(&pin, root_key.public_key()),
            &link_device(root_key.public_key(), &public),
        );
        assert!(
            verify_link(
                ORIGIN,
                ACCOUNT,
                root_key.public_key(),
                &entries,
                &authority,
                root_key.public_key(),
                &fingerprint
            )
            .is_some()
        );
        let legacy =
            crate::connect::words::link_fingerprint(root_key.public_key(), root_key.public_key());
        assert!(
            verify_link(
                ORIGIN,
                ACCOUNT,
                root_key.public_key(),
                &entries,
                &authority,
                root_key.public_key(),
                &legacy
            )
            .is_none()
        );
        let other = signer();
        let substituted = crate::connect::words::link_fingerprint_v2(
            &link_root(&pin, root_key.public_key()),
            &link_device(root_key.public_key(), &other.login_pq_public_key().unwrap()),
        );
        assert!(
            verify_link(
                ORIGIN,
                ACCOUNT,
                root_key.public_key(),
                &entries,
                &authority,
                root_key.public_key(),
                &substituted
            )
            .is_none()
        );
    }
}
