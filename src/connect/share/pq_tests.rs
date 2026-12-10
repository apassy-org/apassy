//! Synthetic public-authority fixtures. No owner account, network or Keychain.
use super::*;
use crate::connect::device_key::{AccountSigner, MemoryKeyStore, list_hash};

const ORIGIN: &str = "https://connect.example.test";
const TEAM: &str = "t_7k2m5q4x3c";

struct Fixture {
    account: String,
    signer: AccountSigner,
    entries: Vec<ListEntry>,
    authority: list_authority::Authority,
    state: list_authority::State,
}

impl Fixture {
    fn new(account: &str) -> Self {
        let store = MemoryKeyStore::default();
        let key = AccountSigner::open_or_create(&store).unwrap();
        let signer = AccountSigner::stage_login_pq(&store, &key.public_key_b64u()).unwrap();
        let (signature, head) = signer
            .sign_root(ORIGIN, account, "Synthetic device")
            .unwrap();
        let entry = ListEntry {
            version: 1,
            op: "root".into(),
            key: Some(signer.public_key_b64u()),
            link_hash: None,
            name: Some("Synthetic device".into()),
            by: signer.public_key_b64u(),
            signature: Some(encode_b64u(&signature)),
            account_id: None,
            root: None,
            team_id: None,
        };
        let mut checkpoint = list_authority::Checkpoint {
            epoch: 1,
            version: 1,
            head,
            by: signer.public_key_b64u(),
            devices: vec![list_authority::DeviceBinding {
                identity: signer.public_key_b64u(),
                public_key: signer.login_pq_public_key().unwrap(),
            }],
            peers: Vec::new(),
            signature: String::new(),
        };
        checkpoint.signature = encode_b64u(
            &signer
                .sign_list_authority(&list_authority::checkpoint_message(
                    ORIGIN,
                    account,
                    &checkpoint,
                ))
                .unwrap(),
        );
        let authority = list_authority::Authority {
            checkpoint,
            entries: Vec::new(),
        };
        let entries = vec![entry];
        let state =
            ceremony_authority(ORIGIN, account, signer.public_key(), &entries, &authority).unwrap();
        Self {
            account: account.into(),
            signer,
            entries,
            authority,
            state,
        }
    }

    fn root(&self) -> list_authority::PeerRoot {
        peer_root(&self.account, self.signer.public_key(), &self.state)
    }

    fn append(
        &mut self,
        op: &str,
        peer: Option<&Fixture>,
        team: Option<&str>,
        root: Option<String>,
    ) {
        let version = self.entries.len() as u64 + 1;
        let previous = trust::verify_list(
            ORIGIN,
            &self.account,
            self.signer.public_key(),
            &self.entries,
        )
        .unwrap()
        .head()
        .to_owned();
        let (signature, _) = self
            .signer
            .sign_share_entry(
                ORIGIN,
                &self.account,
                (version, &previous),
                op,
                peer.map_or(LIST_NONE, |p| p.account.as_str()),
                root.as_deref(),
                team,
            )
            .unwrap();
        let entry = ListEntry {
            version,
            op: op.into(),
            key: None,
            link_hash: None,
            name: None,
            by: self.signer.public_key_b64u(),
            signature: Some(encode_b64u(&signature)),
            account_id: peer.map(|p| p.account.clone()),
            root,
            team_id: team.map(str::to_owned),
        };
        let mut proof = list_authority::EntryProof {
            epoch: 1,
            version,
            public_key: None,
            peer: (op == PEER).then(|| peer.unwrap().root()),
            signature: String::new(),
        };
        let legacy =
            list_authority::legacy_message(ORIGIN, &self.account, &previous, &entry).unwrap();
        let message = list_authority::entry_message(
            ORIGIN,
            &self.account,
            &self.state.pin.head,
            &legacy,
            &proof,
        );
        proof.signature = encode_b64u(&self.signer.sign_list_authority(&message).unwrap());
        let hash = list_hash(&message);
        self.entries.push(entry);
        self.authority.entries.push(proof);
        let verified = list_authority::verify(
            ORIGIN,
            &self.account,
            self.signer.public_key(),
            &self.entries,
            &self.authority,
            &self.state.pin,
        )
        .unwrap();
        assert_eq!(verified.pin.head, hash);
        self.state =
            list_authority::State::from_verified(&verified, self.authority.checkpoint.clone());
    }

    fn local(&self) -> AccountState {
        let list = trust::verify_list(
            ORIGIN,
            &self.account,
            self.signer.public_key(),
            &self.entries,
        )
        .unwrap();
        let mut state = AccountState::for_root(
            ORIGIN,
            &self.account,
            "dev_m2k7q3x4ab",
            "Synthetic device",
            &self.signer.public_key_b64u(),
            1_790_000_000,
        );
        state.list_version = list.version;
        state.list_head = list.head().to_owned();
        state.known = list.live.iter().map(|key| encode_b64u(key)).collect();
        state.pq_authority = Some(self.state.clone());
        learn_own(&mut state, &list.shares);
        state
    }
}

#[test]
fn peer_authority_requires_proof_and_rejects_replaced_root_and_device_key() {
    let peer = Fixture::new("acc_xxxxxxxxxb");
    let mut pin = PeerPin::new(&peer.account, peer.signer.public_key(), None);
    pin.pq_root = Some(peer.root());
    let cache = ListCache::new(true);
    assert!(
        take_peer_list(&mut pin, ORIGIN, &peer.entries, &cache)
            .0
            .is_none()
    );
    assert!(pin.pq_authority.is_none());
    cache.insert_authority(&peer.account, peer.authority.clone());
    assert!(
        take_peer_list(&mut pin, ORIGIN, &peer.entries, &cache)
            .0
            .is_some()
    );
    let held = pin.clone();
    let mut replaced = peer.authority.clone();
    replaced.checkpoint.devices[0].public_key =
        Fixture::new("acc_yyyyyyyyyb").state.pin.root_public_key;
    cache.insert_authority(&peer.account, replaced);
    assert!(
        take_peer_list(&mut pin, ORIGIN, &peer.entries, &cache)
            .0
            .is_none()
    );
    assert_eq!(pin, held);
    pin.pq_root.as_mut().unwrap().public_key = encode_b64u(&[1; 1952]);
    cache.insert_authority(&peer.account, peer.authority.clone());
    assert!(
        take_peer_list(&mut pin, ORIGIN, &peer.entries, &cache)
            .0
            .is_none()
    );
}

#[test]
fn safety_comparison_binds_both_pq_roots_epochs_and_device_keys() {
    let a = Fixture::new("acc_aaaaaaaaab");
    let b = Fixture::new("acc_xxxxxxxxxb");
    let words = |left: &list_authority::State, right: &list_authority::State| {
        pq_share_words(
            "synthetic share code",
            (&a.account, a.signer.public_key(), a.signer.public_key()),
            (&b.account, b.signer.public_key(), b.signer.public_key()),
            left,
            right,
        )
        .unwrap()
    };
    let expected = words(&a.state, &b.state);
    assert_eq!(expected.split_whitespace().count(), 6);
    let mut changed = b.state.clone();
    changed.pin.root_public_key.push('A');
    assert_ne!(expected, words(&a.state, &changed));
    changed = a.state.clone();
    changed.pin.epoch += 1;
    assert_ne!(expected, words(&changed, &b.state));
    changed = b.state.clone();
    changed.live[0].public_key.push('A');
    assert_ne!(expected, words(&a.state, &changed));
}

#[test]
fn named_store_share_join_and_revoke_publish_only_authenticated_signers() {
    let mut owner = Fixture::new("acc_aaaaaaaaab");
    let mut member = Fixture::new("acc_xxxxxxxxxb");
    owner.append(
        PEER,
        Some(&member),
        None,
        Some(member.signer.public_key_b64u()),
    );
    owner.append(STORE, None, Some(TEAM), None);
    owner.append(SHARE, Some(&member), Some(TEAM), None);
    member.append(
        PEER,
        Some(&owner),
        None,
        Some(owner.signer.public_key_b64u()),
    );
    let owner_list = trust::verify_list(
        ORIGIN,
        &owner.account,
        owner.signer.public_key(),
        &owner.entries,
    )
    .unwrap();
    member.append(
        JOIN,
        Some(&owner),
        Some(TEAM),
        Some(
            owner_list
                .shares
                .share_hash(TEAM, &member.account)
                .unwrap()
                .to_owned(),
        ),
    );
    let cache = ListCache::new(true);
    cache.insert_authority(&owner.account, owner.authority.clone());
    cache.insert_authority(&member.account, member.authority.clone());
    let mut local = owner.local();
    let served = BTreeMap::from([(member.account.clone(), member.entries.clone())]);
    learn_lists_with(
        &mut local,
        &owner_list.shares,
        ORIGIN,
        &served,
        &BTreeMap::new(),
        &VoidShares::new(),
        &cache,
    );
    let policy = store_signer_policy(&local, TEAM).unwrap();
    assert!(
        policy
            .accepted
            .contains(&member.signer.public_key().to_vec())
    );
    assert!(
        policy
            .pq
            .iter()
            .any(|binding| binding.identity == member.signer.public_key()
                && encode_b64u(&binding.public_key)
                    == member.signer.login_pq_public_key().unwrap())
    );
    let mut joined = member.local();
    let member_list = trust::verify_list(
        ORIGIN,
        &member.account,
        member.signer.public_key(),
        &member.entries,
    )
    .unwrap();
    let served = BTreeMap::from([(owner.account.clone(), owner.entries.clone())]);
    learn_lists_with(
        &mut joined,
        &member_list.shares,
        ORIGIN,
        &served,
        &BTreeMap::new(),
        &VoidShares::new(),
        &cache,
    );
    assert!(
        store_signer_policy(&joined, TEAM)
            .unwrap()
            .accepted
            .contains(&owner.signer.public_key().to_vec())
    );
    owner.append(UNSHARE, Some(&member), Some(TEAM), None);
    let revoked = trust::verify_list(
        ORIGIN,
        &owner.account,
        owner.signer.public_key(),
        &owner.entries,
    )
    .unwrap();
    local.pq_authority = Some(owner.state.clone());
    learn_own(&mut local, &revoked.shares);
    let policy = store_signer_policy(&local, TEAM).unwrap();
    assert!(
        !policy
            .accepted
            .contains(&member.signer.public_key().to_vec())
    );
    assert!(policy.left.contains(&member.signer.public_key().to_vec()));
    cache.insert_authority(&owner.account, owner.authority.clone());
    let served = BTreeMap::from([(owner.account.clone(), owner.entries.clone())]);
    learn_lists_with(
        &mut joined,
        &member_list.shares,
        ORIGIN,
        &served,
        &BTreeMap::new(),
        &VoidShares::new(),
        &cache,
    );
    assert!(
        store_signer_policy(&joined, TEAM)
            .unwrap()
            .accepted
            .is_empty()
    );
}

#[test]
fn repin_keeps_old_pq_bindings_only_for_anchored_history() {
    let before = Fixture::new("acc_xxxxxxxxxb");
    let after = Fixture::new("acc_xxxxxxxxxb");
    let mut pin = PeerPin::new(&before.account, before.signer.public_key(), None);
    pin.pq_root = Some(before.root());
    let cache = ListCache::new(true);
    cache.insert_authority(&before.account, before.authority.clone());
    assert!(
        take_peer_list(&mut pin, ORIGIN, &before.entries, &cache)
            .0
            .is_some()
    );
    pin.repin(after.signer.public_key());
    let (mut accepted, mut left, mut pq) = (Vec::new(), Vec::new(), Vec::new());
    take_keys(&pin, true, &mut accepted, &mut left, &mut pq);
    assert!(accepted.is_empty());
    assert!(left.contains(&before.signer.public_key().to_vec()));
    assert!(
        pq.iter()
            .any(|binding| binding.identity == before.signer.public_key())
    );
    assert!(pin.pq_authority.is_none());
}

#[test]
fn pq_share_code_has_full_digest_and_strict_bootstrap_refuses_historical_truncation() {
    let (root, device) = ([4; 65], [5; 65]);
    let digest = share_fingerprint_v2(&root, &device);
    assert_eq!(
        digest,
        "3ff3a7a8f9bef948fcc96ad16ca869352d0c56cc1038bde18d12bdd8d613add1"
    );
    let code = ShareCode::generate_v2("acc_aaaaaaaaab", &root, &device).unwrap();
    assert_eq!(code.expose().len(), 155);
    assert_eq!(code.fingerprint(), digest);
    let parsed = ShareCode::parse_v2(&format!("  {}\n", code.expose())).unwrap();
    assert_eq!(parsed.link_hash(), code.link_hash());
    assert!(!format!("{code:?}").contains(code.expose()));
    let prefix = format!("apassy_shr_acc_aaaaaaaaab_{}_", "ab".repeat(32));
    for invalid in [
        format!("{prefix}{}", &digest[..63]),
        format!("{prefix}{digest}a"),
        format!("{prefix}{}", digest.to_uppercase()),
        format!("{prefix}{}z", &digest[..63]),
        format!("apassy_shr_acc_aaaaaaaaab_{}_{digest}", "ab".repeat(31)),
        format!("apassy_shr_acc_AAAAAAAAAB_{}_{digest}", "ab".repeat(32)),
        format!("apassy_alk_acc_aaaaaaaaab_{}_{digest}", "ab".repeat(32)),
    ] {
        assert!(ShareCode::parse(&invalid).is_none());
        assert!(ShareCode::parse_v2(&invalid).is_none());
    }
    let truncated = format!("{prefix}{}", &digest[..32]);
    assert!(ShareCode::parse(&truncated).is_some());
    assert!(ShareCode::parse_v2(&truncated).is_none());
    let historical = ShareCode::generate("acc_aaaaaaaaab", &root, &device).unwrap();
    assert!(ShareCode::parse(historical.expose()).is_some());
    assert!(ShareCode::parse_v2(historical.expose()).is_none());
    assert!(ShareCode::generate_v2("acc_invalid", &root, &device).is_err());
    assert_ne!(digest, share_fingerprint_v2(&device, &root));
    assert_ne!(digest, share_fingerprint_v2(&[3; 65], &device));
    assert_ne!(digest, share_fingerprint_v2(&root, &[3; 65]));
    assert_ne!(
        share_fingerprint_v2(b"ab", b"c"),
        share_fingerprint_v2(b"a", b"bc")
    );
}

#[test]
fn pq_share_qr_binds_each_authority_and_inviting_device_contributor() {
    let peer = Fixture::new("acc_xxxxxxxxxb");
    let root = peer.signer.public_key();
    let fingerprint = |state: &list_authority::State| {
        let (root, device) = pq_share_keys(root, root, state).unwrap();
        share_fingerprint_v2(&root, &device)
    };
    let expected = fingerprint(&peer.state);
    let mut changed = peer.state.clone();
    changed.pin.root_public_key.push('A');
    assert_ne!(expected, fingerprint(&changed));
    changed = peer.state.clone();
    changed.pin.root_identity.push('A');
    assert_ne!(expected, fingerprint(&changed));
    changed = peer.state.clone();
    changed.pin.epoch += 1;
    assert_ne!(expected, fingerprint(&changed));
    changed = peer.state.clone();
    changed.pin.checkpoint.push('A');
    assert_ne!(expected, fingerprint(&changed));
    changed = peer.state.clone();
    changed.live[0].public_key.push('A');
    assert_ne!(expected, fingerprint(&changed));
    let (other_root, device) = pq_share_keys(&[4; 65], root, &peer.state).unwrap();
    assert_ne!(expected, share_fingerprint_v2(&other_root, &device));
    changed = peer.state.clone();
    changed.live[0].identity = encode_b64u(&[4; 65]);
    assert!(pq_share_keys(root, root, &changed).is_none());
    let (root_commitment, other_device) = pq_share_keys(root, &[4; 65], &changed).unwrap();
    assert_ne!(
        expected,
        share_fingerprint_v2(&root_commitment, &other_device)
    );
}
