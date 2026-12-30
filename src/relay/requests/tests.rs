//! Synthetic keys and vaults only; no relay call.

use super::*;
use crate::relay::membership::{adopt_node_team, new_device_uuid, questions_membership};
use crate::vault::REQUESTS_ASK_TEAM;

mod watch;

const PASS: &str = "synthetic-requests-pass";
const ORIGIN: &str = "https://connect.example.test";
const ACCOUNT: &str = "acc_k7m2q4x3ca";
const TEAM: &str = "t_7k2m5q4x3c";
const HOSTED: &str = "t_hostedteam";
const NOW: u64 = 1_800_000_000;

fn key() -> DeviceKey {
    DeviceKey::generate().unwrap()
}

fn signer() -> AccountSigner {
    AccountSigner::with_key(key())
}

fn account(signers: &[&AccountSigner]) -> Account {
    Account {
        origin: ORIGIN.to_owned(),
        account_id: ACCOUNT.to_owned(),
        known: signers.iter().map(|s| s.public_key().to_vec()).collect(),
    }
}

fn vault(dir: &tempfile::TempDir, name: &str) -> Vault {
    let mut vault = Vault::create(&dir.path().join(name), PASS).unwrap();
    vault.unlock(PASS).unwrap();
    vault
}

fn member(team: &str, number: u64, key: &DeviceKey, pinned: bool) -> RelayMembership {
    RelayMembership {
        team_id: team.to_owned(),
        relay_url: if pinned {
            "https://100.64.0.7:8444".to_owned()
        } else {
            "https://relay.example.test".to_owned()
        },
        device_id: number,
        public_key: key.public_key().to_vec(),
        key_pkcs8: key.pkcs8().unwrap().clone(),
        purposes: BTreeSet::from([MembershipPurpose::Questions]),
        created_at: 0,
        pin: pinned.then(|| crate::net::pin::Pin::of_certificate(b"synthetic node").text()),
        alt: if pinned {
            vec!["wss://connect.example.test/v1/tunnel/dial/node_k7m2q4x3ca".to_owned()]
        } else {
            Vec::new()
        },
    }
}

fn iphone(key: &DeviceKey, answer: &DeviceKey) -> SignedOffer {
    SignedOffer::new(
        TrustedDeviceKind::Iphone,
        "Synthetic iPhone",
        key,
        Some(answer.public_key()),
        NOW,
    )
    .unwrap()
}

/// What the Mac writes for an allowed offer: the row, and its number in `team`.
fn allow(vault: &mut Vault, offer: &Offer, team: &str, number: u64) -> String {
    let uuid = new_device_uuid().unwrap();
    vault
        .register_trusted_device(
            &uuid,
            &offer.name,
            offer.kind,
            &offer.sign_key,
            offer.answer_key.as_deref(),
        )
        .unwrap();
    vault
        .set_trusted_device_relay_id(&uuid, team, number)
        .unwrap();
    uuid
}

#[test]
fn an_ask_counts_only_from_a_verified_device_for_this_vault_and_account() {
    let dir = tempfile::tempdir().unwrap();
    let mut vault = vault(&dir, "mac.db");
    let (phone, stranger) = (signer(), signer());
    let known = account(&[&phone]);
    let offer = iphone(&key(), &key());
    let id = write_ask(&mut vault, &known, &phone, &offer, NOW).unwrap();
    let asks = open_asks(&vault, &known, NOW).unwrap();
    assert_eq!(asks.len(), 1);
    assert_eq!(
        (asks[0].id.as_str(), asks[0].account_key.as_slice()),
        (id.as_str(), phone.public_key())
    );

    // Its account key left the list, another account, another origin, and an old ask.
    assert!(open_asks(&vault, &account(&[]), NOW).unwrap().is_empty());
    let mut other = known.clone();
    other.account_id = "acc_m3n5p7q2rb".to_owned();
    assert!(open_asks(&vault, &other, NOW).unwrap().is_empty());
    let mut other = known.clone();
    other.origin = "https://other.example.test".to_owned();
    assert!(open_asks(&vault, &other, NOW).unwrap().is_empty());
    let late = NOW + ASK_SECONDS + 1;
    assert!(open_asks(&vault, &known, late).unwrap().is_empty());

    // The same record in another vault says nothing there.
    let mut elsewhere = self::vault(&dir, "other.db");
    let name = format!("{ASK_PREFIX}{id}");
    let value = vault.read_vault_secret(&name).unwrap().unwrap();
    elsewhere.write_requests_record(&name, &value).unwrap();
    assert!(open_asks(&elsewhere, &known, NOW).unwrap().is_empty());

    // A key that is no device of the account signs a good ask: nothing.
    let offer = iphone(&key(), &key());
    write_ask(&mut vault, &known, &stranger, &offer, NOW).unwrap();
    assert_eq!(open_asks(&vault, &known, NOW).unwrap().len(), 1);

    close_ask(&mut vault, &id).unwrap();
    assert!(open_asks(&vault, &known, NOW).unwrap().is_empty());
}

#[test]
fn a_changed_record_or_an_offer_without_its_key_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let mut vault = vault(&dir, "mac.db");
    let phone = signer();
    let known = account(&[&phone]);
    let good = iphone(&key(), &key());
    let id = write_ask(&mut vault, &known, &phone, &good, NOW).unwrap();
    let name = format!("{ASK_PREFIX}{id}");
    let value = vault.read_vault_secret(&name).unwrap().unwrap();
    // One other name in the body: the account signature does not hold.
    let changed = String::from_utf8(value.to_vec())
        .unwrap()
        .replace("Synthetic iPhone", "Synthetic iPhona");
    assert_ne!(changed.as_bytes(), value.as_slice());
    vault
        .write_requests_record(&name, changed.as_bytes())
        .unwrap();
    assert!(open_asks(&vault, &known, NOW).unwrap().is_empty());
    // A good record under the id of another key.
    vault
        .write_requests_record(&format!("{ASK_PREFIX}0123456789abcdef"), &value)
        .unwrap();
    assert!(open_asks(&vault, &known, NOW).unwrap().is_empty());

    // The keys of one device with the key signature of another.
    let mut mixed = good.clone();
    mixed.key_signature = iphone(&key(), &key()).key_signature;
    assert_eq!(mixed.open(NOW), None);
    // The answer key is never the relay key, and a Mac has none.
    let same = key();
    assert!(
        SignedOffer::new(
            TrustedDeviceKind::Iphone,
            "Phone",
            &same,
            Some(same.public_key()),
            NOW
        )
        .is_err()
    );
    assert!(SignedOffer::new(TrustedDeviceKind::Watch, "Watch", &same, None, NOW).is_err());
    let answer = key();
    assert!(
        SignedOffer::new(
            TrustedDeviceKind::Mac,
            "Mac",
            &same,
            Some(answer.public_key()),
            NOW
        )
        .is_err()
    );
}

/// The name decides nothing: the exact relay key finds the row, and another answer key under
/// it is refused.
#[test]
fn a_device_is_found_by_its_keys_and_never_by_its_name() {
    let dir = tempfile::tempdir().unwrap();
    let mut vault = vault(&dir, "mac.db");
    let (sign, answer) = (key(), key());
    let offer = iphone(&sign, &answer).open(NOW).unwrap();
    let uuid = allow(&mut vault, &offer, TEAM, 2);
    assert_eq!(existing_device(&vault, &offer).unwrap().unwrap().uuid, uuid);
    let same_name = iphone(&key(), &key()).open(NOW).unwrap();
    assert_eq!(same_name.name, offer.name);
    assert_eq!(existing_device(&vault, &same_name).unwrap(), None);
    let other_answer = iphone(&sign, &key()).open(NOW).unwrap();
    assert!(existing_device(&vault, &other_answer).is_err());
    // A removed device never comes back with its keys.
    vault.remove_trusted_device(&uuid).unwrap();
    let phone = signer();
    let known = account(&[&phone]);
    assert_eq!(
        write_ask(&mut vault, &known, &phone, &iphone(&sign, &answer), NOW)
            .unwrap_err()
            .kind(),
        VaultErrorKind::AlreadyExists
    );
}

/// The Mac with the team on its node, in `vault`; returns its membership.
fn asking_mac(vault: &mut Vault, account: &Account, signer: &AccountSigner) -> RelayMembership {
    let member = member(TEAM, 1, &key(), true);
    adopt_node_team(vault, &member, "Synthetic Mac").unwrap();
    publish_route(vault, account, signer, &member, NOW).unwrap();
    member
}

/// The device side in the state that a sync gives it: the same vault without the membership
/// of the Mac.
fn as_other_device(vault: &mut Vault, mac: &RelayMembership) {
    assert!(vault.remove_relay_membership(&mac.team_id).unwrap());
}

#[test]
fn an_allowed_device_takes_the_route_with_the_key_that_waited() {
    let dir = tempfile::tempdir().unwrap();
    let mut vault = vault(&dir, "phone.db");
    let (mac, phone) = (signer(), signer());
    let known = account(&[&mac, &phone]);
    let team = asking_mac(&mut vault, &known, &mac);
    as_other_device(&mut vault, &team);
    assert_eq!(here(&vault).unwrap().0, HereState::Off);

    let waiting = ask_key(&mut vault, ORIGIN).unwrap();
    let offer = iphone(&waiting, &key());
    write_ask(&mut vault, &known, &phone, &offer, NOW).unwrap();
    assert_eq!(here(&vault).unwrap().0, HereState::Waiting);
    // A second ask keeps the key.
    assert_eq!(
        ask_key(&mut vault, ORIGIN).unwrap().public_key(),
        waiting.public_key()
    );
    // The route is there, but no Mac allowed this key.
    assert!(!take_route(&mut vault, &known, NOW).unwrap());

    allow(&mut vault, &offer.open(NOW).unwrap(), TEAM, 5);
    assert!(take_route(&mut vault, &known, NOW).unwrap());
    let member = questions_membership(&vault).unwrap().unwrap();
    assert_eq!((member.team_id.as_str(), member.device_id), (TEAM, 5));
    assert_eq!(member.public_key, waiting.public_key());
    assert_eq!((&member.pin, &member.alt), (&team.pin, &team.alt));
    assert!(vault.relay_membership(REQUESTS_ASK_TEAM).unwrap().is_none());
    assert_eq!(here(&vault).unwrap().0, HereState::On);
    assert!(!take_route(&mut vault, &known, NOW).unwrap(), "only once");
}

/// A 0.5.30 pairing through a hosted relay moves with the key and the row that it has.
#[test]
fn a_hosted_pairing_moves_without_a_new_key() {
    let dir = tempfile::tempdir().unwrap();
    let mut vault = vault(&dir, "phone.db");
    let (mac, phone) = (signer(), signer());
    let known = account(&[&mac, &phone]);
    let team = asking_mac(&mut vault, &known, &mac);
    as_other_device(&mut vault, &team);
    let (sign, answer) = (key(), key());
    let offer = iphone(&sign, &answer).open(NOW).unwrap();
    let uuid = allow(&mut vault, &offer, HOSTED, 2);
    vault
        .add_relay_membership(&member(HOSTED, 2, &sign, false))
        .unwrap();
    assert!(
        !take_route(&mut vault, &known, NOW).unwrap(),
        "not moved yet"
    );
    assert_eq!(
        ask_key(&mut vault, ORIGIN).unwrap().public_key(),
        sign.public_key()
    );
    assert!(vault.requests_ask_key().unwrap().is_none());

    vault.set_trusted_device_relay_id(&uuid, TEAM, 9).unwrap();
    assert!(take_route(&mut vault, &known, NOW).unwrap());
    let member = questions_membership(&vault).unwrap().unwrap();
    assert_eq!((member.team_id.as_str(), member.device_id), (TEAM, 9));
    assert_eq!(member.public_key, sign.public_key());
    assert!(vault.relay_membership(HOSTED).unwrap().is_none());
    assert_eq!(here(&vault).unwrap().1.unwrap().uuid, uuid);
}

#[test]
fn a_route_counts_only_from_the_account_for_the_team_of_the_vault() {
    let dir = tempfile::tempdir().unwrap();
    let mut vault = vault(&dir, "phone.db");
    let (mac, stranger) = (signer(), signer());
    let known = account(&[&mac]);
    let team = asking_mac(&mut vault, &known, &mac);
    assert!(read_route(&vault, &known, NOW).unwrap().is_some());
    assert!(
        read_route(&vault, &account(&[&stranger]), NOW)
            .unwrap()
            .is_none()
    );
    // The Mac itself takes no address from the record.
    assert!(!take_route(&mut vault, &known, NOW).unwrap());

    // A dial through another host than the account's Connect.
    let mut elsewhere = member(TEAM, 1, &key(), true);
    elsewhere.public_key.clone_from(&team.public_key);
    elsewhere.alt = vec!["wss://other.example.test/v1/tunnel/dial/node_k7m2q4x3ca".to_owned()];
    publish_route(&mut vault, &known, &mac, &elsewhere, NOW).unwrap();
    assert!(read_route(&vault, &known, NOW).unwrap().is_none());
    // Another team than the one that the vault names.
    publish_route(&mut vault, &known, &mac, &team, NOW).unwrap();
    assert!(read_route(&vault, &known, NOW).unwrap().is_some());
    vault.set_questions_team("t_otherteams").unwrap();
    assert!(read_route(&vault, &known, NOW).unwrap().is_none());
    // A hosted team has no pin and gets no route.
    let hosted = member(HOSTED, 1, &key(), false);
    assert!(publish_route(&mut vault, &known, &mac, &hosted, NOW).is_err());
}

#[test]
fn a_removed_device_asks_with_a_new_key_and_joins_the_same_team_again() {
    let dir = tempfile::tempdir().unwrap();
    let mut vault = vault(&dir, "phone.db");
    let (mac, phone) = (signer(), signer());
    let known = account(&[&mac, &phone]);
    let team = asking_mac(&mut vault, &known, &mac);
    as_other_device(&mut vault, &team);
    let old = key();
    let uuid = allow(
        &mut vault,
        &iphone(&old, &key()).open(NOW).unwrap(),
        TEAM,
        2,
    );
    vault
        .add_relay_membership(&member(TEAM, 2, &old, true))
        .unwrap();
    vault.remove_trusted_device(&uuid).unwrap();
    assert_eq!(here(&vault).unwrap().0, HereState::Removed);

    let new = ask_key(&mut vault, ORIGIN).unwrap();
    assert_ne!(new.public_key(), old.public_key());
    let offer = iphone(&new, &key());
    write_ask(&mut vault, &known, &phone, &offer, NOW).unwrap();
    allow(&mut vault, &offer.open(NOW).unwrap(), TEAM, 3);
    assert!(take_route(&mut vault, &known, NOW).unwrap());
    let member = questions_membership(&vault).unwrap().unwrap();
    assert_eq!(member.device_id, 3);
    assert_eq!(member.public_key, new.public_key());
}

#[test]
fn a_switched_off_device_keeps_its_place() {
    let dir = tempfile::tempdir().unwrap();
    let mut vault = vault(&dir, "phone.db");
    let sign = key();
    let uuid = allow(
        &mut vault,
        &iphone(&sign, &key()).open(NOW).unwrap(),
        TEAM,
        2,
    );
    vault
        .add_relay_membership(&member(TEAM, 2, &sign, true))
        .unwrap();
    assert_eq!(here(&vault).unwrap().0, HereState::On);
    vault.set_requests_on(&uuid, false).unwrap();
    let (state, row) = here(&vault).unwrap();
    assert_eq!((state, row.unwrap().uuid), (HereState::Off, uuid.clone()));
    assert!(questions_membership(&vault).unwrap().is_some());
    vault.set_requests_on(&uuid, true).unwrap();
    assert_eq!(here(&vault).unwrap().0, HereState::On);
}

/// Only the watch whose relay key the Mac allowed opens the handoff.
#[test]
fn a_watch_handoff_opens_only_with_the_allowed_key() {
    let dir = tempfile::tempdir().unwrap();
    let mut vault = vault(&dir, "phone.db");
    let mac = signer();
    let known = account(&[&mac]);
    let team = asking_mac(&mut vault, &known, &mac);
    let (sign, answer) = (key(), key());
    let offer = SignedOffer::new(
        TrustedDeviceKind::Watch,
        "Synthetic Watch",
        &sign,
        Some(answer.public_key()),
        NOW,
    )
    .unwrap()
    .open(NOW)
    .unwrap();
    assert_eq!(
        seal_for_watch(&vault, &known, &offer, NOW)
            .unwrap_err()
            .kind(),
        VaultErrorKind::NotFound
    );
    let uuid = allow(&mut vault, &offer, TEAM, 4);
    let text = seal_for_watch(&vault, &known, &offer, NOW).unwrap();
    let (handoff, member) = open_for_watch(&text, &sign).unwrap();
    assert_eq!((member.team_id.as_str(), member.device_id), (TEAM, 4));
    assert_eq!((&member.pin, &member.alt), (&team.pin, &team.alt));
    assert_eq!(
        handoff.question_key.as_slice(),
        vault.question_key().unwrap().unwrap().bytes().as_slice()
    );
    assert!(open_for_watch(&text, &key()).is_none());
    assert!(open_for_watch(&text, &answer).is_none());

    vault.set_requests_on(&uuid, false).unwrap();
    assert!(seal_for_watch(&vault, &known, &offer, NOW).is_err());
}

fn watch(name: &str, key: &DeviceKey, answer: &DeviceKey) -> SignedOffer {
    let answer = Some(answer.public_key());
    SignedOffer::new(TrustedDeviceKind::Watch, name, key, answer, NOW).unwrap()
}

/// The fingerprint shows only the account key: the revision also changes with every other key,
/// the kind, and the name, and not with a later ask of the same device.
#[test]
fn a_revision_names_the_ask_with_all_of_its_keys() {
    let dir = tempfile::tempdir().unwrap();
    let mut vault = vault(&dir, "mac.db");
    let (phone, other) = (signer(), signer());
    let known = account(&[&phone, &other]);
    let (sign, answer) = (key(), key());
    let mut revision = |signer: &AccountSigner, offer: &SignedOffer, now: u64| {
        write_ask(&mut vault, &known, signer, offer, now).unwrap();
        let asks = open_asks(&vault, &known, now).unwrap();
        let id = ask_id(&offer.open(now).unwrap().sign_key);
        asks.iter().find(|ask| ask.id == id).unwrap().revision()
    };
    let first = revision(&phone, &iphone(&sign, &answer), NOW);
    assert_eq!(first.len(), 64);
    assert_eq!(revision(&phone, &iphone(&sign, &answer), NOW + 60), first);
    let renamed = SignedOffer::new(
        TrustedDeviceKind::Iphone,
        "Another name",
        &sign,
        Some(answer.public_key()),
        NOW,
    )
    .unwrap();
    for changed in [
        revision(&phone, &iphone(&sign, &key()), NOW),
        revision(&phone, &iphone(&key(), &answer), NOW),
        revision(&other, &iphone(&sign, &answer), NOW),
        revision(&phone, &renamed, NOW),
        revision(&phone, &watch("Synthetic iPhone", &sign, &answer), NOW),
    ] {
        assert_ne!(changed, first);
    }
}

/// The iPhone takes back only its own ask, for exactly the keys that the watch signed.
#[test]
fn only_the_iphone_that_asked_takes_the_ask_of_its_watch_back() {
    let dir = tempfile::tempdir().unwrap();
    let mut vault = vault(&dir, "phone.db");
    let (phone, other) = (signer(), signer());
    let known = account(&[&phone, &other]);
    let own = phone.public_key().to_vec();
    let (sign, answer) = (key(), key());
    let offer = watch("Synthetic Watch", &sign, &answer);
    let opened = offer.open(NOW).unwrap();
    let id = write_ask(&mut vault, &known, &phone, &offer, NOW).unwrap();
    let mine = iphone(&key(), &key());
    write_ask(&mut vault, &known, &phone, &mine, NOW).unwrap();

    let refused = |vault: &mut Vault, own: &[u8], offer: &Offer| {
        let error = cancel_watch_ask(vault, &known, own, offer, NOW).unwrap_err();
        assert_eq!(error.kind(), VaultErrorKind::InvalidInput);
        assert_eq!(open_asks(vault, &known, NOW).unwrap().len(), 2);
    };
    // Another iPhone of the account, another answer key, and an offer of an iPhone.
    refused(&mut vault, other.public_key(), &opened);
    let swapped = watch("Synthetic Watch", &sign, &key()).open(NOW).unwrap();
    refused(&mut vault, &own, &swapped);
    refused(&mut vault, &own, &mine.open(NOW).unwrap());
    // Another watch has no ask.
    let stranger = watch("Synthetic Watch", &key(), &key()).open(NOW).unwrap();
    assert!(!cancel_watch_ask(&mut vault, &known, &own, &stranger, NOW).unwrap());

    // A new offer of the same watch, with another name, is still its offer.
    let renamed = watch("My Watch", &sign, &answer).open(NOW).unwrap();
    assert!(cancel_watch_ask(&mut vault, &known, &own, &renamed, NOW).unwrap());
    let left = open_asks(&vault, &known, NOW).unwrap();
    assert_eq!(left.len(), 1);
    assert_ne!(left[0].id, id);
    assert!(!cancel_watch_ask(&mut vault, &known, &own, &opened, NOW).unwrap());

    // An allowance is not an ask: nothing of it changes.
    write_ask(&mut vault, &known, &phone, &offer, NOW).unwrap();
    let uuid = allow(&mut vault, &opened, TEAM, 4);
    close_ask(&mut vault, &id).unwrap();
    assert!(!cancel_watch_ask(&mut vault, &known, &own, &opened, NOW).unwrap());
    assert!(vault.answering_device(&uuid).unwrap().is_some());
}

/// Another device has the number: the vault keeps no trust, no route, and the open ask. The
/// next try with a free number writes all of it.
#[test]
fn an_allowance_with_a_taken_number_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let mut vault = vault(&dir, "mac.db");
    let (mac, phone) = (signer(), signer());
    let known = account(&[&mac, &phone]);
    let team = member(TEAM, 1, &key(), true);
    adopt_node_team(&mut vault, &team, "Synthetic Mac").unwrap();
    let other = iphone(&key(), &key()).open(NOW).unwrap();
    allow(&mut vault, &other, TEAM, 2);
    write_ask(&mut vault, &known, &phone, &iphone(&key(), &key()), NOW).unwrap();
    let ask = open_asks(&vault, &known, NOW).unwrap().remove(0);
    let before = vault.trusted_devices().unwrap();

    let error = allow_ask(&mut vault, &known, &mac, &ask, &team, 2, NOW).unwrap_err();
    assert_eq!(error.kind(), VaultErrorKind::AlreadyExists);
    assert_eq!(vault.trusted_devices().unwrap(), before);
    assert!(vault.requests_records(DEVICE_PREFIX).unwrap().is_empty());
    assert!(vault.read_vault_secret(ROUTE_RECORD).unwrap().is_none());
    let open = open_asks(&vault, &known, NOW).unwrap();
    assert_eq!(open.len(), 1);
    assert_eq!(open[0].revision(), ask.revision());

    let uuid = allow_ask(&mut vault, &known, &mac, &ask, &team, 3, NOW).unwrap();
    let device = vault.answering_device(&uuid).unwrap().unwrap();
    assert_eq!(device.sign_key, ask.offer.sign_key);
    assert_eq!(device.answer_key, ask.offer.answer_key);
    assert_eq!(device.relay_devices.get(TEAM), Some(&3));
    assert!(read_route(&vault, &known, NOW).unwrap().is_some());
    assert!(open_asks(&vault, &known, NOW).unwrap().is_empty());
    let links = device_links(&vault, &known, &[]).unwrap();
    assert_eq!(links.get(&uuid).unwrap(), phone.public_key());
}

#[test]
fn a_link_holds_for_the_exact_row_while_the_account_has_both_keys() {
    let dir = tempfile::tempdir().unwrap();
    let mut vault = vault(&dir, "mac.db");
    let (mac, phone) = (signer(), signer());
    let known = account(&[&mac, &phone]);
    let phone_key = phone.public_key().to_vec();
    let (sign, answer) = (key(), key());
    let offer = iphone(&sign, &answer);
    let uuid = allow(&mut vault, &offer.open(NOW).unwrap(), TEAM, 2);
    // Another iPhone with the same name, and the watch that this iPhone asked for.
    let twin = allow(
        &mut vault,
        &iphone(&key(), &key()).open(NOW).unwrap(),
        TEAM,
        3,
    );
    let watch_offer = watch("Synthetic Watch", &key(), &key());
    let watch_uuid = allow(&mut vault, &watch_offer.open(NOW).unwrap(), TEAM, 4);
    assert!(device_links(&vault, &known, &[]).unwrap().is_empty());

    // An open ask with exactly the keys of the row is enough, but never for the watch.
    write_ask(&mut vault, &known, &phone, &offer, NOW).unwrap();
    write_ask(&mut vault, &known, &phone, &watch_offer, NOW).unwrap();
    let asks = open_asks(&vault, &known, NOW).unwrap();
    assert_eq!(asks.len(), 2);
    let expected = BTreeMap::from([(uuid.clone(), phone_key.clone())]);
    assert_eq!(device_links(&vault, &known, &asks).unwrap(), expected);

    // The kept link stays without the ask, and the same link writes nothing.
    link_device(&mut vault, &known, &mac, &uuid, &phone_key, NOW).unwrap();
    let name = link_name(&uuid);
    let value = vault.read_vault_secret(&name).unwrap().unwrap();
    link_device(&mut vault, &known, &mac, &uuid, &phone_key, NOW + 60).unwrap();
    assert_eq!(vault.read_vault_secret(&name).unwrap().unwrap(), value);
    link_device(&mut vault, &known, &mac, &watch_uuid, &phone_key, NOW).unwrap();
    assert!(
        vault
            .read_vault_secret(&link_name(&watch_uuid))
            .unwrap()
            .is_none()
    );
    assert_eq!(device_links(&vault, &known, &[]).unwrap(), expected);

    // The link of one row says nothing for another, and either key can leave the account.
    vault
        .write_requests_record(&link_name(&twin), &value)
        .unwrap();
    assert_eq!(device_links(&vault, &known, &[]).unwrap(), expected);
    for left in [account(&[&mac]), account(&[&phone])] {
        assert!(device_links(&vault, &left, &[]).unwrap().is_empty());
    }
}

#[test]
fn a_waiting_device_says_what_it_waits_for() {
    let dir = tempfile::tempdir().unwrap();
    let mut vault = vault(&dir, "phone.db");
    let (mac, phone) = (signer(), signer());
    let known = account(&[&mac, &phone]);
    let team = asking_mac(&mut vault, &known, &mac);
    as_other_device(&mut vault, &team);
    assert_eq!(waits_for(&vault).unwrap(), None);
    let waiting = ask_key(&mut vault, ORIGIN).unwrap();
    let offer = iphone(&waiting, &key());
    write_ask(&mut vault, &known, &phone, &offer, NOW).unwrap();
    assert_eq!(waits_for(&vault).unwrap(), Some(WaitsFor::Approval));
    allow(&mut vault, &offer.open(NOW).unwrap(), TEAM, 5);
    assert_eq!(waits_for(&vault).unwrap(), Some(WaitsFor::Sync));
    assert!(take_route(&mut vault, &known, NOW).unwrap());
    assert_eq!(waits_for(&vault).unwrap(), None);
}

/// A Mac allowed the device before the cancel arrived there: the allowance wins in each order of
/// the cancel, the sync, and the route, and the device keeps the only key that fits.
#[test]
fn a_cancel_never_loses_the_key_that_a_mac_allowed() {
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Cancel {
        BeforeTheRow,
        BeforeTheRoute,
        AfterTheRoute,
    }
    for order in [
        Cancel::BeforeTheRow,
        Cancel::BeforeTheRoute,
        Cancel::AfterTheRoute,
    ] {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = vault(&dir, "phone.db");
        let (mac, phone) = (signer(), signer());
        let known = account(&[&mac, &phone]);
        let team = asking_mac(&mut vault, &known, &mac);
        as_other_device(&mut vault, &team);
        let waiting = ask_key(&mut vault, ORIGIN).unwrap();
        let offer = iphone(&waiting, &key());
        write_ask(&mut vault, &known, &phone, &offer, NOW).unwrap();

        if order == Cancel::BeforeTheRow {
            cancel_ask(&mut vault).unwrap();
            assert_eq!(here(&vault).unwrap(), (HereState::Off, None));
            assert_eq!(waits_for(&vault).unwrap(), None);
            assert!(!asks_now(&vault).unwrap());
            assert!(open_asks(&vault, &known, NOW).unwrap().is_empty());
        }
        let uuid = allow(&mut vault, &offer.open(NOW).unwrap(), TEAM, 5);
        if order == Cancel::BeforeTheRoute {
            cancel_ask(&mut vault).unwrap();
        }
        let (state, row) = here(&vault).unwrap();
        assert_eq!(
            (state, row.unwrap().uuid),
            (HereState::Waiting, uuid.clone())
        );
        assert_eq!(
            waits_for(&vault).unwrap(),
            Some(WaitsFor::Sync),
            "{order:?}"
        );
        assert!(take_route(&mut vault, &known, NOW).unwrap(), "{order:?}");
        if order == Cancel::AfterTheRoute {
            // The route ended the ask, and nothing is left to take back.
            assert!(!asks_now(&vault).unwrap());
            cancel_ask(&mut vault).unwrap();
        }

        let member = questions_membership(&vault).unwrap().unwrap();
        assert_eq!((member.team_id.as_str(), member.device_id), (TEAM, 5));
        assert_eq!(member.public_key, waiting.public_key(), "{order:?}");
        assert_eq!(here(&vault).unwrap().0, HereState::On);
        assert!(!asks_now(&vault).unwrap());
        assert!(vault.answering_device(&uuid).unwrap().is_some());
        // A repeated sync changes nothing more.
        assert!(!take_route(&mut vault, &known, NOW).unwrap());
    }
}

/// An ask that was taken back is off and can be sent again with the same key. A key of a removed
/// device goes with the cancel.
#[test]
fn a_cancelled_ask_can_be_sent_again() {
    let dir = tempfile::tempdir().unwrap();
    let mut vault = vault(&dir, "phone.db");
    let phone = signer();
    let known = account(&[&phone]);
    let first = ask_key(&mut vault, ORIGIN).unwrap();
    let offer = iphone(&first, &key());
    write_ask(&mut vault, &known, &phone, &offer, NOW).unwrap();
    cancel_ask(&mut vault).unwrap();
    cancel_ask(&mut vault).unwrap();
    assert_eq!(here(&vault).unwrap().0, HereState::Off);

    let again = ask_key(&mut vault, ORIGIN).unwrap();
    assert_eq!(again.public_key(), first.public_key());
    write_ask(&mut vault, &known, &phone, &offer, NOW).unwrap();
    assert_eq!(waits_for(&vault).unwrap(), Some(WaitsFor::Approval));

    let uuid = allow(&mut vault, &offer.open(NOW).unwrap(), TEAM, 5);
    vault.remove_trusted_device(&uuid).unwrap();
    assert_eq!(here(&vault).unwrap().0, HereState::Removed);
    cancel_ask(&mut vault).unwrap();
    assert!(vault.requests_ask_key().unwrap().is_none());
    let new = ask_key(&mut vault, ORIGIN).unwrap();
    assert_ne!(new.public_key(), first.public_key());
}

/// The key of a cancelled ask says nothing about a device that a code paired later.
#[test]
fn the_key_of_a_cancelled_ask_does_not_hide_a_pairing() {
    let dir = tempfile::tempdir().unwrap();
    let mut vault = vault(&dir, "phone.db");
    let phone = signer();
    let known = account(&[&phone]);
    let waiting = ask_key(&mut vault, ORIGIN).unwrap();
    write_ask(&mut vault, &known, &phone, &iphone(&waiting, &key()), NOW).unwrap();
    cancel_ask(&mut vault).unwrap();

    let paired = key();
    vault
        .add_relay_membership(&member(TEAM, 2, &paired, true))
        .unwrap();
    assert_eq!(here(&vault).unwrap(), (HereState::Waiting, None));
    assert_eq!(waits_for(&vault).unwrap(), Some(WaitsFor::Sync));
    let offer = iphone(&paired, &key()).open(NOW).unwrap();
    let uuid = allow(&mut vault, &offer, TEAM, 2);
    let (state, row) = here(&vault).unwrap();
    assert_eq!((state, row.unwrap().uuid), (HereState::On, uuid));
}

const OWN: &str = "t_ownqueue22";
const THIRD: &str = "t_ownqueue33";

/// One more Mac that the Mac with the questions team allowed: its account key, its relay key,
/// and its row.
struct Second {
    signer: AccountSigner,
    key: DeviceKey,
    uuid: String,
}

/// The first Mac allows a Mac with the number `number` in the questions team.
fn second_mac(vault: &mut Vault, number: u64) -> Second {
    let key = key();
    let offer = SignedOffer::new(TrustedDeviceKind::Mac, "Synthetic MacBook", &key, None, NOW)
        .unwrap()
        .open(NOW)
        .unwrap();
    Second {
        signer: signer(),
        uuid: allow(vault, &offer, TEAM, number),
        key,
    }
}

/// The local rows of the device with the key `key` and the number `number`, as its own file
/// has them: the same synced rows, and no membership of another device.
fn open_as(vault: &mut Vault, key: &DeviceKey, number: u64) {
    for row in vault.relay_memberships().unwrap() {
        vault.remove_relay_membership(&row.team_id).unwrap();
    }
    vault
        .add_relay_membership(&member(TEAM, number, key, true))
        .unwrap();
}

fn own_member(team: &str, key: &DeviceKey) -> RelayMembership {
    RelayMembership {
        purposes: BTreeSet::from([MembershipPurpose::RequestsMac]),
        ..member(team, 1, key, true)
    }
}

/// `mac` serves its own queue in `team`, with `others` in it.
fn serve(
    vault: &mut Vault,
    known: &Account,
    mac: &Second,
    number: u64,
    team: &str,
    others: &[(&DeviceKey, u64)],
) {
    open_as(vault, &mac.key, number);
    let own = own_member(team, &mac.key);
    vault.set_own_queue_membership(&own).unwrap();
    let numbers = others
        .iter()
        .map(|(key, number)| (key.public_key().to_vec(), *number))
        .collect();
    publish_queue(vault, known, &mac.signer, &own, &numbers, NOW).unwrap();
}

/// A vault with the questions team of the first Mac, an iPhone (number 2) and a MacBook
/// (number 3) that it allowed, and the account of all three.
struct Family {
    _dir: tempfile::TempDir,
    vault: Vault,
    known: Account,
    mini: AccountSigner,
    phone: DeviceKey,
    phone_uuid: String,
    book: Second,
}

fn family() -> Family {
    let dir = tempfile::tempdir().unwrap();
    let mut vault = vault(&dir, "family.db");
    let mini = signer();
    asking_mac(&mut vault, &account(&[&mini]), &mini);
    let phone = key();
    let offer = iphone(&phone, &key()).open(NOW).unwrap();
    let phone_uuid = allow(&mut vault, &offer, TEAM, 2);
    let book = second_mac(&mut vault, 3);
    Family {
        known: account(&[&mini, &book.signer]),
        _dir: dir,
        vault,
        mini,
        phone,
        phone_uuid,
        book,
    }
}

/// The owner allowed the MacBook once. It asks through its own team, and the questions team of
/// the vault, the route of the first Mac, and the synced rows stay as they were.
#[test]
fn an_allowed_mac_asks_through_its_own_queue() {
    let mut f = family();
    let vault = &mut f.vault;
    open_as(vault, &f.book.key, 3);
    // A Mac that only a code paired has no link: it asks through the questions team.
    assert!(!serves_own_queue(vault, &f.known, &f.book.signer).unwrap());
    let account_key = f.book.signer.public_key().to_vec();
    link_device(vault, &f.known, &f.mini, &f.book.uuid, &account_key, NOW).unwrap();
    assert!(serves_own_queue(vault, &f.known, &f.book.signer).unwrap());
    assert!(!serves_own_queue(vault, &f.known, &f.mini).unwrap());
    assert_eq!(questions_membership(vault).unwrap().unwrap().team_id, TEAM);
    let recipients = queue_recipients(vault).unwrap();
    assert_eq!(recipients.len(), 2, "the iPhone and the first Mac");

    let route = vault.read_vault_secret(ROUTE_RECORD).unwrap().unwrap();
    let rows = vault.trusted_devices().unwrap();
    serve(vault, &f.known, &f.book, 3, OWN, &[(&f.phone, 7)]);
    let asking = questions_membership(vault).unwrap().unwrap();
    assert_eq!((asking.team_id.as_str(), asking.device_id), (OWN, 1));
    let primary = primary_membership(vault).unwrap().unwrap();
    assert_eq!((primary.team_id.as_str(), primary.device_id), (TEAM, 3));
    assert_eq!(vault.questions_team().unwrap().as_deref(), Some(TEAM));
    assert!(
        crate::relay::membership::retiring_questions_membership(vault)
            .unwrap()
            .is_none(),
        "no move sees the queue"
    );
    assert_eq!(
        vault.read_vault_secret(ROUTE_RECORD).unwrap().unwrap(),
        route
    );
    // The number of the iPhone finds it here, and only the exact one.
    let found = |vault: &Vault, number| {
        vault
            .trusted_device_by_relay_id(OWN, number)
            .unwrap()
            .map(|device| device.uuid)
    };
    assert_eq!(found(vault, 7), Some(f.phone_uuid.clone()));
    assert_eq!(found(vault, 1), Some(f.book.uuid.clone()));
    assert_eq!(found(vault, 2), None);

    // The same queue writes nothing.
    let name = mac_name(&f.book.uuid);
    let value = vault.read_vault_secret(&name).unwrap().unwrap();
    let own = own_member(OWN, &f.book.key);
    let numbers = BTreeMap::from([(f.phone.public_key().to_vec(), 7)]);
    publish_queue(vault, &f.known, &f.book.signer, &own, &numbers, NOW + 60).unwrap();
    assert_eq!(vault.read_vault_secret(&name).unwrap().unwrap(), value);

    // Off refuses the answers and keeps the number; a removal ends the device here too.
    vault.set_requests_on(&f.phone_uuid, false).unwrap();
    assert!(vault.answering_device(&f.phone_uuid).unwrap().is_none());
    assert_eq!(found(vault, 7), Some(f.phone_uuid.clone()));
    vault.remove_trusted_device(&f.phone_uuid).unwrap();
    assert_eq!(found(vault, 7), None);

    // The numbers of the queue are in no synced row.
    assert!(vault.forget_own_queue().unwrap());
    assert_eq!(questions_membership(vault).unwrap().unwrap().team_id, TEAM);
    for device in vault.trusted_devices().unwrap() {
        assert!(rows.contains(&device), "{device:?}");
    }
}

/// A record that this Mac did not sign with its relay key gives no number, and a moved
/// questions team takes the queue out of use until this Mac names it again.
#[test]
fn an_own_queue_needs_its_own_record_for_the_team_of_now() {
    let mut f = family();
    let vault = &mut f.vault;
    serve(vault, &f.known, &f.book, 3, OWN, &[(&f.phone, 7)]);
    assert!(own_queue(vault).unwrap().is_some());
    let name = mac_name(&f.book.uuid);
    let value = vault.read_vault_secret(&name).unwrap().unwrap();
    let mut changed: serde_json::Value = serde_json::from_slice(&value).unwrap();
    changed["key_signature"] = changed["signature"].clone();
    vault
        .write_requests_record(&name, &serde_json::to_vec(&changed).unwrap())
        .unwrap();
    assert!(own_queue(vault).unwrap().is_none());
    assert!(vault.trusted_device_by_relay_id(OWN, 7).unwrap().is_none());
    vault.write_requests_record(&name, &value).unwrap();
    assert!(own_queue(vault).unwrap().is_some());
    vault.set_questions_team("t_otherteams").unwrap();
    assert!(own_queue(vault).unwrap().is_none());
    vault.set_questions_team(TEAM).unwrap();
    // The owner removed this Mac.
    vault.remove_trusted_device(&f.book.uuid).unwrap();
    assert!(own_queue(vault).unwrap().is_none());
    assert!(!serves_own_queue(vault, &f.known, &f.book.signer).unwrap());
}

/// An iPhone reads the queue of each Mac with the key that it has. It needs neither a new
/// approval nor the first Mac.
#[test]
fn a_device_finds_the_queue_of_every_allowed_mac() {
    let mut f = family();
    let studio = second_mac(&mut f.vault, 4);
    let mut known = f.known.clone();
    known.known.push(studio.signer.public_key().to_vec());
    let vault = &mut f.vault;
    serve(vault, &known, &f.book, 3, OWN, &[(&f.phone, 7)]);
    // Another Mac writes a record of its own: it changes nothing of the first one.
    let others = [(&f.phone, 5), (&f.book.key, 6)];
    serve(vault, &known, &studio, 4, THIRD, &others);

    open_as(vault, &f.phone, 2);
    let queues = mac_queues(vault, &known, NOW).unwrap();
    let mut teams: Vec<_> = queues
        .iter()
        .map(|queue| {
            (
                queue.membership.team_id.as_str(),
                queue.membership.device_id,
            )
        })
        .collect();
    teams.sort_unstable();
    assert_eq!(teams, [(OWN, 7), (THIRD, 5)]);
    let queue = queues
        .iter()
        .find(|queue| queue.membership.team_id == OWN)
        .unwrap();
    assert_eq!(queue.mac.uuid, f.book.uuid);
    assert_eq!(queue.membership.public_key, f.phone.public_key());
    assert_eq!(
        queue.membership.key_pkcs8.as_slice(),
        f.phone.pkcs8().unwrap().as_slice()
    );
    // Only the Mac and this device are in it: no card of it counts from the first Mac.
    let mut uuids: Vec<_> = queue.devices.iter().map(|d| d.uuid.clone()).collect();
    uuids.sort();
    let mut expected = vec![f.book.uuid.clone(), f.phone_uuid.clone()];
    expected.sort();
    assert_eq!(uuids, expected);
    assert_eq!(queue.mac.relay_devices.get(OWN), Some(&1));

    // The MacBook is in the queue of the other Mac, and not in a second one of its own.
    open_as(vault, &f.book.key, 3);
    let queues = mac_queues(vault, &known, NOW).unwrap();
    assert_eq!(queues.len(), 1);
    assert_eq!(queues[0].mac.uuid, studio.uuid);
}

#[test]
fn a_queue_ends_with_the_trust_it_stands_on() {
    let mut f = family();
    let vault = &mut f.vault;
    serve(vault, &f.known, &f.book, 3, OWN, &[(&f.phone, 7)]);
    open_as(vault, &f.phone, 2);
    let count = |vault: &Vault, known: &Account| mac_queues(vault, known, NOW).unwrap().len();
    assert_eq!(count(vault, &f.known), 1);

    // The MacBook left the account, another account, another origin.
    assert_eq!(count(vault, &account(&[&f.mini])), 0);
    let mut other = f.known.clone();
    other.account_id = "acc_m3n5p7q2rb".to_owned();
    assert_eq!(count(vault, &other), 0);
    let mut other = f.known.clone();
    other.origin = "https://other.example.test".to_owned();
    assert_eq!(count(vault, &other), 0);

    // The record under the name of another device, and with a wrong relay key signature.
    let name = mac_name(&f.book.uuid);
    let value = vault.read_vault_secret(&name).unwrap().unwrap();
    vault
        .write_requests_record(&mac_name(&f.phone_uuid), &value)
        .unwrap();
    assert_eq!(count(vault, &f.known), 1);
    let mut changed: serde_json::Value = serde_json::from_slice(&value).unwrap();
    changed["key_signature"] = changed["signature"].clone();
    vault
        .write_requests_record(&name, &serde_json::to_vec(&changed).unwrap())
        .unwrap();
    assert_eq!(count(vault, &f.known), 0);
    vault.write_requests_record(&name, &value).unwrap();

    // Another questions team, this device off, and the removed Mac.
    vault.set_questions_team("t_otherteams").unwrap();
    assert_eq!(count(vault, &f.known), 0);
    vault.set_questions_team(TEAM).unwrap();
    vault.set_requests_on(&f.phone_uuid, false).unwrap();
    assert_eq!(count(vault, &f.known), 0);
    vault.set_requests_on(&f.phone_uuid, true).unwrap();
    assert_eq!(count(vault, &f.known), 1);
    vault.remove_trusted_device(&f.book.uuid).unwrap();
    assert_eq!(count(vault, &f.known), 0);
}

/// An answer of the iPhone that waits for its decision on the MacBook ends with the trust of
/// the MacBook itself, before any cleanup of its queue.
#[test]
fn a_waiting_connect_answer_ends_with_the_trust_of_its_own_mac() {
    let mut f = family();
    let vault = &mut f.vault;
    serve(vault, &f.known, &f.book, 3, OWN, &[(&f.phone, 7)]);
    let authority = crate::questions::ConnectAuthority::for_test(vault, OWN, &f.phone_uuid);
    assert!(authority.holds(vault));

    let epoch = vault.epoch();
    assert!(vault.remove_trusted_device(&f.book.uuid).unwrap());
    // Only the MacBook lost its trust: the session, the iPhone, and the local row of the queue
    // are as before.
    assert!(!vault.is_locked());
    assert_eq!(vault.epoch(), epoch);
    assert!(vault.answering_device(&f.phone_uuid).unwrap().is_some());
    let own = vault.own_queue_membership().unwrap().unwrap();
    assert_eq!(own.team_id, OWN);
    assert!(!authority.holds(vault));
}

/// Only an address with the Connect route of the account goes into the record: a device far
/// away has no other way to the Mac.
#[test]
fn a_queue_needs_the_connect_route_of_the_account() {
    let mut f = family();
    let vault = &mut f.vault;
    open_as(vault, &f.book.key, 3);
    let numbers = BTreeMap::new();
    for alt in [
        Vec::new(),
        vec!["wss://other.example.test/v1/tunnel/dial/node_k7m2q4x3ca".to_owned()],
    ] {
        let own = RelayMembership {
            alt,
            ..own_member(OWN, &f.book.key)
        };
        assert!(publish_queue(vault, &f.known, &f.book.signer, &own, &numbers, NOW).is_err());
    }
    assert!(
        vault
            .read_vault_secret(&mac_name(&f.book.uuid))
            .unwrap()
            .is_none()
    );
}

/// The watch gets the queues with its handoff, and a handoff without one is as before.
#[test]
fn a_watch_handoff_carries_the_queues_of_the_other_macs() {
    let mut f = family();
    let vault = &mut f.vault;
    let (sign, answer) = (key(), key());
    let offer = watch("Synthetic Watch", &sign, &answer).open(NOW).unwrap();
    let uuid = allow(vault, &offer, TEAM, 4);
    open_as(vault, &f.phone, 2);
    let text = seal_for_watch(vault, &f.known, &offer, NOW).unwrap();
    let (_, member, queues) = open_queues_for_watch(&text, &sign).unwrap();
    assert_eq!((member.team_id.as_str(), queues.len()), (TEAM, 0));

    let others = [(&f.phone, 7), (&sign, 8)];
    serve(vault, &f.known, &f.book, 3, OWN, &others);
    open_as(vault, &f.phone, 2);
    let text = seal_for_watch(vault, &f.known, &offer, NOW).unwrap();
    let (_, member, queues) = open_queues_for_watch(&text, &sign).unwrap();
    assert_eq!((member.team_id.as_str(), member.device_id), (TEAM, 4));
    assert_eq!(queues.len(), 1);
    assert_eq!(queues[0].mac.uuid, f.book.uuid);
    assert_eq!(queues[0].membership.team_id, OWN);
    assert_eq!(queues[0].membership.device_id, 8);
    assert_eq!(queues[0].membership.public_key, sign.public_key());
    assert!(queues[0].devices.iter().any(|device| device.uuid == uuid));
    assert!(open_for_watch(&text, &sign).is_some());
    assert!(open_queues_for_watch(&text, &key()).is_none());
}
