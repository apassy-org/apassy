//! The watch switch between an iPhone and its Macs: each device has a vault file of its own, and
//! the records go between them with a real merge.

use super::*;
use crate::vault::SyncScope;

const BOOK_TEAM: &str = "t_bookqueue2";

struct Owner {
    dir: tempfile::TempDir,
    known: Account,
    mac: Vault,
    mini: AccountSigner,
    mac_member: RelayMembership,
    phone: Vault,
    phone_signer: AccountSigner,
    phone_answer: DeviceKey,
    phone_uuid: String,
    copies: std::cell::Cell<u32>,
}

struct Watch {
    sign: DeviceKey,
    answer: DeviceKey,
    offer: SignedOffer,
}

impl Watch {
    fn new() -> Self {
        let (sign, answer) = (key(), key());
        Self {
            offer: watch("Synthetic Watch", &sign, &answer),
            sign,
            answer,
        }
    }

    fn id(&self) -> String {
        ask_id(self.sign.public_key())
    }

    fn report(&self, connected: bool) -> WatchReport {
        WatchReport {
            identity: Some(sha256_hex(self.sign.public_key())),
            connected,
        }
    }
}

fn no_keys() -> WatchReport {
    WatchReport {
        identity: None,
        connected: false,
    }
}

/// A Mac that holds the requests, and an iPhone that it allowed by its ask (number 2).
fn owner() -> Owner {
    let dir = tempfile::tempdir().unwrap();
    let mut mac = vault(&dir, "mac.db");
    let (mini, phone_signer) = (signer(), signer());
    let known = account(&[&mini, &phone_signer]);
    let mac_member = asking_mac(&mut mac, &known, &mini);
    mac.ensure_question_key().unwrap();
    let (phone_key, phone_answer) = (key(), key());
    let offer = iphone(&phone_key, &phone_answer).open(NOW).unwrap();
    let phone_uuid = allow(&mut mac, &offer, TEAM, 2);
    link_device(
        &mut mac,
        &known,
        &mini,
        &phone_uuid,
        phone_signer.public_key(),
        NOW,
    )
    .unwrap();
    let copy = dir.path().join("first.apassy");
    mac.write_sync_copy(&copy, "Synthetic Mac").unwrap();
    let (mut phone, _) = Vault::adopt_sync_copy(&copy, &dir.path().join("phone.db"), PASS).unwrap();
    phone.unlock(PASS).unwrap();
    open_as(&mut phone, &phone_key, 2);
    Owner {
        dir,
        known,
        mac,
        mini,
        mac_member,
        phone,
        phone_signer,
        phone_answer,
        phone_uuid,
        copies: std::cell::Cell::new(0),
    }
}

impl Owner {
    fn next_copy(&self) -> std::path::PathBuf {
        self.copies.set(self.copies.get() + 1);
        self.dir
            .path()
            .join(format!("copy-{}.apassy", self.copies.get()))
    }

    fn copy_of(&self, from: &mut Vault) -> std::path::PathBuf {
        let path = self.next_copy();
        from.write_sync_copy(&path, "Synthetic device").unwrap();
        path
    }

    fn copy_of_mac(&mut self) -> std::path::PathBuf {
        let path = self.next_copy();
        self.mac.write_sync_copy(&path, "Synthetic Mac").unwrap();
        path
    }

    fn copy_of_phone(&mut self) -> std::path::PathBuf {
        let path = self.next_copy();
        self.phone
            .write_sync_copy(&path, "Synthetic iPhone")
            .unwrap();
        path
    }

    fn to_mac(&mut self) {
        let copy = self.copy_of_phone();
        self.mac.merge_from(&copy, &SyncScope::vault()).unwrap();
    }

    fn to_phone(&mut self) {
        let copy = self.copy_of_mac();
        self.phone.merge_from(&copy, &SyncScope::vault()).unwrap();
    }

    /// The owner turns the watch on with Face ID.
    fn turn_on(&mut self, watch: &Watch, at: u64) -> VaultResult<()> {
        let text = prepare_grant(&self.phone, &self.known, &watch.offer, at)?;
        let signature = self.phone_answer.sign(&text.message).unwrap();
        write_grant(
            &mut self.phone,
            &self.known,
            &self.phone_signer,
            &watch.offer,
            (&text.body, &signature),
            at,
        )
    }

    /// The Mac allows each ask with a valid grant, as its tick does. Returns how many.
    fn mac_allows(&mut self, at: u64) -> usize {
        let mut allowed = 0;
        for ask in open_asks(&self.mac, &self.known, at).unwrap() {
            if check_grant(&self.mac, &self.known, &ask, at)
                .unwrap()
                .is_some()
            {
                self.allow(&ask, at).unwrap();
                allowed += 1;
            }
        }
        allowed
    }

    fn allow(&mut self, ask: &Ask, at: u64) -> VaultResult<String> {
        allow_ask(
            &mut self.mac,
            &self.known,
            &self.mini,
            ask,
            &self.mac_member,
            7,
            at,
        )
    }

    fn turn_off(&mut self, watch: &Watch) {
        revoke_watch(&mut self.phone, watch.sign.public_key(), NOW).unwrap();
    }

    fn state(&mut self, report: Option<&WatchReport>) -> SwitchState {
        watch_switch(&mut self.phone, &self.known, report, NOW)
            .unwrap()
            .state
    }

    /// What the Mac does for a revoke: the row, the relay number, and its word.
    fn mac_cleans(&mut self) {
        for device in self.mac.remove_revoked_watches().unwrap() {
            for (team, number) in &device.relay_devices {
                self.mac
                    .confirm_relay_revocation(&device.uuid, team, *number)
                    .unwrap();
            }
        }
        let due = removals_due(&self.mac, &self.known, &self.mac_member).unwrap();
        publish_removals(
            &mut self.mac,
            &self.known,
            &self.mini,
            &self.mac_member,
            &due,
            NOW,
        )
        .unwrap();
    }

    fn row(vault: &Vault, watch: &Watch) -> Option<TrustedDevice> {
        vault
            .trusted_devices()
            .unwrap()
            .into_iter()
            .find(|device| device.sign_key == watch.sign.public_key())
    }

    /// No answer of the watch counts on the Mac, and its keys cannot come back.
    fn assert_ended_on_the_mac(&mut self, watch: &Watch, what: &str) {
        if let Some(row) = Self::row(&self.mac, watch) {
            assert_eq!(
                self.mac.answering_device(&row.uuid).unwrap(),
                None,
                "{what}"
            );
        }
        assert_eq!(self.mac_allows(NOW), 0, "{what}");
        for key in [&watch.sign, &watch.answer] {
            assert!(
                self.mac.trusted_key_removed(key.public_key()).unwrap(),
                "{what}"
            );
        }
        let fresh = key();
        for (sign, answer) in [(&watch.sign, &fresh), (&fresh, &watch.answer)] {
            let again = self.mac.register_trusted_device(
                &new_device_uuid().unwrap(),
                "Again",
                TrustedDeviceKind::Watch,
                sign.public_key(),
                Some(answer.public_key()),
            );
            assert_eq!(
                again.unwrap_err().kind(),
                VaultErrorKind::AlreadyExists,
                "{what}"
            );
        }
        self.mac_cleans();
        assert!(Self::row(&self.mac, watch).is_none(), "{what}");
    }
}

/// Run the cases `0..count` at the same time. A failed case fails the test.
fn side_by_side(count: u32, case: impl Fn(u32) + Sync) {
    std::thread::scope(|scope| {
        for number in 0..count {
            let case = &case;
            scope.spawn(move || case(number));
        }
    });
}

fn read_grant(vault: &Vault, watch: &Watch) -> serde_json::Value {
    let value = vault
        .read_vault_secret(&format!("{GRANT_PREFIX}{}", watch.id()))
        .unwrap()
        .unwrap();
    serde_json::from_slice(&value).unwrap()
}

fn put_grant(vault: &mut Vault, watch: &Watch, body: &str, signature: &[u8]) {
    let record = serde_json::json!({
        "v": 1, "body": body, "signature": encode_b64u(signature),
    });
    vault
        .write_requests_record(
            &format!("{GRANT_PREFIX}{}", watch.id()),
            record.to_string().as_bytes(),
        )
        .unwrap();
}

/// The message as the iPhone signs it, built here a second time from the contract.
fn message(body: &str) -> Vec<u8> {
    format!("apassy-connect watch-grant v1\0watch\0{body}").into_bytes()
}

#[test]
fn a_grant_allows_exactly_this_watch_without_a_click() {
    let mut o = owner();
    let watch = Watch::new();
    o.turn_on(&watch, NOW).unwrap();
    assert_eq!(o.state(None), SwitchState::Asking);
    o.to_mac();
    let ask = open_asks(&o.mac, &o.known, NOW).unwrap().remove(0);
    let grant = check_grant(&o.mac, &o.known, &ask, NOW).unwrap().unwrap();
    assert_eq!(grant.iphone.uuid, o.phone_uuid);
    assert_eq!(o.mac_allows(NOW), 1);
    let row = Owner::row(&o.mac, &watch).unwrap();
    assert_eq!(row.kind, TrustedDeviceKind::Watch);
    assert!(o.mac.answering_device(&row.uuid).unwrap().is_some());
    // It is used: a second look allows nothing.
    assert_eq!(o.mac_allows(NOW), 0);

    o.to_phone();
    assert_eq!(o.state(None), SwitchState::Allowed);
    assert_eq!(o.state(Some(&watch.report(false))), SwitchState::Allowed);
    assert_eq!(o.state(Some(&watch.report(true))), SwitchState::On);
    // Another watch is never on, whatever it says.
    assert_ne!(o.state(Some(&Watch::new().report(true))), SwitchState::On);
}

#[test]
fn watch_grant_binds_every_field() {
    let mut o = owner();
    let watch = Watch::new();
    o.turn_on(&watch, NOW).unwrap();
    o.to_mac();
    let record = read_grant(&o.mac, &watch);
    let body = record["body"].as_str().unwrap().to_owned();
    let signature = decode_b64u(record["signature"].as_str().unwrap()).unwrap();
    let ask = open_asks(&o.mac, &o.known, NOW).unwrap().remove(0);
    let holds = |o: &Owner, at| check_grant(&o.mac, &o.known, &ask, at).unwrap().is_some();
    assert!(holds(&o, NOW));
    assert!(o.phone_answer.sign(&message(&body)).is_ok());

    let fields: serde_json::Map<String, serde_json::Value> = serde_json::from_str(&body).unwrap();
    let names: Vec<&str> = fields.keys().map(String::as_str).collect();
    assert_eq!(names.len(), 17, "{names:?}");
    for (name, value) in &fields {
        let changed = match value {
            serde_json::Value::Number(n) => serde_json::json!(n.as_u64().unwrap() + 1),
            serde_json::Value::String(text) => {
                // Another text of the same form.
                let last = if text.ends_with('a') { "b" } else { "a" };
                serde_json::json!(format!("{}{last}", &text[..text.len() - 1]))
            }
            other => panic!("{name}: {other}"),
        };
        // The same text with this one field changed, the order of the fields as it was.
        let old = format!("{}:{}", serde_json::json!(name), value);
        assert_eq!(body.matches(&old).count(), 1, "{name}");
        let other = body.replace(&old, &format!("{}:{changed}", serde_json::json!(name)));
        put_grant(&mut o.mac, &watch, &other, &signature);
        assert!(!holds(&o, NOW), "{name} without a new signature");
        // Only the attempt is free: it is random. Every other field must match this vault even
        // when the right key signed the text.
        if name != "attempt" {
            let resigned = o.phone_answer.sign(&message(&other)).unwrap();
            put_grant(&mut o.mac, &watch, &other, &resigned);
            assert!(!holds(&o, NOW), "{name} with a signature");
        }
    }
    // Another key, and another domain: the tag of an offer and of an ask.
    for bad in [
        key().sign(&message(&body)).unwrap(),
        watch.answer.sign(&message(&body)).unwrap(),
        o.phone_answer.sign(body.as_bytes()).unwrap(),
        o.phone_answer
            .sign(&tagged(KEY_TAG, "watch", &body))
            .unwrap(),
        o.phone_answer
            .sign(&tagged(REQUESTS_TAG, "watch", &body))
            .unwrap(),
    ] {
        put_grant(&mut o.mac, &watch, &body, &bad);
        assert!(!holds(&o, NOW));
    }
    put_grant(&mut o.mac, &watch, &body, &signature);
    assert!(holds(&o, NOW));

    // The time: from a minute before to ten minutes after.
    assert!(holds(&o, NOW + GRANT_SECONDS - 1));
    assert!(!holds(&o, NOW + GRANT_SECONDS));
    assert!(holds(&o, NOW - 60));
    assert!(!holds(&o, NOW - 61));

    // The iPhone: its requests off, its link, its row.
    let uuid = o.phone_uuid.clone();
    o.mac.set_requests_on(&uuid, false).unwrap();
    assert!(!holds(&o, NOW));
    o.mac.set_requests_on(&uuid, true).unwrap();
    assert!(holds(&o, NOW));
    let link = format!("{DEVICE_PREFIX}{uuid}");
    let kept = o.mac.read_vault_secret(&link).unwrap().unwrap();
    o.mac.write_requests_record(&link, CLOSED).unwrap();
    assert!(!holds(&o, NOW), "no link to the account key");
    o.mac.write_requests_record(&link, &kept).unwrap();
    assert!(holds(&o, NOW));
    // The ask of another device of the account.
    let mut foreign = ask.clone();
    foreign.account_key = o.mini.public_key().to_vec();
    assert!(
        check_grant(&o.mac, &o.known, &foreign, NOW)
            .unwrap()
            .is_none()
    );
    // An iPhone or a Mac never gets in this way.
    let mut phone = ask.clone();
    phone.offer.kind = TrustedDeviceKind::Iphone;
    assert!(
        check_grant(&o.mac, &o.known, &phone, NOW)
            .unwrap()
            .is_none()
    );
    // Another Mac than the one that the grant names.
    let other = second_mac(&mut o.mac, 3);
    open_as(&mut o.mac, &other.key, 3);
    assert!(!holds(&o, NOW), "not the Mac of the grant");
    o.mac.remove_relay_membership(TEAM).unwrap();
    assert!(!holds(&o, NOW), "a device without the requests");
    o.mac.add_relay_membership(&o.mac_member).unwrap();
    assert!(holds(&o, NOW));
    o.mac.remove_trusted_device(&uuid).unwrap();
    assert!(!holds(&o, NOW), "the iPhone is removed");
}

/// The iPhone writes nothing for a text or a signature that is not its own.
#[test]
fn the_iphone_checks_the_signature_before_it_writes() {
    let mut o = owner();
    let watch = Watch::new();
    let text = prepare_grant(&o.phone, &o.known, &watch.offer, NOW).unwrap();
    assert_eq!(text.message, message(&text.body));
    let good = o.phone_answer.sign(&text.message).unwrap();
    let other = Watch::new();
    let wrong = key().sign(&text.message).unwrap();
    let longer = text.body.replace("Synthetic Watch", "Synthetic Watcha");
    let longer_signed = o.phone_answer.sign(&message(&longer)).unwrap();
    for (offer, body, signature, at) in [
        (&watch.offer, &text.body, &wrong, NOW),
        (&watch.offer, &longer, &longer_signed, NOW),
        (&other.offer, &text.body, &good, NOW),
        (&watch.offer, &text.body, &good, NOW + GRANT_SECONDS),
    ] {
        let given = (body.as_str(), signature.as_slice());
        assert!(write_grant(&mut o.phone, &o.known, &o.phone_signer, offer, given, at).is_err());
        assert!(o.phone.requests_records(ASK_PREFIX).unwrap().is_empty());
        assert!(o.phone.requests_records(GRANT_PREFIX).unwrap().is_empty());
        assert_eq!(o.state(None), SwitchState::Off);
    }
    let given = (text.body.as_str(), good.as_slice());
    write_grant(
        &mut o.phone,
        &o.known,
        &o.phone_signer,
        &watch.offer,
        given,
        NOW,
    )
    .unwrap();
    assert_eq!(o.state(None), SwitchState::Asking);
    // The requests of this iPhone are off: no watch goes through it.
    let mut o = owner();
    let uuid = o.phone_uuid.clone();
    o.phone.set_requests_on(&uuid, false).unwrap();
    assert!(prepare_grant(&o.phone, &o.known, &watch.offer, NOW).is_err());
}

/// A Mac that does not know grants, or gets one too late, has the ordinary ask for the click.
#[test]
fn watch_grant_ignored_without_support() {
    let mut o = owner();
    let watch = Watch::new();
    o.turn_on(&watch, NOW).unwrap();
    o.to_mac();
    let with = open_asks(&o.mac, &o.known, NOW).unwrap();
    assert_eq!(with.len(), 1);
    assert_eq!(with[0].offer, watch.offer.open(NOW).unwrap());
    let late = NOW + GRANT_SECONDS + 1;
    assert_eq!(o.mac_allows(late), 0);
    for value in [&b"{"[..], b"{\"v\":2}", CLOSED] {
        o.mac
            .write_requests_record(&format!("{GRANT_PREFIX}{}", watch.id()), value)
            .unwrap();
        assert_eq!(o.mac_allows(NOW), 0);
        // The ask is the same one, with the same revision, and nothing is trusted.
        let without = open_asks(&o.mac, &o.known, NOW).unwrap();
        assert_eq!(without, with);
        assert_eq!(without[0].revision(), with[0].revision());
        assert!(Owner::row(&o.mac, &watch).is_none());
    }
    // The click still works.
    o.allow(&with[0], late).unwrap();
    o.to_phone();
    assert_eq!(o.state(Some(&watch.report(true))), SwitchState::On);
}

/// The app or the Mac ends after each step. The next start finds "off" or a state that goes on, and
/// never a watch that is trusted without a sign of it.
#[test]
fn watch_pair_crash_matrix() {
    // Each stop has files of its own.
    side_by_side(5, |stop| {
        let mut o = owner();
        let watch = Watch::new();
        let what = format!("stop {stop}");
        // 0: the text is ready, and Face ID did not come.
        prepare_grant(&o.phone, &o.known, &watch.offer, NOW).unwrap();
        let mut expected = SwitchState::Off;
        if stop >= 1 {
            // 1: the last record of the write fails: no ask, no grant, no switch.
            o.phone
                .conn_for_test()
                .execute_batch(
                    "CREATE TEMP TRIGGER stop_here BEFORE INSERT ON vault_secret
                     WHEN NEW.name LIKE 'requests-switch-v1:%'
                     BEGIN SELECT RAISE(ABORT, 'synthetic'); END;",
                )
                .unwrap();
            assert!(o.turn_on(&watch, NOW).is_err());
            assert!(o.phone.requests_records(ASK_PREFIX).unwrap().is_empty());
            assert!(o.phone.requests_records(GRANT_PREFIX).unwrap().is_empty());
            o.phone
                .conn_for_test()
                .execute_batch("DROP TRIGGER stop_here;")
                .unwrap();
        }
        if stop >= 2 {
            o.turn_on(&watch, NOW).unwrap();
            o.to_mac();
            expected = SwitchState::Asking;
        }
        if stop >= 3 {
            // 3: the relay has the key, and the write of the Mac fails: no trust, and the same
            // grant goes on after it.
            o.mac
                .conn_for_test()
                .execute_batch(
                    "CREATE TEMP TRIGGER stop_here BEFORE INSERT ON trusted_device
                     BEGIN SELECT RAISE(ABORT, 'synthetic'); END;",
                )
                .unwrap();
            let ask = open_asks(&o.mac, &o.known, NOW).unwrap().remove(0);
            assert!(o.allow(&ask, NOW).is_err());
            assert!(Owner::row(&o.mac, &watch).is_none(), "{what}");
            o.mac
                .conn_for_test()
                .execute_batch("DROP TRIGGER stop_here;")
                .unwrap();
        }
        if stop >= 4 {
            assert_eq!(o.mac_allows(NOW), 1, "{what}");
            o.to_phone();
            expected = SwitchState::Allowed;
        }
        // A restart of the iPhone.
        let path = o.phone.path().to_path_buf();
        o.phone = vault(&o.dir, "unused.db");
        o.phone = Vault::open(&path).unwrap();
        o.phone.unlock(PASS).unwrap();
        assert_eq!(o.state(None), expected, "{what}");
        if stop >= 2 {
            // Off works from each state, and it never says "off" before the Mac answered.
            o.turn_off(&watch);
            assert_eq!(o.state(None), SwitchState::Removing, "{what}");
            o.to_mac();
            o.assert_ended_on_the_mac(&watch, &what);
            o.to_phone();
            assert_eq!(o.state(None), SwitchState::Off, "{what}");
        } else {
            assert_eq!(o.mac_allows(NOW), 0, "{what}");
        }
    });
}

/// A revoke wins in every order of the grant, the click, the cancel, the syncs, and a restart.
#[test]
fn watch_revoke_wins() {
    side_by_side(7, |case| {
        let mut o = owner();
        let watch = Watch::new();
        let what = format!("case {case}");
        o.turn_on(&watch, NOW).unwrap();
        // A copy from before the revoke, which comes again at the end.
        let stale = o.copy_of_phone();
        match case {
            // The Mac never saw the grant before the revoke.
            0 => o.turn_off(&watch),
            // It has the grant and did not use it yet.
            1 => {
                o.to_mac();
                o.turn_off(&watch);
            }
            // The grant is used, and the row did not reach the iPhone.
            2 => {
                o.to_mac();
                assert_eq!(o.mac_allows(NOW), 1);
                o.turn_off(&watch);
            }
            // The row is on the iPhone too.
            3 => {
                o.to_mac();
                assert_eq!(o.mac_allows(NOW), 1);
                o.to_phone();
                o.turn_off(&watch);
            }
            // The owner clicked on the Mac at the same time.
            4 => {
                o.to_mac();
                o.turn_off(&watch);
                let ask = open_asks(&o.mac, &o.known, NOW).unwrap().remove(0);
                o.allow(&ask, NOW).unwrap();
            }
            // The watch cancelled first; the Mac had allowed it.
            5 => {
                o.to_mac();
                assert_eq!(o.mac_allows(NOW), 1);
                let own = o.phone_signer.public_key().to_vec();
                let offer = watch.offer.open(NOW).unwrap();
                assert!(cancel_watch_ask(&mut o.phone, &o.known, &own, &offer, NOW).unwrap());
                assert_ne!(o.state(None), SwitchState::Asking);
                o.turn_off(&watch);
            }
            // The Mac turned the requests of the watch off and on again after the revoke.
            _ => {
                o.to_mac();
                assert_eq!(o.mac_allows(NOW), 1);
                o.turn_off(&watch);
                let uuid = Owner::row(&o.mac, &watch).unwrap().uuid;
                o.mac.set_requests_on(&uuid, false).unwrap();
                o.to_mac();
                o.mac.set_requests_on(&uuid, true).unwrap();
                assert_eq!(o.mac.answering_device(&uuid).unwrap(), None);
            }
        }
        assert_eq!(
            o.state(Some(&watch.report(true))),
            SwitchState::Removing,
            "{what}"
        );
        o.to_mac();
        // A restart of the Mac right after the sync, before its cleanup.
        o.mac.lock().unwrap();
        o.mac.unlock(PASS).unwrap();
        o.assert_ended_on_the_mac(&watch, &what);
        // The old copy brings nothing back, in the vault of the Mac and of the iPhone.
        o.mac.merge_from(&stale, &SyncScope::vault()).unwrap();
        o.phone.merge_from(&stale, &SyncScope::vault()).unwrap();
        o.assert_ended_on_the_mac(&watch, &what);
        o.to_phone();
        assert_eq!(
            o.state(Some(&watch.report(true))),
            SwitchState::Off,
            "{what}"
        );
        assert!(
            o.turn_on(&watch, NOW).is_err(),
            "{what}: the same keys again"
        );
    });
}

/// A grant, an ask, an offer, and a confirmation of an earlier attempt say nothing about the next.
#[test]
fn watch_stale_attempt_never_counts() {
    let mut o = owner();
    let first = Watch::new();
    o.turn_on(&first, NOW).unwrap();
    let ask_name = format!("{ASK_PREFIX}{}", first.id());
    let grant_name = format!("{GRANT_PREFIX}{}", first.id());
    let old: Vec<(String, Vec<u8>)> = [&ask_name, &grant_name]
        .into_iter()
        .map(|name| {
            let value = o.phone.read_vault_secret(name).unwrap().unwrap();
            (name.clone(), value.to_vec())
        })
        .collect();
    // The next attempt waits for the end of this one.
    let second = Watch::new();
    assert!(o.turn_on(&second, NOW).is_ok(), "nobody answered the first");
    o.to_mac();
    let open = open_asks(&o.mac, &o.known, NOW).unwrap();
    assert_eq!(open.len(), 1, "only the second attempt asks");
    assert_eq!(open[0].id, second.id());
    // The records of the first attempt come back as new writes, in the ten minutes.
    o.mac.write_requests_records(&old).unwrap();
    assert_eq!(o.mac_allows(NOW), 1);
    assert!(Owner::row(&o.mac, &first).is_none());
    assert!(Owner::row(&o.mac, &second).is_some());
    o.to_phone();
    assert_eq!(o.state(Some(&second.report(true))), SwitchState::On);
    // While the second is on, no third attempt starts, and the first watch is not on.
    assert!(o.turn_on(&Watch::new(), NOW).is_err());
    assert_ne!(o.state(Some(&first.report(true))), SwitchState::On);

    // Off and on again: the confirmation of the second says nothing about the third.
    o.turn_off(&second);
    assert!(o.turn_on(&Watch::new(), NOW).is_err(), "still removing");
    o.to_mac();
    o.mac_cleans();
    o.to_phone();
    assert_eq!(o.state(None), SwitchState::Off);
    let third = Watch::new();
    o.turn_on(&third, NOW).unwrap();
    o.turn_off(&third);
    assert_eq!(o.state(None), SwitchState::Removing);
    o.to_phone();
    assert_eq!(o.state(None), SwitchState::Removing, "an old confirmation");

    // A refused ask takes its grant along: the same ask again needs the click.
    let mut o = owner();
    let watch = Watch::new();
    o.turn_on(&watch, NOW).unwrap();
    o.to_mac();
    close_ask(&mut o.mac, &watch.id()).unwrap();
    let ask = format!("{ASK_PREFIX}{}", watch.id());
    let value = o.phone.read_vault_secret(&ask).unwrap().unwrap();
    o.mac.write_requests_record(&ask, &value).unwrap();
    assert_eq!(open_asks(&o.mac, &o.known, NOW).unwrap().len(), 1);
    assert_eq!(o.mac_allows(NOW), 0);
}

/// "Off" waits for the Mac with the requests and for each other Mac with its own queue.
#[test]
fn watch_off_needs_every_confirmation() {
    let mut o = owner();
    let watch = Watch::new();
    let book = second_mac(&mut o.mac, 3);
    let mut signers = vec![
        o.mini.public_key().to_vec(),
        o.phone_signer.public_key().to_vec(),
    ];
    signers.push(book.signer.public_key().to_vec());
    o.known.known = signers;
    link_device(
        &mut o.mac,
        &o.known,
        &o.mini,
        &book.uuid,
        book.signer.public_key(),
        NOW,
    )
    .unwrap();
    o.to_phone();
    o.turn_on(&watch, NOW).unwrap();
    o.to_mac();
    assert_eq!(o.mac_allows(NOW), 1);

    // The MacBook, with its own file and its own queue, which has the watch in it.
    let copy = o.copy_of_mac();
    let (mut laptop, _) =
        Vault::adopt_sync_copy(&copy, &o.dir.path().join("book.db"), PASS).unwrap();
    laptop.unlock(PASS).unwrap();
    open_as(&mut laptop, &book.key, 3);
    let own = own_member(BOOK_TEAM, &book.key);
    laptop.set_own_queue_membership(&own).unwrap();
    let numbers = BTreeMap::from([(watch.sign.public_key().to_vec(), 4)]);
    publish_queue(&mut laptop, &o.known, &book.signer, &own, &numbers, NOW).unwrap();
    let copy = o.copy_of(&mut laptop);
    o.phone.merge_from(&copy, &SyncScope::vault()).unwrap();
    assert_eq!(o.state(Some(&watch.report(true))), SwitchState::On);

    o.turn_off(&watch);
    let numbers = revoked_numbers(&o.phone, &o.known, watch.sign.public_key()).unwrap();
    assert_eq!(numbers.get(TEAM), Some(&7));
    assert_eq!(numbers.get(BOOK_TEAM), Some(&4));
    let view = |o: &mut Owner| watch_switch(&mut o.phone, &o.known, None, NOW).unwrap();
    assert_eq!(view(&mut o).waits_for.len(), 2);

    // The first Mac: its row alone, then its relay, then its word. Each step alone is not enough.
    o.to_mac();
    let removed = o.mac.remove_revoked_watches().unwrap().remove(0);
    o.to_phone();
    assert_eq!(
        view(&mut o).waits_for.len(),
        2,
        "the row went, and no Mac said a word"
    );
    o.mac
        .confirm_relay_revocation(&removed.uuid, TEAM, 7)
        .unwrap();
    o.to_phone();
    assert_eq!(view(&mut o).waits_for.len(), 2, "no signed word yet");
    o.mac_cleans();
    o.to_phone();
    let now = view(&mut o);
    assert_eq!(now.state, SwitchState::Removing);
    assert_eq!(now.waits_for, ["Synthetic MacBook"], "one Mac is away");
    // Also after a restart.
    o.phone.lock().unwrap();
    o.phone.unlock(PASS).unwrap();
    assert_eq!(view(&mut o).state, SwitchState::Removing);

    // The MacBook says it is gone while its queue still names the watch: not enough.
    let copy = o.copy_of_phone();
    laptop.merge_from(&copy, &SyncScope::vault()).unwrap();
    let queue = format!("{MAC_PREFIX}{}", book.uuid);
    let with_watch = laptop.read_vault_secret(&queue).unwrap().unwrap();
    laptop.remove_revoked_watches().unwrap();
    let due = removals_due(&laptop, &o.known, &own).unwrap();
    publish_removals(&mut laptop, &o.known, &book.signer, &own, &due, NOW).unwrap();
    assert_eq!(
        laptop.read_vault_secret(&queue).unwrap().unwrap(),
        with_watch
    );
    let copy = o.copy_of(&mut laptop);
    o.phone.merge_from(&copy, &SyncScope::vault()).unwrap();
    assert_eq!(view(&mut o).state, SwitchState::Removing);
    publish_queue(
        &mut laptop,
        &o.known,
        &book.signer,
        &own,
        &BTreeMap::new(),
        NOW + 1,
    )
    .unwrap();
    let copy = o.copy_of(&mut laptop);
    o.phone.merge_from(&copy, &SyncScope::vault()).unwrap();
    assert_eq!(view(&mut o).state, SwitchState::Off);
}

/// A confirmation counts only from its own Mac, for its own team and this key.
#[test]
fn a_removal_of_another_mac_team_or_key_confirms_nothing() {
    let mut o = owner();
    let watch = Watch::new();
    o.turn_on(&watch, NOW).unwrap();
    o.turn_off(&watch);
    o.to_mac();
    let done = |o: &Owner| {
        watch_removal(&o.mac, &o.known, watch.sign.public_key(), NOW)
            .unwrap()
            .done
    };
    let due = removals_due(&o.mac, &o.known, &o.mac_member).unwrap();
    assert_eq!(due, [sha256_hex(watch.sign.public_key())]);
    let stranger = signer();
    publish_removals(&mut o.mac, &o.known, &stranger, &o.mac_member, &due, NOW).unwrap();
    assert!(!done(&o), "no device of the account");
    let mut other_team = member(BOOK_TEAM, 1, &key(), true);
    other_team.public_key.clone_from(&o.mac_member.public_key);
    other_team.key_pkcs8 = o.mac_member.key_pkcs8.clone();
    publish_removals(&mut o.mac, &o.known, &o.mini, &other_team, &due, NOW).unwrap();
    assert!(!done(&o), "another team");
    let nothing = ["0".repeat(64)];
    publish_removals(&mut o.mac, &o.known, &o.mini, &o.mac_member, &nothing, NOW).unwrap();
    assert!(!done(&o), "a key that nobody revoked");
    publish_removals(&mut o.mac, &o.known, &o.mini, &o.mac_member, &due, NOW).unwrap();
    assert!(done(&o));
}

/// Which watch is on: only the one with the key of the row. A new, reset, or missing watch ends what
/// this switch turned on, and never what a code or a click on a Mac added.
#[test]
fn watch_identity_lifecycle() {
    let on = || {
        let mut o = owner();
        let watch = Watch::new();
        o.turn_on(&watch, NOW).unwrap();
        o.to_mac();
        assert_eq!(o.mac_allows(NOW), 1);
        o.to_phone();
        (o, watch)
    };
    let look = |o: &mut Owner, paired, report: Option<&WatchReport>, at| {
        watch_identity(&mut o.phone, paired, report, at).unwrap()
    };
    let (mut o, watch) = on();
    // The report from before the offer can still be the last one: a short wait, not forever.
    assert!(!look(&mut o, true, Some(&no_keys()), NOW + 5));
    // A watch that says nothing (an older version, or no Apassy on it) ends nothing.
    assert!(!look(&mut o, true, None, NOW + 9999));
    assert!(!look(&mut o, true, Some(&watch.report(true)), NOW + 5));
    assert_eq!(o.state(Some(&watch.report(true))), SwitchState::On);
    // Now it is known: the silent watch is away, and another one ends it at once.
    assert_eq!(o.state(None), SwitchState::Away);
    assert!(look(
        &mut o,
        true,
        Some(&Watch::new().report(false)),
        NOW + 6
    ));
    assert_eq!(o.state(None), SwitchState::Removing);
    assert!(o.phone.key_revoked(watch.sign.public_key()).unwrap());
    assert!(!look(&mut o, true, Some(&no_keys()), NOW + 7), "only once");

    let (mut o, watch) = on();
    assert!(!look(&mut o, true, Some(&watch.report(true)), NOW));
    assert!(look(&mut o, true, Some(&no_keys()), NOW), "a reset watch");
    let (mut o, _) = on();
    assert!(look(&mut o, false, None, NOW), "no watch is paired");
    let (mut o, _) = on();
    assert!(
        look(&mut o, true, Some(&no_keys()), NOW + 121),
        "never said a word"
    );

    // A watch that a click added: on when row and key match, and never ended by itself.
    let mut o = owner();
    let legacy = Watch::new();
    allow(&mut o.mac, &legacy.offer.open(NOW).unwrap(), TEAM, 7);
    o.to_phone();
    assert_eq!(o.state(None), SwitchState::Off);
    assert_eq!(o.state(Some(&legacy.report(false))), SwitchState::Off);
    assert_eq!(o.state(Some(&legacy.report(true))), SwitchState::On);
    assert!(!look(&mut o, false, None, NOW));
    assert!(!look(&mut o, true, Some(&no_keys()), NOW + 9999));
    assert!(Owner::row(&o.phone, &legacy).is_some());
    // The owner turns it off with the same switch.
    o.turn_off(&legacy);
    assert_eq!(o.state(Some(&legacy.report(true))), SwitchState::Removing);
    o.to_mac();
    o.assert_ended_on_the_mac(&legacy, "legacy");
    o.to_phone();
    assert_eq!(o.state(Some(&legacy.report(true))), SwitchState::Off);
}

/// The Mac turns the requests of the watch off, or removes it: the switch says so.
#[test]
fn the_switch_shows_what_a_mac_did() {
    let mut o = owner();
    let watch = Watch::new();
    o.turn_on(&watch, NOW).unwrap();
    o.to_mac();
    assert_eq!(o.mac_allows(NOW), 1);
    let uuid = Owner::row(&o.mac, &watch).unwrap().uuid;
    o.mac.set_requests_on(&uuid, false).unwrap();
    o.to_phone();
    assert_eq!(o.state(Some(&watch.report(true))), SwitchState::Paused);
    o.mac.remove_trusted_device_and_rotate(&uuid).unwrap();
    o.to_phone();
    assert_eq!(o.state(Some(&watch.report(true))), SwitchState::Removed);
    // A new attempt needs new keys.
    assert!(o.turn_on(&watch, NOW).is_err());
    assert!(o.turn_on(&Watch::new(), NOW).is_ok());

    let mut o = owner();
    let watch = Watch::new();
    o.turn_on(&watch, NOW).unwrap();
    o.to_mac();
    close_ask(&mut o.mac, &watch.id()).unwrap();
    o.to_phone();
    assert_eq!(o.state(None), SwitchState::Refused);
    assert!(o.turn_on(&Watch::new(), NOW).is_ok());
}
