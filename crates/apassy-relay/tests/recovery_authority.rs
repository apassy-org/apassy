//! Disposable real HTTP recovery: exact root authority, retries and captured cleanup.
#[path = "common/connect.rs"]
mod connect;
#[path = "common/fake_stripe.rs"]
mod fake_stripe;
#[path = "common/relay.rs"]
mod relay;

use apassy::connect::words::recovery_authority_message;
use apassy_relay::device::{self, DeviceKey, RecoveryKey};
use apassy_relay::hostkeys::encode_b64;
use apassy_relay::ids::TeamId;
use connect::{Connect, Dev, login_pq};
use serde_json::{Value, json};

const OLD_VAULT: &str = "0f3c2a10-5b7e-4d9a-8c21-6f0e4b1d9a77";
const NEW_VAULT: &str = "0f3c2a10-5b7e-4d9a-8c21-6f0e4b1d9a78";

fn body(c: &Connect, account: &str, key: &DeviceKey) -> Value {
    let identity = key.public_key_b64();
    let next = RecoveryKey::from_code(&[10u8; 32])
        .unwrap()
        .public_key_b64();
    let name = "Recovery fixture";
    let statement = encode_b64(
        &key.sign(&device::account_list_message(
            c.origin(),
            account,
            1,
            device::LIST_NONE,
            "root",
            &identity,
            device::LIST_NONE,
            name,
            &identity,
        ))
        .unwrap(),
    );
    let authority =
        login_pq::recovery_authority(c.origin(), account, key, name, "mac", &next, &statement);
    let message = recovery_authority_message(
        c.origin(),
        account,
        name,
        "mac",
        &identity,
        &next,
        &statement,
        &authority,
    );
    json!({"account_id": account, "device_name": name, "platform": "mac", "public_key": identity,
        "recovery_key": next, "statement": statement,
        "signature": encode_b64(&key.sign(&device::account_recover_message(c.origin(), account, &identity, &next)).unwrap()),
        "recovery_signature": encode_b64(&RecoveryKey::from_code(&[9u8; 32]).unwrap().sign(&message).unwrap()),
        "authority": authority})
}

fn revoke(c: &Connect, owner: &Dev) {
    let (status, answer) = c.revoke(owner, &owner.id, &owner.key.public_key_b64());
    assert_eq!(status, 200, "{answer}");
}

fn new_device(c: &Connect, account: &str, key: DeviceKey, answer: &Value) -> Dev {
    let mut device = Dev {
        key,
        account: account.to_owned(),
        id: answer["device_id"].as_str().unwrap().to_owned(),
        token: String::new(),
    };
    device.token = c.sign_in(&device);
    device
}

#[test]
fn recovery_rejects_stripped_or_substituted_authority_and_racing_retries_preserve_new_stores() {
    let c = connect::start();
    let owner = c.account("Recovery owner");
    c.subscribe(&owner, "connect_personal_month", 1);
    let (old_store, _) = c.store(&owner, OLD_VAULT);
    let key = DeviceKey::generate().unwrap();
    let request = body(&c, &owner.account, &key);
    c.fails(
        "POST",
        "/v1/account/recover",
        None,
        Some(&request),
        403,
        "forbidden",
    );
    revoke(&c, &owner);
    let mut stripped = request.clone();
    stripped.as_object_mut().unwrap().remove("authority");
    let mut other_key = request.clone();
    other_key["authority"]["public_key"] = json!(login_pq::public(&DeviceKey::generate().unwrap()));
    let mut other_epoch = request.clone();
    other_epoch["authority"]["checkpoint"]["epoch"] = json!(2);
    let mut other_head = request.clone();
    other_head["authority"]["checkpoint"]["head"] = json!("different-prefix");
    let mut other_proof = request.clone();
    other_proof["authority"]["signature"] =
        json!(encode_b64(&key.sign(b"not a PQ proof").unwrap()));
    for wrong in [stripped, other_key, other_epoch, other_head, other_proof] {
        c.fails(
            "POST",
            "/v1/account/recover",
            None,
            Some(&wrong),
            400,
            "invalid_request",
        );
        assert!(
            c.relay
                .hub()
                .directory
                .team(&TeamId::parse(&old_store).unwrap())
                .unwrap()
                .is_some()
        );
    }
    let (first, second) = std::thread::scope(|scope| {
        let first = scope.spawn(|| c.ok("POST", "/v1/account/recover", None, Some(&request)));
        let second = scope.spawn(|| c.ok("POST", "/v1/account/recover", None, Some(&request)));
        (first.join().unwrap(), second.join().unwrap())
    });
    assert_eq!(first, second);
    let recovered = new_device(&c, &owner.account, key, &first);
    let (new_store, _) = c.store(&recovered, NEW_VAULT);
    assert_eq!(
        first,
        c.ok("POST", "/v1/account/recover", None, Some(&request))
    );
    assert!(
        c.relay
            .hub()
            .directory
            .team(&TeamId::parse(&new_store).unwrap())
            .unwrap()
            .is_some()
    );
    c.fails(
        "GET",
        "/v1/account",
        Some(&owner.token),
        None,
        401,
        "unauthenticated",
    );
    let authority = c.ok(
        "GET",
        "/v1/account/list-authority",
        Some(&recovered.token),
        None,
    );
    assert_eq!(authority["checkpoint"], request["authority"]["checkpoint"]);
}

#[test]
fn interrupted_captured_cleanup_survives_restart_and_never_deletes_new_store() {
    let c = connect::start();
    let owner = c.account("Interrupted recovery owner");
    c.subscribe(&owner, "connect_personal_month", 1);
    let (old_store, _) = c.store(&owner, OLD_VAULT);
    let old_team = TeamId::parse(&old_store).unwrap();
    // Synthetic I/O failure after the team row has been removed. No live files.
    let mut blocked = c.relay.config.team_path(&old_team).into_os_string();
    blocked.push(".pre-v3");
    let blocked = std::path::PathBuf::from(blocked);
    std::fs::create_dir(&blocked).unwrap();
    revoke(&c, &owner);
    let key = DeviceKey::generate().unwrap();
    let request = body(&c, &owner.account, &key);
    let (status, answer) = c.call("POST", "/v1/account/recover", None, Some(&request));
    assert_eq!(status, 503, "{answer}");
    let ids = c.rows("SELECT recover_device FROM account WHERE recover_device IS NOT NULL");
    assert_eq!(ids.len(), 1);
    assert_eq!(
        c.rows("SELECT team_id FROM account_recovery_cleanup"),
        vec![old_store]
    );
    let stripe = c.stripe;
    let (config, dir) = c.relay.stop_keep();
    let c = Connect::around(relay::start_existing(config, dir, None, ""), stripe);
    let mut recovered = Dev {
        key,
        account: owner.account,
        id: ids[0].clone(),
        token: String::new(),
    };
    recovered.token = c.sign_in(&recovered);
    let (new_store, _) = c.store(&recovered, NEW_VAULT);
    assert!(c.relay.hub().directory.team(&old_team).unwrap().is_none());
    std::fs::remove_dir(&blocked).unwrap();
    let answer = c.ok("POST", "/v1/account/recover", None, Some(&request));
    assert_eq!(answer["device_id"], recovered.id);
    assert_eq!(answer["deleted_stores"], 1);
    assert!(
        c.rows("SELECT team_id FROM account_recovery_cleanup")
            .is_empty()
    );
    assert!(
        c.relay
            .hub()
            .directory
            .team(&TeamId::parse(&new_store).unwrap())
            .unwrap()
            .is_some()
    );
    assert_eq!(
        answer,
        c.ok("POST", "/v1/account/recover", None, Some(&request))
    );
}
