//! Synthetic real HTTP boundary: generic membership is not a sync capability;
//! owner-pinned PQ records control creation, pairing, writes, and revocation.
#[path = "common/relay.rs"]
mod relay;
use apassy::sync::standalone_authority::{
    self as pq, Action, Authority, Record, RootPin, Scope, SigningKey, Writer,
};
use apassy::sync::{HeadFields, SignedHead, sha256_hex};
use apassy_relay::server::{operator::Command, standalone_authority};
use apassy_relay::{
    device::{self, DeviceKey},
    hostkeys::encode_b64,
    ids::TeamId,
};
use serde_json::{Value, json};
use sha2::Digest;

fn install(server: &relay::TestRelay, team: &TeamId, records: &[pq::SignedRecord]) -> Value {
    server.ok(
        "POST",
        "/v1/standalone/authority",
        "",
        Some(&json!({"team_id":team,"records":records})),
    )
}
fn login(
    server: &relay::TestRelay,
    team: &TeamId,
    key: &DeviceKey,
    pq_key: &SigningKey,
    authority: &Authority,
) -> String {
    let challenge = server.ok(
        "POST",
        "/v1/auth/challenge",
        "",
        Some(&json!({"team_id":team,"public_key":key.public_key_b64(),"standalone_sync":true})),
    );
    assert_eq!(challenge["authority_head"], authority.head_hash());
    let remote: standalone_authority::Envelope =
        serde_json::from_value(challenge["standalone_authority"].clone()).unwrap();
    assert_eq!(&remote.pin, authority.pin());
    assert_eq!(remote.records, authority.records());
    let nonce = challenge["nonce"].as_str().unwrap();
    let id = challenge["device_id"].as_u64().unwrap();
    let signature = key
        .sign(&device::sign_in_message(
            &server.config.public_url,
            team,
            &key.public_key_b64(),
            nonce,
        ))
        .unwrap();
    let proof = pq_key
        .sign_login(&authority.pin().scope, id, nonce, authority.head_hash())
        .unwrap();
    let granted=server.ok("POST","/v1/auth/token","",Some(&json!({"team_id":team,"public_key":key.public_key_b64(),"nonce":nonce,"signature":encode_b64(&signature),"standalone_sync":true,"standalone_authority_head":authority.head_hash(),"standalone_signature":proof})));
    granted["token"].as_str().unwrap().to_string()
}
fn push(server: &relay::TestRelay, token: &str, head: &SignedHead, bytes: &[u8]) -> u16 {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .max_redirects(0)
        .build()
        .into();
    let request = ureq::http::Request::builder()
        .method("PUT")
        .uri(format!("{}/v1/sync/snapshot", server.url))
        .header("X-Apassy-Edge", &server.edge_secret)
        .header("Authorization", format!("Bearer {token}"))
        .header("If-Match", format!("\"{}\"", head.fields.version - 1))
        .header("Content-Length", bytes.len().to_string())
        .header("X-Apassy-Sync-Head", head.head_b64u())
        .header("X-Apassy-Sync-Signature", head.signature_b64u())
        .body(bytes.to_vec())
        .unwrap();
    agent.run(request).unwrap().status().as_u16()
}
fn fields(team: &TeamId, id: u64, body: &[u8]) -> HeadFields {
    HeadFields {
        vault_id: "0f3c2a10-5b7e-4d9a-8c21-6f0e4b1d9a77".into(),
        version: 1,
        snapshot_sha256: sha256_hex(body),
        size: body.len() as u64,
        previous: pq::ZERO_HASH.into(),
        team_id: team.as_str().into(),
        device_id: id,
        time: apassy_relay::now_unix(),
    }
}

#[test]
fn fresh_create_pair_push_and_revoke_require_root_and_current_co_key() {
    let server = relay::start(Default::default());
    let root = SigningKey::generate().unwrap();
    let key = DeviceKey::generate().unwrap();
    let writer = SigningKey::generate().unwrap();
    let code = server.operator(Command::TeamCode { hours: 1 }).unwrap();
    let proposal = json!({"origin":server.config.public_url,"epoch":1,"root_sha256":pq::root_fingerprint(&root.public_key()).unwrap(),"root_public_key":root.public_key()});
    let request = json!({"code":code["code"],"team":"PQ team","owner":"owner","device_name":"owner device","public_key":key.public_key_b64(),"standalone_sync":true,"standalone_root":proposal});
    let made = server.ok("POST", "/v1/teams", "", Some(&request));
    let team: TeamId = serde_json::from_value(made["team_id"].clone()).unwrap();
    let id = made["device_id"].as_u64().unwrap();
    assert_eq!(
        server.ok("POST", "/v1/teams", "", Some(&request)),
        made,
        "exact lost response retry"
    );
    let pin = RootPin::new(
        Scope::new(&server.config.public_url, team.as_str()).unwrap(),
        1,
        &pq::root_fingerprint(&root.public_key()).unwrap(),
    )
    .unwrap();
    let bootstrap = root
        .sign_record(
            Record::bootstrap(
                &pin,
                Writer {
                    device_id: id,
                    identity: key.public_key_b64(),
                    public_key: writer.public_key(),
                },
                None,
            )
            .unwrap(),
        )
        .unwrap();
    let mut authority =
        Authority::bootstrap(pin.clone(), &root.public_key(), &[bootstrap.clone()]).unwrap();
    // Pending root never allows a sync login; generic membership remains usable.
    assert_ne!(server.call("POST","/v1/auth/challenge",None,Some(&json!({"team_id":team,"public_key":key.public_key_b64(),"standalone_sync":true}))).0,200);
    let generic = server.sign_in(&team, &key);
    assert_eq!(
        server.call("GET", "/v1/sync/head", Some(&generic), None).0,
        401
    );
    install(&server, &team, &[bootstrap.clone()]);
    assert_eq!(
        server.call("GET", "/v1/me", Some(&generic), None).0,
        401,
        "actual activation ends old tokens"
    );
    let token = login(&server, &team, &key, &writer, &authority);
    install(&server, &team, &[bootstrap.clone()]);
    assert_eq!(
        server.call("GET", "/v1/sync/head", Some(&token), None).0,
        200,
        "exact retry preserves live token"
    );
    let body = b"synthetic sealed snapshot";
    let first = writer.sign_head(fields(&team, id, body)).unwrap();
    // A P-256 head cannot use even a PQ-authenticated token.
    let legacy_key =
        apassy::sync::DeviceKey::from_pkcs8(zeroize::Zeroizing::new(key.pkcs8().to_vec())).unwrap();
    let legacy = SignedHead::sign(fields(&team, id, body), &legacy_key).unwrap();
    assert_ne!(push(&server, &token, &legacy, body), 200);
    assert_eq!(push(&server, &token, &first, body), 200);
    assert_eq!(
        push(&server, &token, &first, body),
        412,
        "snapshot replay is not a new append"
    );
    let peer = DeviceKey::generate().unwrap();
    let peer_pq = SigningKey::generate().unwrap();
    let invite = server.ok(
        "POST",
        "/v1/invites",
        &token,
        Some(&json!({"role":"member"})),
    );
    let joined=server.ok("POST","/v1/join","",Some(&json!({"code":invite["secret"],"name":"peer","device_name":"peer device","public_key":peer.public_key_b64()})));
    let confirmed = server.ok(
        "POST",
        &format!("/v1/joins/{}/confirm", joined["id"]),
        &token,
        Some(&json!({"safety":joined["safety"]})),
    );
    let peer_id = confirmed["device_id"].as_u64().unwrap();
    let add = root
        .sign_record(
            authority
                .next_record(Action::Add {
                    writer: Writer {
                        device_id: peer_id,
                        identity: peer.public_key_b64(),
                        public_key: peer_pq.public_key(),
                    },
                })
                .unwrap(),
        )
        .unwrap();
    install(&server, &team, &[add.clone()]);
    authority.apply(&[add]).unwrap();
    let peer_token = login(&server, &team, &peer, &peer_pq, &authority);
    let mut second_fields = first.fields.clone();
    second_fields.version = 2;
    second_fields.previous = first.hash();
    second_fields.device_id = peer_id;
    let second = peer_pq.sign_head(second_fields).unwrap();
    assert_eq!(push(&server, &peer_token, &second, body), 200);
    let owner_token = login(&server, &team, &key, &writer, &authority);
    assert_ne!(
        server
            .call(
                "DELETE",
                &format!("/v1/devices/{peer_id}"),
                Some(&owner_token),
                None
            )
            .0,
        200,
        "generic mutation cannot remove registry writer"
    );
    let revoke = root
        .sign_record(
            authority
                .next_record(Action::Revoke { device_id: peer_id })
                .unwrap(),
        )
        .unwrap();
    install(&server, &team, &[revoke.clone()]);
    authority.apply(&[revoke]).unwrap();
    assert_eq!(
        server
            .call("GET", "/v1/sync/head", Some(&peer_token), None)
            .0,
        401
    );
    assert_ne!(server.call("POST","/v1/auth/challenge",None,Some(&json!({"team_id":team,"public_key":peer.public_key_b64(),"standalone_sync":true}))).0,200);
    let owner_token = login(&server, &team, &key, &writer, &authority);
    server.ok(
        "DELETE",
        &format!("/v1/devices/{peer_id}"),
        &owner_token,
        None,
    );
    let (deleted_status, _) = server.call_with_headers(
        "DELETE",
        "/v1/sync",
        Some(&owner_token),
        &[("If-Match", "\"2\"")],
        None,
    );
    assert_eq!(deleted_status, 200);
    let retained = server.ok("GET", "/v1/sync/head", &owner_token, None);
    assert_eq!(retained["version"], 2);
    assert_eq!(retained["snapshot_deleted"], true);
    assert_eq!(push(&server, &owner_token, &first, body), 412);
    assert_eq!(push(&server, &owner_token, &legacy, body), 412);
    let mut resumed_fields = fields(&team, id, body);
    resumed_fields.version = 3;
    resumed_fields.previous = second.hash();
    let resumed = writer.sign_head(resumed_fields).unwrap();
    assert_eq!(push(&server, &owner_token, &resumed, body), 200);
    assert!(
        server
            .ok("GET", "/v1/sync/head", &owner_token, None)
            .get("snapshot_deleted")
            .is_none()
    );
    let other = SigningKey::generate().unwrap();
    let mut replaced = pin;
    replaced.root_sha256 = pq::root_fingerprint(&other.public_key()).unwrap();
    assert!(
        standalone_authority::provision_root(
            &server.hub().team(&team).unwrap(),
            &replaced,
            &other.public_key()
        )
        .is_err()
    );
}

#[test]
fn protected_legacy_activation_is_atomic_and_anchors_exact_persisted_history() {
    let server = relay::start(Default::default());
    let key = DeviceKey::generate().unwrap();
    let enrolled = server.ok(
        "POST",
        "/v1/devices/enroll",
        &server.owner_token,
        Some(&json!({"name":"legacy owner","public_key":key.public_key_b64()})),
    );
    let id = enrolled["id"].as_u64().unwrap();
    let core = server.hub().team(&server.team_id).unwrap();
    let old_key =
        apassy::sync::DeviceKey::from_pkcs8(zeroize::Zeroizing::new(key.pkcs8().to_vec())).unwrap();
    let body = b"synthetic existing ciphertext";
    let old = SignedHead::sign(fields(&server.team_id, id, body), &old_key).unwrap();
    // Exact pre-upgrade signed row: migration must neither rewrite it nor accept a
    // different owner checkpoint. This is a persisted-state test, not a legacy push.
    core.store.tx(|conn| {
        conn.execute("INSERT INTO sync_head(version,vault_id,snapshot_sha256,size,previous_sha256,head_sha256,device_id,head_time,head,signature,pushed_at) VALUES(1,?1,?2,?3,?4,?5,?6,?7,?8,?9,?7)", rusqlite::params![old.fields.vault_id,sha2::Sha256::digest(body).as_slice(),body.len() as i64,[0u8;32].as_slice(),sha2::Sha256::digest(old.text.as_bytes()).as_slice(),id as i64,apassy_relay::now_unix() as i64,old.text,old.signature]).map_err(apassy_relay::server::store::db)?;
        Ok(())
    }).unwrap();
    let root = SigningKey::generate().unwrap();
    let writer = SigningKey::generate().unwrap();
    let pin = RootPin::new(
        Scope::new(&server.config.public_url, server.team_id.as_str()).unwrap(),
        1,
        &pq::root_fingerprint(&root.public_key()).unwrap(),
    )
    .unwrap();
    let binding = Writer {
        device_id: id,
        identity: key.public_key_b64(),
        public_key: writer.public_key(),
    };
    let omitted = root
        .sign_record(Record::bootstrap(&pin, binding.clone(), None).unwrap())
        .unwrap();
    assert!(
        standalone_authority::provision_and_install(
            &core,
            &pin,
            &root.public_key(),
            &[omitted],
            apassy_relay::now_unix()
        )
        .is_err()
    );
    assert!(
        core.store
            .with(standalone_authority::load)
            .unwrap()
            .is_none(),
        "failed activation must roll back immutable pin too"
    );
    let checkpoint = pq::Checkpoint {
        vault_id: old.fields.vault_id.clone(),
        version: 1,
        head_sha256: old.hash(),
    };
    let accepted = root
        .sign_record(Record::bootstrap(&pin, binding, Some(checkpoint)).unwrap())
        .unwrap();
    standalone_authority::provision_and_install(
        &core,
        &pin,
        &root.public_key(),
        &[accepted.clone()],
        apassy_relay::now_unix(),
    )
    .unwrap();
    let stored: (String, Vec<u8>) = core
        .store
        .with(|conn| {
            conn.query_row(
                "SELECT head,signature FROM sync_head WHERE version=1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(apassy_relay::server::store::db)
        })
        .unwrap();
    assert_eq!(stored, (old.text, old.signature));
    let before = standalone_authority::get(&core).unwrap();
    let mut cross = accepted;
    cross.record.scope.team_id = "t_7k2m5q4x3c".into();
    assert!(standalone_authority::install(&core, &[cross], apassy_relay::now_unix()).is_err());
    assert_eq!(standalone_authority::get(&core).unwrap(), before);
}
