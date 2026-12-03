//! Opt-in standalone sync fixture. Generic relay/host tests never import this module.
//! Every root and writer is synthetic, stored only in an owned temporary directory;
//! enrollment uses the production operator boundary and subsequent signed HTTP records.
#![allow(dead_code)]

use super::relay::TestRelay;
use apassy::connect::{DeviceKeyStore, FileKeyStore};
use apassy::sync::standalone_authority::{
    self as pq, Action, Authority, Record, RootPin, Scope, SigningKey, Writer,
};
use apassy_relay::{
    device::{self, DeviceKey},
    hostkeys::encode_b64,
    ids::TeamId,
};
use serde_json::json;
use std::sync::Arc;

pub struct TeamAuthority {
    pub authority: Authority,
    dir: tempfile::TempDir,
    root: FileKeyStore,
}

impl TeamAuthority {
    /// Explicit local operator provisioning, never learned from a remote presenter.
    pub fn provision(
        server: &TestRelay,
        team: &TeamId,
        id: u64,
        key: &DeviceKey,
    ) -> (Self, Arc<SigningKey>) {
        let dir = tempfile::tempdir().unwrap();
        let root_store = FileKeyStore::new(dir.path().join("root.key"));
        let root = SigningKey::generate().unwrap();
        root_store.store(&root.pkcs8().unwrap()).unwrap();
        let root = SigningKey::from_pkcs8(&root_store.read().unwrap().unwrap()).unwrap();
        let writer = protected_writer(dir.path(), id);
        let pin = RootPin::new(
            Scope::new(&server.config.public_url, team.as_str()).unwrap(),
            1,
            &pq::root_fingerprint(&root.public_key()).unwrap(),
        )
        .unwrap();
        let signed = root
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
        let core = server.hub().team(team).unwrap();
        apassy_relay::server::standalone_authority::provision_and_install(
            &core,
            &pin,
            &root.public_key(),
            &[signed.clone()],
            apassy_relay::now_unix(),
        )
        .unwrap();
        let authority = Authority::bootstrap(pin, &root.public_key(), &[signed]).unwrap();
        (
            Self {
                authority,
                dir,
                root: root_store,
            },
            writer,
        )
    }

    pub fn add(&mut self, server: &TestRelay, id: u64, key: &DeviceKey) -> Arc<SigningKey> {
        let writer = protected_writer(self.dir.path(), id);
        self.apply(
            server,
            Action::Add {
                writer: Writer {
                    device_id: id,
                    identity: key.public_key_b64(),
                    public_key: writer.public_key(),
                },
            },
        );
        writer
    }

    pub fn revoke(&mut self, server: &TestRelay, id: u64) {
        self.apply(server, Action::Revoke { device_id: id });
    }

    fn apply(&mut self, server: &TestRelay, action: Action) {
        let root = SigningKey::from_pkcs8(&self.root.read().unwrap().unwrap()).unwrap();
        let record = root
            .sign_record(self.authority.next_record(action).unwrap())
            .unwrap();
        server.ok(
            "POST",
            "/v1/standalone/authority",
            "",
            Some(&json!({"team_id":self.authority.pin().scope.team_id,"records":[record.clone()]})),
        );
        self.authority.apply(&[record]).unwrap();
    }

    pub fn login(&self, server: &TestRelay, key: &DeviceKey, writer: &SigningKey) -> String {
        let team = TeamId::parse(&self.authority.pin().scope.team_id).unwrap();
        let challenge = server.ok(
            "POST",
            "/v1/auth/challenge",
            "",
            Some(&json!({"team_id":team,"public_key":key.public_key_b64(),"standalone_sync":true})),
        );
        assert_eq!(challenge["authority_head"], self.authority.head_hash());
        let remote: apassy_relay::server::standalone_authority::Envelope =
            serde_json::from_value(challenge["standalone_authority"].clone()).unwrap();
        let verified = Authority::bootstrap(
            self.authority.pin().clone(),
            &remote.root_public_key,
            &remote.records,
        )
        .unwrap();
        assert_eq!(remote.pin, *self.authority.pin());
        assert_eq!(verified.head_hash(), self.authority.head_hash());
        let nonce = challenge["nonce"].as_str().unwrap();
        let id = challenge["device_id"].as_u64().unwrap();
        assert!(verified.authorizes_writer(id, &key.public_key(), &writer.public_key()));
        let classical = key
            .sign(&device::sign_in_message(
                &server.config.public_url,
                &team,
                &key.public_key_b64(),
                nonce,
            ))
            .unwrap();
        let proof = writer
            .sign_login(&verified.pin().scope, id, nonce, verified.head_hash())
            .unwrap();
        server.ok("POST", "/v1/auth/token", "", Some(&json!({"team_id":team,"public_key":key.public_key_b64(),"nonce":nonce,"signature":encode_b64(&classical),"standalone_sync":true,"standalone_authority_head":verified.head_hash(),"standalone_signature":proof})))["token"].as_str().unwrap().into()
    }
}

fn protected_writer(dir: &std::path::Path, id: u64) -> Arc<SigningKey> {
    let store = FileKeyStore::new(dir.join(format!("writer-{id}.key")));
    assert!(store.read().unwrap().is_none());
    let writer = SigningKey::generate().unwrap();
    store.store(&writer.pkcs8().unwrap()).unwrap();
    let bytes = store.read().unwrap().unwrap();
    let loaded = SigningKey::from_pkcs8(&bytes).unwrap();
    assert_eq!(loaded.public_key(), writer.public_key());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(dir.join(format!("writer-{id}.key")))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    Arc::new(loaded)
}
