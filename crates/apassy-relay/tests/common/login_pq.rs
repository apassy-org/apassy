//! Synthetic Connect login identities for protocol integration fixtures only.
#![allow(dead_code)]

use apassy::connect::device_key::{
    LOGIN_PQ_SIGNATURE_BYTES, login_pq_create_message, login_pq_message,
};
use apassy_relay::device::{self, DeviceKey};
use apassy_relay::hostkeys::encode_b64;
use aws_lc_rs::signature::{KeyPair, ML_DSA_65_SIGNING, PqdsaKeyPair};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

// Deliberately public deterministic test material. Never use this derivation outside
// fixtures: a production signing secret must not be derived from a public identity.
fn key(legacy: &DeviceKey) -> PqdsaKeyPair {
    key_for_identity(&legacy.public_key_b64())
}

fn key_for_identity(identity: &str) -> PqdsaKeyPair {
    let mut hash = Sha256::new();
    hash.update(b"apassy integration fixtures ONLY login-pq seed v1\0");
    hash.update(identity.as_bytes());
    PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &hash.finalize()).unwrap()
}

pub fn public(legacy: &DeviceKey) -> String {
    public_for_identity(&legacy.public_key_b64())
}

pub fn public_for_identity(identity: &str) -> String {
    encode_b64(key_for_identity(identity).public_key().as_ref())
}

pub fn sign(legacy: &DeviceKey, message: &[u8]) -> String {
    let mut signature = vec![0; LOGIN_PQ_SIGNATURE_BYTES];
    assert_eq!(
        key(legacy).sign(message, &mut signature).unwrap(),
        signature.len()
    );
    encode_b64(&signature)
}

/// Bind all creation fields with both proofs; leave the P-256 root unchanged.
pub fn sign_creation(origin: &str, legacy: &DeviceKey, body: &mut Value) {
    let public = public(legacy);
    let name = body["name"].as_str().unwrap();
    let device_name = body["device_name"].as_str().unwrap();
    let message = login_pq_create_message(
        origin,
        body["account_id"].as_str().unwrap(),
        device::canonical_name(name).unwrap_or(name),
        device::canonical_name(device_name).unwrap_or(device_name),
        body["platform"].as_str().unwrap(),
        body["public_key"].as_str().unwrap(),
        body["recovery_key"].as_str().unwrap(),
        body["statement"].as_str().unwrap(),
        &public,
    );
    body["signature"] = json!(encode_b64(&legacy.sign(&message).unwrap()));
    body["login_pq_public_key"] = json!(public);
    body["login_pq_signature"] = json!(sign(legacy, &message));
}

/// A replacement root authenticated by the recovery credential and its fresh PQ key.
pub fn recovery_authority(
    origin: &str,
    account: &str,
    legacy: &DeviceKey,
    name: &str,
    platform: &str,
    next_recovery: &str,
    statement: &str,
) -> apassy::connect::words::RecoveryAuthority {
    use apassy::connect::{list_authority, words};
    let identity = legacy.public_key_b64();
    let public = self::public(legacy);
    let root = device::account_list_message(
        origin,
        account,
        1,
        device::LIST_NONE,
        "root",
        &identity,
        device::LIST_NONE,
        name,
        &identity,
    );
    let mut checkpoint = list_authority::Checkpoint {
        epoch: 1,
        version: 1,
        head: device::account_list_hash(&root),
        by: identity.clone(),
        devices: vec![list_authority::DeviceBinding {
            identity,
            public_key: public.clone(),
        }],
        peers: Vec::new(),
        signature: String::new(),
    };
    checkpoint.signature = sign(
        legacy,
        &list_authority::checkpoint_message(origin, account, &checkpoint),
    );
    let mut authority = words::RecoveryAuthority {
        public_key: public,
        signature: String::new(),
        checkpoint,
    };
    authority.signature = sign(
        legacy,
        &words::recovery_authority_message(
            origin,
            account,
            name,
            platform,
            &legacy.public_key_b64(),
            next_recovery,
            statement,
            &authority,
        ),
    );
    authority
}

/// Use the challenge's durable binding; legacy devices have no PQ login metadata.
pub fn add_token_proof(
    origin: &str,
    account: &str,
    legacy: &DeviceKey,
    challenge: &Value,
    body: &mut Value,
) {
    let Some(binding) = challenge["login_pq"].as_object() else {
        return;
    };
    let public = binding["public_key"].as_str().unwrap();
    assert_eq!(
        public,
        self::public(legacy),
        "fixture must own the bound PQ key"
    );
    let message = login_pq_message(
        false,
        origin,
        account,
        binding["device_id"].as_str().unwrap(),
        &legacy.public_key_b64(),
        public,
        body["nonce"].as_str().unwrap(),
    );
    body["pq_signature"] = json!(sign(legacy, &message));
}
