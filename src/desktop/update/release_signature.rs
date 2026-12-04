//! Version 1 release signatures. This module is also compiled by the offline tool.
//! No public key from a downloaded manifest can become a trust root.
use aws_lc_rs::signature::{ML_DSA_65, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const MAX_BYTES: usize = 16 * 1024;
const DOMAIN: &[u8] = b"Apassy release manifest\0ML-DSA-65\0v1\0";
pub const UNPROVISIONED: &str = "This build has no provisioned post-quantum release trust root. Automatic updates are disabled; obtain a trusted provisioned build from the release operator.";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Root {
    pub key_id: String,
    pub channel: String,
    /// FIPS 204 raw ML-DSA-65 public key; lowercase hex, exactly 1952 bytes.
    pub public_key: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Proof {
    schema: u32,
    algorithm: String,
    key_id: String,
    channel: String,
    platform: String,
    signature: String,
}

pub fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8] = b"0123456789abcdef";
    bytes
        .iter()
        .flat_map(|b| {
            [
                HEX[(b >> 4) as usize] as char,
                HEX[(b & 15) as usize] as char,
            ]
        })
        .collect()
}

pub fn unhex(text: &str, len: usize) -> Result<Vec<u8>, String> {
    if text.len() != len * 2
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("The release key or signature has a noncanonical encoding.".into());
    }
    text.as_bytes()
        .chunks_exact(2)
        .map(|p| {
            let digit = |b: u8| if b <= b'9' { b - b'0' } else { b - b'a' + 10 };
            Ok((digit(p[0]) << 4) | digit(p[1]))
        })
        .collect()
}

/// Canonical JSON v1: UTF-8, no whitespace/newline, sorted object keys, serde_json
/// string escaping, integers only (no floats). Equality with these bytes rejects
/// duplicate keys, alternate escapes, key order and number representation.
pub fn canonical(value: &Value) -> Result<Vec<u8>, String> {
    fn ordered(value: &Value) -> Result<Value, String> {
        Ok(match value {
            Value::Object(object) => {
                let mut keys: Vec<_> = object.keys().collect();
                keys.sort();
                let mut map = serde_json::Map::new();
                for key in keys {
                    map.insert(key.clone(), ordered(&object[key])?);
                }
                Value::Object(map)
            }
            Value::Array(values) => {
                Value::Array(values.iter().map(ordered).collect::<Result<_, _>>()?)
            }
            Value::Number(number) if !number.is_i64() && !number.is_u64() => {
                return Err("Release JSON must contain integer numbers only.".into());
            }
            other => other.clone(),
        })
    }
    serde_json::to_vec(&ordered(value)?).map_err(|_| "Cannot encode release JSON.".into())
}

pub fn roots(json: &str) -> Result<Vec<Root>, String> {
    let roots: Vec<Root> =
        serde_json::from_str(json).map_err(|_| "Invalid provisioned release roots.")?;
    if roots.is_empty() || roots.len() > 4 {
        return Err(UNPROVISIONED.into());
    }
    for (index, root) in roots.iter().enumerate() {
        if root.key_id.is_empty()
            || root.key_id.len() > 64
            || !root
                .key_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || !matches!(root.channel.as_str(), "production" | "private-staging")
            || roots[..index]
                .iter()
                .any(|r| r.key_id == root.key_id || r.channel != root.channel)
        {
            return Err("Invalid or duplicated release root identity.".into());
        }
        unhex(&root.public_key, 1952)?;
    }
    Ok(roots)
}

pub fn provisioned_roots() -> Result<Vec<Root>, String> {
    #[cfg(test)]
    {
        return Ok(test_support::roots());
    }
    #[cfg(not(test))]
    roots(option_env!("APASSY_RELEASE_ROOTS_JSON").ok_or(UNPROVISIONED)?)
}

fn message(value: &Value) -> Result<Vec<u8>, String> {
    let mut unsigned = value.clone();
    unsigned
        .get_mut("release_proof")
        .and_then(Value::as_object_mut)
        .ok_or("Missing post-quantum release proof.")?
        .remove("signature");
    let mut bytes = DOMAIN.to_vec();
    bytes.extend(canonical(&unsigned)?);
    Ok(bytes)
}

pub fn verify(bytes: &[u8], trusted: &[Root]) -> Result<(), String> {
    if bytes.len() > MAX_BYTES {
        return Err("Release manifest too large.".into());
    }
    let value: Value = serde_json::from_slice(bytes).map_err(|_| "Malformed release manifest.")?;
    if canonical(&value)? != bytes {
        return Err("Release manifest is not canonically encoded.".into());
    }
    let proof: Proof = serde_json::from_value(
        value
            .get("release_proof")
            .cloned()
            .ok_or("Missing post-quantum release signature.")?,
    )
    .map_err(|_| "Malformed post-quantum release proof.")?;
    if proof.schema != 1 || proof.algorithm != "ML-DSA-65" || proof.platform != "macos-arm64" {
        return Err("Unsupported release signature schema, algorithm or platform.".into());
    }
    let root = trusted
        .iter()
        .find(|r| r.key_id == proof.key_id && r.channel == proof.channel)
        .ok_or("The release signer or channel is not trusted by this build.")?;
    let key = unhex(&root.public_key, 1952)?;
    let signature = unhex(&proof.signature, 3309)?;
    UnparsedPublicKey::new(&ML_DSA_65, key)
        .verify(&message(&value)?, &signature)
        .map_err(|_| "The post-quantum release signature is invalid.".into())
}

/// Only used by the offline signer and synthetic tests; the app never calls this.
#[allow(dead_code)]
pub fn sign(
    bytes: &[u8],
    key: &aws_lc_rs::signature::PqdsaKeyPair,
    root: &Root,
) -> Result<Vec<u8>, String> {
    use aws_lc_rs::signature::KeyPair;
    if hex(key.public_key().as_ref()) != root.public_key {
        return Err("The private key does not match the provisioned public root.".into());
    }
    let mut value: Value =
        serde_json::from_slice(bytes).map_err(|_| "Malformed release manifest.")?;
    let object = value
        .as_object_mut()
        .ok_or("Release manifest must be an object.")?;
    if object.contains_key("release_proof") {
        return Err("Input is already signed; use the original unsigned manifest.".into());
    }
    let proof = Proof {
        schema: 1,
        algorithm: "ML-DSA-65".into(),
        key_id: root.key_id.clone(),
        channel: root.channel.clone(),
        platform: "macos-arm64".into(),
        signature: String::new(),
    };
    object.insert(
        "release_proof".into(),
        serde_json::to_value(proof).map_err(|_| "Cannot encode proof.")?,
    );
    let mut signature = vec![0; 3309];
    let len = key
        .sign(&message(&value)?, &mut signature)
        .map_err(|_| "ML-DSA signing failed.")?;
    if len != signature.len() {
        return Err("Wrong ML-DSA signature length.".into());
    }
    value["release_proof"]["signature"] = Value::String(hex(&signature));
    let result = canonical(&value)?;
    verify(&result, std::slice::from_ref(root))?;
    Ok(result)
}

#[cfg(test)]
pub mod test_support {
    use super::*;
    use aws_lc_rs::signature::{KeyPair, ML_DSA_65_SIGNING, PqdsaKeyPair};
    static KEY: std::sync::OnceLock<PqdsaKeyPair> = std::sync::OnceLock::new();
    pub fn key() -> &'static PqdsaKeyPair {
        KEY.get_or_init(|| PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).expect("synthetic key"))
    }
    pub fn roots() -> Vec<Root> {
        vec![Root {
            key_id: "ephemeral-test-only".into(),
            channel: "private-staging".into(),
            public_key: hex(key().public_key().as_ref()),
        }]
    }
    pub fn signed(bytes: &[u8]) -> Vec<u8> {
        sign(bytes, key(), &roots()[0]).expect("synthetic signature")
    }

    #[test]
    fn roundtrip_and_fail_closed() {
        let signed = signed(br#"{"arch":"arm64","commit":"abc","sha256":"123","version":"1.0.0"}"#);
        assert!(verify(&signed, &roots()).is_ok());
        let mut value: Value = serde_json::from_slice(&signed).unwrap();
        for field in ["version", "commit", "sha256", "arch"] {
            let mut forged = value.clone();
            forged[field] = Value::String("changed".into());
            assert!(verify(&canonical(&forged).unwrap(), &roots()).is_err());
        }
        assert!(verify(&signed, &[]).is_err());
        assert!(verify(&serde_json::to_vec_pretty(&value).unwrap(), &roots()).is_err());
        value["release_proof"]["channel"] = "production".into();
        assert!(verify(&canonical(&value).unwrap(), &roots()).is_err());
        value["release_proof"]["algorithm"] = "Ed25519".into();
        assert!(verify(&canonical(&value).unwrap(), &roots()).is_err());
        assert!(verify(br#"{"version":"1.0.0"}"#, &roots()).is_err());
        let duplicate = format!(
            "{{\"version\":\"2.0.0\",{}",
            &String::from_utf8(signed).unwrap()[1..]
        );
        assert!(verify(duplicate.as_bytes(), &roots()).is_err());
    }
}
