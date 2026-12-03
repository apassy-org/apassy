//! The entitlement token of Apassy Connect (connect-account-v1 section 10, docs/SPEC.md
//! section 33.9).
//!
//! `<payload b64u>.<signature b64u>`: the payload is the compact UTF-8 JSON of [`Claims`]
//! (fields in the order of the contract), the signature is ML-DSA-65 over
//! `"apassy-connect entitlement v2" 0x00 <payload b64u>` with the Connect signing key
//! (`APASSY_CONNECT_SIGNING_KEY_FILE`). `GET /.well-known/apassy-connect.json` publishes
//! the public keys. A service checks a token with [`Entitlement::verify`] and never calls
//! Connect for a request. The token is not a credential for Connect: no route takes it in
//! `Authorization`.

use aws_lc_rs::signature::{KeyPair, ML_DSA_65_SIGNING, PqdsaKeyPair};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::config::ConnectSigningKey;
use crate::error::{RelayError, RelayResult, codes};
#[cfg(test)]
use crate::hostkeys::decode_b64;
use crate::hostkeys::encode_b64;

/// The domain of the signature.
pub const ENTITLEMENT_DOMAIN: &str = "apassy-connect entitlement v2";
/// The life of a token: 24 hours.
pub const LIFETIME_SECS: u64 = 86_400;
/// A signing key signs only after this relay published it this long (services fetch the
/// well-known document at most this old), unless it is the relay's first key.
pub const PUBLISH_LEAD_SECS: u64 = 3600;
/// How far `iat` may be ahead of the clock of the checking service.
pub const CLOCK_SKEW_SECS: u64 = 300;
/// The features of v2, sorted: every entitled account gets all three.
pub const FEATURES: [&str; 3] = ["brain", "sync", "tunnel"];
/// The claims of a token. Unknown fields are refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Claims {
    pub v: u8,
    pub kid: String,
    pub acc: String,
    /// `personal`, `family`, or `team`.
    pub plan: String,
    pub group: Option<String>,
    /// Sorted, without repeats, from [`FEATURES`].
    pub feats: Vec<String>,
    pub iat: u64,
    pub exp: u64,
}

impl Claims {
    /// The claims of an entitled account at `now`: v 2, every feature, 24 hours.
    pub fn new(kid: &str, account: &str, plan: &str, group: Option<&str>, now: u64) -> Self {
        Self {
            v: 2,
            kid: kid.to_string(),
            acc: account.to_string(),
            plan: plan.to_string(),
            group: group.map(str::to_string),
            feats: FEATURES.iter().map(|feat| (*feat).to_string()).collect(),
            iat: now,
            exp: now.saturating_add(LIFETIME_SECS),
        }
    }
}

/// A published key: its id and its ML-DSA-65 public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishedKey {
    pub kid: String,
    pub public_key: Vec<u8>,
}

/// The signing key of this Connect, with its key id. Debug shows the kid only.
pub struct EntitlementSigner {
    pair: PqdsaKeyPair,
    kid: String,
}

impl std::fmt::Debug for EntitlementSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EntitlementSigner")
            .field("kid", &self.kid)
            .finish()
    }
}

/// The key id of a public key: `ek_` and the first 16 hex characters of its SHA-256. A new
/// key has a new id by itself, so a rotation needs no setting of its own.
pub fn key_id(public_key: &[u8]) -> String {
    let digest = Sha256::digest(public_key);
    let hex: String = digest[..8]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("ek_{hex}")
}

impl EntitlementSigner {
    /// The signer of the key of `APASSY_CONNECT_SIGNING_KEY_FILE`, its kid from
    /// [`key_id`].
    pub fn from_key(key: &ConnectSigningKey) -> RelayResult<Self> {
        let pair = PqdsaKeyPair::from_pkcs8(&ML_DSA_65_SIGNING, key.pkcs8())
            .map_err(|_| RelayError::internal("The Connect signing key is not valid."))?;
        let kid = key_id(pair.public_key().as_ref());
        Ok(Self { pair, kid })
    }

    /// A signer of an ML-DSA-65 seed with the key id `kid` (the test vectors: bytes 32 to 63,
    /// `ek_test_1`).
    pub fn from_seed(seed: &[u8; 32], kid: &str) -> RelayResult<Self> {
        let pair = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, seed)
            .map_err(|_| RelayError::internal("The ML-DSA-65 seed is not valid."))?;
        Ok(Self {
            pair,
            kid: kid.to_string(),
        })
    }

    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// The raw ML-DSA-65 public key (1952 bytes).
    pub fn public_key(&self) -> Vec<u8> {
        self.pair.public_key().as_ref().to_vec()
    }

    /// The key as the well-known document publishes it.
    pub fn published(&self) -> PublishedKey {
        PublishedKey {
            kid: self.kid.clone(),
            public_key: self.public_key(),
        }
    }
}

/// The message that the signature covers.
fn signed_message(payload_b64u: &str) -> Vec<u8> {
    let mut message = Vec::with_capacity(ENTITLEMENT_DOMAIN.len() + 1 + payload_b64u.len());
    message.extend_from_slice(ENTITLEMENT_DOMAIN.as_bytes());
    message.push(0);
    message.extend_from_slice(payload_b64u.as_bytes());
    message
}

/// Why a token was refused; one kind for each check of section 10.
fn refused(why: &str) -> RelayError {
    RelayError::new(
        codes::UNAUTHENTICATED,
        format!("The entitlement token is not valid: {why}"),
    )
}

/// The entitlement token: [`Entitlement::sign`] and [`Entitlement::verify`].
pub struct Entitlement;

impl Entitlement {
    /// The token of `claims` signed with `signer`. `claims.kid` must be the signer's.
    pub fn sign(signer: &EntitlementSigner, claims: &Claims) -> RelayResult<String> {
        if claims.kid != signer.kid || claims.v != 2 {
            return Err(RelayError::internal(
                "The claims need v2 and the signer key id.",
            ));
        }
        let payload = serde_json::to_vec(claims)
            .map_err(|_| RelayError::internal("The claims cannot be written."))?;
        let payload_b64u = encode_b64(&payload);
        let mut signature = vec![0; apassy::connect::entitlement::SIGNATURE_BYTES];
        signer
            .pair
            .sign(&signed_message(&payload_b64u), &mut signature)
            .map_err(|_| RelayError::internal("The entitlement signature failed."))?;
        Ok(format!("{payload_b64u}.{}", encode_b64(signature.as_ref())))
    }

    /// The claims of `token` after every check of section 10 except the feature and the
    /// account, which the service compares itself: two parts of canonical b64u, a known
    /// `kid` of `keys`, the signature, strict claims, `v` 2, `feats` sorted without
    /// repeats from [`FEATURES`], `now < exp`, `iat <= now + 300`, and `exp - iat <=
    /// 86400`. Every refusal is 401 `unauthenticated` with the check in the message.
    pub fn verify(keys: &[PublishedKey], token: &str, now: u64) -> RelayResult<Claims> {
        let keys: Vec<apassy::connect::EntitlementKey> = keys
            .iter()
            .map(|key| apassy::connect::EntitlementKey {
                kid: key.kid.clone(),
                public_key: key.public_key.clone(),
            })
            .collect();
        let claims = apassy::connect::entitlement::verify_signed(token, &keys)
            .map_err(|error| refused(&error.to_string()))?;
        apassy::connect::entitlement::check_time(&claims, now)
            .map_err(|error| refused(&error.to_string()))?;
        let claims = serde_json::from_value(
            serde_json::to_value(claims).map_err(|_| refused("the claims"))?,
        )
        .map_err(|_| refused("the claims"))?;
        Ok(claims)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seed() -> [u8; 32] {
        let mut seed = [0u8; 32];
        for (index, byte) in seed.iter_mut().enumerate() {
            *byte = 32 + index as u8;
        }
        seed
    }

    #[test]
    fn a_token_signs_and_verifies_and_a_changed_claim_fails() {
        let signer = EntitlementSigner::from_seed(&seed(), "ek_test_1").unwrap();
        let claims = Claims::new(
            "ek_test_1",
            "acc_k7m2q4x3ca",
            "personal",
            None,
            1_790_000_000,
        );
        let token = Entitlement::sign(&signer, &claims).unwrap();
        let keys = [signer.published()];
        assert_eq!(
            Entitlement::verify(&keys, &token, 1_790_000_001).unwrap(),
            claims
        );
        assert!(Entitlement::verify(&keys, &token, claims.exp).is_err());
        let (payload, signature) = token.split_once('.').unwrap();
        let changed = encode_b64(
            String::from_utf8(decode_b64(payload, 2048).unwrap())
                .unwrap()
                .replace("personal", "family")
                .as_bytes(),
        );
        assert!(
            Entitlement::verify(&keys, &format!("{changed}.{signature}"), 1_790_000_001).is_err()
        );
        assert_eq!(key_id(&signer.public_key()).len(), 19);
    }
    #[test]
    fn v2_rejects_wrong_issuer_algorithm_downgrade_and_size_abuse() {
        let signer = EntitlementSigner::from_seed(&seed(), "ek_test_1").unwrap();
        let other = EntitlementSigner::from_seed(&[9; 32], "ek_test_1").unwrap();
        let mut claims = Claims::new("ek_test_1", "acc_k7m2q4x3ca", "personal", None, 1000);
        let token = Entitlement::sign(&signer, &claims).unwrap();
        assert!(token.len() > 2048);
        assert!(token.len() < apassy::connect::entitlement::MAX_TOKEN_CHARS);
        assert!(Entitlement::verify(&[other.published()], &token, 1001).is_err());
        let key = apassy::connect::EntitlementKey::from_published(
            signer.kid(),
            "ML-DSA-65",
            &encode_b64(&signer.public_key()),
        )
        .unwrap();
        apassy::connect::entitlement::verify(
            &token,
            &[key],
            apassy::connect::Feature::Sync,
            &claims.acc,
            1001,
        )
        .unwrap();
        claims.v = 1;
        assert!(Entitlement::sign(&signer, &claims).is_err());
        // Even a v1 claim correctly signed by the PQ key is a downgrade.
        let payload = encode_b64(&serde_json::to_vec(&claims).unwrap());
        let mut sig = vec![0; apassy::connect::entitlement::SIGNATURE_BYTES];
        signer
            .pair
            .sign(&signed_message(&payload), &mut sig)
            .unwrap();
        assert!(
            Entitlement::verify(
                &[signer.published()],
                &format!("{payload}.{}", encode_b64(&sig)),
                1001
            )
            .is_err()
        );
        assert!(
            Entitlement::verify(
                &[signer.published()],
                &"a".repeat(apassy::connect::entitlement::MAX_TOKEN_CHARS + 1),
                1001
            )
            .is_err()
        );
        assert!(
            apassy::connect::EntitlementKey::from_published(
                signer.kid(),
                "Ed25519",
                &encode_b64(&signer.public_key())
            )
            .is_none()
        );
    }
    #[test]
    fn v2_shared_consumer_keeps_claim_time_feature_and_account_checks() {
        use apassy::connect::entitlement::{
            self as core, EntitlementError, EntitlementKey, Feature,
        };
        let signer = EntitlementSigner::from_seed(&seed(), "ek_test_1").unwrap();
        let key = EntitlementKey {
            kid: signer.kid().to_owned(),
            public_key: signer.public_key(),
        };
        let claims = Claims::new(signer.kid(), "acc_k7m2q4x3ca", "personal", None, 1000);
        let check = |claims: &Claims, feature, account, now| {
            let token = Entitlement::sign(&signer, claims).unwrap();
            core::verify(&token, std::slice::from_ref(&key), feature, account, now)
        };
        assert_eq!(
            check(&claims, Feature::Sync, &claims.acc, claims.exp),
            Err(EntitlementError::Expired)
        );
        assert_eq!(
            check(&claims, Feature::Sync, &claims.acc, 699),
            Err(EntitlementError::Expired)
        );
        assert_eq!(
            check(&claims, Feature::Sync, "acc_aaaaaaaaaa", 1001),
            Err(EntitlementError::OtherAccount)
        );
        let mut no_feature = claims.clone();
        no_feature.feats = vec!["brain".to_owned()];
        assert_eq!(
            check(&no_feature, Feature::Sync, &claims.acc, 1001),
            Err(EntitlementError::NoFeature)
        );
        for feats in [vec!["sync", "brain"], vec!["brain", "brain"]] {
            let mut invalid = claims.clone();
            invalid.feats = feats.into_iter().map(str::to_owned).collect();
            assert_eq!(
                check(&invalid, Feature::Brain, &claims.acc, 1001),
                Err(EntitlementError::Claims)
            );
        }
        let mut too_long = claims.clone();
        too_long.exp += 1;
        assert_eq!(
            check(&too_long, Feature::Brain, &claims.acc, 1001),
            Err(EntitlementError::Claims)
        );
        let payload = encode_b64(&serde_json::to_vec(&claims).unwrap());
        let old_domain = format!("apassy-connect entitlement v1\0{payload}");
        let mut signature = vec![0; core::SIGNATURE_BYTES];
        signer
            .pair
            .sign(old_domain.as_bytes(), &mut signature)
            .unwrap();
        assert_eq!(
            core::verify_signed(&format!("{payload}.{}", encode_b64(&signature)), &[key]),
            Err(EntitlementError::Signature)
        );
    }
}
