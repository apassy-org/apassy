//! Host-held item keys (docs/SPEC.md, "Host-held item keys").
//!
//! The relay never stores a readable item value. Each item is sealed in the CLI with
//! a key of its own, and the key stays on the owner's host. For one run, the host
//! seals the keys of the items of that run to a one-time X-Wing key of that run,
//! and the relay opens them in memory, decrypts the values, and forgets them when the
//! session ends. Both sides use this module, so there is one copy of the formats.
//!
//! - Item: `sealed = nonce(12) || AES-256-GCM(item_key, nonce, value, aad = "apassy-relay item v1\0" || uid)`.
//! - Release v2: RFC 9180 HPKE Base, X-Wing / HKDF-SHA256 / ChaCha20Poly1305.
//!   `info` and AAD bind the canonical `ReleaseContext` below. Authentication is
//!   supplied by the existing authenticated host channel, not by HPKE Base.
//!
//! Key material lives in `Zeroizing` buffers. A failure is one `CryptoError` that says
//! nothing about which check failed.

use base64::prelude::{BASE64_URL_SAFE_NO_PAD, Engine as _};
use hpke::{Deserializable, Kem as KemTrait, OpModeR, OpModeS, Serializable};
use hpke::{aead::ChaCha20Poly1305, kdf::HkdfSha256, kem::XWing};
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::secret::SecretString;

pub const KEY_BYTES: usize = 32;
pub const NONCE_BYTES: usize = 12;
pub const TAG_BYTES: usize = 16;
/// A uid is 16 random bytes as 32 lowercase hex characters.
pub const UID_HEX_LEN: usize = 32;
/// The longest item value, in bytes.
pub const MAX_VALUE_BYTES: usize = 4096;
/// The shortest and the longest `sealed` of an item: nonce, tag, and 1 to 4096 bytes.
pub const MIN_SEALED_BYTES: usize = NONCE_BYTES + TAG_BYTES + 1;
pub const MAX_SEALED_BYTES: usize = NONCE_BYTES + TAG_BYTES + MAX_VALUE_BYTES;
/// The largest `sealed_keys` of a release, decoded. 16 items need about 2 KiB.
pub const MAX_SEALED_KEYS_BYTES: usize = 16 * 1024;
/// The `sealed` of an item of an embedded node (docs/SPEC.md section 30.6): one byte, no
/// ciphertext. The value stays in the owner's vault and reaches the relay in process at
/// release (`server::host::release_values`). It is shorter than `MIN_SEALED_BYTES`, so
/// `POST /v1/items` never stores it, and a release over HTTP of such an item fails closed
/// with `release_invalid`.
pub const VALUE_ON_HOST: &[u8] = &[0];

/// True when `sealed` is `VALUE_ON_HOST`.
pub fn is_value_on_host(sealed: &[u8]) -> bool {
    sealed == VALUE_ON_HOST
}

const ITEM_AAD: &[u8] = b"apassy-relay item v1\0";
pub const RELEASE_VERSION: u16 = 2;
pub const RELEASE_SUITE: &str = "HPKE-XWing-HKDF-SHA256-ChaCha20Poly1305";
pub const RUN_KEY_BYTES: usize = 1216;
pub const ENCAP_KEY_BYTES: usize = 1120;
const RELEASE_INFO: &[u8] = b"apassy-relay release v2\0";

/// A key of 32 bytes that is erased on drop.
pub type Key32 = Zeroizing<[u8; KEY_BYTES]>;

/// Any crypto or format failure. It never says which check failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CryptoError;

impl std::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a key or a sealed text did not check")
    }
}

impl std::error::Error for CryptoError {}

type Result<T> = std::result::Result<T, CryptoError>;

fn fill(buf: &mut [u8]) -> Result<()> {
    SystemRandom::new().fill(buf).map_err(|_| CryptoError)
}

// ---- Base64 (URL-safe, no padding) ----

pub fn encode_b64(bytes: &[u8]) -> String {
    BASE64_URL_SAFE_NO_PAD.encode(bytes)
}

/// Decodes text of at most `max_bytes` decoded bytes. For text that is not secret
/// (a public key, a nonce, a sealed text). Padding and non-canonical text are refused.
pub fn decode_b64(text: &str, max_bytes: usize) -> Result<Vec<u8>> {
    if text.len() > max_bytes.saturating_mul(4) / 3 + 4 {
        return Err(CryptoError);
    }
    let bytes = BASE64_URL_SAFE_NO_PAD
        .decode(text.as_bytes())
        .map_err(|_| CryptoError)?;
    if bytes.len() > max_bytes {
        return Err(CryptoError);
    }
    Ok(bytes)
}

/// Decodes exactly `N` bytes into an array.
pub fn decode_array<const N: usize>(text: &str) -> Result<[u8; N]> {
    let bytes = decode_b64(text, N)?;
    bytes.try_into().map_err(|_| CryptoError)
}

/// Decodes a 32-byte key without leaving a plain copy behind.
pub fn decode_key(text: &str) -> Result<Key32> {
    let mut buf = Zeroizing::new([0u8; KEY_BYTES + 8]);
    let written = BASE64_URL_SAFE_NO_PAD
        .decode_slice(text.as_bytes(), buf.as_mut())
        .map_err(|_| CryptoError)?;
    if written != KEY_BYTES {
        return Err(CryptoError);
    }
    let mut key = Zeroizing::new([0u8; KEY_BYTES]);
    key.copy_from_slice(&buf[..KEY_BYTES]);
    Ok(key)
}

/// A key as text, in a buffer that is erased on drop.
pub fn encode_key(key: &Key32) -> Zeroizing<String> {
    Zeroizing::new(BASE64_URL_SAFE_NO_PAD.encode(key.as_slice()))
}

// ---- Items ----

/// A new uid: 16 random bytes as 32 lowercase hex characters.
pub fn new_uid() -> Result<String> {
    let mut bytes = [0u8; UID_HEX_LEN / 2];
    fill(&mut bytes)?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

/// True for 32 lowercase hex characters.
pub fn is_uid(text: &str) -> bool {
    text.len() == UID_HEX_LEN
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// A new item key: 32 random bytes.
pub fn new_key() -> Result<Key32> {
    let mut key = Zeroizing::new([0u8; KEY_BYTES]);
    fill(key.as_mut())?;
    Ok(key)
}

/// A copy with room for the tag, so sealing does not move the plaintext to a new
/// allocation that nothing would erase.
fn with_room(plain: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(plain.len() + TAG_BYTES);
    buf.extend_from_slice(plain);
    buf
}

fn aead_key(key: &[u8; KEY_BYTES]) -> Result<LessSafeKey> {
    UnboundKey::new(&AES_256_GCM, key)
        .map(LessSafeKey::new)
        .map_err(|_| CryptoError)
}

fn item_aad(uid: &str) -> Vec<u8> {
    [ITEM_AAD, uid.as_bytes()].concat()
}

/// Seals a value for an item: `nonce || ciphertext || tag`. The value is 1 to 4096 bytes.
pub fn seal_item(key: &Key32, uid: &str, value: &[u8]) -> Result<Vec<u8>> {
    if !is_uid(uid) || value.is_empty() || value.len() > MAX_VALUE_BYTES {
        return Err(CryptoError);
    }
    let mut nonce = [0u8; NONCE_BYTES];
    fill(&mut nonce)?;
    let mut inout = Zeroizing::new(with_room(value));
    aead_key(key)?
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(item_aad(uid)),
            &mut *inout,
        )
        .map_err(|_| CryptoError)?;
    let mut sealed = Vec::with_capacity(NONCE_BYTES + inout.len());
    sealed.extend_from_slice(&nonce);
    sealed.extend_from_slice(&inout);
    Ok(sealed)
}

/// Opens the `sealed` of an item. A wrong key, a wrong uid, or a changed text fails.
pub fn open_item(key: &Key32, uid: &str, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if !is_uid(uid) || sealed.len() < NONCE_BYTES + TAG_BYTES {
        return Err(CryptoError);
    }
    let (nonce, body) = sealed.split_at(NONCE_BYTES);
    let nonce: [u8; NONCE_BYTES] = nonce.try_into().map_err(|_| CryptoError)?;
    open_body(key, nonce, &item_aad(uid), body)
}

fn open_body(
    key: &[u8; KEY_BYTES],
    nonce: [u8; NONCE_BYTES],
    aad: &[u8],
    body: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let mut buf = Zeroizing::new(body.to_vec());
    let plain_len = aead_key(key)?
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(aad),
            &mut buf,
        )
        .map_err(|_| CryptoError)?
        .len();
    buf.truncate(plain_len);
    Ok(buf)
}

/// What the CLI checks before it seals a value (docs/SPEC.md, section 8). The relay
/// cannot check a value any more.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueProblem {
    /// Not 1 to 4096 bytes of printable ASCII without `"` and `\`.
    Shape,
    /// `proxy::mint` cannot make a placeholder for it.
    Placeholder,
}

impl ValueProblem {
    pub fn message(self) -> &'static str {
        match self {
            Self::Shape => {
                "The value is 1 to 4096 bytes of printable ASCII, with no quote (\") and no backslash."
            }
            Self::Placeholder => {
                "This value cannot get a placeholder: it is too short or has too little variety. The relay cannot use an item that has none."
            }
        }
    }
}

/// The value rules: printable ASCII (space to `~`), 1 to 4096 bytes, no `"` and no
/// `\`, so JSON writes the value as it is and a JSON echo of it is found. And
/// `proxy::mint` must make a placeholder for it.
pub fn check_value(value: &str) -> std::result::Result<(), ValueProblem> {
    let shape_ok = !value.is_empty()
        && value.len() <= MAX_VALUE_BYTES
        && value
            .bytes()
            .all(|b| (b' '..=b'~').contains(&b) && b != b'"' && b != b'\\');
    if !shape_ok {
        return Err(ValueProblem::Shape);
    }
    if crate::proxy::mint(&SecretString::new(value.to_owned())).is_none() {
        return Err(ValueProblem::Placeholder);
    }
    Ok(())
}

// ---- Releases ----

/// The complete release scope. Integers are big endian; strings/byte arrays are
/// prefixed by a u32 byte length. UIDs are sorted, unique, and lowercase hex.
/// No JSON ordering, delimiters, locale, or remote metadata affect this encoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseContext {
    pub origin: String,
    pub team_id: String,
    pub run_id: u64,
    pub expires_at: u64,
    pub item_uids: Vec<String>,
}

impl ReleaseContext {
    pub fn binding(&self, recipient: &[u8]) -> Result<Vec<u8>> {
        if recipient.len() != RUN_KEY_BYTES
            || self.origin.is_empty()
            || self.origin.len() > 2048
            || self.team_id.is_empty()
            || self.team_id.len() > 128
            || self.item_uids.is_empty()
            || self.item_uids.len() > 16
            || self.item_uids.iter().any(|uid| !is_uid(uid))
        {
            return Err(CryptoError);
        }
        let mut uids: Vec<&str> = self.item_uids.iter().map(String::as_str).collect();
        uids.sort_unstable();
        if uids.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(CryptoError);
        }
        let mut out = RELEASE_INFO.to_vec();
        out.extend_from_slice(&RELEASE_VERSION.to_be_bytes());
        fn field(out: &mut Vec<u8>, value: &[u8]) {
            out.extend_from_slice(&(value.len() as u32).to_be_bytes());
            out.extend_from_slice(value);
        }
        field(&mut out, RELEASE_SUITE.as_bytes());
        field(&mut out, self.origin.as_bytes());
        field(&mut out, self.team_id.as_bytes());
        out.extend_from_slice(&self.run_id.to_be_bytes());
        out.extend_from_slice(&self.expires_at.to_be_bytes());
        field(&mut out, recipient);
        out.extend_from_slice(&(uids.len() as u32).to_be_bytes());
        for uid in uids {
            field(&mut out, uid.as_bytes());
        }
        Ok(out)
    }
}

/// One-time X-Wing recipient; the dependency zeroizes its secret seed on drop.
/// Consumed even on a failed open. Never serialized or persisted.
pub struct RunKey {
    private: <XWing as KemTrait>::PrivateKey,
    public: Vec<u8>,
}

impl std::fmt::Debug for RunKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RunKey(<redacted>)")
    }
}

impl RunKey {
    pub fn generate() -> Result<Self> {
        // Use the existing fallible OS RNG; HPKE's convenience RNG panics on failure.
        let mut seed = Zeroizing::new([0u8; 32]);
        fill(seed.as_mut())?;
        let (private, public) = XWing::derive_keypair(seed.as_slice());
        Ok(Self {
            private,
            public: public.to_bytes().to_vec(),
        })
    }

    pub fn public(&self) -> Vec<u8> {
        self.public.clone()
    }

    pub fn open_release(
        self,
        context: &ReleaseContext,
        encapped_key: &[u8],
        sealed_keys: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        if !(TAG_BYTES..=MAX_SEALED_KEYS_BYTES).contains(&sealed_keys.len()) {
            return Err(CryptoError);
        }
        let binding = context.binding(&self.public)?;
        let enc =
            <XWing as KemTrait>::EncappedKey::from_bytes(encapped_key).map_err(|_| CryptoError)?;
        let mut body = Zeroizing::new(sealed_keys[..sealed_keys.len() - TAG_BYTES].to_vec());
        let tag = hpke::aead::AeadTag::<ChaCha20Poly1305>::from_bytes(
            &sealed_keys[sealed_keys.len() - TAG_BYTES..],
        )
        .map_err(|_| CryptoError)?;
        hpke::single_shot_open_inout_detached::<ChaCha20Poly1305, HkdfSha256, XWing>(
            &OpModeR::Base,
            &self.private,
            &enc,
            &binding,
            body.as_mut_slice().into(),
            &binding,
            &tag,
        )
        .map_err(|_| CryptoError)?;
        Ok(body)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    pub encapped_key: Vec<u8>,
    pub sealed_keys: Vec<u8>,
}

pub fn seal_release(run_key: &[u8], context: &ReleaseContext, plaintext: &[u8]) -> Result<Release> {
    if plaintext.len() > MAX_SEALED_KEYS_BYTES - TAG_BYTES {
        return Err(CryptoError);
    }
    let binding = context.binding(run_key)?;
    let public = <XWing as KemTrait>::PublicKey::from_bytes(run_key).map_err(|_| CryptoError)?;
    // Keep the copied plaintext under zeroization even if encapsulation/sealing fails.
    let mut body = Zeroizing::new(with_room(plaintext));
    let (enc, tag) = hpke::single_shot_seal_inout_detached::<ChaCha20Poly1305, HkdfSha256, XWing>(
        &OpModeS::Base,
        &public,
        &binding,
        body.as_mut_slice().into(),
        &binding,
    )
    .map_err(|_| CryptoError)?;
    body.extend_from_slice(&tag.to_bytes());
    Ok(Release {
        encapped_key: enc.to_bytes().to_vec(),
        sealed_keys: body.to_vec(),
    })
}

/// The plaintext of a release, read side. The relay checks that `run_id` is the run
/// and that the uids are exactly the uids of its items.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleasePlain {
    pub run_id: u64,
    pub keys: Vec<ReleaseKey>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseKey {
    pub uid: String,
    /// 32 bytes, base64url without padding.
    pub key: SecretString,
}

/// Write side of `ReleasePlain`, for the host.
#[derive(serde::Serialize)]
pub struct ReleasePlainRef<'a> {
    pub run_id: u64,
    pub keys: Vec<ReleaseKeyRef<'a>>,
}

#[derive(serde::Serialize)]
pub struct ReleaseKeyRef<'a> {
    pub uid: &'a str,
    pub key: &'a str,
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALUE: &str = "sk_test_51SyntheticCanaryValue0123456789abcdefABCDEF";

    #[test]
    fn item_round_trip() {
        let key = new_key().unwrap();
        let uid = new_uid().unwrap();
        assert!(is_uid(&uid));
        let sealed = seal_item(&key, &uid, VALUE.as_bytes()).unwrap();
        assert_eq!(sealed.len(), NONCE_BYTES + VALUE.len() + TAG_BYTES);
        assert!(!sealed.windows(VALUE.len()).any(|w| w == VALUE.as_bytes()));
        let opened = open_item(&key, &uid, &sealed).unwrap();
        assert_eq!(opened.as_slice(), VALUE.as_bytes());
        // Two seals of the same value differ: the nonce is random.
        assert_ne!(sealed, seal_item(&key, &uid, VALUE.as_bytes()).unwrap());
    }

    #[test]
    fn item_needs_its_uid_and_its_key() {
        let key = new_key().unwrap();
        let uid = new_uid().unwrap();
        let sealed = seal_item(&key, &uid, VALUE.as_bytes()).unwrap();
        let other_uid = new_uid().unwrap();
        assert_eq!(open_item(&key, &other_uid, &sealed), Err(CryptoError));
        let other_key = new_key().unwrap();
        assert_eq!(open_item(&other_key, &uid, &sealed), Err(CryptoError));
        let mut changed = sealed.clone();
        *changed.last_mut().unwrap() ^= 1;
        assert_eq!(open_item(&key, &uid, &changed), Err(CryptoError));
        let mut changed = sealed.clone();
        changed[0] ^= 1;
        assert_eq!(open_item(&key, &uid, &changed), Err(CryptoError));
        assert_eq!(open_item(&key, &uid, &sealed[..20]), Err(CryptoError));
        assert_eq!(open_item(&key, "not-a-uid", &sealed), Err(CryptoError));
    }

    #[test]
    fn item_value_bounds() {
        let key = new_key().unwrap();
        let uid = new_uid().unwrap();
        assert!(seal_item(&key, &uid, b"").is_err());
        let longest = vec![b'a'; MAX_VALUE_BYTES];
        let sealed = seal_item(&key, &uid, &longest).unwrap();
        assert_eq!(sealed.len(), MAX_SEALED_BYTES);
        assert!(seal_item(&key, &uid, &vec![b'a'; MAX_VALUE_BYTES + 1]).is_err());
        assert_eq!(seal_item(&key, &uid, b"x").unwrap().len(), MIN_SEALED_BYTES);
    }

    #[test]
    fn uid_form() {
        assert!(is_uid(&"0123456789abcdef".repeat(2)));
        assert!(!is_uid(&"0123456789ABCDEF".repeat(2)));
        assert!(!is_uid(&"0123456789abcdef".repeat(2)[1..]));
        assert!(!is_uid(""));
        assert_ne!(new_uid().unwrap(), new_uid().unwrap());
    }

    #[test]
    fn value_rules() {
        assert_eq!(check_value(VALUE), Ok(()));
        for bad in [
            "",
            "has\"quote-0123456789abcdef",
            "back\\slash-0123456789abcdef",
            "tab\there-0123456789abcdef",
            "é-0123456789abcdef",
        ] {
            assert_eq!(check_value(bad), Err(ValueProblem::Shape), "{bad:?}");
        }
        assert_eq!(
            check_value(&"a".repeat(MAX_VALUE_BYTES + 1)),
            Err(ValueProblem::Shape)
        );
        assert_eq!(check_value("ab"), Err(ValueProblem::Placeholder));
    }

    fn context() -> ReleaseContext {
        ReleaseContext {
            origin: "https://relay.example".into(),
            team_id: "t_aaaaaaaaaa".into(),
            run_id: 7,
            expires_at: 1700000000,
            item_uids: vec!["0".repeat(32)],
        }
    }

    #[test]
    fn release_round_trip_and_one_time_keys() {
        let run = RunKey::generate().unwrap();
        assert_eq!(run.public().len(), RUN_KEY_BYTES);
        assert_ne!(run.public(), RunKey::generate().unwrap().public());
        assert_eq!(format!("{run:?}"), "RunKey(<redacted>)");
        let ctx = context();
        let release = seal_release(&run.public(), &ctx, b"synthetic item keys").unwrap();
        assert_eq!(release.encapped_key.len(), ENCAP_KEY_BYTES);
        assert_eq!(
            run.open_release(&ctx, &release.encapped_key, &release.sealed_keys)
                .unwrap()
                .as_slice(),
            b"synthetic item keys"
        );
    }

    #[test]
    fn release_binds_every_scope_field() {
        let changes: [fn(&mut ReleaseContext); 5] = [
            |c| c.run_id += 1,
            |c| c.team_id.push('b'),
            |c| c.origin.push('b'),
            |c| c.expires_at += 1,
            |c| c.item_uids[0] = "1".repeat(32),
        ];
        for change in changes {
            let run = RunKey::generate().unwrap();
            let mut ctx = context();
            let release = seal_release(&run.public(), &ctx, b"keys").unwrap();
            change(&mut ctx);
            assert!(
                run.open_release(&ctx, &release.encapped_key, &release.sealed_keys)
                    .is_err()
            );
        }
    }

    #[test]
    fn release_rejects_tamper_wrong_recipient_and_legacy_keys() {
        let ctx = context();
        for kind in 0..4 {
            let run = RunKey::generate().unwrap();
            let recipient = if kind == 3 {
                RunKey::generate().unwrap().public()
            } else {
                run.public()
            };
            let mut release = seal_release(&recipient, &ctx, b"keys").unwrap();
            match kind {
                0 => release.encapped_key[0] ^= 1,
                1 => release.sealed_keys[0] ^= 1,
                2 => release.encapped_key.truncate(32),
                _ => {}
            }
            assert!(
                run.open_release(&ctx, &release.encapped_key, &release.sealed_keys)
                    .is_err()
            );
        }
        assert!(seal_release(&[0; 32], &ctx, b"keys").is_err());
    }

    #[test]
    fn item_set_is_canonical_and_duplicate_free() {
        let mut ctx = context();
        let key = RunKey::generate().unwrap().public();
        ctx.item_uids.push("1".repeat(32));
        let binding = ctx.binding(&key).unwrap();
        ctx.item_uids.reverse();
        assert_eq!(ctx.binding(&key).unwrap(), binding);
        ctx.item_uids.push("0".repeat(32));
        assert!(ctx.binding(&key).is_err());
    }

    #[test]
    fn production_release_opens_independent_application_wire_fixture() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/fixtures/host-release-v2-wire-reference.json"
        ))
        .unwrap();
        fn hex(text: &str) -> Vec<u8> {
            (0..text.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
                .collect()
        }
        let offer: crate::api::HostRequestView =
            serde_json::from_value(fixture["offer"].clone()).unwrap();
        let request: crate::api::ReleaseRequest =
            serde_json::from_value(fixture["release"].clone()).unwrap();
        assert_eq!(request.version, RELEASE_VERSION);
        assert_eq!(request.suite, RELEASE_SUITE);
        let context = offer.release_context().unwrap();
        let private = <XWing as KemTrait>::PrivateKey::from_bytes(&hex(
            fixture["recipient_private_seed_hex"].as_str().unwrap(),
        ))
        .unwrap();
        let public = XWing::sk_to_pk(&private).to_bytes().to_vec();
        assert_eq!(encode_b64(&public), offer.run_key);
        assert_eq!(
            context.binding(&public).unwrap(),
            hex(fixture["binding_hex"].as_str().unwrap())
        );
        let run = RunKey { private, public };
        let plaintext = run
            .open_release(
                &context,
                &decode_b64(&request.encapped_key, ENCAP_KEY_BYTES).unwrap(),
                &decode_b64(&request.sealed_keys, MAX_SEALED_KEYS_BYTES).unwrap(),
            )
            .unwrap();
        assert_eq!(
            plaintext.as_slice(),
            fixture["plaintext_utf8"].as_str().unwrap().as_bytes()
        );
        let decoded: ReleasePlain = serde_json::from_slice(&plaintext).unwrap();
        assert_eq!(decoded.run_id, context.run_id);
        let mut uids: Vec<_> = decoded.keys.iter().map(|key| key.uid.clone()).collect();
        let mut wanted = context.item_uids;
        uids.sort_unstable();
        wanted.sort_unstable();
        assert_eq!(uids, wanted);
        for entry in decoded.keys {
            assert!(decode_key(entry.key.expose()).is_ok());
        }
    }

    #[test]
    fn xwing_hpke_matches_independent_published_reference() {
        // hpkewg/hpke-pq 6433c8f, also consumed by rust-hpke's upstream KAT.
        // This verifies the primitive profile, not Apassy's authorization channel.
        let vector: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/fixtures/host-release-v2-hpke-reference.json"
        ))
        .unwrap();
        fn hex(value: &serde_json::Value) -> Vec<u8> {
            let text = value.as_str().unwrap();
            assert_eq!(text.len() % 2, 0);
            (0..text.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
                .collect()
        }
        assert_eq!(vector["mode"], 0);
        assert_eq!(vector["kem_id"], 0x647a);
        assert_eq!(vector["kdf_id"], 1);
        assert_eq!(vector["aead_id"], 3);
        let (sk, pk) = XWing::derive_keypair(&hex(&vector["ikmR"]));
        assert_eq!(sk.to_bytes().as_slice(), hex(&vector["skRm"]));
        assert_eq!(pk.to_bytes().as_slice(), hex(&vector["pkRm"]));
        let enc = <XWing as KemTrait>::EncappedKey::from_bytes(&hex(&vector["enc"])).unwrap();
        let mut receiver = hpke::setup_receiver::<ChaCha20Poly1305, HkdfSha256, XWing>(
            &OpModeR::Base,
            &sk,
            &enc,
            &hex(&vector["info"]),
        )
        .unwrap();
        for packet in vector["encryptions"].as_array().unwrap() {
            assert_eq!(
                receiver
                    .open(&hex(&packet["ct"]), &hex(&packet["aad"]))
                    .unwrap(),
                hex(&packet["pt"])
            );
        }
        let first = &vector["encryptions"][0];
        let mut changed = hex(&first["ct"]);
        changed[0] ^= 1;
        assert!(
            hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, XWing>(
                &OpModeR::Base,
                &sk,
                &enc,
                &hex(&vector["info"]),
                &changed,
                &hex(&first["aad"])
            )
            .is_err()
        );
    }

    #[test]
    fn base64_is_url_safe_without_padding_and_canonical() {
        let key = new_key().unwrap();
        let text = encode_key(&key);
        assert_eq!(text.len(), 43);
        assert!(!text.contains(['+', '/', '=']));
        assert_eq!(*decode_key(&text).unwrap(), *key);
        assert!(decode_key(&format!("{}=", text.as_str())).is_err());
        assert!(decode_key(&text[..42]).is_err());
        assert!(decode_key("").is_err());
        assert!(decode_array::<12>(&encode_b64(&[1u8; 12])).is_ok());
        assert!(decode_array::<12>(&encode_b64(&[1u8; 13])).is_err());
        assert!(decode_b64(&"A".repeat(10_000), 100).is_err());
        assert!(decode_b64("+/+/", 10).is_err());
    }
}
