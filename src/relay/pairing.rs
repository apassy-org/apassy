//! A QR capability hands question keys to a confirmed iPhone or Apple Watch (ADR 0039 §6)
//! over existing opaque question routes. The relay never sees the QR secret. No vault
//! snapshot or paid sync is involved.
//!
//! The code that the Mac shows is a device link of node-pairing-v1, built by
//! `PairedLink::format` (or `format_with` for a given Connect route) and read by
//! `PairedLink::parse`, the one builder and the one reader of the Mac and the iPhone
//! core. Beside the tailnet address it can carry the node's Connect route (section 7a,
//! plan s7 units I2 and M5): `alt=…,wss://<Connect host>/v1/tunnel/dial/<node id>` and
//! `node=<node id>`. The fragment never reaches a server; the handoff AAD and the safety
//! words cover the route exactly as written, so a code with a changed route gives other
//! words on the two devices.
use crate::questions::envelope::{Sealed, new_qid, open};
use crate::questions::{QuestionsClient, QuestionsError};
use crate::sync::DeviceKey;
use crate::sync::{decode_b64u, encode_b64u};
use crate::vault::{QuestionKey, TrustedDevice, Vault, VaultErrorKind, VaultResult};
use p256::pkcs8::DecodePrivateKey;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Reserved transport marker; never a request for an owner decision.
pub const HANDOFF_KEY_ID: &str = "c011ec7000000001";
/// Reserved standalone writer bootstrap transport marker; never an owner question.
pub const STANDALONE_HANDOFF_KEY_ID: &str = "c011ec7000000002";
/// Recognize only the two exact pairing protocols, never arbitrary unreadable cards.
pub fn is_pairing_control_key(key_id: &str) -> bool {
    matches!(key_id, HANDOFF_KEY_ID | STANDALONE_HANDOFF_KEY_ID)
}

const MARK: &str = "&handoff=";

#[derive(Clone)]
pub struct PairingChannel {
    qid: String,
    key: QuestionKey,
    mac_public: Vec<u8>,
    mac_private: Option<Zeroizing<Vec<u8>>>,
    raw_link: Zeroizing<String>,
}
impl std::fmt::Debug for PairingChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PairingChannel([redacted])")
    }
}
#[derive(Serialize, Deserialize)]
pub struct Handoff {
    pub v: u8,
    pub vault_id: String,
    pub team_id: String,
    pub recipient: Vec<u8>,
    #[serde(with = "secret_bytes")]
    pub question_key: Zeroizing<Vec<u8>>,
    pub key_updated_at: i64,
    pub key_updated_by: String,
    pub devices: Vec<TrustedDevice>,
    #[serde(default)]
    pub owner_approvals: Vec<crate::vault::OwnerApprovalEnrollment>,
}
mod secret_bytes {
    use super::*;
    pub fn serialize<S: serde::Serializer>(
        bytes: &Zeroizing<Vec<u8>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        bytes.as_slice().serialize(serializer)
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Zeroizing<Vec<u8>>, D::Error> {
        Vec::<u8>::deserialize(deserializer).map(Zeroizing::new)
    }
}
/// The link code of a device link without a handoff: the fragment up to its first
/// parameter (`&pin=…`, contract node-pairing-v1 section 5).
fn link_code_of(raw_link: &str) -> Option<&str> {
    let fragment = raw_link.split_once("/link#")?.1;
    fragment.split('&').next()
}

// Never print secret-bearing handoffs.
impl PairingChannel {
    pub fn team_id(&self) -> Option<&str> {
        crate::sync::relay_crypto::link_code_team(link_code_of(&self.raw_link)?)
    }
    pub fn qid(&self) -> &str {
        &self.qid
    }
    /// A new channel for the device link `raw_link` without a handoff: a hosted link, or
    /// a pinned one with its `pin`, `alt`, and `name` (node-pairing-v1). The AAD and the
    /// safety words cover `raw_link` exactly as written, so they cover the pin too
    /// (section 8).
    pub fn generate(raw_link: &str) -> Option<Self> {
        let paired = crate::sync::PairedLink::parse(raw_link).ok()?;
        if paired.kind != crate::sync::LinkKind::Device
            || paired.handoff.is_some()
            || paired.without_handoff.as_str() != raw_link
        {
            return None;
        }
        let mac = DeviceKey::generate().ok()?;
        let mut bytes = Zeroizing::new([0; 32]);
        getrandom::fill(bytes.as_mut()).ok()?;
        Some(Self {
            qid: new_qid()?,
            key: QuestionKey::from_bytes(*bytes),
            mac_public: mac.public_key().to_vec(),
            mac_private: Some(mac.pkcs8()?.clone()),
            raw_link: Zeroizing::new(raw_link.to_owned()),
        })
    }
    /// All secret material stays in the URL fragment; strip it before any relay call.
    pub fn link(&self, raw: &str) -> Zeroizing<String> {
        let secret = Zeroizing::new(encode_b64u(self.key.bytes()));
        Zeroizing::new(format!(
            "{raw}{MARK}2.{}.{}.{}",
            self.qid,
            secret.as_str(),
            encode_b64u(&self.mac_public)
        ))
    }
    /// Read the handoff of a scanned or pasted device link. Returns "the original full
    /// link without handoff" of the AAD (node-pairing-v1 section 8): the link, without
    /// the white space at its ends, up to `&handoff=`, with its `pin`, `alt`, and `name`
    /// exactly as written. A link without a pin gives the same text as before that
    /// contract. A link that the grammar refuses has no channel.
    pub fn parse(link: &str) -> Option<(&str, Self)> {
        let paired = crate::sync::PairedLink::parse(link).ok()?;
        if paired.kind != crate::sync::LinkKind::Device {
            return None;
        }
        let capsule = paired.handoff.as_deref()?;
        let trimmed = link.trim_matches(|c: char| c.is_ascii_whitespace());
        let raw = trimmed.get(..paired.without_handoff.len())?;
        if raw != paired.without_handoff.as_str() || !trimmed[raw.len()..].starts_with(MARK) {
            return None;
        }
        let mut parts = capsule.split('.');
        if parts.next()? != "2" {
            return None;
        }
        let qid = parts.next()?;
        let key = parts.next()?;
        let mac_public = decode_b64u(parts.next()?)?;
        p256::PublicKey::from_sec1_bytes(&mac_public).ok()?;
        if mac_public.len() != 65 || parts.next().is_some() {
            return None;
        }
        if !crate::questions::envelope::valid_qid(qid) {
            return None;
        }
        let decoded = Zeroizing::new(decode_b64u(key)?);
        let key: [u8; 32] = decoded.as_slice().try_into().ok()?;
        Some((
            raw,
            Self {
                qid: qid.to_owned(),
                key: QuestionKey::from_bytes(key),
                mac_public,
                mac_private: None,
                raw_link: Zeroizing::new(raw.to_owned()),
            },
        ))
    }
    // ECDH possession, not a public recipient label, controls access to the handoff.
    fn shared_key(&self, private: &[u8], peer: &[u8]) -> Option<QuestionKey> {
        let secret = p256::SecretKey::from_pkcs8_der(private).ok()?;
        let public = p256::PublicKey::from_sec1_bytes(peer).ok()?;
        let shared = p256::ecdh::diffie_hellman(secret.to_nonzero_scalar(), public.as_affine());
        let salt = ring::hkdf::Salt::new(ring::hkdf::HKDF_SHA256, self.key.bytes());
        let prk = salt.extract(shared.raw_secret_bytes());
        let info = [b"apassy-connect-ecdh-v2".as_slice()];
        let okm = prk.expand(&info, ring::hkdf::HKDF_SHA256).ok()?;
        let mut key = Zeroizing::new([0; 32]);
        okm.fill(key.as_mut()).ok()?;
        Some(QuestionKey::from_bytes(*key))
    }
    fn aad(&self, team: &str, recipient: &[u8], device_name: &str) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(
            format!(
                "apassy-connect-handoff-v2\0{}\0{team}\0{}\0{}\0{}\0{device_name}",
                self.raw_link.as_str(),
                self.qid,
                encode_b64u(&self.mac_public),
                encode_b64u(recipient)
            )
            .into_bytes(),
        )
    }
    fn words(&self, key: &QuestionKey, team: &str, recipient: &[u8], name: &str) -> String {
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key.bytes());
        let mut mac = ring::hmac::Context::with_key(&key);
        mac.update(b"apassy-connect-safety-v2\0");
        mac.update(&self.aad(team, recipient, name));
        let tag = mac.sign();
        tag.as_ref()[..6]
            .iter()
            .map(|b| crate::sync::relay_crypto::WORDS[usize::from(*b)])
            .collect::<Vec<_>>()
            .join(" ")
    }
    pub fn mac_safety(&self, team: &str, recipient: &[u8], name: &str) -> Option<String> {
        let key = self.shared_key(self.mac_private.as_ref()?, recipient)?;
        Some(self.words(&key, team, recipient, name))
    }
    pub fn phone_safety(&self, team: &str, phone: &DeviceKey, name: &str) -> Option<String> {
        let key = self.shared_key(phone.pkcs8()?, &self.mac_public)?;
        Some(self.words(&key, team, phone.public_key(), name))
    }
    /// New-key possession is scoped to this QR capability, route, recipient relay key,
    /// legacy presence key/kind (inside name), suite and complete new approval key.
    pub fn approval_enrollment_message(
        &self,
        team: &str,
        recipient: &[u8],
        name: &str,
        enrollment: &crate::questions::device_link::ApprovalLinkEnrollment,
    ) -> Option<Vec<u8>> {
        let key = enrollment.public_key_bytes()?;
        if self.team_id()? != team
            || recipient.len() != 65
            || crate::questions::device_link::split_linked_device_name(name)
                .1
                .is_none()
        {
            return None;
        }
        p256::PublicKey::from_sec1_bytes(recipient).ok()?;
        let mut out = b"apassy.owner-approval.enrollment.v2\0".to_vec();
        let aad = self.aad(team, recipient, name);
        for field in [
            b"mldsa65-owner-v2".as_slice(),
            aad.as_slice(),
            enrollment.key_id.as_bytes(),
            key.as_slice(),
        ] {
            out.extend_from_slice(&(field.len() as u32).to_be_bytes());
            out.extend_from_slice(field);
        }
        out.extend_from_slice(&enrollment.epoch.to_be_bytes());
        Some(out)
    }

    pub fn verify_approval_enrollment(
        &self,
        team: &str,
        recipient: &[u8],
        name: &str,
        enrollment: &crate::questions::device_link::ApprovalLinkEnrollment,
    ) -> bool {
        let Some(message) = self.approval_enrollment_message(team, recipient, name, enrollment)
        else {
            return false;
        };
        let (Some(key), Some(proof)) = (enrollment.public_key_bytes(), enrollment.proof_bytes())
        else {
            return false;
        };
        aws_lc_rs::signature::UnparsedPublicKey::new(&aws_lc_rs::signature::ML_DSA_65, key)
            .verify(&message, &proof)
            .is_ok()
    }

    pub fn mac_safety_with_enrollment(
        &self,
        team: &str,
        recipient: &[u8],
        name: &str,
        enrollment: Option<&crate::questions::device_link::ApprovalLinkEnrollment>,
    ) -> Option<String> {
        match enrollment {
            None => self.mac_safety(team, recipient, name),
            Some(enrollment) => {
                if !self.verify_approval_enrollment(team, recipient, name, enrollment) {
                    return None;
                }
                self.mac_safety(
                    team,
                    recipient,
                    &format!("{name}\0approval-v2:{}", enrollment.digest()?),
                )
            }
        }
    }

    pub fn phone_safety_with_enrollment(
        &self,
        team: &str,
        phone: &DeviceKey,
        name: &str,
        enrollment: Option<&crate::questions::device_link::ApprovalLinkEnrollment>,
    ) -> Option<String> {
        match enrollment {
            None => self.phone_safety(team, phone, name),
            Some(enrollment) => {
                if !self.verify_approval_enrollment(team, phone.public_key(), name, enrollment) {
                    return None;
                }
                self.phone_safety(
                    team,
                    phone,
                    &format!("{name}\0approval-v2:{}", enrollment.digest()?),
                )
            }
        }
    }

    pub(crate) fn standalone_legacy_safety(&self, recipient: &[u8]) -> Option<String> {
        Some(crate::sync::relay_crypto::safety_words(
            self.team_id()?,
            link_code_of(&self.raw_link)?,
            recipient,
        ))
    }
    /// Domain-separated transcript for the standalone writer ceremony. The full QR
    /// route and its secret capability participate independently of relay assertions.
    pub(crate) fn standalone_transcript(
        &self,
        recipient: &[u8],
        name: &str,
        pq: &str,
    ) -> Option<Vec<u8>> {
        let team = self.team_id()?;
        let mut out = b"apassy.standalone-sync.pairing.v2\0".to_vec();
        for field in [self.aad(team, recipient, name).as_slice(), pq.as_bytes()] {
            out.extend_from_slice(&(field.len() as u32).to_be_bytes());
            out.extend_from_slice(field);
        }
        // A public transcript must not expose the capability itself.
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, self.key.bytes());
        out.extend_from_slice(ring::hmac::sign(&key, &out).as_ref());
        Some(out)
    }
    pub(crate) fn standalone_qid(&self, part: usize) -> String {
        let digest = ring::digest::digest(
            &ring::digest::SHA256,
            format!("apassy.standalone-sync.part.v2\0{}\0{part}", self.qid).as_bytes(),
        );
        encode_b64u(&digest.as_ref()[..16])
    }
    pub(crate) fn standalone_seal(
        &self,
        recipient: &[u8],
        name: &str,
        pq: &str,
        part: usize,
        plain: &[u8],
    ) -> Option<Sealed> {
        let wrapping = self.shared_key(self.mac_private.as_ref()?, recipient)?;
        let mut aad = self.standalone_transcript(recipient, name, pq)?;
        aad.extend_from_slice(&(part as u64).to_be_bytes());
        let mut sealed = Sealed::new(&wrapping, &aad, plain)?;
        sealed.key_id = STANDALONE_HANDOFF_KEY_ID.into();
        Some(sealed)
    }
    /// The asking device settles its transport record as published, not as owner
    /// consent or recipient acknowledgement. A unique transcript-derived key and
    /// fixed plaintext make retries byte-identical without nonce reuse across data.
    pub(crate) fn standalone_published(
        &self,
        recipient: &[u8],
        name: &str,
        pq: &str,
        part: usize,
    ) -> Option<Sealed> {
        let wrapping = self.shared_key(self.mac_private.as_ref()?, recipient)?;
        let mut aad = b"apassy.standalone-sync.published.v2\0".to_vec();
        aad.extend_from_slice(&self.standalone_transcript(recipient, name, pq)?);
        aad.extend_from_slice(&(part as u64).to_be_bytes());
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, wrapping.bytes());
        let derived = ring::hmac::sign(&key, &aad);
        let key = QuestionKey::from_bytes(derived.as_ref().try_into().ok()?);
        let mut sealed = Sealed::with_nonce(&key, &[0; 12], &aad, b"published");
        sealed.key_id = STANDALONE_HANDOFF_KEY_ID.into();
        Some(sealed)
    }
    pub(crate) fn standalone_open(
        &self,
        recipient: &DeviceKey,
        name: &str,
        pq: &str,
        part: usize,
        sealed: &Sealed,
    ) -> Option<Zeroizing<Vec<u8>>> {
        if sealed.key_id != STANDALONE_HANDOFF_KEY_ID {
            return None;
        }
        let wrapping = self.shared_key(recipient.pkcs8()?, &self.mac_public)?;
        let mut aad = self.standalone_transcript(recipient.public_key(), name, pq)?;
        aad.extend_from_slice(&(part as u64).to_be_bytes());
        let nonce = decode_b64u(&sealed.nonce)?.try_into().ok()?;
        open(&wrapping, &nonce, &aad, &decode_b64u(&sealed.ciphertext)?)
    }
    pub fn seal(&self, vault: &Vault, team: &str, recipient: &[u8]) -> VaultResult<Sealed> {
        self.seal_with_enrollment(vault, team, recipient, None)
    }
    pub fn seal_with_enrollment(
        &self,
        vault: &Vault,
        team: &str,
        recipient: &[u8],
        enrollment: Option<&crate::questions::device_link::ApprovalLinkEnrollment>,
    ) -> VaultResult<Sealed> {
        let device = vault
            .trusted_devices()?
            .into_iter()
            .find(|d| d.sign_key == recipient)
            .ok_or_else(|| crate::vault::VaultError::new(VaultErrorKind::InvalidInput))?;
        // The name of the link as the device sent it: the AAD binds it. A watch sent the
        // `~W` marker (ADR 0039 §2), an iPhone the `~` marker.
        let answer_key = device.answer_key.as_deref().unwrap_or_default();
        let name = match device.kind {
            crate::vault::TrustedDeviceKind::Watch => {
                crate::questions::device_link::watch_link_device_name(&device.name, answer_key)
            }
            crate::vault::TrustedDeviceKind::Iphone => {
                crate::questions::device_link::link_device_name(&device.name, answer_key)
            }
            crate::vault::TrustedDeviceKind::Mac => None,
        }
        .ok_or_else(|| crate::vault::VaultError::new(VaultErrorKind::InvalidInput))?;
        let stored = vault.owner_approval_enrollment(&device.uuid)?;
        let name = match (enrollment, stored.as_ref()) {
            (Some(enrollment), Some(stored))
                if self.verify_approval_enrollment(team, recipient, &name, enrollment)
                    && enrollment.public_key_bytes().as_deref()
                        == Some(stored.public_key.as_slice())
                    && enrollment.key_id == stored.key_id
                    && enrollment.epoch == stored.epoch =>
            {
                format!("{name}\0approval-v2:{}", enrollment.digest().unwrap())
            }
            _ => return Err(crate::vault::VaultError::new(VaultErrorKind::InvalidInput)),
        };
        let wrapping = self
            .mac_private
            .as_ref()
            .and_then(|k| self.shared_key(k, recipient))
            .ok_or_else(|| crate::vault::VaultError::new(VaultErrorKind::InvalidInput))?;
        let (key, at, by) = vault.question_key_for_handoff()?;
        let handoff = Handoff {
            v: 2,
            owner_approvals: stored.into_iter().collect(),
            vault_id: vault.sync_identity()?.vault_id,
            team_id: team.to_owned(),
            recipient: recipient.to_vec(),
            question_key: Zeroizing::new(key.bytes().to_vec()),
            key_updated_at: at,
            key_updated_by: by,
            // An iPhone never checks a watch signature, and an iPhone on 0.5.15 does not
            // know the kind `watch`: one such row makes the whole handoff unreadable to it.
            // A watch (or a Mac) gets every row of the team.
            devices: vault
                .trusted_devices()?
                .into_iter()
                .filter(|d| d.relay_devices.contains_key(team))
                .filter(|d| {
                    device.kind != crate::vault::TrustedDeviceKind::Iphone
                        || d.kind != crate::vault::TrustedDeviceKind::Watch
                })
                .collect(),
        };
        if !handoff
            .devices
            .iter()
            .any(|d| d.sign_key == recipient && d.answer_key.is_some())
        {
            return Err(crate::vault::VaultError::new(VaultErrorKind::InvalidInput));
        }
        // A fixed-capacity writer never reallocates a secret-bearing plaintext buffer.
        struct Plaintext(Zeroizing<Vec<u8>>);
        impl std::io::Write for Plaintext {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                if self.0.len().saturating_add(bytes.len())
                    > crate::questions::envelope::MAX_CARD_BYTES
                {
                    return Err(std::io::Error::other(
                        "Connection key transfer is too large",
                    ));
                }
                self.0.extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut plain = Plaintext(Zeroizing::new(Vec::with_capacity(
            crate::questions::envelope::MAX_CARD_BYTES,
        )));
        serde_json::to_writer(&mut plain, &handoff)
            .map_err(|_| crate::vault::VaultError::new(VaultErrorKind::Storage))?;
        let mut sealed = Sealed::new(&wrapping, &self.aad(team, recipient, &name), &plain.0)
            .ok_or_else(|| crate::vault::VaultError::new(VaultErrorKind::Storage))?;
        sealed.key_id = HANDOFF_KEY_ID.to_owned();
        Ok(sealed)
    }
    pub fn send(
        &self,
        client: &QuestionsClient,
        expires_at: u64,
        sealed: &Sealed,
    ) -> Result<(), QuestionsError> {
        match client.post_question(&self.qid, "member", expires_at, sealed) {
            Ok(_) => Ok(()),
            // The live relay refuses duplicate qids. Retrying our same random qid after
            // response loss means it already holds the handoff; the phone still authenticates it.
            Err(QuestionsError::Relay { status: 409, code }) if code == "conflict" => Ok(()),
            Err(error) => Err(error),
        }
    }
    /// Read only after the relay has confirmed this exact device key. Bound the page walk.
    pub fn receive(
        &self,
        client: &QuestionsClient,
        team: &str,
        phone: &DeviceKey,
        name: &str,
    ) -> Result<Option<Handoff>, QuestionsError> {
        self.receive_with_enrollment(client, team, phone, name, None)
    }
    pub fn receive_with_enrollment(
        &self,
        client: &QuestionsClient,
        team: &str,
        phone: &DeviceKey,
        name: &str,
        enrollment: Option<&crate::questions::device_link::ApprovalLinkEnrollment>,
    ) -> Result<Option<Handoff>, QuestionsError> {
        let bound_name;
        let name = if let Some(enrollment) = enrollment {
            if !self.verify_approval_enrollment(team, phone.public_key(), name, enrollment) {
                return Ok(None);
            }
            bound_name = format!("{name}\0approval-v2:{}", enrollment.digest().unwrap());
            bound_name.as_str()
        } else {
            name
        };
        let recipient = phone.public_key();
        let Some(wrapping) = phone
            .pkcs8()
            .and_then(|k| self.shared_key(k, &self.mac_public))
        else {
            return Ok(None);
        };
        let mut since = 0;
        for _ in 0..8 {
            let list = client.list(since, std::time::Duration::ZERO)?;
            for row in &list.questions {
                since = since.max(row.seq);
                if row.qid != self.qid || row.key_id != HANDOFF_KEY_ID || row.state != "open" {
                    continue;
                }
                let Some(nonce) = decode_b64u(&row.nonce).and_then(|n| n.try_into().ok()) else {
                    continue;
                };
                let Some(cipher) = decode_b64u(&row.ciphertext) else {
                    continue;
                };
                let Some(plain) =
                    open(&wrapping, &nonce, &self.aad(team, recipient, name), &cipher)
                else {
                    continue;
                };
                let Ok(handoff) = serde_json::from_slice::<Handoff>(&plain) else {
                    continue;
                };
                let enrolled = match enrollment {
                    None => handoff.v == 1 && handoff.owner_approvals.is_empty(),
                    Some(expected) => {
                        handoff.v == 2
                            && handoff.owner_approvals.len() == 1
                            && handoff
                                .devices
                                .iter()
                                .find(|d| d.sign_key == recipient)
                                .is_some_and(|own| {
                                    let enrolled = &handoff.owner_approvals[0];
                                    enrolled.v == 2
                                        && enrolled.vault == handoff.vault_id
                                        && enrolled.account
                                            == format!("questions-vault:{}", handoff.vault_id)
                                        && enrolled.team == team
                                        && enrolled.device == own.uuid
                                        && own.relay_devices.get(team)
                                            == Some(&enrolled.relay_device_id)
                                        && enrolled.key_id == expected.key_id
                                        && enrolled.epoch == expected.epoch
                                        && expected.public_key_bytes().as_deref()
                                            == Some(enrolled.public_key.as_slice())
                                })
                    }
                };
                if enrolled && handoff.team_id == team && handoff.recipient == recipient {
                    return Ok(Some(handoff));
                }
            }
            if list.questions.len() < 100 {
                break;
            }
        }
        Ok(None)
    }
}

/// The node id of a public name of connect-tunnel-v1 section 2: `node_` and the first
/// label of `<10 characters>.<zone>`. `None` for a name of another form.
pub fn node_id_of_public_name(public_name: &str) -> Option<String> {
    let (label, zone) = public_name.split_once('.')?;
    let id = format!("node_{label}");
    (!zone.is_empty() && crate::sync::valid_node_id(&id)).then_some(id)
}

/// The Connect route that a pairing code of this Mac's node carries beside its tailnet
/// address (node-pairing-v1 section 7a, plan s7 unit M5): `Some` only while the node
/// runs with the owner's "Apassy Connect" route on, on an account that Connect named
/// (a public name, so the account has a plan with the tunnel), and the tunnel does not
/// say that the account is off Connect. `connect_origin` is the Connect origin that the
/// reader of the code checks the route against (`crate::connect::configured_origin`).
/// Otherwise the code is exactly the code of today: an older iPhone app refuses a code
/// with `node=` ("Update Apassy to use this code"), so the fields are never added
/// needlessly.
pub fn pairing_route(
    status: &crate::node::ConnectRouteStatus,
    connect_origin: &str,
) -> Option<crate::sync::TunnelRoute> {
    if !(status.available && status.on && status.running) {
        return None;
    }
    if status.tunnel.as_ref().is_some_and(|tunnel| {
        matches!(
            tunnel.state,
            crate::node::tunnel::TunnelState::NotOnConnect | crate::node::tunnel::TunnelState::Off
        )
    }) {
        return None;
    }
    let node = node_id_of_public_name(status.public_name.as_deref()?)?;
    crate::sync::TunnelRoute::new(connect_origin, &node).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::questions::device_link::{link_device_name, watch_link_device_name};
    use crate::relay::membership::{enable_questions, register_approval_device};
    use crate::vault::{RelayDevice, TrustedDeviceKind};

    const PASS: &str = "synthetic-pairing-pass";
    const TEAM: &str = "t_7k2m5q4x3c";

    fn enrollment_fixture(
        channel: &PairingChannel,
        recipient: &DeviceKey,
        name: &str,
    ) -> crate::questions::device_link::ApprovalLinkEnrollment {
        use aws_lc_rs::signature::{KeyPair, ML_DSA_65_SIGNING, PqdsaKeyPair};
        let key = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &[91; 32]).unwrap();
        let mut enrollment = crate::questions::device_link::ApprovalLinkEnrollment {
            v: 2,
            key_id: "8f6cd820-d964-4ce7-bfeb-f4ffbaf82eba".to_owned(),
            epoch: 1,
            public_key: encode_b64u(key.public_key().as_ref()),
            proof: String::new(),
        };
        let message = channel
            .approval_enrollment_message(TEAM, recipient.public_key(), name, &enrollment)
            .unwrap();
        let mut signature = vec![0; crate::questions::owner_approval_v2::SIGNATURE_BYTES];
        let written = key.sign(&message, &mut signature).unwrap();
        assert_eq!(written, signature.len());
        enrollment.proof = encode_b64u(&signature);
        enrollment
    }

    fn owner_enroll(
        mut vault: Vault,
        channel: &PairingChannel,
        recipient: &DeviceKey,
        name: &str,
        enrollment: &crate::questions::device_link::ApprovalLinkEnrollment,
        id: u64,
    ) -> (Vault, TrustedDevice) {
        use crate::broker::approvals::{OwnerAction, OwnerCheck, OwnerGate};
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let link = crate::sync::PendingLink {
            id: 17,
            device_name: name.to_owned(),
            public_key: recipient.public_key().to_vec(),
            created_at: now,
            expires_at: now + 300,
            safety: channel.mac_safety_with_enrollment(
                TEAM,
                recipient.public_key(),
                name,
                Some(enrollment),
            ),
            approval_enrollment: Some(enrollment.clone()),
            standalone_enrollment: None,
        };
        let shared = std::sync::Arc::new(std::sync::Mutex::new(Some(vault)));
        let gate = OwnerGate::new(shared.clone(), None);
        let action = OwnerAction::ConfirmSyncDevice {
            link_id: link.id,
            device_name: link.device_name.clone(),
            public_key: link.public_key.clone(),
            approval_enrollment_digest: link.enrollment_digest(),
        };
        let proof = gate
            .authorize(action, OwnerCheck::passphrase(PASS))
            .unwrap();
        vault = shared.lock().unwrap().take().unwrap();
        let before = vault.trusted_devices().unwrap();
        let mut malformed = link.clone();
        malformed.approval_enrollment.as_mut().unwrap().proof = encode_b64u(&[0; 3309]);
        assert!(register_approval_device(&mut vault, channel, &malformed, id, &proof).is_err());
        let mut absent = link.clone();
        absent.approval_enrollment = None;
        assert!(register_approval_device(&mut vault, channel, &absent, id, &proof).is_err());
        assert_eq!(vault.trusted_devices().unwrap(), before);
        let row = register_approval_device(&mut vault, channel, &link, id, &proof).unwrap();
        (vault, row)
    }

    #[test]
    fn approval_enrollment_is_bound_to_the_complete_pairing_transcript() {
        let raw = format!(
            "https://relay.example.test/link#apassy_lnk_{TEAM}_{}",
            "ab".repeat(32)
        );
        let channel = PairingChannel::generate(&raw).unwrap();
        let recipient = DeviceKey::generate().unwrap();
        let presence = DeviceKey::generate().unwrap();
        let name = link_device_name("Phone", presence.public_key()).unwrap();
        let enrollment = enrollment_fixture(&channel, &recipient, &name);
        assert!(enrollment.valid_shape());
        assert!(
            serde_json::to_vec(&enrollment).unwrap().len()
                < crate::questions::device_link::ApprovalLinkEnrollment::MAX_JSON_BYTES
        );
        assert!(channel.verify_approval_enrollment(
            TEAM,
            recipient.public_key(),
            &name,
            &enrollment
        ));
        let (_, phone) = PairingChannel::parse(&channel.link(&raw)).unwrap();
        let words = channel.mac_safety_with_enrollment(
            TEAM,
            recipient.public_key(),
            &name,
            Some(&enrollment),
        );
        assert_eq!(
            words,
            phone.phone_safety_with_enrollment(TEAM, &recipient, &name, Some(&enrollment))
        );
        assert_ne!(
            words,
            channel.mac_safety(TEAM, recipient.public_key(), &name)
        );
        let other_channel = PairingChannel::generate(&raw).unwrap();
        assert!(!other_channel.verify_approval_enrollment(
            TEAM,
            recipient.public_key(),
            &name,
            &enrollment
        ));
        assert!(!channel.verify_approval_enrollment(
            "t_aaaaaaaaaa",
            recipient.public_key(),
            &name,
            &enrollment
        ));
        let other = DeviceKey::generate().unwrap();
        assert!(!channel.verify_approval_enrollment(TEAM, other.public_key(), &name, &enrollment));
        let watch = watch_link_device_name("Phone", presence.public_key()).unwrap();
        assert!(!channel.verify_approval_enrollment(
            TEAM,
            recipient.public_key(),
            &watch,
            &enrollment
        ));
        let changed_presence = link_device_name("Phone", other.public_key()).unwrap();
        assert!(!channel.verify_approval_enrollment(
            TEAM,
            recipient.public_key(),
            &changed_presence,
            &enrollment
        ));
        for changed in [
            crate::questions::device_link::ApprovalLinkEnrollment {
                epoch: 2,
                ..enrollment.clone()
            },
            crate::questions::device_link::ApprovalLinkEnrollment {
                v: 1,
                ..enrollment.clone()
            },
            crate::questions::device_link::ApprovalLinkEnrollment {
                key_id: "9f6cd820-d964-4ce7-bfeb-f4ffbaf82eba".to_owned(),
                ..enrollment.clone()
            },
            crate::questions::device_link::ApprovalLinkEnrollment {
                proof: encode_b64u(&[0; 72]),
                ..enrollment.clone()
            },
            crate::questions::device_link::ApprovalLinkEnrollment {
                public_key: encode_b64u(presence.public_key()),
                ..enrollment.clone()
            },
        ] {
            assert!(!channel.verify_approval_enrollment(
                TEAM,
                recipient.public_key(),
                &name,
                &changed
            ));
        }
        let mut unknown = serde_json::to_value(enrollment).unwrap();
        unknown["suite"] = serde_json::json!("legacy");
        assert!(
            serde_json::from_value::<crate::questions::device_link::ApprovalLinkEnrollment>(
                unknown
            )
            .is_err()
        );
    }

    #[test]
    fn fresh_v2_phone_and_watch_pairing_installs_exact_key_before_handoff() {
        for kind in [TrustedDeviceKind::Iphone, TrustedDeviceKind::Watch] {
            let dir = tempfile::TempDir::new().unwrap();
            let mut vault = Vault::create(&dir.path().join("v.db"), PASS).unwrap();
            vault.unlock(PASS).unwrap();
            let mac = DeviceKey::generate().unwrap();
            vault
                .set_relay_device(&RelayDevice {
                    relay_url: "https://relay.example.test".to_owned(),
                    team_id: TEAM.to_owned(),
                    device_id: 2,
                    public_key: mac.public_key().to_vec(),
                    key_pkcs8: mac.pkcs8().unwrap().clone(),
                    created_at: 0,
                    account_key: false,
                })
                .unwrap();
            enable_questions(&mut vault, "Synthetic Mac").unwrap();
            let raw = format!(
                "https://relay.example.test/link#apassy_lnk_{TEAM}_{}",
                "ab".repeat(32)
            );
            let channel = PairingChannel::generate(&raw).unwrap();
            let recipient = DeviceKey::generate().unwrap();
            let presence = DeviceKey::generate().unwrap();
            let name = if kind == TrustedDeviceKind::Watch {
                watch_link_device_name("Watch", presence.public_key())
            } else {
                link_device_name("Phone", presence.public_key())
            }
            .unwrap();
            let enrollment = enrollment_fixture(&channel, &recipient, &name);
            assert!(channel.verify_approval_enrollment(
                TEAM,
                recipient.public_key(),
                &name,
                &enrollment
            ));
            let (vault, device) = owner_enroll(vault, &channel, &recipient, &name, &enrollment, 9);
            let stored = vault
                .owner_approval_enrollment(&device.uuid)
                .unwrap()
                .unwrap();
            assert_eq!(stored.public_key, enrollment.public_key_bytes().unwrap());
            assert_eq!(stored.relay_device_id, 9);
            assert_eq!(device.kind, kind);
            // Legacy handoff cannot accidentally activate a v2-only row.
            assert!(channel.seal(&vault, TEAM, recipient.public_key()).is_err());
            let sealed = channel
                .seal_with_enrollment(&vault, TEAM, recipient.public_key(), Some(&enrollment))
                .unwrap();
            let (_, phone) = PairingChannel::parse(&channel.link(&raw)).unwrap();
            let wrapping = phone
                .shared_key(recipient.pkcs8().unwrap(), &phone.mac_public)
                .unwrap();
            let nonce = decode_b64u(&sealed.nonce).unwrap().try_into().unwrap();
            let ciphertext = decode_b64u(&sealed.ciphertext).unwrap();
            assert!(
                open(
                    &wrapping,
                    &nonce,
                    &phone.aad(TEAM, recipient.public_key(), &name),
                    &ciphertext
                )
                .is_none()
            );
            let bound_name = format!("{name}\0approval-v2:{}", enrollment.digest().unwrap());
            let plain = open(
                &wrapping,
                &nonce,
                &phone.aad(TEAM, recipient.public_key(), &bound_name),
                &ciphertext,
            )
            .unwrap();
            let handoff: Handoff = serde_json::from_slice(&plain).unwrap();
            assert_eq!(handoff.v, 2);
            assert_eq!(handoff.owner_approvals, vec![stored]);
            assert_eq!(handoff.recipient, recipient.public_key());
            assert_eq!(
                handoff
                    .devices
                    .iter()
                    .find(|d| d.uuid == device.uuid)
                    .unwrap()
                    .answer_key
                    .as_deref(),
                Some(presence.public_key())
            );
        }
    }

    /// The handoff to a watch (relay-questions-v1 section 21, ADR 0039 §6) carries the row
    /// of kind `watch`, and its AAD binds the `~W` name that the watch sent.
    #[test]
    fn a_watch_handoff_binds_its_watch_name_and_carries_its_row() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut vault = Vault::create(&dir.path().join("p.db"), PASS).unwrap();
        vault.unlock(PASS).unwrap();
        let mac = DeviceKey::generate().unwrap();
        vault
            .set_relay_device(&RelayDevice {
                relay_url: "https://relay.example.test".to_owned(),
                team_id: TEAM.to_owned(),
                device_id: 2,
                public_key: mac.public_key().to_vec(),
                key_pkcs8: mac.pkcs8().unwrap().clone(),
                created_at: 0,
                account_key: false,
            })
            .unwrap();
        enable_questions(&mut vault, "Synthetic Mac").unwrap();

        let raw = format!(
            "https://relay.example.test/link#apassy_lnk_{TEAM}_{}",
            "ab".repeat(32)
        );
        let channel = PairingChannel::generate(&raw).unwrap();
        let relay_key = DeviceKey::generate().unwrap();
        let answer_key = DeviceKey::generate().unwrap();
        let name = watch_link_device_name("Test Watch", answer_key.public_key()).unwrap();
        let enrollment = enrollment_fixture(&channel, &relay_key, &name);
        let (vault, row) = owner_enroll(vault, &channel, &relay_key, &name, &enrollment, 9);
        assert_eq!(row.kind, TrustedDeviceKind::Watch);
        assert_eq!(row.name, "Test Watch");
        assert_eq!(row.answer_key.as_deref(), Some(answer_key.public_key()));
        let sealed = channel
            .seal_with_enrollment(&vault, TEAM, relay_key.public_key(), Some(&enrollment))
            .unwrap();
        let bound_name = format!("{name}\0approval-v2:{}", enrollment.digest().unwrap());
        assert_eq!(sealed.key_id, HANDOFF_KEY_ID);

        // The watch side: the channel of the scanned link, its relay key, its own name.
        let (_, watch) = PairingChannel::parse(&channel.link(&raw)).unwrap();
        let wrapping = watch
            .shared_key(relay_key.pkcs8().unwrap(), &watch.mac_public)
            .unwrap();
        let nonce: [u8; 12] = decode_b64u(&sealed.nonce).unwrap().try_into().unwrap();
        let cipher = decode_b64u(&sealed.ciphertext).unwrap();
        let plain = open(
            &wrapping,
            &nonce,
            &watch.aad(TEAM, relay_key.public_key(), &bound_name),
            &cipher,
        )
        .unwrap();
        let handoff: Handoff = serde_json::from_slice(&plain).unwrap();
        assert_eq!(handoff.recipient, relay_key.public_key());
        assert!(handoff.devices.iter().any(|device| {
            device.kind == TrustedDeviceKind::Watch
                && device.sign_key == relay_key.public_key()
                && device.relay_devices.get(TEAM) == Some(&9)
        }));
        // The iPhone form of the same name and key does not open it.
        let iphone_name = link_device_name("Test Watch", answer_key.public_key()).unwrap();
        assert!(
            open(
                &wrapping,
                &nonce,
                &watch.aad(TEAM, relay_key.public_key(), &iphone_name),
                &cipher,
            )
            .is_none()
        );
    }

    /// Historical rows remain readable, but neither an old vault nor a kind changed
    /// to `mac` can regain an approval secret through the phone/Watch handoff.
    #[test]
    fn historical_phone_watch_and_reclassified_mac_rows_get_no_new_handoff() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut vault = Vault::create(&dir.path().join("historical.db"), PASS).unwrap();
        vault.unlock(PASS).unwrap();
        vault.ensure_question_key().unwrap();
        let raw = format!(
            "https://relay.example.test/link#apassy_lnk_{TEAM}_{}",
            "cd".repeat(32)
        );
        let channel = PairingChannel::generate(&raw).unwrap();
        for (number, kind) in [
            TrustedDeviceKind::Iphone,
            TrustedDeviceKind::Watch,
            TrustedDeviceKind::Mac,
        ]
        .into_iter()
        .enumerate()
        {
            let recipient = DeviceKey::generate().unwrap();
            let answer = DeviceKey::generate().unwrap();
            let uuid = crate::relay::membership::new_device_uuid().unwrap();
            // Explicit historical fixture: the test verifies refusal, never releases keys.
            vault
                .register_trusted_device(
                    &uuid,
                    "Historical device",
                    kind,
                    recipient.public_key(),
                    Some(answer.public_key()),
                )
                .unwrap();
            vault
                .set_trusted_device_relay_id(&uuid, TEAM, number as u64 + 1)
                .unwrap();
            vault.lock().unwrap();
            vault.unlock(PASS).unwrap();
            assert_eq!(vault.trusted_device(&uuid).unwrap().unwrap().kind, kind);
            assert!(channel.seal(&vault, TEAM, recipient.public_key()).is_err());
            assert!(
                channel
                    .seal_with_enrollment(&vault, TEAM, recipient.public_key(), None)
                    .is_err()
            );
        }
        assert_eq!(vault.trusted_devices().unwrap().len(), 3);
    }

    const PIN: &str = "u7Ri74l_xMBm74XnZDWpOC6Z4p6n4aUqwWmsV6firLE";

    fn link_code() -> String {
        format!("apassy_lnk_{TEAM}_{}", "ab".repeat(32))
    }

    /// Contract node-pairing-v1 section 8: the AAD and the safety words take the link up
    /// to `&handoff=` with the pin, the alternatives, and the name exactly as written, so
    /// a changed pin gives other words; a link without a pin gives today's text.
    #[test]
    fn a_handoff_after_a_pinned_fragment_binds_the_pin() {
        let raw = format!(
            "https://100.64.0.7:8444/link#{}&pin={PIN}&alt=apassy-mini.tail0123.ts.net&name=Studio",
            link_code()
        );
        let channel = PairingChannel::generate(&raw).unwrap();
        assert_eq!(channel.team_id(), Some(TEAM));
        let link = channel.link(&raw);
        let pasted = format!(" {}\n", link.as_str());
        let (read, phone_channel) = PairingChannel::parse(&pasted).unwrap();
        assert_eq!(read, raw, "the original full link without handoff");
        assert_eq!(phone_channel.qid(), channel.qid());
        assert_eq!(phone_channel.team_id(), Some(TEAM));
        // The relay call strips the handoff and the pin: the code alone goes.
        let (url, code) = crate::sync::PendingJoin::parse_link(&link, "").unwrap();
        assert_eq!(code.as_str(), link_code());
        assert_eq!(url.pin().unwrap().text(), PIN);

        // Both devices compute the same words; a link with another pin gives others.
        let phone = DeviceKey::generate().unwrap();
        let name = "Synthetic iPhone";
        let mac_words = channel.mac_safety(TEAM, phone.public_key(), name).unwrap();
        assert_eq!(
            phone_channel.phone_safety(TEAM, &phone, name).unwrap(),
            mac_words
        );
        let other_pin = crate::sync::encode_b64u(&[7u8; 32]);
        let tampered = link.replace(PIN, &other_pin);
        let (_, tampered_channel) = PairingChannel::parse(&tampered).unwrap();
        assert_ne!(
            tampered_channel.phone_safety(TEAM, &phone, name).unwrap(),
            mac_words
        );

        // A hosted link keeps today's AAD text.
        let hosted = format!("https://relay.example.test/link#{}", link_code());
        let channel = PairingChannel::generate(&hosted).unwrap();
        let hosted_link = channel.link(&hosted);
        let (read, _) = PairingChannel::parse(&hosted_link).unwrap();
        assert_eq!(read, hosted);
    }

    /// Section 7a and 8: the route and the node of a code of a node on Connect are part
    /// of "the original full link without handoff", so the words cover them; the relay
    /// call still sends the code alone.
    #[test]
    fn a_handoff_after_a_connect_route_binds_the_route() {
        let connect = crate::connect::configured_origin();
        let route = crate::sync::TunnelRoute::new(&connect, "node_k7m2q4x3ca").unwrap();
        let url = crate::sync::RelayUrl::parse_with_trust(
            "https://100.64.0.7:8444",
            crate::sync::TlsTrust::Pinned(crate::sync::parse_pin(PIN).unwrap()),
        )
        .unwrap()
        .alternatives(&["apassy-mini.tail0123.ts.net".to_owned()])
        .unwrap();
        let raw = crate::sync::PairedLink::format_with(
            crate::sync::LinkKind::Device,
            &url,
            &link_code(),
            Some("Studio"),
            Some(&route),
        )
        .unwrap();
        assert!(raw.contains(&format!(",{}&node=node_k7m2q4x3ca", route.text())));
        let channel = PairingChannel::generate(&raw).unwrap();
        let link = channel.link(&raw);
        let (read, phone_channel) = PairingChannel::parse(&link).unwrap();
        assert_eq!(read, raw.as_str(), "the route is in the text of the AAD");
        let (relay_url, code) = crate::sync::PendingJoin::parse_link(&link, "").unwrap();
        assert_eq!(code.as_str(), link_code());
        assert_eq!(relay_url.as_str(), "https://100.64.0.7:8444");
        assert_eq!(relay_url.tunnel(), Some(&route));

        let phone = DeviceKey::generate().unwrap();
        let name = "Synthetic iPhone";
        let words = channel.mac_safety(TEAM, phone.public_key(), name).unwrap();
        assert_eq!(
            phone_channel.phone_safety(TEAM, &phone, name).unwrap(),
            words
        );
        // Another node in the route and the node: other words.
        let moved = link.replace("node_k7m2q4x3ca", "node_aaaaaaaaaa");
        let (_, moved_channel) = PairingChannel::parse(&moved).unwrap();
        assert_ne!(
            moved_channel.phone_safety(TEAM, &phone, name).unwrap(),
            words
        );
        // The same code without a route keeps the AAD of a link of today.
        let plain = crate::sync::PairedLink::format(
            crate::sync::LinkKind::Device,
            &url,
            &link_code(),
            Some("Studio"),
        )
        .unwrap();
        assert!(!plain.contains("node="));
        let plain_link = PairingChannel::generate(&plain).unwrap().link(&plain);
        let (read, _) = PairingChannel::parse(&plain_link).unwrap();
        assert_eq!(read, plain.as_str());
    }

    /// Plan s7 unit M5: the code carries the route only for a running node with the
    /// Connect route on and a public name; any other state keeps the code of today.
    #[test]
    fn the_code_carries_the_connect_route_only_while_the_node_is_on_connect() {
        use crate::node::ConnectRouteStatus;
        use crate::node::tunnel::{CertState, TunnelState, TunnelStatus};
        let origin = "https://apassy-relay.wyderka.cc";
        let tunnel = |state| TunnelStatus {
            state,
            public_name: Some("k7m2q4x3ca.node.apassy.wyderka.cc".to_owned()),
            url: None,
            certificate: CertState::Missing("synthetic".to_owned()),
            open_streams: 0,
            attempts: 1,
            connects: 1,
            connected_at: None,
        };
        let on = ConnectRouteStatus {
            available: true,
            on: true,
            running: true,
            public_name: Some("k7m2q4x3ca.node.apassy.wyderka.cc".to_owned()),
            tunnel: Some(tunnel(TunnelState::On)),
        };
        let route = pairing_route(&on, origin).expect("a route");
        assert_eq!(
            route.text(),
            "wss://apassy-relay.wyderka.cc/v1/tunnel/dial/node_k7m2q4x3ca"
        );
        // A tunnel that reconnects keeps the route: the iPhone tries the tailnet first.
        let mut reconnecting = on.clone();
        reconnecting.tunnel = Some(tunnel(TunnelState::Reconnecting {
            why: "synthetic".to_owned(),
        }));
        assert!(pairing_route(&reconnecting, origin).is_some());
        for off in [
            ConnectRouteStatus {
                available: false,
                ..on.clone()
            },
            ConnectRouteStatus {
                on: false,
                ..on.clone()
            },
            ConnectRouteStatus {
                running: false,
                ..on.clone()
            },
            ConnectRouteStatus {
                public_name: None,
                ..on.clone()
            },
            ConnectRouteStatus {
                tunnel: Some(tunnel(TunnelState::NotOnConnect)),
                ..on.clone()
            },
            ConnectRouteStatus {
                public_name: Some("not-a-node-name".to_owned()),
                ..on.clone()
            },
        ] {
            assert!(pairing_route(&off, origin).is_none(), "{off:?}");
        }
        assert_eq!(
            node_id_of_public_name("k7m2q4x3ca.node.apassy.wyderka.cc").as_deref(),
            Some("node_k7m2q4x3ca")
        );
        assert!(node_id_of_public_name("K7M2Q4X3CA.node.apassy.wyderka.cc").is_none());
        assert!(node_id_of_public_name("k7m2q4x3ca").is_none());
    }

    #[test]
    fn a_channel_needs_a_device_link_of_the_grammar() {
        let code = link_code();
        let team_code = format!("apassy_tcd_{}", "cd".repeat(32));
        for raw in [
            // A pair link, an unknown key, a pin of another form, and a link with a
            // handoff already.
            format!("https://100.64.0.7:8444/pair#{team_code}&pin={PIN}"),
            format!("https://relay.example.test/link#{code}&foo=1"),
            format!("https://100.64.0.7:8444/link#{code}&pin={}", &PIN[..42]),
            format!("https://relay.example.test/link#{code}&alt=b.example.com"),
            format!(" https://relay.example.test/link#{code}"),
        ] {
            assert!(PairingChannel::generate(&raw).is_none(), "{raw}");
        }
        let raw = format!("https://relay.example.test/link#{code}");
        let channel = PairingChannel::generate(&raw).unwrap();
        assert!(PairingChannel::generate(&channel.link(&raw)).is_none());
        // A link without a handoff, or with a broken one, has no channel.
        assert!(PairingChannel::parse(&raw).is_none());
        let broken = channel.link(&raw).replace("&handoff=2.", "&handoff=3.");
        assert!(PairingChannel::parse(&broken).is_none());
    }
}
