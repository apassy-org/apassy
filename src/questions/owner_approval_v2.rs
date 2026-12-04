//! Owner-approval proof codec for explicitly enrolled v2 access approvals.
//! See docs/contracts/owner-approval-v2.md for activation prerequisites and exact encoding.
//! An existing answer_key never implies enrollment in this suite.

pub const PUBLIC_KEY_BYTES: usize = 1952;
pub const SIGNATURE_BYTES: usize = 3309;
const MAGIC: &[u8] = b"APQ2";
const SUITE: &[u8] = b"mldsa65-owner-v2";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Phone,
    Watch,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    Question,
    AccessAllow,
    ConnectAllow,
    CredentialSave,
    FeedRemove,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Context,
    Key,
    Proof,
    Expired,
}

/// Authenticated local expectations. Do not construct these from the incoming proof.
/// The prepared message is the existing canonical answer string, including request IDs,
/// chosen action, expiry, timestamp, and exact request digest.
pub struct Context<'a> {
    pub account: &'a str,
    pub team: &'a str,
    pub vault: &'a str,
    pub device: &'a str,
    pub role: Role,
    pub purpose: Purpose,
    pub epoch: u64,
    pub expires: u64,
    pub prepared_message: &'a [u8],
}

impl Context<'_> {
    pub fn transcript(&self, public_key: &[u8]) -> Result<Vec<u8>, Error> {
        if public_key.len() != PUBLIC_KEY_BYTES {
            return Err(Error::Key);
        }
        let fields = [self.account, self.team, self.vault, self.device];
        if fields.iter().any(|s| s.is_empty() || s.len() > 256)
            || self.epoch == 0
            || self.expires == 0
            || self.prepared_message.is_empty()
            || self.prepared_message.len() > 65_536
            || (self.role == Role::Watch && self.purpose != Purpose::AccessAllow)
        {
            return Err(Error::Context);
        }
        let role: &[u8] = match self.role {
            Role::Phone => b"phone",
            Role::Watch => b"watch",
        };
        let purpose: &[u8] = match self.purpose {
            Purpose::Question => b"question",
            Purpose::AccessAllow => b"access-allow",
            Purpose::ConnectAllow => b"connect-allow",
            Purpose::CredentialSave => b"credential-save",
            Purpose::FeedRemove => b"feed-remove",
        };
        let mut out = b"apassy.owner-approval.v2\0".to_vec();
        for field in [SUITE, role, purpose]
            .into_iter()
            .chain(fields.map(str::as_bytes))
        {
            out.extend_from_slice(&(field.len() as u32).to_be_bytes());
            out.extend_from_slice(field);
        }
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&self.expires.to_be_bytes());
        out.extend_from_slice(public_key);
        out.extend_from_slice(&(self.prepared_message.len() as u32).to_be_bytes());
        out.extend_from_slice(self.prepared_message);
        Ok(out)
    }
}

pub fn proof(signature: &[u8]) -> Result<Vec<u8>, Error> {
    if signature.len() != SIGNATURE_BYTES {
        return Err(Error::Proof);
    }
    let mut out = MAGIC.to_vec();
    out.extend_from_slice(signature);
    Ok(out)
}

/// Fail-closed ML-DSA-65 check. The caller must additionally enforce current membership,
/// revocation and epoch and atomically consume the pending request before granting access.
/// There is deliberately no P-256 fallback in this verifier.
pub fn verify(
    proof: &[u8],
    public_key: &[u8],
    expected: &Context<'_>,
    now: u64,
) -> Result<(), Error> {
    if now >= expected.expires {
        return Err(Error::Expired);
    }
    if proof.len() != MAGIC.len() + SIGNATURE_BYTES || !proof.starts_with(MAGIC) {
        return Err(Error::Proof);
    }
    let message = expected.transcript(public_key)?;
    aws_lc_rs::signature::UnparsedPublicKey::new(&aws_lc_rs::signature::ML_DSA_65, public_key)
        .verify(&message, &proof[MAGIC.len()..])
        .map_err(|_| Error::Proof)
}

/// Verify an authority-bearing phone answer using an enrollment read from the live vault.
/// The caller reconstructs the exact action message and enforces its existing time/route rules.
#[allow(clippy::too_many_arguments)]
pub fn verify_authority(
    enrollment: &crate::vault::OwnerApprovalEnrollment,
    device: &crate::vault::TrustedDevice,
    purpose: Purpose,
    team: &str,
    message: &[u8],
    expires: u64,
    proof: &[u8],
    now: u64,
) -> Result<(), Error> {
    if device.kind != crate::vault::TrustedDeviceKind::Iphone
        || purpose == Purpose::AccessAllow
        || enrollment.v != 2
        || enrollment.device != device.uuid
        || enrollment.team != team
        || enrollment.account != format!("questions-vault:{}", enrollment.vault)
        || device.relay_devices.get(team) != Some(&enrollment.relay_device_id)
    {
        return Err(Error::Context);
    }
    verify(
        proof,
        &enrollment.public_key,
        &Context {
            account: &enrollment.account,
            team,
            vault: &enrollment.vault,
            device: &device.uuid,
            role: Role::Phone,
            purpose,
            epoch: enrollment.epoch,
            expires,
            prepared_message: message,
        },
        now,
    )
}
