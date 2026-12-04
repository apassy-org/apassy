//! Independent ML-DSA-65 authority for standalone host releases. Enrollment is
//! exclusively through the protected local operator socket, never bearer auth.
use crate::{
    api::{HostRequestView, ReleaseRequest},
    hostkeys::{self, CryptoError},
    ids::TeamId,
};
use aws_lc_rs::signature::{KeyPair, ML_DSA_65_SIGNING, PqdsaKeyPair};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub const PUBLIC_BYTES: usize = 1952;
pub const SIGNATURE_BYTES: usize = 3309;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Enrollment {
    pub version: u16,
    pub origin: String,
    pub team_id: TeamId,
    pub member_id: u64,
    pub public_key: String,
    pub proof: String,
}

fn field(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn enrollment_message(e: &Enrollment) -> Vec<u8> {
    let mut out = b"apassy-relay host identity enrollment v2 ML-DSA-65\0".to_vec();
    out.extend_from_slice(&e.version.to_be_bytes());
    field(&mut out, e.origin.as_bytes());
    field(&mut out, e.team_id.to_string().as_bytes());
    out.extend_from_slice(&e.member_id.to_be_bytes());
    field(&mut out, e.public_key.as_bytes());
    out
}

pub fn fingerprint(public: &[u8]) -> String {
    hostkeys::encode_b64(&Sha256::digest(public))
}

pub fn check_enrollment(e: &Enrollment) -> Result<Vec<u8>, CryptoError> {
    let public = hostkeys::decode_b64(&e.public_key, PUBLIC_BYTES)?;
    let proof = hostkeys::decode_b64(&e.proof, SIGNATURE_BYTES)?;
    if e.version != 2
        || e.member_id == 0
        || e.origin.len() > 2048
        || !verify(&public, &enrollment_message(e), &proof)
    {
        return Err(CryptoError);
    }
    Ok(public)
}

pub fn release_message(
    offer: &HostRequestView,
    member: u64,
    release: &ReleaseRequest,
) -> Result<Vec<u8>, CryptoError> {
    let mut out = b"apassy-relay host release proof v2 ML-DSA-65\0".to_vec();
    out.extend_from_slice(&member.to_be_bytes());
    // Typed serialization fixes field order and includes the actual command, policy,
    // item metadata and expiry approved by the host, in addition to the HPKE scope.
    field(
        &mut out,
        &serde_json::to_vec(offer).map_err(|_| CryptoError)?,
    );
    out.extend_from_slice(&release.version.to_be_bytes());
    field(&mut out, release.suite.as_bytes());
    field(&mut out, release.encapped_key.as_bytes());
    field(&mut out, release.sealed_keys.as_bytes());
    match &release.reason {
        None => out.push(0),
        Some(reason) => {
            out.push(1);
            field(&mut out, reason.as_bytes());
        }
    }
    Ok(out)
}

pub fn verify(public: &[u8], message: &[u8], signature: &[u8]) -> bool {
    apassy::connect::device_key::verify_login_pq(public, message, signature)
}

pub struct SigningKey(PqdsaKeyPair);
impl SigningKey {
    pub fn generate() -> Result<Self, CryptoError> {
        PqdsaKeyPair::generate(&ML_DSA_65_SIGNING)
            .map(Self)
            .map_err(|_| CryptoError)
    }
    pub fn from_pkcs8(bytes: &[u8]) -> Result<Self, CryptoError> {
        PqdsaKeyPair::from_pkcs8(&ML_DSA_65_SIGNING, bytes)
            .map(Self)
            .map_err(|_| CryptoError)
    }
    pub fn pkcs8(&self) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        self.0
            .to_pkcs8v1()
            .map(|d| Zeroizing::new(d.as_ref().to_vec()))
            .map_err(|_| CryptoError)
    }
    pub fn public(&self) -> &[u8] {
        self.0.public_key().as_ref()
    }
    pub fn sign(&self, message: &[u8]) -> Result<String, CryptoError> {
        {
            let mut signature = vec![0; SIGNATURE_BYTES];
            let written = self
                .0
                .sign(message, &mut signature)
                .map_err(|_| CryptoError)?;
            if written != SIGNATURE_BYTES {
                return Err(CryptoError);
            }
            Ok(hostkeys::encode_b64(&signature))
        }
    }
    pub fn enrollment(
        &self,
        origin: &str,
        team: &TeamId,
        member: u64,
    ) -> Result<Enrollment, CryptoError> {
        let mut e = Enrollment {
            version: 2,
            origin: origin.into(),
            team_id: team.clone(),
            member_id: member,
            public_key: hostkeys::encode_b64(self.public()),
            proof: String::new(),
        };
        e.proof = self.sign(&enrollment_message(&e))?;
        Ok(e)
    }
    pub fn sign_release(
        &self,
        offer: &HostRequestView,
        member: u64,
        release: &mut ReleaseRequest,
    ) -> Result<(), CryptoError> {
        release.host_proof = self.sign(&release_message(offer, member, release)?)?;
        Ok(())
    }
}
