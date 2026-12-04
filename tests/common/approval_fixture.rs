//! Synthetic phone/Watch keys enrolled through the ordinary owner-confirmed pairing API.
#![allow(dead_code)]
use apassy::{
    broker::approvals::OwnerAction,
    questions::{device_link::ApprovalLinkEnrollment, owner_approval_v2 as pq},
    relay::{membership, pairing::PairingChannel},
    sync::{PendingLink, encode_b64u},
    vault::{OwnerApprovalEnrollment, TrustedDevice, Vault},
};
use aws_lc_rs::signature::{KeyPair, ML_DSA_65_SIGNING, PqdsaKeyPair};
use std::sync::Arc;

#[derive(Clone)]
pub struct ApprovalKey(Arc<PqdsaKeyPair>);
impl ApprovalKey {
    pub fn new() -> Self {
        Self(Arc::new(
            PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap(),
        ))
    }
    pub fn public_key(&self) -> Vec<u8> {
        self.0.public_key().as_ref().to_vec()
    }
    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        let mut signature = vec![0; pq::SIGNATURE_BYTES];
        assert_eq!(
            self.0.sign(message, &mut signature).unwrap(),
            signature.len()
        );
        signature
    }
    pub fn capsule(
        &self,
        channel: &PairingChannel,
        team: &str,
        recipient: &[u8],
        name: &str,
    ) -> ApprovalLinkEnrollment {
        let mut capsule = ApprovalLinkEnrollment {
            v: 2,
            key_id: membership::new_device_uuid().unwrap(),
            epoch: 1,
            public_key: encode_b64u(&self.public_key()),
            proof: String::new(),
        };
        let message = channel
            .approval_enrollment_message(team, recipient, name, &capsule)
            .unwrap();
        capsule.proof = encode_b64u(&self.sign(&message));
        assert!(channel.verify_approval_enrollment(team, recipient, name, &capsule));
        capsule
    }
    pub fn proof(
        &self,
        enrollment: &OwnerApprovalEnrollment,
        role: pq::Role,
        purpose: pq::Purpose,
        message: &[u8],
        expires: u64,
    ) -> Vec<u8> {
        assert_eq!(enrollment.public_key, self.public_key());
        let context = pq::Context {
            account: &enrollment.account,
            team: &enrollment.team,
            vault: &enrollment.vault,
            device: &enrollment.device,
            role,
            purpose,
            epoch: enrollment.epoch,
            expires,
            prepared_message: message,
        };
        pq::proof(&self.sign(&context.transcript(&self.public_key()).unwrap())).unwrap()
    }
}

/// The exact link/capsule digest is approved against the real unlocked vault epoch.
pub fn register(
    vault: &mut Vault,
    pass: &str,
    channel: &PairingChannel,
    link: &PendingLink,
    relay_device: u64,
) -> TrustedDevice {
    let action = OwnerAction::ConfirmSyncDevice {
        link_id: link.id,
        device_name: link.device_name.clone(),
        public_key: link.public_key.clone(),
        approval_enrollment_digest: link.enrollment_digest(),
    };
    with_owner(vault, pass, action, |shared, proof| {
        membership::register_approval_device(
            shared.lock().unwrap().as_mut().unwrap(),
            channel,
            link,
            relay_device,
            proof,
        )
        .unwrap()
    })
}

/// Move the same unlocked synthetic vault through the actual owner gate without
/// reopening its exclusive file or changing the vault epoch.
pub fn with_owner<T>(
    vault: &mut Vault,
    pass: &str,
    action: OwnerAction,
    f: impl FnOnce(&apassy::broker::SharedVault, &apassy::broker::approvals::OwnerProof) -> T,
) -> T {
    let scratch = tempfile::TempDir::new().unwrap();
    let placeholder = Vault::create(&scratch.path().join("placeholder.db"), pass).unwrap();
    let held = std::mem::replace(vault, placeholder);
    let shared: apassy::broker::SharedVault = Arc::new(std::sync::Mutex::new(Some(held)));
    let gate = apassy::broker::approvals::OwnerGate::new(shared.clone(), None);
    let proof = gate
        .authorize(
            action,
            apassy::broker::approvals::OwnerCheck::passphrase(pass),
        )
        .unwrap();
    let result = f(&shared, &proof);
    *vault = shared.lock().unwrap().take().unwrap();
    result
}
