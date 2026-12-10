//! Standalone fixtures use the same owner proofs and PQ enrollment as the app.
// Each FFI test binary uses a different subset of the shared fixture helpers.
#![allow(dead_code)]
#[path = "../../../../tests/common/standalone_sync.rs"]
mod owner;

use std::sync::Arc;

use apassy::broker::approvals::OwnerAction;
use apassy::relay::pairing::PairingChannel;
use apassy::sync::{
    DeviceKey, JoinedDevice, PendingJoin, RelaySync, standalone_authority::SigningKey,
};
use apassy::vault::Vault;

pub use owner::create_team;

pub fn join(sync: &RelaySync, vault: &mut Vault, pass: &str, name: &str) -> JoinedDevice {
    let code = sync.create_link(vault).unwrap();
    let channel = PairingChannel::generate(&code.link).unwrap();
    let pending = PendingJoin::request_standalone_with_key(
        &channel.link(&code.link),
        "",
        name,
        DeviceKey::generate().unwrap(),
        Arc::new(SigningKey::generate().unwrap()),
    )
    .unwrap();
    let links = sync.pending_links(vault, Some(&code)).unwrap();
    let link = &links[0];
    let action = OwnerAction::ConfirmSyncDevice {
        link_id: link.id,
        device_name: link.device_name.clone(),
        public_key: link.public_key.clone(),
        approval_enrollment_digest: link.enrollment_digest(),
    };
    owner::with_owner(vault, pass, action, |shared, proof| {
        let held = shared.lock().unwrap();
        let vault = held.as_ref().unwrap();
        sync.confirm_standalone_link(vault.into(), link, &channel, proof, &vault.epoch())
            .unwrap();
    });
    pending.poll().unwrap().unwrap()
}
