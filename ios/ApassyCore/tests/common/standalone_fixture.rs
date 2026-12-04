//! The same owner-checked, device-protected standalone fixture as the root suite.
//! No private key or authority is synthesized from the relay's assertions.
#![allow(dead_code)]

#[path = "../../../../tests/common/standalone_sync.rs"]
mod provision;

use apassy::broker::approvals::OwnerAction;
use apassy::relay::pairing::PairingChannel;
use apassy::sync::{DeviceView, KeySource, PendingLink, RelaySync};
use apassy::vault::Vault;

pub use provision::create_team;

pub fn safety(channel: &PairingChannel, link: &PendingLink) -> String {
    assert!(link.standalone_enrollment.is_some());
    channel
        .mac_safety(
            channel.team_id().unwrap(),
            &link.public_key,
            &format!(
                "{}\0standalone-v2:{}",
                link.device_name,
                link.enrollment_digest().unwrap()
            ),
        )
        .unwrap()
}

pub fn confirm(
    sync: &RelaySync,
    vault: &mut Vault,
    pass: &str,
    link: &PendingLink,
    channel: &PairingChannel,
) -> DeviceView {
    provision::with_owner(
        vault,
        pass,
        OwnerAction::ConfirmSyncDevice {
            link_id: link.id,
            device_name: link.device_name.clone(),
            public_key: link.public_key.clone(),
            approval_enrollment_digest: link.enrollment_digest(),
        },
        |shared, proof| {
            let epoch = shared.lock().unwrap().as_ref().unwrap().epoch();
            sync.confirm_standalone_link(KeySource::Memory, link, channel, proof, &epoch)
                .unwrap()
        },
    )
}

pub fn revoke(sync: &RelaySync, vault: &mut Vault, pass: &str, id: u64, name: &str) {
    let action = sync
        .standalone_revoke_action(KeySource::Vault(vault), id, name)
        .unwrap();
    provision::with_owner(vault, pass, action, |shared, proof| {
        let epoch = shared.lock().unwrap().as_ref().unwrap().epoch();
        sync.revoke_standalone_device(KeySource::Memory, id, name, proof, &epoch)
            .unwrap();
    });
}
