#![cfg(target_os = "macos")]

use std::sync::Arc;

use apassy::host::{Host, HostOptions};

#[test]
fn a_host_with_its_own_data_dir_has_no_keychain_store() {
    let dir = tempfile::tempdir().unwrap();
    let host = Host::start(
        Arc::new(|_| {}),
        HostOptions {
            data_dir: dir.path().to_owned(),
            broker_socket: dir.path().join("broker.sock"),
            owner_socket: dir.path().join("owner.sock"),
            browser_socket: dir.path().join("browser.sock"),
            start_broker: false,
            question_feed: false,
            updates: false,
            services: true,
            ..HostOptions::default()
        },
    )
    .unwrap();
    assert!(host.connect_session().store().is_none());
}
