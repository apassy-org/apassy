//! Tests of the people of a transfer. All accounts are synthetic.

use std::time::Duration;

use super::*;
use crate::connect::share::{MemberStatus, OWNER_SELF, Person, StoreShare, StoreStatus};
use crate::connect::{StoreDevice, VaultStoreView};
use crate::contracts::CredentialKind;
use crate::host::fake_relay::FakeRelay;
use crate::sync::RelayConfig;
use crate::vault::{Field, ItemDraft, SecretValue};
use crate::vaults::{RelayLink, SyncLink};

const ORIGIN: &str = "https://connect.example.test";
const TEAM: &str = "t_7k2m5q4x3c";

/// A store that `owner` made, with the members Ola (joined) and Jan (not joined).
fn lists(owner: &str) -> Lists {
    let asked = Instant::now();
    let members = ["ola", "jan"];
    let person = |account: &str| {
        (
            account.to_owned(),
            Person {
                account_id: account.to_owned(),
                name: format!("{account} Mac"),
                fingerprint: String::new(),
                hint: String::new(),
            },
        )
    };
    let own = owner == OWNER_SELF;
    let store = StoreShare {
        team_id: TEAM.into(),
        owner: owner.into(),
        members: members.map(str::to_owned).to_vec(),
        ended: Vec::new(),
    };
    let file = serde_json::from_value(serde_json::json!({
        "v": 4, "origin": ORIGIN, "account_id": "me", "device_id": "d1",
        "name": "Synthetic", "device_name": "Test Mac", "public_key": "", "created_at": 1,
        "root": "", "list_version": 1, "list_head": "", "known": [], "left": [],
        "peers": [], "stores": [store]
    }))
    .unwrap();
    let waits_for: Vec<String> = members
        .into_iter()
        .chain((!own).then_some(owner))
        .map(str::to_owned)
        .collect();
    Lists {
        file,
        own: ListShares {
            stores: if own { vec![TEAM.into()] } else { Vec::new() },
            ..ListShares::default()
        },
        status: ShareStatus {
            own_read: Some(asked),
            read: waits_for
                .iter()
                .map(|account| (account.clone(), asked))
                .collect(),
            people: waits_for.iter().map(|account| person(account)).collect(),
            stores: vec![StoreStatus {
                team_id: TEAM.into(),
                owner: (!own).then(|| owner.to_owned()),
                owner_name: None,
                members: members
                    .map(|account| MemberStatus {
                        account_id: account.into(),
                        name: String::new(),
                        joined: own && account == "ola",
                        suspended: false,
                        accepted: true,
                    })
                    .to_vec(),
                ended_members: Vec::new(),
                accounts: Vec::new(),
                unverified: Vec::new(),
                waits_for,
                ended: false,
                void: false,
                owner_suspended: false,
            }],
            vault_stores: Some(vec![VaultStoreView {
                team_id: TEAM.into(),
                vault_id: "synthetic".into(),
                name: "Work".into(),
                account_id: if own { "me" } else { owner }.into(),
                created_at: 1,
                shared: true,
                devices: vec![device("me"), device("ola")],
                void: Vec::new(),
            }]),
            ..ShareStatus::default()
        },
        asked,
    }
}

fn device(account: &str) -> StoreDevice {
    StoreDevice {
        store_device_id: 1,
        device_id: format!("{account}-device"),
        account_id: account.into(),
    }
}

fn roles(lists: &Lists) -> Option<Vec<(String, PersonRole)>> {
    lists.people(TEAM, ORIGIN).map(|people| {
        people
            .into_iter()
            .map(|person| (person.account_id, person.role))
            .collect()
    })
}

#[test]
fn every_person_of_an_own_and_of_a_joined_vault_is_named() {
    assert_eq!(
        roles(&lists(OWNER_SELF)),
        Some(vec![
            ("ola".into(), PersonRole::Member),
            ("jan".into(), PersonRole::Invited),
        ])
    );
    // Only the owner of a vault sees who joined, so everyone counts as a reader.
    assert_eq!(
        roles(&lists("eva")),
        Some(vec![
            ("eva".into(), PersonRole::Owner),
            ("ola".into(), PersonRole::Member),
            ("jan".into(), PersonRole::Member),
        ])
    );
    let named = lists(OWNER_SELF).people(TEAM, ORIGIN).unwrap();
    assert!(named[0].name.contains("ola Mac"));
}

#[test]
fn an_incomplete_list_names_nobody() {
    type Change = fn(&mut Lists);
    let changes: [(&str, Change); 12] = [
        ("an old own list", |l| {
            l.asked += Duration::from_secs(1);
        }),
        ("a list that was not read", |l| {
            l.status.read.remove("jan");
        }),
        ("an unverified person", |l| {
            l.status.stores[0].unverified.push("jan".into());
        }),
        ("a person without a verified name", |l| {
            l.status.people.get_mut("jan").unwrap().name.clear();
        }),
        ("a person without a pin", |l| {
            l.status.unpinned.push((TEAM.into(), "x".into()));
        }),
        ("two accounts claim the vault", |l| {
            l.status.contested.push(TEAM.into());
        }),
        ("no answer about the stores", |l| {
            l.status.vault_stores = None;
        }),
        ("a device of an unknown account", |l| {
            l.status.vault_stores.as_mut().unwrap()[0]
                .devices
                .push(device("mallory"));
        }),
        ("a void share", |l| {
            l.status.vault_stores.as_mut().unwrap()[0]
                .void
                .push("jan".into());
        }),
        ("an ended share", |l| l.status.stores[0].ended = true),
        ("shares that nobody confirmed", |l| {
            l.own.stores.clear();
            l.own.shares.push((TEAM.into(), "jan".into()));
        }),
        ("a share that no signed list names", |l| {
            l.file.stores[0].members.clear();
        }),
    ];
    for (what, change) in changes {
        let mut lists = lists(OWNER_SELF);
        change(&mut lists);
        assert_eq!(roles(&lists), None, "{what}");
    }
    assert_eq!(
        lists(OWNER_SELF).people(TEAM, "https://other.example.test"),
        None
    );
}

#[test]
fn a_store_that_was_never_shared_has_no_other_people() {
    let mut lists = lists(OWNER_SELF);
    lists.file.stores.clear();
    let store = &mut lists.status.vault_stores.as_mut().unwrap()[0];
    store.shared = false;
    store.devices = vec![device("me")];
    assert_eq!(roles(&lists), Some(Vec::new()));

    lists.status.vault_stores.as_mut().unwrap()[0].account_id = "eva".into();
    assert_eq!(roles(&lists), None);
}

#[test]
fn every_store_of_the_vault_must_name_its_people() {
    let everyone = |lists: &Lists| {
        lists
            .everyone(TEAM, ORIGIN, "synthetic")
            .map(|people| people.len())
    };
    let mut lists = lists(OWNER_SELF);
    assert_eq!(everyone(&lists), Some(2));
    assert!(lists.everyone(TEAM, ORIGIN, "another vault").is_none());

    // Another device keeps the same vault in one more store.
    let mut other = lists.status.vault_stores.as_ref().unwrap()[0].clone();
    other.team_id = "t_9x8c7v6b5n".into();
    other.shared = false;
    other.devices = vec![device("me")];
    lists.status.vault_stores.as_mut().unwrap().push(other);
    assert_eq!(everyone(&lists), Some(2));
    lists.status.vault_stores.as_mut().unwrap()[1].shared = true;
    assert_eq!(everyone(&lists), None);
}

const PASS: &str = "synthetic-transfer-relay-pass";

fn item(title: &str) -> ItemDraft {
    ItemDraft {
        title: title.into(),
        kind: CredentialKind::ApiKey,
        notes: String::new(),
        tags: Vec::new(),
        fields: vec![Field {
            name: "token".into(),
            value: SecretValue::new("SYNTH-transfer".into()),
            secret: true,
        }],
    }
}

/// An unlocked vault of the list that syncs with a team of its own on `relay`.
fn synced(
    host: &mut Host,
    data: &std::path::Path,
    relay: &FakeRelay,
    name: &str,
) -> (String, OwnerSession) {
    let path = data.join(format!("{name}.db"));
    let mut vault = Vault::create(&path, PASS).unwrap();
    vault.unlock(PASS).unwrap();
    let state = name.to_lowercase();
    let config = RelayConfig::in_data_dir(data, &path, &relay.url, &state);
    RelaySync::new(config)
        .create_team(&mut vault, name, &relay.team_code(), "Test Mac")
        .unwrap();
    let device = vault.relay_device().unwrap().unwrap();
    let id = host.vault_list.registry.add(name, &path, 1).unwrap();
    host.vault_list.registry.entry_mut(&id).unwrap().sync = Some(SyncLink::relay(
        &state,
        RelayLink::new(&device.relay_url, &device.team_id, device.device_id),
    ));
    let mut session = OwnerSession::new();
    session.install(vault, path);
    (id, session)
}

fn team(session: &OwnerSession) -> String {
    let device = session.with_vault(|vault| vault.relay_device().unwrap());
    device.unwrap().unwrap().team_id
}

#[test]
fn the_source_stays_on_this_mac_until_the_destination_synced() {
    let data = tempfile::tempdir().unwrap();
    let relay = FakeRelay::start();
    let mut host = Host::idle();
    host.vault_list.data_dir = data.path().to_owned();
    let (source, from) = synced(&mut host, data.path(), &relay, "Personal");
    let (destination, to) = synced(&mut host, data.path(), &relay, "Work");
    let versions =
        |relay: &FakeRelay| (relay.version_of(&team(&from)), relay.version_of(&team(&to)));
    let before = versions(&relay);
    let run = |host: &Host, id: &str, session: &OwnerSession| {
        let sync = host.transfer_sync(id, session).unwrap();
        let done = sync.run(&RelayWatch::default(), || false);
        host.end_transfer_sync(id);
        done
    };

    host.hold_transfer(1, &source, &destination);
    host.hold_transfer(2, &source, &destination);
    assert!(host.transfer_is_held(&source) && !host.transfer_is_held(&destination));
    // The changes of a commit.
    for session in [&from, &to] {
        session.with_vault(|vault| vault.add(item("Moved")).unwrap());
    }
    assert!(matches!(
        run(&host, &source, &from),
        TransferSynced::Failed(_)
    ));
    assert_eq!(versions(&relay), before);

    // An additional vault syncs, and its key leaves the memory.
    assert_eq!(run(&host, &destination, &to), TransferSynced::Synced);
    assert_eq!(versions(&relay), (before.0, before.1 + 1));
    assert!(!host.relay_of(&destination).unwrap().has_session());

    // Another transfer still holds the source.
    host.release_transfer(1);
    assert!(matches!(
        run(&host, &source, &from),
        TransferSynced::Failed(_)
    ));
    host.release_transfer(2);
    assert_eq!(run(&host, &source, &from), TransferSynced::Synced);
    assert_eq!(versions(&relay), (before.0 + 1, before.1 + 1));
}

#[test]
fn the_active_vault_is_synced_only_after_its_worker_sent_the_change() {
    let data = tempfile::tempdir().unwrap();
    let relay = FakeRelay::start();
    let mut host = Host::idle();
    host.vault_list.data_dir = data.path().to_owned();
    let (id, session) = synced(&mut host, data.path(), &relay, "Personal");
    host.vault_list.current = Some(id.clone());
    session.with_vault(|vault| vault.add(item("Moved")).unwrap());
    let before = relay.version_of(&team(&session));
    let sync = host.transfer_sync(&id, &session).unwrap();
    let run = || sync.run(&RelayWatch::default(), || false);
    assert_eq!(run(), TransferSynced::Worker);
    assert_eq!(relay.version_of(&team(&session)), before);

    // As the worker does it.
    host.relay_of(&id)
        .unwrap()
        .sync_shared(&session.shared_vault(), |_| true)
        .unwrap();
    assert_eq!(run(), TransferSynced::Synced);
}

#[test]
fn only_a_local_vault_or_an_account_store_can_name_its_people() {
    let data = tempfile::tempdir().unwrap();
    let relay = FakeRelay::start();
    let mut host = Host::idle();
    host.vault_list.data_dir = data.path().to_owned();
    let (id, session) = synced(&mut host, data.path(), &relay, "Personal");
    let store = |host: &Host| {
        session
            .with_vault(|vault| host.transfer_store(&id, vault))
            .unwrap()
            .0
    };
    // A relay without accounts: a device that never synced is not known.
    assert_eq!(store(&host), Link::Incomplete);
    let link = host.vault_list.registry.entry_mut(&id).unwrap();
    link.sync.as_mut().unwrap().relay.as_mut().unwrap().connect = true;
    assert!(matches!(store(&host), Link::Account { .. }));
    // The vault still has its row of a relay that the list does not know.
    host.vault_list.registry.entry_mut(&id).unwrap().sync = None;
    assert_eq!(store(&host), Link::Incomplete);
    session.with_vault(|vault| vault.remove_relay_device().unwrap());
    assert_eq!(store(&host), Link::Local);
    // A synced folder can have readers that never wrote.
    host.vault_list.registry.entry_mut(&id).unwrap().sync =
        Some(SyncLink::new("personal", data.path(), "Personal.apassy"));
    assert_eq!(store(&host), Link::Incomplete);
}
