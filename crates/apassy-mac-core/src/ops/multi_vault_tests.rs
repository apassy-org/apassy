use std::sync::Arc;

use apassy::host::{ConnectAccess, HostOptions};
use apassy::vault::Vault;

use super::*;

const PASS: &str = "synthetic vault passphrase";

/// A host with the vaults "A" (closed) and "B" (active and unlocked).
fn two_vaults(root: &Path) -> Mutex<Host> {
    let mut host = Host::start(
        Arc::new(|_| {}),
        HostOptions {
            data_dir: root.to_path_buf(),
            owner_socket: root.join("owner.sock"),
            browser_socket: root.join("browser.sock"),
            broker_socket: root.join("broker.sock"),
            start_broker: false,
            updates: false,
            question_feed: false,
            connect: ConnectAccess::Off,
            ..HostOptions::default()
        },
    )
    .unwrap();
    for name in ["A", "B"] {
        host.create_vault(name, PASS.to_owned().into(), false)
            .unwrap();
    }
    Mutex::new(host)
}

fn listed(host: &Mutex<Host>, name: &str) -> (String, PathBuf) {
    let host = host.lock().unwrap();
    let entry = host
        .registry()
        .entries()
        .iter()
        .find(|entry| entry.name == name)
        .unwrap();
    (entry.id.clone(), entry.path.clone())
}

fn opened(path: &Path) -> OwnerSession {
    let mut session = OwnerSession::new();
    session.open_file(path).unwrap();
    session.unlock(PASS).unwrap();
    session
}

fn code<T>(result: Result<T>) -> Option<&'static str> {
    result.err().map(|error| error.code)
}

fn open_count(state: &State) -> usize {
    state.guard().open.len()
}

#[test]
fn an_unlock_that_ends_in_another_active_session_adds_no_vault() {
    let dir = tempfile::tempdir().unwrap();
    let host = two_vaults(dir.path());
    let state = State::default();
    let (id, path) = listed(&host, "A");

    let pending = begin_unlock(&state, &host, id).ok().unwrap();
    let session = opened(&path);
    {
        let mut host = host.lock().unwrap();
        host.lock().unwrap();
        host.unlock_vault(PASS).unwrap();
    }
    assert_eq!(
        code(finish_unlock(&state, &host, pending, session)),
        Some("cancelled")
    );
    assert_eq!(open_count(&state), 0);
    // The refused session released the file.
    assert!(Vault::open(&path).is_ok());
}

#[test]
fn a_lock_or_a_quit_refuses_the_result_of_a_running_unlock() {
    let dir = tempfile::tempdir().unwrap();
    let host = two_vaults(dir.path());
    let (id, path) = listed(&host, "A");
    let ends: [fn(&State, &Mutex<Host>, &str); 3] = [
        |state, _, _| state.lock_all(),
        |state, host, id| assert_eq!(code(lock(state, host, id)), None),
        |state, _, _| state.stop(),
    ];
    for end in ends {
        let state = State::default();
        let pending = begin_unlock(&state, &host, id.clone()).ok().unwrap();
        let session = opened(&path);
        end(&state, &host, &id);
        assert_eq!(
            code(finish_unlock(&state, &host, pending, session)),
            Some("cancelled")
        );
        assert_eq!(open_count(&state), 0);
    }
}

#[test]
fn one_unlock_runs_at_a_time() {
    let dir = tempfile::tempdir().unwrap();
    let host = two_vaults(dir.path());
    let state = State::default();
    let (id, _) = listed(&host, "A");

    let pending = begin_unlock(&state, &host, id.clone()).ok().unwrap();
    assert_eq!(code(begin_unlock(&state, &host, id.clone())), Some("busy"));
    drop(pending);
    assert_eq!(code(begin_unlock(&state, &host, id)), None);
}

#[test]
fn a_tick_locks_every_vault_after_the_active_session_ends() {
    let dir = tempfile::tempdir().unwrap();
    let host = two_vaults(dir.path());
    let state = State::default();
    let (id, path) = listed(&host, "A");

    let pending = begin_unlock(&state, &host, id).ok().unwrap();
    assert_eq!(
        code(finish_unlock(&state, &host, pending, opened(&path))),
        None
    );
    state.tick(&host.lock().unwrap());
    assert_eq!(open_count(&state), 1);

    // The timer, sleep, and the CLI end the session in the host, without an operation here.
    host.lock().unwrap().lock().unwrap();
    state.tick(&host.lock().unwrap());
    assert_eq!(open_count(&state), 0);
    assert!(Vault::open(&path).is_ok());
}

#[test]
fn a_panic_with_the_vaults_locks_them() {
    let dir = tempfile::tempdir().unwrap();
    let host = two_vaults(dir.path());
    let state = State::default();
    let (id, path) = listed(&host, "A");
    let pending = begin_unlock(&state, &host, id).ok().unwrap();
    assert_eq!(
        code(finish_unlock(&state, &host, pending, opened(&path))),
        None
    );

    std::thread::scope(|scope| {
        let panicked = scope.spawn(|| {
            let _vaults = state.vaults.lock().unwrap();
            panic!("synthetic panic with the additional vaults");
        });
        assert!(panicked.join().is_err());
    });
    assert_eq!(open_count(&state), 0);
}

/// "A" is unlocked beside "B". Returns the ID and the unlock of "A".
fn unlocked_beside(state: &State, host: &Mutex<Host>) -> (String, String) {
    let (id, path) = listed(host, "A");
    let pending = begin_unlock(state, host, id.clone()).ok().unwrap();
    assert_eq!(
        code(finish_unlock(state, host, pending, opened(&path))),
        None
    );
    let unlock = unlock_of(state, &id);
    (id, unlock)
}

fn unlock_of(state: &State, id: &str) -> String {
    unlock_id(state.guard().open[id].session.epoch().unwrap())
}

fn activation(vault: &str, unlock: &str) -> Activate {
    let input = json!({
        "op": "multi_vault_activate", "vault": vault, "unlock_id": unlock,
    });
    parse(&input.to_string()).ok().unwrap()
}

fn is_locked(host: &Mutex<Host>) -> bool {
    host.lock().unwrap().session().is_locked()
}

#[test]
fn an_activation_keeps_the_other_vaults_and_a_tick_follows_the_new_session() {
    let dir = tempfile::tempdir().unwrap();
    let host = two_vaults(dir.path());
    let state = State::default();
    let (a, unlock) = unlocked_beside(&state, &host);
    let (b, b_path) = listed(&host, "B");

    assert_eq!(
        code(activate(&state, &host, &activation(&a, &unlock))),
        None
    );
    assert_eq!(active_id(&host.lock().unwrap()), Some(a.as_str()));
    assert!(!is_locked(&host));
    state.tick(&host.lock().unwrap());
    assert_eq!(state.guard().open.keys().collect::<Vec<_>>(), [&b]);

    // The timer, sleep, and the CLI lock the new active vault: the earlier one locks too.
    host.lock().unwrap().lock().unwrap();
    state.tick(&host.lock().unwrap());
    assert_eq!(open_count(&state), 0);
    assert!(Vault::open(&b_path).is_ok());
}

#[test]
fn an_activation_needs_the_unlock_that_the_owner_saw() {
    let dir = tempfile::tempdir().unwrap();
    let host = two_vaults(dir.path());
    let state = State::default();
    let (a, unlock) = unlocked_beside(&state, &host);
    let (b, _) = listed(&host, "B");
    let active = host.lock().unwrap().session().epoch();

    for (vault, unlock) in [
        (a.as_str(), "other"),
        (b.as_str(), unlock.as_str()),
        ("unknown", unlock.as_str()),
    ] {
        assert_eq!(
            code(activate(&state, &host, &activation(vault, unlock))),
            Some("changed")
        );
    }
    assert_eq!(host.lock().unwrap().session().epoch(), active);
    assert_eq!(open_count(&state), 1);

    // The unlock of the vault ended before the choice reached the core.
    assert_eq!(code(lock(&state, &host, &a)), None);
    assert_eq!(
        code(activate(&state, &host, &activation(&a, &unlock))),
        Some("changed")
    );
    assert_eq!(host.lock().unwrap().session().epoch(), active);
}

#[test]
fn a_lock_or_a_quit_before_an_activation_wins() {
    let dir = tempfile::tempdir().unwrap();
    let host = two_vaults(dir.path());
    let state = State::default();
    let (a, unlock) = unlocked_beside(&state, &host);

    state.stop();
    assert_eq!(
        code(activate(&state, &host, &activation(&a, &unlock))),
        Some("cancelled")
    );
    state.stopped.store(false, Ordering::Release);

    // The active vault locked, and no tick came yet.
    host.lock().unwrap().lock().unwrap();
    assert_eq!(
        code(activate(&state, &host, &activation(&a, &unlock))),
        Some("locked")
    );
    assert!(is_locked(&host));
    assert_eq!(open_count(&state), 0);
}

#[test]
fn an_activation_refuses_the_result_of_a_running_unlock() {
    let dir = tempfile::tempdir().unwrap();
    let host = two_vaults(dir.path());
    let c_path = {
        let mut host = host.lock().unwrap();
        host.create_vault("C", PASS.to_owned().into(), false)
            .unwrap();
        let path = host.session().location().unwrap().to_path_buf();
        let b = host
            .registry()
            .entries()
            .iter()
            .find(|entry| entry.name == "B")
            .unwrap()
            .path
            .clone();
        host.open_vault(&b).unwrap();
        host.unlock_vault(PASS).unwrap();
        path
    };
    let state = State::default();
    let (a, unlock) = unlocked_beside(&state, &host);
    let (c, _) = listed(&host, "C");

    let pending = begin_unlock(&state, &host, c).ok().unwrap();
    let session = opened(&c_path);
    assert_eq!(
        code(activate(&state, &host, &activation(&a, &unlock))),
        None
    );
    assert_eq!(
        code(finish_unlock(&state, &host, pending, session)),
        Some("cancelled")
    );
    assert_eq!(open_count(&state), 1, "only the earlier active vault");
}

/// A core with the vaults "Personal" (active) and "Work", both unlocked. Each one has a
/// credential with the ID and the revision that are returned.
fn core_with_equal_items(root: &Path) -> (crate::MacCore, u64, u64) {
    let core = crate::MacCore::new(
        &json!({"data_dir": root, "start_broker": false, "log_decisions": false}).to_string(),
        |_| {},
        None::<fn(apassy::host::owner_prompt::OwnerPromptEvent<'_>)>,
        None,
    )
    .unwrap();
    let mut items = Vec::new();
    for name in ["Work", "Personal"] {
        done(
            &core,
            None,
            json!({"op": "vault_create", "name": name, "passphrase": PASS, "touch_id": false}),
        );
        let item = done(&core, None, new_item("Same"));
        items.push((
            item["id"].as_u64().unwrap(),
            item["revision"].as_u64().unwrap(),
        ));
    }
    assert_eq!(items[0], items[1], "the vaults must have equal IDs");
    let work = vault_row(&core, "Work");
    done(
        &core,
        None,
        json!({"op": "multi_vault_unlock", "vault": work["id"], "passphrase": PASS}),
    );
    (core, items[0].0, items[0].1)
}

fn new_item(name: &str) -> Value {
    json!({
        "op": "item_create",
        "draft": {"kind": "custom", "name": name, "field_name": "key"},
        "secrets": {"custom_value": "73796e746865746963"},
    })
}

fn send(core: &crate::MacCore, unlock: Option<&str>, request: Value) -> Result<Value> {
    let fence = unlock.map_or_else(String::new, |id| json!({"in_vault": id}).to_string());
    match crate::ops::call(core, &format!("{fence}{request}"))? {
        Reply::Json(value) => Ok(value),
        Reply::Secret(_) => panic!("unexpected secret reply"),
    }
}

fn done(core: &crate::MacCore, unlock: Option<&str>, request: Value) -> Value {
    send(core, unlock, request).unwrap_or_else(|error| panic!("{}: {}", error.code, error.message))
}

fn vault_row(core: &crate::MacCore, name: &str) -> Value {
    done(core, None, json!({"op": "multi_vault_status"}))["vaults"]
        .as_array()
        .unwrap()
        .iter()
        .find(|vault| vault["name"] == name)
        .unwrap()
        .clone()
}

fn activate_row(vault: &Value) -> Value {
    json!({
        "op": "multi_vault_activate", "vault": vault["id"], "unlock_id": vault["unlock_id"],
    })
}

fn active_unlock(core: &crate::MacCore) -> String {
    done(core, None, json!({"op": "session"}))["unlock_id"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[test]
fn a_write_for_the_earlier_vault_does_not_reach_an_equal_item_of_the_new_one() {
    let dir = tempfile::tempdir_in("/private/tmp").unwrap();
    let (core, id, revision) = core_with_equal_items(dir.path());
    let earlier = active_unlock(&core);
    done(&core, None, activate_row(&vault_row(&core, "Work")));

    for request in [
        new_item("Other"),
        json!({"op": "agent_add", "name": "Other", "host": "codex"}),
        json!({"op": "agent_remove", "id": 1}),
        json!({"op": "device_remove", "id": "device", "watches": []}),
        json!({"op": "history_act", "id": 1, "view": "old", "button": "forget"}),
        json!({
            "op": "item_update", "id": id, "revision": revision,
            "draft": {"kind": "custom", "name": "Renamed", "field_name": "key"},
        }),
        json!({"op": "item_archive", "id": id, "revision": revision}),
        // These two go through the desk of owner checks, which takes the Host lock itself.
        json!({"op": "item_always_ask", "id": id, "revision": revision, "always_ask": true}),
        json!({"op": "item_delete", "id": id, "revision": revision}),
        json!({"op": "folder_create", "parent": null, "name": "Other"}),
        json!({"op": "folder_items_change", "changes": [{"id": id, "add": "unknown"}]}),
    ] {
        let op = request["op"].clone();
        assert_eq!(
            code(send(&core, Some(&earlier), request)),
            Some("changed"),
            "{op}"
        );
    }
    let list = done(
        &core,
        None,
        json!({"op": "items", "query": "", "kind": null}),
    );
    assert_eq!(list["items"].as_array().unwrap().len(), 1);
    assert_eq!(list["items"][0]["name"], "Same");
    assert_eq!(list["items"][0]["revision"], revision);

    // A request for the new active vault goes on, and a read needs no fence.
    let current = active_unlock(&core);
    done(&core, Some(&earlier), json!({"op": "item", "id": id}));
    done(
        &core,
        Some(&current),
        json!({"op": "item_archive", "id": id, "revision": revision}),
    );
}

#[test]
fn a_refused_activation_keeps_the_writes_of_the_active_vault() {
    let dir = tempfile::tempdir_in("/private/tmp").unwrap();
    let (core, id, revision) = core_with_equal_items(dir.path());
    let current = active_unlock(&core);
    let mut work = vault_row(&core, "Work");
    work["unlock_id"] = json!("0");
    assert_eq!(
        code(send(&core, None, activate_row(&work))),
        Some("changed")
    );
    done(
        &core,
        Some(&current),
        json!({"op": "item_archive", "id": id, "revision": revision}),
    );
}

#[test]
fn an_activation_waits_for_an_admitted_write_and_a_lock_does_not() {
    let dir = tempfile::tempdir_in("/private/tmp").unwrap();
    let (core, _, _) = core_with_equal_items(dir.path());
    let current = active_unlock(&core);
    let activation = activate_row(&vault_row(&core, "Work"));

    let admitted = core
        .domains
        .multi_vault
        .admit(&core.host, "item_archive", Some(&current))
        .ok()
        .unwrap();
    std::thread::scope(|scope| {
        let waiting = scope.spawn(|| code(send(&core, None, activation)));
        // The admission holds only the gate, so the lock ends while the activation waits.
        let session = done(&core, None, json!({"op": "lock"}));
        assert_eq!(session["state"], "locked");
        drop(admitted);
        assert_eq!(waiting.join().unwrap(), Some("locked"));
    });
    assert_eq!(
        code(send(&core, Some(&current), new_item("Late"))),
        Some("locked")
    );
}

#[test]
fn a_malformed_fence_is_refused() {
    for input in [
        r#"{"in_vault":""}{"op":"session"}"#,
        r#"{"in_vault":"not hex"}{"op":"session"}"#,
        r#"{"in_vault":"3f"#,
    ] {
        assert_eq!(code(split_fence(input)), Some("invalid_input"));
    }
    let plain = r#"{"op":"session"}"#;
    assert_eq!(split_fence(plain).ok(), Some((None, plain)));
}
