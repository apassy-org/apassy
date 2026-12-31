//! A new vault on the iPhone, its removal, and its first iCloud file: every crash point
//! (`src/core/local_vault.rs`, `src/core/icloud.rs`). A crash is a child process that ends at
//! the named step, without the destructors of the call. Synthetic vaults in temporary folders.

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use apassy::contracts::CredentialKind;
use apassy::vault::{Field, ItemDraft, SecretValue, SyncScope, Vault};
use apassy_core::Core;
use serde_json::{Value, json};
use tempfile::TempDir;

const PASS: &str = "synthetic-home-passphrase";
const WORK_PASS: &str = "synthetic-work-passphrase";
const NEW_PASS: &str = "synthetic-new-passphrase";
const CRASHED: i32 = 86;

fn core(dir: &Path, role: &str) -> Core {
    Core::new(&json!({"data_dir": dir, "role": role, "device_name": "Test iPhone"}).to_string())
        .unwrap()
}

fn answer(core: &Core, request: Value) -> Value {
    serde_json::from_str(&core.call(&request.to_string())).unwrap()
}

fn call(core: &Core, request: Value) -> Value {
    let answer = answer(core, request);
    assert_eq!(answer["ok"], true, "{answer}");
    answer["result"].clone()
}

fn fails(core: &Core, request: Value) -> String {
    let answer = answer(core, request);
    assert_eq!(answer["ok"], false, "{answer}");
    answer["error"]["code"].as_str().unwrap().to_owned()
}

fn create(name: &str, pass: &str) -> Value {
    json!({"op": "create_local_vault", "name": name, "passphrase": pass})
}

fn id_of(answer: &Value) -> String {
    answer["vault"]["id"].as_str().unwrap().to_owned()
}

fn save(core: &Core, title: &str) -> Value {
    call(
        core,
        json!({"op": "save", "item": {"title": title, "kind": "login", "fields": [
            {"name": "username", "value": "synthetic", "secret": false},
            {"name": "password", "value": "synthetic-value", "secret": true}]}}),
    )
}

fn titles(core: &Core) -> Vec<String> {
    call(core, json!({"op": "items", "archived": "all"}))["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["title"].as_str().unwrap().to_owned())
        .collect()
}

fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

fn vault_file(dir: &Path, id: &str) -> PathBuf {
    dir.join("vaults").join(format!("{id}.apassy"))
}

fn listed(dir: &Path) -> Vec<String> {
    let Ok(text) = fs::read(dir.join("phone.json")) else {
        return Vec::new();
    };
    serde_json::from_slice::<Value>(&text).unwrap()["vaults"]
        .as_array()
        .unwrap()
        .iter()
        .map(|vault| vault["id"].as_str().unwrap().to_owned())
        .collect()
}

/// Exactly the listed vaults have a file, and no marker, state, or staging file is left.
fn assert_tidy(dir: &Path, context: &str) {
    let mut files: Vec<_> = names(&dir.join("vaults"))
        .into_iter()
        .filter(|name| !name.ends_with(".lock"))
        .collect();
    files.sort();
    let mut expected: Vec<_> = listed(dir)
        .iter()
        .map(|id| format!("{id}.apassy"))
        .collect();
    expected.sort();
    assert_eq!(files, expected, "{context}");
    for name in names(&dir.join("vaults")) {
        let file = name.trim_end_matches(".lock").to_owned();
        assert!(expected.contains(&file), "{context}: {name}");
    }
    assert!(names(&dir.join("sync")).is_empty(), "{context}");
    assert!(names(&dir.join("icloud-transfer")).is_empty(), "{context}");
}

/// Run `request` in a child process that ends at `step`. The child opens the vault first
/// when there is one.
fn crash(dir: &Path, step: &str, request: &Value) {
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "crash_child", "--nocapture", "--test-threads=1"])
        .env("APASSY_CRASH_DIR", dir)
        .env("APASSY_CRASH_STEP", step)
        .env("APASSY_CRASH_REQUEST", request.to_string())
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(CRASHED),
        "{step}: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Not a test of its own: the process that [`crash`] ends.
#[test]
fn crash_child() {
    let Ok(dir) = std::env::var("APASSY_CRASH_DIR") else {
        return;
    };
    let step = std::env::var("APASSY_CRASH_STEP").unwrap();
    let request: Value =
        serde_json::from_str(&std::env::var("APASSY_CRASH_REQUEST").unwrap()).unwrap();
    let phone = core(Path::new(&dir), "app");
    if !listed(Path::new(&dir)).is_empty() {
        call(&phone, json!({"op": "unlock", "passphrase": PASS}));
    }
    phone.set_test_steps(move |name| {
        if name == step {
            std::process::exit(CRASHED);
        }
        true
    });
    panic!("no crash: {}", answer(&phone, request));
}

const BEFORE_COMMIT: [&str; 6] = [
    "staged",
    "marked",
    "linked",
    "named",
    "opened",
    "list-write",
];

#[test]
fn create_crash_matrix() {
    let root = TempDir::new().unwrap();
    for (index, step) in BEFORE_COMMIT.iter().chain(&["list-written"]).enumerate() {
        let dir = root.path().join(format!("crash-{index}"));
        crash(&dir, step, &create("New", PASS));
        let committed = *step == "list-written";
        let phone = core(&dir, "app");
        assert_eq!(listed(&dir).len(), usize::from(committed), "{step}");
        assert_tidy(&dir, step);
        if committed {
            call(&phone, json!({"op": "unlock", "passphrase": PASS}));
            save(&phone, "After the crash");
        } else {
            // Nothing blocks the next try.
            call(&phone, create("Again", PASS));
        }
    }

    // A failure of each step before the commit, without a crash.
    let dir = root.path().join("failures");
    let phone = core(&dir, "app");
    for step in BEFORE_COMMIT {
        phone.set_test_steps(move |name| name != step);
        assert_eq!(fails(&phone, create("New", PASS)), "io", "{step}");
        assert!(listed(&dir).is_empty(), "{step}");
        assert_tidy(&dir, step);
    }
    // The rename worked and only its confirmation failed: the vault is there, and stays.
    phone.set_test_steps(|name| name != "list-written");
    let id = id_of(&call(&phone, create("Unsure", PASS)));
    phone.set_test_steps(|_| true);
    save(&phone, "Kept");
    phone.shutdown();
    let phone = core(&dir, "app");
    assert_eq!(listed(&dir), std::slice::from_ref(&id));
    call(&phone, json!({"op": "unlock", "passphrase": PASS}));
    assert_eq!(titles(&phone), ["Kept"]);
    assert_tidy(&dir, "unsure");
}

/// The list has its new name, but the folder never confirmed it, and a power loss brings the
/// earlier list back: the marker is still there, so no file stays without an entry.
#[test]
fn an_unconfirmed_list_that_goes_back_leaves_no_vault_file() {
    let root = TempDir::new().unwrap();
    let dir = root.path().join("phone");
    let phone = core(&dir, "app");
    let home = id_of(&call(&phone, create("Home", PASS)));
    let earlier = fs::read(dir.join("phone.json")).unwrap();
    phone.set_test_steps(|name| !matches!(name, "list-written" | "list-synced"));
    let new = id_of(&call(&phone, create("New", PASS)));
    assert_eq!(names(&dir.join("sync")).len(), 1);
    phone.shutdown();
    drop(phone);

    // The list stayed: so does the vault, and the marker ends.
    let kept = root.path().join("kept");
    fs::create_dir(&kept).unwrap();
    for folder in ["vaults", "sync"] {
        fs::create_dir(kept.join(folder)).unwrap();
        for name in names(&dir.join(folder)) {
            // The marker names the inode, so the copy needs the same file.
            fs::hard_link(dir.join(folder).join(&name), kept.join(folder).join(&name)).unwrap();
        }
    }
    fs::copy(dir.join("phone.json"), kept.join("phone.json")).unwrap();
    let phone = core(&kept, "app");
    assert_eq!(listed(&kept).len(), 2);
    assert!(vault_file(&kept, &new).exists());
    assert_tidy(&kept, "the new list");
    phone.shutdown();
    drop(phone);

    // A vault file with a second name does not open.
    fs::remove_dir_all(&kept).unwrap();
    fs::write(dir.join("phone.json"), earlier).unwrap();
    let phone = core(&dir, "app");
    assert_eq!(listed(&dir), std::slice::from_ref(&home));
    assert_tidy(&dir, "the earlier list");
    call(&phone, json!({"op": "unlock", "passphrase": PASS}));
}

#[test]
fn an_unknown_list_on_the_disk_never_deletes_the_new_vault() {
    let root = TempDir::new().unwrap();
    let dir = root.path().join("phone");
    let phone = core(&dir, "app");
    let list = dir.join("phone.json");
    // The list cannot be read after its rename: neither the vault nor its marker goes.
    let damaged = list.clone();
    phone.set_test_steps(move |name| {
        if name == "list-written" {
            fs::rename(&damaged, damaged.with_extension("kept")).unwrap();
            fs::write(&damaged, b"{").unwrap();
            return false;
        }
        true
    });
    assert_eq!(fails(&phone, create("New", PASS)), "io");
    phone.shutdown();
    assert_eq!(names(&dir.join("sync")).len(), 1);
    fs::rename(list.with_extension("kept"), &list).unwrap();
    let phone = core(&dir, "app");
    assert_eq!(listed(&dir).len(), 1);
    assert_tidy(&dir, "list is back");
    call(&phone, json!({"op": "unlock", "passphrase": PASS}));
}

#[test]
fn recovery_leaves_a_foreign_file_and_keeps_the_marker_while_a_file_cannot_go() {
    let root = TempDir::new().unwrap();
    let dir = root.path().join("foreign");
    crash(&dir, "named", &create("New", PASS));
    let vaults = dir.join("vaults");
    let file = vaults.join(
        names(&vaults)
            .into_iter()
            .find(|name| name.ends_with(".apassy"))
            .unwrap(),
    );
    // Another file, made while the first one still has its inode, takes the name.
    let other = root.path().join("other");
    fs::write(&other, b"foreign").unwrap();
    assert_ne!(
        fs::metadata(&other).unwrap().ino(),
        fs::metadata(&file).unwrap().ino()
    );
    fs::rename(&other, &file).unwrap();
    drop(core(&dir, "app"));
    assert_eq!(fs::read(&file).unwrap(), b"foreign");
    assert!(names(&dir.join("sync")).is_empty());

    let dir = root.path().join("stuck");
    crash(&dir, "named", &create("New", PASS));
    let vaults = dir.join("vaults");
    // The core sets the mode of its own folders at start, so the file itself refuses to go.
    let file = vaults.join(
        names(&vaults)
            .into_iter()
            .find(|name| name.ends_with(".apassy"))
            .unwrap(),
    );
    let held = Immutable::new(&file);
    drop(core(&dir, "app"));
    assert!(file.exists());
    assert_eq!(names(&dir.join("sync")).len(), 1, "the marker stays");
    drop(held);
    drop(core(&dir, "app"));
    assert_tidy(&dir, "the next start removes it");
}

/// A file with the immutable flag of the system: an unlink of it fails, until this drops.
struct Immutable(PathBuf);

impl Immutable {
    fn new(file: &Path) -> Self {
        assert!(Self::set(file, true), "the immutable flag of {file:?}");
        Self(file.to_owned())
    }

    /// On macOS the owner of a file sets the flag. Linux keeps it for root, so there the test
    /// needs `sudo` without a password, as the GitHub runners have it.
    fn set(file: &Path, on: bool) -> bool {
        let mut command = if cfg!(target_os = "macos") {
            let mut command = Command::new("/usr/bin/chflags");
            command.arg(if on { "uchg" } else { "nouchg" });
            command
        } else {
            let mut command = Command::new("sudo");
            command.args(["-n", "chattr", if on { "+i" } else { "-i" }]);
            command
        };
        command.arg(file).status().unwrap().success()
    }
}

impl Drop for Immutable {
    fn drop(&mut self) {
        let cleared = Self::set(&self.0, false);
        assert!(cleared || std::thread::panicking(), "the flag stays on");
    }
}

/// Two open vaults: "Home", unlocked with a kept passphrase, and "Work" beside it, active.
struct Pair {
    root: TempDir,
    dir: PathBuf,
    phone: Core,
    home: String,
    work: String,
}

impl Pair {
    fn new() -> Self {
        let root = TempDir::new().unwrap();
        let dir = root.path().join("phone");
        let phone = core(&dir, "app");
        let home = id_of(&call(&phone, create("Home", PASS)));
        save(&phone, "Home login");
        let work = id_of(&call(&phone, create("Work", WORK_PASS)));
        save(&phone, "Work login");
        call(&phone, json!({"op": "select", "vault_id": home}));
        call(
            &phone,
            json!({"op": "unlock", "passphrase": PASS, "keep": true}),
        );
        call(
            &phone,
            json!({"op": "multi_vault_unlock", "vault_id": work, "passphrase": WORK_PASS}),
        );
        call(
            &phone,
            json!({"op": "multi_vault_activate", "vault_id": work}),
        );
        Self {
            root,
            dir,
            phone,
            home,
            work,
        }
    }

    fn state(&self) -> Value {
        json!([
            call(&self.phone, json!({"op": "multi_vault_status"})),
            call(&self.phone, json!({"op": "info"})),
            fs::read_to_string(self.dir.join("phone.json")).unwrap(),
        ])
    }

    fn selected_in_file(&self) -> String {
        let text = fs::read(self.dir.join("phone.json")).unwrap();
        serde_json::from_slice::<Value>(&text).unwrap()["selected"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    fn transfer(&self, name: &str) -> PathBuf {
        let dir = self.dir.join("icloud-transfer").join("swift");
        fs::create_dir_all(&dir).unwrap();
        dir.join(name)
    }

    fn prepare(&self, id: &str, pass: &str, name: &str) -> (Value, PathBuf) {
        let output = self.transfer(name);
        let prepared = call(
            &self.phone,
            json!({"op": "icloud_publish_prepare", "vault_id": id, "passphrase": pass,
                   "output_path": output}),
        );
        (prepared, output)
    }
}

#[test]
fn create_preserves_session() {
    let pair = Pair::new();
    let before = pair.state();
    for (name, pass) in [
        ("", PASS),
        ("   ", PASS),
        ("line\nbreak", PASS),
        (&"x".repeat(41), PASS),
        ("Good", "too-short"),
    ] {
        assert_eq!(fails(&pair.phone, create(name, pass)), "invalid_input");
    }
    for step in BEFORE_COMMIT {
        pair.phone.set_test_steps(move |name| name != step);
        assert_eq!(fails(&pair.phone, create("New", PASS)), "io", "{step}");
        assert_eq!(pair.state(), before, "{step}");
        assert_eq!(titles(&pair.phone), ["Work login"], "{step}");
    }
    pair.phone.set_test_steps(|_| true);
    // The kept passphrase of the home vault is still there.
    call(&pair.phone, json!({"op": "suspend"}));
    assert_eq!(
        call(&pair.phone, json!({"op": "resume"}))["unlocked"],
        json!(true)
    );
    assert_eq!(titles(&pair.phone), ["Home login"]);

    // A creation that works opens alone, and is the vault of AutoFill in the first write.
    let forty = "ż".repeat(40);
    let new = id_of(&call(&pair.phone, create(&format!("  {forty} "), NEW_PASS)));
    assert_eq!(pair.selected_in_file(), new);
    let info = call(&pair.phone, json!({"op": "info"}));
    assert_eq!(info["vaults"][2]["name"], json!(forty));
    assert_eq!(
        call(&pair.phone, json!({"op": "multi_vault_status"})),
        json!({"home": new, "active": new, "open": [new]})
    );
}

#[test]
fn a_lock_during_a_creation_wins_before_the_commit() {
    let root = TempDir::new().unwrap();
    let dir = root.path().join("phone");
    let phone = Arc::new(core(&dir, "app"));
    for op in ["lock", "suspend"] {
        let other = Arc::clone(&phone);
        phone.set_test_steps(move |name| {
            // No mutex is held at this step.
            if name == "named" {
                call(&other, json!({"op": op}));
            }
            true
        });
        assert_eq!(fails(&phone, create("New", PASS)), "cancelled");
        assert!(listed(&dir).is_empty());
        assert_tidy(&dir, op);
    }
    phone.set_test_steps(|_| true);
}

#[test]
fn publish_preserves_home() {
    let pair = Pair::new();
    let (prepared, _) = pair.prepare(&pair.work, WORK_PASS, "output");
    let seen = pair.dir.join("phone.json");
    let home = pair.home.clone();
    pair.phone.set_test_steps(move |name| {
        // The first write already names the home vault.
        if name == "list-written" {
            let list: Value = serde_json::from_slice(&fs::read(&seen).unwrap()).unwrap();
            assert_eq!(list["selected"], json!(home));
        }
        true
    });
    let done = call(
        &pair.phone,
        json!({"op": "icloud_publish_complete", "vault_id": pair.work, "token": prepared["token"]}),
    );
    assert_eq!(done["vault"]["sync_source"], "icloud");
    assert_eq!(done["status"]["state"], "ok");
    assert_eq!(pair.selected_in_file(), pair.home);
    let extension = core(&pair.dir, "autofill");
    assert_eq!(
        call(&extension, json!({"op": "info"}))["selected"],
        json!(pair.home)
    );
    assert_eq!(
        call(&pair.phone, json!({"op": "info"}))["selected"],
        json!(pair.work)
    );
    assert!(pair.root.path().exists());
}

fn mac_draft(title: &str) -> ItemDraft {
    let field = |name: &str, value: &str, secret| Field {
        name: name.into(),
        value: SecretValue::new(value.into()),
        secret,
    };
    ItemDraft {
        title: title.to_owned(),
        kind: CredentialKind::Login,
        notes: String::new(),
        tags: vec![],
        fields: vec![
            field("username", "synthetic", false),
            field("password", "synthetic-mac-value", true),
        ],
    }
}

#[test]
fn publish_attach_roundtrip() {
    let pair = Pair::new();
    let id = pair.work.clone();
    let publish = |name: &str| pair.prepare(&id, WORK_PASS, name);
    let complete =
        |token: &Value| json!({"op": "icloud_publish_complete", "vault_id": id, "token": token});
    let attach = |input: &Path, name: &str| {
        json!({"op": "icloud_publish_attach", "vault_id": id, "input_path": input,
               "output_path": pair.transfer(name)})
    };

    // Only the selected vault, only with its passphrase.
    let output = pair.transfer("refused");
    for (vault, pass, code) in [
        (&pair.home, PASS, "invalid_input"),
        (&id, PASS, "wrong_passphrase"),
        (&id, "short", "wrong_passphrase"),
    ] {
        let request = json!({"op": "icloud_publish_prepare", "vault_id": vault,
                             "passphrase": pass, "output_path": output});
        assert_eq!(fails(&pair.phone, request), code);
        assert!(!output.exists());
    }

    // The desktop code opens the copy: the same vault, its content, no local data.
    let (first, copy) = publish("first");
    assert_eq!(
        first["output_sha256"],
        apassy::sync::file_sha256(&copy).unwrap()
    );
    let mac_file = pair.root.path().join("mac.apassy");
    let (mut mac, adopted) = Vault::adopt_sync_copy(&copy, &mac_file, WORK_PASS).unwrap();
    assert_eq!(adopted.identity.vault_id, id);
    mac.unlock(WORK_PASS).unwrap();
    assert!(mac.list_agents().unwrap().is_empty());

    // One token waits at a time, it works once, and a sync cannot take it.
    let (second, _) = publish("second");
    assert_eq!(
        fails(&pair.phone, complete(&first["token"])),
        "invalid_input"
    );
    let as_sync = json!({"op": "icloud_sync_complete", "vault_id": id, "token": second["token"]});
    assert_eq!(fails(&pair.phone, as_sync), "invalid_input");
    // A list that cannot be written leaves the vault local.
    pair.phone.set_test_steps(|name| name != "list-write");
    assert_eq!(fails(&pair.phone, complete(&second["token"])), "io");
    pair.phone.set_test_steps(|_| true);
    assert_eq!(fails(&pair.phone, complete(&second["token"])), "cancelled");
    let status = call(&pair.phone, json!({"op": "sync_status"}));
    assert_eq!(status["status"]["state"], "off");

    // The file of the first try is there, and both sides changed since.
    let item = mac.search("").unwrap()[0].clone();
    mac.update(item.id, item.revision, mac_draft("Mac version"))
        .unwrap();
    mac.add(mac_draft("Mac only")).unwrap();
    let row = call(&pair.phone, json!({"op": "items"}))["items"][0].clone();
    call(
        &pair.phone,
        json!({"op": "save", "id": row["id"], "revision": row["revision"], "item": {
            "title": "Phone version", "kind": "login", "fields": [
            {"name": "username", "value": "synthetic", "secret": false},
            {"name": "password", "value": "synthetic-value", "secret": true}]}}),
    );
    save(&pair.phone, "Phone only");
    let input = pair.transfer("input");
    mac.write_sync_copy(&input, "Test Mac").unwrap();
    let attached = call(&pair.phone, attach(&input, "merged"));
    assert_eq!(attached["write_required"], true);
    assert_eq!(attached["rekeyed"], false);
    // A change after the preparation keeps the status honest.
    save(&pair.phone, "Later");
    let done = call(&pair.phone, complete(&attached["token"]));
    assert_eq!(done["vault"]["sync_source"], "icloud");
    assert_eq!(done["status"]["state"], "pending");
    assert_eq!(done["status"]["merged"]["conflicts"], 1);
    let merged = titles(&pair.phone);
    for title in ["Mac only", "Phone only"] {
        assert!(merged.iter().any(|found| found == title), "{merged:?}");
    }
    let both = |titles: &[String]| {
        titles.iter().any(|title| title.contains("Mac version"))
            && titles.iter().any(|title| title.contains("Phone version"))
    };
    assert!(both(&merged), "{merged:?}");
    mac.merge_from(&pair.transfer("merged"), &SyncScope::vault())
        .unwrap();
    assert!(
        mac.search("")
            .unwrap()
            .iter()
            .any(|item| item.title == "Phone only")
    );
    // Published now: no second first copy.
    let again = json!({"op": "icloud_publish_prepare", "vault_id": id, "passphrase": WORK_PASS,
                       "output_path": pair.transfer("again")});
    assert_eq!(fails(&pair.phone, again), "invalid_input");
}

#[test]
fn an_attach_takes_no_other_vault_and_no_other_key() {
    let pair = Pair::new();
    let id = pair.work.clone();
    let before = titles(&pair.phone);
    let (_, copy) = pair.prepare(&id, WORK_PASS, "copy");
    let mut changed =
        Vault::adopt_sync_copy(&copy, &pair.root.path().join("changed.apassy"), WORK_PASS)
            .unwrap()
            .0;
    changed.unlock(WORK_PASS).unwrap();
    changed.change_passphrase(WORK_PASS, NEW_PASS).unwrap();
    changed.unlock(NEW_PASS).unwrap();
    changed.add(mac_draft("Under another key")).unwrap();
    let mut other = Vault::create(&pair.root.path().join("other.apassy"), WORK_PASS).unwrap();
    other.unlock(WORK_PASS).unwrap();
    let files = ["other-key", "other-vault", "garbage", "cut", "empty"].map(|f| pair.transfer(f));
    changed.write_sync_copy(&files[0], "Test Mac").unwrap();
    other.write_sync_copy(&files[1], "Test Mac").unwrap();
    fs::write(&files[2], vec![7u8; 8192]).unwrap();
    let whole = fs::read(&copy).unwrap();
    fs::write(&files[3], &whole[..whole.len() / 2]).unwrap();
    fs::write(&files[4], b"").unwrap();
    for file in &files {
        let request = json!({"op": "icloud_publish_attach", "vault_id": id, "input_path": file,
                             "output_path": pair.transfer("unused")});
        assert_eq!(fails(&pair.phone, request), "occupied", "{file:?}");
        assert_eq!(titles(&pair.phone), before);
        assert!(!pair.transfer("unused").exists());
    }
    // The key of the vault did not change.
    let check = json!({"op": "check_passphrase", "passphrase": WORK_PASS, "in_vault": id});
    assert_eq!(call(&pair.phone, check)["ok"], json!(true));

    // A lock ends a prepared publication.
    let (prepared, _) = pair.prepare(&id, WORK_PASS, "stale");
    call(&pair.phone, json!({"op": "lock"}));
    call(&pair.phone, json!({"op": "select", "vault_id": id}));
    call(
        &pair.phone,
        json!({"op": "unlock", "passphrase": WORK_PASS}),
    );
    let complete =
        json!({"op": "icloud_publish_complete", "vault_id": id, "token": prepared["token"]});
    assert_eq!(fails(&pair.phone, complete), "cancelled");
}

#[test]
fn remove_only_copy_recovery() {
    let pair = Pair::new();
    let before = pair.state();
    // `force` is about a relay. The refusal comes before a vault gets active.
    for vault in [&pair.home, &pair.work] {
        for force in [false, true] {
            let request = json!({"op": "remove_vault", "vault_id": vault, "force": force});
            assert_eq!(fails(&pair.phone, request), "only_copy");
        }
    }
    assert_eq!(pair.state(), before);
    pair.phone.shutdown();

    let (dir, home, work) = (&pair.dir, &pair.home, &pair.work);
    let remove = |id: &str| json!({"op": "remove_vault", "vault_id": id, "delete_only_copy": true});
    // A crash before the list changes keeps the vault whole.
    for step in ["removal-marked", "list-write"] {
        crash(dir, step, &remove(work));
        let phone = core(dir, "app");
        assert_eq!(listed(dir).len(), 2, "{step}");
        assert_tidy(dir, step);
        call(&phone, json!({"op": "select", "vault_id": work}));
        call(&phone, json!({"op": "unlock", "passphrase": WORK_PASS}));
        assert_eq!(titles(&phone), ["Work login"]);
        call(&phone, json!({"op": "select", "vault_id": home}));
    }
    // A failed write of the list, too.
    let phone = core(dir, "app");
    phone.set_test_steps(|name| name != "list-write");
    assert_eq!(fails(&phone, remove(work)), "io");
    assert_eq!(listed(dir).len(), 2);
    assert_tidy(dir, "failed write");
    drop(phone);

    // After the list, the next start finishes the removal.
    crash(dir, "list-written", &remove(work));
    assert!(vault_file(dir, work).exists());
    let phone = core(dir, "app");
    assert_eq!(listed(dir), std::slice::from_ref(home));
    assert_tidy(dir, "after the list");
    for step in ["unlisted", "deleted"] {
        let next = id_of(&call(&phone, create("Next", PASS)));
        call(&phone, json!({"op": "select", "vault_id": home}));
        crash(dir, step, &remove(&next));
        drop(core(dir, "app"));
        assert_eq!(listed(dir), std::slice::from_ref(home));
        assert_tidy(dir, step);
        // This core still has the earlier list in memory.
        assert_eq!(fails(&core(dir, "app"), remove(&next)), "no_vault");
        call(&phone, remove(&next));
    }

    // A file that cannot go is reported, and goes at the next start.
    let stuck = id_of(&call(&phone, create("Stuck", PASS)));
    let held = Immutable::new(&vault_file(dir, &stuck));
    assert_eq!(call(&phone, remove(&stuck))["files_left"], json!(true));
    drop(held);
    phone.shutdown();
    let phone = core(dir, "app");
    assert_tidy(dir, "stuck");

    // The list cannot be read after its write: nothing goes, and a second try works at once.
    let next = id_of(&call(&phone, create("Unsure", PASS)));
    let list = dir.join("phone.json");
    let damaged = list.clone();
    phone.set_test_steps(move |name| {
        if name == "list-written" {
            fs::rename(&damaged, damaged.with_extension("kept")).unwrap();
            fs::write(&damaged, b"{").unwrap();
            return false;
        }
        true
    });
    assert_eq!(fails(&phone, remove(&next)), "io");
    assert!(vault_file(dir, &next).exists());
    phone.set_test_steps(|_| true);
    fs::remove_file(&list).unwrap();
    let written: Value =
        serde_json::from_slice(&fs::read(list.with_extension("kept")).unwrap()).unwrap();
    assert_eq!(written["vaults"].as_array().unwrap().len(), 1);
    fs::rename(list.with_extension("kept"), &list).unwrap();
    call(&phone, remove(&next));
    assert_eq!(listed(dir), std::slice::from_ref(home));
    assert_tidy(dir, "second try");
    call(&phone, json!({"op": "select", "vault_id": home}));

    // An iCloud vault has its file elsewhere: the removal works as before.
    call(&phone, json!({"op": "unlock", "passphrase": PASS}));
    let output = pair.transfer("home");
    let prepared = call(
        &phone,
        json!({"op": "icloud_publish_prepare", "vault_id": home, "passphrase": PASS,
               "output_path": output}),
    );
    call(
        &phone,
        json!({"op": "icloud_publish_complete", "vault_id": home, "token": prepared["token"]}),
    );
    let removed = call(&phone, json!({"op": "remove_vault", "vault_id": home}));
    assert_eq!(removed, json!({"left_relay": true}));
    assert!(output.exists() && listed(dir).is_empty());
}
