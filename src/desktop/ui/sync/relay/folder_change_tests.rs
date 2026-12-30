//! The last step of a change from a folder to Apassy Connect in the window
//! ([`DesktopApp::relay_changed_to_connect`]). Each test takes the good answer of the
//! copy from its thread, changes one thing, and only then gives the answer to the window.
//! The folder, the relay and Connect are local fakes; every value is synthetic.

use tempfile::TempDir;

use super::*;
use crate::connect::MemoryKeyStore;
use crate::desktop::fake_relay::FakeRelay;
use crate::desktop::ui::connect_tests::fake_connect::FakeConnect;
use crate::desktop::ui::connect_tests::fake_connect::backups::FakeBackup;
use crate::desktop::ui::connect_tests::{create_account, until};
use crate::desktop::ui::{SettingsSection, open_settings, start};
use crate::sync::{SignedHead, encode_b64u};

const PASS: &str = "folder-change-pass-ok";
/// The vault session, the sync setting or the account changed before the save.
const PLACE_CHANGED: &str = "The vault or its synced copy changed. Try again.";

/// A window whose vault syncs through a folder, with an account on Apassy Connect.
struct Window {
    dir: TempDir,
    relay: Arc<FakeRelay>,
    connect: FakeConnect,
    app: DesktopApp,
    account: String,
    id: String,
    link: SyncLink,
}

fn window() -> Window {
    let dir = TempDir::new().expect("temp dir");
    let relay = Arc::new(FakeRelay::start());
    let connect = FakeConnect::with_relay(Arc::clone(&relay) as _);
    let ctx = egui::Context::default();
    let mut app = DesktopApp::new();
    app.load_vault_list(dir.path().join("mac"), true);
    app.sync.offered = true;
    app.vault_name_input = "Personal".to_owned();
    app.owner_ui.passphrase.push_str(PASS);
    app.owner_ui.passphrase_confirm.push_str(PASS);
    start::create_vault(&mut app, &ctx);
    assert!(!app.host.session.is_locked(), "{}", app.status_text);
    let id = app.host.vault_list.current.clone().expect("open vault");
    app.sync_enable(&id, &dir.path().join("folder"))
        .expect("folder sync");

    let data = dir.path().join("data");
    std::fs::create_dir_all(&data).expect("data dir");
    app.connect_configure(Some(Arc::new(MemoryKeyStore::new())), Some(data));
    app.ui.connect.live.origin = Some(connect.url.clone());
    open_settings(&mut app, SettingsSection::Connect);
    let account = create_account(&ctx, &mut app, "Synthetic");
    connect.entitle(&account);
    let output = ctx.run_ui(egui::RawInput::default(), |ui| {
        crate::desktop::ui::connect::live::act(
            &mut app,
            ui.ctx(),
            crate::desktop::ui::connect::Action::SignIn,
        );
    });
    output.drop_without_applying_deltas();
    until(&ctx, &mut app, "the plan", |app| {
        app.connect_sync_available()
    });
    let link = link_of(&app, &id).expect("sync is on");
    Window {
        dir,
        relay,
        connect,
        app,
        account,
        id,
        link,
    }
}

fn link_of(app: &DesktopApp, id: &str) -> Option<SyncLink> {
    let entry = app.host.vault_list.registry.get(id).expect("entry");
    entry.sync.clone()
}

impl Window {
    /// Copy the vault to Connect with a confirmed backup, and keep the answer back from
    /// the window. The thread took the changes in the folder.
    fn copied(&mut self) -> ConnectChange {
        self.app.relay_enable_connect(&self.id).expect("turn on");
        let deadline = Instant::now() + Duration::from_secs(20);
        while self.connect.count("GET /v1/account/backups/") == 0 {
            assert!(Instant::now() < deadline, "no backup was asked for");
            std::thread::sleep(Duration::from_millis(10));
        }
        self.keep_pushed();
        loop {
            let jobs = &mut self.app.sync.relay.jobs;
            let at = jobs
                .iter()
                .position(|running| running.job == Job::TurnOn)
                .expect("the copy runs");
            match jobs[at].task.poll() {
                TaskPoll::Waiting => {
                    assert!(Instant::now() < deadline, "the copy did not end");
                    std::thread::sleep(Duration::from_millis(10));
                }
                TaskPoll::Done(Reply::ChangedToConnect(change)) => {
                    jobs.remove(at);
                    if let Err(text) = &change.result {
                        panic!("the copy failed: {text}");
                    }
                    assert!(self.has_staged_state(), "the new state waits");
                    return *change;
                }
                TaskPoll::Done(_) | TaskPoll::Lost => panic!("another answer"),
            }
        }
    }

    /// Connect keeps the pushed state as a backup version.
    fn keep_pushed(&self) {
        let vault_id = self
            .app
            .host
            .session
            .with_vault(|vault| vault.sync_identity())
            .expect("open")
            .expect("identity")
            .vault_id;
        let team = self
            .connect
            .store_of(&self.account, &vault_id)
            .expect("a store");
        let stored = self.relay.heads_of(&team).pop().expect("a head");
        let (_, signer) = self
            .relay
            .team_devices(&team)
            .into_iter()
            .find(|(device, _)| *device == stored.device_id)
            .expect("the signer");
        let head = SignedHead::from_wire(
            &encode_b64u(stored.text.as_bytes()),
            &encode_b64u(&stored.signature),
        )
        .expect("a signed head");
        let fields = head.fields.clone();
        self.connect.add_backup(
            &self.account,
            FakeBackup {
                backup_id: "bak_aaaaaaaaaa".to_owned(),
                vault_id: fields.vault_id,
                name: "Personal".to_owned(),
                team_id: fields.team_id,
                version: fields.version,
                size: fields.size,
                snapshot_sha256: fields.snapshot_sha256,
                pushed_at: fields.time,
                head: head.head_b64u(),
                signature: head.signature_b64u(),
                signer_key: encode_b64u(&signer),
                signer_device: None,
                signer_account: None,
                bytes: Vec::new(),
                served_head: None,
            },
        );
    }

    fn sync_dir(&self) -> PathBuf {
        self.app.host.vault_list.data_dir.join("sync")
    }

    /// Whether a state file of the new place is there, published or not.
    fn has_staged_state(&self) -> bool {
        std::fs::read_dir(self.sync_dir())
            .expect("sync folder")
            .flatten()
            .any(|file| file.file_name().to_string_lossy().starts_with("mac-"))
    }

    fn saved_link(&self) -> Option<SyncLink> {
        let saved = Registry::read(&self.app.host.vault_list.data_dir)
            .expect("read")
            .expect("list");
        saved.get(&self.id).expect("entry").sync.clone()
    }

    /// The folder is the place of the vault as before, here and in the saved list, and the
    /// state of the new place is gone.
    fn assert_folder_stays(&self) {
        assert_eq!(link_of(&self.app, &self.id).as_ref(), Some(&self.link));
        assert_eq!(self.saved_link().as_ref(), Some(&self.link));
        let state = self.sync_dir().join(format!("{}.json", self.link.state));
        assert!(state.is_file(), "the state of the folder sync stays");
        assert!(!self.has_staged_state(), "the new state goes");
    }
}

#[test]
fn an_unchanged_folder_changes_to_connect() {
    let mut window = window();
    let change = window.copied();
    let id = window.id.clone();
    window.app.relay_changed_to_connect(&id, change);
    let link = link_of(&window.app, &id);
    assert!(
        link.as_ref()
            .and_then(|link| link.relay.as_ref())
            .is_some_and(|relay| relay.connect),
        "{}",
        window.app.status_text
    );
    assert_eq!(window.saved_link(), link);
}

/// Regression: another computer writes the synced file after the copy on the thread and
/// before the window saves Connect as the new place.
#[test]
fn a_file_that_changes_before_the_save_keeps_the_folder() {
    let mut window = window();
    let change = window.copied();
    let file = window.link.folder.join(&window.link.file);
    let other = b"synthetic copy of another computer";
    std::fs::write(&file, other).expect("write");
    let id = window.id.clone();
    window.app.relay_changed_to_connect(&id, change);
    assert!(
        window
            .app
            .status_text
            .contains("The synced file changed in the meantime"),
        "{}",
        window.app.status_text
    );
    window.assert_folder_stays();
    assert_eq!(std::fs::read(&file).expect("read"), other);
    let row = window
        .app
        .host
        .session
        .with_vault(|vault| vault.relay_device());
    assert!(row.expect("open").expect("read").is_none(), "no store row");
}

#[test]
fn a_lock_before_the_save_keeps_the_folder() {
    let mut window = window();
    let change = window.copied();
    window.app.lock_vault(Some(&egui::Context::default()));
    assert!(window.app.host.session.is_locked());
    let id = window.id.clone();
    window.app.relay_changed_to_connect(&id, change);
    assert_eq!(window.app.status_text, PLACE_CHANGED);
    window.assert_folder_stays();
}

#[test]
fn a_new_session_before_the_save_keeps_the_folder() {
    let mut window = window();
    let change = window.copied();
    let ctx = egui::Context::default();
    window.app.lock_vault(Some(&ctx));
    window.app.owner_ui.passphrase.push_str(PASS);
    start::unlock_with_passphrase(&mut window.app, &ctx);
    assert!(
        !window.app.host.session.is_locked(),
        "{}",
        window.app.status_text
    );
    let id = window.id.clone();
    window.app.relay_changed_to_connect(&id, change);
    assert_eq!(window.app.status_text, PLACE_CHANGED);
    window.assert_folder_stays();
}

#[test]
fn an_account_that_closes_before_the_save_keeps_the_folder() {
    let mut window = window();
    let change = window.copied();
    window.app.connect_session().close();
    let id = window.id.clone();
    window.app.relay_changed_to_connect(&id, change);
    assert_eq!(window.app.status_text, PLACE_CHANGED);
    window.assert_folder_stays();
}

#[test]
fn a_sync_that_turns_off_before_the_save_stays_off() {
    let mut window = window();
    let change = window.copied();
    let id = window.id.clone();
    window.app.sync_disable(&id).expect("sync was on");
    window.app.relay_changed_to_connect(&id, change);
    assert_eq!(window.app.status_text, PLACE_CHANGED);
    assert_eq!(link_of(&window.app, &id), None);
    assert_eq!(window.saved_link(), None);
    assert!(!window.has_staged_state(), "the new state goes");
}

/// Regression: a folder sync runs when the answer comes, and the file changes while the
/// window waits for it. The look at the file and the save are under the same hold of the
/// lock, so the window sees that change.
#[test]
fn a_file_that_changes_while_the_window_waits_for_a_sync_keeps_the_folder() {
    let mut window = window();
    let change = window.copied();
    let file = window.link.folder.join(&window.link.file);
    let op = window.app.host.sync.worker.op_lock();
    let (held, wait_held) = std::sync::mpsc::channel();
    let other = std::thread::spawn(move || {
        let _op = lock(&op);
        held.send(()).expect("the test waits");
        std::thread::sleep(Duration::from_millis(300));
        std::fs::write(&file, b"synthetic copy of another computer").expect("write");
    });
    wait_held.recv().expect("the lock is held");
    let id = window.id.clone();
    window.app.relay_changed_to_connect(&id, change);
    other.join().expect("the other sync");
    let text = &window.app.status_text;
    assert!(
        text.contains("The synced file changed in the meantime"),
        "{text}"
    );
    window.assert_folder_stays();
    // The window gave the lock back.
    let op = window.app.host.sync.worker.op_lock();
    assert!(op.try_lock().is_ok());
}

/// Regression: a missing file was "no change to lose".
#[test]
fn a_file_that_is_gone_before_the_save_keeps_the_folder() {
    let mut window = window();
    let change = window.copied();
    let file = window.link.folder.join(&window.link.file);
    std::fs::remove_file(&file).expect("remove");
    let id = window.id.clone();
    window.app.relay_changed_to_connect(&id, change);
    let text = &window.app.status_text;
    assert!(text.contains("is gone from its folder"), "{text}");
    window.assert_folder_stays();
    assert!(!file.exists(), "the change wrote no file");
}

/// Regression: a folder sync of the window during the copy makes the file "up to date"
/// again, but the confirmed copy does not have what that sync did.
#[test]
fn a_folder_sync_during_the_copy_keeps_the_folder() {
    let mut window = window();
    let change = window.copied();
    let file = window.link.folder.join(&window.link.file);
    std::fs::remove_file(&file).expect("remove");
    let added = window.app.host.session.with_vault(|vault| {
        vault.add(crate::vault::ItemDraft {
            title: "Late entry".to_owned(),
            kind: crate::contracts::CredentialKind::ApiKey,
            notes: String::new(),
            tags: Vec::new(),
            fields: vec![crate::vault::Field {
                name: "token".to_owned(),
                value: crate::vault::SecretValue::new("synthetic-late".to_owned()),
                secret: true,
            }],
        })
    });
    added.expect("open").expect("add");
    window.app.sync_now();
    assert!(file.is_file(), "{}", window.app.status_text);
    let id = window.id.clone();
    window.app.relay_changed_to_connect(&id, change);
    let text = &window.app.status_text;
    assert!(
        text.contains("The synced file changed in the meantime"),
        "{text}"
    );
    window.assert_folder_stays();
}

#[test]
fn a_new_passphrase_before_the_save_keeps_the_folder() {
    let mut window = window();
    let change = window.copied();
    let new = "folder-change-pass-new-ok";
    let session = &mut window.app.host.session;
    session.change_passphrase(PASS, new, new).expect("change");
    let id = window.id.clone();
    window.app.relay_changed_to_connect(&id, change);
    assert_eq!(window.app.status_text, PLACE_CHANGED);
    window.assert_folder_stays();
}

#[test]
fn another_folder_before_the_save_stays_the_place() {
    let mut window = window();
    let change = window.copied();
    let id = window.id.clone();
    let folder = window.dir.path().join("folder-2");
    window.app.sync_enable(&id, &folder).expect("folder sync");
    window.link = link_of(&window.app, &id).expect("sync is on");
    assert_eq!(window.link.folder, folder);
    window.app.relay_changed_to_connect(&id, change);
    assert_eq!(window.app.status_text, PLACE_CHANGED);
    window.assert_folder_stays();
}

/// Regression: a pasted link of a vault store took the vault out of its folder without the
/// steps of the change.
#[test]
fn a_pasted_link_of_a_store_does_not_take_the_vault_out_of_its_folder() {
    let mut window = window();
    // The store of the vault is at Connect; the change itself did not end.
    drop(window.copied());
    let vault = window.app.host.session.with_vault(|v| v.sync_identity());
    let vault_id = vault.expect("open").expect("identity").vault_id;
    let team = window
        .connect
        .store_of(&window.account, &vault_id)
        .expect("a store");
    window.app.sync.relay.link_input = format!(
        "{}/link#apassy_lnk_{team}_{}",
        window.connect.url,
        "ab".repeat(32)
    );
    let id = window.id.clone();
    window.app.relay_join_request(Some(id), None);
    window.app.relay_settle_for_test();
    assert_eq!(
        window.app.sync.relay.join_error.as_deref(),
        Some(CONNECT_LINK_IN_FOLDER)
    );
    window.assert_folder_stays();
}
