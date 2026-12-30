//! Headless tests of sync through a folder (ADR 0014) and through the Apassy relay (ADR
//! 0022) in the app. Synthetic values only. Temporary folders stand in for iCloud Drive
//! and Dropbox, the in-process fake relay of the engine tests stands in for the relay on
//! 127.0.0.1, and each "Mac" is an app with its own data directory. No test touches a
//! real synced folder or the network.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use eframe::egui::{self, Pos2, RawInput, Rect, Vec2};
use tempfile::TempDir;
use zeroize::Zeroizing;

use super::start::{self, Step};
use super::sync::{SyncSheet, UiStatus};
use super::vaults::VaultSheet;
use super::{Sheet, draw};
use crate::broker::approvals::PendingRun;
use crate::desktop::owner_store::SecretForm;
use crate::desktop::sync_worker::{CHECK_EVERY, SETTLE};
use crate::desktop::{DesktopApp, ItemDraft};
use crate::sync::SyncFolder;
use crate::vault::{ActivityDecision, NewActivity};

use crate::desktop::fake_relay;

const PASS: &str = "sync-ui-pass-ok";
const NEW_PASS: &str = "sync-ui-pass-new";
const OTHER_PASS: &str = "sync-ui-other-pass";
const CANARY: &str = "sync-ui-token-canary";
const SIZE: Vec2 = Vec2::new(1280.0, 2400.0);

/// A temporary iCloud Drive and Dropbox, each with its Apassy folder (not created yet).
struct Folders {
    root: TempDir,
    icloud: PathBuf,
    dropbox: PathBuf,
}

fn folders() -> Folders {
    let root = TempDir::new().expect("temp dir");
    let icloud_drive = root
        .path()
        .join("Mobile Documents")
        .join("com~apple~CloudDocs");
    let dropbox_root = root.path().join("Dropbox");
    fs::create_dir_all(&icloud_drive).expect("icloud drive");
    fs::create_dir_all(&dropbox_root).expect("dropbox");
    Folders {
        icloud: icloud_drive.join("Apassy"),
        dropbox: dropbox_root.join("Apassy"),
        root,
    }
}

impl Folders {
    /// One Mac: an app with the data directory `<root>/<name>` and these folders.
    fn mac(&self, name: &str) -> DesktopApp {
        let mut app = DesktopApp::new();
        app.load_vault_list(self.root.path().join(name), true);
        app.sync.offered = true;
        app.sync.icloud = Some(self.icloud.clone());
        app.sync.folders = vec![
            SyncFolder {
                label: "iCloud Drive".to_owned(),
                path: self.icloud.clone(),
            },
            SyncFolder {
                label: "Dropbox".to_owned(),
                path: self.dropbox.clone(),
            },
        ];
        app
    }
}

/// Three frames of the whole app. Returns the painted text of the last frame.
fn frames(app: &mut DesktopApp) -> String {
    let ctx = egui::Context::default();
    let mut text = String::new();
    for _ in 0..3 {
        let input = RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, SIZE)),
            ..Default::default()
        };
        let output = ctx.run_ui(input, |ui| draw(app, ui));
        text.clear();
        for clipped in &output.shapes {
            collect(&clipped.shape, &mut text);
        }
        output.drop_without_applying_deltas();
    }
    text
}

fn collect(shape: &egui::Shape, out: &mut String) {
    match shape {
        egui::Shape::Text(text) => {
            out.push_str(text.galley.text());
            out.push('\n');
        }
        egui::Shape::Vec(nested) => nested.iter().for_each(|inner| collect(inner, out)),
        _ => {}
    }
}

/// Create a vault on the Create screen, with sync in `folder` or off.
fn create(app: &mut DesktopApp, name: &str, pass: &str, folder: Option<&PathBuf>) {
    let ctx = egui::Context::default();
    app.vault_name_input = name.to_owned();
    app.owner_ui.passphrase.push_str(pass);
    app.owner_ui.passphrase_confirm.push_str(pass);
    app.sync.create_folder = folder.cloned();
    start::create_vault(app, &ctx);
    assert!(
        !app.host.session.is_locked(),
        "create failed: {}",
        app.status_text
    );
}

fn add_item(app: &mut DesktopApp, name: &str, token: &str) {
    let mut secrets = SecretForm::default();
    secrets.token = token.to_owned();
    app.host
        .session
        .add(
            &ItemDraft {
                name: name.to_owned(),
                ..ItemDraft::default()
            },
            &secrets,
        )
        .expect("add");
}

fn names(app: &DesktopApp) -> Vec<String> {
    let mut names: Vec<String> = app
        .host
        .session
        .search("")
        .expect("search")
        .into_iter()
        .map(|row| row.name)
        .collect();
    names.sort();
    names
}

fn current_id(app: &DesktopApp) -> String {
    app.host.vault_list.current.clone().expect("open vault")
}

fn lock(app: &mut DesktopApp) {
    let ctx = egui::Context::default();
    app.lock_vault(Some(&ctx));
    assert!(app.host.session.is_locked());
}

fn unlock(app: &mut DesktopApp, pass: &str) {
    let ctx = egui::Context::default();
    app.owner_ui.passphrase.push_str(pass);
    start::unlock_with_passphrase(app, &ctx);
    assert!(
        !app.host.session.is_locked(),
        "unlock failed: {}",
        app.status_text
    );
}

/// Mac B opens the synced file `file` with the name "Personal" and unlocks it.
fn open_synced(app: &mut DesktopApp, file: &Path, pass: &str) {
    app.vault_name_input = "Personal".to_owned();
    app.owner_ui.passphrase.push_str(pass);
    app.sync_open_vault(file, None);
    assert!(
        !app.host.session.is_locked(),
        "open failed: {}",
        app.status_text
    );
}

/// Mac A creates "Personal" synced in iCloud Drive; Mac B opens it. Both unlocked.
fn two_macs(folders: &Folders) -> (DesktopApp, DesktopApp) {
    let mut a = folders.mac("mac-a");
    create(&mut a, "Personal", PASS, Some(&folders.icloud));
    add_item(&mut a, "Alpha", "SYNTH-alpha");
    lock(&mut a);
    unlock(&mut a, PASS);
    let mut b = folders.mac("mac-b");
    open_synced(&mut b, &folders.icloud.join("Personal.apassy"), PASS);
    (a, b)
}

#[test]
fn create_with_sync_writes_the_file_and_settings_shows_the_status() {
    let folders = folders();
    let mut app = folders.mac("mac-a");
    let text = frames(&mut app);
    assert!(
        text.contains(concat!("Use a vault from another ", crate::computer!())),
        "{text}"
    );
    app.ui.start = Step::Create;
    let text = frames(&mut app);
    assert!(text.contains("Sync"), "{text}");
    assert!(text.contains("Off"), "sync is off by default: {text}");

    create(&mut app, "Personal", PASS, Some(&folders.dropbox));
    assert!(
        app.status_text.contains("Folder sync is on for Dropbox"),
        "{}",
        app.status_text
    );
    let file = folders.dropbox.join("Personal.apassy");
    assert!(file.is_file());
    let id = current_id(&app);
    let entry = app
        .host
        .vault_list
        .registry
        .get(&id)
        .expect("entry")
        .clone();
    assert_eq!(entry.sync_file(), Some(file.clone()));
    let listed = crate::vaults::Registry::read(&app.host.vault_list.data_dir)
        .expect("read")
        .expect("list");
    assert_eq!(
        listed.get(&id).and_then(|entry| entry.sync_file()),
        Some(file)
    );

    super::open_settings(&mut app, super::SettingsSection::Vault);
    let text = frames(&mut app);
    for expected in [
        "Sync",
        "Saved to sync folder",
        "Personal.apassy",
        "Dropbox",
        "Sync Now",
    ] {
        assert!(text.contains(expected), "{expected}: {text}");
    }
    assert!(!text.contains(CANARY));
}

#[test]
fn the_sync_picker_turns_on_moves_and_turns_off() {
    let folders = folders();
    let mut app = folders.mac("mac-a");
    create(&mut app, "Personal", PASS, None);
    assert!(!folders.icloud.exists() && !folders.dropbox.exists());
    let id = current_id(&app);
    super::open_settings(&mut app, super::SettingsSection::Vault);
    let text = frames(&mut app);
    assert!(text.contains("Sync is off."), "{text}");

    let text = app.sync_enable(&id, &folders.icloud).expect("iCloud");
    assert!(text.contains("iCloud Drive"), "{text}");
    assert!(folders.icloud.join("Personal.apassy").is_file());

    // "Choose folder…" with a typed folder moves the sync there.
    app.ui.sheet = Some(Sheet::Vault(VaultSheet::Sync(SyncSheet::ChooseFolder {
        id: id.clone(),
    })));
    let text = frames(&mut app);
    assert!(text.contains("Sync “Personal” with a folder"), "{text}");
    let share = folders.root.path().join("Share").join("Vaults");
    fs::create_dir_all(share.parent().expect("parent")).expect("share");
    app.sync_enable(&id, &share).expect("share");
    assert!(share.join("Personal.apassy").is_file());
    let entry = app
        .host
        .vault_list
        .registry
        .get(&id)
        .expect("entry")
        .clone();
    assert_eq!(entry.sync.as_ref().expect("link").folder, share);
    assert!(
        folders.icloud.join("Personal.apassy").is_file(),
        "the old synced copy stays"
    );
    assert!(
        app.sync_enable(&id, std::path::Path::new("relative"))
            .is_err()
    );

    app.ui.sheet = Some(Sheet::Vault(VaultSheet::Sync(SyncSheet::TurnOff {
        id: id.clone(),
    })));
    let text = frames(&mut app);
    assert!(text.contains("Stop syncing “Personal”?"), "{text}");
    let (folder, file) = app.sync_disable(&id).expect("was on");
    assert_eq!((folder, file.as_str()), (share.clone(), "Personal.apassy"));
    assert!(
        app.host
            .vault_list
            .registry
            .get(&id)
            .expect("entry")
            .sync
            .is_none()
    );
    assert!(
        !app.host
            .vault_list
            .data_dir
            .join("sync")
            .join(format!("{id}.json"))
            .exists(),
        "the sync state goes"
    );
    // A lock after "off" does not write the synced file.
    let before = fs::read(share.join("Personal.apassy")).expect("file");
    add_item(&mut app, "After off", "SYNTH-off");
    lock(&mut app);
    assert_eq!(
        fs::read(share.join("Personal.apassy")).expect("file"),
        before
    );
}

#[test]
fn unlock_merges_before_the_list_and_a_lock_pushes() {
    let folders = folders();
    let (mut a, mut b) = two_macs(&folders);
    assert_eq!(names(&b), vec!["Alpha"]);
    // A locks first; B's change comes after, so A merges it at the unlock.
    lock(&mut a);
    add_item(&mut b, "From B", "SYNTH-b");
    lock(&mut b);
    unlock(&mut a, PASS);
    assert!(
        a.status_text.contains("Sync brought 1 changed credential"),
        "{}",
        a.status_text
    );
    assert_eq!(names(&a), vec!["Alpha", "From B"]);

    // Touch ID unlock syncs too: its key is the passphrase.
    lock(&mut a);
    unlock(&mut b, PASS);
    add_item(&mut b, "From B again", "SYNTH-b2");
    lock(&mut b);
    let ctx = egui::Context::default();
    a.owner.unlock.check_generation = Some(a.host.session.owner_window.generation());
    a.finish_touch_id_unlock(Ok(Zeroizing::new(PASS.to_owned())), &ctx);
    assert!(!a.host.session.is_locked(), "{}", a.status_text);
    assert!(names(&a).contains(&"From B again".to_owned()));
}

#[test]
fn a_change_syncs_after_a_pause_and_a_changed_file_merges_while_unlocked() {
    let folders = folders();
    let (mut a, mut b) = two_macs(&folders);
    let file = folders.icloud.join("Personal.apassy");
    let before = fs::read(&file).expect("file");
    add_item(&mut a, "Edited", "SYNTH-edit");
    a.sync_tick_for_test(Instant::now());
    assert!(a.sync_change_waits_for_test(), "the worker sees the change");
    assert_eq!(
        fs::read(&file).expect("file"),
        before,
        "not yet: the change settles"
    );
    // Seven seconds later the change syncs.
    a.sync_force_settled_for_test(Instant::now() - Duration::from_secs(10));
    a.sync_tick_for_test(Instant::now());
    assert_ne!(fs::read(&file).expect("file"), before);

    // Mac B merges the changed file on its next look, without a lock.
    b.sync_tick_for_test(Instant::now());
    assert!(names(&b).contains(&"Edited".to_owned()), "{:?}", names(&b));
}

#[test]
fn agent_activity_alone_does_not_sync() {
    let folders = folders();
    let (mut a, _b) = two_macs(&folders);
    let file = folders.icloud.join("Personal.apassy");
    let before = fs::read(&file).expect("file");
    let (agent, _) = a.host.session.register_agent("Agent").expect("agent");
    a.host
        .session
        .with_vault(|vault| {
            vault.record_activity(&NewActivity {
                agent_id: Some(agent.id),
                agent_name: "Agent".to_owned(),
                item_id: None,
                operation: "run".to_owned(),
                decision: ActivityDecision::Deny,
                reason: "SYNTH".to_owned(),
            })
        })
        .expect("vault")
        .expect("activity");
    a.sync_tick_for_test(Instant::now());
    assert!(
        !a.sync_change_waits_for_test(),
        "activity is not a change to sync"
    );
    // Even a sync now writes nothing, and neither does the lock.
    a.sync_force_settled_for_test(Instant::now() - Duration::from_secs(10));
    a.sync_tick_for_test(Instant::now());
    lock(&mut a);
    assert_eq!(fs::read(&file).expect("file"), before);
}

#[test]
fn both_macs_editing_one_credential_keep_both_versions_with_a_notice() {
    let folders = folders();
    let (mut a, mut b) = two_macs(&folders);
    for (app, token) in [(&mut a, "SYNTH-from-a"), (&mut b, "SYNTH-from-b")] {
        let id = app.host.session.search("Alpha").expect("search")[0].id;
        app.select_item(id.to_string());
        let details = app.host.session.details(id).expect("details");
        let mut secrets = SecretForm::default();
        secrets.token = token.to_owned();
        app.host
            .session
            .update(id, details.revision, &details.to_draft(), &secrets)
            .expect("edit");
    }
    lock(&mut a);
    lock(&mut b);
    unlock(&mut b, PASS);
    let notice = b.sync.notice.clone().expect("a notice");
    assert!(
        notice.title.contains("Sync kept both versions"),
        "{notice:?}"
    );
    let text = frames(&mut b);
    assert!(
        text.contains("Sync kept both versions in “Personal”"),
        "{text}"
    );
    let all = b.host.session.search("").expect("search");
    assert_eq!(all.len(), 2, "{all:?}");
    assert!(
        all.iter()
            .any(|row| row.name.starts_with("Alpha (conflict copy, "))
    );
}

#[test]
fn a_new_passphrase_from_another_mac_asks_once_and_rekeys() {
    let folders = folders();
    let (mut a, mut b) = two_macs(&folders);
    a.host
        .session
        .change_passphrase(PASS, NEW_PASS, NEW_PASS)
        .expect("change");
    add_item(&mut a, "After change", "SYNTH-after");
    lock(&mut a);
    add_item(&mut b, "On B", "SYNTH-on-b");
    assert!(matches!(
        b.sync_quietly(),
        Some(Err(crate::sync::SyncError::NeedsPassphrase))
    ));
    assert!(matches!(
        b.ui.sheet,
        Some(Sheet::Vault(VaultSheet::Sync(
            SyncSheet::NewPassphrase { .. }
        )))
    ));
    let text = frames(&mut b);
    assert!(
        text.contains(concat!("changed on another ", crate::computer!())),
        "{text}"
    );
    let err = b.sync_take_passphrase(OTHER_PASS).unwrap_err();
    assert!(err.contains("does not open"), "{err}");
    b.sync_take_passphrase(NEW_PASS).expect("new passphrase");
    assert_eq!(names(&b), vec!["After change", "Alpha", "On B"]);
    lock(&mut b);
    let ctx = egui::Context::default();
    b.owner_ui.passphrase.push_str(PASS);
    start::unlock_with_passphrase(&mut b, &ctx);
    assert!(
        b.host.session.is_locked(),
        "the old passphrase no longer opens B"
    );
    unlock(&mut b, NEW_PASS);
}

#[test]
fn open_a_synced_vault_adds_it_with_sync_on() {
    let folders = folders();
    let mut a = folders.mac("mac-a");
    create(&mut a, "Team", PASS, Some(&folders.dropbox));
    add_item(&mut a, "Shared", "SYNTH-shared");
    lock(&mut a);

    let mut b = folders.mac("mac-b");
    b.ui.start = Step::OpenSynced;
    let text = frames(&mut b);
    assert!(
        text.contains(concat!("Use a vault from another ", crate::computer!())),
        "{text}"
    );
    assert!(text.contains("Team"), "the Dropbox file is listed: {text}");

    let file = folders.dropbox.join("Team.apassy");
    b.vault_name_input = "Team".to_owned();
    b.owner_ui.passphrase.push_str(OTHER_PASS);
    b.sync_open_vault(&file, None);
    assert!(b.host.vault_list.registry.is_empty(), "{}", b.status_text);
    assert!(b.owner_ui.passphrase.is_empty(), "the field is erased");

    b.vault_name_input = "Team".to_owned();
    b.owner_ui.passphrase.push_str(PASS);
    b.sync_open_vault(&file, None);
    assert!(!b.host.session.is_locked(), "{}", b.status_text);
    let id = current_id(&b);
    let entry = b.host.vault_list.registry.get(&id).expect("entry").clone();
    assert_eq!(
        entry.path,
        b.host.vault_list.data_dir.join("vaults").join("team.db")
    );
    assert_eq!(entry.sync_file(), Some(file));
    assert_eq!(names(&b), vec!["Shared"]);
    assert!(b.host.session.agents().expect("agents").is_empty());
    assert!(b.sync_unlisted().is_empty(), "the vault is in the list now");
}

/// FLOW-15: "Open a Synced Vault…" of Settings is a sheet over Settings. The open vault
/// stays open and unlocked; Escape returns to it, and only the vault that opens in its
/// place locks it.
#[test]
fn open_a_synced_vault_from_settings_keeps_the_open_vault_until_another_opens() {
    let folders = folders();
    let mut a = folders.mac("mac-a");
    create(&mut a, "Team", PASS, Some(&folders.dropbox));
    add_item(&mut a, "Shared", "SYNTH-shared");
    lock(&mut a);

    let mut b = folders.mac("mac-b");
    create(&mut b, "Personal", OTHER_PASS, None);
    let personal = current_id(&b);
    super::open_settings(&mut b, super::SettingsSection::Vault);
    let text = frames(&mut b);
    assert!(text.contains("Open a Synced Vault…"), "{text}");

    b.open_synced_sheet(None);
    let ctx = egui::Context::default();
    let text = frames_in(&ctx, &mut b, Vec::new());
    assert!(!b.host.session.is_locked(), "the look locks nothing");
    assert_eq!(b.place, crate::desktop::Place::Settings);
    assert!(
        matches!(
            &b.ui.sheet,
            Some(Sheet::Vault(VaultSheet::Sync(SyncSheet::OpenSynced { id }))) if *id == personal
        ),
        "{:?}",
        b.ui.sheet
    );
    assert!(
        text.contains(concat!("Use a vault from another ", crate::computer!())),
        "{text}"
    );
    assert!(text.contains("Team"), "the Dropbox file is listed: {text}");
    assert!(text.contains("Cancel"), "{text}");

    // Escape: back to Settings of the open, unlocked vault.
    let escape = egui::Event::Key {
        key: egui::Key::Escape,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers: egui::Modifiers::NONE,
    };
    frames_in(&ctx, &mut b, vec![escape]);
    assert_eq!(b.ui.sheet, None);
    assert!(!b.host.session.is_locked());
    assert_eq!(b.place, crate::desktop::Place::Settings);
    assert_eq!(current_id(&b), personal);

    // "Apassy Connect" needs the start screen: the sheet says first what closes.
    b.open_synced_sheet(None);
    b.sync.relay.source = super::sync::OpenSource::Connect;
    let text = frames_in(&ctx, &mut b, Vec::new());
    assert!(text.contains("This closes “Personal”."), "{text}");
    assert!(!b.host.session.is_locked());

    // A wrong passphrase keeps the open vault.
    b.open_synced_sheet(None);
    let file = folders.dropbox.join("Team.apassy");
    b.vault_name_input = "Team".to_owned();
    b.owner_ui.passphrase.push_str(OTHER_PASS);
    b.sync_open_vault(&file, None);
    assert!(!b.host.session.is_locked(), "{}", b.status_text);
    assert_eq!(current_id(&b), personal);

    // The other vault opens in its place.
    b.vault_name_input = "Team".to_owned();
    b.owner_ui.passphrase.push_str(PASS);
    b.sync_open_vault(&file, None);
    assert!(!b.host.session.is_locked(), "{}", b.status_text);
    assert_ne!(current_id(&b), personal);
    assert_eq!(names(&b), vec!["Shared"]);
    assert_eq!(b.ui.sheet, None);
}

/// FLOW-21: with no synced file found, the path field shows under the message.
#[test]
fn no_synced_file_found_shows_the_path_field_at_once() {
    let folders = folders();
    fs::create_dir_all(&folders.icloud).expect("icloud folder");
    fs::create_dir_all(&folders.dropbox).expect("dropbox folder");
    let mut b = folders.mac("mac-b");
    super::sync::begin_open(&mut b);
    let text = frames(&mut b);
    assert!(text.contains("No vault files were found."), "{text}");
    assert!(text.contains("Full path"), "{text}");
    assert!(!text.contains("Details"), "{text}");
}

#[test]
fn a_rebuilt_list_links_sync_again() {
    let folders = folders();
    let mut a = folders.mac("mac-a");
    let data = a.host.vault_list.data_dir.clone();
    create(&mut a, "Personal", PASS, Some(&folders.icloud));
    add_item(&mut a, "Alpha", "SYNTH-alpha");
    a.shut_down();
    drop(a);
    fs::write(data.join("vaults.json"), b"{ damaged").expect("damage");
    let mut app = DesktopApp::new();
    app.sync.offered = true;
    app.sync.icloud = Some(folders.icloud.clone());
    app.load_vault_list(data.clone(), true);
    let note = app.host.vault_list.note.clone().expect("note");
    assert!(note.contains("Sync is on again for “personal”"), "{note}");
    let id = app.host.vault_list.registry.entries()[0].id.clone();
    assert!(
        app.host
            .vault_list
            .registry
            .get(&id)
            .expect("entry")
            .sync_state()
            .is_some()
    );
    app.switch_vault(&id, None);
    unlock(&mut app, PASS);
    assert_eq!(names(&app), vec!["Alpha"]);
    assert!(matches!(
        app.sync.statuses.get(&id),
        Some(UiStatus::UpToDate(_))
    ));
}

#[test]
fn the_switch_does_not_sync_into_the_wrong_vault() {
    let folders = folders();
    let mut app = folders.mac("mac-a");
    create(&mut app, "Personal", PASS, Some(&folders.icloud));
    let personal = current_id(&app);
    app.leave_vault_for(Step::Create, None);
    create(&mut app, "Plain", OTHER_PASS, None);
    let plain = current_id(&app);
    let file = folders.icloud.join("Personal.apassy");

    app.switch_vault(&personal, None);
    unlock(&mut app, PASS);
    add_item(&mut app, "Personal item", "SYNTH-p");
    app.switch_vault(&plain, None);
    let after_switch = fs::read(&file).expect("file");
    unlock(&mut app, OTHER_PASS);
    add_item(&mut app, "Plain item", "SYNTH-plain");
    lock(&mut app);
    assert_eq!(fs::read(&file).expect("file"), after_switch);
    assert_eq!(fs::read_dir(&folders.icloud).expect("dir").count(), 1);
    // The switch synced "Personal": a second Mac sees its item.
    let mut b = folders.mac("mac-b");
    open_synced(&mut b, &file, PASS);
    assert_eq!(names(&b), vec!["Personal item"]);
}

#[test]
fn an_unreachable_folder_never_blocks_a_lock_or_an_unlock() {
    let folders = folders();
    let (mut a, _b) = two_macs(&folders);
    add_item(&mut a, "Offline", "SYNTH-offline");
    let away = folders.root.path().join("away");
    let drive = folders.icloud.parent().expect("drive").to_owned();
    fs::rename(&drive, &away).expect("sign out");
    lock(&mut a);
    let _ = frames(&mut a);
    assert!(a.status_text.contains("not available"), "{}", a.status_text);
    unlock(&mut a, PASS);
    a.sync_refresh();
    let id = current_id(&a);
    assert_eq!(a.sync.statuses.get(&id), Some(&UiStatus::FolderUnavailable));
    super::open_settings(&mut a, super::SettingsSection::Vault);
    let text = frames(&mut a);
    assert!(text.contains("Folder not available"), "{text}");
    fs::rename(&away, &drive).expect("sign in");
    lock(&mut a);
}

#[test]
fn remove_from_list_stops_sync_and_keeps_the_synced_file() {
    let folders = folders();
    let mut app = folders.mac("mac-a");
    create(&mut app, "Personal", PASS, Some(&folders.icloud));
    let personal = current_id(&app);
    app.leave_vault_for(Step::Create, None);
    create(&mut app, "Other", OTHER_PASS, None);
    app.ui.sheet = Some(Sheet::Vault(VaultSheet::Remove {
        id: personal.clone(),
    }));
    let text = frames(&mut app);
    assert!(text.contains("Its synced copy stays"), "{text}");
    assert!(app.remove_vault(&personal));
    assert!(
        app.status_text
            .contains("The synced copy Personal.apassy stays"),
        "{}",
        app.status_text
    );
    assert!(folders.icloud.join("Personal.apassy").is_file());
    let offered: Vec<String> = app
        .sync_unlisted()
        .into_iter()
        .map(|(_, entry)| entry.name)
        .collect();
    assert_eq!(offered, vec!["Personal.apassy".to_owned()]);
}

#[test]
fn without_sync_the_app_shows_no_sync_control() {
    let dir = TempDir::new().expect("temp dir");
    let mut app = DesktopApp::new();
    app.load_vault_list(dir.path().join("data"), true);
    assert!(
        !app.sync.offered,
        "a test never uses the real synced folders"
    );
    let text = frames(&mut app);
    assert!(!text.contains("synced vault"), "{text}");
    create(&mut app, "Personal", PASS, None);
    super::open_settings(&mut app, super::SettingsSection::Vault);
    let text = frames(&mut app);
    assert!(!text.contains("Sync Now"), "{text}");
    app.start_sync_worker(&egui::Context::default());
    assert!(
        !app.host.sync.worker.running(),
        "no sync thread without sync"
    );
}

#[test]
fn second_mac_flow_shows_file_service_and_existing_passphrase_without_paths() {
    let folders = folders();
    let mut a = folders.mac("mac-a");
    create(&mut a, "Team", PASS, Some(&folders.dropbox));
    let mut b = folders.mac("mac-b");
    super::sync::begin_open(&mut b);
    let file = folders.dropbox.join("Team.apassy");
    b.sync_select_open_file(file.clone(), false, None);
    assert_eq!(b.vault_name_input, "Team");
    let text = frames(&mut b);
    for expected in [
        "Team.apassy",
        "Dropbox",
        "Existing vault passphrase",
        "Choose another file",
        "Details",
        "Refresh",
    ] {
        assert!(text.contains(expected), "{expected}: {text}");
    }
    // iCloud Drive is a macOS place: Linux shows no help for it.
    assert_eq!(
        text.contains("Help with iCloud"),
        !cfg!(target_os = "linux"),
        "{text}"
    );
    assert!(!text.contains("sandbox"), "{text}");
    assert!(
        !text.contains(&file.display().to_string()),
        "full path belongs in Details: {text}"
    );
    b.ui.set_expanded("sync-open-details", true);
    let text = frames(&mut b);
    assert!(text.contains(&file.display().to_string()), "{text}");
    assert!(text.contains("Name"), "{text}");
}

#[test]
fn discovery_timeout_has_retry_and_help_and_preserves_safe_values() {
    let folders = folders();
    let mut b = folders.mac("mac-b");
    super::sync::begin_open(&mut b);
    let file = folders.dropbox.join("Team.apassy");
    b.sync_select_open_file(file.clone(), false, None);
    b.vault_name_input = "My local name".to_owned();
    b.sync_open_error_for_test(crate::sync::SyncError::TimedOut);
    let text = frames(&mut b);
    assert!(text.contains("did not respond in time"), "{text}");
    assert!(text.contains("cause is not known"), "{text}");
    assert!(text.contains("Retry"), "{text}");
    assert_eq!(
        text.contains("Help with iCloud"),
        !cfg!(target_os = "linux"),
        "{text}"
    );
    assert_eq!(b.sync.open_pick, Some(file.clone()));
    assert_eq!(b.vault_name_input, "My local name");
    b.sync_retry_open();
    assert_eq!(b.sync.open_pick, Some(file.clone()));
    assert_eq!(b.sync.open_path, file.display().to_string());
    assert_eq!(b.vault_name_input, "My local name");
    assert!(b.host.vault_list.registry.is_empty());
}

#[test]
fn custom_folder_placeholder_keeps_selection_and_advances_when_ready() {
    let folders = folders();
    let custom = folders.root.path().join("Shared vaults");
    let mut a = folders.mac("mac-a");
    create(&mut a, "Team", PASS, Some(&custom));
    let file = custom.join("Team.apassy");
    let contents = fs::read(&file).expect("synced file");
    fs::remove_file(&file).expect("remove local downloaded content");
    let placeholder = custom.join(".Team.apassy.icloud");
    fs::write(&placeholder, b"").expect("placeholder");
    let mut b = folders.mac("mac-b");
    super::sync::begin_open(&mut b);
    b.sync_select_open_file(file.clone(), true, None);
    b.vault_name_input = "Local Team".to_owned();
    b.sync_retry_open();
    let text = frames(&mut b);
    assert!(b.sync_open_waiting_for_test());
    assert!(!text.contains("Existing vault passphrase"), "{text}");
    assert_eq!(b.sync.open_pick, Some(file.clone()));
    fs::remove_file(placeholder).expect("download removes placeholder");
    fs::write(&file, contents).expect("downloaded file");
    b.sync_retry_open();
    assert!(!b.sync_open_waiting_for_test());
    assert_eq!(b.sync.open_pick, Some(file.clone()));
    assert_eq!(b.vault_name_input, "Local Team");
    let text = frames(&mut b);
    assert!(text.contains("Existing vault passphrase"), "{text}");
    b.owner_ui.passphrase.push_str(PASS);
    b.sync_open_vault(&file, None);
    assert!(!b.host.session.is_locked(), "{}", b.status_text);
    assert_eq!(b.current_vault_name().as_deref(), Some("Local Team"));
    assert_eq!(
        b.sync.adopted_vault.as_deref(),
        b.host.vault_list.current.as_deref()
    );
}

#[test]
fn folder_sync_status_does_not_claim_receipt_on_another_mac() {
    for status in [UiStatus::UpToDate(None), UiStatus::UpToDate(Some(0))] {
        let text = status.words(true);
        assert!(text.contains("local file in the sync folder"), "{text}");
        assert!(
            text.contains(concat!(
                "Receipt on another ",
                crate::computer!(),
                " is not confirmed"
            )),
            "{text}"
        );
        assert_eq!(status.tag().0, "Saved to sync folder");
    }
    assert!(
        UiStatus::Syncing
            .words(false)
            .contains(concat!("Saved on this ", crate::computer!()))
    );
    assert_eq!(UiStatus::Waiting.tag().0, "Waiting for file");
    let folders = folders();
    let mut a = folders.mac("mac-a");
    create(&mut a, "Team", PASS, Some(&folders.dropbox));
    a.sync_now();
    assert!(
        a.status_text.contains("Saved to the sync folder"),
        "{}",
        a.status_text
    );
}

#[test]
fn retry_finds_a_provider_that_appears_after_an_empty_scan() {
    let home = TempDir::new().expect("synthetic home");
    let mut app = DesktopApp::new();
    app.load_vault_list(home.path().join("data"), true);
    app.sync.offered = true;
    super::sync::begin_open(&mut app);
    app.sync_retry_open_in_for_test(home.path());
    assert!(app.sync.folders.is_empty());
    let folder = home.path().join("Dropbox").join("Apassy");
    fs::create_dir_all(&folder).expect("new provider");
    fs::write(folder.join("Team.apassy"), b"synthetic list entry").expect("entry");
    app.sync_retry_open_in_for_test(home.path());
    assert_eq!(app.sync.folders.len(), 1);
    let text = frames(&mut app);
    assert!(text.contains("Team.apassy"), "{text}");
    assert!(text.contains("Dropbox"), "{text}");
    assert!(
        app.host.vault_list.registry.is_empty(),
        "discovery does not adopt a file"
    );
}

/// A hidden, minimized, or covered window draws no frame. The worker syncs anyway.
#[test]
fn the_worker_pushes_and_merges_without_any_frame() {
    let folders = folders();
    let (mut a, b) = two_macs(&folders);
    let file = folders.icloud.join("Personal.apassy");
    let before = fs::read(&file).expect("file");
    let id = current_id(&a);
    add_item(&mut a, "Hidden", "SYNTH-hidden");
    let start = Instant::now();
    a.host.sync.worker.tick(start);
    assert_eq!(
        fs::read(&file).expect("file"),
        before,
        "not yet: the change settles"
    );
    a.host
        .sync
        .worker
        .tick(start + SETTLE + Duration::from_secs(1));
    assert_ne!(
        fs::read(&file).expect("file"),
        before,
        "the worker pushed the change"
    );
    assert!(
        matches!(
            a.host.sync.worker.statuses().get(&id),
            Some(UiStatus::UpToDate(Some(_)))
        ),
        "{:?}",
        a.host.sync.worker.statuses()
    );
    assert!(!a.sync_change_waits_for_test());
    // Mac B merges it on its first look, also without a frame.
    b.host.sync.worker.tick(Instant::now());
    assert_eq!(names(&b), vec!["Alpha", "Hidden"]);
    // The next frame shows what the worker did.
    a.poll_sync(&egui::Context::default());
    assert!(matches!(
        a.sync.statuses.get(&id),
        Some(UiStatus::UpToDate(Some(_)))
    ));
}

/// A question that waits for the owner (Decisions, up to 5 minutes) does not hold sync:
/// the worker pushes a change of this Mac and merges a change of another Mac while it
/// waits, as "Sync Now" does. A merge that takes another version of a credential raises
/// its revision, and the broker checks the revision of each credential of the question
/// again after the answer. That the approval then refuses the run, and that the same
/// request again asks again, is in `tests/agent_run.rs` (`merged`).
#[test]
fn the_worker_syncs_while_a_run_waits_for_the_owner() {
    let folders = folders();
    let (mut a, mut b) = two_macs(&folders);
    let dir = TempDir::new().expect("temp dir");
    a.start_broker(&super::owner_tests::socket_dir(&dir));
    let approvals = a.approvals().expect("the broker runs");
    a.sync_track_open_vault();
    let waiter = {
        let approvals = Arc::clone(&approvals);
        std::thread::spawn(move || {
            approvals.wait_for(
                PendingRun {
                    id: 0,
                    agent: "Sync agent".to_owned(),
                    command: vec!["npm".to_owned(), "test".to_owned()],
                    cwd: "/tmp".to_owned(),
                    env_names: vec!["DEMO_KEY".to_owned()],
                    purpose: "Run the tests.".to_owned(),
                    risk: String::new(),
                    user_request: "Run the tests.".to_owned(),
                    request_source: String::new(),
                    agent_request: String::new(),
                    remember: None,
                    question: Default::default(),
                },
                Duration::from_secs(20),
                || true,
            )
        })
    };
    while approvals.pending().is_empty() {
        std::thread::sleep(Duration::from_millis(5));
    }
    let file = folders.icloud.join("Personal.apassy");
    let before = fs::read(&file).expect("file");
    add_item(&mut a, "While waiting", "SYNTH-wait");
    let start = Instant::now();
    a.host.sync.worker.tick(start);
    a.host
        .sync
        .worker
        .tick(start + SETTLE + Duration::from_secs(1));
    assert_ne!(
        fs::read(&file).expect("file"),
        before,
        concat!(
            "the change of this ",
            crate::computer!(),
            " went up while the run waits"
        )
    );
    assert!(!a.sync_change_waits_for_test());

    // Mac B changes "Alpha" and adds a credential; Mac A merges both while the run
    // still waits.
    let alpha = |app: &DesktopApp| app.host.session.search("Alpha").expect("search")[0].id;
    let (alpha_a, alpha_b) = (alpha(&a), alpha(&b));
    let revision_a = a.host.session.details(alpha_a).expect("details").revision;
    let details = b.host.session.details(alpha_b).expect("details");
    let mut draft = details.to_draft();
    draft.service = "billing".to_owned();
    b.host
        .session
        .update(alpha_b, details.revision, &draft, &SecretForm::default())
        .expect("update");
    add_item(&mut b, "From B", "SYNTH-from-b");
    assert!(matches!(b.sync_quietly(), Some(Ok(_))));
    a.host
        .sync
        .worker
        .tick(start + CHECK_EVERY + Duration::from_secs(1));
    assert_eq!(names(&a), vec!["Alpha", "From B", "While waiting"]);
    let merged = a.host.session.details(alpha_a).expect("details");
    assert_eq!(merged.service, "billing");
    assert!(
        merged.revision > revision_a,
        "the broker sees the merge in the revision"
    );
    assert_eq!(approvals.pending().len(), 1, "the run still waits");
    approvals.invalidate_all();
    let _ = waiter.join();
}

#[test]
fn the_worker_does_not_sync_a_locked_vault() {
    let folders = folders();
    let (mut a, mut b) = two_macs(&folders);
    let file = folders.icloud.join("Personal.apassy");
    add_item(&mut a, "Unsynced", "SYNTH-unsynced");
    // Lock without the step before a lock, so the change has not synced.
    a.host
        .session
        .with_vault(|vault| vault.lock())
        .expect("vault")
        .expect("lock");
    // Mac B moves the synced file too.
    add_item(&mut b, "From B", "SYNTH-b");
    assert!(matches!(b.sync_quietly(), Some(Ok(_))));
    let moved = fs::read(&file).expect("file");
    a.sync_force_settled_for_test(Instant::now() - Duration::from_secs(10));
    let start = Instant::now();
    a.host.sync.worker.tick(start);
    a.host
        .sync
        .worker
        .tick(start + CHECK_EVERY + Duration::from_secs(1));
    assert_eq!(
        fs::read(&file).expect("file"),
        moved,
        "a locked vault neither pushes nor merges"
    );
    unlock(&mut a, PASS);
    assert_eq!(names(&a), vec!["Alpha", "From B", "Unsynced"]);
    assert_ne!(fs::read(&file).expect("file"), moved, "the unlock syncs");
}

/// A change from another device leaves the synced file in iCloud only (dataless) until
/// it downloads, and iCloud can drop a request (a failed or a cancelled download). The
/// worker asks again while the file stays in iCloud, so the change merges with no "Sync
/// now".
#[test]
fn the_worker_asks_icloud_again_for_a_file_that_stays_in_icloud() {
    let folders = folders();
    let (mut a, b) = two_macs(&folders);
    add_item(&mut a, "From A", "SYNTH-from-a");
    assert!(matches!(a.sync_quietly(), Some(Ok(_))));
    // Mac B sees only the placeholder of the new copy.
    let file = folders.icloud.join("Personal.apassy");
    let placeholder = folders.icloud.join(".Personal.apassy.icloud");
    let in_icloud = folders.root.path().join("in-icloud.apassy");
    fs::rename(&file, &in_icloud).expect("evict");
    fs::write(&placeholder, b"").expect("placeholder");
    let id = current_id(&b);
    let start = Instant::now();
    b.host.sync.worker.tick(start);
    assert_eq!(
        b.host.sync.worker.statuses().get(&id),
        Some(&UiStatus::Waiting)
    );
    assert_eq!(b.host.sync.worker.downloads_asked(), 1);
    // The first request goes nowhere. iCloud downloads the file at the next request.
    let mut downloaded = false;
    for second in 1..=90 {
        b.host.sync.worker.tick(start + Duration::from_secs(second));
        if !downloaded && b.host.sync.worker.downloads_asked() > 1 {
            fs::remove_file(&placeholder).expect("placeholder goes");
            fs::rename(&in_icloud, &file).expect("download");
            downloaded = true;
        }
    }
    assert!(downloaded, "the worker asked iCloud for the file again");
    assert!(
        b.host.sync.worker.downloads_asked() <= 4,
        "no request at each look: {}",
        b.host.sync.worker.downloads_asked()
    );
    assert_eq!(names(&b), vec!["Alpha", "From A"]);
}

#[test]
fn a_new_passphrase_found_by_the_worker_opens_the_sheet_in_the_next_frame() {
    let folders = folders();
    let (mut a, mut b) = two_macs(&folders);
    a.host
        .session
        .change_passphrase(PASS, NEW_PASS, NEW_PASS)
        .expect("change");
    add_item(&mut a, "After change", "SYNTH-after");
    lock(&mut a);
    let id = current_id(&b);
    b.host.sync.worker.tick(Instant::now());
    assert!(b.ui.sheet.is_none(), "the worker opens no sheet itself");
    assert_eq!(
        b.host.sync.worker.statuses().get(&id),
        Some(&UiStatus::NeedsPassphrase)
    );
    b.poll_sync(&egui::Context::default());
    assert!(
        matches!(
            &b.ui.sheet,
            Some(Sheet::Vault(VaultSheet::Sync(SyncSheet::NewPassphrase { id: asked })))
                if *asked == id
        ),
        "{:?}",
        b.ui.sheet
    );
    let text = frames(&mut b);
    assert!(
        text.contains(concat!("changed on another ", crate::computer!())),
        "{text}"
    );
}

#[test]
fn the_worker_thread_starts_only_with_sync_and_stops() {
    let folders = folders();
    let mut app = folders.mac("mac-a");
    let ctx = egui::Context::default();
    app.start_sync_worker(&ctx);
    assert!(app.host.sync.worker.running());
    app.stop_sync_worker();
    assert!(!app.host.sync.worker.running());
}

// ---- Sync through the Apassy relay (ADR 0022). ----

/// Frames of the whole app in one context, which keeps the focus between frames, with
/// `events` in the first frame. Returns the painted text of the last frame.
fn frames_in(ctx: &egui::Context, app: &mut DesktopApp, events: Vec<egui::Event>) -> String {
    let mut text = String::new();
    let mut events = Some(events);
    for _ in 0..3 {
        let input = RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, SIZE)),
            events: events.take().unwrap_or_default(),
            ..Default::default()
        };
        let output = ctx.run_ui(input, |ui| draw(app, ui));
        text.clear();
        for clipped in &output.shapes {
            collect(&clipped.shape, &mut text);
        }
        output.drop_without_applying_deltas();
    }
    text
}

/// Mac A with "Personal" (one credential) on the fake relay, open and unlocked.
fn relay_mac_a(folders: &Folders, relay: &fake_relay::FakeRelay) -> (DesktopApp, String) {
    let mut a = folders.mac("mac-a");
    create(&mut a, "Personal", PASS, None);
    add_item(&mut a, "Alpha", "SYNTH-alpha");
    let id = current_id(&a);
    a.relay_enable_new(&id, &relay.url, &relay.team_code(), "Synthetic MacBook")
        .expect("relay sync on");
    a.relay_settle_for_test();
    assert!(
        a.status_text.contains("syncs through the Apassy relay"),
        "{}",
        a.status_text
    );
    (a, id)
}

/// The relay calls end, then three frames.
fn settled_frames(app: &mut DesktopApp) -> String {
    app.relay_settle_for_test();
    let _ = frames(app);
    app.relay_settle_for_test();
    frames(app)
}

/// The words of the open "Add a Device…" sheet of Mac A, after Mac B sent `link`.
fn send_link(b: &mut DesktopApp, link: &str) -> String {
    b.sync.relay.link_input = link.to_owned();
    b.sync.relay.device_input = "Synthetic Mac mini".to_owned();
    b.relay_join_request(None, None);
    b.relay_join_settle_for_test();
    match b.sync.relay.join_view(None) {
        Some(super::sync::relay::JoinView::Waiting { safety }) => safety,
        other => panic!("{other:?}: {:?}", b.sync.relay.join_error),
    }
}

/// `qr` holds exactly the modules of a QR code of the text `link` (error correction M),
/// so the iPhone app reads the link as "Copy link" copies it.
fn assert_qr_encodes(qr: &crate::desktop::companion::QrModules, link: &str) {
    use qrcode::{Color, EcLevel, QrCode};
    let expected =
        QrCode::with_error_correction_level(link.as_bytes(), EcLevel::M).expect("a QR code");
    let width = expected.width();
    assert_eq!(qr.width(), width);
    for y in 0..width {
        for x in 0..width {
            assert_eq!(
                qr.is_dark(x, y),
                expected[(x, y)] == Color::Dark,
                "module {x},{y}"
            );
        }
    }
}

/// A vault that syncs through a vault store of the Connect account is named "Apassy
/// Connect" everywhere the window names its sync: Settings › Vault › Sync (the picker,
/// the tag, the line), the Vault row of Settings and the sidebar; and its buttons fit
/// Connect: no device link ("Add a Device…", "Devices…"), the devices of the account
/// instead.
#[test]
fn a_vault_on_connect_is_named_apassy_connect() {
    let folders = folders();
    let relay = fake_relay::FakeRelay::start();
    let (mut a, id) = relay_mac_a(&folders, &relay);
    super::open_settings(&mut a, super::SettingsSection::Vault);
    // The label that the turn-on through Connect (or the first sync of a store) keeps.
    a.host
        .vault_list
        .registry
        .entry_mut(&id)
        .and_then(|entry| entry.sync.as_mut())
        .and_then(|link| link.relay.as_mut())
        .expect("relay link")
        .connect = true;
    assert!(a.syncs_on_connect(&id));
    // The message of the turn-on of the relay sync above goes.
    a.status_text.clear();
    let text = settled_frames(&mut a);
    for expected in [
        "Apassy Connect",
        "Saved to Apassy Connect",
        super::sync::relay::CONNECT_DEVICES,
        "Sync Now",
    ] {
        assert!(text.contains(expected), "{expected}: {text}");
    }
    // Open Devices…, not the relay's device links.
    for refused in [
        "Apassy relay",
        "Saved to the relay",
        "Add a Device…",
        "Devices…",
    ] {
        assert!(!text.contains(refused), "{refused}: {text}");
    }
    assert_eq!(super::sync::sidebar_status(&a).0, "Apassy Connect");
    let entry = a.host.vault_list.registry.get(&id).expect("entry").clone();
    assert_eq!(super::sync::method_words(&a, &entry), "Apassy Connect");
    // A vault of the relay keeps its name.
    a.host
        .vault_list
        .registry
        .entry_mut(&id)
        .and_then(|entry| entry.sync.as_mut())
        .and_then(|link| link.relay.as_mut())
        .expect("relay link")
        .connect = false;
    assert!(!a.syncs_on_connect(&id));
    assert_eq!(super::sync::method_words(&a, &entry), "Apassy relay");
}

#[test]
fn the_picker_offers_the_relay_after_the_detected_folders() {
    use super::sync::{Pick, picker_choices};
    let folders = folders();
    let app = folders.mac("mac-a");
    let labels: Vec<String> = picker_choices(&app.sync.folders, true, false)
        .into_iter()
        .map(|(_, label)| label)
        .collect();
    assert_eq!(
        labels,
        [
            "Off",
            "iCloud Drive",
            "Dropbox",
            "Apassy relay",
            "Choose folder…"
        ]
    );
    assert!(
        picker_choices(&app.sync.folders, true, false)
            .contains(&(Pick::Relay, "Apassy relay".into()))
    );
    // With an account that can sync through Connect, "Apassy Connect" follows the relay:
    // the choice that the start screen names ("select Apassy Connect").
    let labels: Vec<String> = picker_choices(&app.sync.folders, true, true)
        .into_iter()
        .map(|(_, label)| label)
        .collect();
    assert_eq!(
        labels,
        [
            "Off",
            "iCloud Drive",
            "Dropbox",
            "Apassy relay",
            "Apassy Connect",
            "Choose folder…"
        ]
    );
    // The Create screen keeps folders only.
    assert!(
        !picker_choices(&app.sync.folders, false, true)
            .iter()
            .any(|(pick, _)| matches!(pick, Pick::Relay | Pick::Connect))
    );
}

#[test]
fn the_relay_setup_sheet_asks_for_the_address_the_team_code_and_the_name() {
    let folders = folders();
    let relay = fake_relay::FakeRelay::start();
    let mut a = folders.mac("mac-a");
    create(&mut a, "Personal", PASS, None);
    let id = current_id(&a);
    super::open_settings(&mut a, super::SettingsSection::Vault);
    a.sync_open_sheet(SyncSheet::RelaySetup { id: id.clone() }, None);
    assert_eq!(a.sync.relay.url_input, crate::sync::DEFAULT_RELAY_URL);
    assert!(
        !a.sync.relay.device_input.is_empty(),
        concat!("this ", crate::computer!(), "'s name")
    );
    let ctx = egui::Context::default();
    let text = frames_in(&ctx, &mut a, Vec::new());
    for expected in [
        "Sync “Personal” through the Apassy relay",
        "New relay copy",
        concat!("Join from another ", crate::computer!()),
        "Your own node",
        "Relay address",
        "Relay with a team code",
        concat!("Name of this ", crate::computer!()),
        "https://apassy-relay.wyderka.cc",
        "Turn on",
    ] {
        assert!(text.contains(expected), "{expected}: {text}");
    }
    // The hosted relay needs no team code (plan s7 unit S0): the field is there only
    // with "Relay with a team code", and always for a relay that the owner runs.
    assert!(!text.contains("Team code"), "{text}");
    a.sync.relay.with_code = true;
    let text = frames_in(&ctx, &mut a, Vec::new());
    assert!(text.contains("Team code"), "{text}");
    a.sync.relay.with_code = false;
    a.sync.relay.url_input = "https://relay.example".to_owned();
    let text = frames_in(&ctx, &mut a, Vec::new());
    assert!(text.contains("Team code"), "{text}");
    assert!(!text.contains("Relay with a team code"), "{text}");
    a.sync.relay.url_input = crate::sync::DEFAULT_RELAY_URL.to_owned();
    // The first field of the new sheet has the focus: typing goes into the address.
    a.sync.relay.url_input.clear();
    let _ = frames_in(&ctx, &mut a, vec![egui::Event::Text("h".to_owned())]);
    assert_eq!(a.sync.relay.url_input, "h");

    // A wrong team code changes nothing.
    let bad = format!("apassy_tcd_{}", "0".repeat(64));
    a.relay_enable_new(&id, &relay.url, &bad, "Synthetic MacBook")
        .expect("sent");
    a.relay_settle_for_test();
    assert!(
        a.status_text.contains("team code is wrong"),
        "{}",
        a.status_text
    );
    assert!(
        a.host
            .vault_list
            .registry
            .get(&id)
            .expect("entry")
            .sync
            .is_none()
    );
    let err = a
        .relay_enable_new(&id, "http://relay.example", &relay.team_code(), "Mac")
        .unwrap_err();
    assert!(err.contains("relay address is not valid"), "{err}");

    // "Turn on" with a good code: version 1 is on the relay and the list has the link.
    a.sync.relay.url_input = relay.url.clone();
    a.sync.relay.team_code = relay.team_code();
    a.sync.relay.device_input = "Synthetic MacBook".to_owned();
    let enter = egui::Event::Key {
        key: egui::Key::Enter,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers: egui::Modifiers::NONE,
    };
    let _ = frames_in(&ctx, &mut a, vec![enter]);
    a.relay_settle_for_test();
    assert!(a.ui.sheet.is_none(), "{}", a.status_text);
    assert!(
        a.status_text.contains("syncs through the Apassy relay"),
        "{}",
        a.status_text
    );
    assert!(a.sync.relay.team_code.is_empty(), "the code is erased");
    assert_eq!(relay.version(), 1);
    let entry = a.host.vault_list.registry.get(&id).expect("entry").clone();
    let link = entry.sync_relay().expect("relay link");
    assert_eq!(link.url, relay.url);
    assert!(entry.sync_file().is_none(), "no synced file");
    let listed = crate::vaults::Registry::read(&a.host.vault_list.data_dir)
        .expect("read")
        .expect("list");
    assert!(
        listed
            .get(&id)
            .and_then(|entry| entry.sync_relay())
            .is_some()
    );
}

#[test]
fn add_a_mac_shows_a_link_then_the_safety_words_and_confirm_needs_the_owner_check() {
    use crate::broker::approvals::{OwnerAction, OwnerAuthError, OwnerCheck};
    use crate::desktop::owner_check::OwnerRequest;

    let folders = folders();
    let relay = fake_relay::FakeRelay::start();
    let (mut a, id) = relay_mac_a(&folders, &relay);
    super::open_settings(&mut a, super::SettingsSection::Vault);
    let text = frames(&mut a);
    for expected in [
        "Saved to the relay",
        "Apassy relay",
        "Sync Now",
        "Add a Device…",
        "Devices…",
    ] {
        assert!(text.contains(expected), "{expected}: {text}");
    }
    assert_eq!(super::sync::sidebar_status(&a).0, "Apassy relay");

    // Mac A: the link, and nobody asks yet.
    a.sync_open_sheet(SyncSheet::AddMac { id: id.clone() }, None);
    let text = settled_frames(&mut a);
    let link = a.relay_add_mac_link_for_test().expect("a link");
    assert!(
        link.starts_with(&format!("{}/link#apassy_lnk_", relay.url)),
        "{link}"
    );
    for expected in [
        "Add a device to “Personal”",
        "On an iPhone, open Apassy, select “Add your vault”, and scan this code.",
        "/link#apassy_lnk_",
        "Copy link",
    ] {
        assert!(text.contains(expected), "{expected}: {text}");
    }
    assert!(text.contains("Waiting for the other device…"), "{text}");
    assert!(text.contains(&link), "the link as text: {text}");
    let qr = a.relay_add_mac_qr_for_test().expect("a QR code");
    assert_qr_encodes(qr, &link);

    // The sheet draws the QR code on white, about 180 points wide, with the quiet zone.
    let total = (qr.width() + 2 * crate::desktop::companion::QUIET_ZONE) as f32;
    let ctx = egui::Context::default();
    let mut sides = Vec::new();
    for _ in 0..3 {
        let input = RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, SIZE)),
            ..Default::default()
        };
        let output = ctx.run_ui(input, |ui| draw(&mut a, ui));
        sides.clear();
        fn white(shape: &egui::Shape, sides: &mut Vec<f32>) {
            match shape {
                // White, maybe faded in with the sheet (premultiplied alpha).
                egui::Shape::Rect(rect)
                    if rect.fill.a() > 0
                        && rect.fill.to_array() == [rect.fill.a(); 4]
                        && rect.rect.width() == rect.rect.height() =>
                {
                    sides.push(rect.rect.width());
                }
                egui::Shape::Vec(nested) => nested.iter().for_each(|inner| white(inner, sides)),
                _ => {}
            }
        }
        for clipped in &output.shapes {
            white(&clipped.shape, &mut sides);
        }
        output.drop_without_applying_deltas();
    }
    assert!(
        sides
            .iter()
            .any(|side| *side <= 180.0 && *side > 180.0 - total && side % total == 0.0),
        "{sides:?} for {total} modules"
    );

    // A new link makes a new QR code of the new link. Mac B uses the new link.
    a.sync_open_sheet(SyncSheet::Devices { id: id.clone() }, None);
    let _ = settled_frames(&mut a);
    a.sync_open_sheet(SyncSheet::AddMac { id: id.clone() }, None);
    let _ = settled_frames(&mut a);
    let second = a.relay_add_mac_link_for_test().expect("a new link");
    assert_ne!(second, link);
    assert_qr_encodes(a.relay_add_mac_qr_for_test().expect("a QR code"), &second);
    let link = second;

    // Mac B pastes the link and shows its words.
    let mut b = folders.mac("mac-b");
    super::sync::begin_open(&mut b);
    b.sync.relay.source = super::sync::OpenSource::Relay;
    let text = frames(&mut b);
    assert!(text.contains("Connect") && text.contains("Link"), "{text}");
    let words = send_link(&mut b, &link);
    assert!(
        b.sync.relay.link_input.is_empty(),
        "the used code is erased"
    );
    let text = frames(&mut b);
    assert!(
        text.contains(concat!("Waiting for the other ", crate::computer!(), "…")),
        "{text}"
    );
    assert!(text.contains(&words), "{words}: {text}");

    // Mac A shows the same words for the Mac that asks.
    a.relay_add_mac_poll_for_test();
    let links = a.relay_add_mac_links_for_test();
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].device_name, "Synthetic Mac mini");
    assert_eq!(links[0].safety.as_deref(), Some(words.as_str()));
    let text = frames(&mut a);
    assert!(
        text.contains("“Synthetic Mac mini” asks to sync “Personal”. Both devices show:"),
        "{text}"
    );
    assert!(text.contains(&words) && text.contains("Confirm…"), "{text}");

    // Confirm opens the owner check for exactly this Mac; a wrong passphrase adds nothing.
    a.relay_ask_confirm_for_test(links[0].id);
    let request = a.owner.check.as_ref().expect("owner check").request.clone();
    let expected = OwnerAction::ConfirmSyncDevice {
        link_id: links[0].id,
        device_name: "Synthetic Mac mini".to_owned(),
        public_key: links[0].public_key.clone(),
    };
    assert_eq!(request.action(), expected);
    assert_eq!(
        expected.reason(),
        "add the device \"Synthetic Mac mini\" to the sync of this vault"
    );
    assert!(matches!(request, OwnerRequest::ConfirmSyncDevice { ref vault, .. } if *vault == id));
    assert!(
        request
            .describe()
            .starts_with("Add the device \"Synthetic Mac mini\" to the sync of this vault")
    );
    assert_eq!(
        a.confirm_owner_now(OwnerCheck::passphrase(OTHER_PASS)),
        Err(OwnerAuthError::WrongPassphrase)
    );
    b.relay_join_poll_now_for_test();
    assert!(
        matches!(
            b.sync.relay.join_view(None),
            Some(super::sync::relay::JoinView::Waiting { .. })
        ),
        "not confirmed: {:?}",
        b.sync.relay.join_error
    );
    a.relay_ask_confirm_for_test(links[0].id);
    a.confirm_owner_now(OwnerCheck::passphrase(PASS))
        .expect("owner check");
    a.relay_settle_for_test();
    assert_eq!(
        a.status_text, "Added. Synthetic Mac mini receives the vault now.",
        "{}",
        a.status_text
    );
    let text = frames(&mut a);
    assert!(text.contains("Added. Synthetic Mac mini"), "{text}");
    // Only the result and Done: the used link and the wait are gone.
    for gone in [
        "Waiting for the other device…",
        "/link#apassy_lnk_",
        "Copy link",
        "asks to sync",
        "scan this code",
        "paste the link",
    ] {
        assert!(!text.contains(gone), "{gone}: {text}");
    }
    assert!(text.contains("Done"), "{text}");
    assert!(
        a.relay_add_mac_link_for_test().is_none(),
        "the code is gone"
    );
    assert!(
        a.relay_add_mac_qr_for_test().is_none(),
        "the QR code is gone"
    );

    // "Devices…" lists both Macs.
    a.sync_open_sheet(SyncSheet::Devices { id: id.clone() }, None);
    let text = settled_frames(&mut a);
    for expected in [
        "Synthetic MacBook",
        concat!("This ", crate::computer!()),
        "Synthetic Mac mini",
        "Remove",
    ] {
        assert!(text.contains(expected), "{expected}: {text}");
    }
    a.ui.sheet = None;

    // Mac B downloads the copy, and its passphrase adopts it.
    b.relay_join_poll_now_for_test();
    assert_eq!(
        b.sync.relay.join_view(None),
        Some(super::sync::relay::JoinView::Ready {
            team: "Personal".to_owned()
        }),
        "{:?}",
        b.sync.relay.join_error
    );
    let text = frames(&mut b);
    assert!(
        text.contains("Vault passphrase") && text.contains("Use this vault"),
        "{text}"
    );
    b.owner_ui.passphrase.push_str(OTHER_PASS);
    b.relay_open_vault(None);
    b.relay_settle_for_test();
    assert!(b.host.vault_list.registry.is_empty(), "{}", b.status_text);
    assert!(b.status_text.contains("does not open"), "{}", b.status_text);
    b.owner_ui.passphrase.push_str(PASS);
    b.relay_open_vault(None);
    b.relay_settle_for_test();
    assert!(!b.host.session.is_locked(), "{}", b.status_text);
    assert!(
        b.status_text.contains("Relay sync is on"),
        "{}",
        b.status_text
    );
    assert_eq!(names(&b), vec!["Alpha"]);
    let id_b = current_id(&b);
    let entry = b
        .host
        .vault_list
        .registry
        .get(&id_b)
        .expect("entry")
        .clone();
    assert_eq!(entry.name, "Personal");
    assert!(entry.sync_relay().is_some());
    assert!(b.sync.relay.join_view(None).is_none());

    // Both Macs sync: Sync Now on B, a lock on B, and the worker of A.
    add_item(&mut b, "From B", "SYNTH-from-b");
    b.sync_now();
    b.relay_settle_for_test();
    assert_eq!(b.status_text, "Saved to the relay.");
    a.sync_now();
    a.relay_settle_for_test();
    assert!(
        a.status_text
            .contains(concat!("1 credential changed on this ", crate::computer!())),
        "{}",
        a.status_text
    );
    add_item(&mut b, "Before lock", "SYNTH-lock");
    lock(&mut b);
    a.sync_tick_for_test(Instant::now());
    assert_eq!(names(&a), vec!["Alpha", "Before lock", "From B"]);
    assert!(matches!(
        a.sync.statuses.get(&id),
        Some(UiStatus::UpToDate(Some(_)))
    ));
}

#[test]
fn relay_statuses_read_as_in_the_adr() {
    use super::sync::relay::{tag, words};
    use crate::sync::{Receipt, RelayRefusal, SyncError};

    let now = crate::vaults::now();
    let up = UiStatus::UpToDate(Some(now));
    assert_eq!(words(&up, None), "Saved to the relay. Last sync just now.");
    let receipt = Receipt {
        device_id: 3,
        device_name: "Mac mini".to_owned(),
        version: 2,
        at: now - 90,
    };
    assert_eq!(
        words(&up, Some(&receipt)),
        "Saved to the relay. Received by Mac mini 1 minute ago."
    );
    let unnamed = Receipt {
        device_name: String::new(),
        ..receipt.clone()
    };
    assert_eq!(
        words(&up, Some(&unnamed)),
        concat!(
            "Saved to the relay. Received by another ",
            crate::computer!(),
            " 1 minute ago."
        )
    );
    assert_eq!(tag(&up), ("Saved to the relay", super::kit::Tone::Good));
    let problem = |error: SyncError| UiStatus::Problem(error.to_string());
    assert_eq!(
        words(&problem(SyncError::RelayUnreachable), None),
        "Relay not reachable. Apassy syncs when it is back."
    );
    assert_eq!(
        tag(&problem(SyncError::RelayUnreachable)).0,
        "Relay not reachable"
    );
    assert_eq!(
        words(&UiStatus::Damaged, None),
        "The copy on the relay fails a check. Apassy did not use it, and does not download it again until it changes."
    );
    assert!(
        words(&problem(SyncError::RemovedFromRelay), None).starts_with(concat!(
            "Removed from the relay. This ",
            crate::computer!(),
            " keeps its vault. Turn relay sync off, then join again with a link from another ",
            crate::computer!(),
            "."
        ))
    );
    assert_eq!(
        tag(&problem(SyncError::RemovedFromRelay)).0,
        "Removed from the relay"
    );
    assert!(
        words(&problem(SyncError::ForkedCopy), None).starts_with(concat!(
            "The relay served a copy that does not include this ",
            crate::computer!(),
            "'s last change."
        ))
    );
    assert_eq!(tag(&problem(SyncError::StaleCopy)).0, "Relay copy refused");
    // A relay that limits: the worker waits and tries again on its own.
    let limited = problem(SyncError::Relay(RelayRefusal::RateLimited));
    assert_eq!(tag(&limited), ("Sync pending", super::kit::Tone::Accent));
    assert_eq!(
        words(&limited, None),
        "The relay asks Apassy to wait a minute. Apassy syncs after that."
    );
    assert_eq!(
        tag(&problem(SyncError::Relay(RelayRefusal::Busy))).0,
        "Sync pending"
    );
    let hourly = problem(SyncError::Relay(RelayRefusal::TeamLimit));
    assert_eq!(tag(&hourly).0, "Sync paused");
    assert!(
        words(&hourly, None).ends_with(concat!(
            "The changes stay on this ",
            crate::computer!(),
            " and sync later."
        )),
        "{}",
        words(&hourly, None)
    );

    // A relay that is away: the status says so, and the folder words do not show.
    let folders = folders();
    let relay = fake_relay::FakeRelay::start();
    let (mut a, id) = relay_mac_a(&folders, &relay);
    drop(relay);
    add_item(&mut a, "Offline", "SYNTH-offline");
    a.sync_now();
    a.relay_settle_for_test();
    assert_eq!(
        a.sync.statuses.get(&id),
        Some(&problem(SyncError::RelayUnreachable))
    );
    super::open_settings(&mut a, super::SettingsSection::Vault);
    let text = frames(&mut a);
    assert!(
        text.contains("Relay not reachable. Apassy syncs when it is back."),
        "{text}"
    );
    assert!(!text.contains("sync folder"), "{text}");
    // A lock with a waiting change does not stop at the relay.
    lock(&mut a);
}

/// "Turn off" on a Mac that another Mac removed says that it left the team, not that
/// it is still in it; on the last Mac whose check did not answer, the relay keeps the
/// device (409), and the text says that it was the last Mac. Before that, the removed
/// Mac offers only turning relay sync off.
#[test]
fn turn_off_of_a_removed_or_last_mac_says_what_happened() {
    let folders = folders();
    let relay = fake_relay::FakeRelay::start();
    let (mut a, id) = relay_mac_a(&folders, &relay);
    let (mut b, id_b) = join_b(&folders, &mut a, &id);
    super::open_settings(&mut b, super::SettingsSection::Vault);
    let text = settled_frames(&mut b);
    for expected in ["Sync Now", "Add a Device…", "Devices…"] {
        assert!(
            text.contains(expected),
            "before the removal: {expected}: {text}"
        );
    }
    let device_b = b
        .host
        .vault_list
        .registry
        .get(&id_b)
        .and_then(|entry| entry.sync_relay())
        .expect("relay link")
        .device_id;
    a.relay_of(&id)
        .expect("relay")
        .remove_device(crate::sync::KeySource::Memory, device_b)
        .expect("A removes B");
    // B learns it at its next sync, and then asks the relay no more.
    b.sync_now();
    b.relay_settle_for_test();
    assert!(b.relay_of(&id_b).expect("relay").is_removed());
    assert!(
        b.status_text.starts_with("Removed from the relay."),
        "{}",
        b.status_text
    );

    // A removed Mac offers only turning relay sync off: Settings has no "Sync Now", "Add
    // a device…", or "Devices…", and a sheet that opens anyway shows why, with nothing
    // that would ask the relay again ("Check again", "New link", "Refresh").
    assert!(b.relay_removed(&id_b));
    let text = settled_frames(&mut b);
    assert!(
        text.contains("Turn relay sync off, then join again"),
        "{text}"
    );
    for gone in ["Sync Now", "Add a Device…", "Devices…"] {
        assert!(!text.contains(gone), "removed: {gone}: {text}");
    }
    // The sync menu stays: "Off" is the way back.
    assert!(text.contains("Apassy relay"), "{text}");
    let calls = relay.log().len();
    b.sync_open_sheet(SyncSheet::AddMac { id: id_b.clone() }, None);
    let text = settled_frames(&mut b);
    assert!(text.contains("Add a device to “Personal”"), "{text}");
    assert!(text.contains("Removed from the relay."), "{text}");
    for gone in ["Check again", "New link", "Copy link", "/link#apassy_lnk_"] {
        assert!(
            !text.contains(gone),
            "removed, Add a device: {gone}: {text}"
        );
    }
    assert!(text.contains("Done"), "{text}");
    b.ui.sheet = None;
    b.sync_open_sheet(SyncSheet::Devices { id: id_b.clone() }, None);
    let text = settled_frames(&mut b);
    assert!(text.contains("Removed from the relay."), "{text}");
    assert!(!text.contains("Refresh"), "removed, Devices: {text}");
    assert!(text.contains("Done"), "{text}");
    b.ui.sheet = None;
    assert_eq!(
        relay.log().len(),
        calls,
        concat!("a removed ", crate::computer!(), " asks the relay nothing")
    );

    // "Turn off" asks the relay once more: a suspended relay refuses the same way.
    let challenges = relay.count("POST /v1/auth/challenge");
    b.relay_turn_off(&id_b, false, None).expect("off");
    b.relay_settle_for_test();
    assert_eq!(relay.count("POST /v1/auth/challenge"), challenges + 1);
    assert_eq!(relay.count("DELETE /v1/devices/"), 1, "only A's removal");
    let done = b.status_text.clone();
    assert!(done.contains("no longer in the relay team"), "{done}");
    assert!(
        done.contains(concat!("“Devices…” on another ", crate::computer!())),
        "{done}"
    );
    assert!(!done.contains("still in the relay team"), "{done}");
    assert!(!done.contains("Turn relay sync off"), "{done}");

    // A is the last Mac now; "Turn off" without the answer of its check.
    a.relay_turn_off(&id, false, None).expect("off");
    a.relay_settle_for_test();
    let done = a.status_text.clone();
    assert!(
        done.contains(concat!(
            "was the last ",
            crate::computer!(),
            " of the relay team"
        )),
        "{done}"
    );
    assert!(
        !done.contains(concat!("on another ", crate::computer!())),
        "{done}"
    );
    assert_eq!(relay.devices().len(), 1, "the relay keeps the last device");
}

#[test]
fn turning_relay_sync_off_keeps_the_copy_and_the_last_mac_can_delete_it() {
    let folders = folders();
    let relay = fake_relay::FakeRelay::start();
    let (mut a, id) = relay_mac_a(&folders, &relay);
    super::open_settings(&mut a, super::SettingsSection::Vault);
    a.sync_open_sheet(SyncSheet::TurnOff { id: id.clone() }, None);
    let text = settled_frames(&mut a);
    assert!(
        text.contains("Stop syncing “Personal” through the relay?"),
        "{text}"
    );
    assert!(
        text.contains("Delete the copy on the relay"),
        concat!("the last ", crate::computer!(), " gets the choice: {text}"),
        text = text
    );
    a.relay_turn_off(&id, false, None).expect("off");
    a.relay_settle_for_test();
    let done = a.status_text.clone();
    assert!(done.contains("The copy on the relay stays."), "{done}");
    assert!(
        done.contains("only the operator of the relay can delete the copy now"),
        concat!("the last ", crate::computer!(), " says what stays: {done}"),
        done = done
    );
    assert_eq!(relay.version(), 1, "the relay copy stays");
    assert!(
        a.host
            .vault_list
            .registry
            .get(&id)
            .expect("entry")
            .sync
            .is_none()
    );
    let row = a
        .host
        .session
        .with_vault(|vault| vault.relay_device())
        .expect("vault")
        .expect("row");
    assert!(row.is_none(), "the device key left the vault");

    // On again with a new team, then off with "Delete the copy on the relay".
    a.relay_enable_new(&id, &relay.url, &relay.team_code(), "Synthetic MacBook")
        .expect("on again");
    a.relay_settle_for_test();
    let team = a
        .host
        .vault_list
        .registry
        .get(&id)
        .and_then(|entry| entry.sync_relay())
        .map(|link| link.team_id.clone())
        .expect("team");
    a.relay_turn_off(&id, true, None).expect("off and delete");
    a.relay_settle_for_test();
    let done = a.status_text.clone();
    assert!(done.contains("The copy on the relay is deleted."), "{done}");
    assert!(
        relay
            .log()
            .iter()
            .any(|line| line.starts_with("DELETE /v1/sync")),
        "{team}: {:?}",
        relay.log()
    );
    assert_eq!(
        names(&a),
        vec!["Alpha"],
        concat!("the vault on this ", crate::computer!(), " stays")
    );
}

/// Mac A confirms the one Mac that waits in its "Add a Device…" sheet.
fn confirm_waiting_mac(a: &mut DesktopApp) {
    a.relay_add_mac_poll_for_test();
    let links = a.relay_add_mac_links_for_test();
    assert_eq!(links.len(), 1, "{links:?}");
    a.relay_ask_confirm_for_test(links[0].id);
    a.confirm_owner_now(crate::broker::approvals::OwnerCheck::passphrase(PASS))
        .expect("owner check");
    a.relay_settle_for_test();
}

/// A new link of Mac A for the vault `id`.
fn new_link(a: &mut DesktopApp, id: &str) -> String {
    a.sync_open_sheet(SyncSheet::AddMac { id: id.to_owned() }, None);
    let _ = settled_frames(a);
    a.relay_add_mac_link_for_test().expect("a link")
}

/// Mac B joins the vault `id` of Mac A with a link, and adopts it. Returns B and the
/// list ID of the vault on B.
fn join_b(folders: &Folders, a: &mut DesktopApp, id: &str) -> (DesktopApp, String) {
    let link = new_link(a, id);
    let mut b = folders.mac("mac-b");
    super::sync::begin_open(&mut b);
    b.sync.relay.source = super::sync::OpenSource::Relay;
    let _ = send_link(&mut b, &link);
    confirm_waiting_mac(a);
    b.relay_join_poll_now_for_test();
    b.owner_ui.passphrase.push_str(PASS);
    b.relay_open_vault(None);
    b.relay_settle_for_test();
    assert!(!b.host.session.is_locked(), "{}", b.status_text);
    a.ui.sheet = None;
    let id_b = current_id(&b);
    (b, id_b)
}

/// FLOW-15: a link from another computer, pasted in "Open a Synced Vault…" of an open,
/// unlocked vault, keeps that vault open until the joined copy opens in its place.
#[test]
fn a_relay_join_over_settings_locks_the_open_vault_only_when_the_copy_opens() {
    let folders = folders();
    let relay = fake_relay::FakeRelay::start();
    let (mut a, id) = relay_mac_a(&folders, &relay);
    let link = new_link(&mut a, &id);
    let mut b = folders.mac("mac-b");
    create(&mut b, "Work", OTHER_PASS, None);
    let work = current_id(&b);
    b.open_synced_sheet(None);
    b.sync.relay.source = super::sync::OpenSource::Relay;
    let _ = send_link(&mut b, &link);
    confirm_waiting_mac(&mut a);
    b.relay_join_poll_now_for_test();
    assert!(!b.host.session.is_locked(), "the join locks nothing");
    assert_eq!(current_id(&b), work);
    b.owner_ui.passphrase.push_str(PASS);
    b.relay_open_vault(None);
    b.relay_settle_for_test();
    assert!(!b.host.session.is_locked(), "{}", b.status_text);
    assert_ne!(current_id(&b), work);
    assert_eq!(names(&b), vec!["Alpha"]);
    assert_eq!(b.ui.sheet, None);
}

/// FLOW-06: "Join" and "Open…" of a shared vault in Settings › Connect show the download
/// in a sheet over Settings, with its result; the open vault stays open.
#[test]
fn opening_a_shared_vault_shows_its_progress_over_settings() {
    let folders = folders();
    let mut app = folders.mac("mac-a");
    create(&mut app, "Personal", PASS, None);
    super::open_settings(&mut app, super::SettingsSection::Connect);
    let store = crate::connect::VaultStoreView {
        team_id: "t_familyaaaa".to_owned(),
        vault_id: "0f3c2a10-5b7e-4d9a-8c21-6f0e4b1d9a77".to_owned(),
        name: "Family".to_owned(),
        account_id: String::new(),
        created_at: 1_790_000_000,
        shared: true,
        devices: Vec::new(),
        void: Vec::new(),
    };
    // No account on this computer: the sheet shows why nothing downloads.
    app.open_store_in_sheet(store, None);
    let ctx = egui::Context::default();
    let text = frames_in(&ctx, &mut app, Vec::new());
    assert!(
        matches!(
            &app.ui.sheet,
            Some(Sheet::Vault(VaultSheet::Sync(SyncSheet::OpenStore { .. })))
        ),
        "{:?}",
        app.ui.sheet
    );
    assert!(text.contains("Open Shared Vault"), "{text}");
    assert!(text.contains(super::sync::relay::CONNECT_SIGN_IN), "{text}");
    assert!(text.contains("Close"), "{text}");
    assert!(!app.host.session.is_locked());
    let escape = egui::Event::Key {
        key: egui::Key::Escape,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers: egui::Modifiers::NONE,
    };
    frames_in(&ctx, &mut app, vec![escape]);
    assert_eq!(app.ui.sheet, None);
    assert!(!app.host.session.is_locked());
    assert_eq!(app.place, crate::desktop::Place::Settings);
}

#[test]
fn a_mac_that_turned_relay_sync_off_joins_again_with_a_link_and_merges() {
    let folders = folders();
    let relay = fake_relay::FakeRelay::start();
    let (mut a, id) = relay_mac_a(&folders, &relay);
    // Mac B gets the vault through the relay.
    let (mut b, id_b) = join_b(&folders, &mut a, &id);

    // B turns relay sync off: it leaves the team, and the relay copy stays.
    b.relay_turn_off(&id_b, false, None).expect("off");
    b.relay_settle_for_test();
    let done = b.status_text.clone();
    assert!(done.contains("The copy on the relay stays."), "{done}");
    assert_eq!(relay.devices().len(), 1, "B left the team");
    add_item(&mut b, "Only on B", "SYNTH-only-b");

    // On again: "Join from another Mac" with a new link of A merges both.
    let link = new_link(&mut a, &id);
    b.sync_open_sheet(SyncSheet::RelaySetup { id: id_b.clone() }, None);
    b.sync.relay.mode = super::sync::relay::SetupMode::Join;
    let text = frames(&mut b);
    assert!(text.contains("Send link"), "{text}");
    b.sync.relay.link_input = link;
    b.relay_join_request(Some(id_b.clone()), None);
    b.relay_join_settle_for_test();
    let text = frames(&mut b);
    assert!(
        text.contains(concat!("Waiting for the other ", crate::computer!(), "…")),
        "{text}"
    );
    confirm_waiting_mac(&mut a);
    b.relay_join_poll_now_for_test();
    assert!(b.ui.sheet.is_none(), "{:?}", b.sync.relay.join_error);
    assert!(
        b.status_text.contains("merged with the relay copy"),
        "{}",
        b.status_text
    );
    assert!(b.is_relay(&id_b));
    a.sync_now();
    a.relay_settle_for_test();
    assert_eq!(names(&a), vec!["Alpha", "Only on B"]);
}

/// "Join from another Mac" for a vault of the list whose passphrase differs from the
/// relay copy's: the sheet asks for the passphrase of the copy, and the step stays on
/// the screen while the merge runs. A wrong one changes nothing and asks again; the
/// right one merges, and the vault takes the passphrase of the copy, as the other Macs
/// have it. "Cancel" in that step removes the new device.
#[test]
fn joining_a_relay_copy_under_another_passphrase_asks_for_it() {
    let folders = folders();
    let relay = fake_relay::FakeRelay::start();
    let (mut a, id) = relay_mac_a(&folders, &relay);
    let (mut b, id_b) = join_b(&folders, &mut a, &id);
    b.relay_turn_off(&id_b, false, None).expect("off");
    b.relay_settle_for_test();
    assert_eq!(relay.devices().len(), 1, "B left the team");
    b.host
        .session
        .change_passphrase(PASS, NEW_PASS, NEW_PASS)
        .expect("change");

    let link = new_link(&mut a, &id);
    b.sync_open_sheet(SyncSheet::RelaySetup { id: id_b.clone() }, None);
    b.sync.relay.mode = super::sync::relay::SetupMode::Join;
    b.sync.relay.link_input = link;
    b.relay_join_request(Some(id_b.clone()), None);
    b.relay_join_settle_for_test();
    confirm_waiting_mac(&mut a);
    b.relay_join_poll_now_for_test();
    b.relay_settle_for_test();
    let asks = Some(super::sync::relay::JoinView::Passphrase {
        team: "Personal".to_owned(),
    });
    assert_eq!(
        b.sync.relay.join_view(Some(&id_b)),
        asks,
        "{:?}",
        b.sync.relay.join_error
    );
    assert!(b.sync.relay.join_error.is_none());
    assert!(!b.is_relay(&id_b));
    assert_eq!(
        relay.devices().len(),
        2,
        "the new device waits for the step"
    );
    super::open_settings(&mut b, super::SettingsSection::Vault);
    let text = frames(&mut b);
    for expected in [
        "uses another passphrase than this vault",
        "Passphrase of the copy",
        concat!("takes it, as on your other ", crate::computers!()),
        "Merge",
    ] {
        assert!(text.contains(expected), "{expected}: {text}");
    }

    // A wrong passphrase changes nothing and asks again. The step stays while the
    // merge runs.
    b.relay_join_passphrase(Zeroizing::new(OTHER_PASS.to_owned()));
    assert_eq!(b.sync.relay.join_view(Some(&id_b)), asks);
    b.relay_settle_for_test();
    assert_eq!(b.sync.relay.join_view(Some(&id_b)), asks);
    let error = b.sync.relay.join_error.clone().expect("an error");
    assert!(error.contains("does not open the relay copy"), "{error}");
    assert!(!b.is_relay(&id_b));
    assert_eq!(relay.version(), 1);

    // The passphrase of the copy merges, and the vault takes it.
    add_item(&mut b, "Only on B", "SYNTH-only-b");
    b.relay_join_passphrase(Zeroizing::new(PASS.to_owned()));
    assert_eq!(b.sync.relay.join_view(Some(&id_b)), asks);
    b.relay_settle_for_test();
    assert!(b.is_relay(&id_b), "{:?}", b.sync.relay.join_error);
    assert!(b.sync.relay.join_view(Some(&id_b)).is_none());
    assert!(b.ui.sheet.is_none());
    assert!(
        b.status_text
            .contains("uses the passphrase of the relay copy now"),
        "{}",
        b.status_text
    );
    assert_eq!(relay.version(), 2);
    assert_eq!(names(&b), vec!["Alpha", "Only on B"]);
    lock(&mut b);
    unlock(&mut b, PASS);
    // Mac A syncs on with its passphrase.
    a.sync_now();
    a.relay_settle_for_test();
    assert_eq!(names(&a), vec!["Alpha", "Only on B"]);

    // "Cancel" in the passphrase step removes the new device. B takes another
    // passphrase first.
    b.relay_turn_off(&id_b, false, None).expect("off");
    b.relay_settle_for_test();
    b.host
        .session
        .change_passphrase(PASS, NEW_PASS, NEW_PASS)
        .expect("change");
    let devices = relay.devices().len();
    let link = new_link(&mut a, &id);
    b.sync_open_sheet(SyncSheet::RelaySetup { id: id_b.clone() }, None);
    b.sync.relay.mode = super::sync::relay::SetupMode::Join;
    b.sync.relay.link_input = link;
    b.relay_join_request(Some(id_b.clone()), None);
    b.relay_join_settle_for_test();
    confirm_waiting_mac(&mut a);
    b.relay_join_poll_now_for_test();
    b.relay_settle_for_test();
    assert_eq!(b.sync.relay.join_view(Some(&id_b)), asks);
    assert_eq!(relay.devices().len(), devices + 1);
    b.relay_sheet_closed();
    b.relay_settle_for_test();
    assert_eq!(relay.devices().len(), devices, "the new device left again");
    assert!(!b.is_relay(&id_b));
}

/// The team code is a one-time secret: the field is masked, and its text goes after
/// each try.
#[test]
fn the_team_code_field_is_masked_and_erased_after_each_try() {
    let folders = folders();
    let relay = fake_relay::FakeRelay::start();
    let mut a = folders.mac("mac-a");
    create(&mut a, "Personal", PASS, None);
    let id = current_id(&a);
    super::open_settings(&mut a, super::SettingsSection::Vault);
    a.sync_open_sheet(SyncSheet::RelaySetup { id: id.clone() }, None);
    let ctx = egui::Context::default();
    let _ = frames_in(&ctx, &mut a, Vec::new());
    let used = format!("apassy_tcd_{}", "0".repeat(64));
    a.sync.relay.url_input = relay.url.clone();
    a.sync.relay.team_code = used.clone();
    let text = frames_in(&ctx, &mut a, Vec::new());
    assert!(text.contains("Team code"), "{text}");
    assert!(!text.contains(&used), "the code shows: {text}");
    assert!(!text.contains("apassy_tcd_0"), "the code shows: {text}");
    let enter = egui::Event::Key {
        key: egui::Key::Enter,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers: egui::Modifiers::NONE,
    };
    let _ = frames_in(&ctx, &mut a, vec![enter]);
    a.relay_settle_for_test();
    assert!(
        a.status_text.contains("team code is wrong"),
        "{}",
        a.status_text
    );
    assert!(a.sync.relay.team_code.is_empty(), "erased after the try");
}

/// "Remove" in "Devices…" asks first. Cancel has the focus for the keyboard, so Return
/// keeps the Mac; "Remove" in the alert removes it. Opened with the pointer, "Remove"
/// and "Turn off" show no focus ring, and Return still presses Cancel.
#[test]
fn removing_a_mac_asks_first_and_return_keeps_it() {
    let folders = folders();
    let relay = fake_relay::FakeRelay::start();
    let (mut a, id) = relay_mac_a(&folders, &relay);
    let (b, id_b) = join_b(&folders, &mut a, &id);
    let device_b = b
        .host
        .vault_list
        .registry
        .get(&id_b)
        .and_then(|entry| entry.sync_relay())
        .expect("relay link")
        .device_id;

    // "Remove" and "Turn off" opened with the pointer: the alert shows no focus ring, and
    // Return still presses Cancel. It never removes the Mac or turns sync off. (First:
    // before B is a trusted device, and each with a new egui context.)
    let enter = egui::Event::Key {
        key: egui::Key::Enter,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers: egui::Modifiers::NONE,
    };
    super::open_settings(&mut a, super::SettingsSection::Vault);
    a.sync_open_sheet(SyncSheet::Devices { id: id.clone() }, None);
    let _ = settled_frames(&mut a);
    let ctx = egui::Context::default();
    let _ = frames_in(&ctx, &mut a, Vec::new());
    a.relay_ask_remove_for_test(device_b, "Synthetic Mac mini");
    let text = frames_in(&ctx, &mut a, Vec::new());
    assert!(
        text.contains("Remove “Synthetic Mac mini” from the relay?"),
        "{text}"
    );
    assert!(!super::kit::keyboard_mode(&ctx), "a pointer user");
    assert_eq!(ctx.memory(|memory| memory.focused()), None, "no focus ring");
    let _ = frames_in(&ctx, &mut a, vec![enter.clone()]);
    a.relay_settle_for_test();
    assert_eq!(relay.devices().len(), 2, "pointer Remove: nothing removed");
    assert!(
        !a.relay_remove_asked_for_test(),
        "pointer Remove: Return pressed Cancel"
    );
    a.ui.sheet = None;
    a.sync_open_sheet(SyncSheet::TurnOff { id: id.clone() }, None);
    let _ = settled_frames(&mut a);
    let ctx = egui::Context::default();
    let text = frames_in(&ctx, &mut a, Vec::new());
    assert!(
        text.contains("Stop syncing “Personal” through the relay?"),
        "{text}"
    );
    assert_eq!(ctx.memory(|memory| memory.focused()), None, "no focus ring");
    let _ = frames_in(&ctx, &mut a, vec![enter]);
    a.relay_settle_for_test();
    assert!(a.is_relay(&id), "relay sync stays on: {}", a.status_text);
    assert!(
        a.ui.sheet.is_none(),
        "pointer Turn off: Return pressed Cancel"
    );

    // A keyboard user. Mac B answers the questions of the vault: its trusted device has
    // its number in the sync team.
    let team = a
        .host
        .vault_list
        .registry
        .get(&id)
        .and_then(|entry| entry.sync_relay())
        .expect("relay link")
        .team_id
        .clone();
    const B_UUID: &str = "2a7d9c41-8e3b-4f6a-9d2c-1b0e5f4a3c2d";
    let key_before = {
        let shared = a.host.session.shared_vault();
        let mut guard = shared.lock().unwrap();
        let vault = guard.as_mut().expect("open vault");
        vault
            .register_trusted_device(
                B_UUID,
                "Synthetic Mac mini",
                crate::vault::TrustedDeviceKind::Mac,
                &[4u8; 65],
                None,
            )
            .expect("row of B");
        vault
            .set_trusted_device_relay_id(B_UUID, &team, device_b)
            .expect("number of B");
        vault.ensure_question_key().expect("key").key_id()
    };
    super::open_settings(&mut a, super::SettingsSection::Vault);
    a.sync_open_sheet(SyncSheet::Devices { id: id.clone() }, None);
    let _ = settled_frames(&mut a);
    let ctx = egui::Context::default();
    super::kit::set_keyboard_mode(&ctx, true);
    let _ = frames_in(&ctx, &mut a, Vec::new());
    a.relay_ask_remove_for_test(device_b, "Synthetic Mac mini");
    let text = frames_in(&ctx, &mut a, Vec::new());
    for expected in [
        "Remove “Synthetic Mac mini” from the relay?",
        "It keeps its vault but stops syncing, and it can no longer answer the questions of this vault: Apassy makes a new question key. To add it again you need a new link and the owner check.",
        "Cancel",
    ] {
        assert!(text.contains(expected), "{expected}: {text}");
    }
    let key = |key, modifiers| egui::Event::Key {
        key,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers,
    };
    let _ = frames_in(
        &ctx,
        &mut a,
        vec![key(egui::Key::Enter, egui::Modifiers::NONE)],
    );
    a.relay_settle_for_test();
    assert!(!a.relay_remove_asked_for_test(), "Return pressed Cancel");
    assert_eq!(relay.devices().len(), 2, "nothing removed");
    assert!(matches!(
        a.ui.sheet,
        Some(Sheet::Vault(VaultSheet::Sync(SyncSheet::Devices { .. })))
    ));

    // Escape closes the alert only.
    a.relay_ask_remove_for_test(device_b, "Synthetic Mac mini");
    let _ = frames_in(&ctx, &mut a, Vec::new());
    let _ = frames_in(
        &ctx,
        &mut a,
        vec![key(egui::Key::Escape, egui::Modifiers::NONE)],
    );
    assert!(!a.relay_remove_asked_for_test());
    assert_eq!(relay.devices().len(), 2);

    // Shift-Tab to "Remove", then Return: the Mac leaves the relay team.
    a.relay_ask_remove_for_test(device_b, "Synthetic Mac mini");
    let _ = frames_in(&ctx, &mut a, Vec::new());
    let _ = frames_in(
        &ctx,
        &mut a,
        vec![key(egui::Key::Tab, egui::Modifiers::SHIFT)],
    );
    let _ = frames_in(
        &ctx,
        &mut a,
        vec![key(egui::Key::Enter, egui::Modifiers::NONE)],
    );
    a.relay_settle_for_test();
    assert!(!a.relay_remove_asked_for_test());
    assert_eq!(relay.devices().len(), 1, "{}", a.status_text);
    assert!(
        a.status_text.contains("is removed from the relay"),
        "{}",
        a.status_text
    );
    // It left the questions too: its row is removed and the question key is new.
    let shared = a.host.session.shared_vault();
    let guard = shared.lock().unwrap();
    let vault = guard.as_ref().expect("open vault");
    assert_eq!(vault.trusted_device(B_UUID).unwrap(), None);
    assert!(vault.trusted_key_removed(&[4u8; 65]).unwrap());
    assert_ne!(
        vault.question_key().unwrap().expect("key").key_id(),
        key_before
    );
}

/// One frame at `time`. Returns each painted text and its position.
fn frame_texts(
    ctx: &egui::Context,
    app: &mut DesktopApp,
    time: f64,
    events: Vec<egui::Event>,
) -> Vec<(String, Pos2)> {
    fn texts(shape: &egui::Shape, out: &mut Vec<(String, Pos2)>) {
        match shape {
            egui::Shape::Text(text) => out.push((text.galley.text().to_owned(), text.pos)),
            egui::Shape::Vec(nested) => nested.iter().for_each(|inner| texts(inner, out)),
            _ => {}
        }
    }
    let input = RawInput {
        screen_rect: Some(Rect::from_min_size(Pos2::ZERO, SIZE)),
        time: Some(time),
        events,
        ..Default::default()
    };
    let output = ctx.run_ui(input, |ui| draw(app, ui));
    let mut out = Vec::new();
    for clipped in &output.shapes {
        texts(&clipped.shape, &mut out);
    }
    output.drop_without_applying_deltas();
    out
}

/// A quick click (press and release in one frame, as a tap on a trackpad) on
/// "Confirm…" opens the owner check above "Add a Device…", also the second time, and its
/// passphrase field takes the typed passphrase.
#[test]
fn a_quick_click_on_confirm_opens_the_owner_check_on_top_each_time() {
    let folders = folders();
    let relay = fake_relay::FakeRelay::start();
    let (mut a, id) = relay_mac_a(&folders, &relay);
    super::open_settings(&mut a, super::SettingsSection::Vault);
    let link = new_link(&mut a, &id);
    let mut b = folders.mac("mac-b");
    super::sync::begin_open(&mut b);
    b.sync.relay.source = super::sync::OpenSource::Relay;
    let _ = send_link(&mut b, &link);
    a.relay_add_mac_poll_for_test();
    let owner_check = egui::LayerId::new(
        egui::Order::Foreground,
        egui::Id::new(("apassy-sheet", "owner-check")),
    );
    let ctx = egui::Context::default();
    let mut time = 0.0;
    let mut frame = |a: &mut DesktopApp, events: Vec<egui::Event>| {
        time += 0.1;
        frame_texts(&ctx, a, time, events)
    };
    let quick_click = |at: Pos2| {
        let button = |pressed| egui::Event::PointerButton {
            pos: at,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        vec![egui::Event::PointerMoved(at), button(true), button(false)]
    };
    let at = |texts: &[(String, Pos2)], needle: &str| {
        texts
            .iter()
            .find(|(text, _)| text == needle)
            .map(|(_, pos)| *pos + Vec2::new(4.0, 4.0))
            .unwrap_or_else(|| panic!("no \"{needle}\": {texts:?}"))
    };
    let key = |key| egui::Event::Key {
        key,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers: egui::Modifiers::NONE,
    };
    let mut texts = Vec::new();
    for _ in 0..4 {
        texts = frame(&mut a, Vec::new());
    }
    for round in 1..=2 {
        let confirm = at(&texts, "Confirm…");
        let _ = frame(&mut a, vec![egui::Event::PointerMoved(confirm)]);
        let _ = frame(&mut a, quick_click(confirm));
        for _ in 0..4 {
            texts = frame(&mut a, Vec::new());
        }
        assert!(
            a.owner.check.is_some(),
            "round {round}: the owner check is open"
        );
        assert_eq!(
            ctx.memory(|memory| memory.top_modal_layer()),
            Some(owner_check),
            "round {round}: the owner check is the top sheet"
        );
        assert!(
            ctx.text_edit_focused(),
            "round {round}: the passphrase field has the focus"
        );
        if round == 1 {
            // Escape closes the check; a click in "Add a Device…" brings it to the front.
            let _ = frame(&mut a, vec![key(egui::Key::Escape)]);
            texts = frame(&mut a, Vec::new());
            assert!(a.owner.check.is_none());
            let title = at(&texts, "Add a device to “Personal”");
            let _ = frame(&mut a, vec![egui::Event::PointerMoved(title)]);
            let _ = frame(&mut a, quick_click(title));
            for _ in 0..4 {
                texts = frame(&mut a, Vec::new());
            }
        }
    }
    let _ = frame(&mut a, vec![egui::Event::Text(PASS.to_owned())]);
    let _ = frame(&mut a, vec![key(egui::Key::Enter)]);
    // The check runs on its own thread; each frame polls it.
    let start = Instant::now();
    while a.owner.check.is_some() && start.elapsed() < Duration::from_secs(20) {
        std::thread::sleep(Duration::from_millis(20));
        let _ = frame(&mut a, Vec::new());
    }
    a.relay_settle_for_test();
    assert_eq!(relay.devices().len(), 2, "{}", a.status_text);
}

/// Each relay call of the owner runs on its own thread: the window keeps drawing and
/// keeps the vault while the relay is slow, and shows what runs.
#[test]
fn relay_calls_of_the_owner_leave_the_window_responsive() {
    // Each slow call waits at a hold of the relay until the checks of the window are
    // done; a window that waits for the relay waits out SLOW and fails the QUICK check.
    const SLOW: Duration = Duration::from_millis(3000);
    const QUICK: Duration = Duration::from_millis(1800);
    let folders = folders();
    let relay = fake_relay::FakeRelay::start();
    let mut a = folders.mac("mac-a");
    create(&mut a, "Personal", PASS, None);
    add_item(&mut a, "Alpha", "SYNTH-alpha");
    let id = current_id(&a);
    super::open_settings(&mut a, super::SettingsSection::Vault);

    // "Turn on" with a slow first upload.
    let upload = relay.hold("PUT /v1/sync/snapshot", SLOW);
    a.sync_open_sheet(SyncSheet::RelaySetup { id: id.clone() }, None);
    let started = Instant::now();
    a.relay_enable_new(&id, &relay.url, &relay.team_code(), "Synthetic MacBook")
        .expect("sent");
    let text = frames(&mut a);
    add_item(&mut a, "While it uploads", "SYNTH-busy");
    assert!(
        started.elapsed() < QUICK,
        "the window waited for the relay: {:?}",
        started.elapsed()
    );
    assert!(
        text.contains("Apassy turns relay sync on and uploads the vault…"),
        "{text}"
    );
    assert_eq!(a.relay_jobs_for_test(), 1);
    upload.release();
    a.relay_settle_for_test();
    assert!(a.ui.sheet.is_none(), "{}", a.status_text);
    assert!(
        a.status_text.contains("syncs through the Apassy relay"),
        "{}",
        a.status_text
    );
    assert_eq!(relay.version(), 1);

    // "Sync Now" with a slow relay.
    let head = relay.hold("GET /v1/sync/head", SLOW);
    let started = Instant::now();
    a.sync_now();
    let text = frames(&mut a);
    assert!(a.host.session.with_vault(|_| ()).is_some());
    assert!(
        started.elapsed() < QUICK,
        "the window waited for the relay: {:?}",
        started.elapsed()
    );
    assert!(text.contains("Apassy syncs with the relay…"), "{text}");
    head.release();
    a.relay_settle_for_test();
    assert_eq!(a.status_text, "Saved to the relay.");
    assert_eq!(relay.version(), 2, "the change made during the upload");

    // "Add a Device…" and "Devices…" with a slow relay.
    let links = relay.hold("POST /v1/devices/links", SLOW);
    let devices = relay.hold("GET /v1/devices", SLOW);
    let started = Instant::now();
    a.sync_open_sheet(SyncSheet::AddMac { id: id.clone() }, None);
    let text = frames(&mut a);
    assert!(
        started.elapsed() < QUICK,
        "the window waited for the relay: {:?}",
        started.elapsed()
    );
    assert!(text.contains("Apassy asks the relay for a link…"), "{text}");
    links.release();
    devices.release();
    a.relay_settle_for_test();
    assert!(a.relay_add_mac_link_for_test().is_some());
    a.ui.sheet = None;
    let devices = relay.hold("GET /v1/devices", SLOW);
    let started = Instant::now();
    a.sync_open_sheet(SyncSheet::Devices { id: id.clone() }, None);
    let text = frames(&mut a);
    assert!(
        started.elapsed() < QUICK,
        "the window waited for the relay: {:?}",
        started.elapsed()
    );
    assert!(
        text.contains(concat!(
            "Apassy asks the relay for the ",
            crate::computers!(),
            "…"
        )),
        "{text}"
    );
    devices.release();
    let text = settled_frames(&mut a);
    assert!(
        text.contains("Synthetic MacBook") && text.contains(concat!("This ", crate::computer!())),
        "{text}"
    );
}

/// "Cancel" on a Mac that waits for the other Mac cancels its link on the relay, also
/// at a quit; after a confirmation it removes the new device.
#[test]
fn cancel_of_a_waiting_mac_cancels_its_link_on_the_relay() {
    let folders = folders();
    let relay = fake_relay::FakeRelay::start();
    let (mut a, id) = relay_mac_a(&folders, &relay);
    let mut b = folders.mac("mac-b");
    super::sync::begin_open(&mut b);
    b.sync.relay.source = super::sync::OpenSource::Relay;

    let link = new_link(&mut a, &id);
    let _ = send_link(&mut b, &link);
    assert_eq!(relay.pending_links(), 1);
    b.relay_join_cancel();
    b.relay_settle_for_test();
    assert_eq!(relay.pending_links(), 0, "the relay forgot the link");
    a.relay_add_mac_poll_for_test();
    assert!(a.relay_add_mac_links_for_test().is_empty());

    // A quit while B waits cancels the link too.
    let link = new_link(&mut a, &id);
    let _ = send_link(&mut b, &link);
    assert_eq!(relay.pending_links(), 1);
    b.relay_quit();
    assert_eq!(relay.pending_links(), 0, "the quit cancelled the link");

    // A confirmation that came first: the cancel removes the new device.
    let link = new_link(&mut a, &id);
    let _ = send_link(&mut b, &link);
    confirm_waiting_mac(&mut a);
    assert_eq!(relay.devices().len(), 2);
    b.relay_join_cancel();
    b.relay_settle_for_test();
    assert_eq!(relay.devices().len(), 1, "the new device left the team");
}

/// Picking a folder for a vault on the relay asks in the "Turn off" sheet, removes this
/// Mac from the relay team, then syncs with the folder. A locked vault says what stays.
#[test]
fn switching_a_relay_vault_to_a_folder_leaves_the_relay_team() {
    let folders = folders();
    let relay = fake_relay::FakeRelay::start();
    let (mut a, id) = relay_mac_a(&folders, &relay);
    let (mut b, id_b) = join_b(&folders, &mut a, &id);
    assert_eq!(relay.devices().len(), 2);

    super::open_settings(&mut b, super::SettingsSection::Vault);
    b.relay_switch_to_folder(&id_b, folders.dropbox.clone(), None);
    let text = settled_frames(&mut b);
    assert!(
        text.contains("Sync “Personal” with Dropbox instead of the relay?"),
        "{text}"
    );
    assert!(
        text.contains(concat!(
            "this ",
            crate::computer!(),
            " leaves the relay team"
        )),
        "{text}"
    );
    assert!(text.contains("Switch"), "{text}");
    b.relay_turn_off(&id_b, false, Some(folders.dropbox.clone()))
        .expect("switch");
    b.relay_settle_for_test();
    assert_eq!(relay.devices().len(), 1, "B left the relay team");
    let entry = b
        .host
        .vault_list
        .registry
        .get(&id_b)
        .expect("entry")
        .clone();
    assert!(entry.sync_relay().is_none());
    assert_eq!(
        entry.sync_file(),
        Some(folders.dropbox.join("Personal.apassy"))
    );
    assert!(
        b.status_text.contains("syncs with Dropbox"),
        "{}",
        b.status_text
    );
    assert!(
        b.status_text.contains("The copy on the relay stays."),
        "{}",
        b.status_text
    );
    assert!(b.ui.sheet.is_none());

    // "Turn off" of a locked vault waits for an unlock: the key of this Mac is in the
    // vault, and it leaves only with the vault unlocked.
    lock(&mut a);
    let err = a.relay_turn_off(&id, false, None).unwrap_err();
    assert!(err.contains("Open and unlock “Personal” first"), "{err}");
    assert!(a.is_relay(&id), "relay sync stays on");
    unlock(&mut a, PASS);
    let row = a
        .host
        .session
        .with_vault(|vault| vault.relay_device())
        .expect("vault")
        .expect("row");
    assert!(row.is_some(), "the device key stays in the vault");
    assert_eq!(relay.devices().len(), 1);
}

/// A damaged copy on the relay offers "Replace with this Mac's vault…" behind a sheet;
/// the replace uploads this vault as a new version.
#[test]
fn a_damaged_relay_copy_offers_replace_with_this_macs_vault() {
    let folders = folders();
    let relay = fake_relay::FakeRelay::start();
    let (mut a, id) = relay_mac_a(&folders, &relay);
    let (mut b, _) = join_b(&folders, &mut a, &id);
    add_item(&mut b, "Beta", "SYNTH-beta");
    b.sync_now();
    b.relay_settle_for_test();
    assert_eq!(relay.version(), 2);
    relay.corrupt_snapshot(2);

    a.sync_now();
    a.relay_settle_for_test();
    assert_eq!(a.sync.statuses.get(&id), Some(&UiStatus::Damaged));
    super::open_settings(&mut a, super::SettingsSection::Vault);
    let text = frames(&mut a);
    assert!(
        text.contains("The copy of “Personal” on the relay fails a check"),
        "{text}"
    );
    assert!(
        text.contains(concat!(
            "Replace with this ",
            crate::computer!(),
            "'s vault…"
        )),
        "{text}"
    );

    a.ui.sheet = Some(Sheet::Vault(VaultSheet::Sync(SyncSheet::ReplaceDamaged {
        id: id.clone(),
    })));
    let text = frames(&mut a);
    assert!(
        text.contains("Replace the damaged copy on the relay?"),
        "{text}"
    );
    a.relay_replace(&id);
    let text = frames(&mut a);
    assert!(
        text.contains(concat!(
            "Apassy uploads the vault of this ",
            crate::computer!(),
            " to the relay…"
        )) || a.relay_jobs_for_test() == 0,
        "{text}"
    );
    a.relay_settle_for_test();
    assert_eq!(relay.version(), 3);
    assert!(a.ui.sheet.is_none(), "{}", a.status_text);
    assert!(a.sync.notice.is_none());
    assert!(matches!(
        a.sync.statuses.get(&id),
        Some(UiStatus::UpToDate(_))
    ));
    assert!(
        a.status_text.starts_with(concat!(
            "The relay has the vault of this ",
            crate::computer!(),
            " now."
        )),
        "{}",
        a.status_text
    );
    // B merges version 3 and keeps its own change.
    b.sync_now();
    b.relay_settle_for_test();
    assert_eq!(names(&b), vec!["Alpha", "Beta"]);
}

/// Settings reads the receipts that the other Macs send after a merge: "Received by".
#[test]
fn received_by_shows_the_receipt_of_the_other_mac() {
    let folders = folders();
    let relay = fake_relay::FakeRelay::start();
    let (mut a, id) = relay_mac_a(&folders, &relay);
    let (mut b, _) = join_b(&folders, &mut a, &id);
    add_item(&mut a, "Gamma", "SYNTH-gamma");
    a.sync_now();
    a.relay_settle_for_test();
    assert_eq!(relay.version(), 2);
    b.sync_now();
    b.relay_settle_for_test();
    assert_eq!(names(&b), vec!["Alpha", "Gamma"]);

    super::open_settings(&mut a, super::SettingsSection::Vault);
    let text = settled_frames(&mut a);
    // The fake relay sends no device names; the real relay does (contract section 9).
    // The tag of the row says "Saved to the relay"; the line under it does not say it
    // again.
    assert!(text.contains("Saved to the relay"), "the tag: {text}");
    assert!(
        text.contains(concat!(
            "Received by another ",
            crate::computer!(),
            " just now."
        )),
        "{text}"
    );
    assert!(!text.contains("Saved to the relay. Received"), "{text}");
}

/// A passphrase that changed on another Mac: the check with the relay copy runs on its
/// own thread, and its answer closes the sheet.
#[test]
fn a_new_passphrase_from_another_mac_on_the_relay_rekeys_off_the_window_thread() {
    let folders = folders();
    let relay = fake_relay::FakeRelay::start();
    let (mut a, id) = relay_mac_a(&folders, &relay);
    let (mut b, id_b) = join_b(&folders, &mut a, &id);
    a.host
        .session
        .change_passphrase(PASS, NEW_PASS, NEW_PASS)
        .expect("change");
    add_item(&mut a, "After change", "SYNTH-after");
    a.sync_now();
    a.relay_settle_for_test();
    b.sync_now();
    b.relay_settle_for_test();
    assert_eq!(b.sync.statuses.get(&id_b), Some(&UiStatus::NeedsPassphrase));
    assert!(matches!(
        b.ui.sheet,
        Some(Sheet::Vault(VaultSheet::Sync(
            SyncSheet::NewPassphrase { .. }
        )))
    ));
    b.relay_take_passphrase(&id_b, Zeroizing::new(OTHER_PASS.to_owned()));
    b.relay_settle_for_test();
    assert!(b.status_text.contains("does not open"), "{}", b.status_text);
    assert!(b.ui.sheet.is_some(), "the sheet stays for another try");
    b.relay_take_passphrase(&id_b, Zeroizing::new(NEW_PASS.to_owned()));
    b.relay_settle_for_test();
    assert!(b.ui.sheet.is_none(), "{}", b.status_text);
    assert!(
        b.status_text.contains("uses the new passphrase"),
        "{}",
        b.status_text
    );
    assert_eq!(names(&b), vec!["After change", "Alpha"]);
}

/// A relay restored from a backup, with one Mac in the team: the Mac refuses the older
/// copy, Settings offers "Use the relay copy…", and the Mac syncs again with the same
/// device. Nothing is lost.
#[test]
fn a_lone_mac_after_a_relay_rollback_uses_the_relay_copy() {
    let folders = folders();
    let relay = fake_relay::FakeRelay::start();
    let (mut a, id) = relay_mac_a(&folders, &relay);
    add_item(&mut a, "Beta", "SYNTH-beta");
    a.sync_now();
    a.relay_settle_for_test();
    assert_eq!(relay.version(), 2);
    relay.roll_back_to(1);
    add_item(&mut a, "Gamma", "SYNTH-gamma");
    a.sync_now();
    a.relay_settle_for_test();
    let status = a.sync.statuses.get(&id).cloned().expect("status");
    assert!(super::sync::relay::refused_copy(&status), "{status:?}");
    super::open_settings(&mut a, super::SettingsSection::Vault);
    let text = frames(&mut a);
    assert!(text.contains("Use the relay copy…"), "{text}");

    a.sync_open_sheet(SyncSheet::UseRelayCopy { id: id.clone() }, None);
    let text = frames(&mut a);
    assert!(text.contains("Use the copy on the relay?"), "{text}");
    a.relay_use_copy(&id);
    a.relay_settle_for_test();
    assert!(a.ui.sheet.is_none(), "{}", a.status_text);
    assert!(
        a.status_text.starts_with("Apassy merged the relay copy"),
        "{}",
        a.status_text
    );
    assert_eq!(relay.version(), 2);
    assert_eq!(relay.devices().len(), 1, "the device stays");
    assert!(matches!(
        a.sync.statuses.get(&id),
        Some(UiStatus::UpToDate(_))
    ));
    assert_eq!(names(&a), vec!["Alpha", "Beta", "Gamma"]);
}

/// A relay restored from a backup that predates a passphrase change: "Use the relay
/// copy" needs the passphrase of that copy, so the passphrase sheet opens. It asks for
/// the passphrase of the copy, not for a new one; that passphrase only opens the copy
/// for the merge, the vault keeps the passphrase of this Mac, and the result says so.
/// Nothing is lost.
#[test]
fn use_the_relay_copy_asks_for_the_passphrase_of_an_older_copy() {
    let folders = folders();
    let relay = fake_relay::FakeRelay::start();
    let (mut a, id) = relay_mac_a(&folders, &relay);
    a.host
        .session
        .change_passphrase(PASS, NEW_PASS, NEW_PASS)
        .expect("change");
    add_item(&mut a, "Beta", "SYNTH-beta");
    a.sync_now();
    a.relay_settle_for_test();
    assert_eq!(relay.version(), 2);
    relay.roll_back_to(1);
    a.sync_now();
    a.relay_settle_for_test();
    let status = a.sync.statuses.get(&id).cloned().expect("status");
    assert!(super::sync::relay::refused_copy(&status), "{status:?}");
    a.sync_open_sheet(SyncSheet::UseRelayCopy { id: id.clone() }, None);
    a.relay_use_copy(&id);
    a.relay_settle_for_test();
    assert_eq!(a.sync.statuses.get(&id), Some(&UiStatus::NeedsPassphrase));
    assert!(
        matches!(
            a.ui.sheet,
            Some(Sheet::Vault(VaultSheet::Sync(
                SyncSheet::NewPassphrase { .. }
            )))
        ),
        "{}",
        a.status_text
    );
    let text = frames(&mut a);
    assert!(text.contains("uses another passphrase"), "{text}");
    assert!(text.contains("Passphrase of the copy"), "{text}");
    assert!(text.contains("keeps its passphrase"), "{text}");
    assert!(
        !text.contains(concat!("changed on another ", crate::computer!())),
        "{text}"
    );
    a.ui.sheet = None;
    super::open_settings(&mut a, super::SettingsSection::Vault);
    let text = frames(&mut a);
    assert!(text.contains("Type the passphrase of the copy…"), "{text}");
    assert!(
        text.contains(super::sync::relay::OLDER_COPY_WORDS),
        "{text}"
    );
    assert!(
        !text.contains(concat!("changed on another ", crate::computer!())),
        "{text}"
    );

    a.relay_take_passphrase(&id, Zeroizing::new(PASS.to_owned()));
    a.relay_settle_for_test();
    assert!(a.ui.sheet.is_none(), "{}", a.status_text);
    assert!(
        a.status_text
            .contains(concat!("keeps the passphrase of this ", crate::computer!())),
        "{}",
        a.status_text
    );
    assert!(
        !a.status_text.contains("new passphrase"),
        "{}",
        a.status_text
    );
    assert!(matches!(
        a.sync.statuses.get(&id),
        Some(UiStatus::UpToDate(_))
    ));
    assert_eq!(relay.version(), 2);
    assert_eq!(names(&a), vec!["Alpha", "Beta"]);
    lock(&mut a);
    unlock(&mut a, NEW_PASS);
}

/// "Sync Now" that a pause ends (the pause of "Turn off", or a lock) tells nothing: no
/// problem status and no "The vault is locked." while the vault is unlocked.
#[test]
fn a_sync_now_that_a_pause_ends_tells_nothing() {
    let folders = folders();
    let relay = fake_relay::FakeRelay::start();
    let (mut a, id) = relay_mac_a(&folders, &relay);
    add_item(&mut a, "Beta", "SYNTH-beta");
    relay.delay("PUT /v1/sync/snapshot", Duration::from_secs(3));
    let puts = relay.count("PUT /v1/sync/snapshot");
    let before = a.sync.statuses.get(&id).cloned();
    a.status_text.clear();
    a.sync_now();
    let deadline = Instant::now() + Duration::from_secs(10);
    while relay.count("PUT /v1/sync/snapshot") == puts && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    a.relay_of(&id).expect("relay").pause();
    a.relay_settle_for_test();
    assert_eq!(a.sync.statuses.get(&id).cloned(), before);
    assert!(!a.status_text.contains("locked"), "{}", a.status_text);
    assert!(!a.host.session.is_locked());
}

/// A team code that the relay refuses leaves a folder sync as it was; a good code then
/// moves the vault from the folder to the relay.
#[test]
fn a_refused_team_code_keeps_the_folder_sync() {
    let folders = folders();
    let relay = fake_relay::FakeRelay::start();
    let mut a = folders.mac("mac-a");
    create(&mut a, "Personal", PASS, Some(&folders.dropbox));
    add_item(&mut a, "Alpha", "SYNTH-alpha");
    let id = current_id(&a);
    let file = Some(folders.dropbox.join("Personal.apassy"));
    assert_eq!(
        a.host.vault_list.registry.get(&id).unwrap().sync_file(),
        file
    );
    let state = a
        .host
        .vault_list
        .data_dir
        .join("sync")
        .join(format!("{id}.json"));

    let used = format!("apassy_tcd_{}", "0".repeat(64));
    a.relay_enable_new(&id, &relay.url, &used, "Synthetic MacBook")
        .expect("sent");
    a.relay_settle_for_test();
    assert!(
        a.status_text.contains("Folder sync stays on."),
        "{}",
        a.status_text
    );
    assert_eq!(
        a.host.vault_list.registry.get(&id).unwrap().sync_file(),
        file
    );
    let kept = crate::sync::read_state(&state).expect("state").expect("on");
    assert_eq!(kept.transport, crate::sync::TransportKind::Folder);

    a.relay_enable_new(&id, &relay.url, &relay.team_code(), "Synthetic MacBook")
        .expect("sent");
    a.relay_settle_for_test();
    assert!(a.is_relay(&id), "{}", a.status_text);
    let moved = crate::sync::read_state(&state).expect("state").expect("on");
    assert_eq!(moved.transport, crate::sync::TransportKind::Relay);
    let staged = a
        .host
        .vault_list
        .data_dir
        .join("sync")
        .join(format!("{id}.relay-new.json"));
    assert!(!staged.exists());
    add_item(&mut a, "Beta", "SYNTH-beta");
    a.sync_now();
    a.relay_settle_for_test();
    assert_eq!(a.status_text, "Saved to the relay.");
    assert_eq!(relay.version(), 2);
}

/// While relay sync turns on, the sync setting of the vault waits: a folder pick does
/// not delete the relay state that the call writes.
#[test]
fn the_sync_setting_waits_while_relay_sync_turns_on() {
    let folders = folders();
    let relay = fake_relay::FakeRelay::start();
    let mut a = folders.mac("mac-a");
    create(&mut a, "Personal", PASS, None);
    add_item(&mut a, "Alpha", "SYNTH-alpha");
    let id = current_id(&a);
    let teams = relay.hold("POST /v1/teams", Duration::from_millis(1500));
    a.relay_enable_new(&id, &relay.url, &relay.team_code(), "Synthetic MacBook")
        .expect("sent");
    let started = Instant::now();
    let refused = a.sync_enable(&id, &folders.dropbox);
    assert!(started.elapsed() < Duration::from_millis(500));
    assert!(
        refused
            .as_ref()
            .is_err_and(|text| text.contains("turning on or off")),
        "{refused:?}"
    );
    teams.release();
    a.relay_settle_for_test();
    assert!(a.is_relay(&id), "{}", a.status_text);
    add_item(&mut a, "Beta", "SYNTH-beta");
    a.sync_now();
    a.relay_settle_for_test();
    assert_eq!(a.status_text, "Saved to the relay.");
}

/// A lock drops the relay key and the access token at once, without a step of the
/// worker.
#[test]
fn a_lock_drops_the_relay_key_at_once() {
    let folders = folders();
    let relay = fake_relay::FakeRelay::start();
    let (mut a, id) = relay_mac_a(&folders, &relay);
    a.sync_now();
    a.relay_settle_for_test();
    let sync = a.relay_of(&id).expect("relay");
    assert!(sync.has_session(), "the sync loaded the key");
    lock(&mut a);
    assert!(!sync.has_session(), "the lock dropped the key");
}

/// A new Mac whose link answer the network lost tries again with the same key: the
/// relay gives the same answer, so the code is not used up.
#[test]
fn a_lost_link_answer_does_not_use_up_the_code() {
    let folders = folders();
    let relay = fake_relay::FakeRelay::start();
    let (mut a, id) = relay_mac_a(&folders, &relay);
    let link = new_link(&mut a, &id);
    let mut b = folders.mac("mac-b");
    super::sync::begin_open(&mut b);
    b.sync.relay.source = super::sync::OpenSource::Relay;
    relay.lose_next_answers("POST /v1/devices/link", 1);
    b.sync.relay.link_input = link.clone();
    b.sync.relay.device_input = "Synthetic Mac mini".to_owned();
    b.relay_join_request(None, None);
    b.relay_join_settle_for_test();
    assert!(b.sync.relay.join_view(None).is_none());
    let error = b.sync.relay.join_error.clone().unwrap_or_default();
    assert!(error.contains("Relay not reachable"), "{error}");

    let safety = send_link(&mut b, &link);
    a.relay_add_mac_poll_for_test();
    let links = a.relay_add_mac_links_for_test();
    assert_eq!(links.len(), 1, "{links:?}");
    assert_eq!(links[0].safety.as_deref(), Some(safety.as_str()));
    confirm_waiting_mac(&mut a);
    b.relay_join_poll_now_for_test();
    assert_eq!(
        b.sync.relay.join_view(None),
        Some(super::sync::relay::JoinView::Ready {
            team: "Personal".to_owned()
        }),
        "{:?}",
        b.sync.relay.join_error
    );
}

// ---- Questions through the relay (ADR 0025 §3e, plan §A6 and §A7). ----

/// The membership of the questions of the open vault of `app`.
fn questions_of(app: &DesktopApp) -> Option<crate::vault::RelayMembership> {
    app.host
        .session
        .with_vault(|vault| crate::relay::membership::questions_membership(vault).expect("read"))
        .flatten()
}

/// A vault that syncs through iCloud Drive, not the relay: "Send questions through the
/// relay" opens the sheet of a notifications-only team. Its "Turn On…" runs the owner
/// check before any relay call; then the relay makes the team, and the vault keeps a
/// membership for the questions only, the question key, and this Mac as a trusted device.
/// Relay sync stays off. Off needs no check.
#[test]
fn questions_through_a_notifications_only_team_need_the_owner_check() {
    use crate::broker::approvals::{OwnerAction, OwnerAuthError, OwnerCheck};
    use crate::desktop::owner_check::OwnerRequest;
    use crate::vault::{MembershipPurpose, TrustedDeviceKind};
    let folders = folders();
    let relay = fake_relay::FakeRelay::start();
    let mut a = folders.mac("mac-a");
    create(&mut a, "Personal", PASS, Some(&folders.icloud));
    let id = current_id(&a);
    super::open_settings(&mut a, super::SettingsSection::Devices);

    a.questions_turn_on(None);
    assert!(a.owner.check.is_none(), "the sheet first");
    assert!(
        matches!(
            &a.ui.sheet,
            Some(Sheet::Vault(VaultSheet::Sync(SyncSheet::QuestionsTeam { id: shown }))) if *shown == id
        ),
        "{:?}",
        a.ui.sheet
    );
    let text = frames(&mut a);
    for expected in [
        super::sync::questions::OWN_SERVER_TITLE,
        "Server address",
        concat!("Name of this ", crate::computer!()),
        "Connect…",
    ] {
        assert!(text.contains(expected), "{expected}: {text}");
    }

    // A code of the wrong form never reaches the owner check.
    let entry = a.host.vault_list.registry.get(&id).cloned().expect("entry");
    let refused = a.questions_ask_new_team(
        &entry,
        &relay.url,
        Zeroizing::new("not-a-team-code".to_owned()),
        "Synthetic MacBook",
        None,
    );
    assert!(refused.is_err());
    assert!(a.owner.check.is_none());

    // "Turn On…": the owner check names the relay and a new team. Nothing changes yet.
    a.questions_ask_new_team(
        &entry,
        &relay.url,
        Zeroizing::new(relay.team_code()),
        "Synthetic MacBook",
        None,
    )
    .expect("fields");
    let request = a.owner.check.as_ref().expect("owner check").request.clone();
    let OwnerRequest::EnableRelayQuestions {
        relay_url,
        team_id: None,
    } = &request
    else {
        panic!("{request:?}");
    };
    assert_eq!(
        request.action(),
        OwnerAction::EnableRelayQuestions {
            relay_url: relay_url.clone(),
            team_id: None
        }
    );
    assert!(
        request
            .describe()
            .starts_with("Connect this vault to the server at"),
        "{}",
        request.describe()
    );
    assert_eq!(
        a.confirm_owner_now(OwnerCheck::passphrase(OTHER_PASS)),
        Err(OwnerAuthError::WrongPassphrase)
    );
    a.questions_settle_for_test();
    assert!(questions_of(&a).is_none(), "no team without the check");
    assert!(
        a.host
            .session
            .with_vault(|vault| vault.question_key().expect("read").is_none())
            .expect("open")
    );

    // The check passes: the relay makes the team, and the vault keeps it.
    a.questions_ask_new_team(
        &entry,
        &relay.url,
        Zeroizing::new(relay.team_code()),
        "Synthetic MacBook",
        None,
    )
    .expect("fields");
    a.confirm_owner_now(OwnerCheck::passphrase(PASS))
        .expect("owner check");
    a.questions_settle_for_test();
    assert!(
        a.status_text
            .starts_with("Questions now also go to your other devices through the relay."),
        "{}",
        a.status_text
    );
    assert!(a.ui.sheet.is_none(), "the sheet closes");
    let membership = questions_of(&a).expect("a questions membership");
    assert_eq!(
        membership.purposes,
        std::collections::BTreeSet::from([MembershipPurpose::Questions]),
        "notifications only"
    );
    let (key, devices, sync) = a
        .host
        .session
        .with_vault(|vault| {
            (
                vault.question_key().expect("read"),
                vault.trusted_devices().expect("read"),
                vault.relay_device().expect("read"),
            )
        })
        .expect("open");
    assert!(key.is_some(), "the question key");
    assert!(sync.is_none(), "relay sync stays off");
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0].kind, TrustedDeviceKind::Mac);
    assert_eq!(devices[0].name, "Synthetic MacBook");
    assert_eq!(devices[0].sign_key, membership.public_key);
    assert_eq!(
        devices[0].relay_devices.get(&membership.team_id),
        Some(&membership.device_id)
    );
    let text = frames(&mut a);
    assert!(text.contains(super::devices::ADD_DEVICE), "{text}");

    // Off: no check; the membership and its key go, and the vault keeps its sync.
    a.questions_turn_off();
    assert!(a.owner.check.is_none(), "off needs no owner check");
    assert!(questions_of(&a).is_none());
    assert!(
        a.host
            .vault_list
            .registry
            .get(&id)
            .expect("entry")
            .sync_relay()
            .is_none()
    );
}

/// "Add an iPhone…" of a notifications-only team shows the link as a QR code. The
/// iPhone that joins with it (`join_attach`) shows the safety words; "Confirm…" needs the
/// owner check for exactly that iPhone, and a wrong passphrase adds nothing. After the
/// check, the iPhone is in the team; once its own row syncs, Devices lists it. A second
/// device (an iPad) adds the same way with its own link, check, row and answer key.
#[test]
fn add_an_iphone_to_the_questions_shows_a_qr_code_and_needs_the_owner_check() {
    use crate::broker::approvals::{OwnerAction, OwnerAuthError, OwnerCheck};
    use crate::desktop::owner_check::OwnerRequest;
    use crate::sync::PendingJoin;
    use crate::vault::TrustedDeviceKind;
    let folders = folders();
    let relay = fake_relay::FakeRelay::start();
    let mut a = folders.mac("mac-a");
    create(&mut a, "Personal", PASS, Some(&folders.icloud));
    let id = current_id(&a);
    super::open_settings(&mut a, super::SettingsSection::Devices);
    let entry = a.host.vault_list.registry.get(&id).cloned().expect("entry");
    a.questions_ask_new_team(
        &entry,
        &relay.url,
        Zeroizing::new(relay.team_code()),
        "Synthetic MacBook",
        None,
    )
    .expect("fields");
    a.confirm_owner_now(OwnerCheck::passphrase(PASS))
        .expect("owner check");
    a.questions_settle_for_test();
    let membership = questions_of(&a).expect("on");

    // "Add a Device…" › iPhone: the guide picks the vault's team on this server.
    super::devices::guide_pick_for_test(
        &mut a,
        &egui::Context::default(),
        super::devices::AddKind::Iphone,
    );
    assert_eq!(a.ui.devices.adding, Some(super::devices::AddKind::Iphone));
    assert!(
        matches!(
            &a.ui.sheet,
            Some(Sheet::Vault(VaultSheet::Sync(SyncSheet::AddIphone { .. })))
        ),
        "{:?}",
        a.ui.sheet
    );
    let text = settled_frames(&mut a);
    let link = a.relay_add_mac_link_for_test().expect("a link");
    assert!(
        link.starts_with(&format!(
            "{}/link#apassy_lnk_{}",
            relay.url, membership.team_id
        )),
        "{link}"
    );
    // Step 2 of the guide for an iPhone: the code to scan, no link to copy.
    for expected in [
        super::devices::SCAN_TITLE,
        super::devices::SCAN_IPHONE,
        super::devices::EXPIRES_IN,
        "Cancel",
    ] {
        assert!(text.contains(expected), "{expected}: {text}");
    }
    for gone in ["Copy link", "Copy", "Apassy relay", "via "] {
        assert!(
            !text.contains(gone),
            "Connect must not copy its capability to the pasteboard: {gone}: {text}"
        );
    }
    assert_qr_encodes(a.relay_add_mac_qr_for_test().expect("a QR code"), &link);

    // The iPhone scans the code and asks, as `join_attach` does: its link carries its
    // answer key.
    let phone_key = crate::sync::DeviceKey::generate().expect("key");
    let link_name =
        crate::questions::device_link::link_device_name("Test iPhone", phone_key.public_key())
            .expect("name");
    let pending = PendingJoin::request(&link, "", &link_name).expect("join");
    assert_eq!(pending.safety.split_whitespace().count(), 6);
    a.relay_add_mac_poll_for_test();
    let links = a.relay_add_mac_links_for_test();
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].device_name, link_name);
    assert_eq!(
        links[0]
            .safety
            .as_deref()
            .unwrap()
            .split_whitespace()
            .count(),
        2,
        "legacy wire proof"
    );
    let text = frames(&mut a);
    // Step 3 of the guide: the device, the six safety words, Refuse and Confirm….
    for expected in [
        super::devices::join_title("Test iPhone").as_str(),
        super::devices::WORDS_LEAD,
        "Refuse",
        "Confirm…",
    ] {
        assert!(text.contains(expected), "{expected}: {text}");
    }
    assert!(!text.contains(&link_name), "the key is not shown: {text}");
    assert!(shows_words(&text, &pending.safety), "{text}");

    // "Confirm…" opens the owner check for exactly this iPhone.
    a.relay_ask_confirm_for_test(links[0].id);
    let request = a.owner.check.as_ref().expect("owner check").request.clone();
    assert!(
        matches!(request, OwnerRequest::ConfirmQuestionsDevice { ref vault, .. } if *vault == id),
        "{request:?}"
    );
    assert_eq!(
        request.action(),
        OwnerAction::ConfirmSyncDevice {
            link_id: links[0].id,
            // The proof covers the answer key in the name.
            device_name: link_name.clone(),
            public_key: links[0].public_key.clone(),
        }
    );
    assert_eq!(
        request.action().reason(),
        "add the device \"Test iPhone\" to the sync of this vault"
    );
    assert!(
        request
            .describe()
            .starts_with("Add the iPhone \"Test iPhone\" to the questions of this vault"),
        "{}",
        request.describe()
    );
    assert_eq!(
        a.confirm_owner_now(OwnerCheck::passphrase(OTHER_PASS)),
        Err(OwnerAuthError::WrongPassphrase)
    );
    a.relay_settle_for_test();
    assert!(pending.poll().expect("poll").is_none(), "not confirmed");
    let no_iphone = |a: &DesktopApp| {
        a.host
            .session
            .with_vault(|vault| {
                vault
                    .trusted_devices()
                    .expect("read")
                    .iter()
                    .all(|device| device.kind == TrustedDeviceKind::Mac)
            })
            .expect("open")
    };
    assert!(no_iphone(&a), "no row before the confirmation");

    // Even an owner proof cannot confirm after the locally held code expires.
    let expiry = a.relay_set_link_expiry_for_test(0).unwrap();
    a.relay_ask_confirm_for_test(links[0].id);
    a.confirm_owner_now(OwnerCheck::passphrase(PASS))
        .expect("owner check");
    a.relay_settle_for_test();
    assert!(pending.poll().unwrap().is_none());
    assert!(no_iphone(&a));
    a.relay_set_link_expiry_for_test(expiry).unwrap();
    a.relay_ask_confirm_for_test(links[0].id);
    a.confirm_owner_now(OwnerCheck::passphrase(PASS))
        .expect("owner check");
    a.relay_settle_for_test();
    assert_eq!(
        a.status_text,
        "Connected. Test iPhone can now show requests and answer with Face ID. Turn on request notifications on the iPhone for push alerts.",
        "{}",
        a.status_text
    );
    let joined = pending.poll().expect("poll").expect("confirmed");
    assert_eq!(joined.member().team_id(), membership.team_id);

    // The confirmation wrote the row of the iPhone from the keys of its link; it reaches
    // the iPhone with the sync of the vault. Devices lists it, with "Remove…".
    let row = a
        .host
        .session
        .with_vault(|vault| {
            vault
                .trusted_devices()
                .expect("read")
                .into_iter()
                .find(|device| device.kind == TrustedDeviceKind::Iphone)
        })
        .expect("open")
        .expect("the row of the iPhone");
    assert_eq!(row.name, "Test iPhone");
    assert_eq!(row.sign_key, joined.member().public_key());
    assert_eq!(row.answer_key.as_deref(), Some(phone_key.public_key()));
    assert_eq!(
        row.relay_devices.get(&membership.team_id),
        Some(&joined.device_id())
    );
    a.ui.sheet = None;
    // Settings › Devices: the row of the iPhone with how it connects and "Remove
    // Device…"; its kind and role are the hover text of the row.
    super::open_settings(&mut a, super::SettingsSection::Devices);
    let text = frames(&mut a);
    a.questions_settle_for_test();
    // This Mac's row has the name of the machine, not its device name on the relay.
    for expected in [
        super::devices::THIS_DEVICE,
        "Test iPhone",
        super::devices::REMOVE_DEVICE,
    ] {
        assert!(text.contains(expected), "{expected}: {text}");
    }
    let rows = a.questions_devices();
    assert_eq!(
        rows.iter()
            .map(|row| (row.name.as_str(), row.removable))
            .collect::<Vec<_>>(),
        [("Synthetic MacBook", false), ("Test iPhone", true)]
    );

    // "Add an iPhone…" again (B1: an iPhone and an iPad, or two iPhones): the run makes
    // a new link, needs its own owner check, and writes the row of its device with its
    // own answer key. Devices then lists both, and each has its own device on the relay.
    let ipad_key = crate::sync::DeviceKey::generate().expect("key");
    a.ui.sheet = None;
    a.questions_add_iphone(None);
    settled_frames(&mut a);
    let ipad_link = a.relay_add_mac_link_for_test().expect("a link");
    assert_ne!(ipad_link, link, "a new link each time");
    let ipad_name =
        crate::questions::device_link::link_device_name("Test iPad", ipad_key.public_key())
            .expect("name");
    let ipad_pending = PendingJoin::request(&ipad_link, "", &ipad_name).expect("join");
    a.relay_add_mac_poll_for_test();
    let ipad_links = a.relay_add_mac_links_for_test();
    assert_eq!(
        ipad_links.len(),
        1,
        "Test iPad: only the link of this run waits"
    );
    a.relay_ask_confirm_for_test(ipad_links[0].id);
    a.confirm_owner_now(OwnerCheck::passphrase(PASS))
        .expect("owner check");
    a.relay_settle_for_test();
    assert!(
        a.status_text
            .starts_with("Connected. Test iPad can now show requests"),
        "{}",
        a.status_text
    );
    let ipad = ipad_pending.poll().expect("poll").expect("confirmed");
    assert_ne!(
        joined.device_id(),
        ipad.device_id(),
        "two devices on the relay"
    );
    let all_rows = a
        .host
        .session
        .with_vault(|vault| vault.trusted_devices().expect("read"))
        .expect("open");
    let iphones: Vec<_> = all_rows
        .iter()
        .filter(|row| row.kind == TrustedDeviceKind::Iphone)
        .collect();
    assert_eq!(iphones.len(), 2, "{all_rows:?}");
    assert_ne!(iphones[0].answer_key, iphones[1].answer_key);
    a.ui.sheet = None;
    a.questions_settle_for_test();
    // Devices lists rows by registration time, then name.
    let mut listed: Vec<String> = a
        .questions_devices()
        .into_iter()
        .map(|row| row.name)
        .collect();
    listed.sort();
    assert_eq!(listed, ["Synthetic MacBook", "Test iPad", "Test iPhone"]);

    // "Remove…": a confirmation that says what removal means for an iCloud vault, then
    // no owner check. The row is removed, the question key is new, and the relay
    // revokes the iPhone.
    let key_before = a
        .host
        .session
        .with_vault(|vault| vault.question_key().expect("read").expect("key").key_id())
        .expect("open");
    a.questions_ask_remove(&row.uuid, None);
    assert!(
        matches!(
            &a.ui.sheet,
            Some(Sheet::Vault(VaultSheet::Sync(
                SyncSheet::RemoveQuestionsDevice { .. }
            )))
        ),
        "{:?}",
        a.ui.sheet
    );
    let text = frames(&mut a);
    for expected in [
        "Remove “Test iPhone” from the questions of “Personal”?",
        "It can no longer answer the questions of this vault",
        "the device keeps its copy of the vault until you remove the vault from it or from iCloud Drive",
    ] {
        assert!(text.contains(expected), "{expected}: {text}");
    }
    assert!(relay.devices().contains(&joined.device_id()));
    a.questions_remove_device(&row.uuid);
    assert!(a.owner.check.is_none(), "removal needs no owner check");
    a.questions_settle_for_test();
    assert!(
        a.status_text.contains(
            "“Test iPhone” is removed. It can no longer answer, and the relay removed its device."
        ),
        "{}",
        a.status_text
    );
    assert!(!relay.devices().contains(&joined.device_id()), "revoked");
    let (gone, removed, key_after) = a
        .host
        .session
        .with_vault(|vault| {
            (
                vault.trusted_device(&row.uuid).expect("read").is_none(),
                vault.trusted_key_removed(&row.sign_key).expect("read"),
                vault.question_key().expect("read").expect("key").key_id(),
            )
        })
        .expect("open");
    assert!(gone && removed);
    assert_ne!(key_after, key_before, "a new question key");
    // Of the iPhones, only the iPad that was added second is left.
    let left: Vec<String> = a
        .host
        .session
        .with_vault(|vault| {
            vault
                .trusted_devices()
                .expect("read")
                .into_iter()
                .filter(|device| device.kind != TrustedDeviceKind::Mac)
                .map(|device| device.name)
                .collect()
        })
        .expect("open");
    assert_eq!(left, ["Test iPad"], "the removed iPhone has no row");
    assert!(
        relay.devices().contains(&ipad.device_id()),
        "the iPad stays"
    );

    // "Remove…" of the iPad, the last device that answers, the same way: then no device
    // answers, and the relay revokes the iPad too.
    let ipad_row = a
        .host
        .session
        .with_vault(|vault| {
            vault
                .trusted_devices()
                .expect("read")
                .into_iter()
                .find(|device| device.name == "Test iPad")
        })
        .expect("open")
        .expect("the row of the iPad");
    let key_before = key_after;
    a.questions_ask_remove(&ipad_row.uuid, None);
    assert!(
        matches!(
            &a.ui.sheet,
            Some(Sheet::Vault(VaultSheet::Sync(
                SyncSheet::RemoveQuestionsDevice { .. }
            )))
        ),
        "{:?}",
        a.ui.sheet
    );
    let text = frames(&mut a);
    assert!(
        text.contains("Remove “Test iPad” from the questions of “Personal”?"),
        "{text}"
    );
    a.questions_remove_device(&ipad_row.uuid);
    assert!(a.owner.check.is_none(), "removal needs no owner check");
    a.questions_settle_for_test();
    assert!(
        a.status_text.contains(
            "“Test iPad” is removed. It can no longer answer, and the relay removed its device."
        ),
        "{}",
        a.status_text
    );
    assert!(!relay.devices().contains(&ipad.device_id()), "iPad revoked");
    let (gone, removed, key_after) = a
        .host
        .session
        .with_vault(|vault| {
            (
                vault
                    .trusted_device(&ipad_row.uuid)
                    .expect("read")
                    .is_none(),
                vault.trusted_key_removed(&ipad_row.sign_key).expect("read"),
                vault.question_key().expect("read").expect("key").key_id(),
            )
        })
        .expect("open");
    assert!(gone && removed, "the row of the iPad");
    assert_ne!(key_after, key_before, "a new question key after the iPad");
    assert!(no_iphone(&a));
}

/// An Apple Watch links through the same Connect code (ADR 0039 §6). The confirmation
/// names the kind before the owner check, the row has kind `watch`, Devices shows
/// "(Apple Watch)", and "Remove…" removes it like an iPhone: a tombstone, a new question
/// key, and the relay revokes it.
#[test]
fn connect_an_apple_watch_shows_its_kind_and_removes_like_an_iphone() {
    connect_watch_from_devices(false);
}

/// Devices must offer a Connect handoff even when this team also carries the vault
/// copy. A plain vault-sync link has no keys for the watch's questions-only replica.
#[test]
fn connect_an_apple_watch_from_a_relay_synced_vault() {
    connect_watch_from_devices(true);
}

fn connect_watch_from_devices(relay_sync: bool) {
    use crate::broker::approvals::{OwnerAction, OwnerCheck};
    use crate::desktop::owner_check::OwnerRequest;
    use crate::sync::PendingJoin;
    use crate::vault::TrustedDeviceKind;
    let folders = folders();
    let relay = fake_relay::FakeRelay::start();
    let (mut a, id) = if relay_sync {
        let (mut a, id) = relay_mac_a(&folders, &relay);
        a.questions_turn_on(None);
        (a, id)
    } else {
        let mut a = folders.mac("mac-a");
        create(&mut a, "Personal", PASS, Some(&folders.icloud));
        let id = current_id(&a);
        let entry = a.host.vault_list.registry.get(&id).cloned().expect("entry");
        a.questions_ask_new_team(
            &entry,
            &relay.url,
            Zeroizing::new(relay.team_code()),
            "Synthetic MacBook",
            None,
        )
        .expect("fields");
        (a, id)
    };
    a.confirm_owner_now(OwnerCheck::passphrase(PASS))
        .expect("owner check");
    a.questions_settle_for_test();
    let membership = questions_of(&a).expect("on");

    super::open_settings(&mut a, super::SettingsSection::Devices);
    a.questions_add_iphone(None);
    settled_frames(&mut a);
    let link = a.relay_add_mac_link_for_test().expect("a link");
    assert!(
        crate::relay::pairing::PairingChannel::parse(&link).is_some(),
        "Devices must show a handoff that can connect a watch"
    );
    assert_qr_encodes(a.relay_add_mac_qr_for_test().expect("QR"), &link);
    let watch_key = crate::sync::DeviceKey::generate().expect("key");
    let watch_name =
        crate::questions::device_link::watch_link_device_name("Test Watch", watch_key.public_key())
            .expect("name");
    let pending = PendingJoin::request(&link, "", &watch_name).expect("join");
    a.relay_add_mac_poll_for_test();
    let links = a.relay_add_mac_links_for_test();
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].device_name, watch_name);
    let text = frames(&mut a);
    for expected in [
        super::devices::join_title("Test Watch").as_str(),
        super::devices::WATCH_LINE,
        super::devices::WORDS_LEAD,
    ] {
        assert!(text.contains(expected), "{expected}: {text}");
    }
    assert!(!text.contains(&watch_name), "the key is not shown: {text}");
    assert!(
        !text.contains("an iPhone that answers with Face ID"),
        "a watch is no iPhone: {text}"
    );
    assert!(shows_words(&text, &pending.safety), "{text}");

    // The owner check is the same check, for exactly this link; its words name the watch.
    a.relay_ask_confirm_for_test(links[0].id);
    let request = a.owner.check.as_ref().expect("owner check").request.clone();
    assert!(
        matches!(request, OwnerRequest::ConfirmQuestionsDevice { ref vault, .. } if *vault == id),
        "{request:?}"
    );
    assert_eq!(
        request.action(),
        OwnerAction::ConfirmSyncDevice {
            link_id: links[0].id,
            device_name: watch_name.clone(),
            public_key: links[0].public_key.clone(),
        }
    );
    assert!(
        request
            .describe()
            .starts_with("Connect Apple Watch “Test Watch” to the questions of this vault"),
        "{}",
        request.describe()
    );
    a.confirm_owner_now(OwnerCheck::passphrase(PASS))
        .expect("owner check");
    a.relay_settle_for_test();
    assert_eq!(
        a.status_text,
        "Connected. Test Watch (Apple Watch) can now allow an access request once while it is unlocked on a wrist. It cannot approve runs or change access.",
        "{}",
        a.status_text
    );
    let joined = pending.poll().expect("poll").expect("confirmed");
    assert_eq!(joined.member().team_id(), membership.team_id);
    let row = a
        .host
        .session
        .with_vault(|vault| {
            vault
                .trusted_devices()
                .expect("read")
                .into_iter()
                .find(|device| device.kind != TrustedDeviceKind::Mac)
        })
        .expect("open")
        .expect("the row of the watch");
    assert_eq!(row.kind, TrustedDeviceKind::Watch);
    assert_eq!(row.name, "Test Watch");
    assert_eq!(row.sign_key, joined.member().public_key());
    assert_eq!(row.answer_key.as_deref(), Some(watch_key.public_key()));
    let text = frames(&mut a);
    assert!(
        !text.contains("An older"),
        "a watch never offers to remove an iPhone: {text}"
    );

    // Devices names the kind. Enabling questions on an existing sync team registers
    // this Mac with its system name; the standalone fixture supplied a name itself.
    a.ui.sheet = None;
    a.questions_settle_for_test();
    let text = frames(&mut a);
    assert!(text.contains("Test Watch (Apple Watch)"), "{text}");
    let rows = a.questions_devices();
    let mac_name = if relay_sync {
        crate::sync::device_name()
    } else {
        "Synthetic MacBook".to_owned()
    };
    assert_eq!(
        rows.iter()
            .map(|row| (row.name.as_str(), row.removable))
            .collect::<Vec<_>>(),
        [
            (mac_name.as_str(), false),
            ("Test Watch (Apple Watch)", true)
        ]
    );

    // "Remove…" as for an iPhone.
    let key_before = a
        .host
        .session
        .with_vault(|vault| vault.question_key().expect("read").expect("key").key_id())
        .expect("open");
    a.questions_ask_remove(&row.uuid, None);
    let text = frames(&mut a);
    for expected in [
        "Remove “Test Watch (Apple Watch)” from the questions of “Personal”?",
        "so this Apple Watch cannot read the next questions",
    ] {
        assert!(text.contains(expected), "{expected}: {text}");
    }
    a.questions_remove_device(&row.uuid);
    assert!(a.owner.check.is_none(), "removal needs no owner check");
    a.questions_settle_for_test();
    assert!(
        !relay.devices().contains(&joined.device_id()),
        "the relay revokes the watch"
    );
    let (gone, removed, key_after) = a
        .host
        .session
        .with_vault(|vault| {
            (
                vault.trusted_device(&row.uuid).expect("read").is_none(),
                vault.trusted_key_removed(&row.sign_key).expect("read")
                    && vault
                        .trusted_key_removed(watch_key.public_key())
                        .expect("read"),
                vault.question_key().expect("read").expect("key").key_id(),
            )
        })
        .expect("open");
    assert!(gone && removed);
    assert_ne!(key_after, key_before, "a new question key");
}

/// A second Mac of a vault in iCloud Drive that has a questions team: "Send questions
/// through the relay" joins that team, never makes another one. Its owner check names
/// the team of the link; Mac A confirms with the safety words and its own check; then
/// Mac B has a membership for the questions and its own row, and Mac A wrote no row.
#[test]
fn a_second_mac_joins_the_questions_team_with_a_link() {
    use crate::broker::approvals::{OwnerAction, OwnerCheck};
    use crate::relay::membership::{QuestionsAvailability, questions_availability};
    use crate::vault::TrustedDeviceKind;
    let folders = folders();
    let relay = fake_relay::FakeRelay::start();
    let (mut a, mut b) = two_macs(&folders);
    let id_a = current_id(&a);
    let entry_a = a
        .host
        .vault_list
        .registry
        .get(&id_a)
        .cloned()
        .expect("entry");
    a.questions_ask_new_team(
        &entry_a,
        &relay.url,
        Zeroizing::new(relay.team_code()),
        "Synthetic MacBook",
        None,
    )
    .expect("fields");
    a.confirm_owner_now(OwnerCheck::passphrase(PASS))
        .expect("owner check");
    a.questions_settle_for_test();
    let team = questions_of(&a).expect("on").team_id;
    // The vault names its team; B gets it with the sync.
    lock(&mut a);
    unlock(&mut a, PASS);
    lock(&mut b);
    unlock(&mut b, PASS);
    let availability = |app: &DesktopApp| {
        app.host
            .session
            .with_vault(|vault| questions_availability(vault).expect("read"))
            .expect("open")
    };
    assert_eq!(
        availability(&b),
        QuestionsAvailability::JoinTeam {
            team_id: team.clone()
        }
    );
    super::open_settings(&mut b, super::SettingsSection::Devices);
    // "Add a Device…" of Devices joins the team first on a Mac that is not in it.
    b.questions_add_iphone(None);
    let text = frames(&mut b);
    for expected in ["Join the questions of “Personal”", "Join…"] {
        assert!(text.contains(expected), "{expected}: {text}");
    }

    // Mac A makes a link; B pastes it. A link of another team is refused at once.
    super::open_settings(&mut a, super::SettingsSection::Devices);
    a.questions_add_iphone(None);
    let _ = settled_frames(&mut a);
    let link = a.relay_add_mac_link_for_test().expect("a link");
    let id_b = current_id(&b);
    let entry_b = b
        .host
        .vault_list
        .registry
        .get(&id_b)
        .cloned()
        .expect("entry");
    assert!(
        b.questions_ask_join(
            &entry_b,
            "t_0000000000",
            Zeroizing::new(link.to_string()),
            "Synthetic Mac mini",
            None
        )
        .unwrap_err()
        .contains("another team")
    );
    assert!(b.owner.check.is_none());
    b.questions_ask_join(
        &entry_b,
        &team,
        Zeroizing::new(link.to_string()),
        "Synthetic Mac mini",
        None,
    )
    .expect("fields");
    let request = b.owner.check.as_ref().expect("owner check").request.clone();
    assert_eq!(
        request.action(),
        OwnerAction::EnableRelayQuestions {
            relay_url: relay.url.clone(),
            team_id: Some(team.clone()),
        }
    );
    b.confirm_owner_now(OwnerCheck::passphrase(PASS))
        .expect("owner check");
    // B sends the link and shows the words.
    let start = std::time::Instant::now();
    while b.sync.relay.questions.join_words.is_none() {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "{}",
            b.status_text
        );
        let _ = frames(&mut b);
        std::thread::sleep(Duration::from_millis(20));
    }
    let words = b.sync.relay.questions.join_words.clone().expect("words");
    // A sees B with the same words; its confirmation needs A's owner check.
    a.relay_add_mac_poll_for_test();
    let links = a.relay_add_mac_links_for_test();
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].device_name, "Synthetic Mac mini");
    assert_eq!(words.split_whitespace().count(), 6);
    let text = frames(&mut a);
    assert!(
        shows_words(&text, &words),
        "both devices authenticate the same transcript: {text}"
    );
    a.relay_ask_confirm_for_test(links[0].id);
    let request = a.owner.check.as_ref().expect("owner check").request.clone();
    assert!(
        request.describe().starts_with(concat!(
            "Add the ",
            crate::computer!(),
            " \"Synthetic Mac mini\" to the questions of this vault"
        )),
        "{}",
        request.describe()
    );
    a.confirm_owner_now(OwnerCheck::passphrase(PASS))
        .expect("owner check");
    a.relay_settle_for_test();
    assert_eq!(
        a.status_text, "Added. Synthetic Mac mini gets the questions of this vault now.",
        "{}",
        a.status_text
    );
    // B keeps its new key and writes its own row.
    while availability(&b)
        != (QuestionsAvailability::On {
            team_id: team.clone(),
        })
    {
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "{}",
            b.status_text
        );
        let _ = frames(&mut b);
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        b.status_text
            .starts_with("Questions now also go to your other devices through the relay."),
        "{}",
        b.status_text
    );
    let membership = questions_of(&b).expect("B's membership");
    assert_eq!(membership.team_id, team);
    let rows_b = b
        .host
        .session
        .with_vault(|vault| vault.trusted_devices().expect("read"))
        .expect("open");
    assert!(
        rows_b
            .iter()
            .any(|device| device.kind == TrustedDeviceKind::Mac
                && device.sign_key == membership.public_key
                && device.relay_devices.get(&team) == Some(&membership.device_id))
    );
    let rows_a = a
        .host
        .session
        .with_vault(|vault| vault.trusted_devices().expect("read"))
        .expect("open");
    assert_eq!(rows_a.len(), 1, "A wrote no row for B");
    assert_eq!(relay.devices().len(), 2, "one team");
}

#[test]
fn connect_onboarding_checks_the_owner_then_continues_to_iphone_pairing() {
    use crate::broker::approvals::OwnerCheck;
    let folders = folders();
    let relay = fake_relay::FakeRelay::start();
    let mut app = folders.mac("connect-mac");
    create(&mut app, "Personal", PASS, Some(&folders.icloud));
    let id = current_id(&app);
    super::open_settings(&mut app, super::SettingsSection::Devices);
    app.questions_add_iphone(None);
    let text = frames(&mut app);
    assert!(
        text.contains(super::sync::questions::OWN_SERVER_TITLE),
        "{text}"
    );
    assert!(!text.contains("Team code"), "{text}");
    let entry = app.host.vault_list.registry.get(&id).unwrap().clone();
    app.questions_ask_new_team(
        &entry,
        &relay.url,
        Zeroizing::new(String::new()),
        "Synthetic Mac",
        None,
    )
    .unwrap();
    assert!(relay.log().is_empty(), "no write before the owner check");
    assert!(
        app.host
            .session
            .with_vault(|v| v.pending_connect().unwrap().is_none())
            .unwrap()
    );
    app.confirm_owner_now(OwnerCheck::passphrase(PASS)).unwrap();
    app.questions_settle_for_test();
    assert!(questions_of(&app).is_some());
    assert!(
        app.host
            .session
            .with_vault(|v| v.pending_connect().unwrap().unwrap().created.is_some())
            .unwrap()
    );
    assert!(matches!(
        app.ui.sheet,
        Some(Sheet::Vault(VaultSheet::Sync(SyncSheet::AddIphone { .. })))
    ));
    assert!(relay.log().iter().any(|line| line == "POST /v1/connect"));
    assert!(
        !relay
            .log()
            .iter()
            .any(|line| line.contains("/v1/teams") || line.contains("/v1/sync"))
    );
}

#[test]
fn late_touch_id_result_after_passphrase_unlock_is_silent() {
    let folders = folders();
    let (mut app, _) = two_macs(&folders);
    lock(&mut app);
    unlock(&mut app, PASS);
    let status = app.status_text.clone();
    let ctx = egui::Context::default();
    app.finish_touch_id_unlock(Ok(Zeroizing::new("stale synthetic key".to_owned())), &ctx);
    assert!(!app.host.session.is_locked());
    assert_eq!(app.status_text, status);
    app.finish_touch_id_unlock(
        Err(crate::desktop::unlock::TouchIdUnlockError::NotSetUp),
        &ctx,
    );
    assert_eq!(app.status_text, status);
}

/// A Connect membership of the open vault for the questions only, on the relay `url`.
fn add_questions_membership(app: &mut DesktopApp, url: &str) {
    let key = crate::sync::DeviceKey::generate().expect("synthetic key");
    app.host
        .session
        .with_vault(|vault| {
            vault.add_relay_membership(&crate::vault::RelayMembership {
                team_id: "t_7k2m5q4x3c".to_owned(),
                relay_url: url.to_owned(),
                device_id: 2,
                public_key: key.public_key().to_vec(),
                key_pkcs8: key.pkcs8().expect("pkcs8").clone(),
                purposes: std::collections::BTreeSet::from([
                    crate::vault::MembershipPurpose::Questions,
                ]),
                created_at: 0,
                pin: None,
                alt: Vec::new(),
            })
        })
        .expect("open vault")
        .expect("membership");
}

/// Every safety word of `words` is painted: step 3 of the guide shows them as chips.
fn shows_words(text: &str, words: &str) -> bool {
    words.split_whitespace().all(|word| text.contains(word))
}

#[test]
fn the_free_connect_notice_says_connect_and_the_free_choice() {
    use super::sync::questions::free_approvals_notice;

    // The hosted relay, as the owner may type it.
    for url in [
        crate::sync::DEFAULT_RELAY_URL,
        "https://apassy-relay.wyderka.cc/",
        " https://apassy-relay.wyderka.cc:443 ",
    ] {
        let notice = free_approvals_notice(url).unwrap_or_else(|| panic!("{url}"));
        // FLOW-05: 0.5.21 is past the end of the free paths; no release is promised.
        assert!(!notice.contains("0.5."), "{notice}");
        assert!(!notice.contains("No account"), "{notice}");
        // The UI names no host of the hosted server.
        assert!(!notice.contains("apassy-relay.wyderka.cc"), "{notice}");
        // Both choices: the direct connection (free), or Apassy Connect (paid).
        assert!(
            notice.contains("direct connection (Tailscale), free"),
            "{notice}"
        );
        assert!(notice.contains("Apassy Connect (paid)"), "{notice}");
        // Plans section 5: no price, no other plan name, no promise that it stays free.
        for banned in [
            "€",
            "EUR",
            "a month",
            "Connect Personal",
            "stays free",
            "relay sync",
        ] {
            assert!(!notice.contains(banned), "{banned}: {notice}");
        }
    }
    // A relay that the owner runs keeps its approvals: no notice.
    for url in [
        "https://relay.example.test",
        "https://apassy-relay.wyderka.cc.example.test",
        "http://127.0.0.1:8080",
        "not a url",
    ] {
        assert_eq!(free_approvals_notice(url), None, "{url}");
    }

    // Settings > Devices: the notice follows the questions membership of the open vault.
    let folders = folders();
    let mut app = folders.mac("mac-a");
    create(&mut app, "Personal", PASS, None);
    assert_eq!(app.questions_free_notice(), None, "no questions team");
    add_questions_membership(&mut app, crate::sync::DEFAULT_RELAY_URL);
    let notice = app.questions_free_notice().expect("hosted questions team");
    assert!(notice.contains("need Apassy Connect (paid)"), "{notice}");
    let mut other = folders.mac("mac-b");
    create(&mut other, "Work", PASS, None);
    add_questions_membership(&mut other, "https://relay.example.test");
    assert_eq!(other.questions_free_notice(), None, "own relay");
}

/// FLOW-05: the two sheets of the hosted relay promise no free relay and name no release
/// that is past: "Use Your Own Server" of Devices and "Apassy relay" of Sync.
#[test]
fn the_hosted_relay_sheets_promise_no_free_relay() {
    let folders = folders();
    let mut app = folders.mac("mac-a");
    create(&mut app, "Personal", PASS, None);
    let id = current_id(&app);
    super::open_settings(&mut app, super::SettingsSection::Devices);
    app.sync_open_sheet(SyncSheet::QuestionsTeam { id: id.clone() }, None);
    app.sync.relay.url_input = crate::sync::DEFAULT_RELAY_URL.to_owned();
    let text = frames(&mut app);
    assert!(
        text.contains(super::sync::questions::OWN_SERVER_TITLE),
        "{text}"
    );
    assert!(text.contains("need Apassy Connect (paid)"), "{text}");
    super::open_settings(&mut app, super::SettingsSection::Vault);
    app.sync_open_sheet(SyncSheet::RelaySetup { id }, None);
    app.sync.relay.url_input = crate::sync::DEFAULT_RELAY_URL.to_owned();
    let relay_text = frames(&mut app);
    assert!(
        relay_text.contains("part of Apassy Connect"),
        "{relay_text}"
    );
    for text in [&text, &relay_text] {
        for banned in [
            "No account",
            "subscription",
            "free until",
            "end with Apassy",
            crate::relay::membership::FREE_RELAY_PATHS_END_VERSION,
        ] {
            assert!(!text.contains(banned), "{banned}: {text}");
        }
    }
}

/// FLOW-25: an unreachable relay is said once, in the sheet that asked, in words that
/// fit it; the window message says it only when the sheet is closed.
#[test]
fn an_unreachable_relay_is_said_once() {
    let folders = folders();
    let mut app = folders.mac("mac-a");
    create(&mut app, "Personal", PASS, None);
    let id = current_id(&app);
    let offline = crate::relay::connect::ConnectError::Offline.to_string();
    assert_eq!(
        offline,
        "The relay could not be reached. Check your internet connection and try again."
    );
    super::open_settings(&mut app, super::SettingsSection::Devices);
    app.sync_open_sheet(SyncSheet::QuestionsTeam { id }, None);
    let before = app.status_text.clone();
    app.questions_failed(offline.clone());
    assert_eq!(app.status_text, before, "no second report");
    let text = frames(&mut app);
    assert_eq!(text.matches(offline.as_str()).count(), 1, "{text}");
    app.ui.sheet = None;
    app.questions_failed(offline.clone());
    assert_eq!(app.status_text, offline);
}

#[test]
fn the_relay_sync_notice_shows_only_for_the_hosted_relay() {
    use super::sync::relay::relay_sync_notice;

    let notice = relay_sync_notice(crate::sync::DEFAULT_RELAY_URL).expect("hosted relay");
    // FLOW-05: no promise of a free hosted relay, and no release that is past.
    assert!(!notice.contains("free until"), "{notice}");
    assert!(!notice.contains("0.5."), "{notice}");
    assert!(notice.contains("part of Apassy Connect"), "{notice}");
    assert!(
        notice.contains(concat!(
            crate::computer!(),
            " or Linux node can be the sync home (free)"
        )),
        "{notice}"
    );
    // Plans section 5: relay sync is not the paid feature, and no price shows.
    for banned in ["paid", "€", "EUR", "a month", "for teams"] {
        assert!(!notice.contains(banned), "{banned}: {notice}");
    }
    for url in [
        "https://relay.example.test",
        "https://relay.example.test:8443",
        "http://127.0.0.1:8080",
        "",
    ] {
        assert_eq!(relay_sync_notice(url), None, "{url}");
    }

    // A vault on a relay that the owner runs (the fake relay on 127.0.0.1) shows its
    // relay row without the notice.
    let folders = folders();
    let relay = fake_relay::FakeRelay::start();
    let (mut a, _) = relay_mac_a(&folders, &relay);
    super::open_settings(&mut a, super::SettingsSection::Vault);
    let text = settled_frames(&mut a);
    assert!(text.contains("Apassy relay"), "{text}");
    assert!(!text.contains("part of Apassy Connect"), "{text}");
    assert!(!text.contains("free until"), "{text}");
}

#[test]
fn the_iphone_notice_names_the_same_release() {
    use crate::relay::membership::FREE_RELAY_PATHS_END_VERSION;

    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("ios/ApassyCompanion/Sources/Vault/VaultText.swift");
    let source = fs::read_to_string(&path).expect("read VaultText.swift");
    assert!(
        source.contains(&format!(
            "static let endVersion = \"{FREE_RELAY_PATHS_END_VERSION}\""
        )),
        "the iPhone notice names another release than FREE_RELAY_PATHS_END_VERSION"
    );
}

#[test]
fn the_new_relay_copy_step_has_no_code_field_for_the_hosted_relay() {
    use super::sync::relay::{codeless_copy_words, needs_team_code};

    // The hosted relay, typed or left empty: no team code, unless the owner chose
    // "Relay with a team code".
    for url in ["", "  ", crate::sync::DEFAULT_RELAY_URL] {
        assert!(!needs_team_code(url, false), "{url:?}");
        assert!(needs_team_code(url, true), "{url:?}");
    }
    // A relay that the owner runs keeps the team code: its operator decides.
    for url in [
        "https://relay.example.test",
        "https://relay.example.test:8443",
        "http://127.0.0.1:8080",
    ] {
        assert!(needs_team_code(url, false), "{url}");
    }
    let words = codeless_copy_words();
    assert!(words.contains("No team code needed."), "{words}");
    // FLOW-05: no promise of a free hosted relay, and no release that is past.
    assert!(!words.contains("free until"), "{words}");
    assert!(!words.contains("0.5."), "{words}");
    assert!(
        words.contains("relay sync is part of Apassy Connect"),
        "{words}"
    );
    assert!(
        words.contains(concat!(
            crate::computer!(),
            " or Linux node can be the sync home (free)"
        )),
        "{words}"
    );
    // Plans section 5: relay sync is not the paid feature, and no price shows.
    for banned in ["paid", "€", "EUR", "a month", "for teams", "team code from"] {
        assert!(!words.contains(banned), "{banned}: {words}");
    }
}

/// The fake relay behind the real TLS front of a node on the loopback, as in
/// `tests/relay_pinned.rs`: a new self-signed node certificate, and the front's test
/// hooks that let it bind `127.0.0.1` and admit a loopback peer. Returns the front, the
/// node origin `https://127.0.0.1:<port>` (an explicit port, never 443), and the pin. The
/// relay reports the node origin in its sign-in challenge. The Linux node of unit L1
/// serves the same relay behind the same front.
fn pinned_node(
    relay: &fake_relay::FakeRelay,
) -> (
    crate::net::tls_front::FrontHandle,
    String,
    crate::net::pin::Pin,
) {
    use crate::net::certificate::NodeCertificate;
    use crate::net::tls_front::{Front, FrontLimits, FrontOptions};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    let target: SocketAddr = relay
        .url
        .strip_prefix("http://")
        .expect("plain fake relay")
        .parse()
        .expect("loopback address");
    let certificate = NodeCertificate::generate("Synthetic build box").expect("certificate");
    let pin = certificate.pin;
    let mut options = FrontOptions::new(
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        0,
        certificate,
        target,
    );
    options.allow_loopback_bind = true;
    options.allow_test_peers = true;
    // One connection per request: the test makes more than a real peer's minute allows.
    options.limits = FrontLimits {
        max_connections: 256,
        max_per_peer: 256,
        new_per_peer_per_minute: 100_000,
        ..FrontLimits::default()
    };
    let front = Front::start(options).expect("front");
    let origin = format!("https://127.0.0.1:{}", front.bound()[0].port());
    relay.set_origin(&origin);
    (front, origin, pin)
}

/// The node pairing link of `apassy pair` (node-pairing-v1, `/pair#`) for the node at
/// `origin` with the pin `pin`: a new one-use team code of the fake relay.
fn node_pairing_link(
    relay: &fake_relay::FakeRelay,
    origin: &str,
    pin: crate::net::pin::Pin,
) -> String {
    use crate::sync::{LinkKind, PairedLink, RelayUrl, TlsTrust};
    let node = RelayUrl::parse_with_trust(origin, TlsTrust::Pinned(pin)).expect("node");
    PairedLink::format(
        LinkKind::Pair,
        &node,
        &relay.team_code(),
        Some("Synthetic build box"),
    )
    .expect("a pairing link")
    .to_string()
}

/// "Your own node" (plan S2–S3 unit L4): the pairing link of a Linux node makes the
/// team on the node through its pin, and the sync link of the vault list and the
/// membership keep the pin. "Add a Device…" then gives the iPhone (and a Mac) a device
/// link with the node's origin and pin, and a Mac that joins with it adopts the vault
/// with the pin and syncs through the node.
#[test]
fn your_own_node_takes_a_pairing_link_and_the_iphone_link_names_the_node_and_its_pin() {
    use crate::sync::{LinkKind, PairedLink, TlsTrust};
    let folders = folders();
    let relay = fake_relay::FakeRelay::start();
    let (_front, origin, pin) = pinned_node(&relay);
    let mut a = folders.mac("mac-a");
    create(&mut a, "Personal", PASS, None);
    add_item(&mut a, "Alpha", "SYNTH-alpha");
    let id = current_id(&a);
    super::open_settings(&mut a, super::SettingsSection::Vault);
    a.sync_open_sheet(SyncSheet::RelaySetup { id: id.clone() }, None);
    a.sync.relay.mode = super::sync::relay::SetupMode::Node;
    let ctx = egui::Context::default();
    let text = frames_in(&ctx, &mut a, Vec::new());
    for expected in [
        "New relay copy",
        concat!("Join from another ", crate::computer!()),
        "Your own node",
        "Pairing link",
        "apassy pair",
        concat!("Name of this ", crate::computer!()),
        "Turn on",
    ] {
        assert!(text.contains(expected), "{expected}: {text}");
    }
    // The pairing link has the focus: typing goes into it.
    let _ = frames_in(&ctx, &mut a, vec![egui::Event::Text("h".to_owned())]);
    assert_eq!(a.sync.relay.pair_input, "h");

    // A pasted link and Return: the team is on the node, with the pin.
    a.sync.relay.pair_input = node_pairing_link(&relay, &origin, pin);
    a.sync.relay.device_input = "Synthetic MacBook".to_owned();
    let enter = egui::Event::Key {
        key: egui::Key::Enter,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers: egui::Modifiers::NONE,
    };
    let _ = frames_in(&ctx, &mut a, vec![enter]);
    a.relay_settle_for_test();
    assert!(a.ui.sheet.is_none(), "{}", a.status_text);
    assert_eq!(
        a.status_text,
        concat!(
            "“Personal” syncs through your own node. To add another ",
            crate::computer!(),
            " or an iPhone, select “Add a Device…”."
        )
    );
    assert!(a.sync.relay.pair_input.is_empty(), "the code is erased");
    assert_eq!(relay.version(), 1);
    assert_eq!(relay.count("POST /v1/teams"), 1);
    // No request carried the pin or the node name: they stay on this Mac.
    assert!(
        !relay
            .log()
            .iter()
            .any(|line| line.contains("pin=") || line.contains("name=")),
        "{:?}",
        relay.log()
    );
    let entry = a.host.vault_list.registry.get(&id).expect("entry").clone();
    let link = entry.sync_relay().expect("relay link").clone();
    assert_eq!(link.url, origin, "the node origin is the stored value");
    assert_eq!(link.pin.as_deref(), Some(pin.text().as_str()));
    let listed = crate::vaults::Registry::read(&a.host.vault_list.data_dir)
        .expect("read")
        .expect("list");
    assert_eq!(
        listed
            .get(&id)
            .and_then(|entry| entry.sync_relay())
            .and_then(|link| link.pin.clone()),
        Some(pin.text())
    );
    let membership = a
        .host
        .session
        .with_vault(|vault| vault.relay_membership(&link.team_id))
        .expect("vault")
        .expect("read")
        .expect("membership");
    assert_eq!(membership.relay_url, origin);
    assert_eq!(membership.pin.as_deref(), Some(pin.text().as_str()));
    // The relay sync of the list (the worker's) is pinned, and syncs through the front.
    assert_eq!(
        a.relay_of(&id).expect("relay").config().trust,
        TlsTrust::Pinned(pin)
    );
    add_item(&mut a, "Beta", "SYNTH-beta");
    a.sync_now();
    a.relay_settle_for_test();
    assert_eq!(a.status_text, "Saved to the relay.");
    assert_eq!(relay.version(), 2);

    // "Add a Device…": the link for the iPhone names the node origin and the pin.
    a.sync_open_sheet(SyncSheet::AddMac { id: id.clone() }, None);
    let text = settled_frames(&mut a);
    let device_link = a.relay_add_mac_link_for_test().expect("a link");
    assert!(
        device_link.starts_with(&format!("{origin}/link#apassy_lnk_")),
        "{device_link}"
    );
    assert!(
        device_link.contains(&format!("&pin={}", pin.text())),
        "{device_link}"
    );
    assert!(text.contains(&device_link), "the link as text: {text}");
    assert_qr_encodes(
        a.relay_add_mac_qr_for_test().expect("a QR code"),
        &device_link,
    );
    let parsed = PairedLink::parse(&device_link).expect("a node-pairing-v1 link");
    assert_eq!(
        (parsed.kind, parsed.origin.as_str(), parsed.pin),
        (LinkKind::Device, origin.as_str(), Some(pin))
    );

    // A Mac that joins with that link adopts the vault with the pin, and syncs.
    let mut b = folders.mac("mac-b");
    super::sync::begin_open(&mut b);
    b.sync.relay.source = super::sync::OpenSource::Relay;
    let _ = frames(&mut b);
    let words = send_link(&mut b, &device_link);
    a.relay_add_mac_poll_for_test();
    let links = a.relay_add_mac_links_for_test();
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].safety.as_deref(), Some(words.as_str()));
    a.relay_ask_confirm_for_test(links[0].id);
    a.confirm_owner_now(crate::broker::approvals::OwnerCheck::passphrase(PASS))
        .expect("owner check");
    a.relay_settle_for_test();
    a.ui.sheet = None;
    b.relay_join_poll_now_for_test();
    assert_eq!(
        b.sync.relay.join_view(None),
        Some(super::sync::relay::JoinView::Ready {
            team: "Personal".to_owned()
        }),
        "{:?}",
        b.sync.relay.join_error
    );
    b.owner_ui.passphrase.push_str(PASS);
    b.relay_open_vault(None);
    b.relay_settle_for_test();
    assert!(!b.host.session.is_locked(), "{}", b.status_text);
    assert_eq!(names(&b), vec!["Alpha", "Beta"]);
    let id_b = current_id(&b);
    let link_b = b
        .host
        .vault_list
        .registry
        .get(&id_b)
        .and_then(|entry| entry.sync_relay().cloned())
        .expect("relay link");
    assert_eq!(link_b.url, origin);
    assert_eq!(link_b.pin.as_deref(), Some(pin.text().as_str()));
    assert_eq!(
        b.relay_of(&id_b).expect("relay").config().trust,
        TlsTrust::Pinned(pin)
    );
    add_item(&mut b, "From B", "SYNTH-from-b");
    b.sync_now();
    b.relay_settle_for_test();
    assert_eq!(b.status_text, "Saved to the relay.");
    a.sync_now();
    a.relay_settle_for_test();
    assert_eq!(names(&a), vec!["Alpha", "Beta", "From B"]);
}

/// A node whose certificate does not match the pin is refused before any request: the
/// pairing link of "Your own node" with another pin, a node origin typed as a relay
/// address (system trust: no store has the node's certificate), a device link with
/// another pin, and a vault list whose pin differs from the membership's. The team code
/// of the refused pairing works afterwards: no request used it. A link that the grammar
/// refuses, and a device link in "Your own node", come back at once.
#[test]
fn a_wrong_pin_refuses_the_node_before_any_request() {
    use crate::net::pin::Pin;
    use crate::sync::{LINK_INVALID_TEXT, PIN_CHANGED_TEXT, RelayConfig, RelaySync, SyncError};
    let folders = folders();
    let relay = fake_relay::FakeRelay::start();
    let (_front, origin, pin) = pinned_node(&relay);
    let other = Pin::of_certificate(b"synthetic other certificate");
    assert_ne!(other, pin);
    let mut a = folders.mac("mac-a");
    create(&mut a, "Personal", PASS, None);
    add_item(&mut a, "Alpha", "SYNTH-alpha");
    let id = current_id(&a);
    let off = |a: &DesktopApp| {
        a.host
            .vault_list
            .registry
            .get(&id)
            .expect("entry")
            .sync
            .is_none()
    };

    // The pairing link with another pin.
    let good = node_pairing_link(&relay, &origin, pin);
    let wrong = good.replace(&pin.text(), &other.text());
    a.relay_enable_node(&id, &wrong, "Synthetic MacBook")
        .expect("sent");
    a.relay_settle_for_test();
    assert_eq!(
        a.status_text,
        format!("{PIN_CHANGED_TEXT} Sync stays off."),
        "{}",
        a.status_text
    );
    assert!(off(&a));
    assert!(relay.log().is_empty(), "{:?}", relay.log());

    // The node origin as a typed relay address: system trust refuses its certificate.
    a.relay_enable_new(&id, &origin, &relay.team_code(), "Synthetic MacBook")
        .expect("sent");
    a.relay_settle_for_test();
    assert!(
        a.status_text.contains("Relay not reachable"),
        "{}",
        a.status_text
    );
    assert!(off(&a));
    assert!(relay.log().is_empty(), "{:?}", relay.log());

    // Texts that are no pairing link make no request: a pair link without a pin, and
    // one with a key of a later contract version (node-pairing-v1 section 5 rule 5).
    let no_pin = format!("{origin}/pair#apassy_tcd_{}", "cd".repeat(32));
    assert_eq!(
        a.relay_enable_node(&id, &no_pin, "Mac").unwrap_err(),
        LINK_INVALID_TEXT
    );
    assert_eq!(
        a.relay_enable_node(&id, &format!("{good}&foo=1"), "Mac")
            .unwrap_err(),
        crate::sync::LINK_UPDATE_TEXT
    );
    let device_link = format!(
        "{origin}/link#apassy_lnk_t_7k2m5q4x3c_{}&pin={}",
        "ab".repeat(32),
        pin.text()
    );
    assert_eq!(
        a.relay_enable_node(&id, &device_link, "Mac").unwrap_err(),
        super::sync::relay::NOT_A_PAIRING_LINK
    );
    // ... and "Join from another Mac" points a pairing link to "Your own node".
    a.sync.relay.link_input = good.clone();
    a.relay_join_request(Some(id.clone()), None);
    assert_eq!(
        a.sync.relay.join_error.as_deref(),
        Some(super::sync::relay::A_PAIRING_LINK)
    );
    assert!(relay.log().is_empty(), "{:?}", relay.log());

    // The refused pairing used no code: the same link with the right pin works.
    a.relay_enable_node(&id, &good, "Synthetic MacBook")
        .expect("sent");
    a.relay_settle_for_test();
    assert!(
        a.status_text.contains("syncs through your own node"),
        "{}",
        a.status_text
    );
    let entry = a.host.vault_list.registry.get(&id).expect("entry").clone();
    let link = entry.sync_relay().expect("relay link").clone();

    // A Mac that pastes the device link with another pin asks nothing of the node.
    a.sync_open_sheet(SyncSheet::AddMac { id: id.clone() }, None);
    let _ = settled_frames(&mut a);
    let device_link = a.relay_add_mac_link_for_test().expect("a link");
    let seen = relay.log().len();
    let mut b = folders.mac("mac-b");
    b.sync.relay.link_input = device_link.replace(&pin.text(), &other.text());
    b.relay_join_request(None, None);
    b.relay_join_settle_for_test();
    assert!(
        b.sync
            .relay
            .join_error
            .as_deref()
            .is_some_and(|error| error.contains(PIN_CHANGED_TEXT)),
        "{:?}",
        b.sync.relay.join_error
    );
    assert_eq!(relay.log().len(), seen, "{:?}", relay.log());

    // The relay sync of a vault list whose pin is another than the membership's (the
    // worker's `RelayConfig::for_link`): refused before the sign-in.
    let mut tampered = link.clone();
    tampered.pin = Some(other.text());
    let state = entry.sync.as_ref().expect("sync").state.clone();
    let probe = RelaySync::new(
        RelayConfig::for_link(&a.host.vault_list.data_dir, &entry.path, &tampered, &state)
            .expect("config"),
    );
    let seen = relay.log().len();
    let refused = a
        .host
        .session
        .with_vault(|vault| probe.sync(vault))
        .expect("vault");
    assert!(
        matches!(refused, Err(SyncError::WrongVault | SyncError::PinMismatch)),
        "{refused:?}"
    );
    assert_eq!(relay.log().len(), seen, "{:?}", relay.log());
    // A stored pin that is not a pin never falls back to system trust.
    tampered.pin = Some("not-a-pin".to_owned());
    assert_eq!(
        RelayConfig::for_link(&a.host.vault_list.data_dir, &entry.path, &tampered, &state)
            .unwrap_err(),
        SyncError::InvalidRelayAddress
    );
}

// ---- A vault store deleted at a recovery (connect-account-v1 sections 9 and 16.7). ----

/// The line and the tag of a vault store that Connect deleted at a recovery say so, and
/// never "damaged", "removed", or "join again with a link". A store that refuses this
/// device for another reason claims no recovery and names no link.
#[test]
fn a_store_deleted_at_a_recovery_says_so_and_nothing_else() {
    use super::sync::relay::{STORE_REFUSED_WORDS, tag_of, words_of};
    use crate::desktop::sync_worker::ConnectState;
    use crate::sync::{StoreDeleted, SyncError};
    let deleted = |why| UiStatus::Connect(ConnectState::StoreDeleted(why));
    assert_eq!(
        words_of(&deleted(StoreDeleted::Recovered), None, true),
        "The copy at Apassy Connect was deleted by the account recovery."
    );
    assert_eq!(
        words_of(&deleted(StoreDeleted::OwnerRecovered), None, true),
        "The copy at Apassy Connect was deleted: its owner recovered their account."
    );
    for why in [StoreDeleted::Recovered, StoreDeleted::OwnerRecovered] {
        let words = words_of(&deleted(why), None, true);
        let (tag, tone) = tag_of(&deleted(why), true);
        assert_eq!(
            (tag, tone),
            ("Copy at Connect deleted", super::kit::Tone::Warning)
        );
        for wrong in ["amaged", "emoved", "link", "relay"] {
            assert!(
                !words.contains(wrong) && !tag.contains(wrong),
                "{words} {tag}"
            );
        }
    }
    let refused = UiStatus::Problem(SyncError::RemovedFromRelay.to_string());
    let words = words_of(&refused, None, true);
    assert_eq!(words, STORE_REFUSED_WORDS);
    assert!(
        !words.contains("recovered") && !words.contains("link"),
        "{words}"
    );
}

/// The row of a deleted store keeps its line and "Sync Again…"
/// inside the row from the narrowest Settings column to a wide one
/// (`rows::text_buttons`): the line wraps, and the button goes under it.
#[test]
fn the_row_of_a_deleted_store_fits_its_column_at_each_width() {
    use super::sync::relay::{SYNC_AGAIN, deleted_store_row};
    use crate::sync::StoreDeleted;
    for width in [300.0_f32, 340.0, 560.0] {
        let ctx = egui::Context::default();
        let left = 20.0;
        for frame in 0..3 {
            let screen = RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1000.0, 800.0))),
                ..Default::default()
            };
            let output = ctx.run_ui(screen, |ui| {
                let rect = Rect::from_min_size(egui::pos2(left, 0.0), Vec2::new(width, 800.0));
                ui.scope_builder(egui::UiBuilder::new().max_rect(rect), |ui| {
                    let _ = deleted_store_row(ui, StoreDeleted::OwnerRecovered, true);
                });
            });
            if frame == 2 {
                let mut text = String::new();
                for clipped in &output.shapes {
                    collect(&clipped.shape, &mut text);
                    let right = clipped.shape.visual_bounding_rect().right();
                    assert!(
                        right <= left + width + 3.0,
                        "at {width}: a shape ends at {right}, past {}: {:?}",
                        left + width,
                        clipped.shape
                    );
                }
                assert!(text.contains(SYNC_AGAIN), "at {width}:\n{text}");
                assert!(text.contains("recovered their"), "at {width}:\n{text}");
            }
            output.drop_without_applying_deltas();
        }
    }
}

/// The whole path in the window: a vault syncs through its store; the account file then
/// says that this device recovered the account, and the state of the sync names an earlier
/// account key (as after a recovery, which also deleted the store at Connect). The window
/// marks the sync at its Connect step: its row says so with "Sync Through Apassy Connect
/// Again…", no sync and no "Sync Now" asks Connect, and the button opens the step that
/// turns on the sync through Apassy Connect, which makes a new store that syncs.
#[test]
fn a_store_deleted_at_a_recovery_is_named_once_and_a_new_store_syncs() {
    use super::connect::{Action, live};
    use super::connect_tests::fake_connect::FakeConnect;
    use super::connect_tests::{create_account, until};
    use super::sync::relay::{SYNC_AGAIN, SetupMode};
    use crate::connect::MemoryKeyStore;
    use crate::desktop::sync_worker::ConnectState;
    use crate::sync::{StoreDeleted, StorePlan};
    let dir = TempDir::new().expect("temp dir");
    let relay = Arc::new(fake_relay::FakeRelay::start());
    let connect = FakeConnect::with_relay(Arc::clone(&relay) as _);
    let mut app = DesktopApp::new();
    app.load_vault_list(dir.path().join("mac"), true);
    app.sync.offered = true;
    let ctx = egui::Context::default();
    app.vault_name_input = "Personal".to_owned();
    app.owner_ui.passphrase.push_str(PASS);
    app.owner_ui.passphrase_confirm.push_str(PASS);
    start::create_vault(&mut app, &ctx);
    assert!(!app.host.session.is_locked(), "{}", app.status_text);
    let data = dir.path().join("data");
    fs::create_dir_all(&data).expect("data dir");
    app.connect_configure(Some(Arc::new(MemoryKeyStore::new())), Some(data));
    app.ui.connect.live.origin = Some(connect.url.clone());
    super::open_settings(&mut app, super::SettingsSection::Connect);
    let account_id = create_account(&ctx, &mut app, "Rafal");
    connect.entitle(&account_id);
    let output = ctx.run_ui(RawInput::default(), |ui| {
        live::act(&mut app, ui.ctx(), Action::SignIn);
    });
    output.drop_without_applying_deltas();
    until(&ctx, &mut app, "the plan", |app| {
        app.ui
            .connect
            .live
            .sync_account()
            .is_some_and(|account| account.plan.is_some_and(StorePlan::entitled))
    });
    let id = current_id(&app);
    app.relay_enable_connect(&id).expect("turn on");
    app.relay_settle_for_test();
    let sync = app.relay_of(&id).expect("the relay sync");
    let state = sync.state().expect("state").expect("on");
    let old = state.team_id.clone().expect("a store");
    let key = state.store_key.clone().expect("the account key");

    // A recovery: Connect deletes the store; the account file says so; the state names an
    // earlier key of this device.
    connect.delete_store(&old);
    let file = app.ui.connect.live.session().path().expect("account file");
    let mut account: serde_json::Value =
        serde_json::from_slice(&fs::read(&file).expect("read")).expect("json");
    account["recovered_at"] = serde_json::json!(1_790_000_000_u64);
    fs::write(&file, serde_json::to_vec(&account).expect("json")).expect("write");
    let earlier = crate::sync::DeviceKey::generate()
        .expect("key")
        .public_key_b64u();
    assert_ne!(earlier, key);
    let path = sync.config().state_path.clone();
    let mut written: serde_json::Value =
        serde_json::from_slice(&fs::read(&path).expect("read")).expect("json");
    written["store_key"] = serde_json::json!(earlier);
    fs::write(&path, serde_json::to_vec(&written).expect("json")).expect("write");

    // The Connect step of the window marks it (no network), before any sync asks.
    app.relay_connect_tick_now_for_test();
    assert_eq!(app.relay_store_deleted(&id), Some(StoreDeleted::Recovered));
    assert_eq!(
        app.sync.statuses.get(&id),
        Some(&UiStatus::Connect(ConnectState::StoreDeleted(
            StoreDeleted::Recovered
        )))
    );
    let asked = |relay: &fake_relay::FakeRelay| {
        relay
            .log()
            .iter()
            .filter(|line| {
                line.contains(&old) || line.contains("/v1/sync") || line.contains("/v1/auth")
            })
            .count()
    };
    let before = asked(&relay);
    app.sync_now();
    app.relay_settle_for_test();
    let now = Instant::now();
    app.host.sync.worker.tick(now);
    app.host
        .sync
        .worker
        .tick(now + SETTLE + Duration::from_secs(1));
    app.host
        .sync
        .worker
        .tick(now + CHECK_EVERY + Duration::from_secs(1));
    assert_eq!(asked(&relay), before, "{:?}", relay.log());
    let events = app.host.sync.worker.take_events();
    assert_eq!(
        events
            .iter()
            .filter(|event| matches!(
                event,
                crate::desktop::sync_worker::SyncEvent::Failure { .. }
            ))
            .count(),
        1,
        "said once: {events:?}"
    );
    super::open_settings(&mut app, super::SettingsSection::Vault);
    let text = frames(&mut app);
    assert!(
        text.contains("was deleted by the account recovery."),
        "{text}"
    );
    assert!(text.contains(SYNC_AGAIN), "{text}");
    for wrong in ["Damaged", "Removed from", "join again", "Sync Now"] {
        assert!(!text.contains(wrong), "{wrong:?} in {text}");
    }

    // The button: the setup sheet on "Apassy Connect", whose "Turn on" makes a new store.
    app.relay_sync_again(&id, Some(&ctx));
    assert!(matches!(
        &app.ui.sheet,
        Some(Sheet::Vault(VaultSheet::Sync(SyncSheet::RelaySetup { id: open }))) if *open == id
    ));
    assert_eq!(app.sync.relay.mode, SetupMode::Connect);
    app.relay_enable_connect(&id).expect("turn on again");
    app.relay_settle_for_test();
    assert_eq!(app.relay_store_deleted(&id), None);
    let state = app
        .relay_of(&id)
        .expect("the relay sync")
        .state()
        .expect("state")
        .expect("on");
    let new = state.team_id.clone().expect("a store");
    assert_ne!(new, old, "a new store");
    assert_eq!(state.store_key.as_deref(), Some(key.as_str()));
    app.relay_connect_tick_now_for_test();
    assert_eq!(
        app.relay_store_deleted(&id),
        None,
        "the new store is not deleted"
    );
    app.sync_now();
    app.relay_settle_for_test();
    assert!(
        matches!(app.sync.statuses.get(&id), Some(UiStatus::UpToDate(_))),
        "{:?} {}",
        app.sync.statuses.get(&id),
        app.status_text
    );
}

/// A window whose vault syncs through a folder, with an account on Apassy Connect.
struct FolderMac {
    dir: TempDir,
    relay: Arc<fake_relay::FakeRelay>,
    connect: super::connect_tests::fake_connect::FakeConnect,
    app: DesktopApp,
    account: String,
    id: String,
    vault_id: String,
    link: crate::vaults::SyncLink,
}

fn folder_mac() -> FolderMac {
    use super::connect::{Action, live};
    use super::connect_tests::{create_account, fake_connect::FakeConnect, until};
    let dir = TempDir::new().expect("temp dir");
    let relay = Arc::new(fake_relay::FakeRelay::start());
    let connect = FakeConnect::with_relay(Arc::clone(&relay) as _);
    let mut app = DesktopApp::new();
    app.load_vault_list(dir.path().join("mac"), true);
    app.sync.offered = true;
    create(&mut app, "Personal", PASS, None);
    add_item(&mut app, "Local entry", CANARY);
    let id = current_id(&app);
    let folder = dir.path().join("folder");
    app.sync_enable(&id, &folder).expect("folder sync");
    let data = dir.path().join("data");
    fs::create_dir_all(&data).expect("data dir");
    app.connect_configure(
        Some(Arc::new(crate::connect::MemoryKeyStore::new())),
        Some(data),
    );
    app.ui.connect.live.origin = Some(connect.url.clone());
    super::open_settings(&mut app, super::SettingsSection::Connect);
    let ctx = egui::Context::default();
    let account = create_account(&ctx, &mut app, "Rafal");
    connect.entitle(&account);
    let output = ctx.run_ui(RawInput::default(), |ui| {
        live::act(&mut app, ui.ctx(), Action::SignIn);
    });
    output.drop_without_applying_deltas();
    until(&ctx, &mut app, "the plan", |app| {
        app.connect_sync_available()
    });
    let vault_id = app
        .host
        .session
        .with_vault(|vault| vault.sync_identity())
        .expect("open")
        .expect("identity")
        .vault_id;
    let link = folder_link(&app, &id);
    FolderMac {
        dir,
        relay,
        connect,
        app,
        account,
        id,
        vault_id,
        link,
    }
}

fn folder_link(app: &DesktopApp, id: &str) -> crate::vaults::SyncLink {
    let entry = app.host.vault_list.registry.get(id).expect("entry");
    entry.sync.clone().expect("sync is on")
}

impl FolderMac {
    /// Turn on Apassy Connect and wait until the push is over and its backup is asked for.
    fn start(&mut self) {
        self.app.relay_enable_connect(&self.id).expect("turn on");
        let until = Instant::now() + Duration::from_secs(20);
        while self.connect.count("GET /v1/account/backups/") == 0 {
            assert!(Instant::now() < until, "no backup was asked for");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Connect keeps the pushed state as a backup version.
    fn keep_pushed(&self) {
        use crate::sync::{SignedHead, encode_b64u};
        let team = self
            .connect
            .store_of(&self.account, &self.vault_id)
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
            super::connect_tests::fake_connect::backups::FakeBackup {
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

    fn sync_files(&self) -> Vec<String> {
        fs::read_dir(self.app.host.vault_list.data_dir.join("sync"))
            .expect("sync folder")
            .flatten()
            .map(|file| file.file_name().to_string_lossy().into_owned())
            .collect()
    }

    /// The folder is the place of the vault as before, here and in the saved list.
    fn assert_folder_stays(&self) {
        assert_eq!(folder_link(&self.app, &self.id), self.link);
        let saved = crate::vaults::Registry::read(&self.app.host.vault_list.data_dir)
            .expect("read")
            .expect("list");
        assert_eq!(
            saved.get(&self.id).and_then(|entry| entry.sync.clone()),
            Some(self.link.clone())
        );
        let files = self.sync_files();
        assert!(
            files.contains(&format!("{}.json", self.link.state)),
            "{files:?}"
        );
        assert!(
            !files.iter().any(|name| name.starts_with("mac-")),
            "{files:?}"
        );
        assert!(self.link.folder.join(&self.link.file).is_file());
    }
}

/// The window takes a change that waits in the folder, and changes the place only after
/// Connect confirmed the backup of the push.
#[test]
fn a_folder_changes_to_connect_in_the_window_after_its_backup_is_confirmed() {
    let mut mac = folder_mac();
    let data = mac.dir.path().join("other-mac");
    fs::create_dir(&data).expect("other data");
    let sync = crate::sync::FolderSync::new(crate::sync::SyncConfig::in_data_dir(
        &data,
        &data.join("other.db"),
        &mac.link.folder,
        "other",
    ));
    let (mut other, _) = sync.adopt(&mac.link.file, PASS).expect("adopt");
    other.unlock(PASS).expect("unlock");
    other
        .add(crate::vault::ItemDraft {
            title: "Other Mac entry".to_owned(),
            kind: crate::contracts::CredentialKind::ApiKey,
            notes: String::new(),
            tags: Vec::new(),
            fields: vec![crate::vault::Field {
                name: "token".to_owned(),
                value: crate::vault::SecretValue::new("synthetic-other".to_owned()),
                secret: true,
            }],
        })
        .expect("add");
    sync.sync(&mut other).expect("push to the folder");

    mac.start();
    mac.app.relay_poll(None);
    assert_eq!(folder_link(&mac.app, &mac.id), mac.link, "not confirmed");
    mac.keep_pushed();
    mac.app.relay_settle_for_test();
    let link = folder_link(&mac.app, &mac.id);
    assert!(
        link.relay.as_ref().is_some_and(|relay| relay.connect),
        "{}",
        mac.app.status_text
    );
    assert_eq!(names(&mac.app), ["Local entry", "Other Mac entry"]);
    assert!(
        !mac.sync_files()
            .contains(&format!("{}.json", mac.link.state)),
        "the state of the folder sync goes"
    );
    assert!(mac.link.folder.join(&mac.link.file).is_file());
    // The new place works.
    mac.app.sync_now();
    mac.app.relay_settle_for_test();
    assert!(
        matches!(
            mac.app.sync.statuses.get(&mac.id),
            Some(UiStatus::UpToDate(_))
        ),
        "{}",
        mac.app.status_text
    );
}

/// Before the push: a synced file that is gone, or only in iCloud, stops the change. The
/// change does not write the file again, and Connect gets nothing.
#[test]
fn a_folder_without_its_file_does_not_change_to_connect_in_the_window() {
    for (in_cloud, words) in [
        (false, "is gone from its folder"),
        (true, "Wait for the download"),
    ] {
        let mut mac = folder_mac();
        let file = mac.link.folder.join(&mac.link.file);
        let away = if in_cloud {
            file.with_file_name(format!(".{}.icloud", mac.link.file))
        } else {
            mac.dir.path().join("away.apassy")
        };
        fs::rename(&file, &away).expect("move away");
        mac.app.relay_enable_connect(&mac.id).expect("starts");
        mac.app.relay_settle_for_test();
        let text = &mac.app.status_text;
        assert!(text.contains(words), "{text}");
        assert!(!file.exists(), "the change wrote no file");
        assert_eq!(mac.relay.count("PUT /v1/sync"), 0);
        fs::rename(&away, &file).expect("move back");
        mac.assert_folder_stays();
    }
}

#[test]
fn a_push_from_the_window_without_its_backup_keeps_the_folder() {
    let mut mac = folder_mac();
    mac.start();
    mac.app.relay_settle_for_test();
    assert!(
        mac.app.status_text.contains("did not confirm a backup"),
        "{}",
        mac.app.status_text
    );
    mac.assert_folder_stays();
    let row = mac
        .app
        .host
        .session
        .with_vault(|vault| vault.relay_device());
    assert!(row.expect("open").expect("read").is_none(), "no store row");
}

#[test]
fn a_lock_of_the_window_before_the_confirmation_keeps_the_folder() {
    let mut mac = folder_mac();
    mac.start();
    lock(&mut mac.app);
    mac.keep_pushed();
    mac.app.relay_settle_for_test();
    mac.assert_folder_stays();
}

/// The line of a Sync row does not repeat the tag beside it; any other line stays whole.
#[test]
fn the_sync_line_does_not_repeat_its_tag() {
    use super::sync::without_tag;
    assert_eq!(
        without_tag(
            "Connect: past due. Sync works until 10 Dec 2026.",
            "Connect: past due"
        ),
        "Sync works until 10 Dec 2026."
    );
    assert_eq!(
        without_tag(
            "Connect: read-only until 4 Jan 2027. Changes made here upload later.",
            "Connect: read-only"
        ),
        "Connect: read-only until 4 Jan 2027. Changes made here upload later."
    );
    assert_eq!(
        without_tag(
            "Saved to Apassy Connect. Last sync just now.",
            "Saved to Apassy Connect"
        ),
        "Last sync just now."
    );
    assert_eq!(
        without_tag("Up to date as a.apassy in iCloud Drive.", "Up to date"),
        "Up to date as a.apassy in iCloud Drive."
    );
}

/// The Sync row's move of a hosted relay copy starts at once, without a sheet, so its
/// name has no "…" and differs from the approvals move of Settings › Devices; VoiceOver
/// reads the vault in it.
#[test]
fn the_move_copy_button_names_the_vault() {
    use super::sync::relay::{MOVE_COPY, move_copy_spoken};
    assert_eq!(MOVE_COPY, "Move Copy to Connect");
    assert!(!MOVE_COPY.ends_with('…'), "{MOVE_COPY}");
    assert_ne!(MOVE_COPY, super::devices::MOVE_TO_CONNECT);
    assert_eq!(
        move_copy_spoken("Personal"),
        "Move the copy of Personal to Apassy Connect"
    );
}

/// A notifications-only team on the fake relay with an iPhone and its watch: each is a
/// trusted device of the vault with its own device on the relay. Returns the app, the
/// membership, and the UUID and relay number of each device.
fn questions_with_phone_and_watch(
    folders: &Folders,
    relay: &fake_relay::FakeRelay,
) -> (
    DesktopApp,
    crate::vault::RelayMembership,
    Vec<(String, u64)>,
) {
    use crate::broker::approvals::OwnerCheck;
    use crate::vault::TrustedDeviceKind;
    let mut a = folders.mac("mac-a");
    create(&mut a, "Personal", PASS, Some(&folders.icloud));
    let id = current_id(&a);
    let entry = a.host.vault_list.registry.get(&id).cloned().expect("entry");
    a.questions_ask_new_team(
        &entry,
        &relay.url,
        Zeroizing::new(relay.team_code()),
        "Synthetic MacBook",
        None,
    )
    .expect("fields");
    a.confirm_owner_now(OwnerCheck::passphrase(PASS))
        .expect("owner check");
    a.questions_settle_for_test();
    let membership = questions_of(&a).expect("on");
    let mut devices = Vec::new();
    for (uuid, name, kind) in [
        (
            "phone-revoke-1",
            "Synthetic iPhone",
            TrustedDeviceKind::Iphone,
        ),
        (
            "watch-revoke-1",
            "Synthetic Watch",
            TrustedDeviceKind::Watch,
        ),
    ] {
        let key = crate::sync::DeviceKey::generate().expect("key");
        let relay_id = relay.add_store_device(&membership.team_id, name, key.public_key());
        a.host
            .session
            .with_vault(|vault| {
                vault
                    .register_trusted_device(uuid, name, kind, key.public_key(), None)
                    .expect("row");
                vault
                    .set_trusted_device_relay_id(uuid, &membership.team_id, relay_id)
                    .expect("number");
            })
            .expect("open");
        devices.push((uuid.to_owned(), relay_id));
    }
    (a, membership, devices)
}

/// Remove Device… of Settings > Devices for `devices`, through its owner check.
fn revoke_hosted(a: &mut DesktopApp, team_id: &str, devices: &[(String, u64)]) {
    use crate::broker::approvals::OwnerCheck;
    use crate::desktop::owner_check::OwnerRequest;
    let request = super::devices::RevokeRequest {
        team_id: team_id.to_owned(),
        devices: devices
            .iter()
            .map(|(uuid, id)| (*id, uuid.clone()))
            .collect(),
        device_name: "Synthetic iPhone".to_owned(),
        node: false,
        linux_vault: None,
    };
    a.ask_owner(OwnerRequest::RevokeNodeDevice(request), None);
    a.confirm_owner_now(OwnerCheck::passphrase(PASS))
        .expect("owner check");
}

fn live_on_relay(relay: &fake_relay::FakeRelay, team_id: &str, id: u64) -> bool {
    relay
        .team_devices(team_id)
        .iter()
        .any(|(live, _)| *live == id)
}

/// The UUID and relay number of a row of Settings > Devices for a device of another
/// relay; `None` for another row.
fn hosted_target(row: &super::devices::DeviceEntry) -> Option<(String, Option<u64>)> {
    match &row.target {
        super::devices::Target::Hosted { uuid, id, .. } => Some((uuid.clone(), *id)),
        _ => None,
    }
}

/// A failed revoke is kept by the device, never by its name. A new iPhone with the name
/// of an old one whose revoke failed is not marked "Not revoked" (its Try
/// Again would revoke the new one). The row that is marked is the failed device, and its
/// Try Again revokes only that device, not a new one of the same name.
#[test]
fn a_failed_revoke_never_marks_a_new_device_of_the_same_name() {
    use crate::vault::TrustedDeviceKind;
    let folders = folders();
    let relay = fake_relay::FakeRelay::start();
    let (mut a, membership, devices) = questions_with_phone_and_watch(&folders, &relay);
    let team = membership.team_id.clone();
    let (old_phone, phone_number) = devices[0].clone();
    let (old_watch, watch_number) = devices[1].clone();
    // The old iPhone is removed; a new iPhone of the same name holds its number now, and
    // a new watch has the name of the old watch.
    let phone_key = crate::sync::DeviceKey::generate().expect("key");
    let watch_key = crate::sync::DeviceKey::generate().expect("key");
    let new_watch_number = relay.add_store_device(&team, "Synthetic Watch", watch_key.public_key());
    a.host
        .session
        .with_vault(|vault| {
            assert!(
                vault
                    .remove_trusted_device_and_rotate(&old_phone)
                    .expect("remove")
            );
            for (uuid, name, kind, key, number) in [
                (
                    "phone-new-1",
                    "Synthetic iPhone",
                    TrustedDeviceKind::Iphone,
                    &phone_key,
                    phone_number,
                ),
                (
                    "watch-new-1",
                    "Synthetic Watch",
                    TrustedDeviceKind::Watch,
                    &watch_key,
                    new_watch_number,
                ),
            ] {
                vault
                    .register_trusted_device(uuid, name, kind, key.public_key(), None)
                    .expect("row");
                vault
                    .set_trusted_device_relay_id(uuid, &team, number)
                    .expect("number");
            }
        })
        .expect("open");
    // A revoke of the old iPhone (its sheet opened before the new one came) cannot go: a
    // live device holds its number.
    revoke_hosted(&mut a, &team, &[(old_phone.clone(), phone_number)]);
    assert!(
        a.status_text.contains("cannot revoke it on the relay"),
        "{}",
        a.status_text
    );
    let view = super::devices::view_for_test(&a);
    let phones: Vec<_> = view
        .devices
        .iter()
        .filter(|row| row.name == "Synthetic iPhone")
        .collect();
    assert_eq!(phones.len(), 1, "{:?}", view.devices);
    assert_eq!(
        hosted_target(phones[0]),
        Some(("phone-new-1".to_owned(), Some(phone_number)))
    );
    assert!(!phones[0].failed, "the new iPhone is not the failed device");
    assert_eq!(phones[0].button(), Some(super::devices::REMOVE_DEVICE));

    // The old watch: its relay revocation fails. Only its row says Try Again.
    relay.fail_next("DELETE /v1/devices/", 1, 500);
    revoke_hosted(&mut a, &team, &[(old_watch.clone(), watch_number)]);
    a.questions_settle_for_test();
    let view = super::devices::view_for_test(&a);
    let marked: Vec<_> = view
        .devices
        .iter()
        .filter(|row| row.button() == Some("Try Again"))
        .collect();
    assert_eq!(marked.len(), 1, "{:?}", view.devices);
    assert_eq!(marked[0].name, "Synthetic Watch");
    let (uuid, number) = hosted_target(marked[0]).expect("a device of the relay");
    assert_eq!(
        (uuid.as_str(), number),
        (old_watch.as_str(), Some(watch_number))
    );
    let new_watch = view
        .devices
        .iter()
        .find(|row| hosted_target(row).is_some_and(|(uuid, _)| uuid == "watch-new-1"))
        .expect("the new watch");
    assert!(!new_watch.failed);

    // Try Again of that row revokes the old watch only.
    revoke_hosted(&mut a, &team, &[(uuid, number.expect("number"))]);
    a.questions_settle_for_test();
    assert!(!live_on_relay(&relay, &team, watch_number));
    assert!(live_on_relay(&relay, &team, new_watch_number));
    let live = a
        .host
        .session
        .with_vault(|vault| vault.trusted_device("watch-new-1").expect("read").is_some())
        .expect("open");
    assert!(live, "the new watch stays");
    assert!(
        super::devices::view_for_test(&a)
            .devices
            .iter()
            .all(|row| !row.failed),
        "nothing is marked failed any more"
    );
}

/// A removed device whose row cannot be read never hides the other pending relay
/// revocations: it is skipped, Settings > Devices says so, and the others still go.
#[test]
fn an_unreadable_removed_device_never_hides_the_other_revocations() {
    let folders = folders();
    let relay = fake_relay::FakeRelay::start();
    let (mut a, membership, devices) = questions_with_phone_and_watch(&folders, &relay);
    let team = membership.team_id.clone();
    a.host
        .session
        .with_vault(|vault| {
            for (uuid, _) in &devices {
                assert!(
                    vault
                        .remove_trusted_device_and_rotate(uuid)
                        .expect("remove")
                );
            }
            vault.damage_trusted_device_for_test(&devices[1].0);
        })
        .expect("open");
    // The next vault session reads them.
    lock(&mut a);
    unlock(&mut a, PASS);
    let pending: Vec<(String, u64)> = a
        .questions_unconfirmed_revocations()
        .into_iter()
        .map(|(pending, _)| (pending.uuid, pending.relay_device_id))
        .collect();
    assert_eq!(pending, [devices[0].clone()]);
    let note = "A removed device cannot be read. Its relay revocation is skipped.";
    assert_eq!(a.questions_unreadable_note().as_deref(), Some(note));
    super::open_settings(&mut a, super::SettingsSection::Devices);
    let text = frames(&mut a);
    assert!(text.contains(note), "{text}");
    // The readable one is still revoked on the relay; the skipped one is not touched.
    a.questions_settle_for_test();
    assert!(!live_on_relay(&relay, &team, devices[0].1));
    assert!(live_on_relay(&relay, &team, devices[1].1));
    assert!(a.questions_unconfirmed_revocations().is_empty());
    assert_eq!(a.questions_unreadable_note().as_deref(), Some(note));
}

/// An iPhone and its watch are one revoke: both are removed at once with a new question
/// key, each has its own relay revocation, and "revoked" comes only after the relay
/// confirmed both.
#[test]
fn a_hosted_revoke_says_revoked_only_after_the_relay_confirms_each_device() {
    let folders = folders();
    let relay = fake_relay::FakeRelay::start();
    let (mut a, membership, devices) = questions_with_phone_and_watch(&folders, &relay);
    let team = membership.team_id.clone();
    let key_before = a
        .host
        .session
        .with_vault(|vault| vault.question_key().expect("read").expect("key").key_id())
        .expect("open");

    revoke_hosted(&mut a, &team, &devices);
    assert_eq!(
        a.status_text, "Synthetic iPhone can no longer answer. Revoking it on the relay…",
        "no success before the relay answers"
    );
    let (gone, key_after) = a
        .host
        .session
        .with_vault(|vault| {
            (
                devices
                    .iter()
                    .all(|(uuid, _)| vault.trusted_device(uuid).expect("read").is_none()),
                vault.question_key().expect("read").expect("key").key_id(),
            )
        })
        .expect("open");
    assert!(gone, "both devices are removed at once");
    assert_ne!(key_after, key_before, "a new question key");
    // Two pending revocations, one per device: neither overwrites the other.
    assert_eq!(a.questions_unconfirmed_revocations().len(), 2);

    a.questions_settle_for_test();
    assert_eq!(a.status_text, "Synthetic iPhone revoked");
    for (_, id) in &devices {
        assert!(!live_on_relay(&relay, &team, *id), "device {id} is revoked");
    }
    assert!(a.questions_unconfirmed_revocations().is_empty());
    assert_eq!(relay.count("DELETE /v1/devices/"), 2);
}

/// Settings › Devices while a removal waits for the relay: the iPhone and its watch stay
/// in the list with "Revoking on the relay" and no button, never "revoked", and the
/// header does not count them; the same device of the Apassy Connect account is due only
/// once the relay confirmed both.
#[test]
fn the_devices_pane_lists_a_removal_until_the_relay_confirms_it() {
    use super::devices::{NOT_REVOKED, REMOVE_DEVICE, REVOKING};
    let folders = folders();
    let relay = fake_relay::FakeRelay::start();
    let (mut a, membership, devices) = questions_with_phone_and_watch(&folders, &relay);
    let gate = relay.hold("DELETE /v1/devices/", Duration::from_secs(60));
    // Remove Device… of an iPhone that is also in the Apassy Connect account.
    a.ui.devices.then_account = Some("dev_phone".to_owned());
    revoke_hosted(&mut a, &membership.team_id, &devices);
    assert_eq!(
        a.status_text,
        "Synthetic iPhone can no longer answer. Revoking it on the relay…"
    );
    assert!(a.ui.devices.then_account.is_none(), "the revoke keeps it");
    assert!(
        a.ui.devices.accounts_due.is_empty(),
        "the account device waits for the relay"
    );
    super::open_settings(&mut a, super::SettingsSection::Devices);
    let text = frames(&mut a);
    for expected in ["Synthetic iPhone", "Synthetic Watch"] {
        assert!(text.contains(expected), "{expected}: {text}");
    }
    assert_eq!(text.matches(REVOKING).count(), 2, "{text}");
    assert!(!text.contains(NOT_REVOKED), "{text}");
    assert!(!text.contains(REMOVE_DEVICE), "no button: {text}");
    let view = super::devices::view_for_test(&a);
    let pending: Vec<_> = view.devices.iter().filter(|row| row.revoking()).collect();
    assert_eq!(pending.len(), 2, "{:?}", view.devices);
    assert!(
        pending
            .iter()
            .all(|row| !row.failed && row.waiting() && row.button().is_none()),
        "{pending:?}"
    );
    assert_eq!(
        view.status_line(),
        concat!("This ", crate::computer!(), " only"),
        "the removed devices are not counted"
    );
    assert!(a.ui.devices.accounts_due.is_empty());

    gate.release();
    a.questions_settle_for_test();
    assert_eq!(a.status_text, "Synthetic iPhone revoked");
    assert_eq!(
        a.ui.devices.accounts_due.iter().collect::<Vec<_>>(),
        ["dev_phone"]
    );
    for (_, id) in &devices {
        assert!(!live_on_relay(&relay, &membership.team_id, *id));
    }
    assert!(
        super::devices::view_for_test(&a)
            .devices
            .iter()
            .all(|row| !row.revoking()),
        "no row waits any more"
    );
}

/// A removal that the relay did not confirm never removes the same device of the Apassy
/// Connect account: the row says "Not revoked", with Try Again, instead.
#[test]
fn an_unconfirmed_removal_never_removes_the_account_device() {
    let folders = folders();
    let relay = fake_relay::FakeRelay::start();
    let (mut a, membership, devices) = questions_with_phone_and_watch(&folders, &relay);
    // A cancelled owner check removes nothing, also not the account device.
    a.ui.devices.then_account = Some("dev_phone".to_owned());
    a.ask_owner(
        crate::desktop::owner_check::OwnerRequest::RevokeNodeDevice(
            super::devices::RevokeRequest {
                team_id: membership.team_id.clone(),
                devices: devices
                    .iter()
                    .map(|(uuid, id)| (*id, uuid.clone()))
                    .collect(),
                device_name: "Synthetic iPhone".to_owned(),
                node: false,
                linux_vault: None,
            },
        ),
        None,
    );
    a.close_owner_check(None);
    super::open_settings(&mut a, super::SettingsSection::Devices);
    frames(&mut a);
    assert!(
        a.owner.check.is_none(),
        "no owner check of the account device"
    );
    assert!(a.ui.devices.accounts_due.is_empty());

    relay.fail_next("DELETE /v1/devices/", 1, 500);
    a.ui.devices.then_account = Some("dev_phone".to_owned());
    revoke_hosted(&mut a, &membership.team_id, &devices);
    a.questions_settle_for_test();
    assert!(
        a.status_text.starts_with(
            "Synthetic iPhone can no longer answer, but the relay did not revoke it yet."
        ),
        "{}",
        a.status_text
    );
    assert!(a.ui.devices.then_account.is_none());
    assert!(a.ui.devices.accounts_due.is_empty(), "never due");
    super::open_settings(&mut a, super::SettingsSection::Devices);
    let text = frames(&mut a);
    for expected in [super::devices::NOT_REVOKED, "Try Again"] {
        assert!(text.contains(expected), "{expected}: {text}");
    }
    assert!(a.ui.devices.accounts_due.is_empty());
}

/// A device removed by an older version (its relay revocation never went) that the relay
/// still lists shows as waiting after the unlock, and goes to the relay then.
#[test]
fn a_device_removed_before_shows_as_waiting_and_goes_at_the_unlock() {
    let folders = folders();
    let relay = fake_relay::FakeRelay::start();
    let (mut a, membership, devices) = questions_with_phone_and_watch(&folders, &relay);
    let (phone, phone_id) = devices[0].clone();
    a.host
        .session
        .with_vault(|vault| {
            assert!(
                vault
                    .remove_trusted_device_and_rotate(&phone)
                    .expect("remove")
            );
        })
        .expect("open");
    let gate = relay.hold("DELETE /v1/devices/", Duration::from_secs(60));
    lock(&mut a);
    unlock(&mut a, PASS);
    super::open_settings(&mut a, super::SettingsSection::Devices);
    let text = frames(&mut a);
    assert!(text.contains("Synthetic iPhone"), "{text}");
    assert_eq!(text.matches(super::devices::REVOKING).count(), 1, "{text}");
    assert!(live_on_relay(&relay, &membership.team_id, phone_id));
    gate.release();
    a.questions_settle_for_test();
    assert!(!live_on_relay(&relay, &membership.team_id, phone_id));
    assert!(a.questions_unconfirmed_revocations().is_empty());
    let text = frames(&mut a);
    assert!(!text.contains(super::devices::REVOKING), "{text}");
}

/// A relay revocation that fails is never a success: the device can no longer answer,
/// the removed row keeps the revocation, Devices lists it with "Not revoked" and Try Again,
/// and it goes again by itself only after a wait that doubles. The next vault session
/// (also after a quit) and Try Again send it at once, until the relay confirms.
#[test]
fn a_failed_hosted_revocation_stays_pending_until_the_relay_confirms() {
    let folders = folders();
    let relay = fake_relay::FakeRelay::start();
    let (mut a, membership, devices) = questions_with_phone_and_watch(&folders, &relay);
    let team = membership.team_id.clone();

    relay.fail_next("DELETE /v1/devices/", 1, 500);
    revoke_hosted(&mut a, &team, &devices);
    a.questions_settle_for_test();
    assert!(
        a.status_text.starts_with(
            "Synthetic iPhone can no longer answer, but the relay did not revoke it yet."
        ),
        "{}",
        a.status_text
    );
    let pending = a.questions_unconfirmed_revocations();
    assert_eq!(pending.len(), 1, "{pending:?}");
    let (left, failed) = pending[0].clone();
    assert!(failed);
    assert!(
        live_on_relay(&relay, &team, left.relay_device_id),
        "still on the relay"
    );
    let other = devices
        .iter()
        .find(|(uuid, _)| *uuid != left.uuid)
        .expect("the other device");
    assert!(
        !live_on_relay(&relay, &team, other.1),
        "the other one is revoked"
    );
    for (uuid, _) in &devices {
        let live = a
            .host
            .session
            .with_vault(|vault| vault.trusted_device(uuid).expect("read").is_some())
            .expect("open");
        assert!(!live, "both stay removed in the vault");
    }
    super::open_settings(&mut a, super::SettingsSection::Devices);
    let text = frames(&mut a);
    for expected in [left.name.as_str(), super::devices::NOT_REVOKED, "Try Again"] {
        assert!(text.contains(expected), "{expected}: {text}");
    }

    // A wait of about 30 s, with a random part: the frames do not call the relay.
    let waits = a.questions_revocation_waits_for_test();
    let [(id, Some(wait))] = waits.as_slice() else {
        panic!("{waits:?}")
    };
    assert_eq!(*id, left.relay_device_id);
    assert!(
        *wait > Duration::from_secs(25) && *wait <= Duration::from_secs(38),
        "{wait:?}"
    );
    let sent = relay.count("DELETE /v1/devices/");
    frames(&mut a);
    a.questions_settle_for_test();
    assert_eq!(
        relay.count("DELETE /v1/devices/"),
        sent,
        "no call before the wait"
    );
    // When the wait is over it goes again; a second failure doubles the wait.
    relay.fail_next("DELETE /v1/devices/", 1, 500);
    a.questions_revocations_due_for_test();
    a.questions_settle_for_test();
    assert_eq!(relay.count("DELETE /v1/devices/"), sent + 1);
    let waits = a.questions_revocation_waits_for_test();
    let [(_, Some(wait))] = waits.as_slice() else {
        panic!("{waits:?}")
    };
    assert!(*wait > Duration::from_secs(55), "{wait:?}");

    // Try Again goes at once, and the relay fails again: still pending, never "revoked".
    let sent = relay.count("DELETE /v1/devices/");
    relay.fail_next("DELETE /v1/devices/", 1, 500);
    revoke_hosted(&mut a, &team, &[(left.uuid.clone(), left.relay_device_id)]);
    a.questions_settle_for_test();
    assert_eq!(relay.count("DELETE /v1/devices/"), sent + 1);
    assert_ne!(a.status_text, "Synthetic iPhone revoked");
    assert_eq!(a.questions_unconfirmed_revocations().len(), 1);
    assert!(live_on_relay(&relay, &team, left.relay_device_id));

    // A quit: the record is in the vault, and the new session sends it at once.
    lock(&mut a);
    assert!(
        a.questions_unconfirmed_revocations().is_empty(),
        "locked: nothing read"
    );
    unlock(&mut a, PASS);
    assert_eq!(
        a.questions_unconfirmed_revocations().len(),
        1,
        "kept in the vault"
    );
    let sent = relay.count("DELETE /v1/devices/");
    a.questions_settle_for_test();
    assert_eq!(relay.count("DELETE /v1/devices/"), sent + 1, "sent again");
    assert!(a.questions_unconfirmed_revocations().is_empty());
    assert!(!live_on_relay(&relay, &team, left.relay_device_id));
    let text = frames(&mut a);
    assert!(!text.contains(super::devices::NOT_REVOKED), "{text}");
}

/// A `404` is never a confirmation: the relay says it also to a member that may not
/// revoke another member's device. A `DELETE` that answers `404` while the relay still
/// lists the device stays pending, and a device that the relay does not list to this Mac
/// is not revoked by this Mac without owner authority shown by `GET /v1/me`: no
/// `DELETE`, and never "revoked". A `GET /v1/me` that fails (the fake relay has none: a
/// `404`; then a `503`) proves no missing authority either: the revocation goes again
/// after the wait of a failure, never at each frame, and never stops by itself.
#[test]
fn a_404_or_an_unlisted_device_is_never_a_confirmation() {
    let folders = folders();
    let relay = fake_relay::FakeRelay::start();
    let (mut a, membership, devices) = questions_with_phone_and_watch(&folders, &relay);
    let team = membership.team_id.clone();
    let (phone, phone_id) = devices[0].clone();

    // The first DELETE (the iPhone) answers 404, as to a member without authority.
    relay.fail_next("DELETE /v1/devices/", 1, 404);
    revoke_hosted(&mut a, &team, &devices);
    a.questions_settle_for_test();
    assert_ne!(a.status_text, "Synthetic iPhone revoked");
    assert!(
        a.status_text.starts_with(
            "Synthetic iPhone can no longer answer, but the relay did not revoke it yet."
        ),
        "{}",
        a.status_text
    );
    let pending = a.questions_unconfirmed_revocations();
    assert_eq!(
        pending
            .iter()
            .map(|(p, failed)| (p.uuid.as_str(), *failed))
            .collect::<Vec<_>>(),
        [(phone.as_str(), true)]
    );
    assert!(live_on_relay(&relay, &team, phone_id));

    // The device leaves the relay elsewhere. To this Mac a device that is not listed
    // proves nothing while `GET /v1/me` shows no token: no DELETE, still pending.
    crate::questions::QuestionsClient::from_membership(&membership)
        .expect("client")
        .remove_device(phone_id)
        .expect("revoked elsewhere");
    let sent = relay.count("DELETE /v1/devices/");
    let asked = relay.count("GET /v1/me");
    a.questions_revocations_due_for_test();
    a.questions_settle_for_test();
    assert_eq!(
        relay.count("DELETE /v1/devices/"),
        sent,
        "no DELETE of an unlisted device"
    );
    assert!(relay.count("GET /v1/me") > asked, "asked for the token");
    assert_eq!(a.questions_unconfirmed_revocations().len(), 1);
    // The failed `GET /v1/me` is a failure that can pass: a wait that doubles, not a
    // stop for want of an owner.
    let waits = a.questions_revocation_waits_for_test();
    let [(id, Some(wait))] = waits.as_slice() else {
        panic!("{waits:?}")
    };
    assert_eq!(*id, phone_id);
    assert!(*wait > Duration::from_secs(55), "{wait:?}");
    assert!(
        !a.status_text.contains("can finish the revocation"),
        "{}",
        a.status_text
    );
    // No round before the wait is over (each round of an unlisted device asks
    // `GET /v1/me`; the list of the Devices tab has its own refresh).
    let asked = relay.count("GET /v1/me");
    frames(&mut a);
    a.questions_settle_for_test();
    assert_eq!(relay.count("GET /v1/me"), asked, "no call before the wait");
    // A `503` of `GET /v1/me`: a failure that can pass too, with a longer wait.
    relay.fail_next("GET /v1/me", 1, 503);
    a.questions_revocations_due_for_test();
    a.questions_settle_for_test();
    assert!(relay.count("GET /v1/me") > asked);
    assert_eq!(relay.count("DELETE /v1/devices/"), sent);
    let waits = a.questions_revocation_waits_for_test();
    let [(_, Some(wait))] = waits.as_slice() else {
        panic!("{waits:?}")
    };
    assert!(*wait > Duration::from_secs(110), "{wait:?}");
    assert_eq!(a.questions_unconfirmed_revocations().len(), 1);
    let listed = relay.count("GET /v1/devices");

    // Try Again asks the relay again, and still never says "revoked".
    revoke_hosted(&mut a, &team, &[(phone.clone(), phone_id)]);
    a.questions_settle_for_test();
    assert!(relay.count("GET /v1/devices") > listed);
    assert_eq!(relay.count("DELETE /v1/devices/"), sent);
    assert_ne!(a.status_text, "Synthetic iPhone revoked");
    assert_eq!(a.questions_unconfirmed_revocations().len(), 1);
}

/// The relay confirms a revocation, but the vault cannot record it: never "revoked", the
/// revocation stays pending and failed with the error of the vault, and the next try,
/// after the wait of a failure, only writes the vault again: no relay call at a frame or
/// at a try. A write that fails again doubles the wait; the first write that succeeds
/// ends the revocation.
#[test]
fn a_confirmation_that_the_vault_cannot_record_stays_pending_without_relay_calls() {
    let folders = folders();
    let relay = fake_relay::FakeRelay::start();
    let (mut a, membership, devices) = questions_with_phone_and_watch(&folders, &relay);
    let team = membership.team_id.clone();

    // Both devices: the relay confirms each, the vault records neither.
    a.questions_fail_revocation_saves_for_test(2);
    revoke_hosted(&mut a, &team, &devices);
    a.questions_settle_for_test();
    assert_eq!(relay.count("DELETE /v1/devices/"), 2);
    for (_, id) in &devices {
        assert!(!live_on_relay(&relay, &team, *id), "the relay revoked {id}");
    }
    assert_ne!(a.status_text, "Synthetic iPhone revoked");
    assert!(
        a.status_text.starts_with(concat!(
            "The relay revoked Synthetic iPhone, but this ",
            crate::computer!(),
            " could not record it."
        )),
        "{}",
        a.status_text
    );
    let pending = a.questions_unconfirmed_revocations();
    assert_eq!(pending.len(), 2, "{pending:?}");
    assert!(pending.iter().all(|(_, failed)| *failed), "{pending:?}");
    let waits = a.questions_revocation_waits_for_test();
    assert_eq!(waits.len(), 2, "{waits:?}");
    for (_, wait) in &waits {
        let wait = wait.expect("a wait, not a stop");
        assert!(
            wait > Duration::from_secs(25) && wait <= Duration::from_secs(38),
            "{wait:?}"
        );
    }

    // Frames before the wait: no call, no write.
    // Each revoke round of an unlisted device asks `GET /v1/me`, and a listed one sends
    // `DELETE`; the list of the Devices tab has its own refresh.
    let calls = || {
        (
            relay.count("GET /v1/me"),
            relay.count("DELETE /v1/devices/"),
        )
    };
    let before = calls();
    for _ in 0..5 {
        frames(&mut a);
        a.questions_settle_for_test();
    }
    assert_eq!(calls(), before, "no relay call at a frame");
    assert_eq!(a.questions_unconfirmed_revocations().len(), 2);

    // The wait is over and the write fails again: no relay call, the wait doubles.
    a.questions_fail_revocation_saves_for_test(2);
    a.questions_revocations_due_for_test();
    a.questions_settle_for_test();
    assert_eq!(calls(), before, "a try only writes the vault");
    assert_eq!(a.questions_unconfirmed_revocations().len(), 2);
    for (_, wait) in a.questions_revocation_waits_for_test() {
        assert!(wait.expect("a wait") > Duration::from_secs(55), "{wait:?}");
    }
    for _ in 0..5 {
        frames(&mut a);
        a.questions_settle_for_test();
    }
    assert_eq!(calls(), before, "still no relay call at a frame");

    // Try Again of the iPhone writes the vault at once, still without a relay call.
    let phone = devices[0].clone();
    revoke_hosted(&mut a, &team, std::slice::from_ref(&phone));
    a.questions_settle_for_test();
    assert_eq!(calls(), before, "Try Again only writes the vault");
    assert_eq!(a.status_text, "Synthetic iPhone revoked");
    let left = a.questions_unconfirmed_revocations();
    assert_eq!(
        left.iter()
            .map(|(p, _)| p.relay_device_id)
            .collect::<Vec<_>>(),
        [devices[1].1]
    );

    // The next write succeeds: the watch ends too, and the vault keeps no number.
    a.questions_revocations_due_for_test();
    a.questions_settle_for_test();
    assert_eq!(calls(), before);
    assert!(a.questions_unconfirmed_revocations().is_empty());
    assert!(a.questions_revocation_waits_for_test().is_empty());
    for (uuid, _) in &devices {
        let left = a
            .host
            .session
            .with_vault(|vault| vault.removed_relay_number(uuid, &team).expect("read"))
            .expect("open");
        assert_eq!(left, None, "{uuid}");
    }
}

/// A revoke of several devices where one cannot be removed ends with that refusal: the
/// device that was removed still goes to the relay, but the end of its revocation never
/// replaces the refusal with "revoked".
#[test]
fn a_revoke_with_a_refused_removal_never_says_revoked() {
    let folders = folders();
    let relay = fake_relay::FakeRelay::start();
    let (mut a, membership, devices) = questions_with_phone_and_watch(&folders, &relay);
    let team = membership.team_id.clone();
    let this_mac = a
        .host
        .session
        .with_vault(|vault| {
            crate::relay::membership::this_device(vault, &membership)
                .expect("read")
                .expect("this Mac is a trusted device")
        })
        .expect("open");
    let (phone, phone_id) = devices[0].clone();
    revoke_hosted(
        &mut a,
        &team,
        &[
            (phone.clone(), phone_id),
            (this_mac.uuid.clone(), membership.device_id),
        ],
    );
    let refusal = a.status_text.clone();
    assert!(
        refusal.contains("turn “Send questions through the relay” off"),
        "{refusal}"
    );
    // The iPhone was removed: the words say so, never "Nothing changed".
    assert!(
        refusal.starts_with("Some devices were removed, but not all."),
        "{refusal}"
    );
    assert!(!refusal.contains("Nothing changed"), "{refusal}");
    a.questions_settle_for_test();
    assert!(
        !live_on_relay(&relay, &team, phone_id),
        "the removed one is revoked"
    );
    assert!(a.questions_unconfirmed_revocations().is_empty());
    assert_eq!(a.status_text, refusal, "the refusal stays");
    assert!(live_on_relay(&relay, &team, membership.device_id));
    let live = a
        .host
        .session
        .with_vault(|vault| {
            vault
                .trusted_device(&this_mac.uuid)
                .expect("read")
                .is_some()
        })
        .expect("open");
    assert!(live, "this Mac stays");
}

/// This Mac's own relay number is never revoked: not as a live trusted device that has
/// it (a refusal), and not as a removed row that names it (never pending, never sent).
#[test]
fn this_macs_relay_number_is_never_revoked() {
    use crate::vault::TrustedDeviceKind;
    let folders = folders();
    let relay = fake_relay::FakeRelay::start();
    let (mut a, membership, _) = questions_with_phone_and_watch(&folders, &relay);
    let team = membership.team_id.clone();
    let own = membership.device_id;
    let ghost_key = crate::sync::DeviceKey::generate().expect("key");
    a.host
        .session
        .with_vault(|vault| {
            let mac = crate::relay::membership::this_device(vault, &membership)
                .expect("read")
                .expect("this Mac");
            vault
                .clear_trusted_device_relay_id(&mac.uuid, &team)
                .expect("cleared");
            vault
                .register_trusted_device(
                    "ghost-1",
                    "Ghost iPhone",
                    TrustedDeviceKind::Iphone,
                    ghost_key.public_key(),
                    None,
                )
                .expect("row");
            vault
                .set_trusted_device_relay_id("ghost-1", &team, own)
                .expect("number");
        })
        .expect("open");
    let sent = relay.count("DELETE /v1/devices/");
    revoke_hosted(&mut a, &team, &[("ghost-1".to_owned(), own)]);
    assert!(
        a.status_text
            .contains("turn “Send questions through the relay” off"),
        "{}",
        a.status_text
    );
    // Removed anyway (another Mac, a sync): the removed row names this Mac's number.
    let in_vault = a
        .host
        .session
        .with_vault(|vault| {
            assert!(vault.trusted_device("ghost-1").expect("read").is_some());
            assert!(
                vault
                    .remove_trusted_device_and_rotate("ghost-1")
                    .expect("removed")
            );
            vault.pending_relay_revocations(&team).expect("read").len()
        })
        .expect("open");
    assert_eq!(in_vault, 1, "the vault records it");
    assert!(
        a.questions_unconfirmed_revocations().is_empty(),
        "never listed"
    );
    super::open_settings(&mut a, super::SettingsSection::Devices);
    frames(&mut a);
    a.questions_settle_for_test();
    // Try Again of that row: a refusal, never "revoked".
    revoke_hosted(&mut a, &team, &[("ghost-1".to_owned(), own)]);
    assert!(
        a.status_text.contains("cannot revoke it on the relay"),
        "{}",
        a.status_text
    );
    a.questions_settle_for_test();
    assert_ne!(a.status_text, "Synthetic iPhone revoked");
    assert_eq!(relay.count("DELETE /v1/devices/"), sent, "never sent");
    assert!(live_on_relay(&relay, &team, own));
}
