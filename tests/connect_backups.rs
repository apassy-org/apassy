#![cfg(feature = "vault")]

//! The restore of a backup version of Apassy Connect on this Mac (connect-account-v1
//! section 17), against the in-process fake Connect. Synthetic values only.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use apassy::broker::SharedVault;
use apassy::broker::approvals::{OwnerCheck, OwnerGate};
use apassy::connect::{
    BackupError, BackupVersion, ConnectAccount, ConnectClient, ConnectError, DownloadedBackup,
    MemoryKeyStore, RecoveryCode, account_file, clear_backup_work,
};
use apassy::contracts::CredentialKind;
use apassy::sync::{
    Cancel, DeviceKey, HeadFields, NO_PREVIOUS, SignedHead, encode_b64u, sha256_hex,
};
use apassy::vault::{Field, ItemDraft, SecretValue, Vault};
use tempfile::TempDir;

use crate::common::fake_connect::FakeConnect;
use crate::common::fake_connect::backups::FakeBackup;

const OLD_PASS: &str = "synthetic-old-vault-pass";
const NEW_PASS: &str = "synthetic-new-vault-pass";
const SECRET: &str = "SYNTH-backup-token-0001";
const TEAM: &str = "t_7k2m5q4x3c";
const FIRST: &str = "bak_aaaaaaaaaa";
const SECOND: &str = "bak_bbbbbbbbbb";

fn draft(title: &str) -> ItemDraft {
    ItemDraft {
        title: title.into(),
        kind: CredentialKind::ApiKey,
        notes: String::new(),
        tags: Vec::new(),
        fields: vec![Field {
            name: "token".into(),
            value: SecretValue::new(SECRET.into()),
            secret: true,
        }],
    }
}

/// An account whose vault has two versions: [`FIRST`] under [`OLD_PASS`] with one
/// credential, then [`SECOND`] under [`NEW_PASS`] with two.
struct Fixture {
    dir: TempDir,
    connect: FakeConnect,
    account: ConnectAccount,
    recovery: RecoveryCode,
    vault: Vault,
    vault_id: String,
    key: DeviceKey,
}

/// The current content of `vault` as version `version`, signed by `key`.
fn backup_of(vault: &mut Vault, dir: &Path, key: &DeviceKey, id: &str, version: u64) -> FakeBackup {
    let path = dir.join(format!("push-{version}.db"));
    vault.write_sync_copy(&path, "Old Mac").expect("push copy");
    let bytes = std::fs::read(&path).expect("bytes");
    std::fs::remove_file(&path).expect("remove");
    let fields = HeadFields {
        vault_id: vault.sync_identity().expect("identity").vault_id,
        version,
        snapshot_sha256: sha256_hex(&bytes),
        size: bytes.len() as u64,
        previous: NO_PREVIOUS.to_owned(),
        team_id: TEAM.to_owned(),
        device_id: 1,
        time: 1_790_000_000 + version,
    };
    let head = SignedHead::sign(fields.clone(), key).expect("sign");
    FakeBackup {
        backup_id: id.to_owned(),
        vault_id: fields.vault_id,
        name: "Personal".to_owned(),
        team_id: TEAM.to_owned(),
        version,
        size: fields.size,
        snapshot_sha256: fields.snapshot_sha256,
        pushed_at: 1_790_000_100 + version,
        head: head.head_b64u(),
        signature: head.signature_b64u(),
        signer_key: key.public_key_b64u(),
        signer_device: Some("dev_m2k7q3x4ab".to_owned()),
        signer_account: None,
        bytes,
        served_head: None,
    }
}

fn client(connect: &FakeConnect) -> ConnectClient {
    ConnectClient::new(&connect.url).expect("client")
}

fn fixture() -> Fixture {
    let dir = TempDir::new().expect("dir");
    let connect = FakeConnect::start();
    let store = MemoryKeyStore::new();
    let path = account_file(&dir.path().join("old-mac"));
    let (mut account, recovery) =
        ConnectAccount::create(client(&connect), &store, &path, "Synthetic", "Old Mac")
            .expect("create");
    account.recovery_code_seen().expect("I Saved It");
    let account_id = account.state().account_id.clone();
    let mut vault = Vault::create(&dir.path().join("vault.db"), OLD_PASS).expect("vault");
    vault.unlock(OLD_PASS).expect("unlock");
    vault.add(draft("First")).expect("add");
    vault.ensure_question_key().expect("question key");
    let vault_id = vault.sync_identity().expect("identity").vault_id;
    let key = DeviceKey::generate().expect("key");
    let first = backup_of(&mut vault, dir.path(), &key, FIRST, 1);
    connect.add_backup(&account_id, first);
    vault
        .change_passphrase(OLD_PASS, NEW_PASS)
        .expect("new passphrase");
    vault.add(draft("Second")).expect("add");
    let second = backup_of(&mut vault, dir.path(), &key, SECOND, 2);
    connect.add_backup(&account_id, second);
    Fixture {
        dir,
        connect,
        account,
        recovery,
        vault,
        vault_id,
        key,
    }
}

impl Fixture {
    /// The data directory of the Mac that restores.
    fn data(&self) -> PathBuf {
        self.dir.path().join("data")
    }

    fn download(&mut self, id: &str) -> Result<DownloadedBackup, BackupError> {
        let data = self.data();
        self.account
            .start_backup_download(&self.vault_id, id)?
            .run(&data, &Cancel::default())
    }

    /// A free path for the restored vault.
    fn destination(&self, name: &str) -> PathBuf {
        let vaults = self.data().join("vaults");
        std::fs::create_dir_all(&vaults).expect("vaults");
        vaults.join(name)
    }

    /// The work folders that are on the disk now.
    fn work(&self) -> usize {
        std::fs::read_dir(self.data().join("connect").join("restore"))
            .map_or(0, |entries| entries.count())
    }
}

#[test]
fn the_lists_show_checked_versions_and_no_team() {
    let mut f = fixture();
    let vaults = f.account.backup_vaults().expect("vaults");
    assert_eq!(vaults.len(), 1);
    assert_eq!(vaults[0].vault_id, f.vault_id);
    assert_eq!((vaults[0].versions, &vaults[0].store), (2, &None));
    let history = f.account.backup_versions(&f.vault_id).expect("versions");
    assert_eq!(history.refused, 0);
    let ids: Vec<&str> = history
        .versions
        .iter()
        .map(|version: &BackupVersion| version.backup_id.as_str())
        .collect();
    assert_eq!(ids, [SECOND, FIRST], "newest first");
    let newest = &history.versions[0];
    assert_eq!(
        (newest.signed_at, newest.pushed_at),
        (1_790_000_002, 1_790_000_102)
    );
    assert_eq!(newest.claimed_signer.public_key, f.key.public_key_b64u());
    let json = serde_json::to_string(&history).expect("json");
    assert!(
        json.contains("claimed_signer") && !json.contains(TEAM),
        "{json}"
    );
}

#[test]
fn an_older_version_opens_with_its_own_passphrase_as_a_new_vault() {
    let mut f = fixture();
    let downloaded = f.download(FIRST).expect("download");
    // The passphrase of today does not open the version from before the change. Another
    // try needs no second download.
    for wrong in [NEW_PASS, ""] {
        assert_eq!(
            downloaded.open(wrong).unwrap_err(),
            BackupError::WrongPassphrase
        );
    }
    let staged = downloaded.open(OLD_PASS).expect("open");
    assert_eq!(f.connect.count("GET /v1/account/backups/"), 2);
    let destination = f.destination("restored.db");
    let mut restored = staged.install(&destination).expect("install");
    assert_eq!(restored.source_vault_id, f.vault_id);
    assert_ne!(restored.vault_id, f.vault_id);
    assert!(restored.vault.is_locked());
    restored.vault.unlock(OLD_PASS).expect("unlock");
    assert_eq!(
        restored.vault.sync_identity().expect("identity").vault_id,
        restored.vault_id
    );
    assert_ne!(
        restored.vault.sync_device_id().expect("device"),
        f.vault.sync_device_id().expect("device")
    );
    let items = restored.vault.search("").expect("items");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].title, "First");
    assert_eq!(
        restored
            .vault
            .reveal(items[0].id, "token")
            .expect("value")
            .expose(),
        SECRET
    );
    // No trust and no sync came with it.
    assert!(restored.vault.question_key().expect("key").is_none());
    assert!(
        restored
            .vault
            .trusted_devices()
            .expect("devices")
            .is_empty()
    );
    assert!(restored.vault.relay_memberships().expect("rows").is_empty());
    assert_eq!(f.connect.count("POST /v1/account/vaults"), 0);
    // The vault that was there is as it was.
    assert_eq!(f.vault.search("").expect("items").len(), 2);
    assert_eq!(
        f.vault.sync_identity().expect("identity").vault_id,
        f.vault_id
    );
    drop(downloaded);
    assert_eq!(f.work(), 0, "no copy stays in the work folder");
}

#[test]
fn a_device_that_recovered_the_account_restores_a_vault() {
    let mut f = fixture();
    let account_id = f.account.state().account_id.clone();
    f.connect.revoke(&f.account.state().device_id);
    // The owner check of the new Mac, in a vault of its own.
    let mut own = Vault::create(&f.dir.path().join("own.db"), NEW_PASS).expect("vault");
    own.unlock(NEW_PASS).expect("unlock");
    let epoch = own.epoch();
    let shared: SharedVault = Arc::new(Mutex::new(Some(own)));
    let proof = OwnerGate::new(shared, None)
        .authorize(
            ConnectAccount::recover_action(&account_id),
            OwnerCheck::passphrase(NEW_PASS),
        )
        .expect("owner check");
    let (recovered, _, _) = ConnectAccount::recover(
        client(&f.connect),
        &MemoryKeyStore::new(),
        &account_file(&f.data()),
        &account_id,
        &f.recovery.words(),
        "New Mac",
        proof,
        &epoch,
    )
    .expect("recover");
    f.account = recovered;
    // The lost device is in no list any more, and the version still opens.
    let staged = f
        .download(SECOND)
        .expect("download")
        .open(NEW_PASS)
        .expect("open");
    let mut restored = staged.install(&f.destination("back.db")).expect("install");
    restored.vault.unlock(NEW_PASS).expect("unlock");
    assert_eq!(restored.vault.search("").expect("items").len(), 2);
    assert!(
        f.connect.stores(&account_id).is_empty(),
        "no store by itself"
    );
}

#[test]
fn an_older_server_is_told_apart_from_a_version_that_is_gone() {
    let mut f = fixture();
    let other = "0f3c2a10-5b7e-4d9a-8c21-6f0e4b1d9a77";
    assert_eq!(
        f.account.backup_versions(other).unwrap_err(),
        BackupError::Gone
    );
    assert_eq!(f.download("bak_cccccccccc").unwrap_err(), BackupError::Gone);
    assert_eq!(
        f.account.backup_versions("../vaults").unwrap_err(),
        BackupError::Connect(ConnectError::Invalid)
    );
    f.connect.without_backups();
    assert_eq!(
        f.account.backup_vaults().unwrap_err(),
        BackupError::NotSupported
    );
}

#[test]
fn a_version_whose_fields_do_not_fit_its_head_is_left_out() {
    type Change = fn(&mut FakeBackup);
    let changes: [(&str, Change); 7] = [
        ("size", |b| b.size += 1),
        ("version", |b| b.version += 1),
        ("team", |b| b.team_id = "t_aaaaaaaaaa".into()),
        ("hash", |b| b.snapshot_sha256 = "0".repeat(64)),
        ("signature", |b| {
            b.signature = encode_b64u(&[0x30, 0x06, 2, 1, 1, 2, 1, 1]);
        }),
        ("key", |b| {
            b.signer_key = DeviceKey::generate().expect("key").public_key_b64u();
        }),
        ("head", |b| b.head = encode_b64u(b"no head")),
    ];
    for (name, change) in changes {
        let mut f = fixture();
        f.connect.change_backup(SECOND, change);
        let history = f.account.backup_versions(&f.vault_id).expect("versions");
        assert_eq!((history.versions.len(), history.refused), (1, 1), "{name}");
        assert_eq!(history.versions[0].backup_id, FIRST, "{name}");
        assert_eq!(
            f.download(SECOND).unwrap_err(),
            BackupError::Damaged,
            "{name}"
        );
        assert_eq!(f.work(), 0, "{name}");
    }
}

/// A validly signed head of another vault under the id of this one.
#[test]
fn a_head_of_another_vault_is_refused() {
    let mut f = fixture();
    let mut other = Vault::create(&f.dir.path().join("other.db"), OLD_PASS).expect("vault");
    other.unlock(OLD_PASS).expect("unlock");
    let mut lie = backup_of(&mut other, f.dir.path(), &f.key, "bak_dddddddddd", 3);
    lie.vault_id = f.vault_id.clone();
    let account_id = f.account.state().account_id.clone();
    f.connect.add_backup(&account_id, lie);
    let history = f.account.backup_versions(&f.vault_id).expect("versions");
    assert_eq!((history.versions.len(), history.refused), (2, 1));
    assert_eq!(
        f.download("bak_dddddddddd").unwrap_err(),
        BackupError::Damaged
    );
}

/// A lying Connect can sign a head for bytes of another vault with a key of its own: the
/// vault ID inside the copy tells.
#[test]
fn a_copy_that_holds_another_vault_than_its_head_is_refused() {
    let mut f = fixture();
    let mut other = Vault::create(&f.dir.path().join("other.db"), OLD_PASS).expect("vault");
    other.unlock(OLD_PASS).expect("unlock");
    let mut lie = backup_of(&mut other, f.dir.path(), &f.key, "bak_dddddddddd", 3);
    let fields = HeadFields {
        vault_id: f.vault_id.clone(),
        version: 3,
        snapshot_sha256: lie.snapshot_sha256.clone(),
        size: lie.size,
        previous: NO_PREVIOUS.to_owned(),
        team_id: TEAM.to_owned(),
        device_id: 1,
        time: 1,
    };
    let head = SignedHead::sign(fields, &f.key).expect("sign");
    lie.vault_id = f.vault_id.clone();
    lie.head = head.head_b64u();
    lie.signature = head.signature_b64u();
    let account_id = f.account.state().account_id.clone();
    f.connect.add_backup(&account_id, lie);
    let downloaded = f.download("bak_dddddddddd").expect("download");
    assert_eq!(downloaded.open(OLD_PASS).unwrap_err(), BackupError::Damaged);
}

#[test]
fn bytes_that_do_not_fit_the_head_are_refused_and_leave_no_file() {
    type Change = fn(&mut FakeBackup);
    let changes: [(&str, Change); 4] = [
        ("flipped", |b| b.bytes[5000] ^= 1),
        ("short", |b| {
            b.bytes.pop();
        }),
        ("long", |b| b.bytes.push(0)),
        ("another head", |b| {
            b.served_head = Some(encode_b64u(b"another"));
        }),
    ];
    let mut f = fixture();
    let account_id = f.account.state().account_id.clone();
    for (index, (name, change)) in changes.into_iter().enumerate() {
        let id = format!("bak_eeeeeeeee{}", index + 2);
        let mut backup = backup_of(&mut f.vault, f.dir.path(), &f.key, &id, 3);
        change(&mut backup);
        f.connect.add_backup(&account_id, backup);
        assert_eq!(f.download(&id).unwrap_err(), BackupError::Damaged, "{name}");
        assert_eq!(f.work(), 0, "{name}");
    }
}

#[test]
fn refusals_of_connect_keep_their_meaning() {
    let mut f = fixture();
    let download = format!("GET /v1/account/backups/{}/{SECOND}", f.vault_id);
    for (status, code, expected) in [
        (500, "relay_error", BackupError::Unreadable),
        (503, "busy", BackupError::Busy),
        (403, "plan_required", BackupError::PlanRequired),
        (404, "not_found", BackupError::Gone),
    ] {
        f.connect.answer_route_error(&download, status, code);
        assert_eq!(f.download(SECOND).unwrap_err(), expected, "{code}");
        assert_eq!(f.work(), 0, "{code}");
        f.connect.clear_route_errors();
    }
    f.connect
        .answer_route_error("GET /v1/account/backups", 403, "plan_required");
    assert_eq!(
        f.account.backup_vaults().unwrap_err(),
        BackupError::PlanRequired
    );
}

#[test]
fn a_cancelled_download_leaves_nothing() {
    let mut f = fixture();
    let download = f
        .account
        .start_backup_download(&f.vault_id, SECOND)
        .expect("start");
    let cancel = Cancel::default();
    cancel.close();
    assert_eq!(
        download.run(&f.data(), &cancel).unwrap_err(),
        BackupError::Cancelled
    );
    assert_eq!(f.work(), 0);
}

#[test]
fn a_restore_never_replaces_a_file_and_can_be_taken_back() {
    let mut f = fixture();
    let downloaded = f.download(SECOND).expect("download");
    let taken = f.destination("taken.db");
    std::fs::write(&taken, b"mine").expect("write");
    assert_eq!(
        downloaded
            .open(NEW_PASS)
            .expect("open")
            .install(&taken)
            .unwrap_err(),
        BackupError::AlreadyExists
    );
    assert_eq!(std::fs::read(&taken).expect("read"), b"mine");
    // The vault list could not take the vault: it goes again.
    let free = f.destination("free.db");
    let restored = downloaded
        .open(NEW_PASS)
        .expect("open")
        .install(&free)
        .expect("install");
    assert!(free.exists());
    restored.discard().expect("discard");
    assert!(!free.exists());
    // A start of the app does not take the folder of a restore that runs.
    clear_backup_work(&f.data());
    downloaded.open(NEW_PASS).expect("still there");
    drop(downloaded);
    assert_eq!(f.work(), 0);
}
