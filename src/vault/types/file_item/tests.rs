//! Tests of the long contents of a file. All values are synthetic.

use tempfile::TempDir;

use super::{
    MAX_ENCODED_BYTES, MAX_FILE_BYTES, MAX_VAULT_FILE_BYTES, check_file_budget, decoded_len,
};
use crate::contracts::CredentialKind;
use crate::native::base64;
use crate::vault::transfer::{
    Refusal, TransferAudiences, TransferError, TransferOutcome, TransferPlan, TransferRequest,
};
use crate::vault::transfer_record::Record;
use crate::vault::types::{
    MAX_FIELD_VALUE_BYTES, MAX_NOTES_BYTES, validate_draft, validate_draft_with,
    validate_ordinary_draft,
};
use crate::vault::{Field, ItemDraft, SecretValue, SyncScope, Vault, VaultErrorKind};

const PASS: &str = "synthetic-file-item-pass";
/// The custom details "File name", "Format", and "Size", as the apps store them.
const NAME: &str = "x_46696c65206e616d65";
const FORMAT: &str = "x_466f726d6174";
const SIZE: &str = "x_53697a65";
const FILE_NAME: &str = "synthetic-lease.pdf";
/// The example of the design: a PDF of 1.8 MB.
const PDF_BYTES: usize = 1_800_000;

fn field(name: &str, value: &str, secret: bool) -> Field {
    Field {
        name: name.to_owned(),
        value: SecretValue::new(value.to_owned()),
        secret,
    }
}

/// The Base64 of `len` bytes that repeat `seed`.
fn contents(seed: u8, len: usize) -> String {
    base64::encode(&vec![seed; len])
}

fn file(contents: &str) -> ItemDraft {
    ItemDraft {
        title: "Lease".to_owned(),
        kind: CredentialKind::Custom,
        notes: String::new(),
        tags: vec!["File".to_owned()],
        fields: vec![
            field("service", "File", false),
            field("file_data", contents, true),
            field(NAME, FILE_NAME, true),
            field(FORMAT, "PDF", false),
            field(SIZE, "1800000 bytes", false),
        ],
    }
}

fn accepted(draft: ItemDraft) -> bool {
    match validate_draft(draft) {
        Ok(_) => true,
        Err(error) => {
            assert_eq!(error.kind(), VaultErrorKind::InvalidInput);
            false
        }
    }
}

#[test]
fn a_file_has_at_most_2_mib() {
    let largest = contents(b'a', MAX_FILE_BYTES);
    assert_eq!(largest.len(), MAX_ENCODED_BYTES);
    assert!(accepted(file(&largest)));
    assert!(accepted(file(&contents(b'a', PDF_BYTES))));
    // One byte more has the same Base64 length without the padding.
    let over = contents(b'a', MAX_FILE_BYTES + 1);
    assert_eq!(over.len(), MAX_ENCODED_BYTES);
    assert!(!accepted(file(&over)));
    assert!(!accepted(file(&contents(b'a', MAX_FILE_BYTES + 2))));
}

#[test]
fn only_a_marked_secret_file_field_can_be_long() {
    let long = contents(b'a', MAX_FIELD_VALUE_BYTES);
    assert!(accepted(file(&long)));
    let refused = |why: &str, change: &dyn Fn(&mut ItemDraft)| {
        let mut draft = file(&long);
        change(&mut draft);
        assert!(!accepted(draft), "{why}");
    };
    refused("no marker", &|draft| {
        draft.fields.remove(0);
    });
    refused("another marker", &|draft| {
        draft.fields[0] = field("service", "file", false);
    });
    refused("a secret marker", &|draft| draft.fields[0].secret = true);
    refused("visible contents", &|draft| draft.fields[1].secret = false);
    refused("another field", &|draft| {
        draft.fields[1].name = "note".to_owned();
    });
    refused("a second long field", &|draft| {
        draft.fields[2] = field(NAME, &long, true);
    });
    refused("the contents twice", &|draft| {
        draft.fields.push(field("file_data", &long, true));
    });
    refused("two markers", &|draft| {
        draft.fields.push(field("service", "Secure note", false));
    });
    refused("another kind", &|draft| {
        draft.kind = CredentialKind::ApiKey;
        draft.fields.push(field("token", "synthetic-token", true));
    });
    // An item with stored passkey fields is no file.
    let kept = [field("passkey_key", "synthetic-key", true)];
    assert!(validate_draft_with(file(&long), &kept, false).is_err());
}

#[test]
fn long_contents_are_canonical_base64() {
    let long = contents(b'a', MAX_FIELD_VALUE_BYTES);
    assert!(long.ends_with("YQ=="));
    let body = &long[..long.len() - 4];
    for (why, text) in [
        ("bits after the last byte", format!("{body}YR==")),
        ("no padding", format!("{body}YQ")),
        ("three padding characters", format!("{body}Y===")),
        ("padding inside", format!("YQ=={body}")),
        ("a line break", format!("{body}YQ\r\n")),
        ("the URL alphabet", format!("{body}Y-__")),
        ("text", "synthetic note ".repeat(8000)),
    ] {
        assert!(!accepted(file(&text)), "{why}");
    }
    // The count agrees with the encoder for each padding.
    for len in 1..=9 {
        assert_eq!(decoded_len(&contents(0xff, len)), Some(len));
    }
}

#[test]
fn the_rest_of_a_file_item_keeps_the_ordinary_limits() {
    let largest = contents(b'a', MAX_FILE_BYTES);
    let ordinary = "v".repeat(MAX_FIELD_VALUE_BYTES);
    let mut draft = file(&largest);
    draft.fields.push(field("extra", &ordinary, true));
    assert!(accepted(draft));

    let mut draft = file(&largest);
    draft
        .fields
        .push(field("extra", &format!("{ordinary}v"), true));
    assert!(!accepted(draft), "a value over 64 KiB");

    // Sixteen values of 64 KiB have 1 MiB before their names.
    let mut draft = file(&largest);
    for index in 0..16 {
        draft
            .fields
            .push(field(&format!("extra_{index}"), &ordinary, true));
    }
    assert!(!accepted(draft), "1 MiB without the contents");

    let mut draft = file(&largest);
    draft.notes = "n".repeat(MAX_NOTES_BYTES + 1);
    assert!(!accepted(draft), "long notes");
}

#[test]
fn an_ordinary_draft_never_has_long_contents() {
    // The marker changes nothing for a value that fits an ordinary field.
    let fits = "synthetic text, not Base64";
    assert!(accepted(file(fits)));
    assert!(validate_ordinary_draft(file(fits)).is_ok());
    let long = contents(b'a', MAX_FIELD_VALUE_BYTES);
    assert_eq!(
        validate_ordinary_draft(file(&long)).unwrap_err().kind(),
        VaultErrorKind::InvalidInput
    );
}

fn unlocked(dir: &TempDir, name: &str) -> Vault {
    let mut vault = Vault::create(&dir.path().join(name), PASS).unwrap();
    vault.unlock(PASS).unwrap();
    vault
}

/// `assert_eq!` would print megabytes on a failure.
fn assert_contents(vault: &Vault, id: u64, expected: &str) {
    assert!(vault.reveal(id, "file_data").unwrap().expose() == expected);
}

#[test]
fn a_file_keeps_its_contents_through_an_edit_and_a_backup() {
    let dir = TempDir::new().unwrap();
    let mut vault = unlocked(&dir, "file.db");
    let pdf = contents(b'a', PDF_BYTES);
    let item = vault.add(file(&pdf)).unwrap();

    // Metadata has the names of the fields, and search has the title and the tags.
    let details = vault.details(item.id).unwrap();
    let secret = |name: &str| details.fields.iter().any(|f| f.name == name && f.secret);
    assert!(secret("file_data") && secret(NAME));
    let debug = format!("{:?} {details:?}", file(&pdf));
    assert!(!debug.contains(&pdf[..32]) && !debug.contains(FILE_NAME));
    assert_eq!(vault.search("lease").unwrap().len(), 1);
    assert!(vault.search(FILE_NAME).unwrap().is_empty());
    assert!(vault.search(&pdf[..32]).unwrap().is_empty());

    // An edit of the title carries the stored contents, as the item forms do.
    let kept = vault.reveal(item.id, "file_data").unwrap();
    let mut draft = file(kept.expose());
    draft.title = "Lease 2026".to_owned();
    let edited = vault.update(item.id, item.revision, draft).unwrap();
    assert_contents(&vault, item.id, &pdf);

    // Without the marker the contents are too long. The stored item does not change.
    let mut unmarked = file(&pdf);
    unmarked.fields.remove(0);
    assert_eq!(
        vault
            .update(item.id, edited.revision, unmarked)
            .unwrap_err()
            .kind(),
        VaultErrorKind::InvalidInput
    );
    assert_eq!(vault.details(item.id).unwrap().summary, edited);
    assert_contents(&vault, item.id, &pdf);

    let backup = dir.path().join("backup.db");
    vault.backup(&backup).unwrap();
    let mut restored = Vault::restore(&backup, &dir.path().join("restored.db"), PASS).unwrap();
    restored.unlock(PASS).unwrap();
    assert_contents(&restored, item.id, &pdf);
}

#[test]
fn a_file_syncs_and_a_conflict_keeps_both_contents() {
    let dir = TempDir::new().unwrap();
    let mut a = unlocked(&dir, "a.db");
    let first = contents(b'a', PDF_BYTES);
    let item = a.add(file(&first)).unwrap();
    let seed = dir.path().join("seed.db");
    a.write_sync_copy(&seed, "Mac A").unwrap();
    let (mut b, _) = Vault::adopt_sync_copy(&seed, &dir.path().join("b.db"), PASS).unwrap();
    b.unlock(PASS).unwrap();
    let on_b = b.search("Lease").unwrap().remove(0);
    assert_contents(&b, on_b.id, &first);

    // Each device replaces the file: one stays on the item, and one is on the copy.
    let (from_a, from_b) = (contents(b'b', PDF_BYTES), contents(b'c', PDF_BYTES));
    a.update(item.id, item.revision, file(&from_a)).unwrap();
    b.update(on_b.id, on_b.revision, file(&from_b)).unwrap();
    let remote = dir.path().join("remote.db");
    b.write_sync_copy(&remote, "Mac B").unwrap();
    let report = a.merge_from(&remote, &SyncScope::vault()).unwrap();
    assert_eq!(report.conflicts.len(), 1);
    let copy = *a.conflict_copies().unwrap().first_key_value().unwrap().0;
    let on_item = a.reveal(item.id, "file_data").unwrap();
    let on_copy = a.reveal(copy, "file_data").unwrap();
    assert!(on_item != on_copy);
    for value in [on_item, on_copy] {
        assert!(value.expose() == from_a || value.expose() == from_b);
    }
}

#[test]
fn a_file_moves_to_another_vault_with_its_contents() {
    let dir = TempDir::new().unwrap();
    let mut source = unlocked(&dir, "source.db");
    let mut destination = unlocked(&dir, "destination.db");
    let largest = contents(b'a', MAX_FILE_BYTES);
    let item = source.add(file(&largest)).unwrap();
    let request = TransferRequest {
        item_id: item.id,
        expected_revision: item.revision,
        folder: None,
    };
    let nobody = TransferAudiences::default();
    let plan = TransferPlan::prepare(&source, &destination, request, &nobody).unwrap();
    let digest = plan.digest();
    let outcome = plan
        .approve(&digest)
        .unwrap()
        .commit(&mut source, &mut destination, &nobody)
        .unwrap();
    let TransferOutcome::Moved(copy) = outcome else {
        panic!("the source is still there");
    };
    assert_contents(&destination, copy.item_id, &largest);
    assert!(source.search("").unwrap().is_empty());
}

/// Canonical Base64 of zero bytes, `encoded` characters long (a multiple of 4).
fn zeros(encoded: usize) -> String {
    assert!(encoded.is_multiple_of(4));
    "A".repeat(encoded)
}

/// Store files with `encoded` bytes of contents in all, below the owner's checks, as a
/// merge can. Returns the IDs.
fn store_files(vault: &mut Vault, mut encoded: usize) -> Vec<i64> {
    let tx = vault.conn_mut().unwrap().transaction().unwrap();
    let mut ids = Vec::new();
    while encoded > 0 {
        let size = encoded.min(MAX_ENCODED_BYTES);
        encoded -= size;
        tx.execute(
            "INSERT INTO item (title, kind, notes, revision) VALUES ('Stored', 'custom', '', 1)",
            [],
        )
        .unwrap();
        let id = tx.last_insert_rowid();
        for (position, name, value, secret) in [
            (0, "service", "File".to_owned(), 0),
            (1, "file_data", zeros(size), 1),
        ] {
            tx.execute(
                "INSERT INTO item_field (item_id, position, name, value, secret)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                (id, position, name, value, secret),
            )
            .unwrap();
        }
        ids.push(id);
    }
    tx.commit().unwrap();
    ids
}

fn budget() -> usize {
    usize::try_from(MAX_VAULT_FILE_BYTES).unwrap()
}

/// Whether the budget takes `draft`. A refusal is always `InvalidInput`.
fn fits(vault: &mut Vault, draft: &ItemDraft, replacing: Option<i64>) -> bool {
    let tx = vault.conn_mut().unwrap().transaction().unwrap();
    match check_file_budget(&tx, draft, replacing) {
        Ok(()) => true,
        Err(error) => {
            assert_eq!(error.kind(), VaultErrorKind::InvalidInput);
            false
        }
    }
}

#[test]
fn the_files_of_a_vault_share_one_budget() {
    let dir = TempDir::new().unwrap();
    let mut vault = unlocked(&dir, "budget.db");
    let last = *store_files(&mut vault, budget() - 8).last().unwrap();
    let last_size = (budget() - 8) % MAX_ENCODED_BYTES;

    // The limit itself fits, and one group of four more does not. Small files count too.
    assert!(fits(&mut vault, &file(&zeros(8)), None));
    assert!(!fits(&mut vault, &file(&zeros(12)), None));

    // The contents that a draft replaces do not count twice.
    assert!(fits(&mut vault, &file(&zeros(last_size + 8)), Some(last)));
    assert!(!fits(&mut vault, &file(&zeros(last_size + 12)), Some(last)));

    // Only a secret `file_data` with the marker is a file.
    let mut note = file(&zeros(12));
    note.fields[0] = field("service", "Secure note", false);
    assert!(fits(&mut vault, &note, None));
    // Such an item adds its contents when it becomes a file.
    let tx = vault.conn_mut().unwrap().transaction().unwrap();
    tx.execute(
        "UPDATE item_field SET value = 'Secure note' WHERE item_id = ?1 AND name = 'service'",
        [last],
    )
    .unwrap();
    assert!(check_file_budget(&tx, &file(&zeros(last_size + 8)), Some(last)).is_ok());
    assert!(check_file_budget(&tx, &file(&zeros(last_size + 12)), Some(last)).is_err());
}

#[test]
fn a_vault_over_the_budget_takes_edits_that_do_not_grow() {
    let dir = TempDir::new().unwrap();
    let mut vault = unlocked(&dir, "over.db");
    let first = store_files(&mut vault, budget() + 2 * MAX_ENCODED_BYTES)[0];
    let same = file(&zeros(MAX_ENCODED_BYTES));
    assert!(fits(&mut vault, &same, Some(first)));
    assert!(fits(&mut vault, &file(&zeros(1000)), Some(first)));
    assert!(!fits(&mut vault, &same, None));
    assert!(!fits(&mut vault, &file(&zeros(4)), None));
}

/// Needs the calls of `check_file_budget` in `Vault::add_in_folder` and `Vault::update`.
#[test]
fn add_and_update_keep_the_budget() {
    let dir = TempDir::new().unwrap();
    let mut vault = unlocked(&dir, "owner.db");
    store_files(&mut vault, budget() - 1000);
    let item = vault.add(file(&zeros(1000))).unwrap();
    let count = vault.search("").unwrap().len();
    let refused = vault.add(file(&zeros(4))).unwrap_err();
    assert_eq!(refused.kind(), VaultErrorKind::InvalidInput);
    assert_eq!(vault.search("").unwrap().len(), count);

    let refused = vault
        .update(item.id, item.revision, file(&zeros(1004)))
        .unwrap_err();
    assert_eq!(refused.kind(), VaultErrorKind::InvalidInput);
    assert_eq!(vault.details(item.id).unwrap().summary, item);
    let mut renamed = file(&zeros(1000));
    renamed.title = "Lease 2026".to_owned();
    let item = vault.update(item.id, item.revision, renamed).unwrap();
    let item = vault
        .update(item.id, item.revision, file(&zeros(500)))
        .unwrap();
    // The room that an edit or a delete frees is free at once.
    let second = vault.add(file(&zeros(500))).unwrap();
    vault.delete(item.id, item.revision).unwrap();
    vault
        .update(second.id, second.revision, file(&zeros(1000)))
        .unwrap();
}

#[test]
fn a_merge_can_go_over_the_budget() {
    let dir = TempDir::new().unwrap();
    let mut a = unlocked(&dir, "a.db");
    let seed = dir.path().join("seed.db");
    a.write_sync_copy(&seed, "Mac A").unwrap();
    let (mut b, _) = Vault::adopt_sync_copy(&seed, &dir.path().join("b.db"), PASS).unwrap();
    b.unlock(PASS).unwrap();
    // Each device is within the budget, and both together are not.
    let half = 5 * MAX_ENCODED_BYTES;
    assert!(half < budget() && 2 * half > budget());
    store_files(&mut a, half);
    store_files(&mut b, half);
    let remote = dir.path().join("remote.db");
    b.write_sync_copy(&remote, "Mac B").unwrap();
    a.merge_from(&remote, &SyncScope::vault()).unwrap();
    assert_eq!(a.search("").unwrap().len(), 10);
    assert!(!fits(&mut a, &file(&zeros(4)), None));
}

/// A source with one file of 1000 characters, and an empty destination.
fn transfer_pair(dir: &TempDir) -> (Vault, Vault, TransferRequest) {
    let mut source = unlocked(dir, "source.db");
    let destination = unlocked(dir, "destination.db");
    let item = source.add(file(&zeros(1000))).unwrap();
    let request = TransferRequest {
        item_id: item.id,
        expected_revision: item.revision,
        folder: None,
    };
    (source, destination, request)
}

fn is_files_full<T>(result: Result<T, TransferError>) -> bool {
    matches!(
        result,
        Err(TransferError::Refused(refusals)) if refusals == [Refusal::FilesFull]
    )
}

#[test]
fn a_transfer_over_the_budget_is_refused_before_the_approval() {
    let dir = TempDir::new().unwrap();
    let (mut source, mut destination, request) = transfer_pair(&dir);
    let nobody = TransferAudiences::default();
    let stored = store_files(&mut destination, budget() - 996);
    let prepare = |source: &Vault, destination: &Vault| {
        TransferPlan::prepare(source, destination, request.clone(), &nobody)
    };
    assert!(is_files_full(prepare(&source, &destination)));
    assert_contents(&source, request.item_id, &zeros(1000));
    assert_eq!(destination.search("").unwrap().len(), stored.len());

    // An item that is no file needs no room.
    let mut note = file("synthetic note");
    note.fields[0] = field("service", "Secure note", false);
    let note = source.add(note).unwrap();
    let other = TransferRequest {
        item_id: note.id,
        expected_revision: note.revision,
        folder: None,
    };
    assert!(TransferPlan::prepare(&source, &destination, other, &nobody).is_ok());

    // The room that the owner makes is free at once.
    let first = u64::try_from(stored[0]).unwrap();
    destination.delete(first, 1).unwrap();
    let plan = prepare(&source, &destination).unwrap();
    let digest = plan.digest();
    let outcome = plan
        .approve(&digest)
        .unwrap()
        .commit(&mut source, &mut destination, &nobody)
        .unwrap();
    assert!(matches!(outcome, TransferOutcome::Moved(_)));
}

#[test]
fn a_destination_that_fills_after_the_approval_refuses_the_commit() {
    let dir = TempDir::new().unwrap();
    let (mut source, mut destination, request) = transfer_pair(&dir);
    let item = request.item_id;
    let nobody = TransferAudiences::default();
    let plan = TransferPlan::prepare(&source, &destination, request, &nobody).unwrap();
    let digest = plan.digest();
    let approved = plan.approve(&digest).unwrap();
    let stored = store_files(&mut destination, budget()).len();
    assert!(is_files_full(approved.commit(
        &mut source,
        &mut destination,
        &nobody
    )));
    // Nothing changed in either vault.
    assert_contents(&source, item, &zeros(1000));
    assert_eq!(destination.search("").unwrap().len(), stored);
}

#[test]
fn a_full_destination_still_finishes_an_earlier_transfer() {
    let dir = TempDir::new().unwrap();
    let (mut source, mut destination, request) = transfer_pair(&dir);
    let nobody = TransferAudiences::default();
    let plan = TransferPlan::prepare(&source, &destination, request.clone(), &nobody).unwrap();
    let digest = plan.digest();
    // Stop after the copy is durable, before the source is deleted.
    let outcome = plan
        .approve(&digest)
        .unwrap()
        .commit_with(&mut source, &mut destination, &nobody, |to, _from| {
            to.commit().unwrap();
            false
        })
        .unwrap();
    let TransferOutcome::SourceRemains(copy) = outcome else {
        panic!("the source must remain");
    };
    store_files(&mut destination, budget());

    let plan = TransferPlan::prepare(&source, &destination, request, &nobody).unwrap();
    assert!(plan.preview().finishes_earlier);
    let digest = plan.digest();
    let outcome = plan
        .approve(&digest)
        .unwrap()
        .commit(&mut source, &mut destination, &nobody)
        .unwrap();
    assert_eq!(outcome, TransferOutcome::Moved(copy.clone()));
    assert_contents(&destination, copy.item_id, &zeros(1000));
    assert!(source.search("").unwrap().is_empty());
}

#[test]
fn the_write_of_a_transfer_keeps_the_budget_as_a_backstop() {
    let dir = TempDir::new().unwrap();
    let (source, mut destination, request) = transfer_pair(&dir);
    let stored = store_files(&mut destination, budget()).len();
    let item = i64::try_from(request.item_id).unwrap();
    let record = Record::load(source.conn_ref().unwrap(), item).unwrap();
    let tx = destination.conn_mut().unwrap().transaction().unwrap();
    let refused = record.write(&tx, &"a".repeat(32), None).unwrap_err();
    assert_eq!(refused.kind(), VaultErrorKind::InvalidInput);
    tx.commit().unwrap();
    assert_eq!(destination.search("").unwrap().len(), stored);
}

#[test]
fn a_storage_error_is_not_a_full_destination() {
    let dir = TempDir::new().unwrap();
    let (source, destination, request) = transfer_pair(&dir);
    destination
        .conn_ref()
        .unwrap()
        .execute_batch("ALTER TABLE item_field RENAME TO item_field_away")
        .unwrap();
    let nobody = TransferAudiences::default();
    let result = TransferPlan::prepare(&source, &destination, request, &nobody);
    assert!(matches!(
        result,
        Err(TransferError::Vault(error)) if error.kind() == VaultErrorKind::Storage
    ));
}
