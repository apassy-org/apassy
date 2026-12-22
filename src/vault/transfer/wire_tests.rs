//! The wire values against the fixture that the Swift models read too. All synthetic.

use serde_json::{Value, json};
use tempfile::TempDir;
use zeroize::Zeroizing;

use super::super::*;
use super::{failure, outcome, preview};
use crate::vault::{Field, ItemDraft, SecretValue};

fn fixture() -> Value {
    serde_json::from_str(include_str!(
        "../../../tests/fixtures/vault-transfer/wire.json"
    ))
    .unwrap()
}

fn party(kind: PartyKind, id: &str, name: &str, access: PartyAccess) -> Party {
    Party {
        kind,
        id: id.to_owned(),
        name: name.to_owned(),
        access,
    }
}

fn plan(preview: TransferPreview) -> TransferPlan {
    TransferPlan {
        request: TransferRequest {
            item_id: 7,
            expected_revision: preview.revision,
            folder: preview.folder.clone(),
        },
        preview,
        digest: [0xab; 32],
        nonce: Zeroizing::new([1; 32]),
        epochs: ([2; 32], [3; 32]),
    }
}

fn full() -> TransferPreview {
    use {PartyAccess as Access, PartyKind as Kind};
    TransferPreview {
        title: "Mail".to_owned(),
        kind: CredentialKind::Login,
        revision: 3,
        fields: vec![
            FieldSummary {
                name: "username".to_owned(),
                secret: false,
            },
            FieldSummary {
                name: "password".to_owned(),
                secret: true,
            },
        ],
        has_passkey: true,
        archived: false,
        always_ask: true,
        folder: Some("f0f0".to_owned()),
        folder_path: vec!["Work".to_owned(), "Servers".to_owned()],
        access: AccessChange {
            gains: vec![
                party(Kind::Person, "acc-1", "Alice Example", Access::ReadsVault),
                party(Kind::Person, "acc-2", "Bob Example", Access::MayJoin),
                party(Kind::Agent, "4", "Builder", Access::BouncerDecides),
                party(Kind::Agent, "5", "Reviewer", Access::AlwaysAsk),
            ],
            keeps: vec![party(Kind::Device, "dev-1", "", Access::ReadsVault)],
            loses: vec![
                party(
                    Kind::ApprovalDevice,
                    "dev-2",
                    "Phone",
                    Access::AnswersRequests,
                ),
                party(Kind::Agent, "4", "Deployer", Access::Archived),
            ],
        },
        notices: vec![
            Notice::SameTitle(2),
            Notice::FolderLink {
                name: "Handover".to_owned(),
                expires_at: 1_800_000_000,
            },
            Notice::SharesEnd(vec!["Family".to_owned()]),
            Notice::PreviousValueLost {
                field: "password".to_owned(),
            },
        ],
        finishes_earlier: false,
    }
}

fn finishing() -> TransferPreview {
    TransferPreview {
        title: "Key".to_owned(),
        kind: CredentialKind::ApiKey,
        revision: 1,
        fields: Vec::new(),
        has_passkey: false,
        archived: true,
        always_ask: false,
        folder: None,
        folder_path: Vec::new(),
        access: AccessChange::default(),
        notices: Vec::new(),
        finishes_earlier: true,
    }
}

#[test]
fn previews_match_the_fixture() {
    let wire = [full(), finishing()].map(|value| preview(&plan(value)));
    assert_eq!(json!(wire), fixture()["previews"]);
}

#[test]
fn outcomes_match_the_fixture() {
    let copy = Transferred {
        item_id: 12,
        uuid: "0123456789abcdef0123456789abcdef".to_owned(),
    };
    let wire = [
        outcome(&TransferOutcome::Moved(copy.clone())),
        outcome(&TransferOutcome::SourceRemains(copy)),
    ];
    assert_eq!(json!(wire), fixture()["outcomes"]);
}

#[test]
fn failures_match_the_fixture() {
    let refusals = vec![
        Refusal::UnsupportedRecord,
        Refusal::UnreadablePasskey,
        Refusal::Mirror,
        Refusal::MemberKey,
        Refusal::HasMemberKeys,
        Refusal::NeedsReview,
        Refusal::ConflictCopy,
        Refusal::HasConflictCopies,
        Refusal::PublicLinks(vec!["Handover".to_owned()]),
        Refusal::VariableTaken("MAIL_PASSWORD".to_owned()),
        Refusal::PasskeyTaken {
            title: "Old mail".to_owned(),
        },
        Refusal::CopyDiffers,
        Refusal::FilesFull,
    ];
    let wire = [
        TransferError::Locked(Side::Source),
        TransferError::Locked(Side::Destination),
        TransferError::SameVault,
        TransferError::FolderGone,
        TransferError::Audience(Side::Destination),
        TransferError::Refused(refusals),
        TransferError::Changed,
        TransferError::Unconfirmed,
        TransferError::Vault(err(VaultErrorKind::Busy)),
    ]
    .map(|error| failure(&error));
    assert_eq!(json!(wire), fixture()["failures"]);
}

#[test]
fn a_real_preview_has_the_digest_of_the_plan_and_no_secret() {
    const PASS: &str = "synthetic-wire-pass";
    const SECRET: &str = "synthetic-wire-secret-0001";
    const PLAIN: &str = "synthetic-wire-username";
    const NOTES: &str = "synthetic wire notes";
    let dir = TempDir::new().unwrap();
    let [mut source, destination] = ["source.db", "destination.db"].map(|name| {
        let mut vault = Vault::create(&dir.path().join(name), PASS).unwrap();
        vault.unlock(PASS).unwrap();
        vault
    });
    let field = |name: &str, value: &str, secret| Field {
        name: name.to_owned(),
        value: SecretValue::new(value.to_owned()),
        secret,
    };
    let item_id = source
        .add(ItemDraft {
            title: "Mail".to_owned(),
            kind: CredentialKind::Login,
            notes: NOTES.to_owned(),
            tags: Vec::new(),
            fields: vec![
                field("username", PLAIN, false),
                field("password", SECRET, true),
            ],
        })
        .unwrap()
        .id;
    let plan = TransferPlan::prepare(
        &source,
        &destination,
        TransferRequest {
            item_id,
            expected_revision: source.details(item_id).unwrap().summary.revision,
            folder: None,
        },
        &TransferAudiences::default(),
    )
    .unwrap();

    let wire = preview(&plan);
    assert_eq!(wire["digest"], plan.digest());
    assert_eq!(wire["item_id"], item_id);
    let text = wire.to_string();
    for private in [SECRET, PLAIN, NOTES] {
        assert!(!text.contains(private));
    }
}
