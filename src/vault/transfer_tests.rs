//! Tests of the cross-vault transfer ([`super::transfer`]). All values are synthetic.

use tempfile::TempDir;

use super::exceptions::ExceptionKind;
use super::passkey::{ES256, PasskeyCreate, PasskeyTarget};
use super::transfer::*;
use super::transfer_record::{COPIED_TABLES, FOLDER_TABLE, LEFT_TABLES, REFUSED_TABLES};
use super::{
    Declaration, EnvDelivery, Environment, Field, ItemDraft, ItemEventKind, ItemHome, LinkRoot,
    MAX_ITEM_EVENTS, NewPublicLink, Reversibility, RiskLevel, Scope, SecretValue, Vault,
    VaultErrorKind, require_pragma_i64,
};
use crate::contracts::CredentialKind;

const PASS: &str = "synthetic-transfer-pass";
const PASSWORD: &str = "synthetic-password-value-0001";
const RECOVERY: &str = "synthetic-recovery-value-0002";
const NOTES: &str = "synthetic private notes";
const TEAM: &str = "t_7k2m5q4x3c";

struct World {
    source: Vault,
    destination: Vault,
    item: u64,
    _dir: TempDir,
}

fn field(name: &str, value: &str, secret: bool) -> Field {
    Field {
        name: name.to_owned(),
        value: SecretValue::new(value.to_owned()),
        secret,
    }
}

fn draft(title: &str) -> ItemDraft {
    ItemDraft {
        title: title.to_owned(),
        kind: CredentialKind::Login,
        notes: NOTES.to_owned(),
        tags: vec!["one".to_owned(), "two".to_owned()],
        fields: vec![
            field("username", "alice", false),
            field("password", PASSWORD, true),
            field("recovery", RECOVERY, true),
        ],
    }
}

fn unlocked(dir: &TempDir, name: &str) -> Vault {
    let mut vault = Vault::create(&dir.path().join(name), PASS).unwrap();
    vault.unlock(PASS).unwrap();
    vault
}

/// A connected agent that sees all credentials. Registration alone gives no access.
fn seeing_agent(vault: &mut Vault, name: &str) -> u64 {
    let (agent, _) = vault.register_agent(name).unwrap();
    vault.set_agent_sees_all(agent.id, true).unwrap();
    agent.id
}

/// Two vaults, and one login in the source.
fn world() -> World {
    let dir = TempDir::new().unwrap();
    let mut source = unlocked(&dir, "source.db");
    let destination = unlocked(&dir, "destination.db");
    let item = source.add(draft("Mail")).unwrap().id;
    World {
        source,
        destination,
        item,
        _dir: dir,
    }
}

impl World {
    fn request(&self, folder: Option<&str>) -> TransferRequest {
        TransferRequest {
            item_id: self.item,
            expected_revision: self.source.details(self.item).unwrap().summary.revision,
            folder: folder.map(str::to_owned),
        }
    }

    fn prepare(&self, folder: Option<&str>) -> TransferResult<TransferPlan> {
        TransferPlan::prepare(
            &self.source,
            &self.destination,
            self.request(folder),
            &TransferAudiences::default(),
        )
    }

    fn approved(&self, folder: Option<&str>) -> ApprovedTransfer {
        let plan = self.prepare(folder).unwrap();
        let digest = plan.digest();
        plan.approve(&digest).unwrap()
    }

    fn commit(&mut self, transfer: &ApprovedTransfer) -> TransferResult<TransferOutcome> {
        transfer.commit(
            &mut self.source,
            &mut self.destination,
            &TransferAudiences::default(),
        )
    }

    fn refusals(&self) -> Vec<Refusal> {
        match self.prepare(None) {
            Err(TransferError::Refused(refusals)) => refusals,
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    /// The credential is only in the source, and the destination is empty.
    fn assert_untouched(&self) {
        assert_eq!(
            self.source.reveal(self.item, "password").unwrap().expose(),
            PASSWORD
        );
        assert!(self.destination.search("").unwrap().is_empty());
    }
}

fn moved(outcome: TransferOutcome) -> u64 {
    match outcome {
        TransferOutcome::Moved(copy) => copy.item_id,
        TransferOutcome::SourceRemains(_) => panic!("the source is still there"),
    }
}

fn rows(vault: &Vault, table: &str, item: u64) -> i64 {
    vault
        .conn_ref()
        .unwrap()
        .query_row(
            &format!("SELECT count(*) FROM {table} WHERE item_id = ?1"),
            [i64::try_from(item).unwrap()],
            |row| row.get(0),
        )
        .unwrap()
}

#[test]
fn the_whole_record_moves_and_nothing_about_agents() {
    let mut world = world();
    let item = world.item;
    let old_folder = world.source.create_folder(None, "Old place").unwrap().uuid;
    world
        .source
        .set_item_folder(item, Some(&old_folder))
        .unwrap();
    world.source.set_always_ask(item, true).unwrap();
    let delivery = EnvDelivery::Placeholder(vec!["mail.example.test".to_owned()]);
    world
        .source
        .set_env_binding_with(item, "MAIL_PASSWORD", "password", &delivery)
        .unwrap();
    let declaration = Declaration {
        project: "synthetic".to_owned(),
        environment: Environment::Production,
        risk: RiskLevel::High,
        scope: Scope::ReadWrite,
        reversibility: Reversibility::Irreversible,
    };
    world.source.set_declaration(item, &declaration).unwrap();
    let (agent, _) = world.source.register_agent("Source Agent").unwrap();
    world
        .source
        .add_agent_exception(agent.id, item, ExceptionKind::AlwaysAsk)
        .unwrap();
    let added = world.source.item_times().unwrap()[&item].added;

    let top = world.destination.create_folder(None, "Team").unwrap().uuid;
    let folder = world
        .destination
        .create_folder(Some(&top), "Mail")
        .unwrap()
        .uuid;
    let transfer = world.approved(Some(&folder));
    let preview = transfer.preview().clone();
    assert_eq!(preview.folder_path, ["Team", "Mail"]);
    assert!(preview.always_ask && !preview.finishes_earlier);
    assert_eq!(preview.fields.len(), 3);
    let copy = moved(world.commit(&transfer).unwrap());

    let vault = &world.destination;
    let details = vault.details(copy).unwrap();
    assert_eq!(details.summary.title, "Mail");
    assert_eq!(details.notes, NOTES);
    assert_eq!(details.tags, ["one", "two"]);
    assert_eq!(vault.reveal(copy, "username").unwrap().expose(), "alice");
    assert_eq!(vault.reveal(copy, "password").unwrap().expose(), PASSWORD);
    assert_eq!(vault.reveal(copy, "recovery").unwrap().expose(), RECOVERY);
    assert!(vault.always_ask(copy).unwrap());
    let binding = vault.env_binding(copy).unwrap().unwrap();
    assert_eq!(binding.env_name, "MAIL_PASSWORD");
    assert_eq!(binding.delivery, delivery);
    assert_eq!(vault.declaration(copy).unwrap(), Some(declaration));
    assert_eq!(vault.item_folders(copy).unwrap(), [folder]);
    assert_eq!(vault.item_times().unwrap()[&copy].added, added);
    let events = vault.item_events(copy, MAX_ITEM_EVENTS).unwrap();
    assert_eq!(events[0].kind, ItemEventKind::Moved);
    assert_eq!(events[0].detail, "Team / Mail");
    assert!(
        events
            .iter()
            .all(|event| !event.detail.contains("Old place"))
    );
    for table in LEFT_TABLES {
        assert_eq!(rows(vault, table, copy), 0, "{table}");
    }

    assert_eq!(
        world.source.details(item).unwrap_err().kind(),
        VaultErrorKind::NotFound
    );
    for table in COPIED_TABLES
        .iter()
        .chain(&[FOLDER_TABLE, "agent_exception"])
    {
        assert_eq!(rows(&world.source, table, item), 0, "{table}");
    }
}

#[test]
fn a_transfer_without_a_folder_ends_at_the_top_level() {
    let mut world = world();
    let transfer = world.approved(None);
    let copy = moved(world.commit(&transfer).unwrap());
    assert!(world.destination.item_folders(copy).unwrap().is_empty());
}

#[test]
fn an_archived_credential_stays_archived() {
    let mut world = world();
    world.source.set_archived(world.item, true).unwrap();
    seeing_agent(&mut world.destination, "Reader");
    let transfer = world.approved(None);
    assert_eq!(
        transfer.preview().access.gains[0].access,
        PartyAccess::Archived
    );
    let copy = moved(world.commit(&transfer).unwrap());
    assert!(world.destination.is_archived(copy).unwrap());
}

#[test]
fn a_passkey_moves_and_a_second_one_is_refused() {
    let mut world = world();
    world
        .source
        .create_passkey(PasskeyCreate {
            rp_id: "example.com",
            user_handle: b"user-1",
            user_name: "alice",
            user_display_name: "Alice",
            client_data_hash: &[7; 32],
            algorithms: &[ES256],
            exclude: &[],
            target: PasskeyTarget::Attach {
                item_id: world.item,
                revision: 1,
            },
        })
        .unwrap();
    let transfer = world.approved(None);
    assert!(transfer.preview().has_passkey);
    let names = |fields: &[super::FieldSummary]| {
        fields
            .iter()
            .any(|field| field.name.starts_with("passkey_"))
    };
    assert!(!names(&transfer.preview().fields));
    let count = |vault: &Vault, item: u64| {
        super::passkey::stored_fields(vault.conn_ref().unwrap(), i64::try_from(item).unwrap())
            .unwrap()
            .len()
    };
    let before = count(&world.source, world.item);
    let copy = moved(world.commit(&transfer).unwrap());
    assert_eq!(count(&world.destination, copy), before);

    // The same passkey on another credential of the source cannot join it there.
    let other = world.source.add(draft("Other")).unwrap().id;
    let fields =
        super::passkey::stored_fields(world.destination.conn_ref().unwrap(), copy as i64).unwrap();
    let conn = world.source.conn_ref().unwrap();
    for (position, field) in fields.iter().enumerate() {
        conn.execute(
            "INSERT INTO item_field (item_id, position, name, value, secret)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            (
                other as i64,
                10 + position as i64,
                &field.name,
                field.value.expose(),
                i64::from(field.secret),
            ),
        )
        .unwrap();
    }
    world.item = other;
    assert_eq!(
        world.refusals(),
        [Refusal::PasskeyTaken {
            title: "Mail".to_owned()
        }]
    );
}

#[test]
fn the_preview_names_who_gains_and_who_loses() {
    let mut world = world();
    let old_agent = seeing_agent(&mut world.source, "Old Agent");
    let new_agent = seeing_agent(&mut world.destination, "New Agent");
    // The same number in two vaults is not the same agent.
    assert_eq!(old_agent, new_agent);
    // An agent with a list of its own does not see a new credential.
    let listed = seeing_agent(&mut world.destination, "Listed Agent");
    let other = world.destination.add(draft("Other")).unwrap().id;
    world
        .destination
        .add_agent_exception(listed, other, ExceptionKind::Only)
        .unwrap();
    for (vault, id, name) in [
        (&world.source, "d1", "Old Laptop"),
        (&world.destination, "d2", "Office Mac"),
    ] {
        vault
            .conn_ref()
            .unwrap()
            .execute(
                "INSERT INTO sync_peer (device_id, name, seen_at) VALUES (?1, ?2, 1)",
                (id, name),
            )
            .unwrap();
    }
    let person = |id: &str, name: &str, role| VaultPerson {
        account_id: id.to_owned(),
        name: name.to_owned(),
        role,
    };
    let audiences = TransferAudiences {
        source: VaultAudience {
            team_id: None,
            people: vec![
                person("a1", "Ada", PersonRole::Member),
                person("a2", "Ben", PersonRole::Member),
            ],
        },
        destination: VaultAudience {
            team_id: None,
            people: vec![
                person("a2", "Ben", PersonRole::Member),
                person("a3", "Cleo", PersonRole::Invited),
            ],
        },
    };
    let plan = TransferPlan::prepare(
        &world.source,
        &world.destination,
        world.request(None),
        &audiences,
    )
    .unwrap();
    let names = |parties: &[Party]| {
        parties
            .iter()
            .map(|party| (party.name.clone(), party.access))
            .collect::<Vec<_>>()
    };
    let access = &plan.preview().access;
    assert_eq!(
        names(&access.gains),
        [
            ("Cleo".to_owned(), PartyAccess::MayJoin),
            ("Office Mac".to_owned(), PartyAccess::ReadsVault),
            ("New Agent".to_owned(), PartyAccess::BouncerDecides),
        ]
    );
    assert_eq!(
        names(&access.keeps),
        [("Ben".to_owned(), PartyAccess::ReadsVault)]
    );
    assert_eq!(
        names(&access.loses),
        [
            ("Ada".to_owned(), PartyAccess::ReadsVault),
            ("Old Laptop".to_owned(), PartyAccess::ReadsVault),
            ("Old Agent".to_owned(), PartyAccess::BouncerDecides),
        ]
    );
    // One person more after the owner check: nothing moves.
    let digest = plan.digest();
    let transfer = plan.approve(&digest).unwrap();
    let mut later = audiences;
    later
        .destination
        .people
        .push(person("a4", "Dan", PersonRole::Member));
    let result = transfer.commit(&mut world.source, &mut world.destination, &later);
    assert!(matches!(result, Err(TransferError::Changed)));
    assert!(world.source.details(world.item).is_ok());
    assert_eq!(world.destination.search("").unwrap().len(), 1);
}

#[test]
fn only_agents_that_see_the_credential_are_named() {
    let mut world = world();
    let item = world.item;
    let other = world.source.add(draft("Other")).unwrap().id;
    // In the source: one agent lists the credential, one lists another, one is refused
    // it, and one was only registered.
    for (name, listed, kind) in [
        ("Lists it", item, ExceptionKind::Only),
        ("Lists another", other, ExceptionKind::Only),
        ("Refused", item, ExceptionKind::Never),
    ] {
        let agent = seeing_agent(&mut world.source, name);
        world
            .source
            .add_agent_exception(agent, listed, kind)
            .unwrap();
    }
    world.source.register_agent("Registered").unwrap();
    let (quiet, _) = world.destination.register_agent("Quiet").unwrap();

    let transfer = world.approved(None);
    let access = &transfer.preview().access;
    assert!(access.gains.is_empty() && access.keeps.is_empty());
    assert_eq!(access.loses.len(), 1);
    assert_eq!(access.loses[0].name, "Lists it");
    assert_eq!(access.loses[0].access, PartyAccess::BouncerDecides);

    // The registered agent gets access after the owner check: nothing moves.
    world
        .destination
        .set_agent_sees_all(quiet.id, true)
        .unwrap();
    assert!(matches!(
        world.commit(&transfer),
        Err(TransferError::Changed)
    ));
    world.assert_untouched();
    let plan = world.prepare(None).unwrap();
    assert_eq!(plan.preview().access.gains.len(), 1);
    assert_eq!(plan.preview().access.gains[0].name, "Quiet");
}

#[test]
fn people_and_devices_in_both_vaults_keep_access_and_agents_never_do() {
    let mut world = world();
    let agents = [
        seeing_agent(&mut world.source, "Agent"),
        seeing_agent(&mut world.destination, "Agent"),
    ];
    assert_eq!(agents[0], agents[1]);
    for vault in [&world.source, &world.destination] {
        let conn = vault.conn_ref().unwrap();
        conn.execute(
            "INSERT INTO sync_peer (device_id, name, seen_at) VALUES ('d1', 'Laptop', 1)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO trusted_device (uuid, name, kind, sign_key, created_at, updated_at,
                 updated_by)
             VALUES ('p1', 'Phone', 'iphone', x'04', 1, 1, 'synthetic-device')",
            [],
        )
        .unwrap();
    }
    // An ID of another kind is another party.
    world
        .destination
        .conn_ref()
        .unwrap()
        .execute(
            "INSERT INTO sync_peer (device_id, name, seen_at) VALUES ('p1', 'Tablet', 1)",
            [],
        )
        .unwrap();
    let audience = |role| VaultAudience {
        team_id: None,
        people: vec![VaultPerson {
            account_id: "a1".to_owned(),
            name: "Adele".to_owned(),
            role,
        }],
    };
    let plan = TransferPlan::prepare(
        &world.source,
        &world.destination,
        world.request(None),
        &TransferAudiences {
            source: audience(PersonRole::Invited),
            destination: audience(PersonRole::Member),
        },
    )
    .unwrap();
    let parties = |parties: &[Party]| {
        parties
            .iter()
            .map(|party| (party.kind, party.name.clone(), party.access))
            .collect::<Vec<_>>()
    };
    let agent = (
        PartyKind::Agent,
        "Agent".to_owned(),
        PartyAccess::BouncerDecides,
    );
    let access = &plan.preview().access;
    assert_eq!(
        parties(&access.gains),
        [
            (
                PartyKind::Device,
                "Tablet".to_owned(),
                PartyAccess::ReadsVault
            ),
            agent.clone(),
        ]
    );
    // With the access of the destination vault.
    assert_eq!(
        parties(&access.keeps),
        [
            (
                PartyKind::Person,
                "Adele".to_owned(),
                PartyAccess::ReadsVault
            ),
            (
                PartyKind::Device,
                "Laptop".to_owned(),
                PartyAccess::ReadsVault
            ),
            (
                PartyKind::ApprovalDevice,
                "Phone".to_owned(),
                PartyAccess::AnswersRequests
            ),
        ]
    );
    assert_eq!(parties(&access.loses), [agent]);
}

#[test]
fn a_change_after_the_preview_moves_nothing() {
    // A new agent in the destination.
    let mut one = world();
    let transfer = one.approved(None);
    seeing_agent(&mut one.destination, "Late Agent");
    assert!(matches!(one.commit(&transfer), Err(TransferError::Changed)));
    one.assert_untouched();

    // A setting that does not raise the revision.
    let mut two = world();
    let transfer = two.approved(None);
    two.source.set_always_ask(two.item, true).unwrap();
    assert!(matches!(two.commit(&transfer), Err(TransferError::Changed)));
    two.assert_untouched();

    // A new revision.
    let mut three = world();
    let transfer = three.approved(None);
    three
        .source
        .update(three.item, 1, draft("Renamed"))
        .unwrap();
    assert!(matches!(
        three.commit(&transfer),
        Err(TransferError::Changed)
    ));
    three.assert_untouched();

    // A lock and an unlock end the approval, also without another change.
    let mut four = world();
    let transfer = four.approved(None);
    four.destination.lock().unwrap();
    assert!(matches!(
        four.commit(&transfer),
        Err(TransferError::Locked(Side::Destination))
    ));
    four.destination.unlock(PASS).unwrap();
    assert!(matches!(
        four.commit(&transfer),
        Err(TransferError::Changed)
    ));
    four.assert_untouched();

    // The folder is gone.
    let mut five = world();
    let folder = five.destination.create_folder(None, "Team").unwrap().uuid;
    let transfer = five.approved(Some(&folder));
    five.destination.delete_folder(&folder).unwrap();
    assert!(matches!(
        five.commit(&transfer),
        Err(TransferError::FolderGone)
    ));
    five.assert_untouched();
}

#[test]
fn an_interrupted_transfer_keeps_both_and_finishes_later() {
    let mut world = world();
    let transfer = world.approved(None);
    let outcome = transfer
        .commit_with(
            &mut world.source,
            &mut world.destination,
            &TransferAudiences::default(),
            |to, from| {
                to.commit().unwrap();
                drop(from);
                false
            },
        )
        .unwrap();
    let TransferOutcome::SourceRemains(copy) = outcome else {
        panic!("the source must remain");
    };
    assert_eq!(
        world
            .source
            .reveal(world.item, "password")
            .unwrap()
            .expose(),
        PASSWORD
    );
    let pending = pending_transfers(&world.source, &world.destination).unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(
        (pending[0].item_id, pending[0].copy_id),
        (world.item, copy.item_id)
    );

    // It still works after both vaults were locked, as after a crash.
    for vault in [&mut world.source, &mut world.destination] {
        vault.lock().unwrap();
        vault.unlock(PASS).unwrap();
    }
    let transfer = world.approved(None);
    assert!(transfer.preview().finishes_earlier);
    assert_eq!(moved(world.commit(&transfer).unwrap()), copy.item_id);
    assert_eq!(world.destination.search("").unwrap().len(), 1);
    assert!(world.source.search("").unwrap().is_empty());
    assert!(
        pending_transfers(&world.source, &world.destination)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn a_failed_first_commit_changes_nothing() {
    let mut world = world();
    let transfer = world.approved(None);
    let result = transfer.commit_with(
        &mut world.source,
        &mut world.destination,
        &TransferAudiences::default(),
        |to, from| {
            drop((to, from));
            false
        },
    );
    assert!(matches!(
        result,
        Err(TransferError::Vault(error)) if error.kind() == VaultErrorKind::Storage
    ));
    world.assert_untouched();
    // The approval still holds: nothing changed.
    moved(world.commit(&transfer).unwrap());
}

#[test]
fn a_changed_copy_is_never_written_over() {
    let mut world = world();
    let transfer = world.approved(None);
    let outcome = transfer
        .commit_with(
            &mut world.source,
            &mut world.destination,
            &TransferAudiences::default(),
            |to, _from| {
                to.commit().unwrap();
                false
            },
        )
        .unwrap();
    let TransferOutcome::SourceRemains(copy) = outcome else {
        panic!("the source must remain");
    };
    world
        .destination
        .update(copy.item_id, 1, draft("Edited there"))
        .unwrap();
    assert_eq!(world.refusals(), [Refusal::CopyDiffers]);
    // The owner deletes the copy. The next transfer makes a new one, with a new UUID.
    world.destination.delete(copy.item_id, 2).unwrap();
    let transfer = world.approved(None);
    let TransferOutcome::Moved(second) = world.commit(&transfer).unwrap() else {
        panic!("the credential must move");
    };
    assert_ne!(second.uuid, copy.uuid);
}

#[test]
fn a_credential_can_come_back() {
    let mut world = world();
    let transfer = world.approved(None);
    let copy = moved(world.commit(&transfer).unwrap());
    std::mem::swap(&mut world.source, &mut world.destination);
    world.item = copy;
    let transfer = world.approved(None);
    let back = moved(world.commit(&transfer).unwrap());
    assert_eq!(
        world.destination.reveal(back, "password").unwrap().expose(),
        PASSWORD
    );
    assert!(world.source.search("").unwrap().is_empty());
}

#[test]
fn credentials_that_cannot_move_are_refused() {
    let mut taken = world();
    taken
        .source
        .set_env_binding(taken.item, "MAIL_PASSWORD", "password")
        .unwrap();
    let other = taken.destination.add(draft("Other")).unwrap().id;
    taken
        .destination
        .set_env_binding(other, "MAIL_PASSWORD", "password")
        .unwrap();
    assert_eq!(
        taken.refusals(),
        [Refusal::VariableTaken("MAIL_PASSWORD".to_owned())]
    );

    let mut mirror = world();
    let home = ItemHome {
        shared_vault_uuid: "shared-1".to_owned(),
        home_uuid: "home-1".to_owned(),
    };
    mirror.source.set_item_home(mirror.item, &home).unwrap();
    assert_eq!(mirror.refusals(), [Refusal::Mirror]);

    let review = world();
    review
        .source
        .conn_ref()
        .unwrap()
        .execute(
            "INSERT INTO restore_review (item_id, restored_at) VALUES (?1, 1)",
            [review.item as i64],
        )
        .unwrap();
    assert_eq!(review.refusals(), [Refusal::NeedsReview]);

    let unknown = world();
    unknown
        .source
        .conn_ref()
        .unwrap()
        .execute("UPDATE item SET kind = 'future_kind'", [])
        .unwrap();
    let request = TransferRequest {
        item_id: unknown.item,
        expected_revision: 1,
        folder: None,
    };
    let result = TransferPlan::prepare(
        &unknown.source,
        &unknown.destination,
        request,
        &TransferAudiences::default(),
    );
    assert!(matches!(
        result,
        Err(TransferError::Refused(refusals)) if refusals == [Refusal::UnsupportedRecord]
    ));
}

#[test]
fn an_open_link_to_the_credential_refuses_and_one_to_its_folder_is_named() {
    let mut world = world();
    let folder = world.source.create_folder(None, "Shown").unwrap().uuid;
    world
        .source
        .set_item_folder(world.item, Some(&folder))
        .unwrap();
    let now = super::agents::now_unix();
    let uuid = world.source.item_uuids().unwrap()[&world.item].clone();
    let mut add = |link_id: &str, root: &LinkRoot, name: &str| {
        world
            .source
            .add_public_link(&NewPublicLink {
                link_id,
                root,
                name,
                key: &[7; 32],
                origin: "https://connect.example.test",
                account_id: "account-1",
                expires_at: now + 3600,
                one_time: false,
                addresses: &[],
                created_at: now,
                items: &[world.item],
            })
            .unwrap()
    };
    add(&"a".repeat(32), &LinkRoot::Folder(folder), "Shown");
    let item_link = add(&"b".repeat(32), &LinkRoot::Item(uuid), "Mail");
    assert_eq!(
        world.refusals(),
        [Refusal::PublicLinks(vec!["Mail".to_owned()])]
    );
    world
        .source
        .mark_public_link_revoked(&item_link.uuid, "account-1")
        .unwrap();
    let plan = world.prepare(None).unwrap();
    assert_eq!(
        plan.preview().notices,
        [Notice::FolderLink {
            name: "Shown".to_owned(),
            expires_at: now + 3600
        }]
    );
}

#[test]
fn a_transfer_needs_two_open_vaults_and_a_complete_audience() {
    let mut world = world();
    world
        .destination
        .set_account_relay_device("https://connect.example.test", TEAM, 1, &[4; 65])
        .unwrap();
    // The vault syncs with Connect, and the bridge read no list of its people.
    assert!(matches!(
        world.prepare(None),
        Err(TransferError::Audience(Side::Destination))
    ));
    let audiences = TransferAudiences {
        source: VaultAudience::default(),
        destination: VaultAudience {
            team_id: Some(TEAM.to_owned()),
            people: Vec::new(),
        },
    };
    let prepare = |world: &World, request| {
        TransferPlan::prepare(&world.source, &world.destination, request, &audiences)
    };
    let request = world.request(None);
    assert!(prepare(&world, request.clone()).is_ok());
    let gone = TransferRequest {
        folder: Some("0".repeat(32)),
        ..request.clone()
    };
    assert!(matches!(
        prepare(&world, gone),
        Err(TransferError::FolderGone)
    ));
    let stale = TransferRequest {
        expected_revision: 2,
        ..request.clone()
    };
    assert!(matches!(
        prepare(&world, stale),
        Err(TransferError::Changed)
    ));
    let plan = prepare(&world, request.clone()).unwrap();
    assert!(matches!(
        plan.approve(&"0".repeat(64)),
        Err(TransferError::Changed)
    ));
    world.source.lock().unwrap();
    assert!(matches!(
        prepare(&world, request),
        Err(TransferError::Locked(Side::Source))
    ));
}

#[test]
fn no_text_of_a_transfer_holds_a_secret() {
    let mut first = world();
    let plan = first.prepare(None).unwrap();
    let mut text = format!("{plan:?} {:?} {}", plan.preview(), plan.digest());
    let digest = plan.digest();
    let transfer = plan.approve(&digest).unwrap();
    text.push_str(&format!("{transfer:?}"));
    text.push_str(&format!("{:?}", first.commit(&transfer).unwrap()));
    for secret in [PASSWORD, RECOVERY, NOTES] {
        assert!(!text.contains(secret));
    }
    // The digest changes with each plan, so it cannot be used to guess a value.
    let second = world();
    assert_ne!(
        second.prepare(None).unwrap().digest(),
        second.prepare(None).unwrap().digest()
    );
}

#[test]
fn a_transfer_sets_the_commit_settings_back() {
    let mut world = world();
    let read = |vault: &Vault| {
        let conn = vault.conn_ref().unwrap();
        (
            require_pragma_i64(conn, "synchronous").unwrap(),
            require_pragma_i64(conn, "fullfsync").unwrap(),
        )
    };
    let before = (read(&world.source), read(&world.destination));
    let transfer = world.approved(None);
    let mut inside = None;
    transfer
        .commit_with(
            &mut world.source,
            &mut world.destination,
            &TransferAudiences::default(),
            |to, from| {
                inside = Some(require_pragma_i64(&to, "synchronous").unwrap());
                to.commit().is_ok() && from.commit().is_ok()
            },
        )
        .map(moved)
        .unwrap();
    assert_eq!(inside, Some(3));
    assert_eq!((read(&world.source), read(&world.destination)), before);
}

/// A new table that names an item must be copied, refused, or left on purpose.
#[test]
fn every_table_that_names_an_item_has_a_decision() {
    let world = world();
    let conn = world.source.conn_ref().unwrap();
    let mut stmt = conn
        .prepare(
            "SELECT t.name FROM sqlite_schema t JOIN pragma_table_info(t.name) c
             WHERE t.type = 'table' AND c.name = 'item_id' ORDER BY t.name",
        )
        .unwrap();
    let tables: Vec<String> = stmt
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert!(!tables.is_empty());
    for table in &tables {
        let table = table.as_str();
        assert!(
            COPIED_TABLES.contains(&table)
                || REFUSED_TABLES.contains(&table)
                || LEFT_TABLES.contains(&table)
                || table == FOLDER_TABLE,
            "a transfer has no decision for the table {table}"
        );
    }
}
