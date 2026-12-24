use std::path::Path;

use crate::connect::{AccountState, AccountView, ConnectError, PlanView, PlansView};
use crate::host::date::day;
use crate::host::money::money;

use super::super::{AccountDevice, AccountPlan, AccountPlanOffer};
use super::*;

#[derive(Clone, PartialEq, Eq)]
pub(super) enum FileState {
    Unknown,
    Empty,
    Current(Box<AccountState>),
    Old(Option<FileIdentity>),
    Unreadable,
}

#[derive(Clone, PartialEq, Eq)]
pub(super) struct FileIdentity {
    len: u64,
    modified: Option<SystemTime>,
}

impl FileState {
    pub(super) fn read(path: &Path) -> Self {
        match AccountState::load(path) {
            Ok(Some(file)) => Self::Current(Box::new(file)),
            Ok(None) => Self::Empty,
            Err(ConnectError::AccountFileUnreadable) => Self::Unreadable,
            Err(_) => {
                Self::Old(
                    std::fs::symlink_metadata(path)
                        .ok()
                        .map(|metadata| FileIdentity {
                            len: metadata.len(),
                            modified: metadata.modified().ok(),
                        }),
                )
            }
        }
    }

    pub(super) fn local(&self) -> Option<&AccountState> {
        match self {
            Self::Current(account) => Some(account),
            _ => None,
        }
    }
}

const OTHER_VAULT: &str = "The Apassy Connect key of this Mac is in a vault that is not open. Unlock that vault first, then switch to the one you need. If you no longer have that vault, forget the account here and add this Mac again.";

pub(super) struct View {
    pub account: AccountView,
    pub checked_at: u64,
}

impl State {
    pub(super) fn snapshot(&self, host: &Host, session: &AccountSession) -> AccountSnapshot {
        let local = self.file.local();
        let view = local.and_then(|local| {
            self.view
                .as_ref()
                .filter(|view| view.account.account_id == local.account_id)
        });
        let (state, text) = match (&self.file, self.scope, session.state()) {
            (_, _, _) if session.store().is_none() => (
                "unsupported",
                Some("Accounts need the installed Apassy app."),
            ),
            (_, Scope::Locked, _) => ("locked", Some("Unlock a vault to see your account.")),
            (FileState::Unknown, _, _) => ("loading", Some("Opening your account…")),
            (FileState::Empty, _, _) if self.step_elsewhere => ("other_vault", Some(OTHER_VAULT)),
            (FileState::Empty, _, _) => ("none", None),
            (FileState::Old(_), _, _) => (
                "old",
                Some("This account was saved by an earlier version. Add this Mac again."),
            ),
            (FileState::Unreadable, _, _) => (
                "unreachable",
                Some("Apassy cannot read the account file. Try again."),
            ),
            (_, _, SessionState::Removed(ConnectError::KeyInOtherVault)) => {
                ("other_vault", Some(OTHER_VAULT))
            }
            (_, _, SessionState::Removed(_)) => (
                "removed",
                Some("This Mac was removed from the account. Vaults stay here and do not sync."),
            ),
            (_, Scope::FirstRun, SessionState::Closed) => {
                ("locked", Some("Unlock a vault to see your account."))
            }
            (_, _, SessionState::Opening) => ("loading", Some("Opening your account…")),
            (_, _, SessionState::SignedOut(_) | SessionState::Closed) => (
                "signed_out",
                Some("This Mac could not open the account key."),
            ),
            (_, _, SessionState::Open) if self.unreachable => {
                ("unreachable", Some("Apassy Connect cannot be reached."))
            }
            (_, _, SessionState::Open) if view.is_none() => {
                ("loading", Some("Opening your account…"))
            }
            (_, _, SessionState::Open) => ("open", None),
        };
        let details_visible = !matches!(state, "locked" | "unsupported");
        let view = view.filter(|_| details_visible);
        let local = local.filter(|_| details_visible);
        let devices = match (view, local) {
            (Some(view), Some(local)) => {
                let mut devices: Vec<_> = view
                    .account
                    .devices
                    .iter()
                    .filter(|device| device.verified)
                    .map(|device| {
                        let this = device.device_id == local.device_id
                            && device.public_key == local.public_key;
                        AccountDevice {
                            id: device.device_id.clone(),
                            name: plain(device.shown_name()),
                            this,
                            added_at: Some(device.created_at),
                            seen_at: device.last_seen_at,
                            removable: !this && state == "open",
                        }
                    })
                    .collect();
                devices.sort_by_key(|device| !device.this);
                devices
            }
            _ => Vec::new(),
        };

        AccountSnapshot {
            state: state.into(),
            text: text.map(str::to_owned),
            name: view
                .map(|view| plain(&view.account.name))
                .or_else(|| local.and_then(|local| local.name.as_deref().map(plain))),
            account_id: local.map(|local| local.account_id.clone()),
            checked_at: view.map(|view| view.checked_at),
            plan: view.map(|view| plan(&view.account.plan)),
            only_device: devices.len() == 1 && devices[0].this,
            devices,
            recovery: match (local, view) {
                (Some(local), _) if local.recovery_unseen => "unseen",
                (_, Some(view)) if view.account.recovery_changed.is_some() => "changed",
                _ => "ok",
            }
            .to_owned(),
            group: view
                .and_then(|view| view.account.group.as_ref())
                .map(|group| plan_name(&group.kind)),
            shared_vaults: local.map_or(0, |local| {
                connect_links(host, &local.origin)
                    .filter(|link| {
                        local.stores.iter().any(|store| {
                            store.team_id == link.team_id
                                && (!store.is_own() || !store.members.is_empty())
                        })
                    })
                    .count() as u64
            }),
            synced_vaults: local
                .map_or(0, |local| connect_links(host, &local.origin).count() as u64),
            can_recover: state == "none" && matches!(self.scope, Scope::Vault(_)),
            flow: self.flow.as_ref().map(|flow| flow.wire.clone()),
        }
    }
}

pub(super) fn connect_links<'h>(
    host: &'h Host,
    origin: &'h str,
) -> impl Iterator<Item = &'h crate::vaults::RelayLink> {
    host.registry()
        .entries()
        .iter()
        .filter_map(|entry| entry.sync_relay())
        .filter(move |link| link.connect && link.url.trim_end_matches('/') == origin)
}

pub(super) fn plain(text: &str) -> String {
    text.chars()
        .filter(|character| !crate::browser::wire::hides_text(*character))
        .take(160)
        .collect()
}

fn plan_name(id: &str) -> String {
    match id {
        "personal" => "Personal".into(),
        "family" => "Family".into(),
        "team" => "Team".into(),
        "none" => "No Plan".into(),
        other => plain(other),
    }
}

fn plan(view: &PlanView) -> AccountPlan {
    let id = view.plan.as_deref().unwrap_or("none");
    let status = view.status.as_str();
    let until = match status {
        "past_due" => view.grace_until,
        "read_only" => view.read_only_until.or(view.delete_at),
        "suspended" => view.delete_at,
        _ => view.ends_at.or(view.renews_at),
    };
    let text = match status {
        "none" => Some("Choose a plan to sync through Apassy Connect.".into()),
        "pending" => Some("Waiting for the payment.".into()),
        "past_due" => Some(until.map_or_else(
            || "The payment failed. Update the payment method.".into(),
            |until| format!("The payment failed. Update the payment method by {}.", day(until)),
        )),
        "read_only" => Some("Your plan ended. Changes from other devices still arrive. Changes from this Mac stay here.".into()),
        "suspended" => Some(until.map_or_else(
            || "Sync is paused.".into(),
            |until| format!("Sync is paused. The copies at Apassy Connect are deleted on {}.", day(until)),
        )),
        "active" | "trialing" => None,
        other => Some(plain(other)),
    };
    AccountPlan {
        id: plain(id),
        name: plan_name(id),
        status: plain(status),
        until,
        text,
        can_buy: matches!(status, "none" | "read_only"),
        can_manage: view.plan.is_some(),
    }
}

pub(super) fn offers(view: &PlansView) -> Vec<AccountPlanOffer> {
    view.plans
        .iter()
        .filter(|plan| plan.plan == "personal")
        .flat_map(|plan| {
            plan.prices
                .iter()
                .filter(|price| matches!(price.interval.as_str(), "month" | "year"))
                .map(|price| AccountPlanOffer {
                    id: plan.plan.clone(),
                    name: plain(&plan.name),
                    interval: price.interval.clone(),
                    price: money(&plain(&view.currency), price.amount),
                })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::{Value, json};

    use crate::connect::{AccountSigner, Follow, MemoryKeyStore, RecoveryChange, account_file};
    use crate::host::connect_account::{AccountJoin, AccountPlanOffer};

    use super::*;

    const AT: u64 = 1_764_875_000;
    const EPOCH: [u8; 32] = [7; 32];

    /// The fixtures that show `plan: null` at the top while Rust sends the plan of the
    /// loaded account: the Swift tests of these need no plan notice. Only their top-level
    /// `plan` may differ, and Rust must send one there (so the list stays exact).
    const PLAN_LEFT_OUT: &[&str] = &[
        "account_open",
        "account_other_vault",
        "account_removed",
        "account_unreachable",
        "flow_checkout_open_url",
        "flow_create_show_code",
        "flow_create_working",
        "flow_delete_failed",
        "flow_forget_done",
        "flow_join_compare",
        "flow_join_done",
        "flow_join_waiting",
        "flow_link_compare",
        "flow_new_code_show_code",
        "flow_plans_choose",
        "flow_portal_open_url",
        "flow_recover_owner_check",
        "flow_recover_show_code",
        "flow_remove_done",
        "flow_sign_out_owner_check",
        "recovery_changed",
        "recovery_unseen",
    ];

    /// The fixture's keys and JSON types against the real output.
    fn assert_shape(actual: &Value, expected: &Value, key: &str) {
        match (actual, expected) {
            (Value::Object(actual), Value::Object(expected)) => {
                let mut have: Vec<_> = actual.keys().collect();
                let mut want: Vec<_> = expected.keys().collect();
                have.sort();
                want.sort();
                assert_eq!(have, want, "{key}");
                for (field, shape) in expected {
                    let key = format!("{key}.{field}");
                    if field == "plan"
                        && shape.is_null()
                        && PLAN_LEFT_OUT
                            .iter()
                            .any(|name| key == format!("{name}.plan"))
                    {
                        assert!(
                            actual[field.as_str()].is_object(),
                            "{key}: Rust sends no plan"
                        );
                        continue;
                    }
                    assert_shape(&actual[field.as_str()], shape, &key);
                }
            }
            (Value::Array(actual), Value::Array(expected)) => {
                assert_eq!(actual.len(), expected.len(), "{key}: {actual:?}");
                for (index, (value, shape)) in actual.iter().zip(expected).enumerate() {
                    assert_shape(value, shape, &format!("{key}[{index}]"));
                }
            }
            (Value::String(_), Value::String(_))
            | (Value::Number(_), Value::Number(_))
            | (Value::Bool(_), Value::Bool(_))
            | (Value::Null, Value::Null) => {}
            _ => panic!("{key}: the fixture has {expected}, Rust sends {actual}"),
        }
    }

    struct Account {
        dir: tempfile::TempDir,
        local: AccountState,
        session: AccountSession,
    }

    /// An account file and its key, without Connect. `open` opens the session for a
    /// vault epoch as an unlock does.
    fn account(open: bool, unseen: bool) -> Account {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(MemoryKeyStore::new());
        let signer = AccountSigner::open_or_create(store.as_ref()).unwrap();
        let local = AccountState {
            name: Some("Test Account".to_owned()),
            recovery_unseen: unseen,
            ..AccountState::for_root(
                "http://127.0.0.1:9",
                "acc_k7m2q4x3ca",
                "dev_k7m2q4x3ca",
                "Test Mac",
                &signer.public_key_b64u(),
                AT,
            )
        };
        // As `AccountState::save` writes it.
        let path = account_file(dir.path());
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, serde_json::to_vec_pretty(&local).unwrap()).unwrap();
        std::fs::set_permissions(
            &path,
            <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o600),
        )
        .unwrap();
        let session = AccountSession::with(store, dir.path());
        if open && let Follow::Read(ticket) = session.follow(Some(EPOCH)) {
            session.open_now(ticket);
        }
        Account {
            dir,
            local,
            session,
        }
    }

    fn plan_view(status: &str) -> Value {
        match status {
            "none" => json!({"status": "none", "entitled": false}),
            "pending" => json!({"plan": "personal", "status": "pending", "entitled": false}),
            "past_due" => json!({"plan": "personal", "status": "past_due", "entitled": true,
                                 "grace_until": 1_765_497_600}),
            "read_only" => json!({"plan": "personal", "status": "read_only", "entitled": false,
                                  "read_only_until": 1_765_497_600}),
            "suspended" => json!({"plan": "personal", "status": "suspended", "entitled": false,
                                  "delete_at": 1_768_176_000}),
            status => json!({"plan": "personal", "status": status, "entitled": true,
                             "renews_at": 1_767_467_000}),
        }
    }

    fn view(local: &AccountState, status: &str, devices: bool) -> View {
        let devices = if devices {
            json!([{"device_id": local.device_id, "name": "Test Mac", "platform": "macos",
                    "public_key": local.public_key, "created_at": AT}])
        } else {
            json!([])
        };
        let mut account: AccountView = serde_json::from_value(json!({
            "account_id": local.account_id, "name": "Test Account", "created_at": AT,
            "plan": plan_view(status), "devices": devices,
        }))
        .unwrap();
        for device in &mut account.devices {
            device.verified = true;
        }
        View {
            account,
            checked_at: AT,
        }
    }

    fn state(scope: Scope, file: FileState) -> State {
        State {
            scope,
            generation: 0,
            sequence: 1,
            stopped: false,
            auxiliary_pending: false,
            file,
            view: None,
            unreachable: false,
            step_elsewhere: false,
            flow: None,
        }
    }

    /// The flow of a fixture, made by the steps of the worker (`work.rs`).
    fn flow(name: &str) -> Flow {
        let (kind, step) = name
            .strip_prefix("flow_")
            .and_then(|rest| {
                rest.split_once('_')
                    .filter(|(kind, _)| *kind != "new" && *kind != "sign")
            })
            .or_else(|| {
                let rest = name.strip_prefix("flow_")?;
                ["new_code", "sign_out"]
                    .into_iter()
                    .find_map(|kind| Some((kind, rest.strip_prefix(kind)?.strip_prefix('_')?)))
            })
            .unwrap();
        let mut flow = Flow::new(1, kind);
        match step {
            "working" => {}
            // `Attempt::show_code`.
            "show_code" => {
                flow.step("show_code");
                flow.wire.expires_at = Some(AT);
                flow.wire.deleted_copies = (kind == "recover").then_some(2);
            }
            // `Worker::watch_join` and the poll of a link.
            "compare" | "waiting" => {
                flow.wire.expires_at = Some(AT);
                if step == "compare" {
                    flow.wire.words = Some(
                        ["one", "two", "three", "four", "five", "six"]
                            .map(str::to_owned)
                            .to_vec(),
                    );
                }
                if kind == "link" {
                    flow.wire.join = Some(AccountJoin {
                        id: "42".to_owned(),
                        device: "Other Mac".to_owned(),
                    });
                }
                flow.step(step);
            }
            // `Attempt::authorize`.
            "owner_check" => {
                flow.step("owner_check");
                if kind == "sign_out" {
                    flow.wire.waiting_change_vault = Some("Work".to_owned());
                    flow.wire.waiting_change_count = Some(2);
                }
            }
            "choose" => {
                flow.step("choose");
                flow.wire.plans = Some(vec![AccountPlanOffer {
                    id: "personal".to_owned(),
                    name: "Personal".to_owned(),
                    interval: "month".to_owned(),
                    price: money("eur", 300),
                }]);
            }
            "open_url" => {
                flow.step("open_url");
                flow.wire.url = Some(format!("https://example.test/{kind}"));
                if kind == "checkout" {
                    flow.wire.expires_at = Some(AT);
                }
            }
            "done" => {
                if kind == "join" {
                    flow.wire.has_remote_vaults = Some(true);
                }
                flow.finish(Ok(()));
            }
            "failed" => flow.finish(Err(DeskError::new("unavailable", "Try again."))),
            other => panic!("no worker step {other}"),
        }
        flow
    }

    /// The real snapshot for the state that a fixture names.
    fn real(name: &str) -> Value {
        let host = Host::idle();
        let open = !matches!(
            name,
            "account_none" | "account_locked" | "account_signed_out" | "account_old"
        );
        let unseen = name == "recovery_unseen";
        let account = account(open, unseen);
        let file = FileState::Current(Box::new(account.local.clone()));
        let vault = Scope::Vault(EPOCH);
        let mut state = match name {
            "account_none" => state(vault, FileState::Empty),
            "account_loading" => state(vault, FileState::Unknown),
            "account_locked" => state(Scope::Locked, file),
            "account_signed_out" => state(vault, file),
            "account_old" => state(vault, FileState::Old(None)),
            _ => state(vault, file),
        };
        let unsupported = AccountSession::new();
        // No open vault of this store has the key of the account file.
        let other_vault = AccountSession::with(
            Arc::new(crate::connect::vault_key::VaultKeyStore::new(
                Arc::default(),
                account.dir.path(),
                None,
            )),
            account.dir.path(),
        );
        let session = match name {
            "account_unsupported" => &unsupported,
            "account_other_vault" => &other_vault,
            _ => &account.session,
        };
        match name {
            "account_none"
            | "account_loading"
            | "account_locked"
            | "account_signed_out"
            | "account_old"
            | "account_unsupported" => {}
            "account_removed" => {
                state.view = Some(view(&account.local, "active", false));
                account.session.note(&ConnectError::Revoked);
            }
            "account_other_vault" => {
                state.view = Some(view(&account.local, "active", false));
                let Follow::Read(ticket) = other_vault.follow(Some(EPOCH)) else {
                    panic!("a read of the key");
                };
                other_vault.open_now(ticket);
            }
            "account_unreachable" => {
                state.view = Some(view(&account.local, "active", false));
                state.unreachable = true;
            }
            "account_open" => state.view = Some(view(&account.local, "active", true)),
            name if name.starts_with("plan_") => {
                state.view = Some(view(&account.local, &name["plan_".len()..], false));
            }
            "recovery_unseen" => state.view = Some(view(&account.local, "active", false)),
            "recovery_changed" => {
                let mut changed = view(&account.local, "active", false);
                changed.account.recovery_changed = Some(RecoveryChange {
                    recovery_key: "synthetic".to_owned(),
                    at: Some(AT),
                    device_id: None,
                    device_name: None,
                });
                state.view = Some(changed);
            }
            name if name.starts_with("flow_") => {
                state.view = Some(view(&account.local, "active", false));
                state.flow = Some(flow(name));
            }
            other => panic!("no real state for {other}"),
        }
        serde_json::to_value(state.snapshot(&host, session)).unwrap()
    }

    #[test]
    fn a_waiting_step_with_its_key_in_another_vault_shows_that_state() {
        let account = account(true, false);
        let mut state = state(Scope::Vault(EPOCH), FileState::Empty);
        let shown = |state: &State| state.snapshot(&Host::idle(), &account.session);
        assert_eq!(shown(&state).state, "none");
        state.step_elsewhere = true;
        assert_eq!(shown(&state).state, "other_vault");
        assert!(!shown(&state).can_recover);
    }

    #[test]
    fn the_account_fixtures_have_the_shape_of_real_snapshots() {
        let fixtures: Value = serde_json::from_str(include_str!(
            "../../../../docs/contracts/mac-core-v1/fixtures/connect.json"
        ))
        .unwrap();
        let mut seen = 0;
        for (name, fixture) in fixtures.as_object().unwrap() {
            // A state that a later core may send: Rust has none of that name.
            if fixture["request"]["op"] != "account" || name == "account_future_state" {
                continue;
            }
            let expected = &fixture["response"]["result"];
            let actual = real(name);
            assert_shape(&actual, expected, name);
            assert_eq!(actual["state"], expected["state"], "{name}");
            assert_eq!(actual["text"], expected["text"], "{name}");
            if let Some(plan) = expected["plan"].as_object() {
                for field in ["id", "status", "text", "can_buy", "can_manage"] {
                    assert_eq!(actual["plan"][field], plan[field], "{name}.plan.{field}");
                }
            }
            if let Some(flow) = expected["flow"].as_object() {
                for field in [
                    "kind",
                    "step",
                    "expires_at",
                    "deleted_copies",
                    "has_remote_vaults",
                ] {
                    assert_eq!(
                        actual["flow"][field].is_null(),
                        flow[field].is_null(),
                        "{name}.flow.{field}"
                    );
                }
                assert_eq!(actual["flow"]["kind"], flow["kind"], "{name}");
                assert_eq!(actual["flow"]["step"], flow["step"], "{name}");
            }
            seen += 1;
        }
        assert_eq!(seen, 35);
    }
}
