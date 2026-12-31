//! The core of one process (the app or the AutoFill extension): the vault list, the
//! selected vault, its relay sync, and a join that waits for a Mac. Every call goes
//! through [`Core::call`] (contract section 5).
//!
//! The vault holds an exclusive lock on its `.lock` file while it is open, and iOS
//! ends a suspended app that holds a file lock in an App Group container. So the core
//! opens the vault only while it is unlocked: `lock` and `suspend` close it, and the
//! AutoFill extension can open it while the app is in the background.
//!
//! The questions through the relay keep a context for each vault unlocked in this
//! session (section 5.10, `questions.rs`): a selection keeps them, a `lock`, a
//! `suspend`, and `remove_vault` drop them all. The agent feeds of the Macs (section
//! 5.12, `feed.rs`) live in the same contexts.
//!
//! The app can open more vaults beside the selected one (`multi_vault.rs`): the vault in
//! the slot is the active one, an item call names its vault, and every close closes all.
//!
//! Every relay call of the questions, the feed, the access requests, the joins, and relay
//! sync goes through one transport (`transport.rs`, section 5.15): the tailnet route of a
//! pinned node first, and its Apassy Connect dial second, with the same pinned TLS.
//!
//! The Apple Watch runs this core with the role `watch` (ADR 0039, section 5.13): it holds
//! one questions-only replica vault, answers access requests only, and refuses every
//! other call ([`WATCH_OPS`]).
//!
//! A vault file opens outside the vault mutex for its key derivation (`unlock`,
//! `questions_unlock`), but only under the `opening` mutex, which `lock`, `suspend`, and
//! `remove_vault` take first: when they return, this process holds no vault file lock
//! that they did not close.

mod autofill;
mod config;
mod connect;
mod connect_vaults;
mod credential_export;
mod dedup;
mod errors;
mod feed;
mod generate;
mod icloud;
mod items;
mod join;
mod multi_vault;
mod organize;
mod otp;
mod passkey;
mod questions;
mod request_history;
mod sharing;
mod sync;
mod transport;
mod watchtower;
mod wire;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use apassy::sync::RelaySync;
use apassy::vault::Vault;

use config::{Paths, PhoneList, VaultEntry};
pub use errors::{CoreError, CoreResult};
pub use request_history::{HistoryKeyError, HistoryKeyProvider};
pub use transport::{DialState, Timing as DialTiming};
use wire::{Empty, Secret, ok, params};

/// The vault schema of this core. A copy of another schema is refused.
pub const SCHEMA: i64 = apassy::vault::SCHEMA_VERSION;

type AnswerLocks = BTreeMap<(String, String), Weak<Mutex<()>>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    App,
    Autofill,
    /// The Apple Watch app (ADR 0039): access requests only.
    Watch,
}

/// The calls of the Apple Watch core: its replica vault, the access requests, and its
/// connection. Every other call fails with `not_allowed`.
const WATCH_OPS: &[&str] = &[
    "info",
    "select",
    "unlock",
    "lock",
    "suspend",
    "resume",
    "access_requests_list",
    "access_requests_history",
    "access_request_prepare",
    "access_request_answer",
    "access_request_cancel_prepared",
    "questions_wait",
    "watch_connect_start",
    "watch_connect_poll",
    "watch_connect_cancel",
    "watch_status",
    "watch_forget",
    "watch_requests_offer",
    "watch_requests_apply",
    // The watch's own push handle (push-gateway-v1 section 11) and its summary key.
    "push_token_set",
    "push_token_clear",
    "push_summary_keys",
];

#[derive(Deserialize)]
struct ConfigWire {
    data_dir: String,
    /// Native host has guaranteed local-only, no-backup storage.
    #[serde(default)]
    request_history_enabled: bool,
    /// The native app must enforce durable guards even when storage setup failed.
    #[serde(default)]
    request_history_required: bool,
    #[serde(default)]
    request_guard_storage_ready: Option<bool>,
    #[serde(default)]
    device_name: Option<String>,
    #[serde(default)]
    role: Option<Role>,
    /// The Apassy Connect origin (section 5.14): the hosted Connect when absent. Tests and
    /// a sandbox build name another one.
    #[serde(default)]
    connect_url: Option<String>,
}

/// The vault core of one process.
pub struct Core {
    paths: Paths,
    request_guard_storage_ready: bool,
    request_history_enabled: bool,
    request_history_required: bool,
    history_key_provider: Option<Arc<dyn HistoryKeyProvider>>,
    /// Serialize answer delivery and rejection rollback; never held by lock/removal.
    question_sending: Mutex<AnswerLocks>,
    device_name: String,
    role: Role,
    list: Mutex<PhoneList>,
    /// The active vault while it is unlocked; None while it is locked. It is the selected
    /// one of `list`, which differs from the one in `phone.json` only while an additional
    /// vault is active.
    vault: Mutex<Option<Vault>>,
    /// The other open vaults (`multi_vault.rs`), and the home vault of `phone.json`.
    beside: Mutex<multi_vault::Beside>,
    /// The checked move of one credential between two open vaults that waits for the owner
    /// (`multi_vault/transfer.rs`). Set and taken under the vault mutex; every close of a
    /// vault drops it.
    transfer: Mutex<Option<multi_vault::transfer::Pending>>,
    /// Read by a sync call while it needs the active vault to stay the same, written while
    /// another open vault gets active. A close never takes it.
    switching: RwLock<()>,
    /// The passphrase of the unlocked vault when the app asked to keep it (`unlock`
    /// with `keep`), for `resume` after `suspend`. `lock` erases it.
    kept: Mutex<Option<Zeroizing<String>>>,
    /// Counts each close of the vault, under the vault mutex. An unlock derives the key
    /// without the mutex and stores the vault only when no close came in between: a
    /// `lock`, `suspend`, or `select` during the key derivation wins.
    closes: AtomicU64,
    /// The relay sync of the selected vault, when it syncs through the relay.
    relay: Mutex<Option<RelaySync>>,
    join: Mutex<Option<join::Joining>>,
    /// Counts each start, cancel, and end of a join. A poll that ran while the join was
    /// replaced or cancelled gives its join up instead of putting it back.
    joins: AtomicU64,
    status: Mutex<sync::Memory>,
    /// A private snapshot that still needs confirmation from coordinated file I/O.
    icloud_pending: Mutex<Option<icloud::Pending>>,
    /// Questions through the relay: a context for each vault unlocked in this session
    /// (section 5.10).
    questions: Mutex<questions::State>,
    /// Held while `unlock` or `questions_unlock` has a vault file open outside the vault
    /// mutex. Lock order: before every other mutex.
    opening: Mutex<()>,
    /// The pause of the feed reads after a `403 feed_rate`: a minute
    /// ([`Core::with_feed_rate_pause`] shortens it for tests).
    feed_rate_pause: Duration,
    /// The Apassy Connect account of this iPhone (section 5.14, `connect.rs`): its state,
    /// the Keychain store of its key, its file, and the Connect origin.
    connect: Arc<connect::Accounts>,
    /// Opening the vaults of that account, and their account key (`connect_vaults.rs`). A
    /// leaf: nothing that holds it takes another mutex.
    connect_vaults: Mutex<connect_vaults::State>,
    /// The routes of the relay calls (section 5.15, `transport.rs`): the tailnet, then
    /// the Connect dial with the account token.
    transport: transport::Transport,
}

/// What a close of the vault ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Closing {
    /// `lock`, `remove_vault`, the end of the process: the kept passphrase and the
    /// questions of every vault go.
    Lock,
    /// `suspend`: the questions of every vault go, as the vault does: the app in the
    /// background holds no relay key and no question key. The kept passphrase stays for
    /// `resume`.
    Suspend,
    /// Another vault is selected or opens (`select`, `unlock`, a new vault): the kept
    /// passphrase goes; the questions of each vault stay.
    Switch,
}

fn guard<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|time| time.as_secs())
        .unwrap_or_default()
}

#[derive(Deserialize)]
struct Op {
    op: String,
    /// The vault that the call is for (`multi_vault.rs`); the active one when absent.
    #[serde(default)]
    in_vault: Option<String>,
}

#[derive(Deserialize)]
struct VaultId {
    vault_id: String,
}

#[derive(Deserialize)]
struct Passphrase {
    passphrase: Secret,
    #[serde(default)]
    keep: bool,
}

#[derive(Deserialize)]
struct ItemId {
    id: u64,
}

#[derive(Deserialize)]
struct FieldRef {
    id: u64,
    field: String,
}

#[derive(Serialize)]
struct Info<'a> {
    vaults: &'a [VaultEntry],
    selected: Option<&'a str>,
    unlocked: bool,
    join: Option<join::JoinOut>,
    schema: i64,
    version: &'static str,
}

#[derive(Serialize)]
struct Checked {
    ok: bool,
}

#[derive(Serialize)]
struct Resumed {
    unlocked: bool,
}

#[derive(Serialize)]
struct Revealed<'a> {
    value: &'a str,
}

#[derive(Serialize)]
struct Totp {
    code: String,
    period: u64,
    remaining: u64,
    digits: u32,
}

#[derive(Serialize)]
struct Saved {
    id: u64,
    revision: u64,
}

#[derive(Serialize)]
struct List<T: Serialize> {
    items: Vec<T>,
}

#[derive(Serialize)]
struct Events {
    events: Vec<items::Event>,
}

#[derive(Serialize)]
struct Credential<'a> {
    username: &'a str,
    password: &'a str,
}

impl Core {
    /// Start a core from its JSON config (contract section 3).
    pub fn new(config: &str) -> CoreResult<Self> {
        Self::new_inner(config, None)
    }

    /// Native or synthetic provider. Key material never crosses JSON configuration.
    pub fn new_with_history_key_provider(
        config: &str,
        provider: Arc<dyn HistoryKeyProvider>,
    ) -> CoreResult<Self> {
        Self::new_inner(config, Some(provider))
    }

    fn new_inner(config: &str, provider: Option<Arc<dyn HistoryKeyProvider>>) -> CoreResult<Self> {
        let config: ConfigWire = params(config)?;
        let paths = Paths::new(PathBuf::from(config.data_dir))?;
        let role = config.role.unwrap_or(Role::App);
        let device_name = config
            .device_name
            .map(|name| {
                name.trim()
                    .chars()
                    .filter(|ch| !ch.is_control())
                    .collect::<String>()
            })
            .filter(|name| !name.is_empty())
            .unwrap_or_else(|| {
                if role == Role::Watch {
                    "Apple Watch".to_owned()
                } else {
                    "iPhone".to_owned()
                }
            });
        let device_name = truncate(&device_name, 64);
        // The name of this iPhone in the sync record and in a conflict copy.
        apassy::sync::set_device_name(&device_name);
        let connect_origin = match config.connect_url.as_deref() {
            None => apassy::connect::DEFAULT_CONNECT_URL.to_owned(),
            Some(url) => apassy::connect::ConnectClient::new(url)
                .map(|client| client.origin().to_owned())
                .map_err(|_| CoreError::invalid("The Apassy Connect address is not valid."))?,
        };
        // The pairing codes that this process reads may name this Connect host only
        // (node-pairing-v1 section 7a).
        apassy::connect::set_configured_origin(&connect_origin);
        let connect = Arc::new(connect::Accounts::new(
            apassy::connect::account_file(&paths.data_dir),
            connect_origin,
        ));
        // Only the app dials through Connect: not the AutoFill extension, not the watch.
        let transport = transport::Transport::new(connect.clone(), role == Role::App);
        let list = PhoneList::load(&paths.data_dir)?;
        let questions = questions::State::load(&paths.data_dir);
        let core = Self {
            request_guard_storage_ready: config
                .request_guard_storage_ready
                .unwrap_or(config.request_history_enabled),
            request_history_enabled: config.request_history_enabled,
            request_history_required: config.request_history_required,
            history_key_provider: provider,
            question_sending: Mutex::new(BTreeMap::new()),
            paths,
            device_name,
            role,
            list: Mutex::new(list),
            vault: Mutex::new(None),
            beside: Mutex::new(multi_vault::Beside::default()),
            transfer: Mutex::new(None),
            switching: RwLock::new(()),
            kept: Mutex::new(None),
            closes: AtomicU64::new(0),
            relay: Mutex::new(None),
            join: Mutex::new(None),
            joins: AtomicU64::new(0),
            status: Mutex::new(sync::Memory::default()),
            icloud_pending: Mutex::new(None),
            questions: Mutex::new(questions),
            opening: Mutex::new(()),
            feed_rate_pause: feed::FEED_RATE_PAUSE,
            connect,
            connect_vaults: Mutex::new(connect_vaults::State::default()),
            transport,
        };
        if core.role != Role::Autofill {
            core.clear_unfinished_joins();
        }
        if core.role == Role::App {
            core.clear_unfinished_icloud_imports();
            core.clear_unfinished_connect_downloads();
        }
        core.select_relay()?;
        Ok(core)
    }

    /// The core with another pause of the feed reads after a `403 feed_rate`, for tests
    /// that cannot wait the minute of the app. The JSON config has no such setting.
    #[doc(hidden)]
    #[must_use]
    pub fn with_feed_rate_pause(mut self, pause: Duration) -> Self {
        self.feed_rate_pause = pause;
        self
    }

    /// Other times of the Connect dial (pings, idle limit, the waits of its states),
    /// for tests that cannot wait 90 s or 15 minutes. The JSON config has no such
    /// setting. A dial that is open keeps its times.
    #[doc(hidden)]
    pub fn set_dial_timing(&self, timing: DialTiming) {
        self.transport.set_timing(timing);
    }

    /// The dials of this core that reached Connect, for tests (no retry storm).
    #[doc(hidden)]
    pub fn dials_for_test(&self) -> u64 {
        self.transport.dials()
    }

    /// One call (contract section 4): the answer as JSON.
    pub fn call(&self, request: &str) -> String {
        match self.dispatch(request) {
            Ok(answer) => answer,
            Err(error) => wire::error(&error),
        }
    }

    /// Lock, end the relay calls, and cancel a join: the process ends.
    pub fn shutdown(&self) {
        self.close(Closing::Lock);
        self.connect_join_cancel();
        let joining = guard(&self.join).take();
        if let Some(joining) = joining {
            joining.abandon();
        }
    }

    fn require_app(&self) -> CoreResult<()> {
        if self.role == Role::App {
            Ok(())
        } else {
            Err(CoreError::not_allowed())
        }
    }

    /// The app or the Apple Watch: not the AutoFill extension.
    fn require_app_or_watch(&self) -> CoreResult<()> {
        if self.role == Role::Autofill {
            Err(CoreError::not_allowed())
        } else {
            Ok(())
        }
    }

    fn require_watch(&self) -> CoreResult<()> {
        if self.role == Role::Watch {
            Ok(())
        } else {
            Err(CoreError::watch_only())
        }
    }

    fn dispatch(&self, request: &str) -> CoreResult<String> {
        let Op { op, in_vault } = params(request)?;
        if self.role == Role::Watch && !WATCH_OPS.contains(&op.as_str()) {
            return Err(CoreError::not_on_watch());
        }
        // Both last until the end of the call. First the hold, so that the check of
        // `in_vault` stays true.
        let _active = multi_vault::holds_active(&op).then(|| self.hold_active());
        let _route = self.enter_vault(&op, in_vault.as_deref())?;
        match op.as_str() {
            // 5.1
            "info" => self.info(),
            "select" => {
                let VaultId { vault_id } = params(request)?;
                self.select(&vault_id)?;
                Ok(ok(&Empty {}))
            }
            "unlock" => {
                let Passphrase { passphrase, keep } = params(request)?;
                self.unlock(passphrase.expose(), keep && self.role != Role::Autofill)?;
                Ok(ok(&Empty {}))
            }
            "lock" => {
                self.close(Closing::Lock);
                Ok(ok(&Empty {}))
            }
            "suspend" => {
                self.require_app_or_watch()?;
                self.close(Closing::Suspend);
                Ok(ok(&Empty {}))
            }
            "resume" => {
                self.require_app_or_watch()?;
                Ok(ok(&Resumed {
                    unlocked: self.resume()?,
                }))
            }
            "check_passphrase" => {
                let Passphrase { passphrase, .. } = params(request)?;
                let entry = self.named_vault(in_vault.as_deref())?;
                let ok_now = match Vault::verify_passphrase_at(
                    &self.paths.vault_file(&entry.id),
                    passphrase.expose(),
                ) {
                    Ok(()) => true,
                    Err(error)
                        if error.kind() == apassy::vault::VaultErrorKind::WrongKeyOrCorrupt =>
                    {
                        false
                    }
                    Err(error) if error.kind() == apassy::vault::VaultErrorKind::InvalidInput => {
                        false
                    }
                    Err(error) => return Err(error.into()),
                };
                Ok(ok(&Checked { ok: ok_now }))
            }
            "create_local_vault" => {
                self.require_app()?;
                #[derive(Deserialize)]
                struct Create {
                    name: String,
                    passphrase: Secret,
                }
                let Create { name, passphrase } = params(request)?;
                let entry = self.create_local_vault(&name, passphrase.expose())?;
                Ok(ok(&sync::VaultAnswer { vault: &entry }))
            }
            "remove_vault" => {
                self.require_app()?;
                #[derive(Deserialize)]
                struct Remove {
                    vault_id: String,
                    #[serde(default)]
                    force: bool,
                }
                let Remove { vault_id, force } = params(request)?;
                self.remove_any_vault(&vault_id, force)
            }
            // Several open vaults: the app only.
            "multi_vault_sync" => self.sync_beside_with_account(request),
            "multi_vault_status"
            | "multi_vault_unlock"
            | "multi_vault_activate"
            | "multi_vault_lock" => self.multi_vault_call(&op, request),
            // A move between two open vaults: the app only. The request names both vaults.
            "vault_transfer_preview" | "vault_transfer_commit" | "vault_transfer_cancel" => {
                self.require_app()?;
                self.vault_transfer_call(&op, request)
            }
            // 5.2
            "icloud_import" | "icloud_sync_prepare" | "icloud_sync_complete" => {
                self.require_app()?;
                let answer = self.icloud_call(&op, request)?;
                if op == "icloud_import" {
                    // The new vault took the place of the active one. It opens alone, as
                    // after a join.
                    let _slot = guard(&self.vault);
                    self.close_beside();
                }
                Ok(answer)
            }
            "join_start" | "join_poll" | "join_cancel" | "join_finish" => {
                self.require_app()?;
                self.join_call(&op, request)
            }
            // 5.3
            "items" => {
                #[derive(Deserialize)]
                struct Filter {
                    #[serde(default)]
                    archived: items::Archived,
                }
                let Filter { archived } = params(request)?;
                self.with_vault(|vault| {
                    Ok(ok(&List {
                        items: items::rows(vault, archived)?,
                    }))
                })
            }
            "item" => {
                let ItemId { id } = params(request)?;
                self.with_vault(|vault| Ok(ok(&items::detail(vault, id)?)))
            }
            "reveal" => {
                let FieldRef { id, field } = params(request)?;
                self.with_vault_mut(|vault| {
                    let value = vault.reveal(id, &field)?;
                    vault.record_reveal(id)?;
                    Ok(ok(&Revealed {
                        value: value.expose(),
                    }))
                })
            }
            "totp" => {
                let FieldRef { id, field } = params(request)?;
                self.with_vault(|vault| {
                    let value = vault.reveal(id, &field)?;
                    let totp = otp::Totp::parse(value.expose())?;
                    let (code, remaining) = totp.code_at(now());
                    Ok(ok(&Totp {
                        code,
                        period: totp.period,
                        remaining,
                        digits: totp.digits,
                    }))
                })
            }
            "history" => {
                self.require_app()?;
                let ItemId { id } = params(request)?;
                self.with_vault(|vault| {
                    Ok(ok(&Events {
                        events: items::history(vault, id)?,
                    }))
                })
            }
            "save" => {
                self.require_app()?;
                #[derive(Deserialize)]
                struct Save {
                    id: Option<u64>,
                    revision: Option<u64>,
                    item: items::DraftIn,
                }
                let Save { id, revision, item } = params(request)?;
                self.with_vault_mut(|vault| {
                    let draft = items::build_draft(vault, id, item)?;
                    let summary = match (id, revision) {
                        (Some(id), Some(revision)) => vault.update(id, revision, draft)?,
                        (Some(_), None) => {
                            return Err(CoreError::invalid(
                                "An edit needs the revision of the item.",
                            ));
                        }
                        (None, _) => vault.add(draft)?,
                    };
                    Ok(ok(&Saved {
                        id: summary.id,
                        revision: summary.revision,
                    }))
                })
            }
            "archive" => {
                self.require_app()?;
                #[derive(Deserialize)]
                struct Archive {
                    id: u64,
                    archived: bool,
                }
                let Archive { id, archived } = params(request)?;
                self.with_vault_mut(|vault| {
                    vault.set_archived(id, archived)?;
                    Ok(ok(&Empty {}))
                })
            }
            "delete" => {
                self.require_app()?;
                #[derive(Deserialize)]
                struct Delete {
                    id: u64,
                    revision: u64,
                }
                let Delete { id, revision } = params(request)?;
                self.with_vault_mut(|vault| {
                    vault.delete(id, revision)?;
                    Ok(ok(&Empty {}))
                })
            }
            // 5.3a Duplicates: the app only.
            "duplicates" => {
                self.require_app()?;
                self.with_vault(|vault| Ok(ok(&dedup::groups(vault)?)))
            }
            "duplicates_merge" => {
                self.require_app()?;
                let request: dedup::MergeIn = params(request)?;
                self.with_vault_mut(|vault| Ok(ok(&dedup::merge(vault, request)?)))
            }
            // 5.4
            "generate" => {
                self.require_app()?;
                let options: generate::Options = params(request)?;
                Ok(ok(&generate::generate(&options)?))
            }
            "strength" => {
                self.require_app()?;
                #[derive(Deserialize)]
                struct Value {
                    value: Secret,
                }
                let Value { value } = params(request)?;
                Ok(ok(&generate::strength(value.expose())))
            }
            "watchtower" => {
                self.require_app()?;
                self.with_vault(|vault| Ok(ok(&watchtower::report(vault, now())?)))
            }
            // 5.5
            "sync" | "sync_wait" | "take_new_passphrase" | "use_relay_copy" | "devices" => {
                self.require_app()?;
                let answer = self.sync_with_account(&op, request)?;
                if op == "sync" {
                    // The sync can bring the row of this iPhone and the route to its requests.
                    self.requests_settle();
                }
                Ok(answer)
            }
            // 5.17 Requests through the Connect account: the app only.
            "requests_state"
            | "requests_ask"
            | "requests_ask_cancel"
            | "requests_set"
            | "requests_watch_ask"
            | "requests_watch_cancel"
            | "requests_watch_handoff"
            | "requests_watch_revision"
            | "requests_forward" => {
                self.require_app()?;
                self.requests_call(&op, request)
            }
            "sync_status" => Ok(ok(&sync::StatusAnswer {
                status: self.status(),
            })),
            // 5.7
            "autofill_list" => {
                #[derive(Deserialize)]
                struct Domains {
                    domains: Vec<String>,
                }
                let Domains { domains } = params(request)?;
                self.with_vault(|vault| Ok(ok(&autofill::list(vault, &domains)?)))
            }
            "autofill_credential" => {
                let ItemId { id } = params(request)?;
                self.with_vault_mut(|vault| {
                    let details = vault.details(id)?;
                    if items::kind_str(details.summary.kind) != "login" {
                        return Err(CoreError::invalid("AutoFill fills logins only."));
                    }
                    let username = vault.reveal(id, "username")?;
                    // A login that holds only a passkey has no password to fill.
                    let password = match vault.reveal(id, "password") {
                        Err(error)
                            if error.kind() == apassy::vault::VaultErrorKind::NotFound
                                && passkey::is_genuine(vault, id) =>
                        {
                            return Err(CoreError::invalid("This login has a passkey only."));
                        }
                        other => other?,
                    };
                    vault.record_reveal(id)?;
                    Ok(ok(&Credential {
                        username: username.expose(),
                        password: password.expose(),
                    }))
                })
            }
            // The Credential Exchange export: the app only, after its owner check. It
            // records one event without values per exported item.
            "credential_export" => {
                self.require_app()?;
                self.with_vault_mut(|vault| Ok(ok(&credential_export::export(vault)?)))
            }
            "credential_identities" => {
                self.with_vault(|vault| Ok(ok(&autofill::identities(vault)?)))
            }
            // Passkeys: the app and the extension use, add, and sign; only the app
            // imports and removes.
            "passkey_list" | "passkey_assert" | "passkey_register" | "passkey_import"
            | "passkey_remove" => self.passkey_call(&op, request),
            // 5.11 Folders, adding by paste, and the options of a credential.
            "folders" | "folder_create" | "folder_rename" | "folder_move" | "folder_delete"
            | "item_folder_set" | "item_folder_move" | "item_folder_add" | "item_folder_remove"
            | "detect" | "add_pasted" | "item_options_set" => self.organize_call(&op, request),
            // Who can use a vault, its links, and the reviewed move between folders: the app
            // only (`sharing.rs`).
            "sharing" | "link_revoke" | "item_move_review" | "item_move_apply" => {
                self.sharing_call(&op, request)
            }
            "access_requests_list"
            | "access_requests_history"
            | "access_request_prepare"
            | "access_request_answer"
            | "access_request_cancel_prepared" => {
                self.require_app_or_watch()?;
                self.access_call(&op, request)
            }
            // ADR 0049 credential requests: the app only, never the watch.
            "credential_requests_list"
            | "credential_request_prepare"
            | "credential_request_answer"
            | "credential_request_cancel_prepared" => {
                self.require_app()?;
                self.credential_call(&op, request)
            }
            // 5.13 The Apple Watch: the long poll of its access requests, and its
            // connection.
            "questions_wait" if self.role == Role::Watch => self.questions_call(&op, request),
            "watch_connect_start"
            | "watch_connect_poll"
            | "watch_connect_cancel"
            | "watch_status"
            | "watch_forget"
            | "watch_requests_offer"
            | "watch_requests_apply" => {
                self.require_watch()?;
                self.watch_call(&op, request)
            }
            // 5.10 Questions through the relay: the app only. An additional vault that is
            // open holds its file, which this call reads.
            "questions_unlock" => {
                self.require_app()?;
                self.questions_unlock_any(request)
            }
            "questions_list"
            | "request_history"
            | "clear_request_history"
            | "questions_wait"
            | "question_open"
            | "question_answer_string"
            | "question_answer"
            | "answer_key_register"
            | "join_attach"
            | "join_attach_poll"
            | "join_attach_cancel" => {
                self.require_app()?;
                self.questions_call(&op, request)
            }
            // The push handle of the device (push-gateway-v1 sections 10 and 11) and the
            // summary keys of its notification extension (section 12): the app and the
            // watch, never AutoFill.
            "push_token_set" | "push_token_clear" | "push_summary_keys" => {
                self.require_app_or_watch()?;
                self.questions_call(&op, request)
            }
            // 5.14 Apassy Connect: this iPhone joins an account and shows its plan. The
            // app only.
            "connect_join"
            | "connect_join_poll"
            | "connect_join_cancel"
            | "connect_status"
            | "connect_forget"
            | "connect_recovery_change_seen" => {
                self.require_app()?;
                let answer = self.connect_call(&op, request)?;
                if op == "connect_forget" {
                    self.connect_vaults_forget_account();
                    self.questions_account_changed();
                }
                Ok(answer)
            }
            // The vaults of that account: the app only.
            "connect_vaults"
            | "connect_vault_download"
            | "connect_vault_open"
            | "connect_vault_cancel" => self.connect_vaults_call(&op, request),
            // 5.12 The agent feeds of the Macs: the app only.
            "feed_list" | "feed_wait" | "feed_action_string" | "feed_action"
            | "feed_action_wait" | "feed_action_status" => {
                self.require_app()?;
                self.feed_call(&op, request)
            }
            _ => Err(CoreError::invalid("This call is not known.")),
        }
    }

    fn passkey_call(&self, op: &str, request: &str) -> CoreResult<String> {
        if matches!(op, "passkey_import" | "passkey_remove") {
            self.require_app()?;
        }
        if request.len() > passkey::MAX_REQUEST_BYTES {
            return Err(CoreError::invalid("The request is too large."));
        }
        match op {
            "passkey_list" => {
                let request: passkey::ListIn = params(request)?;
                self.with_vault(|vault| Ok(ok(&passkey::list(vault, request)?)))
            }
            "passkey_assert" => {
                let request: passkey::AssertIn = params(request)?;
                self.with_vault_mut(|vault| Ok(ok(&passkey::sign(vault, request)?)))
            }
            "passkey_register" => {
                let request: passkey::RegisterIn = params(request)?;
                self.with_vault_mut(|vault| Ok(ok(&passkey::register(vault, request)?)))
            }
            "passkey_import" => {
                let request: passkey::ImportIn = params(request)?;
                self.with_vault_mut(|vault| Ok(ok(&passkey::import(vault, request)?)))
            }
            _ => {
                let request: passkey::RemoveIn = params(request)?;
                self.with_vault_mut(|vault| {
                    passkey::remove(vault, request)?;
                    Ok(ok(&Empty {}))
                })
            }
        }
    }

    // ---- The vault list and the lock. ----

    fn info(&self) -> CoreResult<String> {
        // The app may have changed the list since this process read it.
        if self.role == Role::Autofill {
            *guard(&self.list) = PhoneList::load(&self.paths.data_dir)?;
        }
        // Lock order: the vault and the join before the list, as everywhere.
        let unlocked = guard(&self.vault)
            .as_ref()
            .is_some_and(|vault| !vault.is_locked());
        let join = guard(&self.join).as_ref().map(join::Joining::view);
        let list = guard(&self.list);
        Ok(ok(&Info {
            vaults: &list.vaults,
            selected: list.selected.as_deref(),
            unlocked,
            join,
            schema: SCHEMA,
            version: env!("CARGO_PKG_VERSION"),
        }))
    }

    /// The vault of the call, open or not: the one that an item call names (`in_vault`), else
    /// the active one.
    fn selected(&self) -> CoreResult<VaultEntry> {
        if let Some(id) = multi_vault::route() {
            return self.named_vault(Some(&id));
        }
        guard(&self.list)
            .selected_entry()
            .cloned()
            .ok_or_else(CoreError::no_vault)
    }

    /// The relay sync of the selected vault, made again after a selection.
    fn select_relay(&self) -> CoreResult<()> {
        let entry = guard(&self.list).selected_entry().cloned();
        let relay = match entry {
            Some(entry) => self.relay_of(&entry)?,
            None => None,
        };
        *guard(&self.relay) = relay;
        *guard(&self.status) = sync::Memory::default();
        Ok(())
    }

    /// The relay sync of a vault; None without a relay. A node relay keeps its pin, its
    /// alternatives, and its Connect route (node-pairing-v1 sections 7a and 9), dialled by
    /// the transport of this core.
    fn relay_of(&self, entry: &VaultEntry) -> CoreResult<Option<RelaySync>> {
        let relay = entry
            .relay_config(&self.paths.data_dir, &self.paths.vault_file(&entry.id))?
            .map(|config| RelaySync::new(self.transport.config(config)));
        if let Some(relay) = &relay {
            self.keep_connect_relay(entry, relay);
        }
        Ok(relay)
    }

    fn select(&self, id: &str) -> CoreResult<()> {
        {
            let list = guard(&self.list);
            if list.get(id).is_none() {
                return Err(CoreError::new(
                    "no_vault",
                    "This vault is not on this iPhone.",
                ));
            }
        }
        self.close(Closing::Switch);
        {
            // An unlock of the earlier vault that still runs, or just ended, must not leave
            // that vault open under the new selection.
            let mut slot = guard(&self.vault);
            self.closes.fetch_add(1, Ordering::SeqCst);
            if let Some(mut vault) = slot.take() {
                let _ = vault.lock();
            }
            let mut list = guard(&self.list);
            list.selected = Some(id.to_owned());
            // The extension never writes the list.
            if self.role != Role::Autofill {
                list.save(&self.paths.data_dir)?;
            }
        }
        self.select_relay()
    }

    fn unlock(&self, passphrase: &str, keep: bool) -> CoreResult<()> {
        // First the close: when an additional vault was active, it selects the home vault.
        self.close(Closing::Switch);
        let entry = self.selected()?;
        // A lock or a suspend waits for the key derivation, then closes this vault.
        let _opening = guard(&self.opening);
        let closes = self.closes.load(Ordering::SeqCst);
        let mut vault = Vault::open(&self.paths.vault_file(&entry.id))?;
        vault.unlock(passphrase)?;
        let mut slot = guard(&self.vault);
        if self.closes.load(Ordering::SeqCst) != closes {
            // A lock, a suspend, or a selection came during the key derivation.
            drop(slot);
            let _ = vault.lock();
            return Err(CoreError::locked());
        }
        // The questions of this vault stay until a lock, even when another is selected.
        let vault = slot.insert(vault);
        let _ = self.questions_capture(vault);
        self.feed_capture(vault);
        if keep {
            *guard(&self.kept) = Some(Zeroizing::new(passphrase.to_owned()));
        }
        Ok(())
    }

    /// Close every open vault and end its relay sync calls (see [`Closing`]).
    fn close(&self, closing: Closing) {
        if closing != Closing::Switch {
            // First, so that an opening or a sync that runs now sees the end.
            self.connect_vaults_end();
        }
        if let Some(relay) = guard(&self.relay).as_ref() {
            relay.forget();
        }
        self.forget_beside();
        // A lock and a suspend wait for a vault file that opens for a key derivation
        // (`unlock`, `questions_unlock`): at most one derivation. A switch comes from the
        // call that opens the vault next.
        let _opening = (closing != Closing::Switch).then(|| guard(&self.opening));
        // Lock order: the vault, then the questions, then the kept passphrase, as in
        // `unlock`. The questions change under the vault mutex, so no context of the
        // vault that closes comes back after a lock.
        let mut slot = guard(&self.vault);
        self.closes.fetch_add(1, Ordering::SeqCst);
        let ended = match closing {
            Closing::Switch => {
                // The last state of the vault stays in its context.
                if let Some(vault) = slot.as_ref().filter(|vault| !vault.is_locked()) {
                    let _ = self.questions_capture(vault);
                }
                self.questions_switch()
            }
            Closing::Lock | Closing::Suspend => self.questions_drop_all(),
        };
        *guard(&self.icloud_pending) = None;
        if closing != Closing::Switch {
            // The account token and key of Apassy Connect leave memory too.
            self.connect_sign_out();
        }
        if let Some(mut vault) = slot.take() {
            let _ = vault.lock();
        }
        // Before the kept passphrase goes: it can come back with the home vault.
        self.close_beside();
        if closing != Closing::Suspend {
            *guard(&self.kept) = None;
        }
        drop(slot);
        ended.finish();
    }

    /// Open the vault again with the kept passphrase after `suspend`.
    fn resume(&self) -> CoreResult<bool> {
        if guard(&self.vault).is_some() {
            return Ok(true);
        }
        let kept = guard(&self.kept).clone();
        let Some(passphrase) = kept else {
            return Ok(false);
        };
        match self.unlock(&passphrase, true) {
            Ok(()) => Ok(true),
            Err(error) if error.code == "wrong_passphrase" => {
                *guard(&self.kept) = None;
                Ok(false)
            }
            Err(error) => Err(error),
        }
    }

    /// Run `run` on the vault that the call names (`in_vault`), else on the active one.
    fn with_vault<T>(&self, run: impl FnOnce(&Vault) -> CoreResult<T>) -> CoreResult<T> {
        if let Some(id) = multi_vault::route() {
            return self.with_open(&id, |vault| run(vault));
        }
        let slot = guard(&self.vault);
        match slot.as_ref() {
            Some(vault) if !vault.is_locked() => run(vault),
            _ if guard(&self.list).selected.is_none() => Err(CoreError::no_vault()),
            _ => Err(CoreError::locked()),
        }
    }

    /// [`Self::with_vault`], for a change.
    fn with_vault_mut<T>(&self, run: impl FnOnce(&mut Vault) -> CoreResult<T>) -> CoreResult<T> {
        if let Some(id) = multi_vault::route() {
            return self.with_open(&id, run);
        }
        let mut slot = guard(&self.vault);
        match slot.as_mut() {
            Some(vault) if !vault.is_locked() => run(vault),
            _ if guard(&self.list).selected.is_none() => Err(CoreError::no_vault()),
            _ => Err(CoreError::locked()),
        }
    }

    /// A vault on this iPhone only, without the relay (Simulator builds and tests).
    fn create_local_vault(&self, name: &str, passphrase: &str) -> CoreResult<VaultEntry> {
        let name = name.trim();
        if name.is_empty() || name.len() > 64 {
            return Err(CoreError::invalid("Type a name of 1 to 64 bytes."));
        }
        if passphrase.len() < apassy::vault::MIN_PASSPHRASE_BYTES {
            return Err(CoreError::invalid(format!(
                "The passphrase needs at least {} characters.",
                apassy::vault::MIN_PASSPHRASE_BYTES
            )));
        }
        self.close(Closing::Switch);
        let temp = self.paths.new_vault_file(&format!("{}", now()));
        let vault = Vault::create(&temp, passphrase)?;
        let mut vault = vault;
        vault.unlock(passphrase)?;
        let id = vault.sync_identity()?.vault_id;
        drop(vault);
        let file = self.paths.vault_file(&id);
        std::fs::rename(&temp, &file).map_err(|_| CoreError::io())?;
        let _ = std::fs::remove_file(sidecar(&temp));
        let entry = VaultEntry {
            id,
            name: name.to_owned(),
            sync_source: None,
            relay_url: None,
            team_id: None,
            device_id: None,
            added_at: now() as i64,
            pin: None,
            alt: Vec::new(),
            node_name: None,
        };
        {
            let mut list = guard(&self.list);
            list.put(entry.clone());
            list.save(&self.paths.data_dir)?;
        }
        self.select_relay()?;
        self.unlock(passphrase, false)?;
        Ok(entry)
    }
}

impl Core {
    /// Remove the files of a join that a crash ended between the adoption and the
    /// rename: `vaults/.new-*` and `sync/new-*.json`. The app process only, at start.
    fn clear_unfinished_joins(&self) {
        let dirs = [
            (self.paths.data_dir.join("vaults"), ".new-"),
            (self.paths.data_dir.join("sync"), "new-"),
        ];
        for (dir, prefix) in dirs {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let name = entry.file_name();
                if name.to_str().is_some_and(|name| name.starts_with(prefix))
                    && entry.file_type().is_ok_and(|kind| kind.is_file())
                {
                    let _ = std::fs::remove_file(entry.path());
                }
            }
        }
    }
}

/// The lock file next to a vault file.
pub(crate) fn sidecar(vault_file: &std::path::Path) -> PathBuf {
    let mut name = vault_file.as_os_str().to_os_string();
    name.push(".lock");
    PathBuf::from(name)
}

fn truncate(text: &str, max: usize) -> String {
    let mut end = text.len().min(max);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

/// An error answer (contract section 4).
pub fn error_answer(code: &'static str, message: &str) -> String {
    wire::error(&CoreError::new(code, message))
}
