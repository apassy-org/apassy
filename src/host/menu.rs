// Measurement only: a changed source file.
//! Vault status and credential search for the native Mac menu.

use std::cmp::Reverse;
use std::path::Path;

use serde::Serialize;

use super::Host;
use super::history::local_outcome;
use super::question_alerts::PanelPresence;
use crate::companion::crypto::sha256_hex;
use crate::contracts::CredentialKind;
use crate::history::log;
use crate::owner::model::{ModelError, ModelResult};
use crate::vault::{Vault, VaultErrorKind};
use crate::vaults;

const TODAY_LIMIT: usize = 5;

#[derive(Serialize)]
pub struct MenuSnapshot {
    vault: Option<MenuVault>,
    credentials: Option<usize>,
    today: Vec<TodayEntry>,
}

#[derive(Serialize)]
struct MenuVault {
    name: String,
    state: MenuVaultState,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum MenuVaultState {
    Locked,
    Unlocked,
}

#[derive(Serialize)]
struct TodayEntry {
    id: u64,
    at: u64,
    agent: Option<String>,
    credentials: Vec<String>,
    outcome: &'static str,
    device: Option<String>,
    production: bool,
}

#[derive(Serialize)]
pub struct QuickSearch {
    vault: String,
    session: String,
    results: Vec<QuickResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    clipboard_note: Option<&'static str>,
}

#[derive(Serialize)]
struct QuickResult {
    id: u64,
    name: String,
    kind: CredentialKind,
    variable: Option<String>,
    username: Option<String>,
    production: bool,
    revision: u64,
    /// The action that copies the one secret of the item. A file has none: the owner opens
    /// it in the app.
    #[serde(skip_serializing_if = "Option::is_none")]
    copy_label: Option<&'static str>,
}

impl Host {
    pub fn set_panel_presence(&self, event: PanelPresence) {
        if let Some(notifications) = &self.notifications {
            notifications.set_panel_presence(event);
        }
    }

    pub fn menu_snapshot(&self, since: u64) -> ModelResult<MenuSnapshot> {
        let session = self.session();
        let Some(path) = session.location() else {
            return Ok(MenuSnapshot {
                vault: None,
                credentials: None,
                today: Vec::new(),
            });
        };
        let name = self.menu_vault_name(path);
        if let Some(snapshot) = session
            .with_vault(|vault| {
                (!vault.is_locked()).then(|| {
                    let count = vault.active_item_count().map_err(|_| read_failure())?;
                    Ok::<_, ModelError>((count, recent(vault, since)))
                })
            })
            .flatten()
        {
            let (count, today) = snapshot?;
            return Ok(MenuSnapshot {
                vault: Some(MenuVault {
                    name,
                    state: MenuVaultState::Unlocked,
                }),
                credentials: Some(count),
                today,
            });
        }
        Ok(MenuSnapshot {
            vault: Some(MenuVault {
                name,
                state: MenuVaultState::Locked,
            }),
            credentials: None,
            today: Vec::new(),
        })
    }

    pub fn quick_search(&self, query: &str, limit: usize) -> ModelResult<QuickSearch> {
        if !(1..=20).contains(&limit) {
            return Err(failure("invalid_input", "Use a limit from 1 to 20."));
        }
        let session = self.session();
        let path = session
            .location()
            .ok_or_else(|| failure("no_vault", "Open a vault first."))?;
        let rows = session.search(query)?;
        let (token, results) = session
            .with_vault(|vault| {
                if vault.is_locked() {
                    return Err(failure("vault_locked", "Unlock the vault first."));
                }
                let archived = vault.archived_items().map_err(|_| read_failure())?;
                let mut results = Vec::new();
                for row in rows
                    .into_iter()
                    .filter(|row| !archived.contains_key(&row.id))
                {
                    let meta = match vault.details(row.id) {
                        Ok(meta) if meta.summary.revision == row.revision => meta,
                        Ok(_) => continue,
                        Err(error) if error.kind() == VaultErrorKind::NotFound => continue,
                        Err(_) => return Err(read_failure()),
                    };
                    let login = row.kind == CredentialKind::Login;
                    let username = if login
                        && meta
                            .fields
                            .iter()
                            .any(|field| field.name == "username" && !field.secret)
                    {
                        let value = vault
                            .reveal(row.id, "username")
                            .map_err(|_| read_failure())?;
                        let value = value.expose();
                        (!value.is_empty() && !crate::vault::is_setup_key_field("username", value))
                            .then(|| value.to_owned())
                    } else {
                        None
                    };
                    let file = row.kind == CredentialKind::Custom
                        && vault.is_file_item(row.id).map_err(|_| read_failure())?;
                    results.push(QuickResult {
                        id: row.id,
                        name: row.name,
                        kind: row.kind,
                        variable: vault
                            .env_binding(row.id)
                            .map_err(|_| read_failure())?
                            .map(|binding| binding.env_name),
                        username,
                        production: vault
                            .declaration(row.id)
                            .map_err(|_| read_failure())?
                            .is_some_and(|declaration| declaration.is_production()),
                        revision: row.revision,
                        copy_label: (!file).then_some(if login {
                            "Copy Password"
                        } else {
                            "Copy Secret"
                        }),
                    });
                    if results.len() == limit {
                        break;
                    }
                }
                Ok((sha256_hex(&vault.epoch()), results))
            })
            .ok_or_else(|| failure("no_vault", "Open a vault first."))??;
        Ok(QuickSearch {
            vault: self.menu_vault_name(path),
            session: token,
            results,
            clipboard_note: crate::clipboard::availability().err(),
        })
    }

    fn menu_vault_name(&self, path: &Path) -> String {
        self.registry()
            .find_path(path)
            .map_or_else(|| vaults::name_from_path(path), |entry| entry.name.clone())
    }
}

fn recent(vault: &Vault, since: u64) -> Vec<TodayEntry> {
    let (mut rows, _) = log::decision_rows(vault, 1, None);
    rows.retain(|row| row.at >= since);
    rows.sort_by_key(|row| Reverse((row.at, row.decision_log_id)));
    rows.truncate(TODAY_LIMIT);
    let (events, _) = log::decision_events(&rows, &Default::default());
    rows.into_iter()
        .zip(events)
        .map(|(row, event)| {
            let outcome = local_outcome(event.outcome);
            TodayEntry {
                id: row.decision_log_id,
                at: event.at,
                agent: event.agent,
                credentials: row
                    .items
                    .iter()
                    .filter_map(|id| {
                        vault
                            .details(*id)
                            .ok()
                            .map(|meta| log::clip(&meta.summary.title))
                    })
                    .collect(),
                outcome: outcome.code(),
                device: outcome.device().map(str::to_owned),
                production: event.production,
            }
        })
        .collect()
}

fn read_failure() -> ModelError {
    failure("internal", "Apassy could not read the vault.")
}

fn failure(code: &'static str, message: &'static str) -> ModelError {
    ModelError {
        code,
        message: message.to_owned(),
    }
}
