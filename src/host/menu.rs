//! Vault status for the native Mac menu bar window.

use serde::Serialize;

use super::Host;
use super::question_alerts::PanelPresence;
use crate::owner::model::ModelResult;
use crate::vaults;

#[derive(Serialize)]
pub struct MenuSnapshot {
    vault: Option<MenuVault>,
    credentials: Option<usize>,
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

impl Host {
    pub fn set_panel_presence(&self, event: PanelPresence) {
        if let Some(notifications) = &self.notifications {
            notifications.set_panel_presence(event);
        }
    }

    pub fn menu_snapshot(&self) -> ModelResult<MenuSnapshot> {
        let session = self.session();
        let Some(path) = session.location() else {
            return Ok(MenuSnapshot {
                vault: None,
                credentials: None,
            });
        };
        let name = self
            .registry()
            .find_path(path)
            .map_or_else(|| vaults::name_from_path(path), |entry| entry.name.clone());
        let credentials = if session.is_locked() {
            None
        } else {
            let count = session.search("").and_then(|rows| {
                let archived = session.archived()?;
                Ok(rows
                    .iter()
                    .filter(|row| !archived.contains_key(&row.id))
                    .count())
            });
            // The vault lease can expire while the count is read.
            if session.is_locked() {
                None
            } else {
                Some(count?)
            }
        };
        let state = if credentials.is_some() {
            MenuVaultState::Unlocked
        } else {
            MenuVaultState::Locked
        };
        Ok(MenuSnapshot {
            vault: Some(MenuVault { name, state }),
            credentials,
        })
    }
}
