//! The vault registry and the last-used vault (ADR 0013).
use super::Host;
use crate::vaults::{self, Registry};
use std::path::PathBuf;

/// The vault list in the app.
pub(crate) struct VaultListState {
    /// The data directory: the list file and the default folder of new vaults.
    pub(crate) data_dir: PathBuf,
    /// Write each change to `<data dir>/vaults.json`. The window turns it on. Tests
    /// and `DesktopApp::new` keep the list in memory.
    // moves into Host in S1
    #[cfg_attr(not(feature = "desktop"), allow(dead_code))]
    pub(crate) persist: bool,
    pub(crate) registry: Registry,
    /// The entry of the open vault file.
    pub(crate) current: Option<String>,
    /// A listed vault whose file is missing. The start screen and a sheet offer to
    /// remove it from the list.
    pub(crate) missing: Option<String>,
    /// A note about the list, for example after a damaged list. It stays until the
    /// owner closes it.
    pub(crate) note: Option<String>,
}

impl Default for VaultListState {
    fn default() -> Self {
        Self {
            data_dir: crate::paths::data_dir(),
            persist: false,
            registry: Registry::new(),
            current: None,
            missing: None,
            note: None,
        }
    }
}

impl Host {
    /// Read the vault list of `data_dir`. A damaged list moves aside and a new one
    /// takes its place; the note says so. It never blocks the start.
    pub(crate) fn load_vault_list(&mut self, data_dir: PathBuf, persist: bool) -> Option<String> {
        let mut loaded = Registry::load(&data_dir);
        // A rebuilt list lost the sync setting of each vault. Link it again where the
        // state file proves the vault (ADR 0014).
        if let Some(note) = loaded.note.take() {
            let line = super::sync::relink_states(&data_dir, &mut loaded.registry);
            if line.is_some() && persist {
                let _ = loaded.registry.save(&data_dir);
            }
            loaded.note = Some(match line {
                Some(line) => format!("{note} {line}"),
                None => note,
            });
        }
        self.vault_list = VaultListState {
            data_dir,
            persist,
            registry: loaded.registry,
            note: loaded.note.clone(),
            ..VaultListState::default()
        };
        loaded.note
    }

    /// Open the vault that the owner used last, locked. The window then starts on the
    /// unlock screen. A missing file shows on the start screen.
    pub(crate) fn open_last_vault(&mut self) -> Result<Option<String>, String> {
        let Some(entry) = self.vault_list.registry.last_used().cloned() else {
            return Ok(None);
        };
        if !entry.path.is_file() {
            self.vault_list.missing = Some(entry.id);
            return Ok(None);
        }
        match self.session.open_file(&entry.path) {
            Ok(()) => Ok(Some(entry.id)),
            Err(err) => Err(format!(
                "Apassy cannot open “{}”. {}",
                entry.name, err.message
            )),
        }
    }

    pub(crate) fn mark_vault_opened(&mut self, id: &str) {
        let list = &mut self.vault_list;
        let _ = list.registry.mark_opened(id, vaults::now());
        list.current = Some(id.to_owned());
        if list.missing.as_deref() == Some(id) {
            list.missing = None;
        }
    }
}
