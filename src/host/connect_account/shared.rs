//! The quiet time and signed endings of shared vaults.
use std::time::{Duration, Instant};

use crate::connect::ShareStatus;
use crate::host::devices::sync_words::problem;
use crate::host::sync::notices::ShareNotice;
use crate::host::sync_worker::UiStatus;
use crate::host::{Host, Topic};
use crate::sync::{RelaySync, SyncError};
use crate::vaults::RelayLink;

/// The lists are read again this long after a head of a key not verified yet first came,
/// then after twice the last wait.
pub(crate) const CHECK_FIRST: Duration = Duration::from_secs(30);
/// The longest wait between two reads for one head, and the quiet time of one head: for
/// this long it shows "Checking who shares this vault…" and no error.
pub(crate) const CHECK_QUIET: Duration = Duration::from_secs(600);
/// The most heads that the checks keep (the oldest go first).
const MAX_CHECKS: usize = 64;

/// One head of a shared store whose signer this device has not verified yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HeadCheck {
    pub(crate) team: String,
    /// The head hash (`RelaySync::unlisted_head`).
    pub(crate) head: String,
    /// When this device first met the head: the quiet time runs from it, once.
    pub(crate) since: Instant,
    /// When the lists were read for it last.
    pub(crate) read_at: Instant,
    /// The wait before the next read.
    pub(crate) wait: Duration,
}

/// The checks of the heads, which a lock does not reset.
#[derive(Debug, Default)]
pub(crate) struct HeadChecks {
    pub(crate) list: Vec<HeadCheck>,
}

impl HeadChecks {
    /// A sync of `team` met `head`, whose signer is not verified yet, at `now`. Returns
    /// whether the lists are due to be read again: at once for a new head, then after 30
    /// s, and after twice the last wait up to 10 minutes. A new head of the store starts
    /// its own quiet time; the same head keeps its first one.
    pub(crate) fn due(&mut self, team: &str, head: &str, now: Instant) -> bool {
        if let Some(check) = self
            .list
            .iter_mut()
            .find(|check| check.team == team && check.head == head)
        {
            if now.saturating_duration_since(check.read_at) < check.wait {
                return false;
            }
            check.read_at = now;
            check.wait = (check.wait * 2).min(CHECK_QUIET);
            return true;
        }
        self.list.retain(|check| check.team != team);
        if self.list.len() >= MAX_CHECKS {
            self.list.remove(0);
        }
        self.list.push(HeadCheck {
            team: team.to_owned(),
            head: head.to_owned(),
            since: now,
            read_at: now,
            wait: CHECK_FIRST,
        });
        true
    }

    /// Whether `team` is checking `head` within its quiet time at `now`.
    pub(crate) fn quiet(&self, team: &str, head: &str, now: Instant) -> bool {
        self.list.iter().any(|check| {
            check.team == team
                && check.head == head
                && now.saturating_duration_since(check.since) < CHECK_QUIET
        })
    }

    /// The stores within the quiet time of their head at `now`.
    #[cfg(feature = "desktop")]
    pub(crate) fn quiet_teams(&self, now: Instant) -> Vec<String> {
        self.list
            .iter()
            .filter(|check| now.saturating_duration_since(check.since) < CHECK_QUIET)
            .map(|check| check.team.clone())
            .collect()
    }

    /// A head of `team` passed: its check goes.
    pub(crate) fn passed(&mut self, team: &str) {
        self.list.retain(|check| check.team != team);
    }
}

/// Whether `status` is a refusal of a head whose signer the policy does not hold: the
/// device list is checked ([`SyncError::ChecksDeviceList`]), or a fresh list still refused
/// it ([`SyncError::UnknownSigner`], or a damaged copy for the current head itself).
/// Shared Vaults keys its quiet time on it, with the head of `RelaySync::unlisted_head`.
pub(crate) fn is_unlisted_signer(status: &UiStatus) -> bool {
    matches!(status, UiStatus::Damaged)
        || matches!(status, UiStatus::Problem(text) if matches!(
            problem(text),
            Some(SyncError::ChecksDeviceList | SyncError::UnknownSigner)
        ))
}

pub(crate) fn ended(status: &ShareStatus, team: &str) -> bool {
    status.left.iter().any(|left| left.team_id == team)
        || status
            .stores
            .iter()
            .any(|store| store.team_id == team && store.owner.is_some() && store.ended)
}

pub(crate) fn stop_syncing(host: &mut Host, id: &str, expected: &RelayLink, relay: &RelaySync) {
    let mut registry = host.registry().clone();
    let Some(entry) = registry.entry_mut(id) else {
        return;
    };
    if entry.sync_relay() != Some(expected) {
        return;
    }

    relay.pause();
    relay.set_account_signers(None);
    entry.sync = None;
    // Keep the vault and the sync state with its last known head. The signed
    // ending stops the old store again if a damaged registry needs repair.
    if registry.save(&host.vault_list.data_dir).is_ok() {
        host.vault_list.registry = registry;
        host.sync.worker.remove_status(id);
        if host.vault_list.current.as_deref() == Some(id) {
            host.sync_track_open_vault();
        } else {
            host.sync_send_list();
        }
    }
    if host.sync.notices.set_share(id, Some(ShareNotice::Ended)) {
        (host.waker)(Topic::Sync);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connect::LeftStore;
    use crate::sync::RelayConfig;
    use crate::vaults::SyncLink;

    #[test]
    fn a_signed_leave_stops_sync_and_keeps_the_local_vault() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.db");
        std::fs::write(&path, "Synthetic vault file").unwrap();
        let mut host = Host::idle();
        host.vault_list.data_dir = dir.path().to_owned();
        let id = host.vault_list.registry.add("Work", &path, 1).unwrap();
        let link = RelayLink::new("http://127.0.0.1:1", "test-store", 1);
        host.vault_list.registry.entry_mut(&id).unwrap().sync =
            Some(SyncLink::relay(&id, link.clone()));
        let relay = RelaySync::new(RelayConfig::in_data_dir(dir.path(), &path, &link.url, &id));
        let signed = ShareStatus {
            left: vec![LeftStore {
                team_id: link.team_id.clone(),
                owner: "test-owner".into(),
                device: "Test Mac".into(),
                here: false,
            }],
            ..ShareStatus::default()
        };
        assert!(ended(&signed, &link.team_id));
        assert!(!ended(&signed, "other-store"));

        stop_syncing(&mut host, &id, &link, &relay);
        assert!(host.registry().get(&id).unwrap().sync.is_none());
        let registry = crate::vaults::Registry::read(dir.path()).unwrap().unwrap();
        assert!(registry.get(&id).unwrap().sync.is_none());
        assert_eq!(
            std::fs::read_to_string(path).unwrap(),
            "Synthetic vault file"
        );
        assert!(host.sync_notices().get(&id).unwrap().share == Some(ShareNotice::Ended));
    }
}
