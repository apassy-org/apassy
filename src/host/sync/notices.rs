//! Sync results for the native host. The egui window reads its own events.
use std::collections::BTreeMap;
use std::sync::PoisonError;

use crate::host::sync_worker::SyncEvent;
use crate::host::{Host, Topic};
use crate::sync::SyncOutcome;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ShareNotice {
    Shared,
    Checking,
    Waiting,
    Ended,
}

#[derive(Default, PartialEq, Eq)]
pub struct SyncNotice {
    pub outcome: Option<SyncOutcome>,
    pub failure: Option<String>,
    pub damaged: bool,
    pub needs_passphrase: bool,
    pub share: Option<ShareNotice>,
}

#[derive(Default)]
pub struct SyncNotices {
    vaults: BTreeMap<String, SyncNotice>,
}

impl SyncNotices {
    pub fn get(&self, id: &str) -> Option<&SyncNotice> {
        self.vaults.get(id)
    }

    pub(crate) fn set_share(&mut self, id: &str, share: Option<ShareNotice>) -> bool {
        let notice = self.vaults.entry(id.to_owned()).or_default();
        std::mem::replace(&mut notice.share, share) != share
    }

    fn apply(&mut self, event: SyncEvent) -> (bool, bool) {
        let (id, change) = match &event {
            SyncEvent::Synced { id, outcome } => (
                id,
                outcome
                    .merge
                    .as_ref()
                    .is_some_and(|merge| merge.changed_local()),
            ),
            SyncEvent::Failure { id, .. }
            | SyncEvent::Damaged(id)
            | SyncEvent::NeedsPassphrase(id) => (id, false),
        };
        let notice = self.vaults.entry(id.clone()).or_default();
        let changed = match event {
            SyncEvent::Synced { outcome, .. } => {
                let changed = notice.damaged
                    || notice.needs_passphrase
                    || notice.failure.is_some()
                    || notice.outcome.as_ref() != Some(&outcome);
                notice.outcome = Some(outcome);
                notice.failure = None;
                notice.damaged = false;
                notice.needs_passphrase = false;
                changed
            }
            SyncEvent::Failure { text, .. } => {
                if notice.failure.as_ref() == Some(&text) {
                    false
                } else {
                    notice.failure = Some(text);
                    true
                }
            }
            SyncEvent::Damaged(_) => !std::mem::replace(&mut notice.damaged, true),
            SyncEvent::NeedsPassphrase(_) => !std::mem::replace(&mut notice.needs_passphrase, true),
        };
        (changed, change)
    }
}

impl Host {
    pub fn sync_notices(&self) -> &SyncNotices {
        &self.sync.notices
    }

    pub(crate) fn read_sync_events(&mut self) {
        let mut sync_changed = false;
        let mut items_changed = false;
        let mut apply = |event| {
            let (sync, items) = self.sync.notices.apply(event);
            sync_changed |= sync;
            items_changed |= items;
        };
        for event in self.sync.worker.take_events() {
            apply(event);
        }
        let (id, outcome, failure) = {
            let mut hook = self
                .sync
                .hook
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            (
                hook.result_id.take(),
                hook.outcome.take(),
                hook.failure.take(),
            )
        };
        if let Some(id) = id {
            if let Some(outcome) = outcome {
                self.sync.worker.reset();
                apply(SyncEvent::Synced {
                    id: id.clone(),
                    outcome,
                });
            }
            if let Some(text) = failure {
                apply(SyncEvent::Failure { id, text });
            }
        }
        self.sync
            .notices
            .vaults
            .retain(|id, _| self.vault_list.registry.get(id).is_some());
        if sync_changed {
            (self.waker)(Topic::Sync);
        }
        if items_changed {
            (self.waker)(Topic::Items);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_services_host_drains_worker_and_before_lock_events() {
        let dir = tempfile::tempdir().unwrap();
        let mut host = Host::idle();
        let id = host
            .vault_list
            .registry
            .add("Work", &dir.path().join("vault.db"), 1)
            .unwrap();
        let queue = |host: &Host| {
            host.sync
                .worker
                .queue_event_for_test(SyncEvent::NeedsPassphrase(id.clone()))
        };
        queue(&host);
        {
            let mut hook = host.sync.hook.lock().unwrap();
            hook.result_id = Some(id.clone());
            hook.failure = Some("Test failure".to_owned());
        }

        host.poll();
        assert_eq!(host.sync.worker.take_events().len(), 1);
        assert!(host.sync.hook.lock().unwrap().failure.is_some());
        assert!(host.sync_notices().get(&id).is_none());
        queue(&host);

        host.sync.services = true;
        host.poll();
        assert!(host.sync.worker.take_events().is_empty());
        assert!(host.sync.hook.lock().unwrap().failure.is_none());
        let notice = host.sync_notices().get(&id).unwrap();
        assert!(notice.needs_passphrase);
        assert_eq!(notice.failure.as_deref(), Some("Test failure"));
    }
}
