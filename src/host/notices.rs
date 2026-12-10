//! Result notices from host services for the current vault session.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use serde::Serialize;

use super::{Topic, Waker};
use crate::broker::approvals::shown_path;

const LIMIT: usize = 5;
const MAX_CHARACTERS: usize = 500;
type Epoch = [u8; 32];

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NoticeKind {
    Info,
    Warning,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Notice {
    pub id: u64,
    pub source: &'static str,
    pub kind: NoticeKind,
    pub text: String,
}

struct State {
    waker: Waker,
    epoch: Option<Epoch>,
    stopped: bool,
    next_id: u64,
    entries: Vec<Notice>,
}

/// Access to the list. Use `at_epoch` to get a handle that can post.
#[derive(Clone)]
pub struct NoticeDesk(Arc<Mutex<State>>);

impl NoticeDesk {
    pub(super) fn new(waker: Waker) -> Self {
        Self(Arc::new(Mutex::new(State {
            waker,
            epoch: None,
            stopped: false,
            next_id: 1,
            entries: Vec::new(),
        })))
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn set_waker(&self, waker: Waker) {
        self.state().waker = waker;
    }

    pub fn at_epoch(&self) -> NoticePoster {
        NoticePoster {
            desk: self.clone(),
            epoch: self.state().epoch,
        }
    }

    /// The newest notice is first.
    pub fn list(&self) -> Vec<Notice> {
        self.state().entries.iter().rev().cloned().collect()
    }

    pub fn dismiss(&self, id: u64) {
        self.change(|state| {
            let Some(index) = state.entries.iter().position(|entry| entry.id == id) else {
                return false;
            };
            state.entries.remove(index);
            true
        });
    }

    pub(super) fn set_epoch(&self, epoch: Option<Epoch>) {
        self.change(|state| {
            if state.stopped || state.epoch == epoch {
                return false;
            }
            state.epoch = epoch;
            state.clear()
        });
    }

    pub fn shutdown(&self) {
        self.change(|state| {
            state.stopped = true;
            state.epoch = None;
            state.clear()
        });
    }

    fn change(&self, update: impl FnOnce(&mut State) -> bool) {
        let waker = {
            let mut state = self.state();
            update(&mut state).then(|| state.waker.clone())
        };
        if let Some(waker) = waker {
            waker(Topic::Notices);
        }
    }
}

impl State {
    fn clear(&mut self) -> bool {
        let changed = !self.entries.is_empty();
        self.entries.clear();
        changed
    }
}

/// Keep this handle with the original request, including if its work moves to
/// another thread.
#[derive(Clone)]
pub struct NoticePoster {
    desk: NoticeDesk,
    epoch: Option<Epoch>,
}

impl NoticePoster {
    pub fn post(&self, source: &'static str, kind: NoticeKind, text: impl Into<String>) {
        let Some(epoch) = self.epoch else {
            return;
        };
        let text = text.into();
        let end = text
            .char_indices()
            .nth(MAX_CHARACTERS)
            .map_or(text.len(), |(index, _)| index);
        let text = shown_path(&text[..end], MAX_CHARACTERS);
        self.desk.change(|state| {
            if state.epoch != Some(epoch)
                || state
                    .entries
                    .iter()
                    .any(|entry| entry.source == source && entry.kind == kind && entry.text == text)
            {
                return false;
            }
            let id = state.next_id;
            let Some(next_id) = id.checked_add(1) else {
                return false;
            };
            state.next_id = next_id;
            if state.entries.len() == LIMIT {
                let index = state
                    .entries
                    .iter()
                    .position(|entry| entry.kind == NoticeKind::Info)
                    .unwrap_or(0);
                state.entries.remove(index);
            }
            state.entries.push(Notice {
                id,
                source,
                kind,
                text,
            });
            true
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(target_os = "macos")]
    use crate::host::Host;
    use std::{sync::mpsc, thread, time::Duration};

    fn desk() -> NoticeDesk {
        let desk = NoticeDesk::new(Arc::new(|_| {}));
        desk.set_epoch(Some([1; 32]));
        desk
    }

    #[test]
    fn keeps_five_and_evicts_the_oldest_info_first() {
        let desk = desk();
        let notices = desk.at_epoch();
        notices.post("cli", NoticeKind::Warning, "Warning 1");
        notices.post("cli", NoticeKind::Info, "Info 1");
        notices.post("cli", NoticeKind::Info, "Info 2");
        for number in 2..=4 {
            notices.post("cli", NoticeKind::Warning, format!("Warning {number}"));
        }
        let ids = || {
            desk.list()
                .iter()
                .map(|notice| notice.id)
                .collect::<Vec<_>>()
        };
        assert_eq!(ids(), [6, 5, 4, 3, 1]);
        notices.post("cli", NoticeKind::Warning, "Warning 5");
        assert_eq!(ids(), [7, 6, 5, 4, 1]);
        notices.post("cli", NoticeKind::Warning, "Warning 6");
        assert_eq!(ids(), [8, 7, 6, 5, 4]);
    }

    #[test]
    fn skips_duplicates_until_dismissed() {
        let desk = desk();
        let notices = desk.at_epoch();
        notices.post("cli", NoticeKind::Info, "Added");
        notices.post("cli", NoticeKind::Info, "Added");
        assert_eq!(desk.list().len(), 1);
        notices.post("browser", NoticeKind::Info, "Added");
        notices.post("cli", NoticeKind::Warning, "Added");
        let entries = desk.list();
        assert_eq!(entries.len(), 3);
        desk.dismiss(entries[2].id);
        notices.post("cli", NoticeKind::Info, "Added");
        assert_eq!(desk.list().len(), 3);
        assert!(desk.list()[0].id > entries[0].id);
    }

    #[test]
    fn makes_hidden_characters_visible_and_cuts_at_a_character_boundary() {
        let desk = desk();
        desk.at_epoch().post(
            "browser",
            NoticeKind::Info,
            format!("A\u{202e}\n\u{200b}{}z", "é".repeat(496)),
        );
        assert_eq!(desk.list()[0].text, format!("A???{}", "é".repeat(496)));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn host_lock_vault_change_and_shutdown_clear_notices() {
        let data = tempfile::tempdir().unwrap();
        let mut host = Host::idle();
        host.load_vault_list(data.path().to_path_buf(), false);
        let passphrase = "synthetic-passphrase";
        let desk = host.notices().clone();
        let locked = desk.at_epoch();

        host.create_vault("A", passphrase.to_owned().into(), false)
            .unwrap();
        let first = desk.at_epoch();
        first.post("cli", NoticeKind::Info, "Vault A");
        assert_eq!(desk.list().len(), 1);
        host.lock().unwrap();
        assert!(desk.list().is_empty());
        first.post("cli", NoticeKind::Info, "Stale after lock");
        assert!(desk.list().is_empty());

        host.unlock_vault(passphrase).unwrap();
        first.post("cli", NoticeKind::Info, "Stale after unlock");
        locked.post("cli", NoticeKind::Info, "Started while locked");
        assert!(desk.list().is_empty());
        let unlocked = desk.at_epoch();
        unlocked.post("cli", NoticeKind::Warning, "Vault A again");
        assert_eq!(desk.list().len(), 1);

        host.create_vault("B", passphrase.to_owned().into(), false)
            .unwrap();
        unlocked.post("cli", NoticeKind::Warning, "Stale after vault change");
        assert!(desk.list().is_empty());
        let second = desk.at_epoch();
        second.post("cli", NoticeKind::Warning, "Vault B");
        assert_eq!(desk.list().len(), 1);
        host.shutdown();
        second.post("cli", NoticeKind::Warning, "Stale after shutdown");
        assert!(desk.list().is_empty());
    }

    #[test]
    fn post_from_worker_wakes_once_with_the_list_lock_released() {
        let desk = desk();
        let (wake, received) = mpsc::channel();
        let weak = Arc::downgrade(&desk.0);
        desk.set_waker(Arc::new(move |topic| {
            let state = weak.upgrade().unwrap();
            let state = state
                .try_lock()
                .expect("The waker must run outside the desk lock");
            wake.send((topic, state.entries.len())).unwrap();
        }));
        let notices = desk.at_epoch();
        thread::spawn(move || {
            notices.post("autofill", NoticeKind::Warning, "Saved");
            notices.post("autofill", NoticeKind::Warning, "Saved");
        })
        .join()
        .unwrap();
        assert_eq!(
            received.recv_timeout(Duration::from_secs(1)).unwrap(),
            (Topic::Notices, 1)
        );
        assert!(received.try_recv().is_err());
    }
}
