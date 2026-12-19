//! What makes a question hard to miss (ALERT-01): the bookkeeping of the notification
//! center for the questions of this computer and of the other computers of the account.
//!
//! - Each question gets one "Approval waiting" notification, once per computer: a
//!   question of this computer by its run, a question of another computer by its `qid`
//!   ([`remote_key`]). A lock and an unlock list the questions of the other computers
//!   again; a question that was announced is not announced again.
//! - The native Mac panel holds local alerts while it is visible. Later starts a
//!   two-minute wait, and a screen lock permits an alert immediately.
//! - One reminder about [`REMINDER_BEFORE`] before the wait ends, when the question was
//!   announced at least [`REMINDER_GAP`] before that.
//! - Questions that end with no answer count as missed until the owner looks at
//!   Decisions. One "N questions expired" notification comes at most every
//!   [`EXPIRED_EVERY`], and only when the count grew since the last one.
//! - A request that finds the vault locked gets one notification, then at most one every
//!   [`LOCKED_EVERY`] while requests keep coming, until the vault unlocks.
//!
//! This module decides only *when*. The text of every notification is fixed in the
//! notifier: the only inputs are the agent name and a count (goal item N2). Nothing here
//! can answer a question (N4). Times are Unix seconds, passed in, so the tests need no
//! clock.

use std::collections::BTreeMap;

use crate::host::inbox::EventKey;

/// The reminder comes this long before the wait of a question ends.
pub const REMINDER_BEFORE: u64 = 60;
/// A question announced less than this long before its reminder time gets no reminder:
/// its first notification has just come.
pub const REMINDER_GAP: u64 = 60;
const PANEL_HIDDEN_BANNER: u64 = 120;
/// The shortest time between two "N questions expired" notifications.
pub const EXPIRED_EVERY: u64 = 10 * 60;
/// The shortest time between two "Apassy is locked" notifications while agents ask.
pub const LOCKED_EVERY: u64 = 5 * 60;
/// A question of another computer that leaves the list this close to its end (or later)
/// ran out of time. One that leaves earlier was answered or ended elsewhere.
const EXPIRY_SLACK: u64 = 5;
/// While the owner looked at Decisions this recently, a question that ends was seen. The
/// window repaints each second while a question waits, and the watcher looks each second.
const LOOKING_FOR: u64 = 5;
/// The most missed questions one notification counts (the notifier's limit).
const MAX_COUNT: u32 = crate::native::MAX_EXPIRED_COUNT;
/// The most questions of each kind the bookkeeping keeps (the relay lists at most 100).
const MAX_TRACKED: usize = 512;

/// The key of a question of another computer: the first 8 bytes of the SHA-256 of its
/// `qid`. It stays the same when a lock and an unlock list the question again under
/// another number of the window.
pub fn remote_key(qid: &str) -> u64 {
    let digest = crate::companion::crypto::sha256_hex(qid.as_bytes());
    u64::from_str_radix(&digest[..16], 16).unwrap_or(0)
}

/// What the notification center keeps of a question of another computer: the key of its
/// `qid`, the agent name, its end, and whether this computer answered it. Nothing else
/// of the card: no command, purpose, request, credential, or project (N2).
pub fn open_remote(question: &crate::questions::RemoteQuestion) -> OpenQuestion {
    OpenQuestion {
        key: EventKey::Remote(remote_key(&question.question.record.qid)),
        agent: question.question.run.agent.clone(),
        ends_at: question.expires_at(),
        answered_here: question.sent.is_some(),
    }
}

/// [`open_remote`] for a credential request of another computer (ADR 0049): the key of
/// its `qid`, the agent name, and its end. Nothing else of the card: no credential name,
/// purpose, field, or value (N2).
pub fn open_remote_credential(request: &crate::questions::RemoteCredential) -> OpenQuestion {
    OpenQuestion {
        key: EventKey::Remote(remote_key(request.qid())),
        agent: request.card.card.agent.name.clone(),
        ends_at: request.expires_at(),
        answered_here: request.sent.is_some(),
    }
}

pub fn open_remote_access(request: &crate::questions::worker::RemoteAccess) -> OpenQuestion {
    let card = &request.card.card;
    OpenQuestion {
        key: EventKey::Remote(remote_key(&card.qid)),
        agent: card.agent.name.clone(),
        ends_at: card.expires_at,
        answered_here: request.answer_state
            != crate::questions::worker::RemoteAccessAnswerState::Open,
    }
}

/// A question that waits now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenQuestion {
    /// [`EventKey::Run`] for this computer, [`EventKey::Remote`] for another one.
    pub key: EventKey,
    /// The agent name, as the question card shows it.
    pub agent: String,
    /// When its wait ends (Unix seconds).
    pub ends_at: u64,
    /// This computer sent an answer to it (a question of another computer): no reminder,
    /// and its end is not a missed question.
    pub answered_here: bool,
}

/// A notification that the center posts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Alert {
    /// "Approval waiting": the first notification of a question.
    Waiting { key: EventKey, agent: String },
    /// The reminder of a question. It replaces its first notification.
    Reminder { key: EventKey, agent: String },
    /// "N questions expired".
    Expired { count: u32 },
}

#[derive(Debug, Clone)]
struct Seen {
    first: u64,
    ends_at: u64,
    reminded: bool,
    answered_here: bool,
    /// Still in the list of the last pass. A question of another computer that leaves
    /// stays known until its end, so a new listing does not announce it again.
    listed: bool,
}

/// An event from the native Mac request panel or the screen lock observer.
#[derive(Debug, Clone, Copy, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PanelPresence {
    Shown,
    Hidden,
    Later,
    ScreenLocked,
    ScreenUnlocked,
}

#[derive(Debug, Default, Clone, Copy)]
enum Presence {
    #[default]
    Unknown,
    Shown,
    Hidden {
        since: u64,
    },
    ScreenLocked,
}

impl Presence {
    fn permits_alert(self, now: u64, ends_at: u64) -> bool {
        let waiting = ends_at > now;
        match self {
            Self::Unknown => true,
            Self::Shown => false,
            Self::Hidden { since } => waiting && now.saturating_sub(since) > PANEL_HIDDEN_BANNER,
            Self::ScreenLocked => waiting,
        }
    }
}

/// The state of the alerts of one notification center.
#[derive(Debug, Default)]
pub struct QuestionAlerts {
    local: BTreeMap<EventKey, Seen>,
    remote: BTreeMap<EventKey, Seen>,
    panel: Presence,
    screen_locked: bool,
    /// The total of timed-out questions of the queue at the last look.
    timed_out: Option<u64>,
    /// Questions that ended with no answer since the owner last looked at Decisions.
    missed: u32,
    /// `missed` when the last "N questions expired" went out (0: none is shown).
    told: u32,
    last_summary: Option<u64>,
    /// When the owner last looked at Decisions.
    looked_at: Option<u64>,
    /// The total of refusals for a locked vault at the last look.
    locked_total: Option<u64>,
    /// When the last "Apassy is locked" went out, in this locked period.
    locked_told: Option<u64>,
}

impl QuestionAlerts {
    pub fn set_panel_presence(&mut self, now: u64, event: PanelPresence) {
        match event {
            PanelPresence::Shown => self.panel = Presence::Shown,
            PanelPresence::Hidden => {
                // Start the fallback timer at launch. A later close keeps the
                // timer from Later, if the owner used it.
                if matches!(self.panel, Presence::Unknown) {
                    self.panel = Presence::Hidden { since: now };
                }
            }
            PanelPresence::Later => self.panel = Presence::Hidden { since: now },
            PanelPresence::ScreenLocked => self.screen_locked = true,
            PanelPresence::ScreenUnlocked => self.screen_locked = false,
        }
    }

    fn presence(&self) -> Presence {
        if self.screen_locked {
            Presence::ScreenLocked
        } else {
            self.panel
        }
    }

    /// The questions of this computer that wait now. Returns the new ones and the
    /// reminders that are due.
    pub fn local(&mut self, now: u64, open: &[OpenQuestion]) -> Vec<Alert> {
        let presence = self.presence();
        let alerts = step(&mut self.local, now, open, |question| {
            presence.permits_alert(now, question.ends_at)
        });
        // A question of this computer that leaves is forgotten: the queue counts its
        // timeout ([`Self::timed_out`]), and its run ID never comes back.
        self.local.retain(|_, seen| seen.listed);
        alerts
    }

    /// Recheck a local alert that waited for the sender. If the panel reopened,
    /// make the question eligible to alert again as soon as the gate permits it.
    pub(crate) fn hold_local_delivery(&mut self, now: u64, key: EventKey, reminder: bool) -> bool {
        let presence = self.presence();
        if matches!(presence, Presence::Unknown) {
            return false;
        }
        let Some(seen) = self.local.get_mut(&key) else {
            return true;
        };
        if reminder && !seen.reminded {
            return true;
        }
        if presence.permits_alert(now, seen.ends_at) {
            return false;
        }
        if reminder {
            seen.reminded = false;
        } else {
            self.local.remove(&key);
        }
        true
    }

    /// The questions of the other computers that wait now, or `None` when this computer
    /// cannot list them (the vault is locked, or the questions are off). Returns the new
    /// ones and the reminders that are due. A question that leaves the list at its end,
    /// with no answer from this computer, counts as missed.
    pub fn remote(&mut self, now: u64, open: Option<&[OpenQuestion]>) -> Vec<Alert> {
        let Some(open) = open else {
            // No list is not an end: keep what was announced as the last list left it,
            // so the next listing does not announce it again, and count nothing.
            self.remote.retain(|_, seen| seen.ends_at > now);
            return Vec::new();
        };
        let before: Vec<(EventKey, bool)> = self
            .remote
            .iter()
            .map(|(key, seen)| (*key, seen.listed))
            .collect();
        let alerts = step(&mut self.remote, now, open, |_| true);
        let looking = self.looking(now);
        let mut ended = 0u32;
        for (key, was_listed) in before {
            let Some(seen) = self.remote.get(&key) else {
                continue;
            };
            if was_listed
                && !seen.listed
                && !seen.answered_here
                && now.saturating_add(EXPIRY_SLACK) >= seen.ends_at
            {
                ended += 1;
            }
        }
        if !looking {
            self.missed = self.missed.saturating_add(ended);
        }
        self.remote
            .retain(|_, seen| seen.listed || seen.ends_at > now);
        alerts
    }

    /// The total of questions of this computer that timed out (the approval queue counts
    /// them). The first look takes the total as history.
    pub fn timed_out(&mut self, now: u64, total: u64) {
        let ended = self.timed_out.map_or(0, |last| total.saturating_sub(last));
        self.timed_out = Some(total);
        if ended > 0 && !self.looking(now) {
            let ended = u32::try_from(ended).unwrap_or(u32::MAX);
            self.missed = self.missed.saturating_add(ended);
        }
    }

    /// "N questions expired" when it is due: more questions were missed since the last
    /// one, and the last one is at least [`EXPIRED_EVERY`] old.
    pub fn summary(&mut self, now: u64) -> Option<Alert> {
        if self.missed <= self.told {
            return None;
        }
        if self
            .last_summary
            .is_some_and(|last| now < last.saturating_add(EXPIRED_EVERY))
        {
            return None;
        }
        self.told = self.missed;
        self.last_summary = Some(now);
        Some(Alert::Expired {
            count: self.missed.min(MAX_COUNT),
        })
    }

    /// The owner looks at Decisions now: the missed questions are seen. Returns true when
    /// an "N questions expired" notification is shown and can go.
    pub fn looked(&mut self, now: u64) -> bool {
        self.looked_at = Some(now);
        let shown = self.told > 0;
        self.missed = 0;
        self.told = 0;
        shown
    }

    /// The questions of the other computers that the last list had and that have not
    /// ended yet. While no list comes (an unlock, a relay error), their notifications stay.
    pub fn remote_open(&self, now: u64) -> Vec<EventKey> {
        self.remote
            .iter()
            .filter(|(_, seen)| seen.listed && seen.ends_at > now)
            .map(|(key, _)| *key)
            .collect()
    }

    /// The questions that ended with no answer since the owner last looked at Decisions.
    pub fn missed(&self) -> u32 {
        self.missed
    }

    /// The total of requests that found the vault locked (the approval queue counts
    /// them). Returns true when "Apassy is locked" is due. The first look takes the
    /// total as history.
    pub fn locked(&mut self, now: u64, total: u64) -> bool {
        let Some(last) = self.locked_total.replace(total) else {
            return false;
        };
        if total <= last {
            return false;
        }
        if self
            .locked_told
            .is_some_and(|told| now < told.saturating_add(LOCKED_EVERY))
        {
            return false;
        }
        self.locked_told = Some(now);
        true
    }

    /// The total of refusals for a locked vault, taken as history: the vault is open, so
    /// none of them is for now.
    pub fn locked_history(&mut self, total: u64) {
        self.locked_total = Some(total);
    }

    /// The vault is unlocked. Returns true when an "Apassy is locked" notification is
    /// shown and can go. The next locked period notifies at once again.
    pub fn unlocked(&mut self) -> bool {
        self.locked_told.take().is_some()
    }

    fn looking(&self, now: u64) -> bool {
        self.looked_at
            .is_some_and(|at| now <= at.saturating_add(LOOKING_FOR))
    }
}

/// Mark what `open` lists, announce what is new, and give the reminders that are due.
fn step(
    known: &mut BTreeMap<EventKey, Seen>,
    now: u64,
    open: &[OpenQuestion],
    can_announce: impl Fn(&OpenQuestion) -> bool,
) -> Vec<Alert> {
    for seen in known.values_mut() {
        seen.listed = false;
    }
    let mut alerts = Vec::new();
    for question in open {
        if let Some(seen) = known.get_mut(&question.key) {
            seen.listed = true;
            seen.ends_at = question.ends_at;
            seen.answered_here |= question.answered_here;
            if !seen.reminded
                && !seen.answered_here
                && question.ends_at > now
                && question.ends_at.saturating_sub(now) <= REMINDER_BEFORE
                && now >= seen.first.saturating_add(REMINDER_GAP)
                && can_announce(question)
            {
                seen.reminded = true;
                alerts.push(Alert::Reminder {
                    key: question.key,
                    agent: question.agent.clone(),
                });
            }
            continue;
        }
        if known.len() >= MAX_TRACKED || !can_announce(question) {
            continue;
        }
        known.insert(
            question.key,
            Seen {
                first: now,
                ends_at: question.ends_at,
                reminded: false,
                answered_here: question.answered_here,
                listed: true,
            },
        );
        if !question.answered_here {
            alerts.push(Alert::Waiting {
                key: question.key,
                agent: question.agent.clone(),
            });
        }
    }
    alerts
}

#[cfg(test)]
mod tests {
    use super::*;

    fn local(id: u64, ends_at: u64) -> OpenQuestion {
        OpenQuestion {
            key: EventKey::Run(id),
            agent: "Claude Code".to_owned(),
            ends_at,
            answered_here: false,
        }
    }

    fn remote(qid: &str, ends_at: u64) -> OpenQuestion {
        OpenQuestion {
            key: EventKey::Remote(remote_key(qid)),
            agent: "Codex".to_owned(),
            ends_at,
            answered_here: false,
        }
    }

    fn waiting(alerts: &[Alert]) -> Vec<EventKey> {
        alerts
            .iter()
            .filter_map(|alert| match alert {
                Alert::Waiting { key, .. } => Some(*key),
                _ => None,
            })
            .collect()
    }

    fn reminders(alerts: &[Alert]) -> Vec<EventKey> {
        alerts
            .iter()
            .filter_map(|alert| match alert {
                Alert::Reminder { key, .. } => Some(*key),
                _ => None,
            })
            .collect()
    }

    /// Item 1: a question of another computer is announced once on this computer, also
    /// when a lock and an unlock list it again, and each new question once.
    #[test]
    fn a_remote_question_is_announced_once_per_computer() {
        let mut alerts = QuestionAlerts::default();
        let a = remote("qid-a", 1300);
        let first = alerts.remote(1000, Some(std::slice::from_ref(&a)));
        assert_eq!(waiting(&first), vec![a.key]);
        assert!(
            alerts
                .remote(1001, Some(std::slice::from_ref(&a)))
                .is_empty()
        );
        // A lock: no list. Nothing ends, nothing is counted.
        assert!(alerts.remote(1002, None).is_empty());
        assert_eq!(alerts.missed(), 0);
        // The unlock lists it again: no second notification.
        assert!(
            alerts
                .remote(1010, Some(std::slice::from_ref(&a)))
                .is_empty()
        );
        // A second question gets its own one.
        let b = remote("qid-b", 1400);
        let next = alerts.remote(1011, Some(&[a.clone(), b.clone()]));
        assert_eq!(waiting(&next), vec![b.key]);
        // The key is the qid's, not the window's number.
        assert_eq!(remote_key("qid-a"), remote_key("qid-a"));
        assert_ne!(remote_key("qid-a"), remote_key("qid-b"));
    }

    /// Item 1: without a list (an unlock before the first list, a relay error) the
    /// notifications of the last list stay until their questions end; a question that
    /// left the list early does not stay.
    #[test]
    fn without_a_list_the_last_listed_questions_stay() {
        let mut alerts = QuestionAlerts::default();
        let a = remote("qid-a", 1300);
        let b = remote("qid-b", 1300);
        alerts.remote(1000, Some(&[a.clone(), b.clone()]));
        alerts.remote(1010, Some(std::slice::from_ref(&a)));
        assert!(alerts.remote(1020, None).is_empty());
        assert_eq!(alerts.remote_open(1020), vec![a.key]);
        assert!(alerts.remote_open(1300).is_empty(), "it ended");
        assert_eq!(alerts.missed(), 0);
    }

    /// Item 1: the questions of this computer: one notification each, while they wait.
    #[test]
    fn a_local_question_is_announced_once() {
        let mut alerts = QuestionAlerts::default();
        let run = local(7, 1300);
        assert_eq!(
            waiting(&alerts.local(1000, std::slice::from_ref(&run))),
            vec![run.key]
        );
        assert!(alerts.local(1001, std::slice::from_ref(&run)).is_empty());
        assert!(alerts.local(1002, &[]).is_empty());
        let next = local(8, 1400);
        assert_eq!(
            waiting(&alerts.local(1003, std::slice::from_ref(&next))),
            vec![next.key]
        );
    }

    #[test]
    fn a_shown_panel_holds_local_alerts_but_leaves_remote_alerts_due() {
        let mut alerts = QuestionAlerts::default();
        alerts.set_panel_presence(1000, PanelPresence::Shown);
        let run = [local(7, 1300)];
        assert!(alerts.local(1000, &run).is_empty());
        assert!(alerts.local(1240, &run).is_empty());
        let other = [remote("qid-other", 1300)];
        assert_eq!(waiting(&alerts.remote(1000, Some(&other))), [other[0].key]);
    }

    #[test]
    fn a_panel_hidden_at_start_allows_a_banner_after_the_delay() {
        let mut alerts = QuestionAlerts::default();
        let run = [local(7, 1300)];
        alerts.set_panel_presence(1000, PanelPresence::Hidden);
        assert!(alerts.local(1000, &run).is_empty());
        assert!(alerts.local(1120, &run).is_empty());
        assert_eq!(waiting(&alerts.local(1121, &run)), [run[0].key]);
        assert!(alerts.local(1122, &run).is_empty());
    }

    #[test]
    fn later_waits_two_minutes_and_keeps_the_normal_reminder() {
        let mut alerts = QuestionAlerts::default();
        let run = [local(7, 1300)];
        alerts.set_panel_presence(1000, PanelPresence::Shown);
        assert!(alerts.local(1000, &run).is_empty());
        alerts.set_panel_presence(1001, PanelPresence::Later);
        alerts.set_panel_presence(1002, PanelPresence::Hidden);
        assert!(alerts.local(1120, &run).is_empty());
        assert!(alerts.local(1121, &run).is_empty());
        assert_eq!(waiting(&alerts.local(1122, &run)), [run[0].key]);
        assert!(alerts.local(1123, &run).is_empty());
        assert!(alerts.local(1239, &run).is_empty());
        assert_eq!(reminders(&alerts.local(1240, &run)), [run[0].key]);
        assert!(alerts.local(1241, &run).is_empty());
    }

    #[test]
    fn a_screen_lock_announces_now_and_unlock_restores_the_panel_delay() {
        let mut alerts = QuestionAlerts::default();
        let a = local(7, 1300);
        let b = local(8, 1300);
        alerts.set_panel_presence(1000, PanelPresence::Later);
        alerts.set_panel_presence(1010, PanelPresence::ScreenLocked);
        assert_eq!(
            waiting(&alerts.local(1010, std::slice::from_ref(&a))),
            [a.key]
        );
        alerts.set_panel_presence(1011, PanelPresence::Hidden);
        alerts.set_panel_presence(1012, PanelPresence::ScreenUnlocked);
        let key = b.key;
        let both = [a, b];
        assert!(alerts.local(1119, &both).is_empty());
        assert!(alerts.local(1120, &both).is_empty());
        assert_eq!(waiting(&alerts.local(1121, &both)), [key]);
    }

    #[test]
    fn reopening_resets_the_delay_and_hiding_without_later_does_not_start_it() {
        let mut alerts = QuestionAlerts::default();
        let run = [local(7, 1500)];
        alerts.set_panel_presence(1000, PanelPresence::Later);
        alerts.set_panel_presence(1001, PanelPresence::Shown);
        alerts.set_panel_presence(1002, PanelPresence::Hidden);
        assert!(alerts.local(1122, &run).is_empty());
        alerts.set_panel_presence(1123, PanelPresence::Later);
        assert!(alerts.local(1242, &run).is_empty());
        assert!(alerts.local(1243, &run).is_empty());
        assert_eq!(waiting(&alerts.local(1244, &run)), [run[0].key]);
        alerts.set_panel_presence(1300, PanelPresence::Shown);
        assert!(alerts.local(1440, &run).is_empty());
    }

    #[test]
    fn a_question_that_expires_during_the_delay_does_not_announce() {
        let mut alerts = QuestionAlerts::default();
        let run = [local(7, 1121)];
        alerts.set_panel_presence(1000, PanelPresence::Later);
        assert!(alerts.local(1121, &run).is_empty());
        alerts.set_panel_presence(1122, PanelPresence::ScreenLocked);
        assert!(alerts.local(1122, &run).is_empty());
    }

    #[test]
    fn reopening_holds_a_queued_local_alert_and_later_can_send_it_again() {
        let mut alerts = QuestionAlerts::default();
        let run = [local(7, 1500)];
        let key = run[0].key;
        alerts.set_panel_presence(1000, PanelPresence::Later);
        assert_eq!(waiting(&alerts.local(1121, &run)), [key]);
        alerts.set_panel_presence(1122, PanelPresence::Shown);
        assert!(alerts.hold_local_delivery(1122, key, false));
        alerts.set_panel_presence(1123, PanelPresence::Later);
        assert_eq!(waiting(&alerts.local(1244, &run)), [key]);
        assert!(!alerts.hold_local_delivery(1244, key, false));
    }

    /// Item 2: one reminder about a minute before the end, never two, and none for a
    /// question that came with less than two minutes left or that this computer answered.
    #[test]
    fn one_reminder_a_minute_before_the_end() {
        let mut alerts = QuestionAlerts::default();
        let run = local(1, 1300);
        alerts.local(1000, std::slice::from_ref(&run));
        // 61 seconds left: not yet.
        assert!(reminders(&alerts.local(1239, std::slice::from_ref(&run))).is_empty());
        // 60 seconds left: the reminder.
        assert_eq!(
            reminders(&alerts.local(1240, std::slice::from_ref(&run))),
            vec![run.key]
        );
        // Once.
        assert!(alerts.local(1250, std::slice::from_ref(&run)).is_empty());
        assert!(alerts.local(1299, std::slice::from_ref(&run)).is_empty());

        // A question of another computer that arrives with 90 seconds left: announced,
        // and no reminder 30 seconds later.
        let late = remote("qid-late", 2090);
        assert_eq!(
            waiting(&alerts.remote(2000, Some(std::slice::from_ref(&late)))),
            vec![late.key]
        );
        assert!(reminders(&alerts.remote(2030, Some(std::slice::from_ref(&late)))).is_empty());

        // Answered from this computer: no reminder.
        let mut sent = remote("qid-sent", 3300);
        alerts.remote(3000, Some(std::slice::from_ref(&sent)));
        sent.answered_here = true;
        assert!(
            alerts
                .remote(3240, Some(std::slice::from_ref(&sent)))
                .is_empty()
        );
    }

    /// Item 4: the questions that time out count as missed; one "N questions expired" at
    /// most every 10 minutes, with the count since the owner last looked at Decisions.
    #[test]
    fn expired_questions_are_summed_at_most_every_ten_minutes() {
        let mut alerts = QuestionAlerts::default();
        // The first look is history.
        alerts.timed_out(1000, 5);
        assert_eq!(alerts.missed(), 0);
        assert_eq!(alerts.summary(1000), None);
        alerts.timed_out(1001, 6);
        assert_eq!(alerts.missed(), 1);
        assert_eq!(alerts.summary(1001), Some(Alert::Expired { count: 1 }));
        // Nothing new: nothing.
        assert_eq!(alerts.summary(1002), None);
        // Two more within ten minutes: they wait for the throttle.
        alerts.timed_out(1100, 8);
        assert_eq!(alerts.missed(), 3);
        assert_eq!(alerts.summary(1100), None);
        assert_eq!(alerts.summary(1600), None);
        assert_eq!(alerts.summary(1601), Some(Alert::Expired { count: 3 }));
        // The owner opens Decisions: the count goes, and the shown summary can go.
        assert!(alerts.looked(1700));
        assert_eq!(alerts.missed(), 0);
        assert!(!alerts.looked(1701));
        // A timeout while the owner looks is not missed.
        alerts.timed_out(1702, 9);
        assert_eq!(alerts.missed(), 0);
        // Later it is, and the throttle still holds from the last summary.
        alerts.timed_out(1900, 10);
        assert_eq!(alerts.missed(), 1);
        assert_eq!(alerts.summary(1900), None);
        assert_eq!(alerts.summary(2201), Some(Alert::Expired { count: 1 }));
    }

    /// Item 4: a question of another computer that leaves the list at its end is missed;
    /// one that leaves earlier (answered on the iPhone) or that this computer answered is
    /// not, and a lock is not an end.
    #[test]
    fn a_remote_question_that_runs_out_is_missed() {
        let mut alerts = QuestionAlerts::default();
        let ends = remote("qid-ends", 1300);
        let answered = remote("qid-answered", 1300);
        let mut sent = remote("qid-sent", 1300);
        let locked = remote("qid-locked", 1300);
        alerts.remote(
            1000,
            Some(&[ends.clone(), answered.clone(), sent.clone(), locked.clone()]),
        );
        sent.answered_here = true;
        // Answered elsewhere a minute in: it leaves early.
        alerts.remote(1060, Some(&[ends.clone(), sent.clone(), locked.clone()]));
        assert_eq!(alerts.missed(), 0);
        // A lock hides the rest; the unlock lists them again.
        alerts.remote(1100, None);
        alerts.remote(1110, Some(&[ends.clone(), sent.clone(), locked.clone()]));
        assert_eq!(alerts.missed(), 0);
        // At the end, all three leave: only the one with no answer is missed.
        alerts.remote(1298, Some(&[]));
        assert_eq!(
            alerts.missed(),
            2,
            "the run-out and the one still unanswered"
        );
        assert_eq!(alerts.summary(1298), Some(Alert::Expired { count: 2 }));
    }

    /// FLOW-07: one "Apassy is locked" for the first refusal, then at most one every five
    /// minutes while requests keep coming, and at once again after an unlock.
    #[test]
    fn a_locked_vault_is_announced_with_a_throttle() {
        let mut alerts = QuestionAlerts::default();
        assert!(!alerts.locked(1000, 3), "the first look is history");
        assert!(alerts.locked(1001, 4));
        assert!(!alerts.locked(1002, 9));
        assert!(!alerts.locked(1300, 9), "no new request");
        assert!(!alerts.locked(1300, 10), "within five minutes");
        assert!(alerts.locked(1301, 11));
        assert!(alerts.unlocked());
        assert!(!alerts.unlocked());
        assert!(alerts.locked(1302, 12));
    }

    /// A question of another computer whose card has a secret in its command, purpose,
    /// request, project, and credential name. What the center keeps of it, and every
    /// notification text made from that, has the agent name only (N2).
    #[test]
    fn a_remote_question_gives_the_notifications_no_secret_text() {
        use crate::broker::approvals::{PendingRun, QuestionInfo, QuestionItem};
        use crate::native::{Notification, NotificationEvent};
        use crate::questions::{Card, OpenedQuestion, QuestionRecord, RemoteQuestion};
        use crate::vault::{TrustedDevice, TrustedDeviceKind};
        const CANARY: &str = "canary-7f3a9c";
        let run = PendingRun {
            id: 9,
            agent: "Claude Code".into(),
            command: vec!["curl".into(), format!("--user=admin:{CANARY}")],
            cwd: format!("/synthetic/{CANARY}"),
            env_names: vec![format!("TOKEN_{CANARY}")],
            purpose: format!("Deploy with {CANARY}"),
            risk: String::new(),
            user_request: format!("use {CANARY}"),
            request_source: String::new(),
            agent_request: format!("agent says {CANARY}"),
            remember: None,
            question: QuestionInfo {
                why: format!("why {CANARY}"),
                items: vec![QuestionItem {
                    item_id: 1,
                    name: format!("Key {CANARY}"),
                    ..Default::default()
                }],
                ..QuestionInfo::default()
            },
        };
        let qid = "oKGio6SlpqeoqaqrrK2urw";
        let asker = "0b7e5c3a-9d1f-4a2b-8c6d-4e0f1a2b3c4d";
        let question = RemoteQuestion {
            id: 3,
            question: OpenedQuestion {
                team_id: "t_7k2m5q4x3c".to_owned(),
                record: QuestionRecord {
                    qid: qid.to_owned(),
                    seq: 1,
                    to: "member".to_owned(),
                    from_device_id: 2,
                    from_device_name: "Synthetic Mac mini".to_owned(),
                    key_id: "630dcd2966c43366".to_owned(),
                    nonce: String::new(),
                    ciphertext: String::new(),
                    created_at: 1000,
                    expires_at: 1300,
                    state: "open".to_owned(),
                    settled_at: None,
                    settle: None,
                    card_ext: None,
                },
                card: Card::from_run(qid, asker, "Synthetic Mac mini", 1000, &run),
                run,
                asker: TrustedDevice {
                    uuid: asker.to_owned(),
                    name: "Synthetic Mac mini".to_owned(),
                    kind: TrustedDeviceKind::Mac,
                    relay_devices: Default::default(),
                    sign_key: vec![4; 65],
                    answer_key: None,
                    created_at: 0,
                    updated_at: 0,
                    updated_by: String::new(),
                },
                extension: None,
            },
            sent: None,
        };
        let open = open_remote(&question);
        assert_eq!(open.key, EventKey::Remote(remote_key(qid)));
        assert_eq!((open.agent.as_str(), open.ends_at), ("Claude Code", 1300));
        assert!(!format!("{open:?}").contains(CANARY), "{open:?}");

        let mut alerts = QuestionAlerts::default();
        let mut texts = Vec::new();
        for (now, out) in [
            (1000, alerts.remote(1000, Some(std::slice::from_ref(&open)))),
            (1240, alerts.remote(1240, Some(std::slice::from_ref(&open)))),
        ] {
            for alert in out {
                let notification = match alert {
                    Alert::Waiting { key, agent } => Notification::new(
                        &key.notification_id(),
                        &agent,
                        NotificationEvent::ApprovalWaiting,
                    ),
                    Alert::Reminder { key, agent } => Notification::new(
                        &key.notification_id(),
                        &agent,
                        NotificationEvent::ApprovalReminder,
                    ),
                    Alert::Expired { count } => {
                        Notification::questions_expired("questions-expired", count)
                    }
                }
                .expect("a valid notification");
                texts.push(format!(
                    "{now} {} {} {}",
                    notification.id(),
                    notification.title(),
                    notification.body()
                ));
            }
        }
        alerts.remote(1300, Some(&[]));
        if let Some(Alert::Expired { count }) = alerts.summary(1300) {
            let notification =
                Notification::questions_expired("questions-expired", count).expect("valid");
            texts.push(format!("{} {}", notification.title(), notification.body()));
        }
        assert_eq!(texts.len(), 3, "{texts:?}");
        assert!(texts[0].contains("Approval waiting"), "{texts:?}");
        assert!(texts[1].contains("About 1 minute is left"), "{texts:?}");
        assert!(texts[2].starts_with("1 question expired"), "{texts:?}");
        for text in &texts {
            assert!(!text.contains(CANARY), "{text}");
            assert!(!text.contains("Mac mini"), "{text}");
        }
    }
}
