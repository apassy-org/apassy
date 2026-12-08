//! Owner checks for requests from host services.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use crate::broker::approvals::{OwnerAction, OwnerProof};
pub use crate::owner::socket::PeerGone;

/// The facts shown to the owner and the exact action for the proof. Only the
/// service ticket holds values such as passwords, tokens, and passkey keys.
#[derive(Clone)]
pub struct Card {
    pub source: &'static str,
    pub title: String,
    pub facts: Vec<String>,
    pub action: OwnerAction,
    pub fresh: bool,
    pub deadline: Instant,
    pub peer_gone: Option<PeerGone>,
}

impl Card {
    fn end_if_stale(&self) -> Option<CardEnd> {
        if self.peer_gone.as_ref().is_some_and(PeerGone::is_set) {
            Some(CardEnd::PeerGone)
        } else if Instant::now() >= self.deadline {
            Some(CardEnd::Expired)
        } else {
            None
        }
    }
}

// A successful ticket transfers its proof by value. There is only one active check.
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum CardEnd {
    Passed(OwnerProof),
    Denied,
    Expired,
    PeerGone,
    Locked,
    Busy,
}

/// An exclusive, nonblocking reader of the result. Take a terminal result once.
#[must_use]
pub struct CardTicket(Ticket);

#[allow(clippy::large_enum_variant)]
enum Ticket {
    Immediate(Option<CardEnd>),
    Pending(Arc<Pending>),
}

impl CardTicket {
    pub fn try_take(&mut self) -> Option<CardEnd> {
        match &mut self.0 {
            Ticket::Immediate(end) => end.take(),
            Ticket::Pending(pending) => {
                let mut status = pending.status();
                pending.expire(&mut status);
                match &*status {
                    Status::Ready(_) => {
                        let Status::Ready(end) = std::mem::replace(&mut *status, Status::Taken)
                        else {
                            unreachable!()
                        };
                        Some(end)
                    }
                    Status::Waiting | Status::Taken => None,
                }
            }
        }
    }
}

impl Drop for CardTicket {
    fn drop(&mut self) {
        if let Ticket::Pending(pending) = &self.0 {
            *pending.status() = Status::Taken;
        }
    }
}

#[allow(clippy::large_enum_variant)]
enum Status {
    Waiting,
    Ready(CardEnd),
    Taken,
}

struct Pending {
    card: Card,
    epoch: [u8; 32],
    status: Mutex<Status>,
}

impl Pending {
    fn status(&self) -> MutexGuard<'_, Status> {
        self.status.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn expire(&self, status: &mut Status) {
        if matches!(status, Status::Waiting | Status::Ready(CardEnd::Passed(_)))
            && let Some(end) = self.card.end_if_stale()
        {
            *status = Status::Ready(end);
        }
    }

    fn lock(&self) {
        let mut status = self.status();
        self.expire(&mut status);
        if matches!(*status, Status::Waiting | Status::Ready(CardEnd::Passed(_))) {
            *status = Status::Ready(CardEnd::Locked);
        }
    }

    fn waiting(&self) -> bool {
        let mut status = self.status();
        self.expire(&mut status);
        matches!(*status, Status::Waiting | Status::Ready(CardEnd::Passed(_)))
    }

    fn finish(&self, end: CardEnd) -> bool {
        let mut status = self.status();
        self.expire(&mut status);
        if !matches!(*status, Status::Waiting) {
            return false;
        }
        if let CardEnd::Passed(proof) = &end
            && proof.check(&self.card.action, &self.epoch).is_err()
        {
            return false;
        }
        *status = Status::Ready(end);
        true
    }
}

#[derive(Default)]
struct State {
    epoch: Option<[u8; 32]>,
    stopped: bool,
    active: Option<Arc<Pending>>,
}

/// The default desk refuses checks until the Mac panel supplies an authenticator.
/// A test can install a fake desk and finish its checks with a real Rust proof.
#[derive(Clone, Default)]
pub struct CardDesk {
    state: Arc<Mutex<State>>,
    accepts_cards: bool,
}

impl CardDesk {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn post(&self, card: Card) -> CardTicket {
        let immediate = |end| CardTicket(Ticket::Immediate(Some(end)));
        if let Some(end) = card.end_if_stale() {
            return immediate(end);
        }
        let mut state = self.state();
        let Some(epoch) = state.epoch.filter(|_| !state.stopped) else {
            return immediate(CardEnd::Locked);
        };
        if !self.accepts_cards {
            return immediate(CardEnd::Denied);
        }
        if state.active.as_ref().is_some_and(|active| active.waiting()) {
            return immediate(CardEnd::Busy);
        }
        let pending = Arc::new(Pending {
            card,
            epoch,
            status: Mutex::new(Status::Waiting),
        });
        state.active = Some(Arc::clone(&pending));
        CardTicket(Ticket::Pending(pending))
    }

    pub(crate) fn set_epoch(&self, epoch: Option<[u8; 32]>) {
        let mut state = self.state();
        if state.epoch != epoch {
            if let Some(active) = state.active.take() {
                active.lock();
            }
            state.epoch = epoch;
        }
    }

    pub fn shutdown(&self) {
        let mut state = self.state();
        state.stopped = true;
        if let Some(active) = state.active.take() {
            active.lock();
        }
    }

    pub fn fake() -> (Self, FakeCardDesk) {
        let desk = Self {
            accepts_cards: true,
            ..Self::default()
        };
        let fake = FakeCardDesk(desk.clone());
        (desk, fake)
    }
}

/// A Rust test driver. It cannot issue proofs.
pub struct FakeCardDesk(CardDesk);

impl FakeCardDesk {
    pub fn pending(&self) -> Option<FakeCard> {
        let active = Arc::clone(self.0.state().active.as_ref()?);
        let waiting = matches!(*active.status(), Status::Waiting);
        waiting.then_some(FakeCard(active))
    }
}

/// A fake answer stays bound to its original card, even after a new card opens.
pub struct FakeCard(Arc<Pending>);

impl FakeCard {
    pub fn card(&self) -> &Card {
        &self.0.card
    }

    pub fn finish(self, end: CardEnd) -> bool {
        self.0.finish(end)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{thread, time::Duration};

    const EPOCH: [u8; 32] = [1; 32];

    fn card() -> Card {
        Card {
            source: "cli",
            title: "Show code".into(),
            facts: vec!["Test account".into()],
            action: OwnerAction::CliCode {
                item_id: 1,
                field: "OTP".into(),
                copy: false,
            },
            fresh: false,
            deadline: Instant::now() + Duration::from_secs(30),
            peer_gone: Some(PeerGone::default()),
        }
    }

    fn proof(card: &Card) -> CardEnd {
        CardEnd::Passed(OwnerProof::issue_for_test(
            card.action.clone(),
            EPOCH,
            Instant::now(),
        ))
    }

    #[test]
    fn one_card_gets_one_proof() {
        let (desk, fake) = CardDesk::fake();
        desk.set_epoch(Some(EPOCH));
        let card = card();
        let mut ticket = desk.post(card.clone());
        assert!(matches!(
            desk.post(card.clone()).try_take(),
            Some(CardEnd::Busy)
        ));
        assert!(ticket.try_take().is_none());
        assert!(fake.pending().unwrap().finish(proof(&card)));
        assert!(matches!(ticket.try_take(), Some(CardEnd::Passed(_))));
        assert!(ticket.try_take().is_none());

        let mut ticket = desk.post(card);
        assert!(fake.pending().unwrap().finish(CardEnd::Denied));
        assert!(matches!(ticket.try_take(), Some(CardEnd::Denied)));
    }

    #[test]
    fn a_late_proof_cannot_complete_a_card() {
        let (desk, fake) = CardDesk::fake();
        desk.set_epoch(Some(EPOCH));
        let mut card = card();

        let mut ticket = desk.post(card.clone());
        let reply = fake.pending().unwrap();
        card.peer_gone.as_ref().unwrap().set();
        assert!(!reply.finish(proof(&card)));
        assert!(matches!(ticket.try_take(), Some(CardEnd::PeerGone)));

        card.peer_gone = None;
        card.deadline = Instant::now() + Duration::from_millis(100);
        let mut ticket = desk.post(card.clone());
        let reply = fake.pending().unwrap();
        thread::sleep(card.deadline.saturating_duration_since(Instant::now()));
        assert!(!reply.finish(proof(&card)));
        assert!(matches!(ticket.try_take(), Some(CardEnd::Expired)));

        card.deadline = Instant::now() + Duration::from_secs(30);
        let mut ticket = desk.post(card.clone());
        let reply = fake.pending().unwrap();
        desk.set_epoch(None);
        assert!(!reply.finish(proof(&card)));
        assert!(matches!(ticket.try_take(), Some(CardEnd::Locked)));
    }

    #[test]
    fn shutdown_discards_an_unclaimed_proof_and_refuses_new_cards() {
        let (desk, fake) = CardDesk::fake();
        desk.set_epoch(Some(EPOCH));
        let card = card();
        let mut ticket = desk.post(card.clone());
        assert!(fake.pending().unwrap().finish(proof(&card)));
        desk.shutdown();
        assert!(matches!(ticket.try_take(), Some(CardEnd::Locked)));
        assert!(matches!(desk.post(card).try_take(), Some(CardEnd::Locked)));
    }
}
