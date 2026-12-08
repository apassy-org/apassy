use std::sync::Mutex;

use apassy::host::{Host, cards::CardDesk};

use super::{Context, Error, Reply, Result};

pub(super) struct State(CardDesk);

impl State {
    pub(super) fn new(context: &Context<'_>) -> Self {
        Self(context.host.cards().clone())
    }

    pub(super) fn tick(&self, _host: &Host) {}

    pub(super) fn shutdown(&self) {
        self.cancel();
    }

    pub(super) fn cancel(&self) {
        self.0.shutdown();
    }
}

pub(super) const OPS: &[&str] = &[];

pub(super) fn call(_state: &State, _host: &Mutex<Host>, _op: &str, _input: &str) -> Result<Reply> {
    Err(Error::invalid_input())
}
