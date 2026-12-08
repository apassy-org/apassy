use std::sync::{Arc, Mutex};

use apassy::host::Host;

use super::super::{Error, Reply, Result};

pub(super) struct State;

impl State {
    pub(super) fn new(_context: &super::super::Context<'_>) -> Self {
        Self
    }

    pub(super) fn tick(&self, _host: &Host) {}

    pub(super) fn cancel(&self) {}

    pub(super) fn shutdown(&self) {}
}

pub(super) fn call(
    _state: &State,
    _host: &Arc<Mutex<Host>>,
    _op: &str,
    _input: &str,
) -> Result<Reply> {
    Err(Error::new(
        "unavailable",
        "Synced vault adoption is unavailable.",
    ))
}
