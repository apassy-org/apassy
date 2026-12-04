use std::sync::Mutex;

use apassy::host::Host;

use super::{Error, Reply, Result};

stateless_domain!();

pub(super) const OPS: &[&str] = &[];

pub(super) fn call(_state: &State, _host: &Mutex<Host>, _op: &str, _input: &str) -> Result<Reply> {
    Err(Error::new(
        "unavailable",
        "This operation is not available.",
    ))
}
