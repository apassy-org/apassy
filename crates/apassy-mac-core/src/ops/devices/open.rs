use std::sync::Mutex;

use apassy::host::Host;

use super::super::{Error, Reply, Result};

pub(super) fn call(_host: &Mutex<Host>, _op: &str, _input: &str) -> Result<Reply> {
    Err(Error::new(
        "unavailable",
        "Synced vault adoption is unavailable.",
    ))
}
