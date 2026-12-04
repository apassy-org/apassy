use serde_json::Value;

use crate::MacCore;

use super::{Error, Result};

pub(super) const OPS: &[&str] = &[];

pub(super) fn call(_core: &MacCore, _op: &str, _input: &str) -> Result<Value> {
    Err(Error::new(
        "unavailable",
        "This operation is not available.",
    ))
}
