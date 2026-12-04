use std::sync::Mutex;

use apassy::host::Host;
use serde::Deserialize;

use crate::lock_host;

use super::{Error, Reply, Result, parse};

stateless_domain!();

pub(super) const OPS: &[&str] = &["menu"];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MenuRequest {
    #[serde(rename = "op")]
    _op: String,
    // The local midnight will bound the Today section.
    #[serde(rename = "since")]
    _since: u64,
}

pub(super) fn call(_state: &State, host: &Mutex<Host>, op: &str, input: &str) -> Result<Reply> {
    match op {
        "menu" => {
            let _: MenuRequest = parse(input)?;
            let snapshot = lock_host(host)?.menu_snapshot()?;
            let result = serde_json::to_value(snapshot).map_err(|_| Error::internal())?;
            Ok(Reply::Json(result))
        }
        _ => Err(Error::invalid_input()),
    }
}
