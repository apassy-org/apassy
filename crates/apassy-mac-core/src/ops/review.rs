use std::sync::{Arc, Mutex};

use apassy::host::Host;
use serde_json::json;

use crate::lock_host;

use super::{Context, Reply, Result};

pub(super) struct State;

impl State {
    pub(super) fn new(_: &Context<'_>) -> Self {
        Self
    }
    pub(super) fn tick(&self, _: &Host) {}
    pub(super) fn shutdown(&self) {}
}

pub(super) const OPS: &[&str] = &["review_items"];

pub(super) fn call(_: &State, host: &Arc<Mutex<Host>>, _: &str, _: &str) -> Result<Reply> {
    let rows = lock_host(host)?.review_items()?;
    let items = rows
        .into_iter()
        .map(|(id, name)| json!({"id": id, "name": name}))
        .collect::<Vec<_>>();
    Ok(Reply::Json(json!({"count": items.len(), "items": items})))
}
