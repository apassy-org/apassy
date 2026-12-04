//! The Mac core wire operations for History. Requests contain no secret.

use std::sync::{Arc, Mutex};

use apassy::host::Host;
use apassy::host::history::{ButtonId, HistoryDesk, HistoryError, HistoryFilter, ListRequest};
use serde::Deserialize;

use crate::lock_host;

use super::{Error, Reply, Result, parse};

pub(super) struct State {
    desk: HistoryDesk,
}

impl State {
    pub(super) fn new(context: &super::Context<'_>) -> Self {
        Self {
            desk: HistoryDesk::new(context.host, Arc::clone(context.owner_prompt)),
        }
    }

    pub(super) fn tick(&self, _host: &Host) {}

    pub(super) fn shutdown(&self) {
        self.desk.shutdown();
    }
}

pub(super) const OPS: &[&str] = &["history", "history_entry", "history_act"];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct List {
    #[serde(rename = "op")]
    _op: String,
    pages: usize,
    filter: HistoryFilter,
    agent: Option<String>,
    agent_id: Option<u64>,
    stamp: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    #[serde(rename = "op")]
    _op: String,
    id: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Act {
    #[serde(rename = "op")]
    _op: String,
    id: u64,
    view: String,
    button: ButtonId,
}

impl From<HistoryError> for Error {
    fn from(error: HistoryError) -> Self {
        Self::new(error.code, error.message)
    }
}

pub(super) fn call(state: &State, host: &Mutex<Host>, op: &str, input: &str) -> Result<Reply> {
    let result = match op {
        "history" => {
            let List {
                pages,
                filter,
                agent,
                agent_id,
                stamp,
                ..
            } = parse(input)?;
            state.desk.list(ListRequest {
                pages,
                filter,
                agent: agent.as_deref(),
                agent_id,
                stamp: stamp.as_deref(),
            })
        }
        "history_entry" => state.desk.entry(parse::<Entry>(input)?.id),
        "history_act" => {
            let Act {
                id, view, button, ..
            } = parse(input)?;
            let gate = lock_host(host)?.owner_gate();
            state.desk.act(gate, id, &view, button)
        }
        _ => return Err(Error::invalid_input()),
    };
    Ok(Reply::Json(result?))
}
