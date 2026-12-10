use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use apassy::host::{Host, sync::open};
use serde::Deserialize;
use serde_json::json;

use super::super::{Context, Error, Passphrase, Reply, Result, parse};
use super::{empty, wire};

pub(super) struct State(open::OpenDesk);

impl State {
    pub(super) fn new(context: &Context<'_>) -> Self {
        Self(open::OpenDesk::new(
            context.host,
            context.owner_prompt.clone(),
            context.host_home,
        ))
    }

    pub(super) fn tick(&self, host: &Host) {
        self.0.tick(host);
    }

    pub(super) fn cancel(&self) {
        self.0.cancel();
    }

    pub(super) fn shutdown(&self) {
        self.0.shutdown();
    }
}

impl From<open::Error> for Error {
    fn from(error: open::Error) -> Self {
        Self::new(error.code, error.text)
    }
}

#[derive(Deserialize)]
struct Begin {
    file: Option<PathBuf>,
}

#[derive(Deserialize)]
struct Attempt {
    attempt: u64,
}

#[derive(Deserialize)]
struct Choose {
    attempt: u64,
    id: String,
}

#[derive(Deserialize)]
struct OpenPassphrase {
    attempt: u64,
    passphrase: Passphrase,
}

pub(super) fn call(state: &State, host: &Arc<Mutex<Host>>, op: &str, input: &str) -> Result<Reply> {
    let desk = &state.0;
    match op {
        "open_begin" => {
            let request: Begin = parse(input)?;
            let attempt = desk.begin(host, request.file)?;
            Ok(Reply::Json(json!({ "attempt": attempt })))
        }
        "open_status" => wire(desk.status()),
        "open_account" => {
            let request: Attempt = parse(input)?;
            desk.open_account(host, request.attempt)?;
            Ok(empty())
        }
        "open_choose" => {
            let request: Choose = parse(input)?;
            desk.choose(host, request.attempt, request.id)?;
            Ok(empty())
        }
        "open_confirm" => {
            let request: Attempt = parse(input)?;
            desk.confirm(host, request.attempt)?;
            Ok(empty())
        }
        "open_passphrase" => {
            let request: OpenPassphrase = parse(input)?;
            desk.passphrase(host, request.attempt, request.passphrase.0)?;
            Ok(empty())
        }
        "open_cancel" => {
            let request: Attempt = parse(input)?;
            desk.cancel_attempt(request.attempt);
            Ok(empty())
        }
        _ => Err(Error::invalid_input()),
    }
}
