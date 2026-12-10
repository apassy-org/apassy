use std::sync::{Arc, Mutex};

use apassy::host::{
    Host,
    cards::{CardAnswer, CardDesk},
};
use serde::Deserialize;
use serde_json::json;

use crate::lock_host;

use super::{Context, Error, Reply, Result, parse};

pub(super) struct State(CardDesk);

impl State {
    pub(super) fn new(context: &Context<'_>) -> Self {
        Self(CardDesk::attach_panel(
            context.host,
            Arc::clone(context.owner_prompt),
        ))
    }

    pub(super) fn tick(&self, host: &Host) {
        self.0.tick(host);
    }

    pub(super) fn shutdown(&self) {
        self.cancel();
    }

    pub(super) fn cancel(&self) {
        self.0.shutdown();
    }
}

pub(super) const OPS: &[&str] = &["cards", "card_answer"];

#[derive(Deserialize)]
struct Answer {
    id: u64,
    answer: CardAnswer,
    choice: Option<usize>,
    #[serde(default)]
    auto: bool,
}

pub(super) fn call(state: &State, host: &Mutex<Host>, op: &str, input: &str) -> Result<Reply> {
    match op {
        "cards" => serde_json::to_value(state.0.snapshot())
            .map(Reply::Json)
            .map_err(|_| Error::internal()),
        "card_answer" => {
            let Answer {
                id,
                answer,
                choice,
                auto,
            } = parse(input)?;
            let gate = lock_host(host)?.owner_gate();
            let attempt = state.0.answer_with_choice(gate, id, answer, choice, auto)?;
            Ok(Reply::Json(
                json!({"state": "checking", "attempt": attempt}),
            ))
        }
        _ => Err(Error::invalid_input()),
    }
}
