use std::sync::{Arc, Mutex};

use apassy::host::{
    Host,
    cards::{CardAnswer, CardDesk},
};
use serde::Deserialize;
use serde_json::json;

use crate::lock_host;

use super::item_edit::{HexSecret, take_secret};
use super::{Context, Error, Reply, Result, parse, required};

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

pub(super) const OPS: &[&str] = &[
    "cards",
    "card_answer",
    "scoped_access_grants",
    "scoped_access_revoke",
];

#[derive(Deserialize)]
struct Answer {
    id: u64,
    answer: CardAnswer,
    choice: Option<usize>,
    #[serde(default)]
    auto: bool,
    #[serde(default)]
    values: Vec<Option<HexSecret>>,
}

#[derive(Deserialize)]
struct GrantRequest {
    item: u64,
    id: Option<u64>,
    digest: Option<String>,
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
                values,
            } = parse(input)?;
            let gate = lock_host(host)?.owner_gate();
            let values = values
                .into_iter()
                .map(|value| apassy::vault::SecretValue::new(take_secret(value)))
                .collect();
            let attempt = state
                .0
                .answer_with_values(gate, id, answer, choice, auto, values)?;
            Ok(Reply::Json(
                json!({"state": "checking", "attempt": attempt}),
            ))
        }
        "scoped_access_grants" => {
            let request: GrantRequest = parse(input)?;
            let entries = lock_host(host)?
                .scoped_access_grants(request.item)
                .map_err(|_| Error::new("not_available", "Could not read agent access grants."))?;
            Ok(Reply::Json(json!({"grants": entries})))
        }
        "scoped_access_revoke" => {
            let request: GrantRequest = parse(input)?;
            lock_host(host)?
                .revoke_scoped_access_grant(
                    request.item,
                    required(request.id)?,
                    &required(request.digest)?,
                )
                .map_err(|_| {
                    Error::new(
                        "not_available",
                        "This grant was already revoked or changed.",
                    )
                })?;
            Ok(Reply::Json(json!({})))
        }
        _ => Err(Error::invalid_input()),
    }
}
