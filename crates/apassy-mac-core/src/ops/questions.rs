use std::sync::{Arc, Mutex};

use apassy::host::owner_prompt::{OwnerPrompt, PromptOutcome};
use apassy::host::questions::{AnswerRequest, QuestionAnswer, QuestionDesk, QuestionError};
use apassy::host::{Host, cards::CardDesk};
use apassy::vault::SecretValue;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::lock_host;

use super::item_edit::{HexSecret, take_secret};
use super::{Error, Passphrase, Reply, Result, parse, required};

pub(super) struct State {
    desk: QuestionDesk,
    cards: CardDesk,
    owner_prompt: Arc<OwnerPrompt>,
}

impl State {
    pub(super) fn new(context: &super::Context<'_>) -> Self {
        Self {
            desk: QuestionDesk::new(context.host, Arc::clone(context.owner_prompt)),
            cards: context.host.cards().clone(),
            owner_prompt: Arc::clone(context.owner_prompt),
        }
    }

    pub(super) fn tick(&self, _host: &Host) {
        self.desk.tick();
    }

    pub(super) fn shutdown(&self) {
        self.desk.shutdown();
    }
}

pub(super) const OPS: &[&str] = &[
    "questions",
    "question_answer",
    "question_items",
    "question_later",
    "owner_check_finish",
    "owner_check_engaged",
];

// Deserialize directly so the passphrase is held in zeroizing storage.
#[derive(Deserialize)]
struct Request {
    id: Option<u64>,
    view: Option<String>,
    answer: Option<QuestionAnswer>,
    scope: Option<String>,
    auto: Option<bool>,
    check_id: Option<String>,
    outcome: Option<CheckOutcome>,
    passphrase: Option<Passphrase>,
    item: Option<u64>,
    query: Option<String>,
    #[serde(default)]
    values: Vec<Option<HexSecret>>,
}

impl From<QuestionError> for Error {
    fn from(error: QuestionError) -> Self {
        Self::new(error.code(), error.message())
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum CheckOutcome {
    Passed,
    Cancelled,
    Failed,
    UsePassphrase,
    Unavailable,
    NotEnrolled,
    LockedOut,
    Passphrase,
}

pub(super) fn call(state: &State, host: &Mutex<Host>, op: &str, input: &str) -> Result<Reply> {
    dispatch(state, host, op, input).map(Reply::Json)
}

fn dispatch(state: &State, host: &Mutex<Host>, op: &str, input: &str) -> Result<Value> {
    let request: Request = parse(input)?;
    match op {
        "owner_check_engaged" => {
            if state.mark_engaged(&required(request.check_id)?, true) {
                Ok(json!({}))
            } else {
                Err(check_not_found())
            }
        }
        "owner_check_finish" => {
            let check_id = required(request.check_id)?;
            let outcome = match required(request.outcome)? {
                CheckOutcome::Passed => PromptOutcome::Passed,
                CheckOutcome::Cancelled => PromptOutcome::Cancelled,
                CheckOutcome::Failed => PromptOutcome::Failed,
                CheckOutcome::UsePassphrase => PromptOutcome::UsePassphrase,
                CheckOutcome::Unavailable => PromptOutcome::Unavailable,
                CheckOutcome::NotEnrolled => PromptOutcome::NotEnrolled,
                CheckOutcome::LockedOut => PromptOutcome::LockedOut,
                CheckOutcome::Passphrase => {
                    PromptOutcome::Passphrase(required(request.passphrase)?.0)
                }
            };
            match &outcome {
                PromptOutcome::UsePassphrase => {
                    state.mark_engaged(&check_id, false);
                }
                PromptOutcome::Passphrase(_) => {
                    state.mark_engaged(&check_id, true);
                }
                _ => {}
            }
            if state
                .cards
                .finish_prompt(&state.owner_prompt, &check_id, outcome)
            {
                Ok(json!({}))
            } else {
                Err(check_not_found())
            }
        }
        "question_later" => {
            state.desk.later();
            Ok(json!({}))
        }
        "questions" => Ok(state.desk.questions(&*lock_host(host)?)),
        "question_items" => Ok(state.desk.items(
            &*lock_host(host)?,
            required(request.id)?,
            &required(request.view)?,
            request.query.as_deref().unwrap_or_default(),
        )?),
        "question_answer" => {
            let shown = required(request.view)?;
            let answer = AnswerRequest {
                id: required(request.id)?,
                view: &shown,
                answer: required(request.answer)?,
                scope: request.scope.as_deref(),
                automatic: request.auto.unwrap_or(false),
                values: request
                    .values
                    .into_iter()
                    .map(|value| SecretValue::new(take_secret(value)))
                    .collect(),
                item: request.item,
            };
            let host = lock_host(host)?;
            Ok(state.desk.answer(&host, answer)?)
        }
        _ => Err(Error::invalid_input()),
    }
}

impl State {
    fn mark_engaged(&self, id: &str, passphrase: bool) -> bool {
        self.desk.mark_engaged(id, passphrase)
            || self.cards.mark_engaged(&self.owner_prompt, id, passphrase)
    }
}

fn check_not_found() -> Error {
    Error::new("not_found", "The owner check no longer waits for a reply.")
}
