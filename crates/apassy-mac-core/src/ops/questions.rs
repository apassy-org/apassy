use std::sync::{Arc, Mutex};

use apassy::host::Host;
use apassy::host::owner_prompt::{OwnerPrompt, PromptOutcome};
use apassy::host::questions::{AnswerRequest, QuestionAnswer, QuestionDesk, QuestionError};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::lock_host;

use super::{Error, Passphrase, Reply, Result, parse, required};

pub(super) struct State {
    desk: QuestionDesk,
    owner_prompt: Arc<OwnerPrompt>,
}

impl State {
    pub(super) fn new(context: &super::Context<'_>) -> Self {
        Self {
            desk: QuestionDesk::new(context.host, Arc::clone(context.owner_prompt)),
            owner_prompt: Arc::clone(context.owner_prompt),
        }
    }

    pub(super) fn tick(&self, _host: &Host) {}

    pub(super) fn shutdown(&self) {
        self.desk.shutdown();
    }
}

pub(super) const OPS: &[&str] = &[
    "questions",
    "question_answer",
    "question_later",
    "owner_check_finish",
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
            if state.owner_prompt.finish(&check_id, outcome) {
                Ok(json!({}))
            } else {
                Err(Error::new(
                    "not_found",
                    "The owner check no longer waits for a reply.",
                ))
            }
        }
        "question_later" => {
            state.desk.later();
            Ok(json!({}))
        }
        "questions" | "question_answer" => {
            let (locked, gate) = {
                let host = lock_host(host)?;
                (host.session().is_locked(), host.owner_gate())
            };
            if op == "questions" {
                Ok(state.desk.questions(locked, &gate))
            } else {
                Ok(state.desk.answer(
                    gate,
                    locked,
                    AnswerRequest {
                        id: required(request.id)?,
                        view: &required(request.view)?,
                        answer: required(request.answer)?,
                        scope: request.scope.as_deref(),
                        automatic: request.auto.unwrap_or(false),
                    },
                )?)
            }
        }
        _ => Err(Error::invalid_input()),
    }
}
