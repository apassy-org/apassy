use apassy::host::owner_prompt::PromptOutcome;
use apassy::host::questions::{AnswerRequest, QuestionAnswer, QuestionError};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{MacCore, lock_host};

use super::{Error, Passphrase, Result, parse, required};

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

pub(super) fn call(core: &MacCore, op: &str, input: &str) -> Result<Value> {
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
            if core.owner_prompt.finish(&check_id, outcome) {
                Ok(json!({}))
            } else {
                Err(Error::new(
                    "not_found",
                    "The owner check no longer waits for a reply.",
                ))
            }
        }
        "question_later" => {
            core.desk.later();
            Ok(json!({}))
        }
        "questions" | "question_answer" => {
            let (locked, gate) = {
                let host = lock_host(&core.host)?;
                (host.session().is_locked(), host.owner_gate())
            };
            if op == "questions" {
                Ok(core.desk.questions(locked, &gate))
            } else {
                Ok(core.desk.answer(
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
