use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use apassy::host::Host;
use apassy::host::owner_prompt::OwnerPrompt;
use apassy::host::update::{BusyReport, Restart, RestartMode, UpdateAction};
use serde::Deserialize;
use serde_json::json;

use super::{Context, Error, Reply, Result, parse};

pub(super) const OPS: &[&str] = &[
    "updates",
    "updates_check",
    "updates_download",
    "updates_set",
    "updates_restart",
    "updates_open",
    "updates_later",
    "updates_busy",
];

const PREPARED_LIFETIME: Duration = Duration::from_secs(5);

struct Prepared {
    id: u64,
    at: Instant,
    restart: Restart,
}

#[derive(Default)]
struct InputState {
    busy: Option<BusyReport>,
    prepared: Option<Prepared>,
    next_id: u64,
}

pub(super) struct State {
    prompt: Arc<OwnerPrompt>,
    input: Mutex<InputState>,
}

impl State {
    pub(super) fn new(context: &Context<'_>) -> Self {
        Self {
            prompt: context.owner_prompt.clone(),
            input: Mutex::default(),
        }
    }

    fn input(&self) -> std::sync::MutexGuard<'_, InputState> {
        self.input
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(super) fn tick(&self, _host: &Host) {
        self.input()
            .prepared
            .take_if(|job| job.at.elapsed() >= PREPARED_LIFETIME);
    }

    pub(super) fn shutdown(&self) {
        let prepared = self.input().prepared.take();
        if let Some(prepared) = prepared.filter(|job| job.at.elapsed() < PREPARED_LIFETIME) {
            prepared.restart.finish_at_quit();
        }
    }
}

impl From<String> for Error {
    fn from(message: String) -> Self {
        Self::new("unavailable", message)
    }
}

#[derive(Deserialize)]
struct Report {
    busy: Option<bool>,
}

#[derive(Deserialize)]
struct Changes {
    auto_check: Option<bool>,
    auto_install: Option<bool>,
}

#[derive(Deserialize)]
#[serde(tag = "step", rename_all = "snake_case")]
enum RestartStep {
    Prepare { automatic: bool },
    Commit { ticket: u64 },
    Cancel { ticket: u64 },
}

pub(super) fn call(state: &State, host: &Mutex<Host>, op: &str, input: &str) -> Result<Reply> {
    let lock_host = || crate::lock_host(host);
    let response = match op {
        "updates" => {
            serde_json::to_value(lock_host()?.update_status()).map_err(|_| Error::internal())?
        }
        "updates_busy" => {
            let Report { busy } = parse(input)?;
            let busy = BusyReport::new(busy);
            state.input().busy = Some(busy);
            json!({"can_restart": lock_host()?.update_can_restart(&state.prompt, Some(busy))})
        }
        "updates_restart" => match parse(input)? {
            RestartStep::Prepare { automatic } => {
                let mode = if automatic {
                    RestartMode::Automatic
                } else {
                    RestartMode::Manual
                };
                let busy = state.input().busy;
                let restart = Restart::prepare(lock_host, mode, &state.prompt, busy)?;
                let mut input = state.input();
                input.next_id += 1;
                let id = input.next_id;
                input.prepared = Some(Prepared {
                    id,
                    at: Instant::now(),
                    restart,
                });
                json!({"ticket": id})
            }
            RestartStep::Commit { ticket } => {
                let prepared = state
                    .input()
                    .prepared
                    .take_if(|job| job.id == ticket)
                    .filter(|job| job.at.elapsed() < PREPARED_LIFETIME)
                    .ok_or_else(|| {
                        Error::new("changed", "The update request expired. Try again.")
                    })?;
                prepared
                    .restart
                    .commit(lock_host, &state.prompt, || state.input().busy)?;
                json!({})
            }
            RestartStep::Cancel { ticket } => {
                state.input().prepared.take_if(|job| job.id == ticket);
                json!({})
            }
        },
        _ => {
            let action = match op {
                "updates_check" => UpdateAction::Check,
                "updates_download" => UpdateAction::Download,
                "updates_set" => {
                    let Changes {
                        auto_check,
                        auto_install,
                    } = parse(input)?;
                    if auto_check.is_none() && auto_install.is_none() {
                        return Err(Error::invalid_input());
                    }
                    UpdateAction::Set {
                        auto_check,
                        auto_install,
                    }
                }
                "updates_open" => UpdateAction::Open,
                "updates_later" => UpdateAction::Later,
                _ => return Err(Error::invalid_input()),
            };
            let controls = lock_host()?.update_controls();
            controls.apply(action).map_err(Error::from)?;
            json!({})
        }
    };
    Ok(Reply::Json(response))
}
