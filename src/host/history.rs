//! Native History for decisions and access refusals recorded on this Mac.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, mpsc};
use std::thread::{self, JoinHandle};

use serde::Serialize;
use serde_json::{Value, json};

use super::owner_prompt::{OwnerPrompt, PromptContext, authorize_prompted};
use super::{Host, Topic, Waker};
use crate::broker::SharedVault;
use crate::broker::approvals::{LocalWindowSource, OwnerGate};
use crate::companion::crypto::sha256_hex;
use crate::history::act::{self, Loosen};
use crate::history::log::{self, LocalEvent, LocalSource, LogKind, LogOutcome};
use crate::history::past::{self, ButtonRole, NextAct, NextButton};
use crate::native::AuthCancel;
use crate::owner::owner_store::activity_rows;
use crate::vault::{MAX_ACTIVITY_ROWS, Vault};

pub use crate::history::{log::HistoryFilter, past::ButtonId};

pub struct ListRequest<'a> {
    pub pages: usize,
    pub filter: HistoryFilter,
    pub agent: Option<&'a str>,
    pub agent_id: Option<u64>,
    pub stamp: Option<&'a str>,
}

#[derive(Debug)]
pub struct HistoryError {
    pub code: &'static str,
    pub message: String,
}

impl HistoryError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    fn changed() -> Self {
        Self::new(
            "changed",
            "The decision changed. Read the current decision.",
        )
    }

    fn not_offered() -> Self {
        Self::new(
            "not_offered",
            "This action is not available for the decision.",
        )
    }

    fn busy() -> Self {
        Self::new("busy", "An owner check is active.")
    }

    fn not_found() -> Self {
        Self::new("not_found", "The decision is gone.")
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum AttemptStatus {
    Checking,
    Success,
    Failed,
}

#[derive(Serialize)]
struct AttemptView {
    id: u64,
    decision: u64,
    button: ButtonId,
    state: AttemptStatus,
    message: Option<String>,
}

struct Attempt {
    view: AttemptView,
    cancel: AuthCancel,
    path: PathBuf,
    epoch: [u8; 32],
}

#[derive(Default)]
struct State {
    attempt: Option<Attempt>,
    worker: Option<JoinHandle<()>>,
    seq: u64,
    stopped: bool,
}

impl State {
    fn checking(&self) -> bool {
        self.attempt
            .as_ref()
            .is_some_and(|attempt| attempt.view.state == AttemptStatus::Checking)
    }
}

pub struct HistoryDesk {
    vault: SharedVault,
    prompt: Arc<OwnerPrompt>,
    wake: Waker,
    state: Arc<Mutex<State>>,
}

impl HistoryDesk {
    pub fn new(host: &Host, prompt: Arc<OwnerPrompt>) -> Self {
        Self {
            vault: host.session().shared_vault(),
            prompt,
            wake: Arc::clone(&host.waker),
            state: Arc::default(),
        }
    }

    pub fn list(&self, req: ListRequest<'_>) -> Result<Value, HistoryError> {
        if !(1..=10).contains(&req.pages) {
            return Err(HistoryError::new("invalid_input", "Use 1 to 10 pages."));
        }
        self.with_vault(|vault| {
            let (seq, attempt) = {
                let state = lock(&self.state);
                let current = state.attempt.as_ref().filter(|attempt| {
                    attempt.path == vault.path()
                        && (attempt.epoch == vault.epoch()
                            || attempt.view.message.as_deref() == Some("The vault is locked."))
                });
                (state.seq, current.map(|attempt| json!(attempt.view)))
            };
            let stamp = history_stamp(vault, seq)?;
            if req.stamp == Some(stamp.as_str()) {
                return Ok(json!({"stamp": stamp, "unchanged": true, "attempt": attempt}));
            }

            let cloud = vault
                .cloud_agents()
                .unwrap_or_default()
                .into_iter()
                .map(|agent| agent.agent_id)
                .collect();
            let (rows, more) = log::decision_rows(vault, req.pages, None);
            let (mut events, reasons) = log::decision_events(&rows, &cloud);
            let (requests, more_requests) = log::access_request_events(vault, req.pages, &cloud);
            events.extend(requests);
            let activity = vault.recent_activity(MAX_ACTIVITY_ROWS).unwrap_or_default();
            let activity_agents: BTreeMap<_, _> = activity
                .iter()
                .filter_map(|row| row.agent_id.map(|agent| (row.id, agent)))
                .collect();
            events.extend(
                log::activity_events(&activity_rows(vault, activity), None)
                    .into_iter()
                    .filter(|event| event.kind == LogKind::Request)
                    .map(|mut event| {
                        if let LocalSource::Activity(id) = event.source {
                            event.agent_id = activity_agents.get(&id).copied();
                        }
                        event
                    }),
            );
            for event in &mut events {
                event.outcome = local_outcome(event.outcome.clone());
            }
            events.sort_by_key(|event| std::cmp::Reverse(event.at));

            let agents: BTreeSet<_> = events
                .iter()
                .filter_map(|e| e.agent.as_deref())
                .filter(|agent| !agent.is_empty())
                .collect();
            let entries: Vec<_> = events
                .iter()
                .filter(|e| req.filter.matches(&e.outcome))
                .filter(|e| {
                    req.agent
                        .is_none_or(|agent| e.agent.as_deref() == Some(agent))
                })
                .filter(|e| req.agent_id.is_none_or(|agent| e.agent_id == Some(agent)))
                .map(|e| {
                    let reason = match e.source {
                        LocalSource::Decision(id) => {
                            reasons.get(&id).map(String::as_str).unwrap_or("")
                        }
                        _ => "",
                    };
                    entry_row(e, reason)
                })
                .collect();
            Ok(json!({
                "stamp": stamp,
                "unchanged": false,
                "entries": entries,
                "agents": agents,
                "more": more || more_requests,
                "none_yet": events.is_empty(),
                "attempt": attempt,
            }))
        })
    }

    pub fn entry(&self, id: u64) -> Result<Value, HistoryError> {
        self.with_vault(|vault| {
            let (mut entry, _) = detail(vault, id)?;
            entry["view"] = json!(view(&entry));
            Ok(entry)
        })
    }

    pub fn act(
        &self,
        gate: OwnerGate,
        id: u64,
        shown: &str,
        button: ButtonId,
    ) -> Result<Value, HistoryError> {
        let result = self.with_vault(|vault| {
            let (entry, buttons) = detail(vault, id)?;
            if view(&entry) != shown {
                return Err(HistoryError::changed());
            }
            let picked = buttons
                .into_iter()
                .find(|candidate| candidate.id == button)
                .ok_or_else(HistoryError::not_offered)?;
            let mut state = lock(&self.state);
            if state.stopped || state.checking() || self.prompt.busy() {
                return Err(HistoryError::busy());
            }
            let topic = match &picked.act {
                NextAct::RemoveAnswer { .. } => Some(Topic::Items),
                NextAct::Except { .. } => Some(Topic::Agents),
                NextAct::Forget(_) => None,
                NextAct::Loosen(_) => {
                    let NextAct::Loosen(loosen) = picked.act else {
                        unreachable!()
                    };
                    let start = self.prepare(&mut state, gate, vault, id, button, loosen, shown)?;
                    return Ok(ActStart::Check(start));
                }
                NextAct::OpenCredential(_) | NextAct::OpenSettings => {
                    return Err(HistoryError::not_offered());
                }
            };
            let message = act::tighten(vault, picked.act)
                .map_err(|message| HistoryError::new("not_changed", message))?;
            state.seq += 1;
            Ok(ActStart::Done(message, topic))
        })?;
        (self.wake)(Topic::History);
        match result {
            ActStart::Done(message, topic) => {
                if let Some(topic) = topic {
                    (self.wake)(topic);
                }
                Ok(json!({"state": "done", "message": message}))
            }
            ActStart::Check((attempt, start, previous)) => {
                // A prompt can call the client back. Start it after releasing both locks.
                let _ = start.send(previous);
                Ok(json!({"state": "checking", "attempt": attempt}))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn prepare(
        &self,
        state: &mut State,
        gate: OwnerGate,
        vault: &Vault,
        decision: u64,
        button: ButtonId,
        loosen: Loosen,
        shown: &str,
    ) -> Result<CheckStart, HistoryError> {
        let id = state.seq + 1;
        let epoch = vault.epoch();
        let cancel = AuthCancel::new();
        let work = CheckWork {
            slot: Arc::clone(&self.vault),
            prompt: Arc::clone(&self.prompt),
            gate,
            loosen,
            decision,
            button,
            id,
            epoch,
            shown: shown.to_owned(),
            cancel: cancel.clone(),
        };
        let shared = Arc::clone(&self.state);
        let wake = Arc::clone(&self.wake);
        let (start, ready) = mpsc::channel::<Option<JoinHandle<()>>>();
        let worker = thread::Builder::new()
            .name("apassy-history-check".to_owned())
            .spawn(move || {
                let Ok(previous) = ready.recv() else { return };
                if let Some(previous) = previous {
                    let _ = previous.join();
                }
                let result = work.run();
                let success = result.is_ok();
                {
                    let mut state = lock(&shared);
                    if let Some(attempt) = state
                        .attempt
                        .as_mut()
                        .filter(|attempt| attempt.view.id == id)
                    {
                        let (status, message) = match result {
                            Ok(message) => (AttemptStatus::Success, message),
                            Err(message) => (AttemptStatus::Failed, message),
                        };
                        attempt.view.state = status;
                        attempt.view.message = Some(message);
                        state.seq += 1;
                    }
                }
                wake(Topic::History);
                if success {
                    match button {
                        ButtonId::TurnOff | ButtonId::Allow => wake(Topic::Items),
                        ButtonId::RemoveException => wake(Topic::Agents),
                        _ => {}
                    }
                }
            })
            .map_err(|_| HistoryError::new("internal", "The owner check could not start."))?;
        state.seq = id;
        state.attempt = Some(Attempt {
            view: AttemptView {
                id,
                decision,
                button,
                state: AttemptStatus::Checking,
                message: None,
            },
            cancel,
            path: vault.path().to_path_buf(),
            epoch,
        });
        let previous = state.worker.replace(worker);
        Ok((id, start, previous))
    }

    pub fn shutdown(&self) {
        let worker = {
            let mut state = lock(&self.state);
            state.stopped = true;
            if let Some(attempt) = &state.attempt {
                attempt.cancel.cancel();
            }
            state.worker.take()
        };
        if let Some(worker) = worker {
            let _ = worker.join();
        }
    }

    fn with_vault<T>(
        &self,
        read: impl FnOnce(&mut Vault) -> Result<T, HistoryError>,
    ) -> Result<T, HistoryError> {
        let mut slot = self.vault.lock().unwrap_or_else(PoisonError::into_inner);
        let vault = slot
            .as_mut()
            .ok_or_else(|| HistoryError::new("no_vault", "No vault is open."))?;
        if vault.is_locked() {
            return Err(HistoryError::new("locked", "Unlock the vault first."));
        }
        read(vault)
    }
}

type CheckStart = (
    u64,
    mpsc::Sender<Option<JoinHandle<()>>>,
    Option<JoinHandle<()>>,
);

enum ActStart {
    Done(String, Option<Topic>),
    Check(CheckStart),
}

struct CheckWork {
    slot: SharedVault,
    prompt: Arc<OwnerPrompt>,
    gate: OwnerGate,
    loosen: Loosen,
    decision: u64,
    button: ButtonId,
    id: u64,
    epoch: [u8; 32],
    shown: String,
    cancel: AuthCancel,
}

impl CheckWork {
    fn run(&self) -> Result<String, String> {
        const LOCKED: &str = "The vault is locked.";
        let action = self.loosen.action();
        let mut proof = match self
            .gate
            .reuse_local(action.clone(), LocalWindowSource::LocalOwner)
        {
            Some(proof) => proof,
            None => {
                let slot = Arc::clone(&self.slot);
                let epoch = self.epoch;
                let context = Arc::new(PromptContext {
                    attempt: self.id,
                    subject: "history",
                    question: None,
                    item: Some(match &self.loosen {
                        Loosen::RememberAnswer { item_id, .. }
                        | Loosen::RemoveAgentException { item_id, .. }
                        | Loosen::AlwaysAskOff { item_id, .. } => *item_id,
                    }),
                    deadline: self.prompt.deadline(),
                    still_shown: Box::new(move || matches_epoch(&slot, epoch)),
                });
                authorize_prompted(
                    &self.prompt,
                    &self.gate,
                    &action,
                    context,
                    false,
                    &self.cancel,
                    || Ok(()),
                )
                .map_err(|error| {
                    if matches_epoch(&self.slot, self.epoch) {
                        error.message()
                    } else {
                        LOCKED.to_owned()
                    }
                })?
            }
        };

        let seed = proof.take_window_seed();
        let message = {
            let mut slot = lock(&self.slot);
            let vault = slot
                .as_mut()
                .filter(|vault| vault.epoch() == self.epoch && !vault.is_locked())
                .ok_or_else(|| LOCKED.to_owned())?;
            if self.cancel.is_cancelled() {
                return Err("The owner check was cancelled.".to_owned());
            }
            let (entry, buttons) = detail(vault, self.decision).map_err(|error| error.message)?;
            if view(&entry) != self.shown
                || !buttons.iter().any(|button| {
                    button.id == self.button
                        && matches!(&button.act, NextAct::Loosen(offer) if *offer == self.loosen)
                })
            {
                return Err(HistoryError::changed().message);
            }
            act::apply(vault, &self.loosen, proof)?
        };
        if let Some(seed) = seed {
            seed.apply();
        }
        Ok(message)
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn matches_epoch(slot: &SharedVault, epoch: [u8; 32]) -> bool {
    lock(slot)
        .as_ref()
        .is_some_and(|vault| vault.epoch() == epoch && !vault.is_locked())
}

pub(crate) fn local_outcome(outcome: LogOutcome) -> LogOutcome {
    let this_mac = concat!("this ", crate::computer!());
    match &outcome {
        LogOutcome::AllowedOn(device) if device.eq_ignore_ascii_case(this_mac) => {
            LogOutcome::AllowedByYou
        }
        LogOutcome::DeniedOn(device) if device.eq_ignore_ascii_case(this_mac) => {
            LogOutcome::DeniedByYou
        }
        _ => outcome,
    }
}

fn entry_row(event: &LocalEvent, reason: &str) -> Value {
    let (source, prefix, id) = match event.source {
        LocalSource::Decision(id) => ("decision", "d", id),
        LocalSource::AccessRequest(id) => ("access_request", "r", id),
        LocalSource::Activity(id) => ("activity", "a", id),
    };
    json!({
        "key": format!("{prefix}:{id}"),
        "source": source,
        "id": id,
        "at": event.at,
        "kind": event.kind.code(),
        "agent": event.agent,
        "remote_agent": event.remote_agent,
        "credential": event.credential,
        "production": event.production,
        "project": event.project,
        "outcome": event.outcome.code(),
        "device": event.outcome.device(),
        "reason": reason,
        "text": (!event.command.is_empty()).then_some(&event.command),
        "detail": matches!(event.source, LocalSource::Decision(_)),
    })
}

fn detail(vault: &Vault, id: u64) -> Result<(Value, Vec<NextButton>), HistoryError> {
    let before = id.checked_add(1).filter(|id| i64::try_from(*id).is_ok());
    let row = vault
        .bouncer_log(before, 1, None)
        .ok()
        .and_then(|mut rows| rows.pop())
        .filter(|row| row.decision_log_id == id)
        .ok_or_else(HistoryError::not_found)?;
    let past = past::read(vault, id).ok_or_else(HistoryError::not_found)?;
    let outcome = local_outcome(LogOutcome::of_outcome(
        row.outcome_kind(),
        &row.decided_by,
        &row.answered_on,
    ));
    let credentials: Vec<_> = row
        .items
        .iter()
        .filter_map(|id| {
            vault
                .details(*id)
                .ok()
                .map(|details| log::clip(&details.summary.title))
        })
        .collect();
    let uses = vault.uses_of_decision(id).unwrap_or_default();
    let hosts: BTreeSet<_> = uses.iter().flat_map(|used| &used.hosts).collect();
    let action = uses.first().map_or("", |used| used.action.as_str());
    let facts = json!({
        "agent": log::clip(&row.agent_name),
        "credentials": credentials,
        "project": row.project,
        "action": action,
        "hosts": hosts,
        "at": row.at,
        "outcome": outcome.code(),
        "device": outcome.device(),
    });
    let details: Vec<_> = past
        .details
        .into_iter()
        .map(|(label, value)| json!({"label": label, "value": value}))
        .collect();

    // A final access check can refuse a run after the original decision allowed it.
    // In that case the History entry must not offer any action that gives access back.
    let mut buttons = Vec::new();
    let next: Vec<_> = past
        .next
        .into_iter()
        .filter_map(|row| {
            let had_buttons = !row.buttons.is_empty();
            let offered: Vec<_> = row
                .buttons
                .into_iter()
                .filter(|button| !outcome.denied() || !matches!(button.act, NextAct::Loosen(_)))
                .map(|button| {
                    let wire = button_wire(&button);
                    buttons.push(button);
                    wire
                })
                .collect();
            if had_buttons && offered.is_empty() {
                return None;
            }
            Some(json!({"text": row.text, "detail": row.detail, "buttons": offered}))
        })
        .collect();
    Ok((
        json!({
            "id": id,
            "facts": facts,
            "reason": past.reason,
            "note": past.note,
            "command": past.command,
            "details": details,
            "next": next,
        }),
        buttons,
    ))
}

fn button_wire(button: &NextButton) -> Value {
    let target = match button.act {
        NextAct::OpenCredential(item) => json!({"item": item}),
        NextAct::OpenSettings => json!({"settings": "approvals"}),
        _ => Value::Null,
    };
    json!({
        "id": button.id,
        "label": button.label,
        "spoken": button.spoken,
        "role": match button.role { ButtonRole::Bordered => "bordered", ButtonRole::Destructive => "destructive" },
        "loosens": matches!(button.act, NextAct::Loosen(_)),
        "target": target,
    })
}

fn history_stamp(vault: &Vault, seq: u64) -> Result<String, HistoryError> {
    let revision = vault
        .history_revision()
        .map_err(|_| HistoryError::new("internal", "History could not be read."))?;
    let mut input = Vec::from(vault.epoch());
    input.extend(revision.into_iter().flat_map(i64::to_le_bytes));
    input.extend(seq.to_le_bytes());
    Ok(sha256_hex(&input)[..16].to_owned())
}

fn view(entry: &Value) -> String {
    sha256_hex(entry.to_string().as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn history_stamp_changes_for_an_older_denial_and_its_removal() {
        let (_dir, mut vault, item, first_agent) = crate::history::tests::fixture();
        let other_agent = vault.register_agent("Codex").unwrap().0.id;
        vault.set_agent_sees_all(other_agent, true).unwrap();
        let (older, _) = vault
            .request_access(first_agent, item, "Access", "")
            .unwrap();
        let (newer, _) = vault
            .request_access(other_agent, item, "Access", "")
            .unwrap();
        assert!(older < newer);

        vault.deny_access_request(newer).unwrap();
        let newer_only = history_stamp(&vault, 0).unwrap();
        vault.deny_access_request(older).unwrap();
        let both = history_stamp(&vault, 0).unwrap();
        assert_ne!(newer_only, both);

        vault.revoke_agent(first_agent).unwrap();
        assert_ne!(history_stamp(&vault, 0).unwrap(), both);
        let denials = vault.denied_access_requests(None, 10).unwrap();
        assert_eq!(denials.len(), 1);
        assert_eq!(denials[0].id, newer);
    }
}
