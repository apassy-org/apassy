use std::collections::BTreeSet;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use apassy::contracts::CredentialKind;
use apassy::host::Host;
use apassy::owner::owner_store::{OwnerSession, OwnerSummary, field_label};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::lock_host;

use super::{Error, Reply, Result, parse, required};

#[derive(Default)]
pub(super) struct State {
    latest_search: AtomicU64,
}

impl State {
    pub(super) fn new(_context: &super::Context<'_>) -> Self {
        Self::default()
    }

    pub(super) fn tick(&self, _host: &Host) {}

    pub(super) fn shutdown(&self) {}

    fn check_search(&self, generation: u64) -> Result<()> {
        if self.latest_search.load(Ordering::Relaxed) != generation {
            return Err(Error::new(
                "cancelled",
                "A newer credential search is active.",
            ));
        }
        Ok(())
    }
}

pub(super) const OPS: &[&str] = &["items", "item"];

#[derive(Deserialize)]
struct Request {
    query: Option<String>,
    kind: Option<CredentialKind>,
    id: Option<u64>,
    folder: Option<String>,
    search_generation: Option<u64>,
}

pub(super) fn call(state: &State, host: &Mutex<Host>, op: &str, input: &str) -> Result<Reply> {
    dispatch(state, host, op, input).map(Reply::Json)
}

fn dispatch(state: &State, host: &Mutex<Host>, op: &str, input: &str) -> Result<Value> {
    let request: Request = parse(input)?;
    match op {
        "items" => {
            let query = required(request.query)?;
            if let Some(generation) = request.search_generation {
                state.latest_search.fetch_max(generation, Ordering::Relaxed);
                state.check_search(generation)?;
            }
            let host = lock_host(host)?;
            // A newer search can arrive while this request waits for the host.
            if let Some(generation) = request.search_generation {
                state.check_search(generation)?;
            }
            require_unlocked(host.session())?;
            let members = request
                .folder
                .as_deref()
                .map(|uuid| host.folder_members(uuid));
            let rows = host.session().search(&query)?;
            drop(host);
            Ok(list(rows, request.kind, members))
        }
        "item" => detail(lock_host(host)?.session(), required(request.id)?),
        _ => Err(Error::invalid_input()),
    }
}

fn require_unlocked(session: &OwnerSession) -> Result<()> {
    if !session.has_file() {
        return Err(Error::no_vault());
    }
    if session.is_locked() {
        return Err(Error::locked());
    }
    Ok(())
}

fn list(
    rows: Vec<OwnerSummary>,
    kind: Option<CredentialKind>,
    members: Option<BTreeSet<u64>>,
) -> Value {
    let rows: Vec<_> = rows
        .into_iter()
        .filter(|row| kind.is_none_or(|kind| row.kind == kind))
        .filter(|row| {
            members
                .as_ref()
                .is_none_or(|members| members.contains(&row.id))
        })
        .map(|row| {
            json!({
                "id": row.id, "name": row.name, "kind": row.kind,
                "service": row.service, "project": row.project, "revision": row.revision,
            })
        })
        .collect();
    json!({"items": rows})
}

fn detail(session: &OwnerSession, id: u64) -> Result<Value> {
    require_unlocked(session)?;
    let item = session.details(id)?;
    if item.hidden {
        return Err(Error::locked());
    }
    let secret_fields: Vec<_> = item
        .secret_lines
        .into_iter()
        .map(|field| {
            let label = if field.name == "secret" {
                "Secret".to_owned()
            } else {
                field_label(&field.name)
            };
            json!({"name": field.name, "label": label})
        })
        .collect();
    let details: Vec<_> = item
        .details
        .into_iter()
        .map(|detail| {
            let value = if detail.hidden { None } else { detail.value };
            json!({
                "name": detail.name, "label": detail.label, "value": value,
                "hidden": detail.hidden, "totp": detail.totp,
            })
        })
        .collect();
    Ok(json!({
        "id": item.id, "name": item.name, "kind": item.kind,
        "service": item.service, "project": item.project, "notes": item.notes,
        "username": item.username, "website": item.website, "host": item.host,
        "revision": item.revision, "archived": item.archived,
        "secret_fields": secret_fields, "details": details,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use apassy::host::HostOptions;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    #[test]
    fn newer_search_supersedes_one_waiting_for_the_host() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let host = Host::start(
            Arc::new(|_| {}),
            HostOptions {
                data_dir: root.to_path_buf(),
                owner_socket: root.join("owner.sock"),
                browser_socket: root.join("browser.sock"),
                broker_socket: root.join("broker.sock"),
                start_broker: false,
                updates: false,
                question_feed: false,
                ..HostOptions::default()
            },
        )
        .unwrap();
        let host = Mutex::new(host);
        let state = State::default();
        let search = |generation| {
            dispatch(
                &state,
                &host,
                "items",
                &json!({"query": "synthetic", "search_generation": generation}).to_string(),
            )
            .err()
            .map(|error| error.code)
        };
        let wait_for = |generation| {
            let deadline = Instant::now() + Duration::from_secs(5);
            while state.latest_search.load(Ordering::Relaxed) != generation {
                assert!(Instant::now() < deadline, "Search did not enter the core");
                std::thread::yield_now();
            }
        };
        std::thread::scope(|scope| {
            let guard = host.lock().unwrap();
            let first = scope.spawn(|| search(1));
            wait_for(1);
            let second = scope.spawn(|| search(2));
            wait_for(2);
            drop(guard);
            assert_eq!(first.join().unwrap(), Some("cancelled"));
            assert_eq!(second.join().unwrap(), Some("no_vault"));
        });
    }
}
