use std::collections::BTreeSet;
use std::sync::Mutex;

use apassy::contracts::CredentialKind;
use apassy::host::Host;
use apassy::owner::owner_store::{OwnerSession, field_label};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::lock_host;

use super::{Error, Reply, Result, parse, required};

stateless_domain!();

pub(super) const OPS: &[&str] = &["items", "item"];

#[derive(Deserialize)]
struct Request {
    query: Option<String>,
    kind: Option<CredentialKind>,
    id: Option<u64>,
    folder: Option<String>,
}

pub(super) fn call(_state: &State, host: &Mutex<Host>, op: &str, input: &str) -> Result<Reply> {
    dispatch(host, op, input).map(Reply::Json)
}

fn dispatch(host: &Mutex<Host>, op: &str, input: &str) -> Result<Value> {
    let request: Request = parse(input)?;
    let host = lock_host(host)?;
    match op {
        "items" => {
            require_unlocked(host.session())?;
            let members = request
                .folder
                .as_deref()
                .map(|uuid| host.folder_members(uuid));
            list(
                host.session(),
                &required(request.query)?,
                request.kind,
                members,
            )
        }
        "item" => detail(host.session(), required(request.id)?),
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
    session: &OwnerSession,
    query: &str,
    kind: Option<CredentialKind>,
    members: Option<BTreeSet<u64>>,
) -> Result<Value> {
    let rows: Vec<_> = session
        .search(query)?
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
    Ok(json!({"items": rows}))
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
