use apassy::contracts::CredentialKind;
use apassy::owner::owner_store::{OwnerSession, field_label};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{MacCore, lock_host};

use super::{Error, Result, parse, required};

pub(super) const OPS: &[&str] = &["items", "item"];

#[derive(Deserialize)]
struct Request {
    query: Option<String>,
    kind: Option<CredentialKind>,
    id: Option<u64>,
}

pub(super) fn call(core: &MacCore, op: &str, input: &str) -> Result<Value> {
    let request: Request = parse(input)?;
    let host = lock_host(&core.host)?;
    match op {
        "items" => list(host.session(), &required(request.query)?, request.kind),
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

fn list(session: &OwnerSession, query: &str, kind: Option<CredentialKind>) -> Result<Value> {
    require_unlocked(session)?;
    let rows: Vec<_> = session
        .search(query)?
        .into_iter()
        .filter(|row| kind.is_none_or(|kind| row.kind == kind))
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
