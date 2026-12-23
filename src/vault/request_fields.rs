//! The fields of a credential request (ADR 0049, contract broker-v0 section 4c).
//!
//! An agent that asks the owner for a credential names the fields it expects: 1 to
//! [`MAX_REQUEST_FIELDS`], each with a label, an optional variable name, and whether it
//! is secret. The owner fills every field, on this Mac or on another device of the vault
//! (contract relay-credential-request-v1), and the vault saves one item:
//!
//! - **One secret field.** The value goes through the paste detection, as a pasted key
//!   does: provider, variable, hosts, declaration. The variable is the agent's
//!   `env_name`, else the variable of the provider, else one made from the title.
//! - **Several fields.** One Custom item whose fields are custom details named by their
//!   labels (`x_` and the label in hex, [`super::custom_detail_name`]). The first secret
//!   field is the bound field of the item (`env_binding`); the detection of its value
//!   gives the declaration and the placeholder hosts. Each other field gets its own
//!   variable: a synced `vault_secret` row `field-env-v1:<item uuid>` lists them, and
//!   every run of the item gets each of them (`Vault::field_env_extras`, called by
//!   [`Vault::run_extra_bindings`]). A secret field whose value the detection knows gets a
//!   placeholder for its provider's hosts, as a single value does.
//!
//! A variable is the agent's `env_name` when no other credential uses it, else a name
//! made from the title and the label, with `_2`, `_3`… when that is taken too. The
//! answer to the agent lists the labels and the variables, never a value.
//!
//! The field list of an open request lives in memory (`RequestMemory`): the
//! `credential_request` table of schema 18 has no column for it, and a schema step is not
//! worth it for a list that the agent sends with every call. After a restart, an open
//! request has no list until the agent asks again; the app then shows one paste field,
//! as before fields existed.
//!
//! No function here returns or logs a value.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{OptionalExtension, Transaction, TransactionBehavior};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::agent_items::{CredentialRequestState, RequestOutcome};
use super::agents::{EnvBinding, EnvDelivery, checked_env_name, parse_placeholder_host};
use super::detect::{self, Detected};
use super::run_bindings::RunBindingError;
use super::types::{
    Field, ItemSummary, MAX_FIELD_VALUE_BYTES, SecretValue, VaultErrorKind, VaultResult, err,
};
use super::usage::InteractionKind;
use super::{Vault, to_sql_id};
use crate::contracts::CredentialKind;

pub use crate::agent::wire::{RequestFieldKind as FieldKind, RequestFieldSpec};

/// A request names at most this many fields.
pub const MAX_REQUEST_FIELDS: usize = 8;
/// The longest label of a field, in bytes: the label of a custom detail.
pub const MAX_FIELD_LABEL_BYTES: usize = 31;
/// The `vault_secret` rows of the variables of the other fields: this prefix and the
/// item UUID.
pub const FIELD_ENV_PREFIX: &str = "field-env-v1:";
/// The shortest secret value, in bytes: a run masks each secret in its output, and the
/// broker refuses a shorter one (`MIN_MASK_BYTES` of `broker::exec`). A field that is not
/// secret has no floor: a run gives it as it is, without masking.
pub const MIN_SECRET_BYTES: usize = 4;
/// The longest variable name that a suffix may extend.
const MAX_DERIVED_BYTES: usize = 60;

/// One field of a credential request, checked ([`normalize_fields`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestField {
    /// The label that the owner sees, such as "Client ID".
    pub name: String,
    /// The variable that the agent wants for it.
    pub env_name: Option<String>,
    pub secret: bool,
    pub kind: FieldKind,
}

impl RequestField {
    /// The field as the agent sent it again.
    pub fn spec(&self) -> RequestFieldSpec {
        RequestFieldSpec {
            name: self.name.clone(),
            env_name: self.env_name.clone(),
            secret: self.secret,
            kind: Some(self.kind),
        }
    }
}

/// Check the fields of an agent's request. The error is one line for the agent.
pub fn normalize_fields(spec: &[RequestFieldSpec]) -> Result<Vec<RequestField>, String> {
    if spec.is_empty() || spec.len() > MAX_REQUEST_FIELDS {
        return Err(format!(
            "List 1 to {MAX_REQUEST_FIELDS} fields in fields: each with name, secret, and an optional env_name."
        ));
    }
    let mut out = Vec::with_capacity(spec.len());
    let mut labels = BTreeSet::new();
    let mut names = BTreeSet::new();
    for field in spec {
        let name: String = field
            .name
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect::<String>()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        if name.is_empty() || name.len() > MAX_FIELD_LABEL_BYTES {
            return Err(format!(
                "Each field needs a name of 1 to {MAX_FIELD_LABEL_BYTES} bytes, such as \"Client ID\"."
            ));
        }
        if crate::otp::is_otp_label(&name) {
            return Err(
                "One-time password setup keys are added in Apassy by the owner, not through a request."
                    .to_owned(),
            );
        }
        if !labels.insert(name.to_lowercase()) {
            return Err(format!("Two fields have the name \"{name}\"."));
        }
        if let Some(env) = &field.env_name {
            if checked_env_name(env).is_err() {
                return Err(format!(
                    "The env_name of \"{name}\" is not valid: A-Z, 0-9, and _, not starting with a digit, at most 64 bytes, and not APASSY_*, LD_*, or DYLD_*."
                ));
            }
            if !names.insert(env.clone()) {
                return Err(format!("Two fields have the env_name {env}."));
            }
        }
        let kind = field.kind.unwrap_or(if field.secret {
            FieldKind::Secret
        } else {
            FieldKind::Text
        });
        if kind == FieldKind::Secret && !field.secret {
            return Err(format!(
                "The field \"{name}\" has kind secret: set secret to true."
            ));
        }
        out.push(RequestField {
            name,
            env_name: field.env_name.clone(),
            secret: field.secret,
            kind,
        });
    }
    if !out.iter().any(|field| field.secret) {
        return Err("At least one field must be secret.".to_owned());
    }
    Ok(out)
}

/// The field lists of the open requests and how long an agent waits for each, in
/// memory for the vault session.
#[derive(Debug, Default)]
pub(crate) struct RequestMemory {
    entries: BTreeMap<u64, Remembered>,
}

#[derive(Debug)]
struct Remembered {
    fields: Vec<RequestField>,
    /// A call of the agent waits for the request until this Unix time.
    waiting_until: u64,
}

/// A field of a saved request: its label and its variable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SavedField {
    pub name: String,
    pub env_name: String,
    pub secret: bool,
}

/// What [`Vault::save_fields_for_request`] saved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SavedRequest {
    pub item: ItemSummary,
    pub fields: Vec<SavedField>,
}

/// The variable of one field of an item ([`Vault::field_envs`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldEnv {
    /// The label of the field.
    pub label: String,
    /// The stored field name.
    pub field: String,
    pub env_name: String,
    pub secret: bool,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FieldEnvRow {
    v: u32,
    fields: Vec<FieldEnvEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FieldEnvEntry {
    field: String,
    env_name: String,
    /// Placeholder hosts; empty: the real value.
    hosts: Vec<String>,
}

/// `RESEND_API_KEY` from "Resend API key".
fn slug(text: &str) -> String {
    let mut out = String::new();
    let mut gap = false;
    for c in text.chars() {
        if c.is_ascii_alphanumeric() {
            if gap && !out.is_empty() {
                out.push('_');
            }
            gap = false;
            out.push(c.to_ascii_uppercase());
        } else {
            gap = true;
        }
    }
    out
}

/// A variable from the title and, for an item with several fields, the label.
pub fn derived_env_name(title: &str, label: Option<&str>) -> String {
    let title = slug(title);
    let mut base = match label.map(slug).filter(|label| !label.is_empty()) {
        // "Resend" and "Resend API key" give RESEND_API_KEY, not RESEND_RESEND_API_KEY.
        Some(label) if !title.is_empty() && label.starts_with(&title) => label,
        Some(label) if title.is_empty() => label,
        Some(label) => format!("{title}_{label}"),
        None => title,
    };
    if base.is_empty() {
        base = "CREDENTIAL".to_owned();
    }
    if base.as_bytes()[0].is_ascii_digit() || checked_env_name(&base).is_err() {
        base.insert_str(0, "KEY_");
    }
    base.truncate(MAX_DERIVED_BYTES);
    while base.ends_with('_') {
        base.pop();
    }
    base
}

/// The variables that the `field-env-v1` rows give, except those of the item
/// `except_item` (0: none).
pub(super) fn mapped_env_names(
    conn: &rusqlite::Connection,
    except_item: i64,
) -> VaultResult<BTreeSet<String>> {
    let except: Option<String> = conn
        .query_row(
            "SELECT uuid FROM item WHERE id = ?1",
            [except_item],
            |row| row.get(0),
        )
        .optional()
        .map_err(|_| err(VaultErrorKind::Storage))?;
    let mut stmt = conn
        .prepare("SELECT name, value FROM vault_secret WHERE substr(name, 1, 13) = ?1")
        .map_err(|_| err(VaultErrorKind::Storage))?;
    let rows = stmt
        .query_map([FIELD_ENV_PREFIX], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?))
        })
        .map_err(|_| err(VaultErrorKind::Storage))?;
    let mut out = BTreeSet::new();
    for row in rows {
        let (name, value) = row.map_err(|_| err(VaultErrorKind::Storage))?;
        if except
            .as_deref()
            .is_some_and(|uuid| name.strip_prefix(FIELD_ENV_PREFIX) == Some(uuid))
        {
            continue;
        }
        if let Ok(row) = serde_json::from_slice::<FieldEnvRow>(&value) {
            out.extend(row.fields.into_iter().map(|entry| entry.env_name));
        }
    }
    Ok(out)
}

/// The variable of each field: the wanted name when it is free, else a derived one.
fn resolve_env_names(
    tx: &Transaction<'_>,
    title: &str,
    fields: &[RequestField],
    detected_single: Option<&str>,
) -> VaultResult<Vec<String>> {
    let mut used = BTreeSet::new();
    let mut out = Vec::with_capacity(fields.len());
    for field in fields {
        let derived = if fields.len() == 1 {
            detected_single
                .filter(|name| checked_env_name(name).is_ok())
                .map_or_else(|| derived_env_name(title, None), str::to_owned)
        } else {
            derived_env_name(title, Some(&field.name))
        };
        let mut chosen = None;
        for candidate in field
            .env_name
            .iter()
            .cloned()
            .chain(std::iter::once(derived.clone()))
        {
            if checked_env_name(&candidate).is_ok()
                && !used.contains(&candidate)
                && !super::agent_items::env_name_taken(tx, 0, &candidate)?
            {
                chosen = Some(candidate);
                break;
            }
        }
        let chosen = match chosen {
            Some(name) => name,
            None => {
                let mut found = None;
                for n in 2..100 {
                    let candidate = format!("{derived}_{n}");
                    if checked_env_name(&candidate).is_ok()
                        && !used.contains(&candidate)
                        && !super::agent_items::env_name_taken(tx, 0, &candidate)?
                    {
                        found = Some(candidate);
                        break;
                    }
                }
                found.ok_or_else(|| err(VaultErrorKind::AlreadyExists))?
            }
        };
        used.insert(chosen.clone());
        out.push(chosen);
    }
    Ok(out)
}

/// The placeholder hosts of a secret value that the detection knows, as a single value
/// gets them: not for a provider that signs requests with the secret, and only when the
/// value is long enough for a placeholder.
fn placeholder_lines(found: Option<&Detected>, value: &str) -> Vec<String> {
    let Some(found) = found else {
        return Vec::new();
    };
    let signs = found
        .provider
        .as_deref()
        .and_then(super::providers::find)
        .is_some_and(|provider| provider.real_value);
    if signs
        || found.hosts.is_empty()
        || found.hosts.len() > super::agents::MAX_PLACEHOLDER_HOSTS
        || crate::broker::proxy::mint_placeholder(value).is_none()
    {
        return Vec::new();
    }
    let mut lines = Vec::new();
    for host in &found.hosts {
        let Some((name, port)) = parse_placeholder_host(host) else {
            return Vec::new();
        };
        let line = if port == 443 {
            name
        } else {
            format!("{name}:{port}")
        };
        if !lines.contains(&line) {
            lines.push(line);
        }
    }
    lines
}

impl Vault {
    /// Keep the field list of the open request `id` for this vault session. The first
    /// list stays while the request is open: a remote card shows the fields that the
    /// owner fills. `waiting_until`: a call of the agent waits until this Unix time.
    pub fn remember_request_fields(
        &mut self,
        id: u64,
        fields: &[RequestField],
        waiting_until: u64,
    ) {
        let entry = self
            .request_memory
            .entries
            .entry(id)
            .or_insert_with(|| Remembered {
                fields: fields.to_vec(),
                waiting_until: 0,
            });
        entry.waiting_until = entry.waiting_until.max(waiting_until);
    }

    /// The field list of the request `id`, when this session knows it.
    pub fn request_fields(&self, id: u64) -> Option<Vec<RequestField>> {
        self.request_memory
            .entries
            .get(&id)
            .map(|entry| entry.fields.clone())
    }

    /// Until when a call of the agent waits for the request `id` (Unix time; 0: none in
    /// this session).
    pub fn request_waiting_until(&self, id: u64) -> u64 {
        self.request_memory
            .entries
            .get(&id)
            .map_or(0, |entry| entry.waiting_until)
    }

    /// The owner fills the fields of the open request `request_id`: one item with the
    /// origin of the request, its variables, and the request settled as saved, in one
    /// transaction. `values` are in the order of `fields`; each is trimmed and must not be
    /// empty. `folder` is a folder UUID; `None` is the top level (pass the request's
    /// folder for its default). One interaction is counted.
    ///
    /// - `NotFound`: no such request, or the folder is gone.
    /// - `Conflict`: the request is not open.
    /// - `InvalidInput`: a list that is not valid, an empty value, a value that is too
    ///   long, a secret shorter than [`MIN_SECRET_BYTES`], or a one-time password link.
    pub fn save_fields_for_request(
        &mut self,
        request_id: u64,
        fields: &[RequestField],
        values: &[SecretValue],
        folder: Option<&str>,
    ) -> VaultResult<SavedRequest> {
        self.require_unlocked()?;
        let checked = normalize_fields(&fields.iter().map(RequestField::spec).collect::<Vec<_>>())
            .map_err(|_| err(VaultErrorKind::InvalidInput))?;
        if checked != fields || values.len() != fields.len() {
            return Err(err(VaultErrorKind::InvalidInput));
        }
        let values: Vec<Zeroizing<String>> = values
            .iter()
            .map(|value| Zeroizing::new(value.expose().trim().to_owned()))
            .collect();
        if values.iter().zip(fields).any(|(value, field)| {
            value.is_empty()
                || value.len() > MAX_FIELD_VALUE_BYTES
                || (field.secret && value.len() < MIN_SECRET_BYTES)
                || crate::otp::is_totp_uri(value)
        }) {
            return Err(err(VaultErrorKind::InvalidInput));
        }
        let request = self.credential_request(request_id)?;
        if request.state != CredentialRequestState::Open {
            return Err(err(VaultErrorKind::Conflict));
        }
        let place = self.add_place(folder)?;
        let origin = request.origin();
        let primary = fields
            .iter()
            .position(|field| field.secret)
            .ok_or_else(|| err(VaultErrorKind::InvalidInput))?;
        let found: Vec<Option<Detected>> = values
            .iter()
            .map(|value| detect::detect_one(value))
            .collect();
        // The agent sets `secret`: a value that the detection knows as a credential (a
        // provider, or a kind such as a key or a database URL) is stored secret anyway.
        let effective: Vec<RequestField> = fields
            .iter()
            .zip(&found)
            .map(|(field, found)| RequestField {
                secret: field.secret
                    || found.as_ref().is_some_and(|found| {
                        found.provider.is_some() || found.kind != CredentialKind::Custom
                    }),
                ..field.clone()
            })
            .collect();
        let single = fields.len() == 1;
        let conn = self.conn_mut()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| err(VaultErrorKind::Storage))?;
        let detected_single = found[primary].as_ref().and_then(|d| d.env_name.as_deref());
        let envs = resolve_env_names(&tx, &request.name, fields, detected_single)?;
        let stored: Vec<String> = fields
            .iter()
            .map(|field| super::custom_detail_name(&field.name))
            .collect();
        // Every accepted secret value has a detection: a plain value always does.
        let base = found[primary]
            .clone()
            .ok_or_else(|| err(VaultErrorKind::InvalidInput))?;
        let one = if single && base.fields.iter().any(|field| field.secret) {
            // One secret value: as a pasted key, with the title of the request.
            Detected {
                title: request.name.clone(),
                env_name: Some(envs[0].clone()),
                line: None,
                ..base
            }
        } else {
            custom_item(
                &request.name,
                &stored,
                &effective,
                &values,
                base,
                &envs[primary],
                primary,
            )
        };
        let item = super::add::add_all_in(
            &tx,
            std::slice::from_ref(&one),
            place.as_ref(),
            Some(&origin),
        )?;
        drop(one);
        let summary = item
            .into_iter()
            .next()
            .ok_or_else(|| err(VaultErrorKind::Storage))?;
        let item_sql = to_sql_id(summary.id)?;
        if !single {
            let uuid: String = tx
                .query_row("SELECT uuid FROM item WHERE id = ?1", [item_sql], |row| {
                    row.get(0)
                })
                .map_err(|_| err(VaultErrorKind::Storage))?;
            let entries: Vec<FieldEnvEntry> = effective
                .iter()
                .enumerate()
                .filter(|(index, _)| *index != primary)
                .map(|(index, field)| FieldEnvEntry {
                    field: stored[index].clone(),
                    env_name: envs[index].clone(),
                    hosts: if field.secret {
                        placeholder_lines(found[index].as_ref(), &values[index])
                    } else {
                        Vec::new()
                    },
                })
                .collect();
            let row = serde_json::to_vec(&FieldEnvRow {
                v: 1,
                fields: entries,
            })
            .map_err(|_| err(VaultErrorKind::Storage))?;
            super::questions::write_secret(&tx, &format!("{FIELD_ENV_PREFIX}{uuid}"), &row, None)?;
        }
        super::agent_items::settle_in(
            &tx,
            &request,
            RequestOutcome::Saved {
                item_id: summary.id,
            },
            &[summary.id],
        )?;
        tx.commit().map_err(|_| err(VaultErrorKind::Storage))?;
        drop(found);
        drop(values);
        self.request_memory.entries.remove(&request_id);
        let _ = self.record_interaction(
            InteractionKind::Question,
            &format!("credential request \"{}\"", request.name),
            &[],
        );
        let saved_fields = if single {
            // The binding of the item, as the detection and the vault made it.
            let env_name = self
                .process_binding(summary.id)
                .ok()
                .flatten()
                .map_or_else(|| envs[0].clone(), |binding| binding.env_name);
            vec![SavedField {
                name: fields[0].name.clone(),
                env_name,
                secret: true,
            }]
        } else {
            effective
                .iter()
                .zip(&envs)
                .map(|(field, env_name)| SavedField {
                    name: field.name.clone(),
                    env_name: env_name.clone(),
                    secret: field.secret,
                })
                .collect()
        };
        Ok(SavedRequest {
            item: summary,
            fields: saved_fields,
        })
    }

    /// The `field-env-v1` row of the item `item_id`, when it has one.
    fn field_env_row(&self, item_id: u64) -> VaultResult<Option<FieldEnvRow>> {
        let conn = self.conn_ref()?;
        let uuid: Option<String> = conn
            .query_row(
                "SELECT uuid FROM item WHERE id = ?1",
                [to_sql_id(item_id)?],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| err(VaultErrorKind::Storage))?;
        let Some(uuid) = uuid else {
            return Ok(None);
        };
        let value: Option<Vec<u8>> = conn
            .query_row(
                "SELECT value FROM vault_secret WHERE name = ?1",
                [format!("{FIELD_ENV_PREFIX}{uuid}")],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| err(VaultErrorKind::Storage))?;
        let Some(value) = value else {
            return Ok(None);
        };
        let row: FieldEnvRow =
            serde_json::from_slice(&value).map_err(|_| err(VaultErrorKind::Storage))?;
        if row.v != 1 || row.fields.len() >= MAX_REQUEST_FIELDS {
            return Err(err(VaultErrorKind::Storage));
        }
        Ok(Some(row))
    }

    /// The fields of an item with several fields and the variable of each: the bound
    /// field first, then the others in their order. Empty for any other item. The contents
    /// of a file are left out: no run gets them ([`Vault::field_env_extras`]). No value.
    pub fn field_envs(&self, item_id: u64) -> VaultResult<Vec<FieldEnv>> {
        let Some(row) = self.field_env_row(item_id)? else {
            return Ok(Vec::new());
        };
        let details = self.details(item_id)?;
        let secret_of = |name: &str| {
            details
                .fields
                .iter()
                .find(|field| field.name == name)
                .map(|field| field.secret)
        };
        let label =
            |name: &str| super::custom_detail_label(name).unwrap_or_else(|| name.to_owned());
        let mut out = Vec::new();
        if let Some(binding) = self.process_binding(item_id)? {
            out.push(FieldEnv {
                label: label(&binding.field),
                secret: secret_of(&binding.field).unwrap_or(true),
                field: binding.field,
                env_name: binding.env_name,
            });
        }
        for entry in row.fields {
            let Some(secret) = secret_of(&entry.field) else {
                continue;
            };
            if self.is_file_contents(item_id, &entry.field)? {
                continue;
            }
            out.push(FieldEnv {
                label: label(&entry.field),
                field: entry.field,
                env_name: entry.env_name,
                secret,
            });
        }
        Ok(out)
    }

    /// The variables of the other fields of an item with several fields, for a run
    /// (`Vault::run_extra_bindings`). A field that the owner removed or emptied, or a
    /// variable that is not valid any more, refuses the run: the agent would miss a value
    /// that it was told it gets. A variable of the contents of a file also refuses it: a
    /// synced row can name them, and they never go to a process.
    pub(super) fn field_env_extras(
        &self,
        item_id: u64,
    ) -> Result<Vec<EnvBinding>, RunBindingError> {
        let Some(row) = self.field_env_row(item_id)? else {
            return Ok(Vec::new());
        };
        let conn = self.conn_ref()?;
        let item = to_sql_id(item_id)?;
        let mut out = Vec::with_capacity(row.fields.len());
        for entry in row.fields {
            // Before the query below, which reads the value.
            if self.is_file_contents(item_id, &entry.field)? {
                return Err(RunBindingError::NeedsField(
                    "one of its variables names the contents of a file. Apassy never gives the contents of a file to a process.",
                ));
            }
            let filled: bool = conn
                .query_row(
                    "SELECT EXISTS (SELECT 1 FROM item_field
                     WHERE item_id = ?1 AND name = ?2 AND length(value) > 0)",
                    (item, entry.field.as_str()),
                    |row| row.get(0),
                )
                .map_err(|_| RunBindingError::Vault(VaultErrorKind::Storage))?;
            if !filled
                || checked_env_name(&entry.env_name).is_err()
                || super::is_passkey_field(&entry.field)
                || super::is_setup_key_field(&entry.field, "")
            {
                return Err(RunBindingError::NeedsField(
                    "a field that one of its variables names is gone or empty. The owner must fill that field of this item in Apassy; asking again for the same name returns this item.",
                ));
            }
            let delivery = if entry.hosts.is_empty() {
                EnvDelivery::Value
            } else if entry.hosts.len() <= super::agents::MAX_PLACEHOLDER_HOSTS
                && entry
                    .hosts
                    .iter()
                    .all(|host| parse_placeholder_host(host).is_some())
            {
                EnvDelivery::Placeholder(entry.hosts)
            } else {
                return Err(RunBindingError::NeedsField(
                    "a variable of this credential has a host that is not valid.",
                ));
            };
            out.push(EnvBinding {
                item_id,
                env_name: entry.env_name,
                field: entry.field,
                delivery,
            });
        }
        Ok(out)
    }
}

/// One Custom item with a custom detail for each field, for [`Vault::save_fields_for_request`].
/// `base`: the detection of the bound field's value (provider, hosts, declaration);
/// `primary`: the index of the bound field.
fn custom_item(
    title: &str,
    stored: &[String],
    fields: &[RequestField],
    values: &[Zeroizing<String>],
    base: Detected,
    env_name: &str,
    primary: usize,
) -> Detected {
    let item_fields: Vec<Field> = fields
        .iter()
        .zip(stored)
        .zip(values)
        .map(|((field, name), value)| Field {
            name: name.clone(),
            value: SecretValue::new(value.as_str().to_owned()),
            secret: field.secret,
        })
        .collect();
    Detected {
        title: title.to_owned(),
        kind: CredentialKind::Custom,
        env_name: Some(env_name.to_owned()),
        env_field: Some(stored[primary].clone()),
        fields: item_fields,
        line: None,
        short_lived: None,
        ..base
    }
}

#[cfg(test)]
mod tests {
    use super::super::ItemDraft;
    use super::*;

    const PASS: &str = "request-fields-synthetic";
    const CONTENTS: &str = "file_data";
    const OTHER: &str = "api_secret";

    /// A Custom item with a `field-env-v1` row, as a synced copy can bring it: a variable
    /// for `file_data` and one for another secret.
    fn synced_item(vault: &mut Vault, service: &str) -> u64 {
        let field = |name: &str, value: &str, secret| Field {
            name: name.to_owned(),
            value: SecretValue::new(value.to_owned()),
            secret,
        };
        let id = vault
            .add(ItemDraft {
                title: "Synthetic".to_owned(),
                kind: CredentialKind::Custom,
                notes: String::new(),
                tags: Vec::new(),
                fields: vec![
                    field("service", service, false),
                    field(CONTENTS, "c3ludGhldGlj", true),
                    field(OTHER, "FAKE-other-secret", true),
                ],
            })
            .unwrap()
            .id;
        write_row(
            vault,
            id,
            &[(CONTENTS, "CONTENTS_ENV"), (OTHER, "OTHER_ENV")],
        );
        id
    }

    fn write_row(vault: &mut Vault, id: u64, fields: &[(&str, &str)]) {
        let row = serde_json::to_vec(&FieldEnvRow {
            v: 1,
            fields: fields
                .iter()
                .map(|(field, env_name)| FieldEnvEntry {
                    field: (*field).to_owned(),
                    env_name: (*env_name).to_owned(),
                    hosts: Vec::new(),
                })
                .collect(),
        })
        .unwrap();
        let tx = vault.conn_mut().unwrap().transaction().unwrap();
        let uuid: String = tx
            .query_row(
                "SELECT uuid FROM item WHERE id = ?1",
                [to_sql_id(id).unwrap()],
                |row| row.get(0),
            )
            .unwrap();
        super::super::questions::write_secret(
            &tx,
            &format!("{FIELD_ENV_PREFIX}{uuid}"),
            &row,
            None,
        )
        .unwrap();
        tx.commit().unwrap();
    }

    fn names(vault: &Vault, id: u64) -> Vec<String> {
        vault
            .field_envs(id)
            .unwrap()
            .into_iter()
            .map(|field| field.env_name)
            .collect()
    }

    #[test]
    fn a_stored_variable_never_gives_the_contents_of_a_file() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = Vault::create(&dir.path().join("vault.db"), PASS).unwrap();
        vault.unlock(PASS).unwrap();

        let file = synced_item(&mut vault, "File");
        assert!(matches!(
            vault.run_extra_bindings(file),
            Err(RunBindingError::NeedsField(_))
        ));
        assert_eq!(names(&vault, file), ["OTHER_ENV"]);
        // A row of the other secrets of a file still works.
        write_row(&mut vault, file, &[(OTHER, "OTHER_ENV")]);
        let extras = vault.run_extra_bindings(file).unwrap();
        assert_eq!(extras.len(), 1);
        assert_eq!(extras[0].field, OTHER);
    }

    #[test]
    fn an_item_that_only_looks_like_a_file_keeps_its_variables() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = Vault::create(&dir.path().join("vault.db"), PASS).unwrap();
        vault.unlock(PASS).unwrap();

        let item = synced_item(&mut vault, "Files");
        let fields: Vec<_> = vault
            .run_extra_bindings(item)
            .unwrap()
            .into_iter()
            .map(|binding| binding.field)
            .collect();
        assert_eq!(fields, [CONTENTS, OTHER]);
        let names = names(&vault, item);
        assert!(names.ends_with(&["CONTENTS_ENV".to_owned(), "OTHER_ENV".to_owned()]));
    }
}
