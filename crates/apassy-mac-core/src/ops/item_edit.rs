//! The native credential editor and owner actions.

use std::io::Write;
use std::sync::{Arc, Mutex};

use apassy::contracts::CredentialKind;
use apassy::host::{
    Host,
    item_edit::{ItemAction, ItemDesk, RevealedField, answer_duration},
};
use apassy::owner::model::{DetailDraft, ItemDraft, ModelError};
use apassy::owner::owner_store::{MAX_DETAILS, SecretForm};
use apassy::vault::{Environment, exceptions::ExceptionKind};
use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::lock_host;

use super::{Context, Error, Reply, Result, SecretReply, parse, required};

pub(super) struct State(ItemDesk);

impl State {
    pub(super) fn new(context: &Context<'_>) -> Self {
        Self(ItemDesk::new(
            context.host,
            Arc::clone(context.owner_prompt),
        ))
    }

    pub(super) fn tick(&self, host: &Host) {
        self.0.tick(host);
    }

    pub(super) fn shutdown(&self) {
        self.0.shutdown();
    }
}

pub(super) const OPS: &[&str] = &[
    "item_actions",
    "item_form",
    "item_create",
    "item_update",
    "item_archive",
    "item_environment",
    "item_answer_remove",
    "item_always_ask",
    "item_exception_remove",
    "item_confirm_review",
    "item_reveal",
    "item_reveal_field",
    "item_revealed",
    "item_copy",
    "item_code_copy",
    "item_unarchive",
    "item_delete",
    "item_attempt",
    "item_cancel",
];

#[derive(Deserialize)]
struct Request {
    id: Option<u64>,
    revision: Option<u64>,
    review_digest: Option<String>,
    draft: Option<Draft>,
    environment: Option<String>,
    field: Option<String>,
    session: Option<String>,
    attempt: Option<u64>,
    answer: Option<u64>,
    always_ask: Option<bool>,
    agent: Option<u64>,
    kind: Option<String>,
    #[serde(default)]
    secrets: Secrets,
    #[serde(default)]
    detail_secrets: Vec<Option<HexSecret>>,
}

#[derive(Deserialize)]
struct Draft {
    kind: CredentialKind,
    name: String,
    #[serde(default)]
    service: String,
    #[serde(default)]
    project: String,
    #[serde(default)]
    notes: String,
    #[serde(default)]
    username: String,
    #[serde(default)]
    website: String,
    #[serde(default)]
    host: String,
    #[serde(default)]
    database_name: String,
    #[serde(default)]
    field_name: String,
    #[serde(default)]
    public_label: String,
    #[serde(default)]
    details: Vec<DraftDetail>,
}

#[derive(Deserialize)]
struct DraftDetail {
    label: String,
    #[serde(default)]
    value: String,
    #[serde(default)]
    hidden: bool,
    stored: Option<String>,
}

impl From<Draft> for ItemDraft {
    fn from(draft: Draft) -> Self {
        Self {
            kind: draft.kind,
            name: draft.name,
            service: draft.service,
            project: draft.project,
            notes: draft.notes,
            username: draft.username,
            website: draft.website,
            host: draft.host,
            database_name: draft.database_name,
            field_name: draft.field_name,
            public_label: draft.public_label,
            details: draft
                .details
                .into_iter()
                .map(|detail| DetailDraft {
                    label: detail.label,
                    value: detail.value,
                    hidden: detail.hidden,
                    stored: detail.stored,
                })
                .collect(),
        }
    }
}

#[derive(Default, Deserialize)]
struct Secrets {
    token: Option<HexSecret>,
    password: Option<HexSecret>,
    private_key: Option<HexSecret>,
    key_passphrase: Option<HexSecret>,
    custom_value: Option<HexSecret>,
}

impl Secrets {
    fn into_form(self, details: Vec<Option<HexSecret>>, count: usize) -> Result<SecretForm> {
        if count > MAX_DETAILS || details.len() > count {
            return Err(Error::invalid_input());
        }
        let mut form = SecretForm {
            token: take_secret(self.token),
            password: take_secret(self.password),
            private_key: take_secret(self.private_key),
            key_passphrase: take_secret(self.key_passphrase),
            custom_value: take_secret(self.custom_value),
            details: Default::default(),
        };
        for (dest, input) in form.details.iter_mut().zip(details) {
            *dest = take_secret(input);
        }
        Ok(form)
    }
}

pub(super) fn take_secret(secret: Option<HexSecret>) -> String {
    secret.map_or_else(String::new, |mut value| std::mem::take(&mut *value.0))
}

pub(super) struct HexSecret(Zeroizing<String>);

impl<'de> Deserialize<'de> for HexSecret {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        const INVALID: &str = "Expected lowercase hexadecimal UTF-8 bytes.";
        struct HexVisitor;

        impl<'de> Visitor<'de> for HexVisitor {
            type Value = HexSecret;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str(INVALID)
            }

            fn visit_borrowed_str<E: de::Error>(
                self,
                hex: &'de str,
            ) -> std::result::Result<Self::Value, E> {
                if !hex.len().is_multiple_of(2) {
                    return Err(E::custom(INVALID));
                }
                let mut bytes = Zeroizing::new(Vec::with_capacity(hex.len() / 2));
                for pair in hex.as_bytes().chunks_exact(2) {
                    let high = digit(pair[0]).ok_or_else(|| E::custom(INVALID))?;
                    let low = digit(pair[1]).ok_or_else(|| E::custom(INVALID))?;
                    bytes.push(high << 4 | low);
                }
                // Validate before moving the allocation. Invalid bytes stay in
                // the erasing buffer instead of moving into FromUtf8Error.
                std::str::from_utf8(&bytes).map_err(|_| E::custom(INVALID))?;
                let text = String::from_utf8(std::mem::take(&mut *bytes)).expect("validated UTF-8");
                Ok(HexSecret(Zeroizing::new(text)))
            }
        }

        fn digit(byte: u8) -> Option<u8> {
            match byte {
                b'0'..=b'9' => Some(byte - b'0'),
                b'a'..=b'f' => Some(byte - b'a' + 10),
                _ => None,
            }
        }

        deserializer.deserialize_str(HexVisitor)
    }
}

pub(super) fn call(state: &State, host: &Arc<Mutex<Host>>, op: &str, input: &str) -> Result<Reply> {
    let request: Request = parse(input)?;
    let checked = match op {
        "item_environment" => Some(ItemAction::Environment(
            Environment::parse(&required(request.environment)?)
                .map_err(|_| Error::invalid_input())?,
        )),
        "item_answer_remove" => Some(ItemAction::RemoveAnswer(required(request.answer)?)),
        "item_always_ask" => Some(ItemAction::AlwaysAsk(required(request.always_ask)?)),
        "item_exception_remove" => Some(ItemAction::RemoveException {
            agent: required(request.agent)?,
            kind: ExceptionKind::parse(&required(request.kind)?)
                .ok_or_else(Error::invalid_input)?,
        }),
        "item_confirm_review" => Some(ItemAction::ConfirmReview(required(request.review_digest)?)),
        // This operation shows every secret. A request that names a field wants only that one.
        "item_reveal" if request.field.is_some() => return Err(Error::invalid_input()),
        "item_reveal" => Some(ItemAction::Reveal),
        "item_reveal_field" => Some(ItemAction::RevealField(required(request.field)?)),
        "item_copy" => Some(ItemAction::Copy {
            field: required(request.field)?,
            session: request.session,
        }),
        "item_code_copy" => Some(ItemAction::CodeCopy(required(request.field)?)),
        "item_unarchive" => Some(ItemAction::Unarchive),
        "item_delete" => Some(ItemAction::Delete),
        _ => None,
    };
    if let Some(action) = checked {
        let revision = match op {
            "item_code_copy" | "item_unarchive" => None,
            _ => Some(required(request.revision)?),
        };
        let started = state
            .0
            .start(host, required(request.id)?, revision, action)
            .map_err(item_error)?;
        return Ok(Reply::Json(
            json!({"state": started.state, "attempt": started.attempt}),
        ));
    }
    let mut host = lock_host(host)?;
    let reply = match op {
        "item_actions" => actions(&host, required(request.id)?)?,
        "item_form" => form(&host, required(request.id)?)?,
        "item_create" | "item_update" => {
            let draft: ItemDraft = required(request.draft)?.into();
            let secrets = request
                .secrets
                .into_form(request.detail_secrets, draft.details.len())?;
            let saved = if op == "item_create" {
                host.item_create(&draft, &secrets)
            } else {
                host.item_update(
                    required(request.id)?,
                    required(request.revision)?,
                    &draft,
                    &secrets,
                )
            }
            .map_err(item_error)?;
            json!({"id": saved.id, "revision": saved.revision})
        }
        "item_archive" => {
            host.item_archive(required(request.id)?, required(request.revision)?)
                .map_err(item_error)?;
            json!({})
        }
        "item_attempt" => {
            let view = state
                .0
                .attempt(&host, required(request.attempt)?)
                .map_err(item_error)?;
            let mut reply = json!({
                "attempt": view.attempt, "id": view.id, "action": view.action, "state": view.state,
                "outcome": view.outcome, "clear_in": view.clear_in, "message": view.message,
            });
            if view.code == Some("conflict") {
                reply["code"] = json!("conflict");
            }
            reply
        }
        "item_cancel" => {
            state.0.cancel(&mut host, required(request.attempt)?);
            json!({})
        }
        "item_revealed" => {
            return state
                .0
                .revealed(&mut host, required(request.attempt)?, reveal_reply)
                .map_err(item_error)?
                .map(Reply::Secret);
        }
        _ => return Err(Error::invalid_input()),
    };
    Ok(Reply::Json(reply))
}

fn actions(host: &Host, id: u64) -> Result<Value> {
    let actions = host.item_actions(id).map_err(item_error)?;
    let codes: Vec<_> = actions
        .codes
        .into_iter()
        .map(|(field, label)| json!({"field": field, "label": label}))
        .collect();
    let (always_ask, answers) = host.item_rules(id).map_err(item_error)?;
    let answers: Vec<_> = answers.into_iter().map(|answer| json!({
        "id": answer.id, "project": answer.project.label, "duration": answer_duration(answer.expiry),
        "scope": answer.scope.as_str(), "action": answer.action.as_str(),
    })).collect();
    let review = host.review_settings(id).map_err(item_error)?;
    Ok(json!({
        "id": id, "revision": actions.revision, "production": actions.production,
        "archived": actions.archived, "copyable": actions.copyable, "codes": codes,
        "clipboard": actions.clipboard_note.is_none(), "clipboard_note": actions.clipboard_note,
        "always_ask": always_ask, "answers": answers, "review": review,
    }))
}

fn form(host: &Host, id: u64) -> Result<Value> {
    let form = host.item_form(id).map_err(item_error)?;
    let draft = form.draft;
    let stored = |name| {
        form.item
            .secret_lines
            .iter()
            .any(|field| field.name == name)
    };
    let details: Vec<_> = draft
        .details
        .into_iter()
        .map(|detail| json!({
            "label": detail.label, "value": detail.value, "hidden": detail.hidden, "stored": detail.stored,
        }))
        .collect();
    Ok(json!({
        "id": id, "revision": form.item.revision, "kind": draft.kind,
        "name": draft.name, "service": draft.service, "project": draft.project, "notes": draft.notes,
        "username": draft.username, "website": draft.website, "host": draft.host,
        "database_name": draft.database_name, "field_name": draft.field_name,
        "public_label": draft.public_label, "details": details, "environment": form.environment.as_str(),
        "secrets": {
            "token": stored("token"), "password": stored("password"), "private_key": stored("private_key"),
            "key_passphrase": stored("passphrase"),
            "custom_value": draft.kind == CredentialKind::Custom && stored(draft.field_name.as_str()),
        },
    }))
}

fn item_error(error: ModelError) -> Error {
    match error.code {
        "conflict" | "stale_item" => Error::new("conflict", error.message),
        "unsupported_field" => Error::new("not_offered", error.message),
        "category_locked" => Error::new("invalid_input", error.message),
        "busy" | "clipboard_unavailable" => Error::new(error.code, error.message),
        _ => error.into(),
    }
}

fn reveal_reply(id: u64, seconds: u64, fields: &[RevealedField<'_>]) -> Result<SecretReply> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    const FIELD: &[u8] = br#"{"field":"#;
    const LABEL: &[u8] = br#","label":"#;
    const VALUE: &[u8] = br#","hex":""#;
    const VALUE_END: &[u8] = br#""}"#;
    const END: &[u8] = b"]}}";

    // Quote the metadata before allocating the secret buffer. The secret never
    // enters serde, an owned String, or an intermediate JSON value.
    let prefix = format!(r#"{{"ok":true,"result":{{"id":{id},"seconds":{seconds},"values":["#);
    let meta: Vec<_> = fields
        .iter()
        .map(|field| {
            (
                serde_json::to_string(field.field).expect("a field name can be serialized"),
                serde_json::to_string(&field.label).expect("a field label can be serialized"),
            )
        })
        .collect();
    let len = prefix.len()
        + END.len()
        + fields.len().saturating_sub(1)
        + fields
            .iter()
            .zip(&meta)
            .map(|(field, (name, label))| {
                FIELD.len()
                    + name.len()
                    + LABEL.len()
                    + label.len()
                    + VALUE.len()
                    + 2 * field.value.len()
                    + VALUE_END.len()
            })
            .sum::<usize>();
    let mut reply = SecretReply::new(len);
    let mut output = reply.json_mut();
    output
        .write_all(prefix.as_bytes())
        .map_err(|_| Error::internal())?;
    for (index, (field, (name, label))) in fields.iter().zip(meta).enumerate() {
        if index != 0 {
            output.write_all(b",").map_err(|_| Error::internal())?;
        }
        for chunk in [FIELD, name.as_bytes(), LABEL, label.as_bytes(), VALUE] {
            output.write_all(chunk).map_err(|_| Error::internal())?;
        }
        for byte in field.value.bytes() {
            output
                .write_all(&[HEX[(byte >> 4) as usize], HEX[(byte & 15) as usize]])
                .map_err(|_| Error::internal())?;
        }
        output.write_all(VALUE_END).map_err(|_| Error::internal())?;
    }
    output.write_all(END).map_err(|_| Error::internal())?;
    if !output.is_empty() {
        return Err(Error::internal());
    }
    Ok(reply)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escaped_or_non_hex_input_fails_without_exposing_a_value() {
        for input in [
            r#"{"secrets":{"token":"AB"}}"#,
            r#"{"secrets":{"token":"9"}}"#,
            r#"{"secrets":{"token":"ff"}}"#,
            r#"{"secrets":{"token":"\u0036\u0031"}}"#,
        ] {
            assert!(parse::<Request>(input).is_err());
        }
    }

    #[test]
    fn the_reveal_writer_uses_the_secret_buffer() {
        let reply = reveal_reply(
            12,
            30,
            &[RevealedField {
                field: "token",
                label: "Escaped \"label\"".to_owned(),
                value: "test\\\nę",
            }],
        );
        let reply = super::super::reply(reply.map(Reply::Secret));
        let result: Value = serde_json::from_slice(reply.as_bytes()).unwrap();
        assert_eq!(result["result"]["values"][0]["hex"], "746573745c0ac499");
    }
}
