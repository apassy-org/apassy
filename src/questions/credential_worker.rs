//! The asking Mac's credential requests on the relay (ADR 0049, contract
//! relay-credential-request-v1, section 5).
//!
//! While a call of an agent waits for an open credential request whose field list this
//! session knows, the worker posts one signed card for it, reads the answers of the other
//! devices, and applies the first one that passes every check: a live trusted iPhone or
//! Mac row with the exact relay number of the stamped sender, the key of the answer kind,
//! the signature, the card digest, the values digest, the time, and an open request. A
//! save goes through `Vault::save_fields_for_request`, as a paste on this Mac does, so
//! the agent's waiting call returns. When the request ends (answered here or there,
//! dismissed), the worker posts a signed settle. Nothing here is persistent: a lock, a
//! restart, or another vault drops every card, and the relay expires them.
//!
//! An Activity line names each answer that counted or not, by device, never a value.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use super::credential_request::{
    self as protocol, Agent, Answer, Asker, Card, CardField, Choice, DeviceKind, Outcome, Receipt,
    SignedBody, VerifiedCard, body_signature_message,
};
use super::envelope::{Sealed, answer_aad, card_aad, new_qid, settle_aad};
use super::worker::{Active, Shared, lock, unix_now};
use crate::vault::agent_items::{CredentialRequestState, RequestOutcome};
use crate::vault::{
    ActivityDecision, NewActivity, QuestionKey, SecretValue, TrustedDeviceKind, Vault,
    VaultErrorKind,
};

/// At most this many credential cards of this Mac wait on the relay at once: the relay
/// keeps ten open questions per asking device, for runs, access requests, and Connect.
const MAX_IN_FLIGHT: usize = 1;
/// A card goes out only while the agent's call still waits this long.
const MIN_WAIT_LEFT: u64 = 30;
/// The operation of the Activity lines.
pub const OPERATION: &str = "answer credential request";
/// Why a request waits on this Mac only.
const BUSY: &str = concat!(
    "Answer on this ",
    crate::computer!(),
    ". Another request uses the relay now."
);
const NOT_SENT: &str = concat!(
    "Answer on this ",
    crate::computer!(),
    ". It could not be sent to your other devices."
);

struct Published {
    request_id: u64,
    card: VerifiedCard,
    sealed: Sealed,
    key: QuestionKey,
    posted: bool,
    after: u64,
    next: Instant,
    tries: usize,
    /// The device whose answer counted: (UUID, name, kind).
    answered: Option<(String, String, DeviceKind)>,
    /// The answers that did not open or parse ([`skipped`]): the relay can make any number.
    skipped: u32,
    settle: Option<Sealed>,
    settled: bool,
}

/// One open request, read under the vault lock.
struct Open {
    request: crate::vault::agent_items::CredentialRequest,
    fields: Option<Vec<crate::vault::request_fields::RequestField>>,
    waiting_until: u64,
}

pub(super) fn run(shared: &Shared) {
    let mut published: BTreeMap<String, Published> = BTreeMap::new();
    let mut epoch = None;
    while !shared.stop.load(Ordering::SeqCst) {
        let active = lock(&shared.state).active.clone();
        let Some(active) = active else {
            published.clear();
            clear_view(shared);
            shared.sleep(Duration::from_millis(250));
            continue;
        };
        if epoch != Some(active.epoch) {
            published.clear();
            clear_view(shared);
            epoch = Some(active.epoch);
        }
        published.retain(|_, entry| entry.card.card.expires_at > unix_now());
        step(shared, &active, &mut published);
        shared.sleep(Duration::from_millis(250));
    }
}

fn clear_view(shared: &Shared) {
    let mut view = lock(&shared.view);
    if !view.credential_local_only.is_empty() || !view.credential_posted.is_empty() {
        view.credential_local_only.clear();
        view.credential_posted.clear();
        drop(view);
        shared.changed();
    }
}

fn set_local_only(shared: &Shared, id: u64, why: Option<&str>) {
    let mut view = lock(&shared.view);
    let changed = match why {
        Some(why) => {
            view.credential_local_only
                .insert(id, why.to_owned())
                .as_deref()
                != Some(why)
        }
        None => view.credential_local_only.remove(&id).is_some(),
    };
    drop(view);
    if changed {
        shared.changed();
    }
}

fn step(shared: &Shared, active: &Active, published: &mut BTreeMap<String, Published>) {
    let snapshot = {
        let mut guard = lock(&shared.vault);
        let Some(vault) = Shared::vault_of(&mut guard, active) else {
            return;
        };
        let Some(key) = vault.question_key().ok().flatten() else {
            return;
        };
        let Ok(identity) = vault.sync_identity() else {
            return;
        };
        let open: Vec<Open> = vault
            .credential_requests(true)
            .unwrap_or_default()
            .into_iter()
            .map(|request| Open {
                fields: vault.request_fields(request.id),
                waiting_until: vault.request_waiting_until(request.id),
                request,
            })
            .collect();
        let states: BTreeMap<u64, CredentialRequestState> = published
            .values()
            .filter_map(|entry| {
                vault
                    .credential_request(entry.request_id)
                    .ok()
                    .map(|request| (entry.request_id, request.state))
            })
            .collect();
        (key, identity.vault_id, open, states)
    };
    let (key, vault_id, open, states) = snapshot;
    let now = unix_now();
    // 1. New cards for the requests that an agent waits for now.
    for item in &open {
        let id = item.request.id;
        let live = published
            .values()
            .any(|entry| entry.request_id == id && entry.card.card.expires_at > now);
        if live {
            continue;
        }
        let Some(fields) = &item.fields else {
            continue;
        };
        if item.waiting_until < now.saturating_add(MIN_WAIT_LEFT) {
            continue;
        }
        // A waiting run publishes first on the same carrier.
        if !shared.queue.pending().is_empty() {
            continue;
        }
        let in_flight = published
            .values()
            .filter(|entry| !entry.settled && entry.card.card.expires_at > now)
            .count();
        if in_flight >= MAX_IN_FLIGHT {
            set_local_only(shared, id, Some(BUSY));
            continue;
        }
        match build(active, &key, &vault_id, &item.request, fields, now) {
            Some(entry) => {
                set_local_only(shared, id, None);
                published.insert(entry.card.card.qid.clone(), entry);
            }
            None => set_local_only(shared, id, Some(NOT_SENT)),
        }
    }
    // 2. Post, read the answers, and settle.
    for (qid, entry) in published.iter_mut() {
        if Instant::now() < entry.next || entry.settled {
            continue;
        }
        let expires_at = entry.card.card.expires_at;
        let state = states
            .get(&entry.request_id)
            .copied()
            .unwrap_or(CredentialRequestState::Open);
        if !entry.posted && state == CredentialRequestState::Open {
            if expires_at.saturating_sub(unix_now()) <= 10 {
                continue;
            }
            entry.tries += 1;
            match active
                .client
                .post_question(qid, "member", expires_at, &entry.sealed)
            {
                Ok(_) => {
                    entry.posted = true;
                    lock(&shared.view)
                        .credential_posted
                        .insert(entry.request_id, qid.clone());
                    shared.changed();
                }
                Err(error) if error.status() == Some(409) => entry.posted = true,
                Err(error) => {
                    set_local_only(shared, entry.request_id, Some(NOT_SENT));
                    let wait = if error.can_pass() {
                        [2, 4, 8, 16, 30][entry.tries.saturating_sub(1).min(4)]
                    } else {
                        300
                    };
                    entry.next = Instant::now() + Duration::from_secs(wait);
                    continue;
                }
            }
        }
        if entry.posted && state == CredentialRequestState::Open && expires_at > unix_now() {
            read_answers(shared, active, qid, entry);
        }
        let state = {
            let guard = lock(&shared.vault);
            guard
                .as_ref()
                .filter(|vault| {
                    !vault.is_locked()
                        && vault.path() == active.path
                        && vault.epoch() == active.epoch
                })
                .and_then(|vault| vault.credential_request(entry.request_id).ok())
                .map(|request| request.state)
        };
        if entry.posted
            && let Some(state) = state.filter(|state| *state != CredentialRequestState::Open)
        {
            settle(active, qid, entry, state);
        }
        entry.next = Instant::now() + shared.config.access_every;
    }
    let mut view = lock(&shared.view);
    let before = view.credential_posted.len();
    view.credential_posted
        .retain(|_, qid| published.get(qid).is_some_and(|entry| !entry.settled));
    let changed = view.credential_posted.len() != before;
    drop(view);
    if changed {
        shared.changed();
    }
}

/// Make the signed, sealed card of `request`.
fn build(
    active: &Active,
    key: &QuestionKey,
    vault_id: &str,
    request: &crate::vault::agent_items::CredentialRequest,
    fields: &[crate::vault::request_fields::RequestField],
    now: u64,
) -> Option<Published> {
    let qid = new_qid()?;
    let expires_at = now.checked_add(protocol::LIFETIME)?;
    let clean = crate::vault::usage::clean;
    let agent = match clean(&request.agent_name, 64) {
        name if name.is_empty() => "Agent".to_owned(),
        name => name,
    };
    let vault_name = active
        .path
        .file_stem()
        .and_then(|stem| stem.to_str())
        .map(|stem| clean(stem, 128))
        .unwrap_or_default();
    let card = Card {
        vault_id: vault_id.to_owned(),
        team_id: active.team_id.clone(),
        qid: qid.clone(),
        key_id: key.key_id(),
        to: "member".to_owned(),
        request_id: request.id.to_string(),
        asker: Asker {
            device: active.me.uuid.clone(),
            relay_device_id: active.client.device_id()?,
            name: clean(&active.me.name, 64),
        },
        vault_name,
        agent: Agent {
            id: request.agent_id.to_string(),
            name: agent,
        },
        name: request.name.clone(),
        purpose: request.purpose.clone(),
        where_to_get: request.where_to_get.clone(),
        where_domain: request.where_domain.clone(),
        project: clean(&request.project_label, 256),
        fields: fields.iter().map(CardField::of).collect(),
        created_at: now,
        expires_at,
    };
    card.validate().ok()?;
    let body = serde_json::to_vec(&card).ok()?;
    let signature = active
        .client
        .sign(&body_signature_message("card", &body).ok()?)
        .ok()?;
    let wrapper = SignedBody::new("card", &body, &signature).ok()?;
    let sealed = Sealed::new(
        key,
        &card_aad(&card.team_id, &qid, &card.key_id, "member", expires_at),
        &serde_json::to_vec(&wrapper).ok()?,
    )?;
    Some(Published {
        request_id: request.id,
        card: VerifiedCard {
            card,
            body,
            digest: wrapper.digest,
        },
        sealed,
        key: key.clone(),
        posted: false,
        after: 0,
        next: Instant::now(),
        tries: 0,
        answered: None,
        skipped: 0,
        settle: None,
        settled: false,
    })
}

/// Read the new answers of `qid` in arrival order; the first that counts ends the reading.
fn read_answers(shared: &Shared, active: &Active, qid: &str, entry: &mut Published) {
    let Ok(list) = active.client.answers(qid, entry.after, Duration::ZERO) else {
        return;
    };
    let card = &entry.card.card;
    for record in list.answers {
        entry.after = entry.after.max(record.id);
        // Contract section 5: every answer that does not count gets an Activity line.
        if record.key_id != card.key_id {
            skipped(
                shared,
                active,
                card,
                record.device_id,
                &mut entry.skipped,
                "it is sealed with another key",
            );
            continue;
        }
        if record.sealed().ciphertext_len() > protocol::MAX_ANSWER_BYTES + 16 {
            skipped(
                shared,
                active,
                card,
                record.device_id,
                &mut entry.skipped,
                "it is too large",
            );
            continue;
        }
        let aad = answer_aad(&card.team_id, qid, &card.key_id, record.device_id);
        let Some(plaintext) = record.sealed().open(&entry.key, &aad) else {
            skipped(
                shared,
                active,
                card,
                record.device_id,
                &mut entry.skipped,
                "it does not open with the key of this request",
            );
            continue;
        };
        let Ok(answer) = Answer::parse(&plaintext) else {
            skipped(
                shared,
                active,
                card,
                record.device_id,
                &mut entry.skipped,
                "it is not a credential answer",
            );
            continue;
        };
        drop(plaintext);
        let mut guard = lock(&shared.vault);
        let Some(vault) = Shared::vault_of(&mut guard, active) else {
            return;
        };
        let result = apply(vault, active, &entry.card, answer, record.device_id);
        drop(guard);
        match result {
            Ok(device) => {
                entry.answered = Some(device);
                shared.changed();
                return;
            }
            Err(_) => shared.changed(),
        }
    }
}

/// At most this many answers of one card that do not open or parse get a line each, then
/// one line says that more came: the relay is untrusted and can post any number.
const MAX_SKIPPED_LINES: u32 = 3;

/// One Activity line for an answer that does not reach the checks of [`apply`]: the
/// device of the stamped relay number and the reason, never a value. `count` counts them
/// for the card ([`MAX_SKIPPED_LINES`]).
fn skipped(
    shared: &Shared,
    active: &Active,
    card: &Card,
    device_id: u64,
    count: &mut u32,
    why: &str,
) {
    *count = count.saturating_add(1);
    if *count > MAX_SKIPPED_LINES + 1 {
        return;
    }
    let mut guard = lock(&shared.vault);
    let Some(vault) = Shared::vault_of(&mut guard, active) else {
        return;
    };
    let device = vault
        .trusted_devices()
        .unwrap_or_default()
        .into_iter()
        .find(|device| device.relay_devices.get(&active.team_id) == Some(&device_id))
        .map_or_else(
            || "an unknown device".to_owned(),
            |device| super::worker::answered_on_label(&device),
        );
    let _ = vault.record_activity(&NewActivity {
        agent_id: card.agent.id.parse().ok(),
        agent_name: card.agent.name.clone(),
        item_id: None,
        operation: OPERATION.to_owned(),
        decision: ActivityDecision::Deny,
        reason: if *count > MAX_SKIPPED_LINES {
            format!(
                "More answers to the request for \"{}\" did not open or parse. Apassy logs no more of them for this request.",
                card.name
            )
        } else {
            format!(
                "An answer from {device} to the request for \"{}\" did not count: {why}.",
                card.name
            )
        },
    });
    drop(guard);
    shared.changed();
}

/// Check one answer and apply it: the save of every value, or the dismissal. Each
/// refusal writes an Activity line with the device and the reason, never a value.
fn apply(
    vault: &mut Vault,
    active: &Active,
    card: &VerifiedCard,
    answer: Answer,
    device_id: u64,
) -> Result<(String, String, DeviceKind), &'static str> {
    let c = &card.card;
    let devices = super::worker::answering_in(vault, active).unwrap_or_default();
    let sender = devices.iter().find(|device| {
        device.uuid == answer.by
            && device.uuid != active.me.uuid
            && device.relay_devices.get(&active.team_id) == Some(&device_id)
    });
    let refuse = |vault: &mut Vault, device: &str, why: &'static str| {
        let _ = vault.record_activity(&NewActivity {
            agent_id: c.agent.id.parse().ok(),
            agent_name: c.agent.name.clone(),
            item_id: None,
            operation: OPERATION.to_owned(),
            decision: ActivityDecision::Deny,
            reason: format!(
                "An answer from {device} to the request for \"{}\" did not count: {why}.",
                c.name
            ),
        });
        Err(why)
    };
    let Some(sender) = sender.cloned() else {
        return refuse(
            vault,
            "an unknown device",
            "it is not a device of this vault",
        );
    };
    let name = super::worker::answered_on_label(&sender);
    let (kind, key) = match (sender.kind, answer.kind) {
        (TrustedDeviceKind::Watch, _) => {
            return refuse(vault, &name, "an Apple Watch cannot answer it");
        }
        (TrustedDeviceKind::Iphone, Choice::Save) => (
            DeviceKind::Iphone,
            sender
                .answer_key
                .clone()
                .filter(|key| *key != sender.sign_key),
        ),
        (TrustedDeviceKind::Iphone, Choice::Dismiss) => {
            (DeviceKind::Iphone, Some(sender.sign_key.clone()))
        }
        (TrustedDeviceKind::Mac, _) => (DeviceKind::Mac, Some(sender.sign_key.clone())),
    };
    let Some(key) = key else {
        return refuse(vault, &name, "the device has no key for this answer");
    };
    if answer.verify(card, &key, unix_now()).is_err() {
        return refuse(
            vault,
            &name,
            "it is not signed for this request, changed, or too old",
        );
    }
    let Ok(id) = c.request_id.parse::<u64>() else {
        return refuse(vault, &name, "the request is not known");
    };
    let folder = match vault.credential_request(id) {
        Ok(request) if request.state == CredentialRequestState::Open => request.folder,
        _ => return refuse(vault, &name, "the request was already answered"),
    };
    let done = match answer.kind {
        Choice::Save => {
            let Ok(fields) = c.request_fields() else {
                return refuse(vault, &name, "the fields of the card are not valid");
            };
            let values: Vec<SecretValue> = answer
                .values
                .iter()
                .map(|value| SecretValue::new(value.value.expose().to_owned()))
                .collect();
            let mut saved = vault.save_fields_for_request(id, &fields, &values, folder.as_deref());
            // A folder that is gone gives way to the top level, as on this Mac.
            if folder.is_some()
                && saved
                    .as_ref()
                    .is_err_and(|error| error.kind() == VaultErrorKind::NotFound)
            {
                saved = vault.save_fields_for_request(id, &fields, &values, None);
            }
            drop(values);
            saved.map(|_| "saved").map_err(|_| ())
        }
        Choice::Dismiss => vault
            .settle_credential_request(id, RequestOutcome::Dismissed)
            .map(|()| "dismissed")
            .map_err(|_| ()),
    };
    drop(answer);
    match done {
        Ok(verb) => {
            let _ = vault.record_activity(&NewActivity {
                agent_id: c.agent.id.parse().ok(),
                agent_name: c.agent.name.clone(),
                item_id: None,
                operation: OPERATION.to_owned(),
                decision: if verb == "saved" {
                    ActivityDecision::Allow
                } else {
                    ActivityDecision::Deny
                },
                reason: format!("\"{}\" was {verb} on {name}.", c.name),
            });
            Ok((sender.uuid.clone(), name, kind))
        }
        Err(()) => refuse(vault, &name, "the vault could not save it"),
    }
}

/// Post the signed settle once the request ended on this Mac.
fn settle(active: &Active, qid: &str, entry: &mut Published, state: CredentialRequestState) {
    // The key that sealed the card seals its settle, also after a rotation.
    let key = entry.key.clone();
    let c = &entry.card.card;
    if c.expires_at <= unix_now() {
        entry.settled = true;
        return;
    }
    if entry.settle.is_none() {
        let (answered_by, mut device_name, device_kind) = entry.answered.clone().unwrap_or((
            active.me.uuid.clone(),
            crate::vault::usage::clean(&active.me.name, 64),
            DeviceKind::Mac,
        ));
        let outcome = if state == CredentialRequestState::Saved {
            Outcome::Saved
        } else {
            Outcome::Dismissed
        };
        loop {
            let receipt = Receipt {
                vault_id: c.vault_id.clone(),
                team_id: c.team_id.clone(),
                qid: c.qid.clone(),
                request_id: c.request_id.clone(),
                asker: c.asker.device.clone(),
                digest: entry.card.digest.clone(),
                outcome,
                answered_by: answered_by.clone(),
                device_name: device_name.clone(),
                device_kind,
                at: unix_now(),
                expires_at: c.expires_at,
            };
            let Ok(bytes) = serde_json::to_vec(&receipt) else {
                return;
            };
            if bytes.len() <= 512 {
                entry.settle = (|| {
                    let signature = active
                        .client
                        .sign(&body_signature_message("settle", &bytes).ok()?)
                        .ok()?;
                    let wrapper = SignedBody::new("settle", &bytes, &signature).ok()?;
                    Sealed::new(
                        &key,
                        &settle_aad(&c.team_id, qid, &c.key_id),
                        &protocol::padded(&serde_json::to_vec(&wrapper).ok()?).ok()?,
                    )
                })();
                break;
            }
            if device_name.pop().is_none() {
                return;
            }
        }
    }
    let Some(settle) = &entry.settle else {
        return;
    };
    match active.client.settle(qid, settle) {
        Ok(()) => entry.settled = true,
        Err(error) if !error.can_pass() => entry.settled = true,
        Err(_) => {}
    }
}

/// The switch of one device for credential requests (connect-requests-v1 section 9). The check
/// of the device and the save are in one step with the vault locked, so nothing comes between.
#[cfg(test)]
mod requests_off_tests {
    use super::super::credential_request::{AnswerValue, SecretText};
    use super::super::worker::test_session::{Device, Session};
    use super::*;
    use crate::agent::wire::RequestFieldSpec;
    use crate::sync::{DeviceKey, encode_b64u};
    use crate::vault::agent_items::NewCredentialRequest;
    use crate::vault::request_fields::normalize_fields;

    const NUMBER: u64 = 7;

    /// An open credential request of an agent, and its card.
    fn open_request(session: &Session) -> (u64, VerifiedCard) {
        let (agent, _) = session.agent_and_item();
        let fields = normalize_fields(&[RequestFieldSpec {
            name: "Token".to_owned(),
            env_name: None,
            secret: true,
            kind: None,
        }])
        .unwrap();
        let (request, vault_id) = session.vault(|vault| {
            let id = vault
                .open_credential_request(&NewCredentialRequest {
                    agent_id: agent.id,
                    agent_name: agent.name.clone(),
                    project_key: "/tmp/synthetic-project".to_owned(),
                    project_label: "synthetic-project".to_owned(),
                    name: "Synthetic service".to_owned(),
                    purpose: "Synthetic test".to_owned(),
                    where_to_get: String::new(),
                    folder: None,
                })
                .unwrap();
            (
                vault.credential_request(id).unwrap(),
                vault.sync_identity().unwrap().vault_id,
            )
        });
        let entry = build(
            &session.active,
            &session.key,
            &vault_id,
            &request,
            &fields,
            unix_now(),
        )
        .expect("a card");
        (request.id, entry.card)
    }

    fn answer(card: &VerifiedCard, device: &Device, key: &DeviceKey, kind: Choice) -> Answer {
        let values = match kind {
            Choice::Save => vec![AnswerValue {
                name: card.card.fields[0].name.clone(),
                value: SecretText::new("SYNTH-credential-answer".to_owned()),
            }],
            Choice::Dismiss => Vec::new(),
        };
        let mut answer = Answer::prepare(card, &device.row.uuid, kind, values, unix_now()).unwrap();
        answer.signature = encode_b64u(&key.sign(&answer.message(card).unwrap()).unwrap());
        answer
    }

    #[test]
    fn a_device_that_is_off_saves_and_dismisses_nothing() {
        for (kind, choice, done) in [
            (
                TrustedDeviceKind::Iphone,
                Choice::Save,
                CredentialRequestState::Saved,
            ),
            (
                TrustedDeviceKind::Iphone,
                Choice::Dismiss,
                CredentialRequestState::Dismissed,
            ),
            (
                TrustedDeviceKind::Mac,
                Choice::Save,
                CredentialRequestState::Saved,
            ),
            (
                TrustedDeviceKind::Mac,
                Choice::Dismiss,
                CredentialRequestState::Dismissed,
            ),
        ] {
            let what = format!("{kind:?} {choice:?}");
            let session = Session::new();
            let device = session.device(kind, NUMBER);
            let (id, card) = open_request(&session);
            let key = if kind == TrustedDeviceKind::Iphone && choice == Choice::Save {
                &device.answer
            } else {
                &device.relay
            };
            let signed = answer(&card, &device, key, choice);
            let state = || session.vault(|vault| vault.credential_request(id).unwrap().state);
            let apply = |signed: Answer| {
                session.vault(|vault| apply(vault, &session.active, &card, signed, NUMBER))
            };

            session.turn(&device, false);
            assert_eq!(
                apply(signed.clone()).unwrap_err(),
                "it is not a device of this vault",
                "{what}"
            );
            assert_eq!(state(), CredentialRequestState::Open, "{what}");
            let line = session.vault(|vault| vault.recent_activity(1).unwrap().remove(0));
            assert_eq!(line.operation, OPERATION);
            assert_eq!(line.decision, ActivityDecision::Deny);
            assert!(!line.reason.contains("SYNTH-credential-answer"));

            session.turn(&device, true);
            let (by, _, _) = apply(signed).unwrap();
            assert_eq!(by, device.row.uuid, "{what}");
            assert_eq!(state(), done, "{what}");
        }
    }

    /// An Apple Watch answers no credential request, on or off, with either of its keys.
    #[test]
    fn a_watch_answers_no_credential_request_whatever_its_switch_says() {
        let session = Session::new();
        let watch = session.device(TrustedDeviceKind::Watch, NUMBER);
        let (id, card) = open_request(&session);
        for (on, why) in [
            (true, "an Apple Watch cannot answer it"),
            (false, "it is not a device of this vault"),
        ] {
            session.turn(&watch, on);
            for choice in [Choice::Save, Choice::Dismiss] {
                for key in [&watch.relay, &watch.answer] {
                    let signed = answer(&card, &watch, key, choice);
                    let result =
                        session.vault(|vault| apply(vault, &session.active, &card, signed, NUMBER));
                    assert_eq!(result.unwrap_err(), why, "{on} {choice:?}");
                }
            }
            let state = session.vault(|vault| vault.credential_request(id).unwrap().state);
            assert_eq!(state, CredentialRequestState::Open, "{on}");
        }
    }
}
