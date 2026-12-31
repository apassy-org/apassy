//! The asking Mac's declaration requests on the relay (ADR 0053, contract
//! relay-declaration-request-v1, section 4).
//!
//! While a call of an agent waits for an open request, the worker posts one signed card
//! with the exact change and reads the answers. The first answer that passes every check
//! counts: an approval of a live trusted iPhone, signed with its Face ID answer key, goes
//! to [`Vault::apply_declaration_request`], which checks the credential and its earlier
//! declaration again. Then the worker posts a signed settle.
//!
//! An answer never makes an owner proof, a session, or a permission. Nothing here is
//! persistent: a lock, a restart, or another vault drops every card.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use super::client::QuestionRecord;
use super::declaration_request::{
    self as protocol, Agent, Answer, Asker, Before, Card, Choice, DeviceKind, Found, Item, Outcome,
    Receipt, SignedBody, Values, VerifiedCard, body_signature_message,
};
use super::envelope::{Sealed, answer_aad, card_aad, new_qid, settle_aad};
use super::worker::{Active, Shared, lock, unix_now};
use crate::vault::declaration_request::{
    DeclarationRefusal, DeclarationRequest, DeclarationRequestState,
};
use crate::vault::usage::clean;
use crate::vault::{ActivityDecision, NewActivity, QuestionKey, TrustedDeviceKind, Vault};

/// At most this many declaration cards of this Mac wait on the relay at once.
const MAX_IN_FLIGHT: usize = 1;
/// A card goes out only while the agent's call still waits this long.
const MIN_WAIT_LEFT: u64 = 30;
/// At most this many Activity lines for the answers of one card that do not count. The
/// relay is untrusted and can post any number.
const MAX_REFUSED_LINES: u32 = 8;
/// The operation of the Activity lines.
pub const OPERATION: &str = "answer declaration request";

struct Published {
    request_id: u64,
    card: VerifiedCard,
    sealed: Sealed,
    key: QuestionKey,
    posted: bool,
    after: u64,
    next: Instant,
    tries: usize,
    /// The iPhone whose answer counted: (UUID, name).
    answered: Option<(String, String)>,
    refused: u32,
    settle: Option<Sealed>,
    settled: bool,
}

/// Whether the card of `record` is a declaration card: another Mac leaves it out.
pub(super) fn is_declaration_record(
    record: &QuestionRecord,
    team_id: &str,
    keys: &[QuestionKey],
) -> bool {
    let aad = card_aad(
        team_id,
        &record.qid,
        &record.key_id,
        &record.to,
        record.expires_at,
    );
    super::answer::key_named(keys, &record.key_id)
        .and_then(|key| record.card().open(key, &aad))
        .is_some_and(|plaintext| protocol::is_declaration_card(&plaintext))
}

pub(super) fn run(shared: &Shared) {
    let mut published: BTreeMap<String, Published> = BTreeMap::new();
    let mut epoch = None;
    while !shared.stop.load(Ordering::SeqCst) {
        let active = lock(&shared.state).active.clone();
        if let Some(active) = active {
            if epoch != Some(active.epoch) {
                published.clear();
                epoch = Some(active.epoch);
            }
            published.retain(|_, entry| entry.card.card.expires_at > unix_now());
            step(shared, &active, &mut published);
        } else {
            published.clear();
        }
        shared.sleep(Duration::from_millis(250));
    }
}

fn step(shared: &Shared, active: &Active, published: &mut BTreeMap<String, Published>) {
    let now = unix_now();
    let (key, vault_id, open) = {
        let mut guard = lock(&shared.vault);
        let Some(vault) = Shared::vault_of(&mut guard, active) else {
            return;
        };
        let requests = vault.declaration_requests();
        if requests.is_empty() && published.is_empty() {
            return;
        }
        // A request ends when its credential changed, also while its card waits.
        for request in &requests {
            if request.state == DeclarationRequestState::Open {
                vault.refresh_declaration_request(request.id);
            }
        }
        let open: Vec<DeclarationRequest> = vault
            .declaration_requests()
            .into_iter()
            .filter(|request| request.state == DeclarationRequestState::Open)
            .collect();
        let (Some(key), Ok(identity)) =
            (vault.question_key().ok().flatten(), vault.sync_identity())
        else {
            return;
        };
        (key, identity.vault_id, open)
    };
    for request in &open {
        let carded = published
            .values()
            .any(|entry| entry.request_id == request.id && !entry.settled);
        let in_flight = published.values().filter(|entry| !entry.settled).count();
        if carded
            || in_flight >= MAX_IN_FLIGHT
            || request.waiting_until < now.saturating_add(MIN_WAIT_LEFT)
            // A waiting run publishes first on the same carrier.
            || !shared.queue.pending().is_empty()
        {
            continue;
        }
        if let Some(entry) = build(active, &key, &vault_id, request, now) {
            published.insert(entry.card.card.qid.clone(), entry);
        } else {
            // No card can carry it: the agent does not wait for an answer that cannot come.
            let mut guard = lock(&shared.vault);
            if let Some(vault) = Shared::vault_of(&mut guard, active) {
                vault.end_declaration_request(request.id, DeclarationRequestState::Ended);
            }
        }
    }
    for (qid, entry) in published.iter_mut() {
        if Instant::now() < entry.next || entry.settled {
            continue;
        }
        let expires_at = entry.card.card.expires_at;
        let is_open =
            state_of(shared, active, entry.request_id) == Some(DeclarationRequestState::Open);
        if !entry.posted && is_open {
            entry.tries += 1;
            match active
                .client
                .post_question(qid, "member", expires_at, &entry.sealed)
            {
                Ok(_) => entry.posted = true,
                Err(error) if error.status() == Some(409) => entry.posted = true,
                Err(error) => {
                    let wait = if error.can_pass() {
                        [2, 4, 8, 16, 30][entry.tries.saturating_sub(1).min(4)]
                    } else {
                        protocol::LIFETIME
                    };
                    entry.next = Instant::now() + Duration::from_secs(wait);
                    continue;
                }
            }
        }
        if entry.posted && is_open {
            read_answers(shared, active, qid, entry);
        }
        match state_of(shared, active, entry.request_id) {
            Some(DeclarationRequestState::Open) => {}
            state if entry.posted => {
                settle(
                    active,
                    qid,
                    entry,
                    state.unwrap_or(DeclarationRequestState::Ended),
                );
            }
            // It ended before the relay had it.
            _ => entry.settled = true,
        }
        entry.next = Instant::now() + shared.config.access_every;
    }
}

fn state_of(shared: &Shared, active: &Active, id: u64) -> Option<DeclarationRequestState> {
    let mut guard = lock(&shared.vault);
    Shared::vault_of(&mut guard, active)?
        .declaration_request(id)
        .map(|request| request.state)
}

/// Make the signed, sealed card of `request`.
fn build(
    active: &Active,
    key: &QuestionKey,
    vault_id: &str,
    request: &DeclarationRequest,
    now: u64,
) -> Option<Published> {
    let qid = new_qid()?;
    let expires_at = now.checked_add(protocol::LIFETIME)?;
    let or = |text: String, other: &str| {
        if text.is_empty() {
            other.to_owned()
        } else {
            text
        }
    };
    let basis = &request.basis;
    let word = |text: Option<&'static str>| text.map(str::to_owned);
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
        vault_name: active
            .path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .map(|stem| clean(stem, 128))
            .unwrap_or_default(),
        agent: Agent {
            id: request.agent_id.to_string(),
            name: or(clean(&request.agent_name, 64), "Agent"),
        },
        project: clean(&request.project_label, 256),
        reason: request.reason.clone(),
        item: Item {
            uuid: basis.uuid.clone(),
            revision: basis.revision,
            event: basis.last_event,
            name: or(clean(&basis.title, 256), "Credential"),
        },
        before: basis
            .before
            .as_ref()
            .map(|(state, sources)| Before::of(state, sources)),
        after: Values::of(&request.after),
        found: Found {
            environment: word(request.found.environment.map(|v| v.as_str())),
            risk: word(request.found.risk.map(|v| v.as_str())),
            scope: word(request.found.scope.map(|v| v.as_str())),
            reversibility: word(request.found.reversibility.map(|v| v.as_str())),
        },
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
        refused: 0,
        settle: None,
        settled: false,
    })
}

/// Read the new answers of `qid` in arrival order; the first that counts, or that ends the
/// request, ends the reading.
fn read_answers(shared: &Shared, active: &Active, qid: &str, entry: &mut Published) {
    let Ok(list) = active.client.answers(qid, entry.after, Duration::ZERO) else {
        return;
    };
    for record in list.answers {
        entry.after = entry.after.max(record.id);
        let card = &entry.card.card;
        // The padded plaintext and the tag of the cipher.
        let opened = (record.key_id == card.key_id
            && record.sealed().ciphertext_len() <= protocol::MAX_ANSWER_BYTES + 16)
            .then(|| {
                let aad = answer_aad(&card.team_id, qid, &card.key_id, record.device_id);
                record.sealed().open(&entry.key, &aad)
            })
            .flatten()
            .and_then(|plaintext| Answer::parse(&plaintext).ok());
        let mut guard = lock(&shared.vault);
        let Some(vault) = Shared::vault_of(&mut guard, active) else {
            return;
        };
        let result = match opened {
            Some(answer) => apply(vault, active, entry, &answer, record.device_id),
            None => Err(Refused {
                device: "an unknown device".to_owned(),
                why: "it does not open, or it is not a declaration answer",
            }),
        };
        match result {
            Ok(device) => {
                entry.answered = Some(device);
                drop(guard);
                shared.changed();
                return;
            }
            Err(refused) => {
                entry.refused = entry.refused.saturating_add(1);
                if entry.refused <= MAX_REFUSED_LINES {
                    log(
                        vault,
                        &entry.card.card,
                        ActivityDecision::Deny,
                        format!(
                            "An answer from {} to the declaration request for \"{}\" did not count: {}.",
                            refused.device, entry.card.card.item.name, refused.why
                        ),
                    );
                }
                drop(guard);
                shared.changed();
            }
        }
    }
}

struct Refused {
    device: String,
    why: &'static str,
}

fn log(vault: &mut Vault, card: &Card, decision: ActivityDecision, reason: String) {
    let _ = vault.record_activity(&NewActivity {
        agent_id: card.agent.id.parse().ok(),
        agent_name: card.agent.name.clone(),
        item_id: None,
        operation: OPERATION.to_owned(),
        decision,
        // The names come from the agent and the credential.
        reason: crate::text::strip_hidden(&reason),
    });
}

/// Check one answer under the vault lock and apply it. `Ok`: the answer counted (the
/// iPhone); the request then ended, also when the credential had changed.
fn apply(
    vault: &mut Vault,
    active: &Active,
    entry: &Published,
    answer: &Answer,
    device_id: u64,
) -> Result<(String, String), Refused> {
    let c = &entry.card.card;
    let sender = super::worker::answering_in(vault, active)
        .unwrap_or_default()
        .into_iter()
        .find(|device| {
            device.uuid == answer.by
                && device.uuid != active.me.uuid
                && device.relay_devices.get(&active.team_id) == Some(&device_id)
        });
    let Some(sender) = sender else {
        return Err(Refused {
            device: "an unknown device".to_owned(),
            why: "it is not a device of this vault",
        });
    };
    let name = super::worker::answered_on_label(&sender);
    let refuse = |why| {
        Err(Refused {
            device: name.clone(),
            why,
        })
    };
    // Only an iPhone has a key that needs Face ID for each signature.
    if sender.kind != TrustedDeviceKind::Iphone {
        return refuse("only an iPhone can answer it");
    }
    // A device was removed, and the key of the questions changed: ask again.
    if vault
        .question_key()
        .ok()
        .flatten()
        .is_none_or(|key| key.key_id() != c.key_id)
    {
        return refuse("the devices of the vault changed after the request");
    }
    let key = match answer.kind {
        Choice::Approve => sender.answer_key.filter(|key| *key != sender.sign_key),
        Choice::Deny => Some(sender.sign_key),
    };
    let Some(key) = key else {
        return refuse("the device has no key for this answer");
    };
    let now = unix_now();
    if answer.verify(&entry.card, &key, now).is_err() {
        return refuse("it is not signed for this request, changed, or too old");
    }
    let id = entry.request_id;
    let waits = vault.declaration_request(id).is_some_and(|request| {
        request.state == DeclarationRequestState::Open && request.waiting_until > now
    });
    if !waits {
        return refuse("the request already ended");
    }
    let title = &c.item.name;
    let (decision, reason) = match answer.kind {
        Choice::Deny => {
            vault.end_declaration_request(id, DeclarationRequestState::Denied);
            (
                ActivityDecision::Deny,
                format!("The new declaration of \"{title}\" was denied on {name}."),
            )
        }
        Choice::Approve => match vault.apply_declaration_request(id) {
            Ok(()) => (
                ActivityDecision::Allow,
                format!(
                    "The declaration of \"{title}\" was approved on {name}: {}, {} risk, {}, {}. It gives no permission.",
                    c.after.environment, c.after.risk, c.after.scope, c.after.reversibility
                ),
            ),
            Err(refusal) => (
                ActivityDecision::Deny,
                format!(
                    "The declaration of \"{title}\" was approved on {name}, but nothing was saved: {}.",
                    match refusal {
                        DeclarationRefusal::Storage => "the vault could not store it",
                        _ => "the credential or its access changed after the request",
                    }
                ),
            ),
        },
    };
    log(vault, c, decision, reason);
    Ok((sender.uuid, name))
}

/// Post the signed settle once the request ended on this Mac.
fn settle(active: &Active, qid: &str, entry: &mut Published, state: DeclarationRequestState) {
    let c = &entry.card.card;
    if c.expires_at <= unix_now() {
        entry.settled = true;
        return;
    }
    if entry.settle.is_none() {
        let (answered_by, mut device_name, device_kind) = match &entry.answered {
            Some((uuid, name)) => (uuid.clone(), name.clone(), DeviceKind::Iphone),
            None => (
                active.me.uuid.clone(),
                clean(&active.me.name, 64),
                DeviceKind::Mac,
            ),
        };
        entry.settle = loop {
            let receipt = Receipt {
                vault_id: c.vault_id.clone(),
                team_id: c.team_id.clone(),
                qid: c.qid.clone(),
                request_id: c.request_id.clone(),
                asker: c.asker.device.clone(),
                digest: entry.card.digest.clone(),
                outcome: match state {
                    DeclarationRequestState::Applied => Outcome::Applied,
                    DeclarationRequestState::Denied => Outcome::Denied,
                    _ => Outcome::Ended,
                },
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
                break seal_settle(active, entry, qid, &bytes);
            }
            if device_name.pop().is_none() {
                return;
            }
        };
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

/// The key that sealed the card seals its settle, also after a rotation.
fn seal_settle(active: &Active, entry: &Published, qid: &str, body: &[u8]) -> Option<Sealed> {
    let c = &entry.card.card;
    let signature = active
        .client
        .sign(&body_signature_message("settle", body).ok()?)
        .ok()?;
    let wrapper = SignedBody::new("settle", body, &signature).ok()?;
    Sealed::new(
        &entry.key,
        &settle_aad(&c.team_id, qid, &c.key_id),
        &protocol::padded(&serde_json::to_vec(&wrapper).ok()?).ok()?,
    )
}

/// The switch and the removal of one device for declaration requests (connect-requests-v1
/// section 9). The check of the device and the write are in one step with the vault locked.
#[cfg(test)]
mod requests_off_tests {
    use super::super::worker::Queue;
    use super::super::worker::test_session::{Device, Session};
    use super::*;
    use crate::sync::{DeviceKey, encode_b64u};
    use crate::vault::declaration_request::NewDeclarationRequest;
    use crate::vault::{Declaration, Environment, Reversibility, RiskLevel, Scope};

    const NUMBER: u64 = 7;
    const UNKNOWN: &str = "it is not a device of this vault";

    /// An open declaration request of an agent, and its card.
    fn open_request(session: &Session) -> (u64, Published) {
        let (agent, item_id) = session.agent_and_item();
        let (request, vault_id) = session.vault(|vault| {
            vault.set_agent_sees_all(agent.id, true).unwrap();
            let new = NewDeclarationRequest {
                agent_id: agent.id,
                agent_name: agent.name.clone(),
                project_label: "synthetic-project".to_owned(),
                reason: "Synthetic reason".to_owned(),
                item_id,
                declaration: Declaration {
                    project: "synthetic-project".to_owned(),
                    environment: Environment::Production,
                    risk: RiskLevel::High,
                    scope: Scope::Admin,
                    reversibility: Reversibility::Irreversible,
                },
            };
            let (id, _) = vault
                .open_declaration_request(&new, unix_now() + 300)
                .unwrap();
            (
                vault.declaration_request(id).unwrap(),
                vault.sync_identity().unwrap().vault_id,
            )
        });
        let entry = build(
            &session.active,
            &session.key,
            &vault_id,
            &request,
            unix_now(),
        )
        .expect("a card");
        (request.id, entry)
    }

    fn signed(entry: &Published, device: &Device, key: &DeviceKey, kind: Choice) -> Answer {
        let mut answer = Answer::prepare(&entry.card, &device.row.uuid, kind, unix_now()).unwrap();
        answer.signature = encode_b64u(&key.sign(&answer.message(&entry.card).unwrap()).unwrap());
        answer
    }

    fn refused(session: &Session, entry: &Published, answer: &Answer) -> &'static str {
        session.vault(
            |vault| match apply(vault, &session.active, entry, answer, NUMBER) {
                Ok(_) => panic!("the answer counted"),
                Err(refused) => refused.why,
            },
        )
    }

    #[test]
    fn an_iphone_that_is_off_or_removed_approves_and_denies_nothing() {
        for (kind, done) in [
            (Choice::Approve, DeclarationRequestState::Applied),
            (Choice::Deny, DeclarationRequestState::Denied),
        ] {
            let session = Session::new();
            let phone = session.device(TrustedDeviceKind::Iphone, NUMBER);
            let gone = session.device(TrustedDeviceKind::Iphone, NUMBER + 1);
            let (id, entry) = open_request(&session);
            let item = session.vault(|vault| vault.declaration_request(id).unwrap().basis.item_id);
            let before = session.vault(|vault| vault.declaration(item).unwrap());
            let key = |device: &Device| match kind {
                Choice::Approve => signed(&entry, device, &device.answer, kind),
                Choice::Deny => signed(&entry, device, &device.relay, kind),
            };
            let state = || session.vault(|vault| vault.declaration_request(id).unwrap().state);

            // Signed while it was on, and it arrives after the switch.
            let early = key(&phone);
            session.turn(&phone, false);
            assert_eq!(refused(&session, &entry, &early), UNKNOWN);
            assert_eq!(state(), DeclarationRequestState::Open);
            assert_eq!(
                session.vault(|vault| vault.declaration(item).unwrap()),
                before
            );

            let late = key(&gone);
            session.vault(|vault| vault.remove_trusted_device(&gone.row.uuid).unwrap());
            let result = session
                .vault(|vault| apply(vault, &session.active, &entry, &late, NUMBER + 1).is_ok());
            assert!(!result, "a removed iPhone answers nothing");
            assert_eq!(state(), DeclarationRequestState::Open);

            session.turn(&phone, true);
            let counted = session
                .vault(|vault| apply(vault, &session.active, &entry, &early, NUMBER).is_ok());
            assert!(counted);
            assert_eq!(state(), done);
            // The same answer again: the request ended.
            assert_eq!(
                refused(&session, &entry, &early),
                "the request already ended"
            );
        }
    }

    /// In the own queue of this Mac only a device with a number there counts.
    #[test]
    fn an_iphone_without_a_number_in_the_own_queue_approves_nothing() {
        let mut session = Session::new();
        let phone = session.device(TrustedDeviceKind::Iphone, NUMBER);
        session.active.queue = Queue::Own;
        session.active.team_id = "t_5n4p6r7t2v".to_owned();
        let (id, entry) = open_request(&session);
        let answer = signed(&entry, &phone, &phone.answer, Choice::Approve);
        assert_eq!(refused(&session, &entry, &answer), UNKNOWN);
        let team = session.active.team_id.clone();
        session.vault(|vault| {
            vault
                .set_trusted_device_relay_id(&phone.row.uuid, &team, NUMBER)
                .unwrap();
        });
        let counted =
            session.vault(|vault| apply(vault, &session.active, &entry, &answer, NUMBER).is_ok());
        assert!(counted);
        let state = session.vault(|vault| vault.declaration_request(id).unwrap().state);
        assert_eq!(state, DeclarationRequestState::Applied);
    }

    /// An Apple Watch and another Mac approve no declaration, with either of their keys.
    #[test]
    fn a_watch_and_a_mac_approve_no_declaration() {
        for kind in [TrustedDeviceKind::Watch, TrustedDeviceKind::Mac] {
            let session = Session::new();
            let device = session.device(kind, NUMBER);
            let (id, entry) = open_request(&session);
            for choice in [Choice::Approve, Choice::Deny] {
                for key in [&device.relay, &device.answer] {
                    let answer = signed(&entry, &device, key, choice);
                    assert_eq!(
                        refused(&session, &entry, &answer),
                        "only an iPhone can answer it",
                        "{kind:?} {choice:?}"
                    );
                }
            }
            let state = session.vault(|vault| vault.declaration_request(id).unwrap().state);
            assert_eq!(state, DeclarationRequestState::Open);
        }
    }
}
