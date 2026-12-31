//! Typed ADR 0049 calls: the credential requests of agents on a Mac of the vault. A child
//! of questions, like `access_requests.rs`, so the carrier stays shared: the same members,
//! and so the same transport (`transport.rs`, ios-core-v1 section 5.15).
//!
//! The iPhone app only: the Apple Watch and the AutoFill extension never read a
//! credential card. A save carries the value of every field inside the sealed answer and
//! is signed in Swift with the Face ID answer key; a dismissal has no value and is signed
//! here with the relay key of the membership.
//!
//! The values of a prepared answer stay in erasing buffers in [`State`] until the answer
//! is posted, fails, is cancelled, or a lock, a suspend, or a vault change drops every
//! preparation. Nothing here logs or returns a value.
//!
//! The submission guard is in memory: at most three POSTs of an answer for each vault and
//! `qid` in this process, and no new preparation after a POST that the relay took. The
//! relay counts the answers of each device as well (`too_many_answers`), and a card lives
//! 540 seconds, so a restart that forgets the count gives no fourth answer.
use super::*;
use apassy::questions::credential_request as credential;
use apassy::vault::{QuestionKey, TrustedDeviceKind};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NoCredentialParams {
    #[serde(rename = "op")]
    _op: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PrepareInput {
    #[serde(rename = "op")]
    _op: String,
    vault_id: String,
    /// The team of the card. Without it, the one route of the vault that holds `qid`.
    #[serde(default)]
    team_id: Option<String>,
    qid: String,
    digest: String,
    kind: credential::Choice,
    /// One value for each field of the card, in its order, for a save. The strings move
    /// into erasing buffers as they are parsed.
    #[serde(default)]
    values: Vec<credential::AnswerValue>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AnswerInput {
    #[serde(rename = "op")]
    _op: String,
    vault_id: String,
    /// The team of the card. Without it, the one route of the vault that holds `qid`.
    #[serde(default)]
    team_id: Option<String>,
    qid: String,
    digest: String,
    kind: credential::Choice,
    time: u64,
    #[serde(default)]
    signature: Option<String>,
}
/// A prepared answer: its values are erased when it drops.
pub(super) struct PreparedCredential {
    answer: credential::Answer,
    selected: Option<String>,
    drops: u64,
    devices: Vec<TrustedDevice>,
    started: Instant,
}
/// The POSTs of the answers to one card in this process. No secret.
#[derive(Default)]
pub(super) struct Sends {
    attempts: u8,
    posted: bool,
    expires_at: u64,
}

const MAX_POSTS: u8 = 3;

fn unavailable() -> CoreError {
    CoreError::new(
        "credential_unavailable",
        "Answer this request on the asking Mac.",
    )
}
fn too_long() -> CoreError {
    CoreError::new(
        "credential_too_long",
        "Too long to send from this iPhone. Paste it on the Mac.",
    )
}

impl Keys {
    fn credential_card(&self, r: &Record, now: u64) -> CoreResult<credential::VerifiedCard> {
        if self.is_removed()
            || r.to != "member"
            || r.key_id == apassy::relay::pairing::HANDOFF_KEY_ID
        {
            return Err(unavailable());
        }
        let (key_id, key) = self.key.as_ref().ok_or_else(unavailable)?;
        if key_id != &r.key_id || r.ciphertext.len() > 43712 {
            return Err(unavailable());
        }
        let key = QuestionKey::from_bytes(key.as_slice().try_into().map_err(|_| unavailable())?);
        let plain = apassy::questions::envelope::Sealed {
            key_id: r.key_id.clone(),
            nonce: r.nonce.clone(),
            ciphertext: r.ciphertext.clone(),
        }
        .open(
            &key,
            &apassy::questions::envelope::card_aad(
                &self.team_id,
                &r.qid,
                &r.key_id,
                &r.to,
                r.expires_at,
            ),
        )
        .ok_or_else(unavailable)?;
        // The dispatch before the parser: a run or access card never reaches it.
        if !credential::is_credential_card(&plain) {
            return Err(unavailable());
        }
        // The asking Mac is a live Mac row with exactly the relay device of the record.
        for mac in &self.devices {
            if mac.kind != TrustedDeviceKind::Mac
                || mac.relay_devices.get(&self.team_id) != Some(&r.from_device_id)
            {
                continue;
            }
            let context = credential::Context {
                vault_id: &self.vault_identity,
                team_id: &self.team_id,
                qid: &r.qid,
                key_id: &r.key_id,
                asker: &mac.uuid,
                relay_device_id: r.from_device_id,
                expires_at: r.expires_at,
            };
            // An ended card is still shown; the callers enable no control from this path.
            if let Ok(card) = credential::verify_card(
                &plain,
                &mac.sign_key,
                &context,
                now.min(r.expires_at.saturating_sub(1)),
            ) {
                return Ok(card);
            }
        }
        Err(unavailable())
    }

    fn credential_receipt(
        &self,
        r: &Record,
        card: &credential::VerifiedCard,
    ) -> Option<credential::Receipt> {
        let s = r.settle.as_ref()?;
        let (id, key) = self.key.as_ref()?;
        if id != &s.key_id {
            return None;
        }
        let plain = envelope::open(
            key,
            &decode_b64u(&s.nonce)?,
            &envelope::settle_aad(&self.team_id, &r.qid, id),
            &decode_b64u(&s.ciphertext)?,
        )?;
        let mac = self.devices.iter().find(|d| {
            d.uuid == card.card.asker.device
                && d.kind == TrustedDeviceKind::Mac
                && d.relay_devices.get(&self.team_id) == Some(&r.from_device_id)
        })?;
        credential::verify_receipt(&plain, &mac.sign_key, card).ok()
    }
}

impl Core {
    /// Take the prepared answers of `qid` in `vault_id` out of the state, by slot: what the
    /// caller drops erases its values.
    fn take_credentials(&self, vault_id: &str, qid: &str) -> BTreeMap<String, PreparedCredential> {
        let mut state = guard(&self.questions);
        let held: Vec<(String, String)> = state
            .credential_prepared
            .keys()
            .filter(|(slot, held)| held == qid && vault_of(slot) == vault_id)
            .cloned()
            .collect();
        held.into_iter()
            .filter_map(|key| {
                let prepared = state.credential_prepared.remove(&key)?;
                Some((key.0, prepared))
            })
            .collect()
    }

    /// The open card of `qid` in `vault_id` with this `digest`, and this iPhone's row,
    /// able to answer `kind`.
    fn credential_open(
        &self,
        vault_id: &str,
        team_id: Option<&str>,
        qid: &str,
        digest: &str,
        kind: credential::Choice,
    ) -> CoreResult<(Using, Record, credential::VerifiedCard, TrustedDevice)> {
        let using = self.context_for(qid, Some(vault_id), team_id)?;
        let r = guard(&self.questions)
            .contexts
            .get(&using.slot)
            .and_then(|c| c.records.get(qid))
            .cloned()
            .ok_or_else(unavailable)?;
        let card = using.keys.credential_card(&r, now())?;
        if r.state != "open" || now() >= card.card.expires_at || digest != card.digest {
            return Err(unavailable());
        }
        let own = using.keys.own_row_as(self.role)?;
        if own.relay_devices.get(&using.keys.team_id) != Some(&using.keys.device_id)
            || own.sign_key != using.member.public_key()
            || (kind == credential::Choice::Save
                && own
                    .answer_key
                    .as_ref()
                    .is_none_or(|answer_key| *answer_key == own.sign_key))
        {
            return Err(unavailable());
        }
        Ok((using, r, card, own))
    }

    pub(crate) fn credential_call(&self, op: &str, request: &str) -> CoreResult<String> {
        match op {
            "credential_requests_list" => {
                let _: NoCredentialParams = params(request)?;
                self.questions_refresh()?;
                self.questions_fetch(Duration::ZERO, false)?;
                let state = guard(&self.questions);
                let mut rows = Vec::new();
                for (slot, context) in &state.contexts {
                    let vault = vault_of(slot);
                    for record in context.records.values() {
                        let Ok(card) = context.keys.credential_card(record, now()) else {
                            continue;
                        };
                        let receipt = context.keys.credential_receipt(record, &card);
                        let own = context.keys.own_row_as(self.role).ok().filter(|d| {
                            d.relay_devices.get(&context.keys.team_id)
                                == Some(&context.keys.device_id)
                        });
                        rows.push(
                            json!({"vault_id":vault,"card":card.card,"digest":card.digest,
                            "state":state_of(record,now()),"receipt":receipt,
                            "answer_key":own.and_then(|d|d.answer_key).map(|k|encode_b64u(&k)),
                            "own_queue":context.is_queue()}),
                        );
                    }
                }
                Ok(ok(
                    &json!({"protocol":credential::PROTOCOL,"version":1,"requests":rows}),
                ))
            }
            "credential_request_prepare" => {
                let input: PrepareInput = params(request)?;
                // A new preparation replaces the last one of this card, erasing its values.
                drop(self.take_credentials(&input.vault_id, &input.qid));
                let (using, _r, card, own) = self.credential_open(
                    &input.vault_id,
                    input.team_id.as_deref(),
                    &input.qid,
                    &input.digest,
                    input.kind,
                )?;
                let key = (using.slot.clone(), input.qid.clone());
                if guard(&self.questions)
                    .credential_sends
                    .get(&key)
                    .is_some_and(|s| s.posted || s.attempts >= MAX_POSTS)
                {
                    return Err(unavailable());
                }
                match input.kind {
                    credential::Choice::Dismiss if !input.values.is_empty() => {
                        return Err(CoreError::invalid("A dismissal has no values."));
                    }
                    credential::Choice::Dismiss => {}
                    credential::Choice::Save => {
                        if input.values.len() != card.card.fields.len()
                            || input
                                .values
                                .iter()
                                .zip(&card.card.fields)
                                .any(|(value, field)| value.name != field.name)
                        {
                            return Err(CoreError::invalid("The request has no valid values."));
                        }
                        if input
                            .values
                            .iter()
                            .any(|value| value.value.expose().trim().is_empty())
                        {
                            return Err(CoreError::invalid("Fill every field."));
                        }
                        if input
                            .values
                            .iter()
                            .any(|value| value.value.expose().len() > credential::MAX_VALUE_BYTES)
                        {
                            return Err(too_long());
                        }
                    }
                }
                let answer =
                    credential::Answer::prepare(&card, &own.uuid, input.kind, input.values, now())
                        .map_err(|error| match error {
                            credential::Error::Bounds => too_long(),
                            credential::Error::Short => {
                                CoreError::invalid("A secret needs at least 4 characters.")
                            }
                            _ => unavailable(),
                        })?;
                let bytes = answer.message(&card).map_err(|_| unavailable())?;
                let out = json!({"bytes":encode_b64u(&bytes),"time":answer.time,
                    "digest":answer.digest,"values_digest":answer.values_digest,
                    "needs_face_id":input.kind==credential::Choice::Save,
                    "retry_before":answer.retry_before()});
                let selected = guard(&self.list).selected.clone();
                let mut state = guard(&self.questions);
                let prepared = PreparedCredential {
                    answer,
                    selected,
                    drops: state.drops,
                    devices: using.keys.devices.clone(),
                    started: Instant::now(),
                };
                state.credential_prepared.insert(key, prepared);
                Ok(ok(&out))
            }
            "credential_request_answer" => {
                let input: AnswerInput = params(request)?;
                let lock = {
                    let mut locks = guard(&self.question_sending);
                    let weak = locks
                        .entry((input.vault_id.clone(), input.qid.clone()))
                        .or_default();
                    if let Some(lock) = weak.upgrade() {
                        lock
                    } else {
                        let lock = Arc::new(std::sync::Mutex::new(()));
                        *weak = Arc::downgrade(&lock);
                        lock
                    }
                };
                let _sending = guard(&lock);
                // Out of the state: any failure below drops it, and so erases its values.
                let mut held = self.take_credentials(&input.vault_id, &input.qid);
                if held.is_empty() {
                    return Err(unavailable());
                }
                let (using, record, card, own) = self.credential_open(
                    &input.vault_id,
                    input.team_id.as_deref(),
                    &input.qid,
                    &input.digest,
                    input.kind,
                )?;
                let key = (using.slot.clone(), input.qid.clone());
                let prepared = held.remove(&using.slot).ok_or_else(unavailable)?;
                drop(held);
                let mut answer = prepared.answer;
                if input.time != answer.time
                    || input.kind != answer.kind
                    || input.digest != answer.digest
                    || prepared.selected != guard(&self.list).selected
                    || prepared.drops != guard(&self.questions).drops
                    || prepared.devices != using.keys.devices
                    || prepared.started.elapsed() >= Duration::from_secs(50)
                    || now() >= answer.retry_before()
                {
                    return Err(unavailable());
                }
                answer.check(&card, now()).map_err(|_| unavailable())?;
                match answer.kind {
                    credential::Choice::Save => {
                        let answer_key = own
                            .answer_key
                            .as_deref()
                            .filter(|answer_key| *answer_key != own.sign_key.as_slice())
                            .ok_or_else(unavailable)?;
                        answer.signature = input.signature.ok_or_else(unavailable)?;
                        answer
                            .verify(&card, answer_key, now())
                            .map_err(|_| unavailable())?;
                    }
                    credential::Choice::Dismiss => {
                        if input.signature.is_some() {
                            return Err(unavailable());
                        }
                        answer.signature = encode_b64u(
                            &using
                                .member
                                .sign(&answer.message(&card).map_err(|_| unavailable())?)?,
                        );
                    }
                }
                // The trust, the switch, and the address of now, right before the answer goes.
                self.still_holds(&using).map_err(|_| unavailable())?;
                {
                    let mut state = guard(&self.questions);
                    let live = state
                        .contexts
                        .get(&using.slot)
                        .filter(|c| Arc::ptr_eq(&c.member, &using.member))
                        .is_some_and(|c| {
                            c.keys.devices == using.keys.devices && !c.keys.is_removed()
                        });
                    if !live || state.drops != prepared.drops {
                        return Err(unavailable());
                    }
                    let at = now();
                    state.credential_sends.retain(|_, s| s.expires_at > at);
                    let sends = state.credential_sends.entry(key.clone()).or_default();
                    if sends.posted || sends.attempts >= MAX_POSTS {
                        return Err(unavailable());
                    }
                    sends.attempts += 1;
                    sends.expires_at = card.card.expires_at;
                }
                let (key_id, question_key) = using.keys.key.as_ref().ok_or_else(unavailable)?;
                let mut nonce = [0; 12];
                getrandom::fill(&mut nonce).map_err(|_| CoreError::io())?;
                let json = Zeroizing::new(serde_json::to_vec(&answer).map_err(|_| unavailable())?);
                drop(answer);
                // One size for a dismissal and a small save (relay-credential-request-v1 §4).
                let plaintext = credential::padded(&json).map_err(|_| too_long())?;
                drop(json);
                let aad = envelope::answer_aad(
                    &using.keys.team_id,
                    &record.qid,
                    key_id,
                    using.keys.device_id,
                );
                let ciphertext = envelope::seal(question_key, &nonce, &aad, &plaintext)
                    .ok_or_else(unavailable)?;
                drop(plaintext);
                let body = json!({"v":1,"key_id":key_id,"nonce":encode_b64u(&nonce),"ciphertext":encode_b64u(&ciphertext)});
                let result = using
                    .member
                    .call_answer_once(&format!("/v1/questions/{}/answers", record.qid), &body)
                    .map_err(call_error)?;
                // A successful POST never proves the save. The signed Mac settle does that.
                if let Some(sends) = guard(&self.questions).credential_sends.get_mut(&key) {
                    sends.posted = true;
                }
                Ok(ok(&json!({"sent":true,"receipt":null,"relay":result})))
            }
            "credential_request_cancel_prepared" => {
                let _: NoCredentialParams = params(request)?;
                guard(&self.questions).credential_prepared.clear();
                Ok(ok(&json!({})))
            }
            _ => Err(unavailable()),
        }
    }
}
