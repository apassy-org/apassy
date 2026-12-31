//! Typed ADR 0053 calls: the declaration requests of agents on a Mac of the vault
//! (contract relay-declaration-request-v1). A child of questions, like
//! `credential_requests.rs`, so the carrier, the members, and the transport are shared.
//!
//! The iPhone app only. An approval is signed in Swift with the answer key of this iPhone
//! after a new Face ID; a denial is signed here with the relay key of the membership. The
//! core shows the exact values before and after with the effects that it computes from
//! them, and nothing here changes the vault: only the asking Mac stores a declaration.
use super::*;
use apassy::questions::declaration_request as declaration;
use apassy::vault::{QuestionKey, TrustedDeviceKind};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NoDeclarationParams {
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
    kind: declaration::Choice,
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
    kind: declaration::Choice,
    time: u64,
    #[serde(default)]
    signature: Option<String>,
}
pub(super) struct PreparedDeclaration {
    answer: declaration::Answer,
    selected: Option<String>,
    drops: u64,
    devices: Vec<TrustedDevice>,
    started: Instant,
}
/// The POSTs of the answers to one card in this process.
#[derive(Default)]
pub(super) struct Sends {
    attempts: u8,
    posted: bool,
    expires_at: u64,
}

const MAX_POSTS: u8 = 3;

fn unavailable() -> CoreError {
    CoreError::new(
        "declaration_unavailable",
        "This request ended or changed. Nothing was sent.",
    )
}

impl Keys {
    fn declaration_card(&self, r: &Record, now: u64) -> CoreResult<declaration::VerifiedCard> {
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
        // The dispatch before the parser: no card of another protocol reaches it.
        if !declaration::is_declaration_card(&plain) {
            return Err(unavailable());
        }
        let mut mapped = self
            .devices
            .iter()
            .filter(|d| d.relay_devices.get(&self.team_id) == Some(&r.from_device_id));
        // The asking Mac is the one live row with exactly the relay device of the record.
        let mac = mapped
            .next()
            .filter(|d| d.kind == TrustedDeviceKind::Mac && mapped.next().is_none())
            .ok_or_else(unavailable)?;
        let context = declaration::Context {
            vault_id: &self.vault_identity,
            team_id: &self.team_id,
            qid: &r.qid,
            key_id: &r.key_id,
            asker: &mac.uuid,
            relay_device_id: r.from_device_id,
            expires_at: r.expires_at,
        };
        // An ended card is still shown; the callers enable no control from this path.
        declaration::verify_card(
            &plain,
            &mac.sign_key,
            &context,
            now.min(r.expires_at.saturating_sub(1)),
        )
        .map_err(|_| unavailable())
    }

    fn declaration_receipt(
        &self,
        r: &Record,
        card: &declaration::VerifiedCard,
    ) -> Option<declaration::Receipt> {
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
        declaration::verify_receipt(&plain, &mac.sign_key, card).ok()
    }
}

/// The answer key of `own` when it can approve: never the relay key.
fn approval_key(own: &TrustedDevice) -> Option<&[u8]> {
    own.answer_key
        .as_deref()
        .filter(|key| *key != own.sign_key.as_slice())
}

impl Core {
    /// Take the prepared answers of `qid` in `vault_id` out of the state, by slot.
    fn take_declarations(
        &self,
        vault_id: &str,
        qid: &str,
    ) -> BTreeMap<String, PreparedDeclaration> {
        let mut state = guard(&self.questions);
        let held: Vec<(String, String)> = state
            .declaration_prepared
            .keys()
            .filter(|(slot, held)| held == qid && vault_of(slot) == vault_id)
            .cloned()
            .collect();
        held.into_iter()
            .filter_map(|key| {
                let prepared = state.declaration_prepared.remove(&key)?;
                Some((key.0, prepared))
            })
            .collect()
    }

    /// The open card of `qid` in `vault_id` with this `digest`, and this iPhone's row,
    /// able to answer `kind`.
    fn declaration_open(
        &self,
        vault_id: &str,
        team_id: Option<&str>,
        qid: &str,
        digest: &str,
        kind: declaration::Choice,
    ) -> CoreResult<(Using, Record, declaration::VerifiedCard, TrustedDevice)> {
        let using = self.context_for(qid, Some(vault_id), team_id)?;
        let r = guard(&self.questions)
            .contexts
            .get(&using.slot)
            .and_then(|c| c.records.get(qid))
            .cloned()
            .ok_or_else(unavailable)?;
        let card = using.keys.declaration_card(&r, now())?;
        if r.state != "open" || now() >= card.card.expires_at || digest != card.digest {
            return Err(unavailable());
        }
        let own = using.keys.own_row_as(self.role)?;
        if own.relay_devices.get(&using.keys.team_id) != Some(&using.keys.device_id)
            || own.sign_key != using.member.public_key()
            || (kind == declaration::Choice::Approve && approval_key(&own).is_none())
        {
            return Err(unavailable());
        }
        Ok((using, r, card, own))
    }

    pub(crate) fn declaration_call(&self, op: &str, request: &str) -> CoreResult<String> {
        match op {
            "declaration_requests_list" => {
                let _: NoDeclarationParams = params(request)?;
                self.questions_refresh()?;
                self.questions_fetch(Duration::ZERO, false)?;
                let state = guard(&self.questions);
                let mut rows = Vec::new();
                for (slot, context) in &state.contexts {
                    let vault = vault_of(slot);
                    for record in context.records.values() {
                        let Ok(card) = context.keys.declaration_card(record, now()) else {
                            continue;
                        };
                        let Ok(effects) = card.card.effects() else {
                            continue;
                        };
                        let receipt = context.keys.declaration_receipt(record, &card);
                        let own = context.keys.own_row_as(self.role).ok().filter(|d| {
                            d.relay_devices.get(&context.keys.team_id)
                                == Some(&context.keys.device_id)
                        });
                        rows.push(
                            json!({"vault_id":vault,"card":card.card,"digest":card.digest,
                            "effects":effects,"state":state_of(record,now()),"receipt":receipt,
                            "answer_key":own.as_ref().and_then(approval_key).map(encode_b64u),
                            "own_queue":context.is_queue()}),
                        );
                    }
                }
                Ok(ok(
                    &json!({"protocol":declaration::PROTOCOL,"version":1,"requests":rows}),
                ))
            }
            "declaration_request_prepare" => {
                let input: PrepareInput = params(request)?;
                drop(self.take_declarations(&input.vault_id, &input.qid));
                let (using, _r, card, own) = self.declaration_open(
                    &input.vault_id,
                    input.team_id.as_deref(),
                    &input.qid,
                    &input.digest,
                    input.kind,
                )?;
                let key = (using.slot.clone(), input.qid.clone());
                if guard(&self.questions)
                    .declaration_sends
                    .get(&key)
                    .is_some_and(|s| s.posted || s.attempts >= MAX_POSTS)
                {
                    return Err(unavailable());
                }
                let answer = declaration::Answer::prepare(&card, &own.uuid, input.kind, now())
                    .map_err(|_| unavailable())?;
                let bytes = answer.message(&card).map_err(|_| unavailable())?;
                let out = json!({"bytes":encode_b64u(&bytes),"time":answer.time,
                    "digest":answer.digest,
                    "needs_face_id":input.kind==declaration::Choice::Approve,
                    "retry_before":answer.retry_before()});
                let selected = guard(&self.list).selected.clone();
                let mut state = guard(&self.questions);
                let prepared = PreparedDeclaration {
                    answer,
                    selected,
                    drops: state.drops,
                    devices: using.keys.devices.clone(),
                    started: Instant::now(),
                };
                state.declaration_prepared.insert(key, prepared);
                Ok(ok(&out))
            }
            "declaration_request_answer" => {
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
                // Out of the state: a failure below never leaves an answer to send later.
                let mut held = self.take_declarations(&input.vault_id, &input.qid);
                if held.is_empty() {
                    return Err(unavailable());
                }
                let (using, record, card, own) = self.declaration_open(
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
                match (answer.kind, input.signature) {
                    (declaration::Choice::Approve, Some(signature)) => {
                        answer.signature = signature;
                        let key = approval_key(&own).ok_or_else(unavailable)?;
                        answer
                            .verify(&card, key, now())
                            .map_err(|_| unavailable())?;
                    }
                    (declaration::Choice::Deny, None) => {
                        let message = answer.message(&card).map_err(|_| unavailable())?;
                        answer.signature = encode_b64u(&using.member.sign(&message)?);
                    }
                    // An approval without Face ID, or a denial with a signature.
                    _ => return Err(unavailable()),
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
                    state.declaration_sends.retain(|_, s| s.expires_at > at);
                    let sends = state.declaration_sends.entry(key.clone()).or_default();
                    if sends.posted || sends.attempts >= MAX_POSTS {
                        return Err(unavailable());
                    }
                    sends.attempts += 1;
                    sends.expires_at = card.card.expires_at;
                }
                let (key_id, question_key) = using.keys.key.as_ref().ok_or_else(unavailable)?;
                let mut nonce = [0; 12];
                getrandom::fill(&mut nonce).map_err(|_| CoreError::io())?;
                // One size for an approval and a denial.
                let plaintext =
                    declaration::padded(&serde_json::to_vec(&answer).map_err(|_| unavailable())?)
                        .map_err(|_| unavailable())?;
                let aad = envelope::answer_aad(
                    &using.keys.team_id,
                    &record.qid,
                    key_id,
                    using.keys.device_id,
                );
                let ciphertext = envelope::seal(question_key, &nonce, &aad, &plaintext)
                    .ok_or_else(unavailable)?;
                let body = json!({"v":1,"key_id":key_id,"nonce":encode_b64u(&nonce),"ciphertext":encode_b64u(&ciphertext)});
                let result = using
                    .member
                    .call_answer_once(&format!("/v1/questions/{}/answers", record.qid), &body)
                    .map_err(call_error)?;
                // A successful POST never proves the write. The signed Mac settle does that.
                if let Some(sends) = guard(&self.questions).declaration_sends.get_mut(&key) {
                    sends.posted = true;
                }
                Ok(ok(&json!({"sent":true,"receipt":null,"relay":result})))
            }
            "declaration_request_cancel_prepared" => {
                let _: NoDeclarationParams = params(request)?;
                guard(&self.questions).declaration_prepared.clear();
                Ok(ok(&json!({})))
            }
            _ => Err(unavailable()),
        }
    }
}
