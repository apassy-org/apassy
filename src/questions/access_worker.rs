//! Asking-Mac access transport. Relay ordering/roles never decide the winner.
use std::collections::BTreeMap;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use super::access_request::{
    Answer, Outcome, SignedBody, body_signature_message, versioned_signature_message,
};
use super::envelope::{Sealed, answer_aad, card_aad, settle_aad};
use super::worker::{Shared, lock, unix_now};

struct Attempt {
    card: Sealed,
    posted: bool,
    after: u64,
    next: Instant,
    tries: usize,
    settle: Option<Sealed>,
    settled: bool,
    expires_at: u64,
    slot_held: bool,
}

// The carrier has ten slots per asking device. Keep nine for the eight
// concurrent broker operations and one Connect handoff, even before they wait.
const MAX_ACCESS_IN_FLIGHT: usize = 1;
/// How long the transport waits before it checks an access request again
/// (`QuestionsConfig::access_every`).
pub(super) const ACCESS_EVERY: Duration = Duration::from_secs(2);

pub(super) fn run(shared: &Shared) {
    let mut attempts: BTreeMap<String, Attempt> = BTreeMap::new();
    let mut epoch = None;
    while !shared.stop.load(Ordering::SeqCst) {
        let active = lock(&shared.state).active.clone();
        let Some(active) = active else {
            attempts.clear();
            lock(&shared.view).access_local_only.clear();
            shared.sleep(Duration::from_millis(250));
            continue;
        };
        if epoch != Some(active.epoch) {
            attempts.clear();
            lock(&shared.view).access_local_only.clear();
            epoch = Some(active.epoch);
        }
        attempts.retain(|_, a| a.expires_at > unix_now());
        let records = {
            let mut guard = lock(&shared.vault);
            let Some(v) = Shared::vault_of(&mut guard, &active) else {
                attempts.clear();
                continue;
            };
            let _ = v.expire_scoped_access_requests();
            v.scoped_access_requests().unwrap_or_default()
        };
        for r in records {
            let c = &r.card.card;
            if r.epoch != active.epoch
                || c.team_id != active.team_id
                || c.asker.device != active.me.uuid
                || c.asker.relay_device_id != active.client.device_id().unwrap_or(0)
            {
                continue;
            }
            let key = {
                let mut guard = lock(&shared.vault);
                Shared::vault_of(&mut guard, &active).and_then(|v| v.question_key().ok().flatten())
            };
            let Some(key) = key.filter(|k| k.key_id() == c.key_id) else {
                continue;
            };
            if !attempts.contains_key(&c.qid) {
                if r.state != "open" || c.expires_at.saturating_sub(unix_now()) <= 10 {
                    continue;
                }
                // Run publication has priority in this same carrier.
                if !shared.queue.pending().is_empty() {
                    continue;
                }
                // Reserve before the first POST; an uncertain response can
                // already have occupied a relay slot. Only confirmed settlement
                // or the original expiry releases that reservation.
                if attempts.values().filter(|a| a.slot_held).count() >= MAX_ACCESS_IN_FLIGHT {
                    lock(&shared.view).access_local_only.insert(r.id,
                        concat!("Review on this ", crate::computer!(), ". Relay capacity is reserved for execution questions and iPhone connection.").into());
                    continue;
                }
                let sealed = if let Some(bytes) = &r.envelope {
                    serde_json::from_slice::<(String, String, String)>(bytes)
                        .ok()
                        .map(|(key_id, nonce, ciphertext)| Sealed {
                            key_id,
                            nonce,
                            ciphertext,
                        })
                } else {
                    (|| {
                        let signature = active
                            .client
                            .sign(&body_signature_message("card", &r.card.body).ok()?)
                            .ok()?;
                        let wrapper = SignedBody::new("card", &r.card.body, &signature).ok()?;
                        let bytes = serde_json::to_vec(&wrapper).ok()?;
                        Sealed::new(
                            &key,
                            &card_aad(&c.team_id, &c.qid, &c.key_id, "member", c.expires_at),
                            &bytes,
                        )
                    })()
                };
                let Some(sealed) = sealed else {
                    lock(&shared.view).access_local_only.insert(
                        r.id,
                        concat!(
                            "Review this access request on this ",
                            crate::computer!(),
                            ". It could not be sent to your other devices."
                        )
                        .into(),
                    );
                    continue;
                };
                let reserved = (|| {
                    let bytes =
                        serde_json::to_vec(&(&sealed.key_id, &sealed.nonce, &sealed.ciphertext))
                            .ok()?;
                    let mut guard = lock(&shared.vault);
                    Shared::vault_of(&mut guard, &active)?
                        .keep_access_envelope(r.id, &bytes)
                        .ok()
                })()
                .is_some();
                if !reserved {
                    lock(&shared.view).access_local_only.insert(r.id,
                        concat!("Review on this ", crate::computer!(), ". A prior relay publication still reserves the access slot until settlement or expiry.").into());
                    continue;
                }
                attempts.insert(
                    c.qid.clone(),
                    Attempt {
                        card: sealed,
                        posted: false,
                        after: 0,
                        next: Instant::now(),
                        tries: 0,
                        settle: None,
                        settled: false,
                        expires_at: c.expires_at,
                        slot_held: true,
                    },
                );
            }
            let a = attempts.get_mut(&c.qid).expect("inserted");
            if Instant::now() < a.next {
                continue;
            }
            let remaining = c.expires_at.saturating_sub(unix_now());
            if !a.posted && r.state == "open" && remaining > 10 {
                let result = active
                    .client
                    .post_question(&c.qid, "member", c.expires_at, &a.card);
                a.tries += 1;
                match result {
                    Ok(_) => {
                        a.posted = true;
                        lock(&shared.view).access_local_only.remove(&r.id);
                    }
                    Err(e) if e.status() == Some(409) => a.posted = true,
                    Err(e) => {
                        lock(&shared.view).access_local_only.insert(
                            r.id,
                            format!(
                                concat!(
                                    "Review this access request on this ",
                                    crate::computer!(),
                                    ". Remote publication failed: {e:?}"
                                ),
                                e = e
                            ),
                        );
                        if !e.can_pass() {
                            a.next = Instant::now() + Duration::from_secs(300);
                            continue;
                        }
                        a.next = Instant::now()
                            + Duration::from_secs(
                                [2, 4, 8, 16, 30][a.tries.saturating_sub(1).min(4)],
                            );
                        continue;
                    }
                }
            }
            if a.posted
                && r.state == "open"
                && remaining > 0
                && let Ok(list) = active.client.answers(&c.qid, a.after, Duration::ZERO)
            {
                for answer in list.answers {
                    a.after = a.after.max(answer.id);
                    if answer.key_id != c.key_id || answer.sealed().ciphertext_len() > 8208 {
                        continue;
                    }
                    let opened = answer.sealed().open(
                        &key,
                        &answer_aad(&c.team_id, &c.qid, &c.key_id, answer.device_id),
                    );
                    let parsed = opened.and_then(|b| Answer::parse(&b).ok());
                    let Some(parsed) = parsed else { continue };
                    let mut guard = lock(&shared.vault);
                    let Some(v) = Shared::vault_of(&mut guard, &active) else {
                        break;
                    };
                    let result = crate::broker::access_once::RemoteAccessAnswer::verify(
                        v,
                        r.id,
                        parsed,
                        answer.device_id,
                    )
                    .and_then(|proof| proof.commit(v));
                    if result.is_ok() {
                        shared.changed();
                        break;
                    }
                    let _=v.record_activity(&crate::vault::NewActivity{agent_id:c.agent.id.parse().ok(),
                            agent_name:c.agent.name.clone(),item_id:c.item.local_id.parse().ok(),
                            operation:"answer access request".into(),decision:crate::vault::ActivityDecision::Deny,
                            reason:"An access answer was refused: stale, changed, unauthenticated or already answered.".into()});
                }
            }
            let receipt = {
                let mut guard = lock(&shared.vault);
                Shared::vault_of(&mut guard, &active)
                    .and_then(|v| v.scoped_access_request(r.id).ok())
                    .and_then(|r| r.receipt)
            };
            if a.posted
                && !a.settled
                && remaining > 0
                && let Some(mut receipt) = receipt
            {
                if a.settle.is_none() {
                    while let Ok(bytes) = serde_json::to_vec(&receipt) {
                        if bytes.len() <= 512 {
                            a.settle = (|| {
                                let version = if receipt.outcome == Outcome::ScopedGrant {
                                    2
                                } else {
                                    1
                                };
                                let sig = active
                                    .client
                                    .sign(
                                        &versioned_signature_message("settle", &bytes, version)
                                            .ok()?,
                                    )
                                    .ok()?;
                                let w =
                                    SignedBody::versioned("settle", &bytes, &sig, version).ok()?;
                                Sealed::new(
                                    &key,
                                    &settle_aad(&c.team_id, &c.qid, &c.key_id),
                                    &serde_json::to_vec(&w).ok()?,
                                )
                            })();
                            break;
                        }
                        if receipt
                            .device_name
                            .as_mut()
                            .is_none_or(|s| s.pop().is_none())
                        {
                            break;
                        }
                    }
                }
                if let Some(settle) = &a.settle {
                    match active.client.settle(&c.qid, settle) {
                        Ok(()) => {
                            a.settled = true;
                            let mut guard = lock(&shared.vault);
                            if Shared::vault_of(&mut guard, &active)
                                .is_some_and(|v| v.release_access_envelope(r.id).is_ok())
                            {
                                a.slot_held = false;
                            }
                        }
                        Err(e) if !e.can_pass() => a.settled = true,
                        Err(_) => {}
                    }
                }
            }
            a.next = Instant::now() + shared.config.access_every;
        }
        shared.sleep(Duration::from_millis(250));
    }
}
