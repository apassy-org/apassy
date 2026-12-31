//! Requests through Apassy Connect without a code (contract connect-requests-v1; ios-core-v1
//! section 5.17). A child of questions, as `watch.rs`.
//!
//! This iPhone asks for the requests of the selected vault: it writes an ask into the vault,
//! signed by its account device key, and the sync carries it to the Mac that holds the
//! requests. When the owner allowed it there, the next sync brings the row of this iPhone and
//! the route, and [`Core::requests_settle`] takes them. An iPhone that a code paired keeps its
//! key, its row, and its route; its ask lets a Mac move it from a hosted relay.
//!
//! The switch of this iPhone is a record of the vault too. Off ends the reads and the pushes
//! here, and every Mac refuses an answer, but the trust, the keys, and the keys of the Apple
//! Watch stay.
//!
//! For the Apple Watch this iPhone passes on three things: the ask (which it can also take
//! back), the sealed question handoff, and the relay requests that the watch cannot send itself, because a watch opens no
//! dial through Connect.

use std::time::Duration;

use apassy::connect::{AccountSigner, AccountState};
use apassy::relay::requests::{
    Account, HereState, MAC_PREFIX, Offer, ROUTE_RECORD, SignedOffer, WaitsFor, ask_key, asks_now,
    cancel_ask, cancel_watch_ask, here, seal_for_watch, take_route, waits_for, watch_ask_ended,
    write_ask,
};
use apassy::sync::{Forwarded, HttpError, sha256_hex};

use super::*;

#[path = "watch_switch.rs"]
mod watch_switch;

/// The longest offer, sealed handoff, or forwarded request text.
const MAX_TEXT: usize = 96 * 1024;

#[derive(Serialize)]
struct StateOut {
    /// `no_account`, `off`, `waiting`, `on`, or `removed`.
    state: &'static str,
    /// Only with `waiting`: `approval` (the owner must allow this iPhone on the Mac) or `sync`
    /// (it is allowed, and the route comes with a next sync).
    waiting_for: Option<WaitsFor>,
    /// A Mac allowed this iPhone: `requests_set` turns its requests on and off, without a new
    /// ask.
    paired: bool,
    /// The requests come through a hosted relay, and an ask lets a Mac move them.
    movable: bool,
    /// An ask of this iPhone waits.
    asked: bool,
}

fn no_account() -> CoreError {
    CoreError::new(
        "connect_no_account",
        "Join your Apassy Connect account on this iPhone first.",
    )
}

fn damaged() -> CoreError {
    CoreError::invalid("The message of the watch is not valid.")
}

fn offer_of(text: &str) -> CoreResult<SignedOffer> {
    if text.len() > MAX_TEXT {
        return Err(damaged());
    }
    serde_json::from_str(text).map_err(|_| damaged())
}

/// The offer of a watch, which its own relay key signed.
fn watch_offer(signed: &SignedOffer, at: u64) -> CoreResult<Offer> {
    signed
        .open(at)
        .filter(|offer| offer.kind == TrustedDeviceKind::Watch)
        .ok_or_else(damaged)
}

/// Whether the owner turned the requests of this device off: its row is there and its switch
/// says so.
pub(super) fn turned_off(vault: &Vault, own: Option<&TrustedDevice>) -> CoreResult<bool> {
    match own {
        Some(own) => Ok(!vault.requests_on(&own.uuid)?),
        None => Ok(false),
    }
}

/// Whether the watch may send this request through the iPhone: its sign-in, the questions and
/// their answers, its own push handle, and its own way out of the team.
fn watch_may(method: &str, path: &str, own: Option<u64>) -> bool {
    let (path, query) = path.split_once('?').unwrap_or((path, ""));
    let qid = |text: &str| apassy::questions::envelope::valid_qid(text);
    let plain_query = query
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"=&_".contains(&b));
    if !plain_query {
        return false;
    }
    match method {
        "GET" if path == "/v1/questions" => true,
        "GET" => {
            path.strip_prefix("/v1/questions/")
                .is_some_and(|rest| match rest.split_once('/') {
                    Some((id, part)) => qid(id) && part == "answers",
                    None => qid(rest),
                })
        }
        "POST" => {
            matches!(path, "/v1/auth/challenge" | "/v1/auth/token")
                || path
                    .strip_prefix("/v1/questions/")
                    .and_then(|rest| rest.split_once('/'))
                    .is_some_and(|(id, part)| qid(id) && part == "answers")
        }
        "PUT" => path == "/v1/push/handle",
        "DELETE" => {
            path == "/v1/push/handle" || own.is_some_and(|own| path == format!("/v1/devices/{own}"))
        }
        _ => false,
    }
}

/// The requests come through Apassy Connect, also for a vault in iCloud Drive: no text of these
/// calls names a relay. The code stays. An answer to a Mac uses it too (`answer_error`).
pub(super) fn without_relay(mut error: CoreError) -> CoreError {
    if error.message.to_ascii_lowercase().contains("relay") {
        error.message = match error.code {
            "relay_unreachable" => "Your Mac did not answer. Try again.",
            "busy" | "rate_limited" => "Apassy is busy. Try again in a moment.",
            "removed" => "This iPhone was removed from the requests.",
            "too_large" => "This is too large to send.",
            _ => "Apassy could not finish this. Try again.",
        }
        .to_owned();
    }
    error
}

impl Core {
    pub(crate) fn requests_call(&self, op: &str, request: &str) -> CoreResult<String> {
        self.requests_run(op, request).map_err(without_relay)
    }

    fn requests_run(&self, op: &str, request: &str) -> CoreResult<String> {
        match op {
            "requests_state" => {
                self.requests_settle();
                Ok(ok(&self.requests_state()?))
            }
            "requests_ask" => {
                #[derive(Deserialize)]
                struct Ask {
                    #[serde(default)]
                    name: Option<String>,
                    /// b64u, X9.63: the Secure Enclave answer key of this iPhone.
                    answer_key: String,
                }
                let Ask { name, answer_key } = params(request)?;
                self.requests_ask(name.as_deref(), &answer_key)?;
                Ok(ok(&self.requests_state()?))
            }
            "requests_ask_cancel" => {
                self.with_vault_mut(|vault| Ok(cancel_ask(vault)?))?;
                // A Mac that allowed this iPhone first wins: the answer says `on` then, or
                // `waiting` for `sync`, and never `off` with a row that nobody can use.
                self.requests_settle();
                Ok(ok(&self.requests_state()?))
            }
            "requests_set" => {
                #[derive(Deserialize)]
                struct Set {
                    on: bool,
                }
                let Set { on } = params(request)?;
                self.requests_set(on)?;
                Ok(ok(&self.requests_state()?))
            }
            "requests_watch_ask" => {
                #[derive(Deserialize)]
                struct Watch {
                    offer: String,
                }
                let Watch { offer } = params(request)?;
                self.requests_watch_ask(&offer_of(&offer)?)?;
                Ok(ok(&Empty {}))
            }
            "requests_watch_cancel" => {
                #[derive(Deserialize)]
                struct Watch {
                    offer: String,
                }
                #[derive(Serialize)]
                struct Cancelled {
                    cancelled: bool,
                }
                let Watch { offer } = params(request)?;
                let cancelled = self.requests_watch_cancel(&offer_of(&offer)?)?;
                Ok(ok(&Cancelled { cancelled }))
            }
            "requests_watch_handoff" => {
                #[derive(Deserialize)]
                struct Watch {
                    offer: String,
                }
                #[derive(Serialize)]
                struct Handed {
                    handoff: String,
                }
                let Watch { offer } = params(request)?;
                let handoff = self.requests_watch_handoff(&offer_of(&offer)?)?;
                Ok(ok(&Handed { handoff }))
            }
            "requests_watch_revision" => {
                #[derive(Serialize)]
                struct Revision {
                    revision: Option<String>,
                }
                Ok(ok(&Revision {
                    revision: self.requests_watch_revision()?,
                }))
            }
            "requests_forward" => {
                #[derive(Deserialize)]
                struct Forward {
                    request: Secret,
                }
                #[derive(Serialize)]
                struct Forwarded<'a> {
                    answer: &'a str,
                }
                let Forward { request } = params(request)?;
                let answer = self.requests_forward(request.expose())?;
                Ok(ok(&Forwarded { answer: &answer }))
            }
            _ => self.watch_switch_call(op, request),
        }
    }

    /// What this iPhone knows of its account, without the Keychain.
    pub(super) fn account_known(&self) -> Option<Account> {
        AccountState::load(&self.account_file())
            .ok()
            .flatten()
            .as_ref()
            .map(Account::from)
    }

    /// The account with its key, for a record that this iPhone signs.
    fn account_signer(&self) -> CoreResult<(Account, Arc<AccountSigner>)> {
        self.connect
            .with_account(|account| Ok((Account::from(account.state()), account.signer()?)))
            .map_err(super::super::connect::core_error)?
            .ok_or_else(no_account)
    }

    fn requests_state(&self) -> CoreResult<StateOut> {
        let has_account = self.account_known().is_some();
        self.with_vault(|vault| {
            let (state, row) = here(vault)?;
            let asked = asks_now(vault)?;
            let hosted = questions_membership(vault)?.is_some_and(|member| {
                member.pin.is_none() && member.purposes.contains(&MembershipPurpose::Questions)
            });
            Ok(StateOut {
                state: match state {
                    HereState::Off if !has_account && row.is_none() => "no_account",
                    HereState::Off => "off",
                    HereState::Waiting => "waiting",
                    HereState::On => "on",
                    HereState::Removed => "removed",
                },
                waiting_for: waits_for(vault)?,
                paired: row.is_some(),
                movable: has_account && hosted && row.is_some() && !asked,
                asked,
            })
        })
    }

    fn requests_ask(&self, name: Option<&str>, answer_key: &str) -> CoreResult<()> {
        let answer_key = decode_b64u(answer_key)
            .filter(|key| key.len() == 65 && key[0] == 0x04)
            .ok_or_else(|| CoreError::invalid("The answer key is not a P-256 public key."))?;
        let name = name
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .unwrap_or(&self.device_name);
        let name = super::super::truncate(name, apassy::vault::MAX_TRUSTED_DEVICE_NAME_BYTES);
        // The Keychain is read before the vault mutex.
        let (account, signer) = self.account_signer()?;
        self.with_vault_mut(|vault| {
            let key = ask_key(vault, &account.origin)?;
            // A paired iPhone asks with the keys that the vault trusts, or not at all.
            if let Some(own) = own_device(vault, key.public_key())?
                && own.answer_key.as_deref() != Some(answer_key.as_slice())
            {
                return Err(answer_key_changed_for(Role::App));
            }
            let at = now();
            let offer = SignedOffer::new(
                TrustedDeviceKind::Iphone,
                &name,
                &key,
                Some(&answer_key),
                at,
            )?;
            write_ask(vault, &account, &signer, &offer, at)?;
            Ok(())
        })
    }

    /// The switch of this iPhone. No owner check here: the app asks for Face ID before it turns
    /// the requests on. Off first ends the pushes of the team, best effort.
    fn requests_set(&self, on: bool) -> CoreResult<()> {
        self.with_vault_mut(|vault| {
            let own = here(vault)?.1.ok_or_else(not_registered)?;
            Ok(vault.set_requests_on(&own.uuid, on)?)
        })?;
        let _ = self.questions_refresh();
        self.retry_leftovers();
        Ok(())
    }

    /// After a sync, and before a state is read: take the route that the vault names now, when a
    /// Mac allowed this iPhone. No relay call; a failure waits for the next one.
    pub(crate) fn requests_settle(&self) {
        let Some(account) = self.account_known() else {
            return;
        };
        let taken = self.with_vault_mut(|vault| Ok(take_route(vault, &account, now())?));
        if matches!(taken, Ok(true)) {
            // The team or its addresses changed: a new context with a new session.
            if let Some(id) = guard(&self.list).selected.clone() {
                let old = guard(&self.questions).contexts.remove(&id);
                if let Some(old) = old {
                    old.member.close();
                }
            }
        }
        // An owner who turned the requests off on a Mac ends them here too.
        let _ = self.questions_refresh();
        self.retry_leftovers();
    }

    // ---- The Apple Watch. ----

    /// `requests_watch_ask`: the ask of the watch, signed by the account key of this iPhone. The
    /// watch signed its own keys.
    fn requests_watch_ask(&self, offer: &SignedOffer) -> CoreResult<()> {
        let at = now();
        watch_offer(offer, at)?;
        let (account, signer) = self.account_signer()?;
        self.with_vault_mut(|vault| {
            write_ask(vault, &account, &signer, offer, at)?;
            Ok(())
        })
    }

    /// `requests_watch_cancel`: take the ask of the watch back, only when this iPhone sent it for
    /// exactly the keys of `offer`. The Keychain is not read: a closed ask has no signature. A
    /// Mac that allowed the watch meanwhile wins: then nothing is open, and the owner removes
    /// the watch on the Mac.
    fn requests_watch_cancel(&self, offer: &SignedOffer) -> CoreResult<bool> {
        let at = now();
        let offer = watch_offer(offer, at)?;
        let state = AccountState::load(&self.account_file())
            .ok()
            .flatten()
            .ok_or_else(no_account)?;
        let own = decode_b64u(&state.public_key).ok_or_else(no_account)?;
        let account = Account::from(&state);
        self.with_vault_mut(|vault| {
            cancel_watch_ask(vault, &account, &own, &offer, at).map_err(|error| {
                match error.kind() {
                    VaultErrorKind::InvalidInput => CoreError::new(
                        "not_allowed",
                        "This iPhone did not send this request of the watch.",
                    ),
                    _ => error.into(),
                }
            })
        })
    }

    /// `requests_watch_handoff`: `not_ready` until a Mac allowed the watch, and `not_allowed` when
    /// the ask ended without an allowance.
    fn requests_watch_handoff(&self, offer: &SignedOffer) -> CoreResult<String> {
        let at = now();
        let offer = watch_offer(offer, at)?;
        let account = self.account_known().ok_or_else(no_account)?;
        self.with_vault(|vault| {
            let error = match seal_for_watch(vault, &account, &offer, at) {
                Ok(sealed) => return Ok(sealed),
                Err(error) => error,
            };
            if error.kind() != VaultErrorKind::NotFound {
                return Err(error.into());
            }
            Err(if watch_ask_ended(vault, &account, &offer, at)? {
                CoreError::new("not_allowed", "Your Mac did not allow this watch.")
            } else {
                CoreError::new("not_ready", "Allow this watch on your Mac first.")
            })
        })
    }

    /// `requests_watch_revision`: a value that changes when a handoff of now would tell the watch
    /// something else: another question key, route, queue of a Mac, device, or switch. The app
    /// then tells the watch to ask for its handoff again. It says nothing about the content.
    /// `None`: there is no account, or no watch of this vault.
    fn requests_watch_revision(&self) -> CoreResult<Option<String>> {
        let Some(account) = self.account_known() else {
            return Ok(None);
        };
        self.with_vault(|vault| {
            let devices = vault.trusted_devices()?;
            if !devices
                .iter()
                .any(|device| device.kind == TrustedDeviceKind::Watch)
            {
                return Ok(None);
            }
            let mut rows = Vec::new();
            for device in &devices {
                rows.push(json!([
                    device.uuid,
                    device.updated_at,
                    encode_b64u(&device.sign_key),
                    device.answer_key.as_deref().map(encode_b64u),
                    device.relay_devices,
                    vault.requests_on(&device.uuid)?,
                ]));
            }
            let mut records = vault.requests_records(MAC_PREFIX)?;
            records.extend(vault.requests_records(ROUTE_RECORD)?);
            records.sort_by(|a, b| a.0.cmp(&b.0));
            let records: Vec<_> = records
                .iter()
                .map(|(name, value)| json!([name, sha256_hex(value)]))
                .collect();
            let key = vault.question_key()?.map(|key| key.key_id());
            let known: Vec<_> = account.known.iter().map(|key| encode_b64u(key)).collect();
            let team = questions_membership(vault)?.map(|member| member.team_id);
            let text = json!([
                account.origin,
                account.account_id,
                known,
                team,
                key,
                rows,
                records
            ])
            .to_string();
            Ok(Some(sha256_hex(text.as_bytes())))
        })
    }

    /// `requests_forward`: one relay request of the watch, only to a questions team that this
    /// iPhone uses itself, with the same origin and the same pin, and only on the paths of
    /// [`watch_may`]. That is the primary route of a vault, or the queue of another Mac that the
    /// open vault proves right now ([`Self::read_queues`]). A route that went while the request
    /// ran gives no answer. A failure of the relay is an answer in the form of the external transport.
    /// A lock, a suspend, or the end of the route ends the request itself. A lock or a suspend is
    /// `locked`, whatever the relay answered: the answer can hold a token of the watch, and this
    /// iPhone gives nothing out after a lock.
    fn requests_forward(&self, text: &str) -> CoreResult<Zeroizing<String>> {
        if text.len() > MAX_TEXT {
            return Err(damaged());
        }
        let wire = crate::transport::parse_request(text.as_bytes()).ok_or_else(damaged)?;
        // A queue that the vault does not prove any more is gone before the search.
        self.questions_refresh()?;
        let (member, drops) = {
            let state = guard(&self.questions);
            let member = state
                .contexts
                .iter()
                .filter(|(_, context)| !context.keys.is_removed())
                .find(|(_, context)| {
                    let url = context.member.url();
                    url.pin().map(|pin| pin.text()) == wire.pin
                        && wire.pin.is_some()
                        && wire.origin() == Some(url.as_str())
                })
                .map(|(slot, context)| {
                    // The devices of the team that are a watch: only their own way out passes.
                    let leaves = context
                        .keys
                        .devices
                        .iter()
                        .filter(|device| device.kind == TrustedDeviceKind::Watch)
                        .filter_map(|device| {
                            device.relay_devices.get(&context.keys.team_id).copied()
                        })
                        .collect::<Vec<_>>();
                    (slot.clone(), Arc::clone(&context.member), leaves)
                });
            (member, state.drops)
        };
        let Some((slot, member, watches)) = member else {
            return Err(CoreError::new(
                "not_enabled",
                "The requests are not on for this vault on this iPhone.",
            ));
        };
        let path = wire.path().ok_or_else(damaged)?;
        let own = watches
            .into_iter()
            .find(|number| path == format!("/v1/devices/{number}"));
        if !watch_may(&wire.method, path, own) {
            return Err(CoreError::not_allowed());
        }
        let bearer = wire.bearer().map_err(|()| damaged())?;
        let answer = match wire.body() {
            Ok(body) => member.forward(Forwarded {
                method: &wire.method,
                path,
                bearer,
                body,
                timeout: Duration::from_millis(wire.timeout_ms),
            }),
            Err(()) => Err(HttpError::Protocol),
        };
        let mut state = guard(&self.questions);
        if state.drops != drops {
            return Err(CoreError::locked());
        }
        state.context_mut(&slot, &member)?;
        if matches!(&answer, Ok(answer) if (200..300).contains(&answer.status)) {
            Self::note_contact(&mut state, &slot);
        }
        drop(state);
        crate::transport::answer_json(&answer)
            .ok_or_else(|| CoreError::internal("The answer cannot be written."))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_text_of_the_requests_names_a_relay() {
        use apassy::sync::{RelayRefusal, SyncError};
        for error in [
            SyncError::RelayUnreachable,
            SyncError::RelayBusy,
            SyncError::Damaged,
            SyncError::PinMismatch,
            SyncError::Relay(RelayRefusal::RateLimited),
            SyncError::Relay(RelayRefusal::NotFound),
            SyncError::Relay(RelayRefusal::HostedRetired),
        ] {
            let before = CoreError::from(error);
            let after = without_relay(before.clone());
            assert_eq!(after.code, before.code);
            assert!(
                !after.message.to_ascii_lowercase().contains("relay"),
                "{after}"
            );
        }
        let plain = no_account();
        assert_eq!(without_relay(plain.clone()), plain);
    }

    /// The watch reaches its questions and nothing else of the relay.
    #[test]
    fn only_the_paths_of_the_watch_pass() {
        let qid = "AAECAwQFBgcICQoLDA0ODw";
        for (method, path) in [
            ("POST", "/v1/auth/challenge".to_owned()),
            ("POST", "/v1/auth/token".to_owned()),
            ("GET", "/v1/questions?since=0&wait=25".to_owned()),
            ("GET", format!("/v1/questions/{qid}")),
            ("POST", format!("/v1/questions/{qid}/answers")),
            ("PUT", "/v1/push/handle".to_owned()),
            ("DELETE", "/v1/push/handle".to_owned()),
            ("DELETE", "/v1/devices/7".to_owned()),
        ] {
            assert!(watch_may(method, &path, Some(7)), "{method} {path}");
        }
        for (method, path) in [
            ("POST", "/v1/questions".to_owned()),
            ("GET", "/v1/devices".to_owned()),
            ("POST", "/v1/devices/links".to_owned()),
            ("POST", "/v1/devices/link".to_owned()),
            ("DELETE", "/v1/devices/8".to_owned()),
            ("DELETE", "/v1/devices/70".to_owned()),
            ("GET", "/v1/sync/snapshot".to_owned()),
            ("GET", "/v1/feed?since=0".to_owned()),
            ("GET", format!("/v1/questions/{qid}/../../devices")),
            ("GET", "/v1/questions?since=0#x".to_owned()),
            ("PATCH", "/v1/questions".to_owned()),
        ] {
            assert!(!watch_may(method, &path, Some(7)), "{method} {path}");
        }
        assert!(!watch_may("DELETE", "/v1/devices/7", None));
    }
}
