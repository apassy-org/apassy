//! The Apple Watch switch of the iPhone app (contract connect-requests-v1 sections 8.1 to 8.4;
//! ios-core-v1 section 5.17). A child of `requests.rs`.
//!
//! The app asks the paired watch for an offer with new keys, lets the owner confirm the exact
//! text of [`GrantOut`] with Face ID, and gives the signature back. Everything that decides
//! something is in the shared module (`src/relay/requests/watch.rs`); this file has the calls of
//! the app, the reasons why the switch cannot be used, and the relay calls of a removal.

use apassy::relay::requests::{
    SwitchView, WatchReport, pending_removal, prepare_grant, read_route, revoke_watch,
    revoked_numbers, watch_identity, watch_switch, write_grant,
};

use super::*;

#[derive(Serialize)]
struct GrantOut {
    /// The text of the grant, to give back as it is.
    body: String,
    /// b64u: the exact bytes that the answer key of this iPhone signs.
    message: String,
    expires_at: u64,
    /// For the screen: the names of the watch and of the Mac.
    watch: String,
    mac: String,
}

/// Why the switch cannot be turned on for this vault. The app has the reasons of the watch itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Unavailable {
    /// The vault is only on this iPhone.
    LocalVault,
    /// The requests come through a hosted relay.
    Hosted,
    /// The requests come from a node that is not of the account.
    SelfHosted,
    NoAccount,
    /// The requests of this iPhone are not on.
    NotOn,
}

#[derive(Serialize)]
struct WatchOut {
    #[serde(flatten)]
    view: SwitchView,
    /// `null`: the switch can be turned on.
    unavailable: Option<Unavailable>,
    /// When this iPhone passed the last answer of a Mac on to the watch, in this run of the app.
    last_contact: Option<u64>,
}

/// What the watch says about itself. No `identity` field: a version that does not say it, which
/// is another thing than `""`, a watch without a key.
#[derive(Deserialize)]
struct ReportIn {
    #[serde(default)]
    identity: Option<String>,
    #[serde(default)]
    connected: bool,
}

impl ReportIn {
    fn read(self) -> CoreResult<Option<WatchReport>> {
        let Some(identity) = self.identity else {
            return Ok(None);
        };
        let hash = identity.len() == 64
            && identity
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if !hash && !identity.is_empty() {
            return Err(damaged());
        }
        Ok(Some(WatchReport {
            connected: self.connected && hash,
            identity: hash.then_some(identity),
        }))
    }
}

fn key_of(text: &str) -> CoreResult<Vec<u8>> {
    decode_b64u(text)
        .filter(|key| key.len() == 65 && key[0] == 0x04)
        .ok_or_else(|| CoreError::invalid("The key of the watch is not valid."))
}

/// The errors of a grant in the words of the switch.
fn grant_error(error: apassy::vault::VaultError) -> CoreError {
    match error.kind() {
        VaultErrorKind::NotFound => CoreError::new(
            "not_enabled",
            "Turn on requests on this iPhone first, then sync this vault.",
        ),
        VaultErrorKind::AlreadyExists => CoreError::new(
            "already_exists",
            "This watch was used before, or an earlier one is not off yet. Try again.",
        ),
        VaultErrorKind::Expired => {
            CoreError::new("expired", "This took too long. Turn the watch on again.")
        }
        _ => error.into(),
    }
}

impl Core {
    pub(super) fn watch_switch_call(&self, op: &str, request: &str) -> CoreResult<String> {
        match op {
            "requests_watch_grant" => {
                #[derive(Deserialize)]
                struct Grant {
                    offer: String,
                }
                let Grant { offer } = params(request)?;
                let offer = offer_of(&offer)?;
                let account = self.account_known().ok_or_else(no_account)?;
                let text = self.with_vault(|vault| {
                    prepare_grant(vault, &account, &offer, now()).map_err(grant_error)
                })?;
                Ok(ok(&GrantOut {
                    message: encode_b64u(&text.message),
                    body: text.body,
                    expires_at: text.expires_at,
                    watch: text.watch_name,
                    mac: text.mac_name,
                }))
            }
            "requests_watch_on" => {
                #[derive(Deserialize)]
                struct On {
                    offer: String,
                    body: String,
                    /// b64u, DER: the signature of the answer key over `message`.
                    signature: String,
                }
                let On {
                    offer,
                    body,
                    signature,
                } = params(request)?;
                let offer = offer_of(&offer)?;
                let signature = decode_b64u(&signature).ok_or_else(damaged)?;
                // The Keychain is read before the vault mutex.
                let (account, signer) = self.account_signer()?;
                self.with_vault_mut(|vault| {
                    write_grant(vault, &account, &signer, &offer, (&body, &signature), now())
                        .map_err(grant_error)
                })?;
                self.forget_contact();
                Ok(ok(&Empty {}))
            }
            "requests_watch_off" => {
                #[derive(Deserialize)]
                struct Off {
                    /// b64u: the relay key of `requests_watch_state`.
                    key: String,
                }
                let Off { key } = params(request)?;
                let key = key_of(&key)?;
                self.with_vault_mut(|vault| Ok(revoke_watch(vault, &key, now())?))?;
                self.forget_contact();
                Ok(ok(&Empty {}))
            }
            "requests_watch_leave" => {
                self.watch_leave();
                Ok(ok(&Empty {}))
            }
            "requests_watch_seen" => {
                #[derive(Deserialize)]
                struct Seen {
                    /// From an activated session only: a watch is paired with this iPhone.
                    paired: bool,
                    #[serde(default)]
                    report: Option<ReportIn>,
                }
                #[derive(Serialize)]
                struct Ended {
                    ended: bool,
                }
                let Seen { paired, report } = params(request)?;
                let report = report.map(ReportIn::read).transpose()?.flatten();
                let ended = self.with_vault_mut(|vault| {
                    Ok(watch_identity(vault, paired, report.as_ref(), now())?)
                })?;
                if ended {
                    self.forget_contact();
                }
                Ok(ok(&Ended { ended }))
            }
            "requests_watch_state" => {
                #[derive(Deserialize)]
                struct State {
                    #[serde(default)]
                    report: Option<ReportIn>,
                }
                let State { report } = params(request)?;
                let report = report.map(ReportIn::read).transpose()?.flatten();
                Ok(ok(&self.watch_state(report.as_ref())?))
            }
            _ => Err(CoreError::invalid("This call is not known.")),
        }
    }

    fn watch_state(&self, report: Option<&WatchReport>) -> CoreResult<WatchOut> {
        let account = self.account_known();
        let local = guard(&self.list)
            .selected_entry()
            .is_some_and(|entry| entry.is_only_copy());
        // Without an account nothing of the vault counts, and a removal waits.
        let known = account.clone().unwrap_or_else(|| Account {
            origin: String::new(),
            account_id: String::new(),
            known: Vec::new(),
        });
        let (view, unavailable) = self.with_vault_mut(|vault| {
            let view = watch_switch(vault, &known, report, now())?;
            Ok((view, unavailable(vault, account.as_ref(), local)?))
        })?;
        let last_contact = self
            .selected_vault()
            .and_then(|id| guard(&self.questions).watch_contacts.get(&id).copied());
        Ok(WatchOut {
            view,
            unavailable,
            last_contact,
        })
    }

    fn selected_vault(&self) -> Option<String> {
        guard(&self.list).selected.clone()
    }

    /// Another watch, or none: what the last one heard says nothing.
    fn forget_contact(&self) {
        if let Some(id) = self.selected_vault() {
            guard(&self.questions).watch_contacts.remove(&id);
        }
    }

    /// A Mac answered a request of the watch, and the answer goes to the watch now.
    pub(super) fn note_contact(state: &mut State, slot: &str) {
        let vault = mac_queues::vault_of(slot).to_owned();
        state.watch_contacts.insert(vault, now());
    }

    /// Take each watch that was turned off out of each team that this iPhone can reach, now. Best
    /// effort, and no confirmation: each Mac does it too, and only its signed word counts.
    fn watch_leave(&self) {
        let Some(account) = self.account_known() else {
            return;
        };
        let Ok(numbers) = self.with_vault(|vault| {
            let mut numbers = Vec::new();
            for key in pending_removal(vault)? {
                numbers.extend(revoked_numbers(vault, &account, &key)?);
            }
            Ok(numbers)
        }) else {
            return;
        };
        if numbers.is_empty() || self.questions_refresh().is_err() {
            return;
        }
        let Some(id) = self.selected_vault() else {
            return;
        };
        let calls: Vec<(Arc<RelayMember>, u64)> = guard(&self.questions)
            .contexts
            .iter()
            .filter(|(slot, context)| {
                mac_queues::vault_of(slot) == id && !context.keys.is_removed()
            })
            .flat_map(|(_, context)| {
                numbers
                    .iter()
                    .filter(|(team, _)| *team == context.keys.team_id)
                    .map(|(_, number)| (Arc::clone(&context.member), *number))
            })
            .collect();
        // At the same time: a Mac that is away holds back no other.
        std::thread::scope(|scope| {
            for (member, number) in &calls {
                scope.spawn(move || {
                    let path = format!("/v1/devices/{number}");
                    let _ = member.call("DELETE", &path, None, Duration::ZERO);
                });
            }
        });
    }
}

fn unavailable(
    vault: &Vault,
    account: Option<&Account>,
    local: bool,
) -> CoreResult<Option<Unavailable>> {
    let member = questions_membership(vault)?
        .filter(|member| member.purposes.contains(&MembershipPurpose::Questions));
    let hosted = member.as_ref().is_some_and(|member| member.pin.is_none());
    let (state, _) = here(vault)?;
    Ok(if hosted {
        Some(Unavailable::Hosted)
    } else if member.is_some() && account.is_none() {
        Some(Unavailable::SelfHosted)
    } else if local && member.is_none() {
        Some(Unavailable::LocalVault)
    } else {
        match account {
            None => Some(Unavailable::NoAccount),
            Some(_) if state != HereState::On => Some(Unavailable::NotOn),
            Some(account) if read_route(vault, account, now())?.is_none() => {
                Some(Unavailable::SelfHosted)
            }
            Some(_) => None,
        }
    })
}
