//! Browser requests and owner checks in the desktop window (ADR 0021).
#[cfg(test)]
use std::{path::Path, sync::mpsc::Sender};

use std::time::{Duration, Instant};

use eframe::egui;

use super::DesktopApp;
use super::owner_check::{
    NO_ACCOUNT, OwnerRequest, PasskeyAccount, PasskeyRequest, PasskeyRequestExtensions, page_text,
};
use super::owner_cli::bring_to_front;
use super::owner_socket::{Envelope, PeerGone, WireEnvelope};
use crate::broker::approvals::{OwnerAction, OwnerProof};
use crate::browser::site::Page;
use crate::browser::webauthn;
use crate::browser::wire::{
    Command, Data, LoginRow, PasskeyCreateRequest, PasskeyGetRequest, PasskeyLargeBlobRequest,
    PasskeyLargeBlobResult, PasskeyPrfResults, PasskeyPrfValues, Response, VaultState, WireError,
};
use crate::desktop::model::ModelError;
#[cfg(test)]
pub(crate) use crate::host::browser::{BrowserHost, REMOTE_CONTROL_NOTE};
use crate::host::browser::{BrowserRequest, Filled, FilledCode, PasskeyEcho, needs_peer};
pub(crate) use crate::host::browser::{BrowserTicket, BrowserWire, PasskeyDone};
use crate::owner::wire::SecretText;
use crate::vault::{
    LargeBlobOp, LargeBlobResult, PasskeyAssertion, PasskeyPrfInput, PasskeyTarget,
};

/// While a browser dialog is open, the app looks at least this often whether the
/// browser hung up. The socket thread also wakes the app when it sees the hang-up.
const HANG_UP_REPAINT: Duration = Duration::from_millis(500);

/// The note in the owner check dialog for a request of the browser.
pub(crate) const BROWSER_ORIGIN_NOTE: &str = "Your browser asked for this (the Apassy extension). If you did not ask for it in your browser just now, click Cancel.";

/// The ES256 algorithm of COSE: the only passkey type that Apassy makes.
const ES256: i64 = -7;

/// The WebAuthn extensions of a `passkey_get`, for the owner request. The browser sends
/// raw WebAuthn PRF inputs, so the vault makes the salts (`hashed: false`).
fn browser_extensions(request: &PasskeyGetRequest) -> PasskeyRequestExtensions {
    let input = |values: &PasskeyPrfValues| PasskeyPrfInput {
        first: values.first.clone(),
        second: values.second.clone(),
        hashed: false,
    };
    PasskeyRequestExtensions {
        prf: request
            .prf
            .as_ref()
            .and_then(|prf| prf.eval.as_ref())
            .map(input),
        prf_by_credential: request
            .prf
            .as_ref()
            .map(|prf| {
                prf.eval_by_credential
                    .iter()
                    .map(|(id, values)| (id.clone(), input(values)))
                    .collect()
            })
            .unwrap_or_default(),
        large_blob: request.large_blob.as_ref().map(|blob| match blob {
            PasskeyLargeBlobRequest::Read => LargeBlobOp::Read,
            PasskeyLargeBlobRequest::Write(bytes) => {
                LargeBlobOp::Write(zeroize::Zeroizing::new(bytes.clone()))
            }
        }),
    }
}

/// True when the assertion wrote a large blob into the vault. The write is committed
/// before the answer goes, so a lost answer leaves the blob stored.
pub(crate) fn blob_written(assertion: &PasskeyAssertion) -> bool {
    matches!(assertion.large_blob, Some(LargeBlobResult::Written(true)))
}

/// The PRF outputs and the largeBlob result of an assertion, for the browser. A read
/// without a stored blob has no entry.
fn browser_extension_results(
    assertion: &PasskeyAssertion,
) -> (Option<PasskeyPrfResults>, Option<PasskeyLargeBlobResult>) {
    let prf = assertion.prf.as_ref().map(|output| PasskeyPrfResults {
        first: SecretText::new(webauthn::encode_bytes(&*output.first)),
        second: output
            .second
            .as_ref()
            .map(|second| SecretText::new(webauthn::encode_bytes(&**second))),
    });
    let large_blob = match &assertion.large_blob {
        Some(LargeBlobResult::Read(Some(blob))) => Some(PasskeyLargeBlobResult::Data {
            data: SecretText::new(webauthn::encode_bytes(blob)),
        }),
        Some(LargeBlobResult::Read(None)) | None => None,
        Some(LargeBlobResult::Written(written)) => {
            Some(PasskeyLargeBlobResult::Written { written: *written })
        }
    };
    (prf, large_blob)
}

impl DesktopApp {
    /// Start the browser socket. A failure shows in Settings, and the app keeps working.
    /// Start the browser socket for the window.
    #[cfg(test)]
    pub(crate) fn start_browser(&mut self, socket: &Path, ctx: &egui::Context) {
        self.host.browser.start(socket, &super::repaint_waker(ctx));
    }

    /// Answer the requests that wait. The app calls this each frame, also while the
    /// window is hidden.
    pub(crate) fn poll_browser(&mut self, ctx: &egui::Context) {
        if self.host.browser.bypass_epoch != self.host.session.epoch()
            || self.host.browser.bypass_generation != self.host.session.owner_window.generation()
        {
            self.host.browser.bypass = None;
        }
        if let Some(next) = self
            .host
            .browser
            .poll_agent_waits(crate::broker::browser_fill::pending_epoch())
        {
            ctx.request_repaint_after(next);
        }
        // A browser that hung up closes its dialog, also while the window is hidden.
        self.expire_browser_check(ctx);
        let Some(inbox) = &self.host.browser.inbox else {
            return;
        };
        let envelopes: Vec<WireEnvelope<BrowserWire>> = inbox.try_iter().collect();
        for Envelope { request, reply } in envelopes {
            self.host.browser.next_debugging_deadline = None;
            let BrowserRequest {
                binding,
                command,
                gone,
                trusted_gesture,
                identity,
                peer_checked,
            } = request;
            // Defense in depth: the socket thread ran the peer check, but a request that
            // needs one and did not pass it never reaches the vault.
            if needs_peer(&command) && !peer_checked.into_inner() {
                let _ = reply.send(Response::error(
                    "unsupported",
                    "Apassy cannot verify this browser, so the browser handles this request itself.",
                ));
                continue;
            }
            self.host.browser.next_binding = binding.clone();
            self.host
                .browser
                .refused
                .retain(|(_, _, at)| at.elapsed() < Duration::from_secs(300));
            let identity = identity
                .into_inner()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(identity) = identity.as_ref() {
                self.host.browser.unsafe_instance = Some(identity.clone());
                self.host.browser.next_debugging_deadline =
                    if crate::browser::bypass::owner_operation(&command) {
                        self.host
                            .browser
                            .bypass
                            .as_ref()
                            .and_then(|g| match g.scope {
                                crate::browser::bypass::Scope::Until(end)
                                    if &g.identity == identity =>
                                {
                                    Some(end)
                                }
                                _ => None,
                            })
                    } else {
                        None
                    };
                if crate::browser::bypass::owner_operation(&command)
                    && !((self.host.browser.bypass.as_ref().is_some_and(|g| {
                        matches!(g.scope, crate::browser::bypass::Scope::Until(_))
                    }) || self
                        .host
                        .browser
                        .refused
                        .iter()
                        .any(|(b, c, _)| Some(b) == binding.as_ref() && c == &command))
                        && crate::browser::bypass::consume(
                            &mut self.host.browser.bypass,
                            identity,
                            Instant::now(),
                            &command,
                            binding.as_ref(),
                        ))
                {
                    if let Some(binding) = binding
                        && !self
                            .host
                            .browser
                            .refused
                            .iter()
                            .any(|(b, _, _)| b == &binding)
                    {
                        if self.host.browser.refused.len() >= 4 {
                            self.host.browser.refused.remove(0);
                        }
                        self.host
                            .browser
                            .refused
                            .push((binding, command, Instant::now()));
                    }
                    let _ = reply.send(Response::error("unsafe_browser", "This browser is controlled by other programs. Open Apassy's extension popup and choose Allow once… to request permission in Apassy."));
                    continue;
                }
            } else if matches!(
                command,
                Command::BypassStatus | Command::BypassRequest(_) | Command::BypassEnd
            ) {
                self.host.browser.unsafe_instance = None;
            }
            self.handle_browser_verified(
                Envelope {
                    request: command,
                    reply,
                },
                Some(gone),
                trusted_gesture,
                identity,
                ctx,
            );
        }
    }

    /// Answer one request. Tests call this with an envelope of their own.
    #[cfg(test)]
    pub(crate) fn handle_browser(
        &mut self,
        envelope: Envelope<Command, Response>,
        ctx: &egui::Context,
    ) {
        self.handle_browser_watched(envelope, None, ctx);
    }

    /// Answer one request whose connection sets `gone` when the browser hangs up.
    #[cfg(test)]
    pub(crate) fn handle_browser_watched(
        &mut self,
        envelope: Envelope<Command, Response>,
        gone: Option<PeerGone>,
        ctx: &egui::Context,
    ) {
        self.handle_browser_verified(envelope, gone, false, None, ctx);
    }

    pub(super) fn handle_browser_verified(
        &mut self,
        envelope: Envelope<Command, Response>,
        gone: Option<PeerGone>,
        trusted_gesture: bool,
        identity: Option<crate::browser::trust::InstanceIdentity>,
        ctx: &egui::Context,
    ) {
        let Envelope { request, reply } = envelope;
        self.host.browser.last_seen = Some(Instant::now());
        let mut ticket = BrowserTicket::new(reply, gone);
        if let Some(end) = self.host.browser.next_debugging_deadline.take() {
            ticket.deadline = ticket.deadline.min(end);
        }
        // Another program can drive a verified unsafe instance, and with it the
        // extension's gesture: its password commands always need a fresh owner check
        // of the exact request, never the owner window.
        let unsafe_password =
            identity.is_some() && crate::browser::bypass::password_operation(&request);
        ticket.trusted_gesture = trusted_gesture && !unsafe_password;
        ticket.remote_control = unsafe_password;
        match request {
            Command::AgentWait { instance } => {
                if self.host.browser.agent_epochs.len() >= 16
                    && !self.host.browser.agent_epochs.contains_key(&instance)
                {
                    self.host
                        .browser
                        .agent_epochs
                        .retain(|id, _| self.host.browser.agent_waits.contains_key(id));
                }
                if let Some((_, old)) = self.host.browser.agent_waits.remove(&instance) {
                    old.send(Response::ok(
                        "Wait replaced",
                        Data::AgentWait { pending: false },
                    ));
                }
                self.host
                    .browser
                    .agent_waits
                    .insert(instance, (Instant::now(), ticket));
                // The next frame answers it at once when an agent already asks, and else
                // plans the look at its end.
                ctx.request_repaint();
            }
            Command::AgentBlocked { instance, url } => {
                crate::broker::browser_fill::blocked(&instance, &url);
                ticket.send(Response::ok(
                    "Browser cannot receive agent fills",
                    Data::None,
                ));
            }
            Command::AgentPoll {
                instance,
                url,
                document,
                focused,
                receipt,
                filled,
                exposed,
            } => {
                let answer = crate::broker::browser_fill::poll(
                    &instance,
                    identity,
                    &url,
                    document,
                    focused,
                    receipt.as_deref(),
                    filled,
                    exposed,
                );
                ticket.send(answer);
            }
            Command::BypassStatus => {
                let identity = self.host.browser.unsafe_instance.clone();
                let remaining = identity.as_ref().and_then(|id| {
                    self.host
                        .browser
                        .bypass
                        .as_ref()
                        .and_then(|g| g.remaining(id, Instant::now()))
                });
                // A verified unsafe instance asks a fresh check for each password command.
                let asks_each_time = identity.is_some();
                ticket.send(Response::ok(
                    "Browser debugging status",
                    Data::Bypass {
                        identity,
                        remaining,
                        asks_each_time,
                    },
                ));
            }
            Command::BypassEnd => {
                if self.host.browser.bypass.as_ref().is_some_and(|g| {
                    Some(&g.identity) == self.host.browser.unsafe_instance.as_ref()
                }) {
                    self.host.browser.bypass = None;
                    if self
                        .owner
                        .check
                        .as_ref()
                        .is_some_and(|d| d.browser.is_some())
                    {
                        self.close_owner_check(Some(ctx));
                    }
                }
                ticket.send(Response::ok("Bypass ended", Data::None));
            }
            Command::BypassRequest(scope) => {
                let binding = self
                    .host
                    .browser
                    .next_binding
                    .take()
                    .filter(|b| self.host.browser.refused.iter().any(|(old, _, _)| old == b));
                let Some(binding) = binding else {
                    ticket.send(Response::error(
                        "bad_request",
                        "Retry the exact refused request from its open extension connection.",
                    ));
                    return;
                };
                let request_label = self
                    .host
                    .browser
                    .refused
                    .iter()
                    .find(|(old, _, _)| old == &binding)
                    .map(|(_, command, _)| match command {
                        Command::PasskeyGet(r) => format!("Passkey sign-in at {}", r.origin),
                        Command::PasskeyCreate(r) => format!("Create passkey at {}", r.origin),
                        Command::FillCode { url, .. } => format!("Fill one-time code at {url}"),
                        _ => "Unsupported request".into(),
                    })
                    .unwrap_or_default();
                if let Some(identity) = self.host.browser.unsafe_instance.clone() {
                    if self.owner_check_busy(ctx) {
                        ticket.send(Response::error(
                            "busy",
                            "Finish the owner question in Apassy first.",
                        ));
                    } else {
                        self.prepare_owner(
                            OwnerRequest::BrowserDebugging {
                                request_label,
                                identity,
                                scope: Some(scope),
                                binding: Some(binding),
                            },
                            Some(ctx),
                            false,
                        );
                        bring_to_front(ctx);
                        ticket.send(Response::ok(
                            "Answer Allow or Dismiss in Apassy.",
                            Data::None,
                        ));
                    }
                } else {
                    ticket.send(Response::error(
                        "unsupported",
                        "This browser has no verified unsafe profile.",
                    ));
                }
            }
            Command::Status => {
                ticket.send(self.browser_status());
            }
            Command::Show => {
                bring_to_front(ctx);
                ticket.send(Response::ok("Apassy was asked to open.", Data::None));
            }
            Command::Logins { url } => {
                ticket.send(self.browser_logins(&url, None));
            }
            Command::Suggestions { url, username } => {
                ticket.send(self.browser_logins(&url, Some(&username)));
            }
            Command::Update {
                url,
                item,
                username,
                password,
            } => {
                let mut ticket = ticket;
                ticket.secret = Some(password);
                self.browser_update(&url, item, &username, ticket, ctx);
            }
            Command::Fill { url, item } => self.browser_fill(&url, item, ticket, ctx),
            Command::Save {
                url,
                title,
                username,
                password,
            } => {
                let mut ticket = ticket;
                ticket.secret = Some(password);
                self.browser_new_login(&url, &title, &username, None, ticket, ctx);
            }
            Command::Create {
                url,
                title,
                username,
                length,
                symbols,
            } => self.browser_new_login(
                &url,
                &title,
                &username,
                Some((length, symbols)),
                ticket,
                ctx,
            ),
            Command::FillCode { url, item, field } => {
                self.browser_fill_code(&url, item, field.as_deref(), ticket, ctx);
            }
            Command::PasskeyGet(request) => self.browser_passkey_get(&request, ticket, ctx),
            Command::PasskeyCreate(request) => self.browser_passkey_create(&request, ticket, ctx),
        }
    }

    fn browser_vault(&self) -> VaultState {
        let session = &self.host.session;
        if !session.has_file() {
            VaultState::None
        } else if session.is_locked() {
            VaultState::Locked
        } else {
            VaultState::Unlocked
        }
    }

    fn browser_status(&self) -> Response {
        let vault = self.browser_vault();
        let message = match vault {
            VaultState::None => "No vault is open in Apassy.",
            VaultState::Locked => "Apassy is locked.",
            VaultState::Unlocked => "Apassy is unlocked.",
        };
        Response::ok(
            message,
            Data::Status {
                vault,
                version: env!("CARGO_PKG_VERSION").to_owned(),
            },
        )
    }

    /// The page of a request, when the vault is unlocked.
    fn browser_page(&self, url: &str) -> Result<Page, WireError> {
        match self.browser_vault() {
            VaultState::None => {
                return Err(WireError::new(
                    "none_open",
                    "No vault is open. Open and unlock a vault in Apassy.",
                ));
            }
            VaultState::Locked => {
                return Err(WireError::new(
                    "vault_locked",
                    "Apassy is locked. Unlock it to fill logins.",
                ));
            }
            VaultState::Unlocked => {}
        }
        Page::parse(url).map_err(|err| WireError::new("unsupported_page", err.message()))
    }

    fn browser_logins(&self, url: &str, username: Option<&str>) -> Response {
        let page = match self.browser_page(url) {
            Ok(page) => page,
            Err(error) => return error.into(),
        };
        let found = match username {
            Some(username) => self.host.session.suggestions_for_page(&page, username),
            None => self.host.session.logins_for_page(&page),
        };
        match found {
            Ok(found) => {
                let message = match found.len() {
                    0 => format!("No login is for {}.", page.host()),
                    1 => format!("1 login is for {}.", page.host()),
                    count => format!("{count} logins are for {}.", page.host()),
                };
                Response::ok(
                    message,
                    Data::Logins {
                        origin: page.origin(),
                        host: page.host(),
                        logins: found
                            .into_iter()
                            .map(|login| LoginRow {
                                item: login.id,
                                title: login.title,
                                username: login.username,
                                has_totp: login.has_totp,
                            })
                            .collect(),
                    },
                )
            }
            Err(err) => Response::error(err.code, err.message),
        }
    }

    /// Open the owner check dialog for one fill. One dialog at a time: a second request
    /// gets `busy`, so a program cannot replace a dialog that the owner reads.
    fn browser_fill(&mut self, url: &str, item: u64, ticket: BrowserTicket, ctx: &egui::Context) {
        let page = match self.browser_page(url) {
            Ok(page) => page,
            Err(error) => {
                ticket.send(error.into());
                return;
            }
        };
        let login = match self.host.session.page_login(item, &page) {
            Ok(login) => login,
            Err(err) => {
                ticket.send(Response::error(err.code, err.message));
                return;
            }
        };
        if self.owner_check_busy(ctx) {
            ticket.send(Response::error(
                "busy",
                "Another owner check is open in Apassy. Finish it, then try again.",
            ));
            return;
        }
        self.ask_owner_for_browser(
            OwnerRequest::FillLogin {
                item_id: login.id,
                item_name: login.title,
                username: login.username,
                origin: page.origin(),
            },
            ticket,
            ctx,
        );
    }

    /// Explicit password update. Browser target attestation stays in the extension;
    /// this host checks the exact vault item/account/site before and after approval.
    fn browser_update(
        &mut self,
        url: &str,
        item: u64,
        username: &str,
        ticket: BrowserTicket,
        ctx: &egui::Context,
    ) {
        let target = self.browser_page(url).and_then(|page| {
            self.host
                .session
                .page_login_update_target(item, &page, username)
                .map(|(login, revision)| (page, login, revision))
                .map_err(|err| WireError::new(err.code, err.message))
        });
        let (page, login, revision) = match target {
            Ok(target) => target,
            Err(error) => {
                ticket.send(error.into());
                return;
            }
        };
        self.ask_owner_for_browser(
            OwnerRequest::UpdateLogin {
                item_id: item,
                item_name: login.title,
                username: login.username,
                origin: page.origin(),
                revision,
            },
            ticket,
            ctx,
        );
    }

    /// Open the owner check dialog for a new login: a save (`generate` is `None`) or a
    /// create (`generate` names the length and the symbols). A login with the same
    /// username for the page gets `exists` before the dialog.
    fn browser_new_login(
        &mut self,
        url: &str,
        title: &str,
        username: &str,
        generate: Option<(u32, bool)>,
        ticket: BrowserTicket,
        ctx: &egui::Context,
    ) {
        let page = match self.browser_page(url) {
            Ok(page) => page,
            Err(error) => {
                ticket.send(error.into());
                return;
            }
        };
        match self.host.session.login_with_username(&page, username) {
            Ok(None) => {}
            Ok(Some(existing)) => {
                ticket.send(Response::error(
                    "exists",
                    format!(
                        "\"{}\" is in Apassy for this page with the username {}. Nothing was saved.",
                        existing.title, existing.username
                    ),
                ));
                return;
            }
            Err(err) => {
                ticket.send(Response::error(err.code, err.message));
                return;
            }
        }
        if self.owner_check_busy(ctx) {
            ticket.send(Response::error(
                "busy",
                "Another owner check is open in Apassy. Finish it, then try again.",
            ));
            return;
        }
        let request = match generate {
            None => OwnerRequest::SaveLogin {
                title: title.to_owned(),
                username: username.to_owned(),
                origin: page.origin(),
            },
            Some((length, symbols)) => OwnerRequest::CreateLogin {
                title: title.to_owned(),
                username: username.to_owned(),
                origin: page.origin(),
                length,
                symbols,
            },
        };
        self.ask_owner_for_browser(request, ticket, ctx);
    }

    /// The vault state before a passkey request: an open, unlocked vault. Both answers
    /// let the browser use its own passkeys.
    fn browser_unlocked(&self) -> Result<(), WireError> {
        match self.browser_vault() {
            VaultState::None => Err(WireError::new(
                "none_open",
                "No vault is open. Open and unlock a vault in Apassy.",
            )),
            VaultState::Locked => Err(WireError::new(
                "vault_locked",
                "Apassy is locked. Unlock it to use passkeys.",
            )),
            VaultState::Unlocked => Ok(()),
        }
    }

    /// Open the owner check dialog for `request` with `ticket`, when no other check is
    /// open. One dialog at a time: a second request gets `busy`.
    fn ask_owner_for_browser(
        &mut self,
        request: OwnerRequest,
        ticket: BrowserTicket,
        ctx: &egui::Context,
    ) {
        if self.owner_check_busy(ctx) {
            ticket.send(Response::error(
                "busy",
                "Another owner check is open in Apassy. Finish it, then try again.",
            ));
            return;
        }
        let eligible = ticket.trusted_gesture && ticket.is_live();
        self.prepare_owner(request, Some(ctx), false);
        if let Some(dialog) = self.owner.check.as_mut() {
            dialog.browser = Some(ticket);
        }
        self.start_local_owner(
            crate::broker::approvals::LocalWindowSource::BrowserGesture,
            eligible,
            ctx,
        );
        if self.owner.check.is_some() && !self.touch_id_ready() {
            bring_to_front(ctx);
        }
    }

    /// Open the owner check dialog for one code of login `item` on the page. The login
    /// must match the page as for a fill, and `field` must hold a one-time password.
    fn browser_fill_code(
        &mut self,
        url: &str,
        item: u64,
        field: Option<&str>,
        ticket: BrowserTicket,
        ctx: &egui::Context,
    ) {
        let page = match self.browser_page(url) {
            Ok(page) => page,
            Err(error) => {
                ticket.send(error.into());
                return;
            }
        };
        let code = match self.host.session.page_code(item, &page, field) {
            Ok(code) => code,
            Err(err) => {
                ticket.send(Response::error(err.code, err.message));
                return;
            }
        };
        self.ask_owner_for_browser(
            OwnerRequest::FillCode {
                item_id: code.id,
                item_name: code.title,
                field: code.field,
                origin: page.origin(),
            },
            ticket,
            ctx,
        );
    }

    /// Open the owner check dialog for one assertion. The client data is checked and
    /// hashed first. No passkey for the relying party answers `no_match` without a dialog.
    fn browser_passkey_get(
        &mut self,
        request: &PasskeyGetRequest,
        mut ticket: BrowserTicket,
        ctx: &egui::Context,
    ) {
        let checked = self.browser_unlocked().and_then(|()| {
            let client = webauthn::client_data(
                &request.rid,
                &request.origin,
                &request.rp_id,
                &request.client_data_json,
                "webauthn.get",
            )?;
            let allowed = webauthn::decode_ids(&request.allowed)?;
            Ok((client, allowed))
        });
        let (client, allowed) = match checked {
            Ok(checked) => checked,
            Err(error) => {
                ticket.send(error.into());
                return;
            }
        };
        let found = match self.host.session.passkeys_for(&client.rp_id, &allowed) {
            Ok(found) => found,
            Err(err) => {
                ticket.send(Response::error(err.code, err.message));
                return;
            }
        };
        if found.is_empty() {
            ticket.send(Response::error(
                "no_match",
                format!("Apassy has no passkey for {}.", client.rp_id),
            ));
            return;
        }
        let accounts: Vec<PasskeyAccount> = found
            .into_iter()
            .map(|info| PasskeyAccount {
                item_id: info.item_id,
                item_name: info.title,
                user_name: info.user_name,
                user_display_name: info.user_display_name,
                credential_id: info.credential_id,
                added: info.added,
            })
            .collect();
        // The vault lists the newest passkey first. Several passkeys of ONE account:
        // the dialog selects the newest, because the older one may be unknown to the
        // site; the owner sees the selection and can choose another. Passkeys of
        // different accounts: the owner chooses first, and no check starts before.
        let one_account = !accounts[0].user_name.is_empty()
            && accounts
                .iter()
                .all(|account| account.user_name == accounts[0].user_name);
        let chosen = if one_account { 0 } else { NO_ACCOUNT };
        ticket.echo = Some(PasskeyEcho {
            rid: client.rid.clone(),
            client_data_json: webauthn::encode_bytes(&client.client_data_json),
        });
        self.ask_owner_for_browser(
            OwnerRequest::SignPasskey {
                request: PasskeyRequest {
                    origin: Some(client.origin),
                    rid: client.rid,
                    rp_id: client.rp_id,
                    client_data_hash: client.client_data_hash,
                },
                accounts,
                chosen,
                extensions: browser_extensions(request),
            },
            ticket,
            ctx,
        );
    }

    /// Open the owner check dialog for one registration. The client data is checked and
    /// hashed first. A request without ES256 answers `unsupported` without a dialog. An
    /// excluded credential answers `excluded` only after the check.
    fn browser_passkey_create(
        &mut self,
        request: &PasskeyCreateRequest,
        mut ticket: BrowserTicket,
        ctx: &egui::Context,
    ) {
        let checked = self.browser_unlocked().and_then(|()| {
            let client = webauthn::client_data(
                &request.rid,
                &request.origin,
                &request.rp_id,
                &request.client_data_json,
                "webauthn.create",
            )?;
            let user_handle = webauthn::decode_bytes(&request.user_handle, 1, 64)?;
            let excluded = webauthn::decode_ids(&request.excluded)?;
            Ok((client, user_handle, excluded))
        });
        let (client, user_handle, excluded) = match checked {
            Ok(checked) => checked,
            Err(error) => {
                ticket.send(error.into());
                return;
            }
        };
        if !request.algorithms.is_empty() && !request.algorithms.contains(&ES256) {
            ticket.send(Response::error(
                "unsupported",
                "The site asks for a passkey type that Apassy does not make.",
            ));
            return;
        }
        // The names come from the page. They are cut and cleaned for the dialog and the
        // vault, so they cannot hide the site.
        let user_name = page_text(&request.user_name);
        let user_display_name = page_text(&request.user_display_name);
        if user_name.is_empty() {
            ticket.send(Response::error(
                "bad_request",
                "A new passkey needs the name of the account.",
            ));
            return;
        }
        let title = match page_text(&request.title) {
            title if title.is_empty() => client.rp_id.clone(),
            title => title,
        };
        // A login for this page with this username and no passkey gets the passkey.
        let attach = match Page::parse(&client.origin)
            .map(|page| self.host.session.passkey_attach_target(&page, &user_name))
        {
            Ok(Ok(found)) => found,
            Ok(Err(err)) => {
                ticket.send(Response::error(err.code, err.message));
                return;
            }
            Err(_) => None,
        };
        let (target, attach_name) = match attach {
            Some((login, revision)) => (
                PasskeyTarget::Attach {
                    item_id: login.id,
                    revision,
                },
                Some(login.title),
            ),
            None => (
                PasskeyTarget::NewItem {
                    title: title.clone(),
                },
                None,
            ),
        };
        ticket.echo = Some(PasskeyEcho {
            rid: client.rid.clone(),
            client_data_json: webauthn::encode_bytes(&client.client_data_json),
        });
        self.ask_owner_for_browser(
            OwnerRequest::CreatePasskey {
                request: PasskeyRequest {
                    origin: Some(client.origin),
                    rid: client.rid,
                    rp_id: client.rp_id,
                    client_data_hash: client.client_data_hash,
                },
                user_handle,
                user_name,
                user_display_name,
                algorithms: request.algorithms.clone(),
                excluded,
                target,
                attach_name,
            },
            ticket,
            ctx,
        );
    }

    /// Sign or make the passkey of a passed check. The result waits for the ticket of
    /// the browser or of the macOS passkey sheet. The ticket was live just before.
    pub(crate) fn complete_passkey(&mut self, action: &OwnerAction, proof: OwnerProof) {
        let session = &mut self.host.session;
        let result = match action {
            OwnerAction::SignPasskey { .. } => {
                session.sign_passkey(action, proof).map(PasskeyDone::Signed)
            }
            _ => session
                .create_passkey(action, proof)
                .map(PasskeyDone::Created),
        };
        if let Err(err) = &result {
            self.set_err(err.message.clone());
        }
        self.host.browser.passkey = Some(result);
    }

    /// Make the code of a passed check. It waits for the ticket.
    pub(crate) fn complete_fill_code(
        &mut self,
        item_id: u64,
        field: &str,
        origin: &str,
        proof: OwnerProof,
    ) {
        let page = match Page::parse(origin) {
            Ok(page) => page,
            Err(err) => {
                drop(proof);
                return self.set_err(err.message());
            }
        };
        match self.host.session.fill_code(item_id, field, &page, proof) {
            Ok(mut code) => {
                self.host.browser.code = Some(FilledCode {
                    item: item_id,
                    origin: page.origin(),
                    code: SecretText::new(std::mem::take(&mut *code.digits)),
                    remaining: code.left,
                });
            }
            Err(err) => self.set_err(err.message),
        }
    }

    /// Move the password of a save from the ticket of a passed check to the app, for
    /// [`Self::complete_save`].
    pub(crate) fn hold_browser_secret(&mut self, ticket: &mut BrowserTicket) {
        self.host.browser.pending = ticket.secret.take();
    }

    /// Add the login of a save after the owner check.
    pub(crate) fn complete_save(
        &mut self,
        title: &str,
        username: &str,
        origin: &str,
        proof: OwnerProof,
    ) {
        let (Some(password), Ok(page)) = (self.host.browser.pending.take(), Page::parse(origin))
        else {
            drop(proof);
            return self.set_err("The password from the page is gone. Nothing was saved.");
        };
        match self
            .host
            .session
            .save_login(title, username, password, &page, proof)
        {
            Ok(item) => {
                self.host.browser.saved = Some(item);
                self.set_ok(format!("The login \"{title}\" is saved."));
            }
            Err(err) => self.set_err(err.message),
        }
    }

    /// Complete the exact update with the secret held by its live browser ticket.
    pub(crate) fn complete_browser_update(
        &mut self,
        item: u64,
        revision: u64,
        username: &str,
        origin: &str,
        proof: OwnerProof,
    ) {
        let (Some(password), Ok(page)) = (self.host.browser.pending.take(), Page::parse(origin))
        else {
            drop(proof);
            return self.set_err("The password from the page is gone. Nothing was updated.");
        };
        match self
            .host
            .session
            .update_page_login(item, revision, username, password, &page, proof)
        {
            Ok(item) => {
                self.host.browser.updated = Some((item, page.origin(), username.to_owned()));
                self.set_ok("The login password is updated in Apassy.");
            }
            Err(err) => {
                self.set_err(err.message.clone());
                self.host.browser.failure = Some(err);
            }
        }
    }

    /// Add the login of a create after the owner check. Its values wait for the ticket.
    pub(crate) fn complete_create(
        &mut self,
        title: &str,
        username: &str,
        origin: &str,
        length: u32,
        symbols: bool,
        proof: OwnerProof,
    ) {
        let page = match Page::parse(origin) {
            Ok(page) => page,
            Err(err) => {
                drop(proof);
                return self.set_err(err.message());
            }
        };
        match self
            .host
            .session
            .create_login(title, username, &page, length, symbols, proof)
        {
            Ok((item, mut values)) => {
                self.host.browser.filled = Some(Filled {
                    item,
                    origin: page.origin(),
                    username: std::mem::take(&mut values.username),
                    password: SecretText::new(std::mem::take(&mut *values.password)),
                    created: Some(title.to_owned()),
                });
            }
            Err(err) => self.set_err(err.message),
        }
    }

    /// Take the values of one fill after the owner check. They wait for the ticket.
    pub(crate) fn complete_fill(&mut self, item_id: u64, origin: &str, proof: OwnerProof) {
        let page = match Page::parse(origin) {
            Ok(page) => page,
            Err(err) => {
                drop(proof);
                return self.set_err(err.message());
            }
        };
        match self.host.session.fill_login(item_id, &page, proof) {
            // The status and the history wait for the delivery to the browser.
            Ok(mut values) => {
                self.host.browser.filled = Some(Filled {
                    item: item_id,
                    origin: page.origin(),
                    username: std::mem::take(&mut values.username),
                    password: SecretText::new(std::mem::take(&mut *values.password)),
                    created: None,
                });
            }
            Err(err) => self.set_err(err.message),
        }
    }

    /// Close a fill dialog when the socket no longer waits for it. A late owner check
    /// then fills nothing. The app calls this each frame.
    pub(crate) fn expire_browser_check(&mut self, ctx: &egui::Context) {
        let Some((left, hung_up)) = self
            .owner
            .check
            .as_ref()
            .and_then(|dialog| dialog.browser.as_ref())
            .map(|ticket| (ticket.left(), ticket.hung_up()))
        else {
            return;
        };
        if hung_up {
            self.close_owner_check(Some(ctx));
            self.set_note(
                "The browser cancelled the request. Nothing was signed, filled, or saved.",
            );
        } else if left.is_zero() {
            self.close_owner_check(Some(ctx));
            self.set_err("The browser stopped waiting for the owner check. Nothing was filled.");
        } else {
            ctx.request_repaint_after(left.min(HANG_UP_REPAINT));
        }
    }

    /// Move the deadline of an open fill dialog to now, as if the time passed.
    #[cfg(test)]
    pub(crate) fn age_browser_check(&mut self) {
        if let Some(ticket) = self
            .owner
            .check
            .as_mut()
            .and_then(|dialog| dialog.browser.as_mut())
        {
            ticket.deadline = Instant::now();
        }
    }

    /// True when no fill values wait for a ticket.
    #[cfg(test)]
    pub(crate) fn browser_filled_is_empty(&self) -> bool {
        self.host.browser.filled.is_none()
    }

    /// True when no password of a save waits.
    #[cfg(test)]
    pub(crate) fn browser_pending_is_empty(&self) -> bool {
        self.host.browser.pending.is_none() && self.host.browser.saved.is_none()
    }

    /// A new inbox of the browser socket. Tests send requests into it as if the socket
    /// thread had read them, with or without its peer check.
    #[cfg(test)]
    pub(crate) fn browser_test_inbox(&mut self) -> Sender<WireEnvelope<BrowserWire>> {
        let (inbox, requests) = std::sync::mpsc::channel();
        self.host.browser.inbox = Some(requests);
        inbox
    }

    /// Answer the browser request of a finished owner check. `before` is the status
    /// sequence before the action.
    pub(crate) fn answer_browser_ticket(&mut self, ticket: BrowserTicket, before: u64) {
        self.host.browser.pending = None;
        if let Some(error) = self.host.browser.failure.take() {
            ticket.send(Response::error(error.code, error.message));
            return;
        }
        if let Some((item, origin, username)) = self.host.browser.updated.take() {
            if !ticket.send(Response::ok(
                "Updated in Apassy.",
                Data::Updated {
                    item,
                    origin,
                    username,
                },
            )) {
                self.set_err("The password is updated in Apassy, but the browser stopped waiting for the answer. Check the login before trying again.");
            }
            return;
        }
        if let Some(result) = self.host.browser.passkey.take() {
            return self.answer_browser_passkey(ticket, result);
        }
        if let Some(code) = self.host.browser.code.take() {
            return self.answer_browser_code(ticket, code);
        }
        let filled = self.host.browser.filled.take();
        let failed = self.status_seq != before && self.status_kind == super::StatusKind::Error;
        if let Some(item) = self.host.browser.saved.take() {
            if !ticket.send(Response::ok("Saved.", Data::Saved { item })) {
                self.set_err(
                    "The login is saved in Apassy, but the browser stopped waiting for the answer.",
                );
            }
            return;
        }
        match filled {
            Some(filled) if !failed => {
                let item = filled.item;
                let origin = filled.origin.clone();
                let created = filled.created;
                let delivered = ticket.send(Response::ok(
                    "Login values sent to the browser. The extension checks the form before filling.",
                    Data::Fill {
                        item,
                        origin: filled.origin,
                        username: filled.username,
                        password: filled.password,
                    },
                ));
                if !delivered {
                    self.set_err(match created {
                        Some(title) => format!(
                            "The login \"{title}\" is in Apassy, but the browser stopped waiting. Fill it from the Apassy button in the browser."
                        ),
                        None => "The browser stopped waiting. Nothing was filled.".to_owned(),
                    });
                    return;
                }
                let site = origin
                    .split_once("://")
                    .map_or(origin.as_str(), |(_, site)| site)
                    .to_owned();
                match self.host.session.record_fill(item, &origin) {
                    Ok(()) => self.set_ok(match created {
                        Some(title) => format!(
                            "The new login \"{title}\" is in Apassy. Its values were sent to your browser for {site}."
                        ),
                        None => format!("Login values were sent to your browser for {site}."),
                    }),
                    Err(err) => self.set_err(format!(
                        "Login values were sent to your browser for {site}, but the history did not save it: {}",
                        err.message
                    )),
                }
            }
            _ => {
                ticket.send(Response::error(
                    "refused",
                    if self.status_seq == before {
                        "Apassy did not fill the login.".to_owned()
                    } else {
                        self.status_text.clone()
                    },
                ));
            }
        }
    }

    /// Answer a passkey check. A passkey that the vault made stays in Apassy when the
    /// page did not get it: the status says so.
    fn answer_browser_passkey(
        &mut self,
        mut ticket: BrowserTicket,
        result: Result<PasskeyDone, ModelError>,
    ) {
        let echo = ticket.echo.take();
        let (done, echo) = match (result, echo) {
            (Ok(done), Some(echo)) => (done, echo),
            (Ok(_), None) => {
                ticket.send(Response::error("refused", "Apassy did not sign."));
                return;
            }
            (Err(err), _) => {
                let code = match err.code {
                    "excluded" | "unsupported" => err.code,
                    _ => "refused",
                };
                ticket.send(Response::error(code, err.message));
                return;
            }
        };
        match done {
            PasskeyDone::Signed(assertion) => {
                let stored = blob_written(&assertion);
                let (prf, large_blob) = browser_extension_results(&assertion);
                let delivered = ticket.send(Response::ok(
                    "Signed.",
                    Data::Passkey {
                        rid: echo.rid,
                        credential_id: webauthn::encode_bytes(&assertion.credential_id),
                        user_handle: webauthn::encode_bytes(&assertion.user_handle),
                        authenticator_data: webauthn::encode_bytes(&assertion.authenticator_data),
                        signature: webauthn::encode_bytes(&assertion.signature),
                        client_data_json: echo.client_data_json,
                        algorithm: assertion.algorithm,
                        prf,
                        large_blob,
                    },
                ));
                if delivered {
                    self.set_ok("You are signed in with a passkey from Apassy.");
                } else if stored {
                    // The write is in the vault before the answer goes: say so.
                    self.set_err(
                        "The browser stopped waiting. The page got no passkey. The data the page sent is stored with the passkey.",
                    );
                } else {
                    self.set_err("The browser stopped waiting. The page got no passkey.");
                }
            }
            PasskeyDone::Created(created) => {
                let item = created.item_id;
                let delivered = ticket.send(Response::ok(
                    "Created.",
                    Data::PasskeyCreated {
                        rid: echo.rid,
                        item,
                        credential_id: webauthn::encode_bytes(&created.credential_id),
                        attestation_object: webauthn::encode_bytes(&created.attestation_object),
                        authenticator_data: webauthn::encode_bytes(&created.authenticator_data),
                        public_key_spki: webauthn::encode_bytes(&created.public_key_spki),
                        algorithm: created.algorithm,
                        client_data_json: echo.client_data_json,
                    },
                ));
                if delivered {
                    self.set_ok("The new passkey is saved in Apassy.");
                } else {
                    self.set_err(
                        "The new passkey is saved in Apassy, but the page did not get it. Remove it in Apassy, or sign in and add the passkey again.",
                    );
                }
            }
        }
    }

    /// Answer a code check, and record the fill in the history of the login.
    fn answer_browser_code(&mut self, ticket: BrowserTicket, code: FilledCode) {
        let FilledCode {
            item,
            origin,
            code,
            remaining,
        } = code;
        let delivered = ticket.send(Response::ok(
            "Filled.",
            Data::Code {
                item,
                origin: origin.clone(),
                code,
                remaining,
            },
        ));
        if !delivered {
            self.set_err("The browser stopped waiting. No code was filled.");
            return;
        }
        match self.host.session.record_fill(item, &origin) {
            Ok(()) => self.set_ok("The one-time code is filled in your browser."),
            Err(err) => self.set_err(format!(
                "The one-time code is filled in your browser, but the history did not save it: {}",
                err.message
            )),
        }
    }

    /// True when no code and no passkey result wait for a ticket.
    #[cfg(test)]
    pub(crate) fn browser_results_are_empty(&self) -> bool {
        self.host.browser.code.is_none() && self.host.browser.passkey.is_none()
    }
}

#[cfg(test)]
mod owner_window_delivery_tests {
    use super::*;

    /// The delay of the next frame that one frame of `poll` asks for, after two empty
    /// frames that settle egui. `Duration::MAX`: no frame.
    fn asked_repaint(ctx: &egui::Context, mut poll: impl FnMut(&egui::Context)) -> Duration {
        for _ in 0..2 {
            ctx.run_ui(egui::RawInput::default(), |_| {})
                .drop_without_applying_deltas();
        }
        let output = ctx.run_ui(egui::RawInput::default(), |ui| poll(ui.ctx()));
        let delay = output.viewport_output[&egui::ViewportId::ROOT].repaint_delay;
        output.drop_without_applying_deltas();
        delay
    }

    /// The extension keeps a wait open almost all the time. The window answers it when it
    /// ends, when an agent asks (the broker wakes it), or when the browser hangs up (the
    /// socket thread wakes it), and asks for no frame in between: it did ten a second.
    #[test]
    fn an_agent_wait_wakes_the_window_only_at_its_end() {
        let mut host = BrowserHost::default();
        let ctx = egui::Context::default();
        assert_eq!(
            asked_repaint(&ctx, |ctx| {
                if let Some(delay) = host.poll_agent_waits(None) {
                    ctx.request_repaint_after(delay);
                }
            }),
            Duration::MAX,
            "no wait"
        );
        let (tx, rx) = std::sync::mpsc::channel();
        host.agent_waits.insert(
            "instance".into(),
            (
                Instant::now() - Duration::from_secs(20),
                BrowserTicket::new(tx, None),
            ),
        );
        let delay = asked_repaint(&ctx, |ctx| {
            if let Some(delay) = host.poll_agent_waits(None) {
                ctx.request_repaint_after(delay);
            }
        });
        assert!(
            delay > Duration::from_secs(29) && delay <= Duration::from_secs(30),
            "{delay:?}"
        );
        assert!(rx.try_recv().is_err(), "the wait goes on");
    }

    #[test]
    fn agent_wait_pending_timeout_and_replacement() {
        let mut host = BrowserHost::default();
        let ctx = egui::Context::default();
        let (tx, rx) = std::sync::mpsc::channel();
        host.agent_waits.insert(
            "instance".into(),
            (Instant::now(), BrowserTicket::new(tx, None)),
        );
        host.poll_agent_waits(None);
        assert!(rx.try_recv().is_err());
        host.poll_agent_waits(Some(1));
        assert!(matches!(
            rx.recv().unwrap().data,
            Data::AgentWait { pending: true }
        ));
        let (tx, rx) = std::sync::mpsc::channel();
        host.agent_waits.insert(
            "instance".into(),
            (
                Instant::now() - Duration::from_secs(51),
                BrowserTicket::new(tx, None),
            ),
        );
        // The same demand cannot trigger another document polling window.
        host.poll_agent_waits(Some(1));
        assert!(matches!(
            rx.recv().unwrap().data,
            Data::AgentWait { pending: false }
        ));

        let mut app = DesktopApp::new();
        let (tx, old) = std::sync::mpsc::channel();
        let (next, new) = std::sync::mpsc::channel();
        for reply in [tx, next] {
            app.handle_browser(
                Envelope {
                    request: Command::AgentWait {
                        instance: "same".into(),
                    },
                    reply,
                },
                &ctx,
            );
        }
        assert!(matches!(
            old.recv().unwrap().data,
            Data::AgentWait { pending: false }
        ));
        assert!(new.try_recv().is_err());
        assert_eq!(app.host.browser.agent_waits.len(), 1);
    }

    #[test]
    fn lifecycle_revocation_discards_debugging_grants() {
        let mut app = DesktopApp::new();
        let identity = crate::browser::trust::InstanceIdentity {
            bundle_id: "net.imput.helium".into(),
            team_id: "S4Q33XPHB4".into(),
            user_data_root: "/tmp/synthetic".into(),
            debugging: "9223".into(),
            unsafe_switches: vec!["remote-debugging-port".into()],
        };
        app.host.browser.bypass = Some(crate::browser::bypass::OwnerPasskeyCodeBypass::approved(
            identity,
            crate::browser::bypass::BypassScope::FiveMinutes,
            Instant::now(),
        ));
        app.host.browser.bypass_epoch = app.host.session.epoch();
        app.host.browser.bypass_generation = app.host.session.owner_window.generation();
        app.host
            .session
            .owner_window
            .invalidate_for("synthetic_mac_lock");
        app.poll_browser(&egui::Context::default());
        assert!(app.host.browser.bypass.is_none());
    }
    #[test]
    fn owner_window_revocation_after_vault_read_refuses_browser_delivery() {
        use crate::broker::approvals::{CheckMethod, LocalWindowSource, OwnerFrequency};
        let dir = tempfile::tempdir().unwrap();
        let mut app = DesktopApp::new();
        app.host
            .session
            .create_file(
                &dir.path().join("delivery.db"),
                "synthetic-delivery-passphrase",
            )
            .unwrap();
        app.host
            .session
            .unlock("synthetic-delivery-passphrase")
            .unwrap();
        let window = app.host.session.owner_window.clone();
        window.configure(OwnerFrequency::OneMinute);
        window.observe(true);
        window.seed(
            app.host.session.epoch().unwrap(),
            CheckMethod::TouchId,
            window.generation(),
        );
        let action = OwnerAction::FillLogin {
            item_id: 1,
            login: "Synthetic".into(),
            origin: "https://example.test".into(),
        };
        let proof = app
            .owner_gate()
            .reuse_local(action, LocalWindowSource::BrowserGesture)
            .unwrap();
        let (reply, answer) = std::sync::mpsc::channel();
        let mut ticket = BrowserTicket::new(reply, None);
        ticket.delivery_fence = Some(proof.delivery_fence(app.host.session.shared_vault()));
        window.invalidate();
        assert!(!ticket.send(Response::ok(
            "Synthetic fill",
            Data::Fill {
                item: 1,
                origin: "https://example.test".into(),
                username: "synthetic".into(),
                password: SecretText::new("synthetic-canary".into())
            }
        )));
        assert!(
            !answer.try_recv().unwrap().ok,
            "revocation must deliver only cancellation, never the computed secret"
        );
    }
}
