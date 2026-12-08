//! Passkeys for the macOS passkey sheet: the app side of the credential bridge.
//!
//! The AutoFill extension (`ApassyAutoFill.appex`) is sandboxed. It talks to the signed
//! credential bridge (`Contents/MacOS/apassy-credential-bridge`) through a socket in the
//! app group container. The bridge checks the code signature of each extension peer, and
//! that its own parent is the signed Apassy app. The app starts the bridge as its child
//! for each unlocked vault session, and talks to it through the pipes of the child: one
//! JSON object per line (`native/ApassyCredentialBridge/BridgeWire.swift`).
//!
//! - bridge to app: `{"type":"ready","v":1,"socket":…}`,
//!   `{"type":"request","v":1,"rid":UUID,"owner_check":…,"peer":{…},"payload":{"op":…}}`,
//!   `{"type":"cancel","v":1,"rid":UUID,"reason":…}`, and a fatal
//!   `{"type":"error","v":1,"code":…,"message":…}`.
//! - app to bridge: `{"type":"response","rid":UUID,"result":{"ok":…}}` with the result
//!   shape of the iPhone core (standard base64), and `{"type":"shutdown"}`.
//!
//! The app checks the provenance of each request (`peer`): the signed extension of this
//! Apassy.app, as the bridge found it. A development override is refused in a release.
//! `owner_check` is a hint of the bridge and never an authority: the app decides itself
//! which call needs its owner check. `passkey_list`, `autofill_list`, and
//! `credential_identities` answer at once: they have metadata only, no password, no
//! seed, and no key. `autofill_credential` and `autofill_code` open the owner check
//! dialog for exactly that request and login (and code field), like a passkey. A login
//! without a password (a passkey only) never fills a password.
//! `passkey_assert` and `passkey_register` open the owner check dialog of the app. The
//! proof names the request exactly, with no web origin: macOS checked the relying party.
//! So a proof for the browser never signs a request of the sheet, and the other way
//! around. A cancel line, a deadline, a bridge that ends, a lock, or a vault switch
//! closes the dialog, and a late check signs and fills nothing. There is no way to
//! export a key or a seed here: every other call answers `unsupported`.
//!
//! Before it starts the bridge, a release build checks that it is the program next to
//! the app executable, and that its signature is the Apassy team's
//! (`/usr/bin/codesign --verify`). A bridge that fails the check never starts.

use std::time::Duration;

use eframe::egui;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::DesktopApp;
use super::owner_check::{
    OwnerRequest, PasskeyAccount, PasskeyRequest, PasskeyRequestExtensions, page_text,
};
use super::owner_cli::bring_to_front;
use super::owner_store::{SYSTEM_FILL_ORIGIN, SystemLogin};
use crate::broker::approvals::{OwnerAction, OwnerProof};
use crate::browser::site::{Page, Website};
use crate::browser::webauthn;
use crate::desktop::model::ModelError;
pub(crate) use crate::host::passkey_socket::*;
use crate::vault::{LargeBlobResult, PasskeyAssertion, PasskeyTarget};

/// True when the assertion wrote a large blob into the vault. The write is committed
/// before the answer goes, so a lost answer leaves the blob stored.
pub(crate) fn blob_written(assertion: &PasskeyAssertion) -> bool {
    matches!(assertion.large_blob, Some(LargeBlobResult::Written(true)))
}

// ---- The requests. ----

const MAX_DOMAINS: usize = 16;
const MAX_ALGORITHMS: usize = 16;
const ES256: i64 = -7;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListArgs {
    rp_id: String,
    #[serde(default)]
    allowed: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AssertArgs {
    id: u64,
    rp_id: String,
    credential_id: String,
    client_data_hash: String,
    #[serde(default)]
    prf: Option<PrfArgs>,
    #[serde(default)]
    large_blob: Option<LargeBlobArgs>,
}

/// The PRF inputs of an assertion, as the iPhone core takes them: WebAuthn inputs of 0
/// to 1024 bytes (what macOS gives the extension; WebAuthn sets no minimum), or with
/// `hashed` salts of 32 bytes.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PrfArgs {
    first: String,
    #[serde(default)]
    second: Option<String>,
    #[serde(default)]
    hashed: bool,
}

/// `{"read": true}` or `{"write": <the uncompressed blob>}`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LargeBlobArgs {
    #[serde(default)]
    read: bool,
    #[serde(default)]
    write: Option<String>,
}

/// The longest WebAuthn PRF input, in bytes.
const MAX_PRF_INPUT_BYTES: usize = 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegisterArgs {
    rp_id: String,
    user_name: String,
    #[serde(default)]
    user_display_name: String,
    user_handle: String,
    client_data_hash: String,
    #[serde(default)]
    algorithms: Vec<i64>,
    #[serde(default)]
    excluded: Vec<String>,
    #[serde(default)]
    attach_id: Option<u64>,
    #[serde(default)]
    attach_revision: Option<u64>,
    #[serde(default)]
    title: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DomainsArgs {
    domains: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ItemArgs {
    id: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NoArgs {}

/// A failure before any dialog: a code and a message for the bridge.
type Refusal = (&'static str, String);

fn bad(message: &str) -> Refusal {
    ("bad_request", message.to_owned())
}

/// Bytes in standard base64 with `min..=max` bytes.
fn bytes_in(text: &str, min: usize, max: usize, what: &str) -> Result<Vec<u8>, Refusal> {
    webauthn::decode_bytes(text, min, max).map_err(|_| bad(&format!("The {what} is not valid.")))
}

fn hash_in(text: &str) -> Result<[u8; 32], Refusal> {
    let bytes = bytes_in(text, 32, 32, "client data hash")?;
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&bytes);
    Ok(hash)
}

fn ids_in(ids: &[String]) -> Result<Vec<Vec<u8>>, Refusal> {
    webauthn::decode_ids(ids).map_err(|_| bad("A credential ID is not valid."))
}

fn prf_in(prf: &PrfArgs) -> Result<crate::vault::PasskeyPrfInput, Refusal> {
    let (min, max) = if prf.hashed {
        (32, 32)
    } else {
        (0, MAX_PRF_INPUT_BYTES)
    };
    Ok(crate::vault::PasskeyPrfInput {
        first: bytes_in(&prf.first, min, max, "PRF input")?,
        second: prf
            .second
            .as_deref()
            .map(|second| bytes_in(second, min, max, "PRF input"))
            .transpose()?,
        hashed: prf.hashed,
    })
}

/// An empty write or a write of more than 64 KiB is not refused here: the vault answers
/// `written: false` and stores nothing.
fn large_blob_in(blob: &LargeBlobArgs) -> Result<crate::vault::LargeBlobOp, Refusal> {
    match (blob.read, &blob.write) {
        (true, None) => Ok(crate::vault::LargeBlobOp::Read),
        (false, Some(text)) => bytes_in(text, 0, MAX_LINE_BYTES, "large blob")
            .map(|blob| crate::vault::LargeBlobOp::Write(Zeroizing::new(blob))),
        _ => Err(bad("The large blob request needs read or write.")),
    }
}

impl DesktopApp {
    /// Start or stop the bridge with the vault session, and answer what it sent.
    pub(crate) fn poll_platform(&mut self, ctx: &egui::Context) {
        self.host
            .platform
            .sync(self.host.session.epoch(), &super::repaint_waker(ctx));
        for event in self.host.platform.events() {
            match event {
                PlatformMessage::Ready(socket) => self.host.platform.socket = Some(socket),
                PlatformMessage::Request { op, args, ticket } => {
                    self.handle_platform(&op, args, *ticket, ctx);
                }
                PlatformMessage::Closed(why) => self.host.platform.closed(why),
            }
        }
        self.expire_platform_check(ctx);
    }

    /// Answer one request of the bridge. Tests call this with a ticket of their own.
    pub(crate) fn handle_platform(
        &mut self,
        op: &str,
        args: Value,
        ticket: PlatformTicket,
        ctx: &egui::Context,
    ) {
        let rid = ticket.rid.clone();
        let request = match op {
            "passkey_list" => match self.platform_list(args) {
                Ok(list) => {
                    ticket.ok(&list);
                    return;
                }
                Err(refusal) => Err(refusal),
            },
            "autofill_list" | "credential_identities" => {
                let listed = if op == "autofill_list" {
                    self.platform_fill_list(args)
                } else {
                    self.platform_identities(args)
                };
                match listed {
                    Ok(list) => {
                        ticket.ok(&list);
                        return;
                    }
                    Err(refusal) => Err(refusal),
                }
            }
            "passkey_assert" => self.platform_assert(&rid, args),
            "passkey_register" => self.platform_register(&rid, args),
            "autofill_credential" => self.platform_fill(&rid, args),
            "autofill_code" => self.platform_code(&rid, args),
            // No import, no removal, and no export of a key or a seed through the sheet.
            _ => Err((
                "unsupported",
                "Apassy does not do this for the macOS passkey sheet.".to_owned(),
            )),
        };
        match request {
            Ok(request) => self.ask_owner_for_platform(request, ticket, ctx),
            Err((code, message)) => {
                ticket.fail(code, &message);
            }
        }
    }

    /// The vault state before a request: an open, unlocked vault.
    fn platform_unlocked(&self) -> Result<(), Refusal> {
        let session = &self.host.session;
        if !session.has_file() {
            Err((
                "none_open",
                "No vault is open. Open and unlock a vault in Apassy.".to_owned(),
            ))
        } else if session.is_locked() {
            Err((
                "vault_locked",
                "Apassy is locked. Unlock it to use passkeys.".to_owned(),
            ))
        } else {
            Ok(())
        }
    }

    /// The passkeys of a relying party, without keys.
    fn platform_list(&self, args: Value) -> Result<Value, Refusal> {
        let args: ListArgs =
            serde_json::from_value(args).map_err(|_| bad("The list request is not valid."))?;
        self.platform_unlocked()?;
        let allowed = ids_in(&args.allowed)?;
        let found = self
            .host
            .session
            .passkeys_for(&args.rp_id, &allowed)
            .map_err(|err| (err.code, err.message))?;
        let passkeys: Vec<Value> = found
            .iter()
            .map(|info| {
                json!({
                    "id": info.item_id,
                    "title": info.title,
                    "rp_id": info.rp_id,
                    "user_name": info.user_name,
                    "user_display_name": info.user_display_name,
                    "credential_id": webauthn::encode_bytes(&info.credential_id),
                    "user_handle": webauthn::encode_bytes(&info.user_handle),
                })
            })
            .collect();
        Ok(json!({ "passkeys": passkeys }))
    }

    /// The owner request of an assertion. The passkey must be canonical, for this relying
    /// party, with this credential ID: otherwise `no_match` without a dialog.
    fn platform_assert(&self, rid: &str, args: Value) -> Result<OwnerRequest, Refusal> {
        let args: AssertArgs =
            serde_json::from_value(args).map_err(|_| bad("The sign-in request is not valid."))?;
        self.platform_unlocked()?;
        let credential_id = bytes_in(
            &args.credential_id,
            1,
            crate::vault::passkey::MAX_CREDENTIAL_ID_BYTES,
            "credential ID",
        )?;
        let client_data_hash = hash_in(&args.client_data_hash)?;
        let extensions = PasskeyRequestExtensions {
            prf: args.prf.as_ref().map(prf_in).transpose()?,
            prf_by_credential: Vec::new(),
            large_blob: args.large_blob.as_ref().map(large_blob_in).transpose()?,
        };
        let info = self
            .host
            .session
            .passkey_of(args.id, &args.rp_id, &credential_id)
            .map_err(|err| (err.code, err.message))?
            .ok_or_else(|| {
                (
                    "no_match",
                    format!("Apassy has no such passkey for {}.", args.rp_id),
                )
            })?;
        Ok(OwnerRequest::SignPasskey {
            request: PasskeyRequest {
                origin: None,
                rid: rid.to_owned(),
                rp_id: info.rp_id.clone(),
                client_data_hash,
            },
            accounts: vec![PasskeyAccount {
                item_id: info.item_id,
                item_name: info.title,
                user_name: info.user_name,
                user_display_name: info.user_display_name,
                credential_id: info.credential_id,
                added: info.added,
            }],
            chosen: 0,
            extensions,
        })
    }

    /// The owner request of a registration. A request without ES256 answers
    /// `unsupported` without a dialog.
    fn platform_register(&self, rid: &str, args: Value) -> Result<OwnerRequest, Refusal> {
        let args: RegisterArgs = serde_json::from_value(args)
            .map_err(|_| bad("The passkey registration is not valid."))?;
        self.platform_unlocked()?;
        if args.algorithms.len() > MAX_ALGORITHMS {
            return Err(bad("The request names too many algorithms."));
        }
        if !args.algorithms.is_empty() && !args.algorithms.contains(&ES256) {
            return Err((
                "unsupported",
                "The request asks for a passkey type that Apassy does not make.".to_owned(),
            ));
        }
        // An invalid relying party ID fails here, before any dialog.
        self.host
            .session
            .passkeys_for(&args.rp_id, &[])
            .map_err(|err| (err.code, err.message))?;
        let user_handle = bytes_in(&args.user_handle, 1, 64, "user handle")?;
        let client_data_hash = hash_in(&args.client_data_hash)?;
        let excluded = ids_in(&args.excluded)?;
        let user_name = page_text(&args.user_name);
        if user_name.is_empty() {
            return Err(bad("A new passkey needs the name of the account."));
        }
        let user_display_name = page_text(&args.user_display_name);
        let (target, attach_name) = match (args.attach_id, args.attach_revision) {
            (Some(item_id), Some(revision)) => {
                let details = self
                    .host
                    .session
                    .details(item_id)
                    .map_err(|err| (err.code, err.message))?;
                (
                    PasskeyTarget::Attach { item_id, revision },
                    Some(details.name),
                )
            }
            (None, None) => {
                let title = match page_text(&args.title) {
                    title if title.is_empty() => args.rp_id.clone(),
                    title => title,
                };
                (PasskeyTarget::NewItem { title }, None)
            }
            _ => {
                return Err(bad(
                    "Adding a passkey to a login needs its id and its revision.",
                ));
            }
        };
        Ok(OwnerRequest::CreatePasskey {
            request: PasskeyRequest {
                origin: None,
                rid: rid.to_owned(),
                rp_id: args.rp_id,
                client_data_hash,
            },
            user_handle,
            user_name,
            user_display_name,
            algorithms: args.algorithms,
            excluded,
            target,
            attach_name,
        })
    }

    /// Open the owner check dialog for a request of the sheet, when no other check is
    /// open.
    fn ask_owner_for_platform(
        &mut self,
        request: OwnerRequest,
        ticket: PlatformTicket,
        ctx: &egui::Context,
    ) {
        if self.owner_check_busy(ctx) {
            ticket.fail(
                "busy",
                "Another owner check is open in Apassy. Finish it, then try again.",
            );
            return;
        }
        let eligible = ticket.is_live();
        self.prepare_owner(request, Some(ctx), false);
        if let Some(dialog) = self.owner.check.as_mut() {
            dialog.platform = Some(ticket);
        }
        self.start_local_owner(
            crate::broker::approvals::LocalWindowSource::AutoFill,
            eligible,
            ctx,
        );
        if self.owner.check.is_some() && !self.touch_id_ready() {
            bring_to_front(ctx);
        }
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
        self.host.platform.completion = Some(result);
    }

    /// Answer the request of a passed check with the result of [`Self::complete_passkey`].
    pub(crate) fn answer_platform_ticket(&mut self, ticket: PlatformTicket) {
        if let Some(filled) = self.host.platform.filled.take() {
            return self.answer_system_fill(ticket, filled);
        }
        let result = self.host.platform.completion.take();
        let stored = matches!(
            &result,
            Some(Ok(PasskeyDone::Signed(assertion))) if blob_written(assertion)
        );
        let (delivered, created) = match result {
            Some(Ok(PasskeyDone::Signed(assertion))) => {
                (ticket.ok(&PlatformAssertion::from(&assertion)), false)
            }
            Some(Ok(PasskeyDone::Created(created))) => (
                ticket.ok(&json!({
                    "id": created.item_id,
                    "credential_id": webauthn::encode_bytes(&created.credential_id),
                    "attestation_object": webauthn::encode_bytes(&created.attestation_object),
                })),
                true,
            ),
            Some(Err(err)) => {
                let code = match err.code {
                    "excluded" | "unsupported" => err.code,
                    _ => "refused",
                };
                ticket.fail(code, &err.message);
                return;
            }
            None => {
                ticket.fail("refused", "Apassy did not sign.");
                return;
            }
        };
        match (delivered, created) {
            (true, false) => self.set_ok("You are signed in with a passkey from Apassy."),
            (true, true) => self.set_ok("The new passkey is saved in Apassy."),
            // The write is in the vault before the answer goes: say so.
            (false, false) if stored => self.set_err(
                "macOS stopped waiting. Nothing was signed in. The data that was sent is stored with the passkey.",
            ),
            (false, false) => self.set_err("macOS stopped waiting. Nothing was signed in."),
            (false, true) => self.set_err(
                "The new passkey is saved in Apassy, but macOS stopped waiting for it. Remove it in Apassy, or add the passkey again.",
            ),
        }
    }

    /// Close a dialog of the sheet when its request no longer waits. A late check then
    /// signs nothing.
    pub(crate) fn expire_platform_check(&mut self, ctx: &egui::Context) {
        let Some(live) = self
            .owner
            .check
            .as_ref()
            .and_then(|dialog| dialog.platform.as_ref())
            .map(PlatformTicket::is_live)
        else {
            return;
        };
        if live {
            ctx.request_repaint_after(Duration::from_millis(500));
        } else {
            self.close_owner_check(Some(ctx));
            self.set_note("macOS cancelled the passkey request. Nothing was signed or saved.");
        }
    }

    // ---- Passwords and codes for macOS AutoFill. ----

    /// The logins for the service identifiers of macOS: the ones whose website matches
    /// (with the rule of a browser fill), then the others. Only logins with a password.
    /// No secret value.
    fn platform_fill_list(&self, args: Value) -> Result<Value, Refusal> {
        let args: DomainsArgs = serde_json::from_value(args)
            .map_err(|_| bad("The AutoFill list request is not valid."))?;
        if args.domains.len() > MAX_DOMAINS {
            return Err(bad("The AutoFill list request names too many websites."));
        }
        self.platform_unlocked()?;
        let pages: Vec<Page> = args
            .domains
            .iter()
            .filter_map(|text| service_page(text))
            .collect();
        let logins = self
            .host
            .session
            .system_logins()
            .map_err(|err| (err.code, err.message))?;
        let mut matches = Vec::new();
        let mut others = Vec::new();
        for login in logins.iter().filter(|login| login.has_password) {
            let hit = login
                .websites
                .iter()
                .filter_map(|value| Website::parse(value))
                .any(|site| pages.iter().any(|page| site.matches(page)));
            let entry = json!({
                "id": login.id,
                "title": login.title,
                "username": login.username,
                "website": login.websites.first(),
                "has_totp": login.code_field.is_some(),
                "revision": login.revision,
                "has_passkey": login.has_passkey,
            });
            if hit {
                matches.push(entry);
            } else {
                others.push(entry);
            }
        }
        Ok(json!({ "matches": matches, "others": others }))
    }

    /// The identities for the AutoFill list of macOS: the logins with a password, the
    /// passkeys, and the logins with a one-time password, once per host. No secret value.
    fn platform_identities(&self, args: Value) -> Result<Value, Refusal> {
        let _: NoArgs =
            serde_json::from_value(args).map_err(|_| bad("The identity request is not valid."))?;
        self.platform_unlocked()?;
        let session = &self.host.session;
        let logins = session
            .system_logins()
            .map_err(|err| (err.code, err.message))?;
        let mut identities = Vec::new();
        let mut totp = Vec::new();
        for login in &logins {
            for host in login_hosts(login) {
                if login.has_password {
                    identities.push(json!({
                        "id": login.id,
                        "username": login.username,
                        "host": host,
                    }));
                }
                if login.code_field.is_some() {
                    totp.push(json!({
                        "id": login.id,
                        "title": login.title,
                        "username": login.username,
                        "host": host,
                    }));
                }
            }
        }
        let passkeys: Vec<Value> = session
            .all_passkeys()
            .map_err(|err| (err.code, err.message))?
            .iter()
            .map(|info| {
                json!({
                    "id": info.item_id,
                    "title": info.title,
                    "rp_id": info.rp_id,
                    "user_name": info.user_name,
                    "user_display_name": info.user_display_name,
                    "credential_id": webauthn::encode_bytes(&info.credential_id),
                    "user_handle": webauthn::encode_bytes(&info.user_handle),
                })
            })
            .collect();
        Ok(json!({ "identities": identities, "passkeys": passkeys, "totp": totp }))
    }

    /// The owner request of a password fill. A login without a password never fills.
    fn platform_fill(&self, rid: &str, args: Value) -> Result<OwnerRequest, Refusal> {
        let args: ItemArgs =
            serde_json::from_value(args).map_err(|_| bad("The AutoFill request is not valid."))?;
        self.platform_unlocked()?;
        let login = self.platform_login(args.id)?;
        if !login.has_password {
            return Err((
                "not_found",
                "This login has no password: it signs in with a passkey only.".to_owned(),
            ));
        }
        Ok(OwnerRequest::SystemFillLogin {
            rid: rid.to_owned(),
            item_id: login.id,
            item_name: login.title,
            username: login.username,
        })
    }

    /// The owner request of a code fill: the first one-time password of the login.
    fn platform_code(&self, rid: &str, args: Value) -> Result<OwnerRequest, Refusal> {
        let args: ItemArgs =
            serde_json::from_value(args).map_err(|_| bad("The AutoFill request is not valid."))?;
        self.platform_unlocked()?;
        let login = self.platform_login(args.id)?;
        let Some(field) = login.code_field else {
            return Err((
                "not_found",
                "This login has no one-time password.".to_owned(),
            ));
        };
        Ok(OwnerRequest::SystemFillCode {
            rid: rid.to_owned(),
            item_id: login.id,
            item_name: login.title,
            field,
        })
    }

    fn platform_login(&self, id: u64) -> Result<SystemLogin, Refusal> {
        self.host
            .session
            .system_login(id)
            .map_err(|err| (err.code, err.message))?
            .ok_or_else(|| ("not_found", "This login is not in Apassy.".to_owned()))
    }

    /// Take the password of a passed AutoFill check. It waits for the ticket. The ticket
    /// was live just before.
    pub(crate) fn complete_system_fill(
        &mut self,
        rid: &str,
        item_id: u64,
        title: &str,
        proof: crate::broker::approvals::OwnerProof,
    ) {
        let result = self
            .host
            .session
            .system_fill(rid, item_id, title, proof)
            .map(|mut values| SystemFilled::Login {
                item: item_id,
                username: std::mem::take(&mut values.username),
                password: std::mem::take(&mut values.password),
            });
        if let Err(err) = &result {
            self.set_err(err.message.clone());
        }
        self.host.platform.filled = Some(result);
    }

    /// Make the code of a passed AutoFill check. It waits for the ticket.
    pub(crate) fn complete_system_code(
        &mut self,
        rid: &str,
        item_id: u64,
        field: &str,
        proof: crate::broker::approvals::OwnerProof,
    ) {
        let result = self
            .host
            .session
            .system_code(rid, item_id, field, proof)
            .map(|mut code| SystemFilled::Code {
                item: item_id,
                digits: std::mem::take(&mut code.digits),
                remaining: code.left,
            });
        if let Err(err) = &result {
            self.set_err(err.message.clone());
        }
        self.host.platform.filled = Some(result);
    }

    /// Answer a passed AutoFill check, and record the fill in the history of the login:
    /// the time and "macOS AutoFill", no value.
    fn answer_system_fill(
        &mut self,
        ticket: PlatformTicket,
        filled: Result<SystemFilled, ModelError>,
    ) {
        #[derive(Serialize)]
        struct Login<'a> {
            username: &'a str,
            password: &'a str,
        }
        #[derive(Serialize)]
        struct Code<'a> {
            code: &'a str,
            remaining: u64,
        }
        let (item, delivered, what) = match &filled {
            Ok(SystemFilled::Login {
                item,
                username,
                password,
            }) => (
                *item,
                ticket.ok(&Login {
                    username,
                    password: password.as_str(),
                }),
                "The login",
            ),
            Ok(SystemFilled::Code {
                item,
                digits,
                remaining,
            }) => (
                *item,
                ticket.ok(&Code {
                    code: digits.as_str(),
                    remaining: *remaining,
                }),
                "The one-time code",
            ),
            Err(err) => {
                let code = match err.code {
                    "not_found" | "no_code" => "not_found",
                    _ => "refused",
                };
                ticket.fail(code, &err.message);
                return;
            }
        };
        drop(filled);
        if !delivered {
            self.set_err("macOS stopped waiting. Nothing was filled.");
            return;
        }
        match self.host.session.record_fill(item, SYSTEM_FILL_ORIGIN) {
            Ok(()) => self.set_ok(format!("{what} is filled with macOS AutoFill.")),
            Err(err) => self.set_err(format!(
                "{what} is filled with macOS AutoFill, but the history did not save it: {}",
                err.message
            )),
        }
    }
}

/// The page of a service identifier of macOS: a URL, or a bare domain (then `https`).
fn service_page(text: &str) -> Option<Page> {
    let text = text.trim();
    if text.contains("://") {
        Page::parse(text).ok()
    } else {
        Page::parse(&format!("https://{text}")).ok()
    }
}

/// The hosts of the websites of a login, once each, as `host` or `host:port`.
fn login_hosts(login: &SystemLogin) -> Vec<String> {
    let mut hosts: Vec<String> = Vec::new();
    for value in &login.websites {
        if Website::parse(value).is_none() {
            continue;
        }
        let rest = value
            .trim()
            .split_once("://")
            .map_or(value.trim(), |(_, rest)| rest);
        let Ok(page) = Page::parse(&format!("https://{rest}")) else {
            continue;
        };
        let origin = page.origin();
        let host = origin.trim_start_matches("https://").to_owned();
        if !hosts.contains(&host) {
            hosts.push(host);
        }
    }
    hosts
}
