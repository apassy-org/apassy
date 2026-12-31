//! Owner authorization for sensitive owner actions (goal item A4, ADR 0010).
//!
//! Reveal, a fill, a save, a new login, a one-time code, or a passkey in the browser
//! (ADR 0021), a passkey for the macOS passkey sheet, approval of a run,
//! "Approve and remember", changes to grants and rules, token rotation, and a new Mac for
//! relay sync need a fresh owner check: Touch ID now, the master passphrase now, or,
//! for the approval of a run only, the Face ID signature of a paired iPhone (ADR 0020).
//! ADR 0030 permits narrowly scoped local reuse through the same gate for opted-in
//! browser/AutoFill actions and an explicitly clicked Allow once. Always-fresh actions
//! still call `authorize`. A reused proof also ends at its window deadline/revocation.
//! [`OwnerGate::authorize`] does the fresh check. The gate is also the
//! only way to make an [`OwnerProof`]. Each guarded action takes a proof by value:
//!
//! - a proof names one action and its target, for example one waiting run exactly as
//!   the owner saw it,
//! - a proof is valid for [`PROOF_LIFETIME`] after the check,
//! - a proof is valid only in the vault session of the check. A lock or an unlock
//!   makes it invalid,
//! - a proof has no `Clone`, so each proof allows one action.
//!
//! The passphrase check opens a second, read-only SQLCipher connection and closes it
//! at once ([`Vault::verify_passphrase_at`]). The gate does not keep the passphrase.
//! [`OwnerCheck::Passphrase`] erases its copy on drop.
//!
//! The iPhone check ([`OwnerCheck::Companion`]) verifies an ECDSA P-256 signature of the
//! approval string of the contract (`docs/contracts/companion-v1.md`, section 7) with
//! the approval key of a paired device. The Secure Enclave signs only after Face ID. The
//! gate rebuilds the signed text from the action, so the signature names one run exactly
//! as the Mac showed it. A phone can approve a run only: it can never make a proof for a
//! reveal, a grant, or a pairing.
//!
//! The check of a device through the relay ([`OwnerCheck::Remote`], contract
//! relay-questions-v1 section 12.4) verifies the signature of an answer string with a key
//! of the `trusted_device` table of the vault: the Face ID answer key of an iPhone, or the
//! relay key of a Mac, which signs after a local Touch ID for
//! [`OwnerAction::AnswerRemoteQuestion`]. It rebuilds the signed text from the action and
//! the question digest v2 of the run, so a signature names one question exactly as the
//! device showed it. A remote device can approve a run, remember a project answer, allow
//! production, or correct an environment to development for an item of the waiting
//! question: never reveal, grant, pair, connect an agent, or change a setting.
//!
//! The check of an action of the feed through the relay ([`OwnerCheck::RemoteAction`],
//! contract relay-feed-v1 section 9.5) verifies the Face ID answer key of a live iPhone
//! of the vault over the action string, which the gate rebuilds with the item UUID of
//! the action and with the names that the vault has for the agent, the item, and this
//! Mac (v2; a v1 action signs ids only and makes no proof). It makes a proof for the
//! removal of a "Not for this agent" or "Always ask for this agent" exception only.
//!
//! A notification, an inbox acknowledgment, or an agent request cannot make a proof
//! (goal item N4).
//!
//! [`OwnerGate::authorize_cancellable`] is the same check with an [`AuthCancel`]
//! handle. When the request of the check goes away, a cancel kills the Touch ID helper
//! at once, and the gate gives no proof, also for an answer that came just before.

use std::fmt;
use std::path::PathBuf;
use std::sync::{Arc, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use unicode_segmentation::UnicodeSegmentation as _;
use zeroize::Zeroizing;

use super::{EvaluationOffer, FirstUseDeclaration, FirstUseOffer, PendingRun};
use crate::broker::SharedVault;
use crate::broker::action_kind::ActionKind;
use crate::broker::project::Project;
use crate::companion::crypto::{ApproveAction, approve_string, verify_ecdsa};
use crate::companion::digest::{question_digest_v2_hex, run_digest_hex};
use crate::companion::wire::valid_device_id;
use crate::native::{
    AuthCancel, HelperErrorCode, MAX_AGENT_NAME_CHARS, MAX_REASON_CHARS, NativeError,
};
use crate::questions::envelope::{Choice, RemoteEnvironment, answer_string};
use crate::vault::answers::AnswerDuration;
use crate::vault::bouncer_scopes::EvaluationConfirmation;
use crate::vault::exceptions::ExceptionKind;
use crate::vault::usage::InteractionKind;
use crate::vault::{Declaration, Vault, VaultErrorKind};
use crate::vault::{TrustedDevice, TrustedDeviceKind};

/// How long a proof stays valid after the owner check.
pub const PROOF_LIFETIME: Duration = Duration::from_secs(60);

/// A phone approval may have a time this many seconds ahead of the Mac clock.
const COMPANION_FUTURE_SLACK: u64 = 60;
/// An answer through the relay may have a time this many seconds ahead of the Mac clock
/// (relay-questions-v1 section 12.4), as a phone approval.
const REMOTE_FUTURE_SLACK: u64 = COMPANION_FUTURE_SLACK;

/// An owner action that needs a fresh owner check. The target is part of the action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnerAction {
    /// One immutable SMTP task, confirmed afresh on this computer. This only lets
    /// the bouncer evaluate its individual sends; it is not a send approval.
    ActivateMailTask {
        scope_id: String,
        scope_digest: String,
    },
    BrowserDebugging {
        identity: crate::browser::trust::InstanceIdentity,
        scope: Option<crate::browser::bypass::BypassScope>,
        binding: Option<crate::browser::bypass::RequestBinding>,
    },
    RemoveOlderIphone {
        device: TrustedDevice,
        team: String,
    },
    /// Local consent for one exact access request.
    AllowAccessOnce {
        request_id: u64,
        digest: String,
    },
    GrantScopedAccess {
        request_id: u64,
        digest: String,
        choice: crate::questions::access_request::Choice,
    },
    AnswerRemoteAccess {
        qid: String,
        digest: String,
        asker: String,
        choice: crate::questions::access_request::Choice,
    },
    GrantAccessRequest {
        request_id: u64,
        agent_id: u64,
        item_id: u64,
        place: crate::vault::GrantPlace,
        mode: crate::vault::ExecMode,
    },
    BackupVault {
        path: PathBuf,
    },
    ExportDecisions,
    RegisterAgent {
        name: String,
    },
    /// Connect a new setup agent with catalog visibility and issue its token.
    RegisterSetupAgent {
        name: String,
    },
    /// Change the protected, device-local owner-check frequency.
    ChangeOwnerFrequency {
        old: super::OwnerFrequency,
        new: super::OwnerFrequency,
    },
    /// Show the secret values of one item.
    Reveal {
        item_id: u64,
    },
    /// CLI code under the owner's global verification window.
    /// Bound to the exact item, OTP field and show/copy action.
    CliCode {
        item_id: u64,
        field: String,
        copy: bool,
    },
    /// UI code reveal uses the global owner check.
    ShowCode {
        item_id: u64,
        field: String,
    },
    /// Copy the current code of one one-time password of one item. The app computes the
    /// code itself. The seed never leaves the session.
    CopyCode {
        item_id: u64,
        field: String,
    },
    /// Copy one ordinary secret field after a fresh local owner check. The proof names
    /// its exact revision; it never contains the value or authorizes an agent read.
    CopyField {
        item_id: u64,
        field: String,
        revision: u64,
    },
    /// Give the username and the password of one login to the browser, for one site
    /// (ADR 0021). `login` is the title of the login as the owner saw it, and `origin` is
    /// the origin of the page, for example `https://github.com`.
    FillLogin {
        item_id: u64,
        login: String,
        origin: String,
    },
    /// Replace a password for an exact site/account/revision. No secret is in the proof.
    UpdateLogin {
        item_id: u64,
        login: String,
        username: String,
        origin: String,
        revision: u64,
    },
    /// Add a login that the owner typed on a page (ADR 0021). The password is not in the
    /// action: it waits in the app while the dialog is open.
    SaveLogin {
        title: String,
        username: String,
        origin: String,
    },
    /// Add a login with a new password that the app makes, and give it to the browser
    /// (ADR 0021).
    CreateLogin {
        title: String,
        username: String,
        origin: String,
        length: u32,
        symbols: bool,
    },
    /// Give the current code of one one-time password of one login to the browser, for
    /// one site. `field` is the field of the seed. The seed never leaves the app.
    FillCode {
        item_id: u64,
        field: String,
        origin: String,
    },
    /// Sign one WebAuthn assertion with the passkey of one login, for one request exactly
    /// as the owner saw it. `origin` is the origin in the client data that the app checked
    /// and hashed for a request of the extension. `None` is a request of the macOS
    /// passkey sheet: macOS checked the relying party, and there is no web origin. So a
    /// check for the browser never signs a request of macOS, and the other way around.
    /// `rid` is the ID of the request. `extensions` are the WebAuthn extensions of the
    /// request for this credential (PRF inputs, a largeBlob read or write), so a proof
    /// never writes a blob or makes PRF outputs that the request did not have.
    SignPasskey {
        origin: Option<String>,
        rid: String,
        rp_id: String,
        item_id: u64,
        credential_id: Vec<u8>,
        client_data_hash: [u8; 32],
        extensions: crate::vault::PasskeyAssertionExtensions,
    },
    /// Give the username and the password of one login to macOS AutoFill, for one request
    /// of the macOS AutoFill sheet (`rid`). `login` is the title as the owner saw it. A
    /// proof for the browser never fills the sheet, and the other way around.
    FillSystemLogin {
        rid: String,
        item_id: u64,
        login: String,
    },
    /// Give the current code of one one-time password of one login to macOS AutoFill, for
    /// one request of the sheet. `field` is the field of the seed. The seed never leaves.
    FillSystemCode {
        rid: String,
        item_id: u64,
        field: String,
    },
    /// Remove the passkey of one login at one revision. A login without a password is
    /// deleted with it: the dialog says so.
    RemovePasskey {
        item_id: u64,
        revision: u64,
    },
    /// Delete one credential for good at one revision, as "Show" asks first (FLOW-19). An
    /// archive needs no check: it only takes authority away.
    DeleteItem {
        item_id: u64,
        revision: u64,
    },
    /// Move one credential, with every secret, to another unlocked vault (design R9).
    /// `digest` is [`crate::vault::transfer::TransferPlan::digest`] of the preview that the
    /// owner saw: it covers both vaults, the content, the folder, the access, and the
    /// notices, and is valid for that plan only. The names are those of the preview and the
    /// vault list. The global owner window never covers it, and no phone can make it.
    TransferItem {
        digest: String,
        title: String,
        source: String,
        destination: String,
        /// The copy is in `destination` already: this only deletes the source.
        finishes_earlier: bool,
    },
    /// Make one passkey, for one registration request exactly as the owner saw it: the
    /// account, the algorithms, the excluded credentials, and where it goes. `origin` and
    /// `rid` as in [`OwnerAction::SignPasskey`].
    CreatePasskey {
        origin: Option<String>,
        rid: String,
        rp_id: String,
        client_data_hash: [u8; 32],
        user_handle: Vec<u8>,
        user_name: String,
        user_display_name: String,
        algorithms: Vec<i64>,
        excluded: Vec<Vec<u8>>,
        target: crate::vault::PasskeyTarget,
    },
    /// Approve one waiting run, exactly as the owner saw it.
    ApproveRun(PendingRun),
    /// Remote classification binds the entire run and chosen environment to the proof.
    ClassifyRemoteRun {
        run: PendingRun,
        environment: crate::vault::Environment,
    },
    /// Development clicked locally for this exact pending question and item.
    QuestionDevelopment {
        run_id: u64,
        item_id: u64,
    },
    /// Approve one waiting run and remember a narrow pattern for later runs (ADR 0010).
    ApproveAndRemember(PendingRun),
    /// Approve one waiting capture and keep its program by its content for the agent in
    /// the project ("Allow This Program", owner decision D2). The question must offer
    /// it. Local owner check only.
    ApproveProgram(PendingRun),
    /// Approve this run once and authorize future model evaluation in this exact
    /// scope. Future requests still require their own evaluation. Local owner check only.
    ApproveAndEvaluate {
        run: PendingRun,
        offer: EvaluationOffer,
        confirmations: Vec<EvaluationConfirmation>,
    },
    /// Approve one waiting run with a first use and give the agent process access to its
    /// new items in the folder of the offer (ADR 0024). The proof names the run, the
    /// offer, and each declaration exactly as the owner saw them. A phone cannot make it.
    ApproveAndGrant {
        run: PendingRun,
        offer: FirstUseOffer,
        declarations: Vec<FirstUseDeclaration>,
    },
    /// Approve one waiting question and remember "Allow ACTION in PROJECT" for its items
    /// (ADR 0025 §3). The answer covers every agent in the project. `project` and
    /// `action` must be those of the question. A phone cannot make it.
    ApproveInProject {
        run: PendingRun,
        project: Project,
        action: ActionKind,
        duration: AnswerDuration,
    },
    /// Approve one waiting question with a production item and allow production for
    /// the project and the kind of action (ADR 0025 §3b). This is the only way to make a
    /// production allowance. A phone cannot make it.
    AllowProduction {
        run: PendingRun,
        project: Project,
        action: ActionKind,
        duration: AnswerDuration,
    },
    /// Save the project answer that a past question offered (ADR 0046). The answer
    /// covers every agent in the project. A phone cannot make it, and the owner window
    /// never covers it.
    RememberAnswer {
        decision_id: u64,
        item_id: u64,
        project_key: String,
        project_label: String,
        action: ActionKind,
        codes: bool,
    },
    /// Remove an exception of an agent (ADR 0025 §3f). It gives authority back.
    RemoveAgentException {
        agent_id: u64,
        item_id: u64,
        kind: ExceptionKind,
    },
    /// Remove a remembered answer (ADR 0025 §3b). Removing is stricter and needs no
    /// check; the variant exists for a caller that confirms it anyway.
    RemoveOwnerAnswer {
        answer_id: u64,
    },
    /// Give an agent access to an item or change that access: a connector operation
    /// or process access.
    ChangeGrant {
        agent_id: u64,
        item_id: u64,
    },
    /// Give an agent process access to several items in one change (ADR 0012).
    ChangeGrants {
        agent_id: u64,
        item_ids: Vec<u64>,
    },
    /// Let an agent see all items without values (ADR 0012). Turning it off takes
    /// authority away and needs no check.
    ShowAllCredentials {
        agent_id: u64,
    },
    /// Change the hard rule of a process grant (ADR 0007).
    ChangeRule {
        agent_id: u64,
        item_id: u64,
    },
    /// Change the agent settings of an item: the declaration, the environment
    /// variable, the connector, or the review after a restore.
    ChangeItemRules {
        item_id: u64,
    },
    /// Give an agent a new token.
    RotateToken {
        agent_id: u64,
    },
    /// Connect a host in the agent guide (ADR 0024): give the agent a new token and, with
    /// `show_all`, let it see all credentials without values. One check for both.
    ConnectAgent {
        agent_id: u64,
        show_all: bool,
    },
    /// Change the token lifetime of all agents.
    ChangeTokenLifetime,
    /// Apply a calibrated `task_match` level of the bouncer, in hundredths (ADR 0009
    /// step 3). A return to the default level is stricter and needs no check.
    ChangeCalibration {
        level: u32,
    },
    /// Make a candidate model from shadow mode the active model of the bouncer (ADR 0010,
    /// goal item B9). The proof names the candidate and its version.
    PromoteModel {
        candidate_id: u64,
        version: String,
    },
    /// Return the bouncer to the model before one promotion (goal item B9). The proof
    /// names the promotion.
    RollbackModel {
        activation_id: u64,
    },
    /// Change who hosts the bouncer brain (ADR 0035 section 1): this Mac, the owner's
    /// server, or Apassy Connect. The proof names the kind, the `https://` address as the
    /// vault stores it (empty for this Mac) and the consent screen that the owner
    /// accepted (0 for this Mac). A return to this Mac needs the check too. The global
    /// owner window never covers it ([`OwnerAction::needs_fresh_local_check`]), and no
    /// phone or other Mac can make it.
    ChangeBouncerHosting {
        kind: crate::vault::BouncerHostKind,
        url: String,
        consent_version: u32,
    },
    /// Change who trains the bouncer brain (ADR 0035 section 1), with the same rules as
    /// [`OwnerAction::ChangeBouncerHosting`].
    ChangeBouncerTraining {
        kind: crate::vault::BouncerHostKind,
        url: String,
        consent_version: u32,
    },
    /// Turn short-lived credentials ("way C", ADR 0037 stage 6 D11) on or off for one
    /// source item (contract private-sharing-v1 rule 3). The proof names the item, the
    /// kind of its `short_lived` row, and the new state, exactly as the sheet showed
    /// them. Off delivers the item as a static key; nothing else turns way C off.
    ChangeDelivery {
        item: u64,
        kind: crate::vault::ShortLivedKind,
        on: bool,
    },
    /// Change the kind or the settings of the `short_lived` row of one source item
    /// (contract private-sharing-v1 section 3.2): the role, the policy, the permissions,
    /// the repositories, the scopes, the account to act as, and the API, token, and
    /// revoke URLs, that is what a lease can do and where the long-lived secret goes. The
    /// proof names the item, the new kind, and the SHA-256 (hex) of the canonical
    /// settings text (`ShortLivedSettings::digest`), exactly as the sheet showed them.
    /// The global owner window never covers it: a changed URL sends the long-lived
    /// secret to another host.
    ChangeShortLivedSettings {
        item: u64,
        kind: crate::vault::ShortLivedKind,
        settings_sha256: String,
    },
    /// Open a command-line session (ADR 0017). The session can read and change the vault
    /// like the views, but every action in this list still needs its own check. A session
    /// is a bearer token for up to 12 hours, so it always needs a fresh check on this
    /// computer: the global owner window never covers it
    /// ([`OwnerAction::needs_fresh_local_check`]).
    OpenCliSession,
    /// Bind the environment variables of several items with one check (ADR 0017, D1).
    /// The proof names each item and its variable, in the order of the dialog.
    BindVariables {
        variables: Vec<(u64, String)>,
    },
    /// Bind one secret field of one item to one environment variable (ADR 0006, 0011).
    /// The proof names the field, the variable, how a process gets the value, and
    /// whether the field holds the setup key of a one-time password, exactly as the
    /// dialog showed them. A proof for the agent settings of the item cannot bind.
    BindVariable {
        item_id: u64,
        field: String,
        env_name: String,
        delivery: crate::vault::EnvDelivery,
        setup_key: bool,
    },
    /// Pair an iPhone (ADR 0020). The proof names the device exactly as the owner
    /// confirmed it: its ID, its name, and both public keys (X9.63, 65 bytes each).
    PairCompanion {
        device_id: String,
        device_name: String,
        request_key: Vec<u8>,
        approval_key: Vec<u8>,
    },
    /// Add a device (a Mac or an iPhone) to the relay sync of the open vault (ADR 0022,
    /// contract relay-sync-v1 section 7.1). The proof names the link exactly as the owner
    /// confirmed it: its number on the relay, the name of the device, and its public key
    /// (X9.63, 65 bytes).
    ConfirmSyncDevice {
        link_id: u64,
        device_name: String,
        public_key: Vec<u8>,
    },
    /// Answer a question of another Mac through the relay (relay-questions-v1 section
    /// 5.3): the Touch ID on this Mac before it signs an approving answer with its relay
    /// key. `answer` is the action of the matching local answer for the run as the card
    /// showed it, `asker` the name of the asking Mac, and `qid` the question.
    AnswerRemoteQuestion {
        qid: String,
        asker: String,
        answer: Box<OwnerAction>,
    },
    /// Send the values of a credential request of another Mac through the relay (ADR
    /// 0049): the owner check on this Mac before it signs the answer with its relay key.
    /// `qid` and `digest` name the card exactly as the owner saw it, `asker` the asking
    /// Mac, and `name` the requested credential. No value is in the action.
    SaveRemoteCredential {
        qid: String,
        digest: String,
        asker: String,
        name: String,
    },
    /// Turn "Send questions through the relay" on for the open vault on this Mac
    /// (relay-questions-v1 section 12): a relay membership, the question key, and this
    /// Mac as a trusted device. It opens a new channel that can approve runs. The proof
    /// names the relay and the team: the relay sync team of the vault, or `None` for a
    /// new notifications-only team. Turning it off is stricter and needs no check.
    EnableRelayQuestions {
        relay_url: String,
        team_id: Option<String>,
    },
    /// Add a device to the Apassy Connect account of this Mac (connect-account-v1
    /// section 7.1, plan s7 M1). The proof names the join exactly as the owner confirmed
    /// it: the account, the join at Connect, the name and the public key of the device
    /// (X9.63, 65 bytes), and the six safety words that both devices show. Only a fresh
    /// check on this Mac makes it ([`OwnerAction::needs_fresh_local_check`]); no phone or
    /// other Mac can.
    ConfirmConnectDevice {
        account_id: String,
        join_id: u64,
        device_name: String,
        public_key: Vec<u8>,
        words: String,
    },
    /// Make a public link (connect-share-v1, ADR 0047 section 4): a sealed snapshot at
    /// Apassy Connect that anyone with the link, or only the listed e-mail addresses,
    /// can open until `expires_at`. The proof names the account, the link id of the
    /// sealed body, the name of the secret or folder, every secret of the snapshot, the
    /// expiry, "show once", and the addresses (empty: anyone with the link). Only a fresh
    /// check on this computer makes it ([`OwnerAction::needs_fresh_local_check`]). A
    /// revoke needs no check.
    CreatePublicLink {
        account_id: String,
        link_id: String,
        name: String,
        secrets: Vec<String>,
        expires_at: u64,
        one_time: bool,
        addresses: Vec<String>,
    },
    /// Revoke a device of the Apassy Connect account (section 7.4), also this Mac
    /// itself ("Forget this device"). The proof names the account, the device, the name
    /// that the signed device list holds for its key, and the short fingerprint of that
    /// key (`crate::connect::key_fingerprint`): the key that the signed removal names.
    RevokeConnectDevice {
        account_id: String,
        device_id: String,
        device_name: String,
        fingerprint: String,
    },
    /// Delete the Apassy Connect account (section 6): its vault stores, devices, and
    /// subscription end.
    DeleteConnectAccount {
        account_id: String,
    },
    /// Make a new recovery code for the Apassy Connect account (connect-account-v1 section
    /// 9.1): the recovery key at Connect is replaced, and the old code stops working.
    NewRecoveryCode {
        account_id: String,
    },
    /// Recover the Apassy Connect account `account_id` with its recovery code
    /// (connect-account-v1 section 9): this device becomes its first device, every vault
    /// store of the account is deleted at Connect, and a new recovery code replaces the old
    /// one.
    RecoverConnectAccount {
        account_id: String,
    },
    /// Forget an account file of an earlier version of Apassy on this Mac, or one whose key is
    /// in a vault that the owner no longer has, with the account key: the device joins its
    /// account again after it. Connect is not asked.
    ForgetOldConnectAccount,
    /// Delete a vault store of the Apassy Connect account (connect-account-v1 section 8):
    /// the relay copy of one vault and its snapshots go at Connect. The proof names the
    /// store by its relay team.
    DeleteVaultStore {
        team_id: String,
    },
    /// End the wait of a vault store of the Apassy Connect account on the head `head`
    /// (version `version`) that a device that left the account pushed last
    /// (connect-account-v1 section 7.5): take exactly that copy once (`replace` false), or
    /// replace it with this device's vault (`replace` true). The proof names the store, the
    /// head, and the choice.
    TakeDepartedCopy {
        team_id: String,
        version: u64,
        head: String,
        replace: bool,
    },
    /// "Use the relay copy…" of a vault store of the Apassy Connect account that this device
    /// refuses (an older copy, or a history without its last change; connect-account-v1
    /// section 7.5): take exactly the current head `head` (version `version`), forget what
    /// this device had merged, and merge that copy. The proof names the store and the head.
    UseRelayCopy {
        team_id: String,
        version: u64,
        head: String,
    },
    /// Add a device of the Apassy Connect account, or of its group, to a vault store
    /// (section 8): the device can then read and write the relay copy of that vault. The
    /// proof names the store, the device, and the account of the device.
    AddStoreDevice {
        team_id: String,
        device_id: String,
        account_id: String,
    },
    /// Change the Family or Team group of the Apassy Connect account (connect-billing-v1
    /// section 6): confirm or remove a member, or change the seats.
    ChangeConnectGroup {
        account_id: String,
        group_id: String,
        change: ConnectGroupChange,
    },
    /// Share the vault store `team_id` ("`vault_name`", its name on this device) with
    /// another account of the family or team (connect-account-v1 section 16): this device
    /// signs `peer` for that account's root (when the people compared the six `words`;
    /// empty for an account whose root this account pinned already) and `share` of the
    /// store. The proof names the account, the person by the name that its verified list
    /// signed (`peer_name`, with its name at Connect `peer_hint` beside it), the short
    /// fingerprint of the root that the `peer` pins, the store, and the words.
    ShareConnectVault {
        account_id: String,
        peer_account: String,
        peer_name: String,
        peer_hint: String,
        fingerprint: String,
        team_id: String,
        vault_name: String,
        words: String,
        /// The entries that the step signs, in their order: `peer` (unless the pair is
        /// pinned), `store` (unless the list holds it), `share` (unless it is active).
        entries: Vec<ShareEntry>,
    },
    /// "The Words Match" on the device of the account that a share code was sent to: this
    /// device signs `peer` for the root of the inviting account (section 16.2).
    AcceptConnectShare {
        account_id: String,
        peer_account: String,
        peer_name: String,
        peer_hint: String,
        fingerprint: String,
        words: String,
        /// The entries that the step signs: the `peer`, or none for a root pinned already.
        entries: Vec<ShareEntry>,
    },
    /// A new pin of an account that was reset (section 16.7), after new words: this device
    /// signs the ends of the old root first (`unshare` and `leave` of the stores `ends`
    /// names, then `unpeer`), then `peer` for the new root, and `share` of the store
    /// `team_id` when one is named. The proof names both root fingerprints and what ends.
    RepinConnectPeer {
        account_id: String,
        peer_account: String,
        peer_name: String,
        peer_hint: String,
        old_fingerprint: String,
        fingerprint: String,
        words: String,
        ends: Vec<String>,
        team_id: Option<String>,
        vault_name: Option<String>,
        /// The entries that the step signs, in their order (the ends, `unpeer`, `peer`,
        /// and `store` and `share` of the store when one is named).
        entries: Vec<ShareEntry>,
    },
    /// "Join" of a store that another account shares with this one: this device signs
    /// `join` of the store (section 16.2 step 5). `vault_name` is the name of a vault of
    /// this computer that syncs the store (empty when there is none: the prompt says "a
    /// vault shared by" the person), `vault_hint` the name that Connect gives the store (a
    /// hint only: the other account chose it).
    JoinConnectShare {
        account_id: String,
        peer_account: String,
        peer_name: String,
        peer_hint: String,
        fingerprint: String,
        team_id: String,
        vault_name: String,
        /// The entry that the step signs: the `join`.
        entries: Vec<ShareEntry>,
        vault_hint: String,
    },
    /// End a vault shared between accounts: the owner's `unshare` ("Stop Sharing…",
    /// `leave` false) or a member's `leave` ("Leave…").
    EndConnectShare {
        account_id: String,
        peer_account: String,
        peer_name: String,
        peer_hint: String,
        fingerprint: String,
        team_id: String,
        vault_name: String,
        leave: bool,
        /// The entry that the step signs: the `unshare` or the `leave`.
        entries: Vec<ShareEntry>,
    },
    /// The `store` entry of a vault store that this account made before the entry existed,
    /// whose device list holds shares of it already (connect-account-v1 section 16): those
    /// shares, with `people` (their verified names), count again. The proof names the store
    /// and the entry.
    ClaimConnectStore {
        account_id: String,
        team_id: String,
        vault_name: String,
        people: Vec<String>,
        /// The entry that the step signs: the `store`.
        entries: Vec<ShareEntry>,
    },
    /// "Take This Copy Without Its Earlier History…" at the first download of a vault store
    /// of the Apassy Connect account (connect-account-v1 section 16.6): the head `head`
    /// (version `version`), signed by a device that a verified list holds, while an earlier
    /// entry of its history is by a key that no list verifies. The proof names the store and
    /// the head.
    TakeCopyWithoutHistory {
        team_id: String,
        version: u64,
        head: String,
    },
    /// Turn the tailnet route of this Mac's node on or off (plan S2–S3, unit N7): the
    /// iPhone and the other Macs reach the approvals of this Mac directly, or no longer.
    SetTailnetRoute {
        on: bool,
    },
    /// Add an iPhone through this Mac's own node: the tailnet route goes on, the node
    /// serves the paired devices (over Tailscale, and through Apassy Connect when this Mac
    /// has an account), and the questions of the vault go through its team. The proof names
    /// the questions team that the vault has now, or `None`. It covers
    /// [`Self::SetTailnetRoute`] and [`Self::EnableRelayQuestions`] for the node, with the
    /// same policy. The iPhone itself still needs [`Self::ConfirmSyncDevice`].
    PairWithThisMac {
        team_id: Option<String>,
    },
    /// Allow the requests of a device of the Apassy Connect account that asked for them
    /// (connect-requests-v1 section 5). The proof names exactly the keys that the owner
    /// allows: the relay key, the answer key, and the account key that sent the ask; the name
    /// only shows. It covers [`Self::PairWithThisMac`] for the team `team_id`.
    AllowRequests {
        team_id: Option<String>,
        device_name: String,
        kind: crate::vault::TrustedDeviceKind,
        sign_key: Vec<u8>,
        answer_key: Option<Vec<u8>>,
        account_key: Vec<u8>,
    },
    /// Allow the requests of one Apple Watch that asked through its iPhone, by the signed grant of
    /// that iPhone (connect-requests-v1 section 8.1): the owner's fresh Face ID there. Only
    /// [`OwnerGate::authorize_watch_grant`] makes a proof for it; no Touch ID, passphrase, window,
    /// answer, or feed action does. The proof names the exact keys of the watch, the iPhone, the
    /// attempt, and the signed text.
    AllowWatchByGrant {
        team_id: String,
        iphone_uuid: String,
        attempt: String,
        digest: String,
        device_name: String,
        sign_key: Vec<u8>,
        answer_key: Vec<u8>,
        account_key: Vec<u8>,
    },
    /// Ask another Mac for the requests of the open vault through the Apassy Connect account
    /// (connect-requests-v1 section 7). The proof names the Connect origin, the account whose
    /// key signs the ask, and the questions team that the vault names now. The ask gives no
    /// right: the owner allows this Mac on the other one ([`Self::AllowRequests`]). It has the
    /// policy of [`Self::EnableRelayQuestions`], and a proof of one never passes for the other.
    AskRequests {
        origin: String,
        account_id: String,
        team_id: Option<String>,
    },
    /// Turn the requests of a trusted device on again. Off needs no check: it is stricter.
    TurnOnRequests {
        device_uuid: String,
        device_name: String,
    },
    /// Move the questions of the vault from the team `hosted_team` of a relay to this Mac's
    /// node, with every paired device and the key that it has now (UUID and relay key).
    MoveRequests {
        hosted_team: String,
        devices: Vec<(String, Vec<u8>)>,
    },
    /// Revoke devices in Settings > Devices (plan S2–S3, unit N7): devices of the team
    /// `team_id` (on this Mac's node or another relay) by their relay numbers, or this Mac
    /// leaves the team of a Linux node. The proof names the team, the devices, and the
    /// name that the sheet showed.
    RevokeNodeDevice {
        team_id: String,
        device_ids: Vec<u64>,
        device_name: String,
    },
    /// Connect a remote agent to this Mac: allow the connect request `id` of the MCP
    /// authorization flow (plan "Bouncer section" decision 4). The proof names the
    /// request, the client name, and the match code exactly as Decisions showed them. A
    /// denial is stricter and needs no check.
    AllowConnect {
        id: String,
        client_name: String,
        code: String,
        /// Where the code goes back, as the dialog showed it (review 0.5.16).
        redirect_host: String,
    },
    /// Make a remote agent with a bearer token for the command line (`apassy agents
    /// add-remote`). The proof names the name and the token lifetime in days.
    AddRemoteAgent {
        name: String,
        days: u32,
    },
    /// Turn remote access on: Tailscale Funnel routes the internet to the node of this
    /// Mac. Off is stricter and needs no check.
    TurnOnRemoteAccess,
    /// Use an existing credential to answer a local request. The proof binds the
    /// request as shown and the item that the owner selected.
    LinkCredentialRequest {
        request_id: u64,
        item_id: u64,
        digest: String,
        agent: String,
        item_name: String,
    },
}

/// One entry of the signed device list that an owner check of a shared vault covers
/// (connect-account-v1 section 16): its op, the other account (none for a `store`), and
/// the store (none for a `peer` or an `unpeer`). The step signs exactly the entries of its
/// check, in their order, or nothing more.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareEntry {
    pub op: String,
    pub account: Option<String>,
    pub team: Option<String>,
}

impl ShareEntry {
    /// The entry `op` for `account` and `team`.
    pub fn new(op: &str, account: Option<&str>, team: Option<&str>) -> Self {
        Self {
            op: op.to_owned(),
            account: account.map(str::to_owned),
            team: team.map(str::to_owned),
        }
    }
}

/// A change of a Connect group that needs the owner check (connect-billing-v1 section 6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectGroupChange {
    /// Make a pending member active: it gets the plan and can be in shared vaults.
    ConfirmMember { account_id: String, name: String },
    /// Remove a member: it leaves the shared vault stores of the group.
    RemoveMember { account_id: String, name: String },
    /// Change the people or seats of the subscription.
    SetSeats { quantity: u64 },
}

/// The words of a short-lived kind in an owner check: what each run gets.
fn delivery_words(kind: crate::vault::ShortLivedKind) -> &'static str {
    use crate::vault::ShortLivedKind as Kind;
    match kind {
        Kind::AwsSts => "AWS credentials that expire in 15 minutes",
        Kind::GithubApp => "a GitHub token for each run",
        Kind::GoogleServiceAccount => "Google access tokens that expire in 15 minutes",
        Kind::OauthRefresh => "an OAuth access token for each run",
        Kind::CloudflareToken | Kind::PlanetscalePassword | Kind::NeonRole => {
            "a credential made for each run"
        }
    }
}

/// Where the bouncer brain runs or trains, for the owner texts. No address: the dialog
/// shows it.
fn host_words(kind: crate::vault::BouncerHostKind, url: &str) -> String {
    match kind {
        crate::vault::BouncerHostKind::ThisMac => {
            concat!("on this ", crate::computer!()).to_owned()
        }
        crate::vault::BouncerHostKind::OwnServer => format!("on your server {}", host_name(url)),
        crate::vault::BouncerHostKind::Connect => format!("at Apassy Connect {}", host_name(url)),
    }
}

/// The host name (and port) of an `https://` address for the Touch ID reason: printable
/// characters only. A long name keeps its end, where the domain that owns it is, so a
/// name such as `brain.example.com.evil.net` cannot hide `evil.net`.
fn host_name(url: &str) -> String {
    const MAX_HOST_CHARS: usize = 60;
    let rest = url.strip_prefix("https://").unwrap_or(url);
    let host: Vec<char> = rest
        .split('/')
        .next()
        .unwrap_or_default()
        .chars()
        .filter(|c| c.is_ascii_graphic() && *c != '"')
        .collect();
    if host.is_empty() {
        "unknown".to_owned()
    } else if host.len() > MAX_HOST_CHARS {
        let tail: String = host[host.len() - (MAX_HOST_CHARS - 1)..].iter().collect();
        format!("…{tail}")
    } else {
        host.into_iter().collect()
    }
}

/// The words for the Touch ID prompt after the relying party of a passkey. `None` is
/// the macOS passkey sheet.
/// What an assertion gives beyond its signature, from its WebAuthn extensions, for the
/// owner texts. It has no value of the request: only the length of a blob to write. An
/// empty write stores nothing, so it is not named.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct PasskeyExtras {
    /// PRF inputs: the page gets PRF outputs, a key made from the passkey.
    pub(crate) prf: bool,
    /// A largeBlob read: the page gets the data stored with the passkey.
    pub(crate) read: bool,
    /// A largeBlob write of this many bytes, stored in the vault.
    pub(crate) write: Option<usize>,
}

impl PasskeyExtras {
    pub(crate) fn of(extensions: &crate::vault::PasskeyAssertionExtensions) -> Self {
        use crate::vault::LargeBlobOp;
        Self {
            prf: extensions.prf.is_some(),
            read: matches!(extensions.large_blob, Some(LargeBlobOp::Read)),
            write: match &extensions.large_blob {
                Some(LargeBlobOp::Write(blob)) if !blob.is_empty() => Some(blob.len()),
                _ => None,
            },
        }
    }

    /// What the page gets: "a key made from the passkey", "the data stored with the
    /// passkey", or both. `None` for neither.
    fn gets(&self) -> Option<&'static str> {
        match (self.prf, self.read) {
            (true, true) => {
                Some("a key made from the passkey and the data stored with the passkey")
            }
            (true, false) => Some("a key made from the passkey"),
            (false, true) => Some("the data stored with the passkey"),
            (false, false) => None,
        }
    }

    fn bytes(n: usize) -> String {
        if n == 1 {
            "1 byte".to_owned()
        } else {
            format!("{n} bytes")
        }
    }

    /// The sentences of the owner dialog, each with a leading space. Empty without
    /// extensions.
    #[cfg(feature = "host")]
    pub(crate) fn sentences(&self) -> String {
        let mut text = String::new();
        if let Some(gets) = self.gets() {
            text.push_str(&format!(" The page also gets {gets}."));
        }
        if let Some(n) = self.write {
            text.push_str(&format!(
                " The page also stores {} with the passkey in Apassy.",
                Self::bytes(n)
            ));
        }
        text
    }

    /// The end of the Touch ID reason, with a leading comma. Empty without extensions.
    fn reason(&self) -> String {
        let mut text = String::new();
        if let Some(gets) = self.gets() {
            text.push_str(&format!(", and give the page {gets}"));
        }
        if let Some(n) = self.write {
            text.push_str(&format!(", and store {} with the passkey", Self::bytes(n)));
        }
        text
    }
}

fn passkey_caller(origin: Option<&String>) -> &'static str {
    match origin {
        Some(_) => " in your browser",
        None => " for a macOS request",
    }
}

impl OwnerAction {
    /// Trusted heading: never interpolate website, agent, item, or request text.
    pub fn touch_id_title(&self) -> &'static str {
        match self {
            Self::ActivateMailTask { .. } => "Let Bouncer decide for this mail task",
            Self::FillLogin { .. } | Self::FillSystemLogin { .. } => "Fill a password",
            Self::SaveLogin { .. } => "Save a password",
            Self::UpdateLogin { .. } => "Update a password",
            Self::CreateLogin { .. } => "Create a password",
            Self::SignPasskey { .. } => "Sign in with a passkey",
            Self::CreatePasskey { .. } => "Create a passkey",
            Self::RemovePasskey { .. } => "Remove a passkey",
            Self::DeleteItem { .. } => "Delete a credential",
            Self::TransferItem { .. } => "Move a credential to another vault",
            Self::AllowAccessOnce { .. } | Self::ApproveRun(_) => "Allow once",
            Self::GrantScopedAccess { choice, .. } | Self::AnswerRemoteAccess { choice, .. } => {
                choice.label()
            }
            Self::ApproveProgram(_) => "Allow this program until it changes",
            Self::AnswerRemoteQuestion { answer, .. }
                if matches!(**answer, Self::ApproveRun(_)) =>
            {
                concat!("Allow once for another ", crate::computer!())
            }
            Self::AnswerRemoteQuestion { .. } => {
                concat!("Answer for another ", crate::computer!())
            }
            Self::QuestionDevelopment { .. } => "Allow Development",
            Self::ClassifyRemoteRun { environment, .. } => match environment {
                crate::vault::Environment::Development => "Allow as Development",
                crate::vault::Environment::Production => "Allow as Production",
                _ => "Allow once",
            },
            Self::BrowserDebugging { scope: None, .. } => "Trust a browser profile",
            Self::BrowserDebugging { .. } => "Allow browser debugging",
            Self::ShowCode { .. } | Self::CliCode { copy: false, .. } => "Show a one-time code",
            Self::CopyCode { .. } | Self::CliCode { copy: true, .. } => "Copy a one-time code",
            Self::FillCode { .. } | Self::FillSystemCode { .. } => "Fill a one-time code",
            Self::Reveal { .. } => "Show a secret",
            Self::CopyField { .. } => "Copy a secret",
            Self::BackupVault { .. } => "Back up Apassy",
            Self::ExportDecisions => "Export decisions",
            Self::RegisterAgent { .. }
            | Self::RegisterSetupAgent { .. }
            | Self::AddRemoteAgent { .. } => "Add an agent",
            Self::AllowConnect { .. } => "Connect a remote agent",
            Self::TurnOnRemoteAccess => "Turn on remote access",
            Self::ChangeOwnerFrequency { .. } => "Change owner checks",
            Self::RemoveOlderIphone { device, .. } if device.kind == TrustedDeviceKind::Watch => {
                "Remove an Apple Watch"
            }
            Self::RemoveOlderIphone { .. } => "Remove an iPhone",
            Self::ChangeBouncerHosting { .. } => "Change the bouncer brain host",
            Self::ChangeBouncerTraining { .. } => "Change the bouncer brain training",
            Self::ChangeDelivery { on: true, .. } => "Use temporary credentials",
            Self::ChangeDelivery { on: false, .. } => "Stop temporary credentials",
            Self::ChangeShortLivedSettings { .. } => "Change temporary credentials",
            Self::ConfirmConnectDevice { .. } => "Add a device to Apassy Connect",
            Self::RevokeConnectDevice { .. } => "Remove a device from Apassy Connect",
            Self::CreatePublicLink { .. } => "Make a public link",
            Self::DeleteConnectAccount { .. } => "Delete the Apassy Connect account",
            Self::NewRecoveryCode { .. } => "Make a new recovery code",
            Self::RecoverConnectAccount { .. } => "Recover the Apassy Connect account",
            Self::ForgetOldConnectAccount => "Forget the Apassy Connect account here",
            Self::DeleteVaultStore { .. } => "Delete a relay copy at Apassy Connect",
            Self::TakeDepartedCopy { replace: false, .. } => "Use the copy of a device that left",
            Self::TakeDepartedCopy { replace: true, .. } => {
                "Replace the copy of a device that left"
            }
            Self::UseRelayCopy { .. } => "Use the relay copy of a vault",
            Self::AddStoreDevice { .. } => "Add a device to a relay copy",
            Self::ChangeConnectGroup { .. } => "Change your family or team",
            Self::ShareConnectVault { .. } => "Share a vault",
            Self::AcceptConnectShare { .. } => "Accept a shared vault",
            Self::RepinConnectPeer { .. } => "Verify a reset account",
            Self::JoinConnectShare { .. } => "Join a shared vault",
            Self::EndConnectShare { leave: false, .. } => "Stop sharing a vault",
            Self::EndConnectShare { leave: true, .. } => "Leave a shared vault",
            Self::ClaimConnectStore { .. } => "Count the shares of a vault",
            Self::TakeCopyWithoutHistory { .. } => "Take a copy without its history",
            Self::SetTailnetRoute { on: true } => {
                concat!("Reach this ", crate::computer!(), " on your tailnet")
            }
            Self::SetTailnetRoute { on: false } => "Turn off the direct connection",
            Self::PairWithThisMac { .. } => {
                concat!("Add an iPhone to this ", crate::computer!())
            }
            Self::AllowRequests { .. } | Self::AllowWatchByGrant { .. } => {
                "Allow requests on a device"
            }
            Self::AskRequests { .. } => {
                concat!("Get requests on this ", crate::computer!())
            }
            Self::TurnOnRequests { .. } => "Turn on requests on a device",
            Self::MoveRequests { .. } => {
                concat!("Move requests to this ", crate::computer!())
            }
            Self::RevokeNodeDevice { .. } => "Remove a device",
            Self::RememberAnswer { .. } => "Allow without asking",
            Self::SaveRemoteCredential { .. } => "Send a credential",
            Self::LinkCredentialRequest { .. } => "Use a credential",
            _ => "Confirm with Touch ID",
        }
    }

    /// The text under the trusted title of the Touch ID prompt. For Allow once on a run
    /// (also of another computer) it names the agent, the credentials and the start of
    /// the command (owner 2026-12-02): the question window starts this check by itself,
    /// so the prompt says what the touch approves. Agent text, cleaned and clipped to the
    /// helper's limit; never a title. The vault records [`Self::reason`], which has no
    /// command.
    ///
    /// For a question of another computer the text starts with that computer, so a
    /// clipped text never loses it, and the title names the remote answer. Control,
    /// format and line-separator characters become `?` in every text.
    pub fn touch_id_reason(&self) -> String {
        match self {
            Self::ApproveRun(run) | Self::ApproveProgram(run) => {
                run_touch_id_reason(run, MAX_REASON_CHARS)
            }
            Self::AnswerRemoteQuestion { asker, answer, .. } => {
                let prefix = format!(
                    "on {}: ",
                    clipped(&short_device_name(asker), MAX_AGENT_NAME_CHARS)
                );
                let room = MAX_REASON_CHARS.saturating_sub(prefix.chars().count());
                let rest = match &**answer {
                    Self::ApproveRun(run) => run_touch_id_reason(run, room),
                    other => clipped(&other.reason(), room),
                };
                format!("{prefix}{rest}")
            }
            _ => clipped(&self.reason(), MAX_REASON_CHARS),
        }
    }

    /// [`OwnerAction::touch_id_reason`] with `note` after it: the reason is clipped so that
    /// the note fits.
    pub fn touch_id_reason_noted(&self, note: Option<&str>) -> String {
        let Some(note) = note.map(|note| note.trim_end_matches('.')) else {
            return self.touch_id_reason();
        };
        let room = MAX_REASON_CHARS.saturating_sub(note.chars().count() + 2);
        format!("{}. {note}", clipped(&self.touch_id_reason(), room))
    }

    /// Supporting purpose text, also used by the system-dialog fallback.
    /// It has no secret value and no command.
    pub fn reason(&self) -> String {
        match self {
            Self::ActivateMailTask { .. } => "let the bouncer decide for this exact mail task".into(),
            Self::BrowserDebugging { .. } => "allow this exact browser debugging instance".into(),
            Self::RemoveOlderIphone { device, .. } if device.kind == TrustedDeviceKind::Watch => {
                "remove the older paired Apple Watch".into()
            }
            Self::RemoveOlderIphone { .. } => "remove the older paired iPhone".into(),
            Self::AllowAccessOnce { .. } => "allow one scoped access attempt".to_owned(),
            Self::GrantScopedAccess { choice, .. } => format!("allow scoped access: {}", choice.label()),
            Self::AnswerRemoteAccess { asker, choice, .. } => format!("answer a scoped access request from {asker}: {}", choice.label()),
            Self::GrantAccessRequest { .. } => "grant access for this exact request".to_owned(),
            Self::BackupVault { .. } => "write an encrypted vault backup".to_owned(),
            Self::ExportDecisions => "export the decision log".to_owned(),
            Self::RegisterAgent { .. } => "register an agent and issue its token".to_owned(),
            Self::RegisterSetupAgent { .. } => {
                "connect an agent and share the credential catalog without values".to_owned()
            }
            Self::ChangeOwnerFrequency { .. } => {
                concat!("change how often Apassy asks for ", crate::touch_id!()).to_owned()
            }
            Self::Reveal { .. } => "show the secret values of an item".to_owned(),
            Self::CliCode { copy, .. } => if *copy {
                "copy a CLI one-time code"
            } else {
                "show a CLI one-time code"
            }
            .to_owned(),
            Self::ShowCode { .. } => "show a one-time code".to_owned(),
            Self::CopyCode { .. } => "copy a one-time code".to_owned(),
            Self::CopyField { .. } => "copy a secret field to the clipboard".to_owned(),
            Self::FillLogin { login, origin, .. } => format!(
                "fill \"{}\" on {}",
                short_device_name(login),
                short_site(origin)
            ),
            Self::UpdateLogin { login, origin, .. } => format!(
                "update the password of \"{}\" for {}",
                short_device_name(login),
                short_site(origin)
            ),
            Self::SaveLogin { title, origin, .. } => format!(
                "save the login \"{}\" for {}",
                short_device_name(title),
                short_site(origin)
            ),
            Self::CreateLogin { title, origin, .. } => format!(
                "create the login \"{}\" on {}",
                short_device_name(title),
                short_site(origin)
            ),
            Self::RemovePasskey { .. } => "remove a passkey".to_owned(),
            Self::DeleteItem { .. } => "delete a credential for good".to_owned(),
            Self::TransferItem {
                title,
                source,
                destination,
                finishes_earlier: false,
                ..
            } => format!(
                "move \"{}\" with every secret from \"{}\" to \"{}\"",
                short_device_name(title),
                short_device_name(source),
                short_device_name(destination)
            ),
            Self::TransferItem {
                title,
                source,
                destination,
                finishes_earlier: true,
                ..
            } => format!(
                "delete \"{}\" from \"{}\"; its copy is in \"{}\"",
                short_device_name(title),
                short_device_name(source),
                short_device_name(destination)
            ),
            Self::FillSystemLogin { login, .. } => {
                format!("fill \"{}\" with macOS AutoFill", short_device_name(login))
            }
            Self::FillSystemCode { .. } => "fill a one-time code with macOS AutoFill".to_owned(),
            Self::FillCode { origin, .. } => {
                format!("fill a one-time code on {}", short_site(origin))
            }
            Self::SignPasskey {
                origin,
                rp_id,
                extensions,
                ..
            } => format!(
                "sign in to {} with a passkey{}{}",
                short_site(rp_id),
                passkey_caller(origin.as_ref()),
                PasskeyExtras::of(extensions).reason()
            ),
            Self::CreatePasskey { origin, rp_id, .. } => format!(
                "create a passkey for {}{}",
                short_site(rp_id),
                passkey_caller(origin.as_ref())
            ),
            Self::ApproveRun(run) => format!("approve a run of agent \"{}\"", short_name(run)),
            Self::ClassifyRemoteRun { run, environment } => format!(
                "classify as {environment:?} and approve a run of agent \"{}\"",
                short_name(run)
            ),
            Self::ApproveAndRemember(run) => {
                format!(
                    "approve and remember a run of agent \"{}\"",
                    short_name(run)
                )
            }
            Self::ApproveProgram(run) => format!(
                "allow a program for agent \"{}\" until it changes",
                short_name(run)
            ),
            Self::ApproveAndEvaluate { run, offer, .. } => format!(
                "approve this run of agent \"{}\" once and allow future model evaluation of {} in \"{}\"",
                short_name(run),
                action_words(offer.action),
                short_device_name(&offer.project.label)
            ),
            Self::ApproveAndGrant {
                run,
                offer,
                declarations,
            } => grant_reason(run, offer, declarations),
            Self::ApproveInProject {
                run,
                project,
                action,
                duration,
            } => format!(
                "approve a run of agent \"{}\" and allow {} in \"{}\" for all agents{}",
                short_name(run),
                action_words(*action),
                short_device_name(&project.label),
                answer_duration_suffix(*duration)
            ),
            Self::AllowProduction {
                run,
                project,
                action,
                duration,
            } => format!(
                "allow production for \"{}\": {}{} (run of agent \"{}\")",
                short_device_name(&project.label),
                action_words(*action),
                answer_duration_suffix(*duration),
                short_name(run)
            ),
            Self::RememberAnswer {
                project_label,
                action,
                codes,
                ..
            } => format!(
                "allow {}{} in \"{}\" for all agents, without asking",
                action_words(*action),
                if *codes { " with one-time codes" } else { "" },
                short_device_name(project_label)
            ),
            Self::RemoveAgentException { .. } => "remove an exception of an agent".to_owned(),
            Self::RemoveOwnerAnswer { .. } => "remove a remembered answer".to_owned(),
            Self::ChangeGrant { .. } => "change the access of an agent".to_owned(),
            Self::ChangeGrants { item_ids, .. } => {
                format!("give an agent access to {} credentials", item_ids.len())
            }
            Self::ShowAllCredentials { .. } => {
                "let an agent see all credentials without values".to_owned()
            }
            Self::ChangeRule { .. } => "change an agent rule".to_owned(),
            Self::QuestionDevelopment { .. } => "mark a question item as development".to_owned(),
            Self::ChangeItemRules { .. } => "change the agent settings of an item".to_owned(),
            Self::RotateToken { .. } => "give an agent a new token".to_owned(),
            Self::ConnectAgent {
                show_all: false, ..
            } => "give an agent a new token".to_owned(),
            Self::ConnectAgent { show_all: true, .. } => {
                "connect an agent and let it see credential names without values".to_owned()
            }
            Self::ChangeTokenLifetime => "change the agent token lifetime".to_owned(),
            Self::ChangeCalibration { .. } => {
                "change the task_match level of the bouncer gate".to_owned()
            }
            Self::PromoteModel { .. } => "promote a new bouncer brain".to_owned(),
            Self::RollbackModel { .. } => "roll back the bouncer brain".to_owned(),
            Self::ChangeBouncerHosting { kind, url, .. } => {
                format!("run the bouncer brain {}", host_words(*kind, url))
            }
            Self::ChangeBouncerTraining { kind, url, .. } => {
                format!("train the bouncer brain {}", host_words(*kind, url))
            }
            Self::ChangeDelivery { kind, on: true, .. } => format!(
                "give agents {} instead of this item's long-lived key",
                delivery_words(*kind)
            ),
            Self::ChangeDelivery {
                kind, on: false, ..
            } => format!(
                "stop {} and let agents use this item's long-lived key",
                delivery_words(*kind)
            ),
            Self::ChangeShortLivedSettings { kind, .. } => format!(
                "change what {} of this item can do and where Apassy asks for them",
                delivery_words(*kind)
            ),
            Self::OpenCliSession => "start a command-line session".to_owned(),
            Self::BindVariables { variables } => match variables.len() {
                1 => "bind 1 environment variable".to_owned(),
                count => format!("bind {count} environment variables"),
            },
            Self::BindVariable {
                env_name,
                setup_key: true,
                ..
            } => format!(
                "let programs make one-time codes with the variable {}",
                short_device_name(env_name)
            ),
            Self::BindVariable { env_name, .. } => format!(
                "bind the environment variable {}",
                short_device_name(env_name)
            ),
            Self::PairCompanion { device_name, .. } => {
                format!("pair the iPhone \"{}\"", short_device_name(device_name))
            }
            Self::ConfirmSyncDevice { device_name, .. } => format!(
                "add the device \"{}\" to the sync of this vault",
                short_device_name(&crate::questions::device_link::shown_link_name(device_name))
            ),
            Self::AnswerRemoteQuestion { asker, answer, .. } => {
                format!("{} on {}", answer.reason(), short_device_name(asker))
            }
            Self::LinkCredentialRequest { agent, item_name, .. } => format!(
                "let \"{}\" use \"{}\"",
                short_device_name(agent),
                short_device_name(item_name)
            ),
            Self::SaveRemoteCredential { asker, name, .. } => format!(
                "send \"{}\" to {}",
                short_device_name(name),
                short_device_name(asker)
            ),
            Self::EnableRelayQuestions { .. } => {
                "send the questions of this vault through the relay".to_owned()
            }
            Self::ConfirmConnectDevice {
                device_name, words, ..
            } => format!(
                "add the device \"{}\" to your Apassy Connect account; both devices show: {}",
                short_device_name(device_name),
                words
                    .chars()
                    .filter(|c| c.is_ascii_lowercase() || *c == ' ')
                    .take(80)
                    .collect::<String>()
            ),
            Self::RevokeConnectDevice {
                device_name,
                fingerprint,
                ..
            } => format!(
                "remove the device \"{}\" (key {}) from your Apassy Connect account",
                short_device_name(device_name),
                fingerprint
                    .chars()
                    .filter(|c| c.is_ascii_hexdigit() || *c == ' ')
                    .take(14)
                    .collect::<String>()
            ),
            Self::CreatePublicLink {
                name,
                secrets,
                expires_at,
                one_time,
                addresses,
                ..
            } => public_link_reason(name, secrets.len(), *expires_at, *one_time, addresses.len()),
            Self::DeleteConnectAccount { .. } => {
                "delete your Apassy Connect account, its vault stores, and its plan".to_owned()
            }
            Self::NewRecoveryCode { .. } => {
                "make a new recovery code for your Apassy Connect account; the old code stops working".to_owned()
            }
            Self::RecoverConnectAccount { account_id } => format!(
                "recover the Apassy Connect account {}; the account's vault copies at Connect are deleted",
                account_id
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .take(14)
                    .collect::<String>()
            ),
            Self::ForgetOldConnectAccount => {
                "forget the Apassy Connect account on this device".to_owned()
            }
            Self::DeleteVaultStore { .. } => {
                "delete the relay copy of this vault and its snapshots at Apassy Connect".to_owned()
            }
            Self::TakeDepartedCopy { replace: false, .. } => {
                "merge the relay copy that a device that left your Apassy Connect account saved last".to_owned()
            }
            Self::TakeDepartedCopy { replace: true, .. } => {
                "replace the relay copy that a device that left your Apassy Connect account saved last".to_owned()
            }
            Self::UseRelayCopy { .. } => {
                "take the relay copy of this vault at Apassy Connect as it is now, and merge it".to_owned()
            }
            Self::AddStoreDevice { .. } => {
                "let another device sync the relay copy of this vault at Apassy Connect".to_owned()
            }
            Self::ChangeConnectGroup {
                account_id: own,
                change,
                ..
            } => match change {
                // A member's own leave removes the account of this device: it leaves.
                ConnectGroupChange::RemoveMember { account_id, .. } if account_id == own => {
                    "leave your Apassy Connect family or team".to_owned()
                }
                ConnectGroupChange::ConfirmMember { name, .. } => format!(
                    "add \"{}\" to your Apassy Connect family or team",
                    short_device_name(name)
                ),
                ConnectGroupChange::RemoveMember { name, .. } => format!(
                    "remove \"{}\" from your Apassy Connect family or team",
                    short_device_name(name)
                ),
                ConnectGroupChange::SetSeats { quantity } => {
                    format!("change your Apassy Connect plan to {quantity} people or seats")
                }
            },
            Self::ShareConnectVault {
                peer_name,
                vault_name,
                words,
                ..
            } if words.is_empty() => format!(
                "share \"{}\" with \"{}\" through Apassy Connect",
                short_device_name(vault_name),
                short_device_name(peer_name)
            ),
            Self::ShareConnectVault {
                peer_name,
                vault_name,
                words,
                ..
            } => format!(
                "share \"{}\" with \"{}\" through Apassy Connect; both show: {}",
                short_device_name(vault_name),
                short_device_name(peer_name),
                safe_words(words)
            ),
            Self::AcceptConnectShare {
                peer_name, words, ..
            } => format!(
                "accept the vaults that \"{}\" shares through Apassy Connect; both show: {}",
                short_device_name(peer_name),
                safe_words(words)
            ),
            Self::RepinConnectPeer {
                peer_name, words, ..
            } => format!(
                "verify the reset account of \"{}\" through Apassy Connect; both show: {}",
                short_device_name(peer_name),
                safe_words(words)
            ),
            Self::JoinConnectShare {
                peer_name,
                vault_name,
                ..
            } if vault_name.is_empty() => format!(
                "join a vault shared by \"{}\" through Apassy Connect",
                short_device_name(peer_name)
            ),
            Self::JoinConnectShare {
                peer_name,
                vault_name,
                ..
            } => format!(
                "join \"{}\", shared by \"{}\" through Apassy Connect",
                short_device_name(vault_name),
                short_device_name(peer_name)
            ),
            Self::EndConnectShare {
                peer_name,
                vault_name,
                leave: false,
                ..
            } => format!(
                "stop sharing \"{}\" with \"{}\" through Apassy Connect",
                short_device_name(vault_name),
                short_device_name(peer_name)
            ),
            Self::EndConnectShare {
                peer_name,
                vault_name,
                leave: true,
                ..
            } => format!(
                "leave \"{}\", shared by \"{}\" through Apassy Connect",
                short_device_name(vault_name),
                short_device_name(peer_name)
            ),
            Self::ClaimConnectStore { vault_name, .. } => format!(
                "count the earlier shares of \"{}\" through Apassy Connect again",
                short_device_name(vault_name)
            ),
            Self::TakeCopyWithoutHistory { .. } => {
                "take the relay copy of this vault at Apassy Connect without its earlier history".to_owned()
            }
            Self::SetTailnetRoute { on: true } => concat!(
                "let your iPhone and ",
                crate::computers!(),
                " reach this ",
                crate::computer!(),
                " directly on your tailnet"
            )
            .to_owned(),
            Self::SetTailnetRoute { on: false } => concat!(
                "turn off the direct connection (Tailscale) of this ",
                crate::computer!()
            )
            .to_owned(),
            Self::PairWithThisMac { .. } => concat!(
                "let your iPhone answer requests through this ",
                crate::computer!(),
                ", over Tailscale or Apassy Connect"
            )
            .to_owned(),
            // The fingerprint is of the account key, which the owner can compare in Settings ›
            // Connect of that device: a name alone proves nothing.
            Self::AllowRequests {
                device_name,
                account_key,
                ..
            } => format!(
                "let \"{}\" ({}) see and answer requests",
                short_device_name(device_name),
                crate::connect::key_fingerprint(account_key)
            ),
            Self::AllowWatchByGrant { device_name, .. } => format!(
                "let \"{}\" see and answer requests, allowed on your iPhone",
                short_device_name(device_name)
            ),
            Self::AskRequests { .. } => concat!(
                "ask your other ",
                crate::computer!(),
                " for the requests of this vault"
            )
            .to_owned(),
            Self::TurnOnRequests { device_name, .. } => format!(
                "let \"{}\" see and answer requests again",
                short_device_name(device_name)
            ),
            Self::MoveRequests { devices, .. } => format!(
                concat!(
                    "move requests to this ",
                    crate::computer!(),
                    " with {} paired device{}"
                ),
                devices.len(),
                if devices.len() == 1 { "" } else { "s" }
            ),
            Self::RevokeNodeDevice { device_name, .. } => format!(
                "remove the device \"{}\"; it can no longer see or answer requests",
                short_device_name(device_name)
            ),
            Self::AllowConnect {
                client_name,
                redirect_host,
                ..
            } => {
                // Where the code goes back (review 0.5.16); a loopback host is "localhost".
                let back = if redirect_host.is_empty()
                    || crate::questions::envelope::is_local_redirect_host(redirect_host)
                {
                    "localhost".to_owned()
                } else {
                    short_device_name(redirect_host)
                };
                format!(
                    concat!(
                        "connect \"{}\", which returns to {back}, to this ",
                        crate::computer!()
                    ),
                    short_device_name(client_name),
                    back = back
                )
            }
            Self::AddRemoteAgent { name, .. } => format!(
                "add the remote agent \"{}\" and issue its token",
                short_device_name(name)
            ),
            Self::TurnOnRemoteAccess => concat!(
                "let remote agents reach this ",
                crate::computer!(),
                " through Tailscale Funnel"
            )
            .to_owned(),
        }
    }

    /// True for an action that only a fresh Touch ID or passphrase check on this Mac can
    /// confirm: the global owner window never covers it (ADR 0035 section 1, plan 0035
    /// C2). A change of the bouncer brain host or trainer sends request data to another
    /// computer, so each change asks again. The Apassy Connect account actions (plan s7
    /// M1) add or remove a device or a person of the account, a device of a vault store,
    /// or a vault store, or end the account, so each asks again too. Turning way C off
    /// gives runs the long-lived key again (contract private-sharing-v1 rule 3), so it
    /// asks again as well; turning it on gives runs less and stays in the window.
    /// `AddRemoteAgent` mints a bearer token that works from the internet and goes back
    /// to the caller of the command line, whose session proves no owner at the Mac
    /// (owner-cli-v1 §4, review 0.5.16).
    /// Whether the start screen may confirm this action while no vault is unlocked (the
    /// owner takes the copy that a removed device left on a vault store, connect-account-v1
    /// section 7.5). Every other action needs an unlocked vault.
    pub fn allowed_without_vault(&self) -> bool {
        matches!(
            self,
            Self::TakeDepartedCopy { replace: false, .. } | Self::TakeCopyWithoutHistory { .. }
        )
    }

    pub fn needs_fresh_local_check(&self) -> bool {
        matches!(
            self,
            Self::AddRemoteAgent { .. }
                | Self::ActivateMailTask { .. }
                | Self::AllowAccessOnce { .. }
                | Self::GrantScopedAccess { .. }
                | Self::AnswerRemoteAccess { .. }
                | Self::AnswerRemoteQuestion { .. }
                | Self::SaveRemoteCredential { .. }
                | Self::ChangeBouncerHosting { .. }
                | Self::ChangeBouncerTraining { .. }
                | Self::ChangeShortLivedSettings { .. }
                | Self::ChangeDelivery { on: false, .. }
                | Self::ConfirmConnectDevice { .. }
                | Self::RevokeConnectDevice { .. }
                | Self::AllowRequests { .. }
                | Self::AllowWatchByGrant { .. }
                | Self::TurnOnRequests { .. }
                | Self::MoveRequests { .. }
                | Self::CreatePublicLink { .. }
                | Self::DeleteConnectAccount { .. }
                | Self::NewRecoveryCode { .. }
                | Self::RecoverConnectAccount { .. }
                | Self::ForgetOldConnectAccount
                | Self::DeleteVaultStore { .. }
                | Self::TakeDepartedCopy { .. }
                | Self::UseRelayCopy { .. }
                | Self::AddStoreDevice { .. }
                | Self::ChangeConnectGroup { .. }
                | Self::ShareConnectVault { .. }
                | Self::AcceptConnectShare { .. }
                | Self::RepinConnectPeer { .. }
                | Self::JoinConnectShare { .. }
                | Self::EndConnectShare { .. }
                | Self::ClaimConnectStore { .. }
                | Self::TakeCopyWithoutHistory { .. }
                | Self::RememberAnswer { .. }
                | Self::TransferItem { .. }
                | Self::OpenCliSession
        )
    }

    /// The waiting run of an approval action.
    pub fn run(&self) -> Option<&PendingRun> {
        match self {
            Self::ApproveRun(run)
            | Self::ApproveAndRemember(run)
            | Self::ApproveProgram(run)
            | Self::ApproveAndEvaluate { run, .. }
            | Self::ApproveAndGrant { run, .. }
            | Self::ApproveInProject { run, .. }
            | Self::AllowProduction { run, .. } => Some(run),
            _ => None,
        }
    }
}

/// How long a link lasts from now, in words: minutes, hours, or days.
pub fn link_lasts(expires_at: u64, now: u64) -> String {
    let left = expires_at.saturating_sub(now);
    let plural = |n: u64, unit: &str| {
        if n == 1 {
            format!("1 {unit}")
        } else {
            format!("{n} {unit}s")
        }
    };
    if left >= 2 * 24 * 60 * 60 - 60 {
        plural((left + 12 * 60 * 60) / (24 * 60 * 60), "day")
    } else if left >= 2 * 60 * 60 - 60 {
        plural((left + 30 * 60) / (60 * 60), "hour")
    } else {
        plural(((left + 30) / 60).max(1), "minute")
    }
}

fn answer_duration_suffix(duration: AnswerDuration) -> &'static str {
    match duration {
        AnswerDuration::UntilLock => " until Apassy locks",
        AnswerDuration::For24Hours => " for 24 hours",
        AnswerDuration::Always => "",
    }
}

/// The reason of [`OwnerAction::CreatePublicLink`]: what the link shows, how long it
/// lasts, and who opens it.
fn public_link_reason(
    name: &str,
    secrets: usize,
    expires_at: u64,
    one_time: bool,
    addresses: usize,
) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs());
    let what = match secrets {
        1 => "1 secret".to_owned(),
        n => format!("{n} secrets"),
    };
    let who = match addresses {
        0 => "anyone with the link".to_owned(),
        1 => "1 e-mail address".to_owned(),
        n => format!("{n} e-mail addresses"),
    };
    format!(
        "make a public link to \"{}\" ({what}) for {}, for {who}{}",
        short_device_name(name),
        link_lasts(expires_at, now),
        if one_time { ", shown once" } else { "" }
    )
}

/// The kind of action for a prompt (ADR 0025 §3a).
pub fn action_words(action: ActionKind) -> &'static str {
    match action {
        ActionKind::Read => "reading",
        ActionKind::Change => "changes",
        ActionKind::Deploy => "deploys",
        ActionKind::Delete => "deleting or irreversible actions",
    }
}

/// Keep the declaration summary and future effect intact; only displayed names use
/// the remaining native prompt budget. The action still holds the exact names/path.
fn grant_reason(
    run: &PendingRun,
    offer: &FirstUseOffer,
    declarations: &[FirstUseDeclaration],
) -> String {
    let environments = grant_declarations(offer, declarations)
        .filter_map(|(_, declaration)| declaration)
        .map(|declaration| declaration.environment.as_str())
        .collect::<std::collections::BTreeSet<_>>();
    let production = environments.contains("production");
    let non_production = environments
        .iter()
        .any(|environment| *environment != "production");
    let future = match (production, non_production) {
        (true, true) => {
            "; later clean non-production runs may skip asking; production asks each run"
        }
        (true, false) => "; production asks each run",
        (false, _) => "; later clean runs may start without asking",
    };
    let environments = environments.into_iter().collect::<Vec<_>>().join(", ");
    let describe = |agent: &str, folder: &str| {
        format!(
            "approve run of \"{agent}\"; grant \"{folder}\" + subfolders; save declarations: {environments}{future}"
        )
    };
    let budget = MAX_REASON_CHARS.saturating_sub(describe("", "").chars().count());
    let agent = super::shown_path(&short_name(run), MAX_AGENT_NAME_CHARS);
    let folder = short_folder(&offer.folder);
    let agent_budget = agent.chars().count().min(budget / 2);
    let folder_budget = folder.chars().count().min(budget - agent_budget);
    // Give a short component's spare space to the other one.
    let agent_budget = agent.chars().count().min(budget - folder_budget);
    describe(
        &super::shown_path(&agent, agent_budget),
        &super::shown_path(&folder, folder_budget),
    )
}

/// The last part of a folder for the prompt, printable characters only, at most 40
/// characters.
fn short_folder(folder: &str) -> String {
    let last = std::path::Path::new(folder).file_name().map_or_else(
        || folder.to_owned(),
        |name| name.to_string_lossy().into_owned(),
    );
    let name: String = super::shown_path(&last, usize::MAX)
        .chars()
        .filter(|c| *c != '"')
        .take(MAX_AGENT_NAME_CHARS)
        .collect();
    if name.trim().is_empty() {
        "/".to_owned()
    } else {
        name
    }
}

/// The declaration that "Allow in this folder" leaves for each new item: the one the
/// owner accepted on the card, else the one that the item already has. `None`: neither.
pub fn grant_declarations<'a>(
    offer: &'a FirstUseOffer,
    chosen: &'a [FirstUseDeclaration],
) -> impl Iterator<Item = (&'a str, Option<&'a Declaration>)> {
    offer.items.iter().map(move |item| {
        let declaration = chosen
            .iter()
            .find(|declaration| declaration.item_id == item.item_id)
            .map(|declaration| &declaration.declaration)
            .or(item.declaration.as_ref());
        (item.name.as_str(), declaration)
    })
}

/// True when one of the declarations that "Allow in this folder" leaves is production.
/// Such an item still waits for the owner at each run, also after the access is saved.
pub fn grant_has_production(offer: &FirstUseOffer, chosen: &[FirstUseDeclaration]) -> bool {
    grant_declarations(offer, chosen)
        .any(|(_, declaration)| declaration.is_some_and(Declaration::is_production))
}

/// "approve a run of agent "NAME" with KEY, KEY +2: COMMAND…": the Touch ID text of
/// Allow once, at most `max` characters. The credentials that do not fit count as "+N",
/// and the command is quoted as the question window shows it ([`quoted_command`]).
fn run_touch_id_reason(run: &PendingRun, max: usize) -> String {
    const ITEMS: usize = 44;
    let mut text = format!("approve a run of agent \"{}\"", short_name(run));
    let names: Vec<&str> = run
        .question
        .items
        .iter()
        .map(|item| item.name.as_str())
        .collect();
    if !names.is_empty() {
        text.push_str(" with ");
        text.push_str(&item_list(&names, ITEMS));
    }
    let room = max.saturating_sub(text.chars().count() + 2);
    let command = quoted_command(&run.command, room);
    if !command.is_empty() && room >= 8 {
        text.push_str(": ");
        text.push_str(&command);
    }
    clipped(&text, max)
}

/// The command as the question window shows it ([`super::shell_words`]), in at most
/// `max` characters. An argument that does not fit is clipped first, with "…", and
/// quoted after, so every quote it opens is closed; the arguments after it are left
/// out.
fn quoted_command(command: &[String], max: usize) -> String {
    let mut out = String::new();
    for arg in command {
        let arg = super::shown_path(arg, usize::MAX);
        let space = usize::from(!out.is_empty());
        let room = max.saturating_sub(out.chars().count() + space);
        let whole = super::shell_words(std::slice::from_ref(&arg));
        let (shown, cut) = if whole.chars().count() <= room {
            (Some(whole), false)
        } else {
            let graphemes: Vec<&str> = arg.graphemes(true).collect();
            let shown = (0..=graphemes.len().min(room))
                .rev()
                .map(|n| super::shell_words(&[format!("{}…", graphemes[..n].concat())]))
                .find(|quoted| quoted.chars().count() <= room);
            (shown, true)
        };
        let Some(shown) = shown else {
            break;
        };
        if space == 1 {
            out.push(' ');
        }
        out.push_str(&shown);
        if cut {
            break;
        }
    }
    out
}

/// The credential names, as many whole names as fit in `max` characters, and "+N" for
/// the others: "GitHub token +2". A first name longer than that is clipped.
fn item_list(names: &[&str], max: usize) -> String {
    let shown: Vec<String> = names
        .iter()
        .map(|name| shown_name(name, MAX_AGENT_NAME_CHARS))
        .collect();
    let more = |count: usize| {
        let rest = names.len() - count;
        if rest > 0 {
            format!(" +{rest}")
        } else {
            String::new()
        }
    };
    for count in (1..=shown.len()).rev() {
        let text = format!("{}{}", shown[..count].join(", "), more(count));
        if text.chars().count() <= max {
            return text;
        }
    }
    let suffix = more(1);
    format!(
        "{}{suffix}",
        shown_name(names[0], max.saturating_sub(suffix.chars().count()))
    )
}

/// A credential name in a list, at most `max` characters. A name that has a comma, a
/// quote or a plus, or space at either end, is in double quotes, with its own double
/// quotes as single ones: the list then reads only one way.
fn shown_name(name: &str, max: usize) -> String {
    let clean = super::shown_path(name, usize::MAX);
    let quote =
        clean.is_empty() || clean.contains([',', '"', '+']) || clean.trim() != clean.as_str();
    if quote {
        format!(
            "\"{}\"",
            clipped(&clean.replace('"', "'"), max.saturating_sub(2))
        )
    } else {
        clipped(&clean, max)
    }
}

/// `text` for a native prompt: control, format and line-separator characters become
/// `?`, and a longer text keeps the whole graphemes that fit in `max - 1` characters
/// and ends with "…". A clip never splits a combining sequence.
fn clipped(text: &str, max: usize) -> String {
    let clean = super::shown_path(text, usize::MAX);
    if clean.chars().count() <= max {
        return clean;
    }
    let mut out = first_graphemes(&clean, max.saturating_sub(1));
    out.push('…');
    out
}

/// The longest start of `text` of whole graphemes in at most `max` characters.
fn first_graphemes(text: &str, max: usize) -> String {
    let mut out = String::new();
    let mut count = 0;
    for grapheme in text.graphemes(true) {
        let length = grapheme.chars().count();
        if count + length > max {
            break;
        }
        out.push_str(grapheme);
        count += length;
    }
    out
}

/// Agent name for the prompt: printable characters only, at most 40 characters, whole
/// graphemes.
fn short_name(run: &PendingRun) -> String {
    let name: String = run
        .agent
        .chars()
        .filter(|c| !c.is_control() && *c != '"')
        .collect();
    let name = first_graphemes(&name, MAX_AGENT_NAME_CHARS);
    if name.trim().is_empty() {
        "unknown".to_owned()
    } else {
        name
    }
}

/// The site of a fill for the prompt: the origin without the scheme, printable ASCII
/// only, at most 64 characters.
fn short_site(origin: &str) -> String {
    let site = origin
        .strip_prefix("https://")
        .or_else(|| origin.strip_prefix("http://"))
        .unwrap_or(origin);
    let site: String = site
        .chars()
        .filter(|c| c.is_ascii_graphic() && *c != '"')
        .take(64)
        .collect();
    if site.is_empty() {
        "a website".to_owned()
    } else {
        site
    }
}

/// The six safety words as an owner check shows them: lowercase letters and spaces only,
/// at most 80 characters.
fn safe_words(words: &str) -> String {
    words
        .chars()
        .filter(|c| c.is_ascii_lowercase() || *c == ' ')
        .take(80)
        .collect()
}

/// Device name or login title for the prompt: printable characters only, at most 40
/// characters.
fn short_device_name(name: &str) -> String {
    let name: String = name
        .chars()
        .filter(|c| !crate::browser::wire::hides_text(*c) && *c != '"')
        .collect();
    let name = first_graphemes(&name, MAX_AGENT_NAME_CHARS);
    if name.trim().is_empty() {
        "unknown".to_owned()
    } else {
        name
    }
}

/// How the owner confirmed an action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckMethod {
    TouchId,
    /// Linux polkit auth_self authentication, never reported as biometrics.
    Polkit,
    Passphrase,
    /// Face ID on a paired iPhone, as a signature of the approval key.
    Companion,
    /// A device of the vault through the relay: the Face ID answer key of an iPhone, or
    /// the relay key of a Mac after its Touch ID (relay-questions-v1 section 12.4).
    Remote,
}

/// The check that the owner does now.
pub enum OwnerCheck {
    /// Current answer kinds, verified against their exact action and pending run.
    RemoteChoice {
        device_uuid: String,
        team_id: String,
        qid: String,
        time: u64,
        signature: Vec<u8>,
        run: Box<PendingRun>,
        choice: Choice,
    },
    /// Touch ID through the native helper.
    TouchId,
    /// Linux system authentication for this exact pending action.
    #[cfg(target_os = "linux")]
    Polkit,
    /// The master passphrase. The buffer is erased on drop.
    Passphrase(Zeroizing<String>),
    /// The approval signature of a paired iPhone (ADR 0020). `time` is the Unix time in
    /// the signed text, and `signature` is the DER ECDSA signature. It works for the
    /// approval of a run only.
    Companion {
        device_id: String,
        time: u64,
        signature: Vec<u8>,
    },
    /// The signature of an answer through the relay (relay-questions-v1 section 12.4):
    /// the trusted device `device_uuid`, the questions team, the question, the time in the
    /// signed text, and the DER ECDSA signature. `correction_of` is the run that waits for
    /// `qid`, for a correction to development ([`OwnerAction::ChangeItemRules`]): its
    /// digest is signed. It works for the answers of a waiting question only.
    Remote {
        device_uuid: String,
        team_id: String,
        qid: String,
        time: u64,
        signature: Vec<u8>,
        correction_of: Option<Box<PendingRun>>,
    },
    /// The signature of an action of the feed through the relay (relay-feed-v1 section
    /// 9.5 step 8): the signed fields of the action string (the sender `by`, this Mac
    /// `to`, the team, the `action_id`, the exception as the feed showed it, the feed
    /// `seq`, and the time) and the DER ECDSA signature. It works for
    /// [`OwnerAction::RemoveAgentException`] of a `never` or `always_ask` row only, with
    /// the Face ID answer key of a live iPhone of the vault.
    RemoteAction {
        signed: Box<crate::questions::feed::RemovalAction>,
        signature: Vec<u8>,
    },
}

impl OwnerCheck {
    /// Copy `text` into an erasing buffer.
    pub fn passphrase(text: &str) -> Self {
        Self::Passphrase(Zeroizing::new(text.to_owned()))
    }

    pub fn method(&self) -> CheckMethod {
        match self {
            Self::TouchId => CheckMethod::TouchId,
            #[cfg(target_os = "linux")]
            Self::Polkit => CheckMethod::Polkit,
            Self::Passphrase(_) => CheckMethod::Passphrase,
            Self::Companion { .. } => CheckMethod::Companion,
            Self::Remote { .. } | Self::RemoteChoice { .. } | Self::RemoteAction { .. } => {
                CheckMethod::Remote
            }
        }
    }
}

impl fmt::Debug for OwnerCheck {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TouchId => f.write_str("OwnerCheck::TouchId"),
            #[cfg(target_os = "linux")]
            Self::Polkit => f.write_str("OwnerCheck::Polkit"),
            Self::RemoteChoice { .. } => f.write_str("OwnerCheck::RemoteChoice([redacted])"),
            Self::Passphrase(_) => f.write_str("OwnerCheck::Passphrase([redacted])"),
            Self::Companion {
                device_id, time, ..
            } => write!(
                f,
                "OwnerCheck::Companion {{ device_id: {device_id}, time: {time}, signature: [redacted] }}"
            ),
            Self::Remote {
                device_uuid,
                qid,
                time,
                ..
            } => write!(
                f,
                "OwnerCheck::Remote {{ device_uuid: {device_uuid}, qid: {qid}, time: {time}, signature: [redacted] }}"
            ),
            Self::RemoteAction { signed, .. } => write!(
                f,
                "OwnerCheck::RemoteAction {{ by: {}, action_id: {}, time: {}, signature: [redacted] }}",
                signed.by, signed.action_id, signed.time
            ),
        }
    }
}

/// Why the gate did not confirm the owner. No variant holds a secret value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnerAuthError {
    /// No vault is open, or the vault is locked.
    VaultLocked,
    /// The passphrase does not open the vault.
    WrongPassphrase,
    /// The passphrase field is empty.
    EmptyPassphrase,
    /// Touch ID cannot run now. The owner types the passphrase.
    TouchIdUnavailable { detail: String },
    /// The owner or the system cancelled Touch ID.
    TouchIdCancelled,
    /// The owner selected "Use Apassy Passphrase".
    PassphraseRequested,
    /// Touch ID did not confirm the owner.
    TouchIdFailed,
    /// The vault was locked, unlocked, or replaced during the check.
    SessionChanged,
    /// The time of an iPhone approval is more than [`PROOF_LIFETIME`] old, or more than
    /// 60 seconds ahead of the Mac clock.
    CompanionStale,
    /// The device is not paired, or its signature does not verify for this approval.
    CompanionRejected,
    /// An iPhone can confirm the approval of a run only.
    CompanionUnsupported,
    /// The time of an answer through the relay is more than [`PROOF_LIFETIME`] old, or
    /// more than 60 seconds ahead of the Mac clock.
    RemoteStale,
    /// The device is not a live trusted device of the vault, or its signature does not
    /// verify for this answer.
    RemoteRejected,
    /// A device through the relay can answer a waiting question only.
    RemoteUnsupported,
    /// The app cancelled the check, because its request went away. Apassy did nothing.
    Cancelled,
    /// Another failure. The text has no secret value.
    Other(String),
}

impl OwnerAuthError {
    /// Text for the owner.
    pub fn message(&self) -> String {
        match self {
            Self::VaultLocked => "The vault is locked. Unlock it first.".to_owned(),
            Self::WrongPassphrase => "The passphrase is incorrect. Apassy did nothing.".to_owned(),
            Self::EmptyPassphrase => "Type the passphrase.".to_owned(),
            Self::TouchIdUnavailable { detail } => {
                format!("Touch ID is not available: {detail} Type the passphrase to confirm.")
            }
            Self::TouchIdCancelled => {
                "Touch ID was cancelled. Try again, or type the passphrase.".to_owned()
            }
            Self::PassphraseRequested => "Type the passphrase to confirm.".to_owned(),
            Self::TouchIdFailed => {
                "Touch ID did not confirm you. Try again, or type the passphrase.".to_owned()
            }
            Self::SessionChanged => {
                "The vault was locked or changed during the check. Apassy did nothing.".to_owned()
            }
            Self::CompanionStale => {
                "The iPhone confirmation is too old. Confirm again. Nothing was approved."
                    .to_owned()
            }
            Self::CompanionRejected => {
                "The iPhone confirmation does not match a paired iPhone. Nothing was approved."
                    .to_owned()
            }
            Self::CompanionUnsupported => {
                "An iPhone can confirm the approval of a run only. Apassy did nothing.".to_owned()
            }
            Self::RemoteStale => {
                "The answer from another device is too old. Nothing was approved.".to_owned()
            }
            Self::RemoteRejected => {
                "The answer does not match a device of this vault. Nothing was approved.".to_owned()
            }
            Self::RemoteUnsupported => {
                "Another device can answer a waiting question only. Apassy did nothing.".to_owned()
            }
            Self::Cancelled => "The check was cancelled. Apassy did nothing.".to_owned(),
            Self::Other(text) => format!("The owner check failed: {text}"),
        }
    }

    /// True when the owner can still confirm with the passphrase.
    pub fn passphrase_fallback(&self) -> bool {
        matches!(
            self,
            Self::TouchIdUnavailable { .. }
                | Self::TouchIdCancelled
                | Self::PassphraseRequested
                | Self::TouchIdFailed
        )
    }
}

/// Text for a Touch ID state that is not "available". It names the cause.
pub fn touch_id_detail(code: HelperErrorCode) -> &'static str {
    match code {
        HelperErrorCode::NotAvailable => {
            concat!(
                "the Touch ID keyboard is not connected or not paired, or this ",
                crate::computer!(),
                " has no Touch ID sensor."
            )
        }
        HelperErrorCode::NotEnrolled => "no fingerprint is enrolled in System Settings.",
        HelperErrorCode::LockedOut => {
            concat!(
                "Touch ID is locked after failed attempts. Unlock the ",
                crate::computer!(),
                " with its password to reset it."
            )
        }
        _ => "the Touch ID check did not start.",
    }
}

fn from_native(err: NativeError) -> OwnerAuthError {
    match err.code() {
        Some(HelperErrorCode::Cancelled) => OwnerAuthError::TouchIdCancelled,
        Some(HelperErrorCode::Fallback) => OwnerAuthError::PassphraseRequested,
        Some(HelperErrorCode::Failed) => OwnerAuthError::TouchIdFailed,
        Some(
            code @ (HelperErrorCode::NotAvailable
            | HelperErrorCode::NotEnrolled
            | HelperErrorCode::LockedOut),
        ) => OwnerAuthError::TouchIdUnavailable {
            detail: touch_id_detail(code).to_owned(),
        },
        Some(code) => OwnerAuthError::Other(format!("the Touch ID helper answered {code}.")),
        None => match err {
            NativeError::HelperMissing(_) => OwnerAuthError::TouchIdUnavailable {
                detail:
                    "the Touch ID helper is not in this build. Touch ID works only in Apassy.app."
                        .to_owned(),
            },
            NativeError::Timeout(_) => OwnerAuthError::TouchIdCancelled,
            NativeError::Cancelled => OwnerAuthError::Cancelled,
            other => OwnerAuthError::Other(other.to_string()),
        },
    }
}

/// Proof that the owner passed a fresh check for one action. Only
/// [`OwnerGate::authorize`] makes it. It has no `Clone`.
#[derive(Debug)]
pub struct OwnerProof {
    action: OwnerAction,
    method: CheckMethod,
    epoch: [u8; 32],
    issued: Instant,
    window: Option<super::owner_window::WindowProof>,
    local_generation: Option<(super::owner_window::OwnerWindow, u64)>,
    /// The window seed of a check that keeps it back ([`OwnerGate::authorize_deferred`]).
    #[cfg_attr(not(feature = "host"), allow(dead_code))]
    seed: Option<super::owner_window::WindowSeed>,
}

/// Why a guarded action refused a proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofRefusal {
    /// The proof names another action or another target.
    WrongAction,
    /// The vault was locked or unlocked after the check.
    OtherSession,
    /// The check is older than [`PROOF_LIFETIME`].
    Stale,
}

impl ProofRefusal {
    pub fn message(self) -> &'static str {
        match self {
            Self::WrongAction => "The owner check was for another action. Apassy did nothing.",
            Self::OtherSession => {
                "The vault was locked after the owner check. Confirm again. Apassy did nothing."
            }
            Self::Stale => "The owner check is too old. Confirm again. Apassy did nothing.",
        }
    }
}

impl OwnerProof {
    fn issue(action: OwnerAction, method: CheckMethod, epoch: [u8; 32]) -> Self {
        Self {
            action,
            method,
            epoch,
            issued: Instant::now(),
            window: None,
            local_generation: None,
            seed: None,
        }
    }

    /// A proof with a chosen issue time, for the unit tests of the approval queue and of
    /// the guarded desktop calls.
    #[cfg(test)]
    pub(crate) fn issue_for_test(action: OwnerAction, epoch: [u8; 32], issued: Instant) -> Self {
        Self {
            action,
            method: CheckMethod::Passphrase,
            epoch,
            issued,
            window: None,
            local_generation: None,
            seed: None,
        }
    }

    /// The proof with a proof of the owner window, as a reuse makes it, for the tests of
    /// the approval queue.
    #[cfg(test)]
    pub(crate) fn with_window_for_test(mut self, window: super::owner_window::WindowProof) -> Self {
        self.window = Some(window);
        self
    }

    /// Read-only delivery fence, never an authorization proof. It cannot mint or
    /// consume an action; it only prevents sending an already computed result after
    /// expiry, lock, cancellation or a vault/session change.
    #[cfg(feature = "host")]
    // moves into Host in S1
    #[cfg_attr(not(feature = "desktop"), allow(dead_code))]
    pub(crate) fn delivery_fence(&self, vault: SharedVault) -> OwnerDeliveryFence {
        OwnerDeliveryFence {
            vault,
            epoch: self.epoch,
            issued: self.issued,
            window: self.window.clone(),
            local_generation: self.local_generation.clone(),
        }
    }

    pub fn action(&self) -> &OwnerAction {
        &self.action
    }

    /// The window seed that the check of this proof kept back
    /// ([`OwnerGate::authorize_deferred`]): the caller applies it once the action took
    /// effect, and drops it otherwise. `None` for any other proof.
    #[cfg(feature = "host")]
    // moves into Host in S1
    #[cfg_attr(not(feature = "desktop"), allow(dead_code))]
    pub(crate) fn take_window_seed(&mut self) -> Option<super::owner_window::WindowSeed> {
        self.seed.take()
    }

    pub fn method(&self) -> CheckMethod {
        self.method
    }

    /// True while the proof is younger than [`PROOF_LIFETIME`].
    pub fn is_fresh(&self) -> bool {
        self.issued.elapsed() <= PROOF_LIFETIME
            && self.window.as_ref().is_none_or(|p| p.valid())
            && self
                .local_generation
                .as_ref()
                .is_none_or(|(w, g)| w.generation() == *g)
    }

    /// Check the proof for `expected` in the vault session `epoch`. Call it just before
    /// the action, with the vault mutex held.
    pub fn check(&self, expected: &OwnerAction, epoch: &[u8; 32]) -> Result<(), ProofRefusal> {
        if &self.action != expected {
            return Err(ProofRefusal::WrongAction);
        }
        if &self.epoch != epoch {
            return Err(ProofRefusal::OtherSession);
        }
        if !self.is_fresh() {
            return Err(ProofRefusal::Stale);
        }
        Ok(())
    }
}

/// The epoch of the session of a step that runs while no vault is unlocked (the start
/// screen's Apassy Connect path), now; `None` while there is none.
pub type StartEpoch = Arc<dyn Fn() -> Option<[u8; 32]> + Send + Sync>;

/// Why a check without an unlocked vault cannot use the passphrase.
#[cfg(not(target_os = "linux"))]
const NO_VAULT_TO_CONFIRM: &str = "No vault is unlocked on this Mac, so its passphrase cannot confirm this. Confirm with Touch ID, or ask on another device of the account instead.";
/// Why a check without an unlocked vault cannot use the passphrase.
#[cfg(target_os = "linux")]
const NO_VAULT_TO_CONFIRM: &str = "No vault is unlocked on this computer, so its passphrase cannot confirm this. Confirm with system authentication, or ask on another device of the account instead.";

/// Performs a local owner check. The gate issues a proof after it verifies the session.
pub trait LocalAuthenticator: Send + Sync {
    /// Return `Err` if the check fails or the user cancels it.
    fn authenticate(
        &self,
        reason: &str,
        title: &str,
        cancel: &AuthCancel,
    ) -> Result<(), NativeError>;
}

/// The owner-authorization gate. It holds the shared vault and, when the app has one,
/// the native helper for Touch ID.
#[derive(Clone)]
pub struct OwnerGate {
    vault: SharedVault,
    touch_id: Option<Arc<dyn LocalAuthenticator>>,
    window: super::owner_window::OwnerWindow,
    /// The session of the start screen's Connect path, for the few actions that it may
    /// confirm while no vault is unlocked ([`OwnerAction::allowed_without_vault`]).
    start: Option<StartEpoch>,
}

impl std::fmt::Debug for OwnerGate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OwnerGate")
            .field("vault", &self.vault)
            .field("touch_id", &self.touch_id.is_some())
            .field("window", &self.window)
            .field("start", &self.start.is_some())
            .finish()
    }
}

impl OwnerGate {
    /// `touch_id` is `None` when this build has no native helper. Then only the
    /// passphrase check works.
    pub fn new(vault: SharedVault, touch_id: Option<Arc<dyn LocalAuthenticator>>) -> Self {
        Self {
            vault,
            touch_id,
            window: Default::default(),
            start: None,
        }
    }

    /// The gate with `start`, the epoch of the start screen's Connect session: while no
    /// vault is unlocked, an action of [`OwnerAction::allowed_without_vault`] is confirmed
    /// with Touch ID or system authentication and bound to that session.
    pub fn with_start_session(mut self, start: StartEpoch) -> Self {
        self.start = Some(start);
        self
    }

    pub(crate) fn with_window(mut self, window: super::owner_window::OwnerWindow) -> Self {
        self.window = window;
        self
    }

    /// Bind an owner panel check to its attempt and question metadata.
    #[cfg(feature = "host")]
    pub(crate) fn with_local_authenticator(
        mut self,
        authenticator: Arc<dyn LocalAuthenticator>,
    ) -> Self {
        self.touch_id = Some(authenticator);
        self
    }

    /// True when [`Self::reuse_local`] would most likely give a proof for `action` from
    /// `source` now. It probes nothing, issues nothing and logs nothing, so the question
    /// window can ask it each frame before it starts a check by itself (ADR 0030,
    /// amendment 2026-12-02). A wrong guess grants nothing: a false `true` leaves a click
    /// that still checks, a false `false` starts a fresh check.
    #[cfg(feature = "host")]
    // moves into Host in S1
    #[cfg_attr(not(feature = "desktop"), allow(dead_code))]
    pub(crate) fn window_covers(&self, action: &OwnerAction, source: LocalWindowSource) -> bool {
        source.permits(action)
            && !action.needs_fresh_local_check()
            && self
                .session()
                .is_ok_and(|(_, epoch)| self.window.covers(epoch))
    }

    /// Called only by the local controller after checking a live, signed browser or
    /// AutoFill ticket, or an explicit Allow once click. Never by remote/agent APIs.
    #[cfg(feature = "host")]
    // moves into Host in S1
    #[cfg_attr(not(feature = "desktop"), allow(dead_code))]
    pub(crate) fn reuse_local(
        &self,
        action: OwnerAction,
        source: LocalWindowSource,
    ) -> Option<OwnerProof> {
        if !source.permits(&action) {
            tracing::info!(
                reason = "source_action",
                heartbeat_age_ms = self.window.heartbeat_age_ms(),
                "owner window reuse refused"
            );
            return None;
        }
        if action.needs_fresh_local_check() {
            tracing::info!(reason = "fresh_only", "owner window reuse refused");
            return None;
        }
        // ticket() synchronously probes the same lifecycle helper that observed
        // the seed. A separate helper cannot attest intervening lock events.
        let (_, epoch) = self.session().ok()?;
        let (fence, method) = self.window.ticket(epoch)?;
        let mut proof = OwnerProof::issue(action, method, epoch);
        proof.window = Some(fence);
        Some(proof)
    }

    /// The one owner-authorization function (goal item A4).
    ///
    /// It checks the owner now, with Touch ID, the passphrase, or the signature of a
    /// paired iPhone, and returns a proof for `action` only. The call blocks: Touch ID
    /// waits for the owner, and the passphrase check derives the SQLCipher key. Call it
    /// from a worker thread. The iPhone check does not block: it verifies a signature.
    pub fn authorize(
        &self,
        action: OwnerAction,
        check: OwnerCheck,
    ) -> Result<OwnerProof, OwnerAuthError> {
        self.authorize_with(action, check, None, false, None)
    }

    /// [`OwnerGate::authorize`] that `cancel` can stop. Use a new handle for each check.
    ///
    /// A cancel during a Touch ID check kills the helper of this check and reaps it, so
    /// its prompt closes, and this call returns [`OwnerAuthError::Cancelled`] at once.
    /// A cancel cannot stop the passphrase check or the iPhone check, but the gate gives
    /// no proof after a cancel, also when the owner passed just before it. A cancel
    /// after this call returned does nothing: the caller drops a proof that it does not
    /// want.
    pub fn authorize_cancellable(
        &self,
        action: OwnerAction,
        check: OwnerCheck,
        cancel: &AuthCancel,
    ) -> Result<OwnerProof, OwnerAuthError> {
        self.authorize_with(action, check, Some(cancel), false, None)
    }

    /// [`OwnerGate::authorize_cancellable`] whose Touch ID prompt adds `note` to the
    /// reason, for example why this request asks each time. The note is shown only: the
    /// proof is of `action`, as without it.
    pub fn authorize_cancellable_noted(
        &self,
        action: OwnerAction,
        check: OwnerCheck,
        cancel: &AuthCancel,
        note: Option<&'static str>,
    ) -> Result<OwnerProof, OwnerAuthError> {
        self.authorize_with(action, check, Some(cancel), false, note)
    }

    /// [`OwnerGate::authorize_cancellable`] that does not seed the window when the check
    /// passes: the proof keeps the seed ([`OwnerProof::take_window_seed`]), and the caller
    /// applies it only after the action took effect. The question window uses it, so a
    /// check whose answer it drops or the queue refuses never opens the window (ADR 0030,
    /// amendment 2026-12-02).
    #[cfg(feature = "host")]
    // moves into Host in S1
    #[cfg_attr(not(feature = "desktop"), allow(dead_code))]
    pub(crate) fn authorize_deferred(
        &self,
        action: OwnerAction,
        check: OwnerCheck,
        cancel: &AuthCancel,
    ) -> Result<OwnerProof, OwnerAuthError> {
        self.authorize_with(action, check, Some(cancel), true, None)
    }

    fn authorize_with(
        &self,
        action: OwnerAction,
        check: OwnerCheck,
        cancel: Option<&AuthCancel>,
        defer_seed: bool,
        note: Option<&'static str>,
    ) -> Result<OwnerProof, OwnerAuthError> {
        if self.session().is_err() && action.allowed_without_vault() {
            return self.authorize_without_vault(action, check, cancel);
        }
        let generation = self.window.generation();
        let local = matches!(
            check.method(),
            CheckMethod::TouchId | CheckMethod::Passphrase | CheckMethod::Polkit
        );
        let mut result = self.authorize_fresh(action.clone(), check, cancel, note);
        if local && result.is_ok() {
            if self.window.generation() != generation {
                result = Err(OwnerAuthError::SessionChanged);
            } else if let Ok(proof) = &mut result {
                proof.local_generation = Some((self.window.clone(), generation));
            }
        }
        if let Ok(proof) = &mut result {
            if defer_seed {
                proof.seed = Some(super::owner_window::WindowSeed::new(
                    self.window.clone(),
                    proof.epoch,
                    proof.method,
                    generation,
                ));
            } else {
                self.window.seed(proof.epoch, proof.method, generation);
            }
        }
        result
    }

    fn authorize_fresh(
        &self,
        action: OwnerAction,
        check: OwnerCheck,
        cancel: Option<&AuthCancel>,
        note: Option<&'static str>,
    ) -> Result<OwnerProof, OwnerAuthError> {
        let cancelled = || cancel.is_some_and(AuthCancel::is_cancelled);
        if cancelled() {
            return Err(OwnerAuthError::Cancelled);
        }
        let (path, epoch) = self.session()?;
        let method = check.method();
        // Only the grant of the iPhone proves it (`authorize_watch_grant`).
        if matches!(action, OwnerAction::AllowWatchByGrant { .. }) {
            return Err(OwnerAuthError::RemoteUnsupported);
        }
        if matches!(action, OwnerAction::ActivateMailTask { .. })
            && !matches!(
                method,
                CheckMethod::TouchId | CheckMethod::Passphrase | CheckMethod::Polkit
            )
        {
            return Err(OwnerAuthError::RemoteUnsupported);
        }
        // An action of the feed counts as an owner interaction when it is applied
        // (relay-feed-v1 section 9.5 step 10), not at its check.
        let counted = !matches!(check, OwnerCheck::RemoteAction { .. });
        match check {
            OwnerCheck::RemoteChoice {
                device_uuid,
                team_id,
                qid,
                time,
                signature,
                run,
                choice,
            } => {
                if !matches!(
                    choice,
                    Choice::Approve | Choice::ApproveAsDevelopment | Choice::ApproveAsProduction
                ) || !choice.valid_for(&run.question)
                    || crate::questions::answer::local_action(&run, &choice).as_ref()
                        != Some(&action)
                {
                    return Err(OwnerAuthError::RemoteUnsupported);
                }
                let device = {
                    let guard = self.vault.lock().unwrap_or_else(PoisonError::into_inner);
                    match guard.as_ref() {
                        Some(vault) if !vault.is_locked() && vault.epoch() == epoch => vault
                            .answering_device(&device_uuid)
                            .map_err(|e| OwnerAuthError::Other(e.to_string()))?,
                        _ => return Err(OwnerAuthError::SessionChanged),
                    }
                }
                .ok_or(OwnerAuthError::RemoteRejected)?;
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |t| t.as_secs());
                verify_remote_answer(
                    &device,
                    &team_id,
                    &qid,
                    &choice,
                    &question_digest_v2_hex(&run),
                    time,
                    &signature,
                    now,
                )?;
            }
            #[cfg(target_os = "linux")]
            OwnerCheck::Polkit => {
                crate::native::linux::authenticate(cancel).map_err(|_| {
                    OwnerAuthError::Other(
                        "System authentication did not succeed. Confirm with the passphrase."
                            .into(),
                    )
                })?;
            }
            OwnerCheck::TouchId => {
                let Some(helper) = &self.touch_id else {
                    return Err(OwnerAuthError::TouchIdUnavailable {
                        detail: "this build has no Touch ID helper.".to_owned(),
                    });
                };
                let reason = action.touch_id_reason_noted(note);
                authenticate_local(helper.as_ref(), &reason, action.touch_id_title(), cancel)?;
            }
            OwnerCheck::Companion {
                device_id,
                time,
                signature,
            } => self.check_companion(&action, &device_id, time, &signature, epoch)?,
            OwnerCheck::Remote {
                device_uuid,
                team_id,
                qid,
                time,
                signature,
                correction_of,
            } => self.check_remote(
                &action,
                &RemoteAnswer {
                    device_uuid: &device_uuid,
                    team_id: &team_id,
                    qid: &qid,
                    time,
                    signature: &signature,
                    correction_of: correction_of.as_deref(),
                },
                epoch,
            )?,
            OwnerCheck::RemoteAction { signed, signature } => {
                self.check_remote_action(&action, &signed, &signature, epoch)?;
            }
            OwnerCheck::Passphrase(passphrase) => {
                if passphrase.is_empty() {
                    return Err(OwnerAuthError::EmptyPassphrase);
                }
                match Vault::verify_passphrase_at(&path, &passphrase) {
                    Ok(()) => {}
                    Err(err)
                        if matches!(
                            err.kind(),
                            VaultErrorKind::WrongKeyOrCorrupt | VaultErrorKind::InvalidInput
                        ) =>
                    {
                        return Err(OwnerAuthError::WrongPassphrase);
                    }
                    Err(err) => return Err(OwnerAuthError::Other(err.to_string())),
                }
                // `passphrase` drops here and erases its buffer.
            }
        }
        if cancelled() {
            return Err(OwnerAuthError::Cancelled);
        }
        // A lock, an unlock, or another vault during the check ends the session.
        match self.session() {
            Ok((now_path, now_epoch)) if now_path == path && now_epoch == epoch => {
                if counted {
                    self.count_check(&action, &path, epoch);
                }
                Ok(OwnerProof::issue(action, method, epoch))
            }
            _ => Err(OwnerAuthError::SessionChanged),
        }
    }

    /// Count a passed owner check (ADR 0025 §1). An answer to a waiting run is not
    /// counted here: the broker counts the question, and one answer is one interaction.
    /// A failure to count changes nothing.
    fn count_check(&self, action: &OwnerAction, path: &std::path::Path, epoch: [u8; 32]) {
        // The answer of another Mac counts on the asking Mac, as one question.
        if action.run().is_some()
            || matches!(
                action,
                OwnerAction::AnswerRemoteQuestion { .. } | OwnerAction::SaveRemoteCredential { .. }
            )
        {
            return;
        }
        let mut guard = self.vault.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(vault) = guard
            .as_mut()
            .filter(|vault| !vault.is_locked() && vault.path() == path && vault.epoch() == epoch)
        {
            let _ = vault.record_interaction(InteractionKind::OwnerCheck, &action.reason(), &[]);
        }
    }

    /// The proof that the owner allowed the watch of `ask` with Face ID on the iPhone
    /// (connect-requests-v1 section 8.1). The grant is read from the vault in this session and
    /// checked there against the live rows (`check_grant`); nothing of it comes from the caller.
    /// It never opens or extends the owner window, and it shows no prompt. `None`: no valid grant,
    /// so the ask waits for the owner on this computer.
    #[cfg(any(feature = "host", test))]
    pub(crate) fn authorize_watch_grant(
        &self,
        account: &crate::relay::requests::Account,
        ask: &crate::relay::requests::Ask,
        now: u64,
    ) -> Result<Option<OwnerProof>, OwnerAuthError> {
        let guard = self.vault.lock().unwrap_or_else(PoisonError::into_inner);
        let vault = guard
            .as_ref()
            .filter(|vault| !vault.is_locked())
            .ok_or(OwnerAuthError::VaultLocked)?;
        let grant = crate::relay::requests::check_grant(vault, account, ask, now)
            .map_err(|error| OwnerAuthError::Other(error.to_string()))?;
        Ok(grant
            .and_then(|grant| Self::watch_grant_action(&grant, ask))
            .map(|action| OwnerProof::issue(action, CheckMethod::Remote, vault.epoch())))
    }

    /// The one action that `grant` allows for `ask`.
    #[cfg(any(feature = "host", test))]
    pub(crate) fn watch_grant_action(
        grant: &crate::relay::requests::WatchGrant,
        ask: &crate::relay::requests::Ask,
    ) -> Option<OwnerAction> {
        Some(OwnerAction::AllowWatchByGrant {
            team_id: grant.team_id.clone(),
            iphone_uuid: grant.iphone.uuid.clone(),
            attempt: grant.attempt.clone(),
            digest: grant.digest.clone(),
            device_name: ask.offer.name.clone(),
            sign_key: ask.offer.sign_key.clone(),
            answer_key: ask.offer.answer_key.clone()?,
            account_key: ask.account_key.clone(),
        })
    }

    /// Verify the approval signature of a paired iPhone (ADR 0020, contract section 7).
    ///
    /// Only for the approval of a run. The gate loads the approval key of the device from
    /// the vault in the session `epoch`, rebuilds the approval string from the action
    /// (the action name, the ID of the run, the digest of the run as it waits) and `time`,
    /// checks the time, and verifies the signature. Any other action is refused.
    fn check_companion(
        &self,
        action: &OwnerAction,
        device_id: &str,
        time: u64,
        signature: &[u8],
        epoch: [u8; 32],
    ) -> Result<(), OwnerAuthError> {
        let (approve, run) = match action {
            OwnerAction::ApproveRun(run) => (ApproveAction::Approve, run),
            OwnerAction::ApproveAndRemember(run) => (ApproveAction::ApproveAndRemember, run),
            _ => return Err(OwnerAuthError::CompanionUnsupported),
        };
        if !valid_device_id(device_id) {
            return Err(OwnerAuthError::CompanionRejected);
        }
        let keys = {
            let guard = self.vault.lock().unwrap_or_else(PoisonError::into_inner);
            match guard.as_ref() {
                Some(vault) if !vault.is_locked() && vault.epoch() == epoch => vault
                    .companion_device_keys(device_id)
                    .map_err(|error| OwnerAuthError::Other(error.to_string()))?,
                _ => return Err(OwnerAuthError::SessionChanged),
            }
        };
        let Some(keys) = keys else {
            return Err(OwnerAuthError::CompanionRejected);
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs());
        if time.saturating_add(PROOF_LIFETIME.as_secs()) < now
            || time > now.saturating_add(COMPANION_FUTURE_SLACK)
        {
            return Err(OwnerAuthError::CompanionStale);
        }
        let Some(text) = approve_string(device_id, approve, run.id, &run_digest_hex(run), time)
        else {
            return Err(OwnerAuthError::CompanionRejected);
        };
        if verify_ecdsa(&keys.approval_key, text.as_bytes(), signature) {
            Ok(())
        } else {
            Err(OwnerAuthError::CompanionRejected)
        }
    }

    /// Verify the signature of an answer through the relay (relay-questions-v1 section
    /// 12.4): the live trusted device from the vault in the session `epoch`, the time,
    /// and the signature over the answer string that the gate rebuilds from `action` and
    /// the digest v2 of its run. Only the answers of a waiting question make a proof.
    fn check_remote(
        &self,
        action: &OwnerAction,
        answer: &RemoteAnswer<'_>,
        epoch: [u8; 32],
    ) -> Result<(), OwnerAuthError> {
        let (choice, run) = remote_choice(action, answer.correction_of)?;
        let device = {
            let guard = self.vault.lock().unwrap_or_else(PoisonError::into_inner);
            match guard.as_ref() {
                Some(vault) if !vault.is_locked() && vault.epoch() == epoch => vault
                    .answering_device(answer.device_uuid)
                    .map_err(|error| OwnerAuthError::Other(error.to_string()))?,
                _ => return Err(OwnerAuthError::SessionChanged),
            }
        };
        let Some(device) = device else {
            return Err(OwnerAuthError::RemoteRejected);
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs());
        verify_remote_answer(
            &device,
            answer.team_id,
            answer.qid,
            &choice,
            &question_digest_v2_hex(run),
            answer.time,
            answer.signature,
            now,
        )
    }

    /// Verify the signature of an action of the feed (relay-feed-v1 section 9.5 step 8):
    /// only the removal of a `never` or `always_ask` exception, whose agent and kind are
    /// the signed ones and whose item has the signed UUID; the live trusted device from
    /// the vault in the session `epoch`; the team (the questions team of the vault) and
    /// the target (the trusted device of this Mac in it), rebuilt from the vault and not
    /// taken from the caller; a v2 action (a v1 action signs ids only and is refused),
    /// whose `names` are among those rebuilt from the vault's agent, item, and this Mac
    /// (`feed::names_in_vault`); the window; and the
    /// signature of its answer key over the action string. Only this action makes a proof through `RemoteAction`,
    /// and no other remote check makes a proof for it.
    fn check_remote_action(
        &self,
        action: &OwnerAction,
        signed: &crate::questions::feed::RemovalAction,
        signature: &[u8],
        epoch: [u8; 32],
    ) -> Result<(), OwnerAuthError> {
        let OwnerAction::RemoveAgentException {
            agent_id,
            item_id,
            kind,
        } = action
        else {
            return Err(OwnerAuthError::RemoteUnsupported);
        };
        if *kind == ExceptionKind::Only {
            return Err(OwnerAuthError::RemoteUnsupported);
        }
        if signed.agent_id != *agent_id || signed.kind != *kind {
            return Err(OwnerAuthError::RemoteRejected);
        }
        let other = |error: crate::vault::VaultError| OwnerAuthError::Other(error.to_string());
        let (device, item_uuid, team_id, me, names) = {
            let guard = self.vault.lock().unwrap_or_else(PoisonError::into_inner);
            match guard.as_ref() {
                Some(vault) if !vault.is_locked() && vault.epoch() == epoch => {
                    // The team and this Mac come from the vault, never from the caller:
                    // the questions team of the vault and the trusted device of this Mac
                    // in it.
                    let membership =
                        crate::relay::membership::questions_membership(vault).map_err(other)?;
                    let me = match &membership {
                        Some(membership) => {
                            crate::relay::membership::this_device(vault, membership)
                                .map_err(other)?
                        }
                        None => None,
                    };
                    // The names of the agent, the item, and this Mac, from the vault.
                    let names = match &me {
                        Some(me) => crate::questions::feed::names_in_vault(
                            vault, *agent_id, *item_id, &me.uuid,
                        )
                        .map_err(other)?,
                        None => None,
                    };
                    (
                        vault.answering_device(&signed.by).map_err(other)?,
                        vault.item_uuid(*item_id).map_err(other)?,
                        membership.map(|membership| membership.team_id),
                        me.map(|me| me.uuid),
                        names,
                    )
                }
                _ => return Err(OwnerAuthError::SessionChanged),
            }
        };
        let Some(device) = device else {
            return Err(OwnerAuthError::RemoteRejected);
        };
        if item_uuid.as_deref() != Some(signed.item_uuid.as_str())
            || team_id.as_deref() != Some(signed.team_id.as_str())
            || me.as_deref() != Some(signed.to.as_str())
        {
            return Err(OwnerAuthError::RemoteRejected);
        }
        // Only a v2 action gives authority back, and it signs the names the owner saw:
        // they must be this Mac's names. A v1 action signs ids only.
        let Some(signed_names) = &signed.names else {
            return Err(OwnerAuthError::RemoteRejected);
        };
        if !names.is_some_and(|names| names.contains(signed_names)) {
            return Err(OwnerAuthError::RemoteRejected);
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs());
        verify_remote_action(&device, signed, signature, now)
    }

    /// The path and the epoch of the unlocked vault. The vault mutex is held only here.
    /// The check of an action of [`OwnerAction::allowed_without_vault`] while no vault is
    /// unlocked: Touch ID, or system authentication on Linux; no vault holds a passphrase
    /// to check, and no other device answers it. The proof is bound to the epoch of the
    /// start-screen session, which must be the same after the check, still with no vault.
    /// It seeds no window of later checks.
    fn authorize_without_vault(
        &self,
        action: OwnerAction,
        check: OwnerCheck,
        cancel: Option<&AuthCancel>,
    ) -> Result<OwnerProof, OwnerAuthError> {
        let cancelled = || cancel.is_some_and(AuthCancel::is_cancelled);
        let start_epoch = || self.start.as_ref().and_then(|start| start());
        let Some(epoch) = start_epoch() else {
            return Err(OwnerAuthError::VaultLocked);
        };
        if cancelled() {
            return Err(OwnerAuthError::Cancelled);
        }
        let method = check.method();
        match check {
            OwnerCheck::TouchId => {
                let Some(helper) = &self.touch_id else {
                    return Err(OwnerAuthError::TouchIdUnavailable {
                        detail: "this build has no Touch ID helper.".to_owned(),
                    });
                };
                authenticate_local(
                    helper.as_ref(),
                    &action.reason(),
                    action.touch_id_title(),
                    cancel,
                )?;
            }
            #[cfg(target_os = "linux")]
            OwnerCheck::Polkit => {
                crate::native::linux::authenticate(cancel)
                    .map_err(|_| OwnerAuthError::Other(NO_VAULT_TO_CONFIRM.to_owned()))?;
            }
            OwnerCheck::Passphrase(_) => {
                return Err(OwnerAuthError::Other(NO_VAULT_TO_CONFIRM.to_owned()));
            }
            _ => return Err(OwnerAuthError::RemoteUnsupported),
        }
        if cancelled() {
            return Err(OwnerAuthError::Cancelled);
        }
        if self.session().is_ok() || start_epoch() != Some(epoch) {
            return Err(OwnerAuthError::SessionChanged);
        }
        Ok(OwnerProof::issue(action, method, epoch))
    }

    fn session(&self) -> Result<(PathBuf, [u8; 32]), OwnerAuthError> {
        let guard = self.vault.lock().unwrap_or_else(PoisonError::into_inner);
        match guard.as_ref() {
            Some(vault) if !vault.is_locked() => Ok((vault.path().to_path_buf(), vault.epoch())),
            _ => Err(OwnerAuthError::VaultLocked),
        }
    }
}

fn authenticate_local(
    authenticator: &dyn LocalAuthenticator,
    reason: &str,
    title: &str,
    cancel: Option<&AuthCancel>,
) -> Result<(), OwnerAuthError> {
    let owned_cancel;
    let cancel = match cancel {
        Some(cancel) => cancel,
        None => {
            owned_cancel = AuthCancel::new();
            &owned_cancel
        }
    };
    authenticator
        .authenticate(reason, title, cancel)
        .map_err(from_native)
}

/// The parts of [`OwnerCheck::Remote`] for the check.
struct RemoteAnswer<'a> {
    device_uuid: &'a str,
    team_id: &'a str,
    qid: &'a str,
    time: u64,
    signature: &'a [u8],
    correction_of: Option<&'a PendingRun>,
}

/// The answer of `action` and the run whose digest it signs. `RemoteUnsupported` for an
/// action that a remote device cannot take, or a correction for an item that the waiting
/// question does not offer to correct.
fn remote_choice<'a>(
    action: &'a OwnerAction,
    correction_of: Option<&'a PendingRun>,
) -> Result<(Choice, &'a PendingRun), OwnerAuthError> {
    match action {
        OwnerAction::ApproveRun(run) => Ok((Choice::ApproveOnce, run)),
        OwnerAction::ApproveAndEvaluate { .. } | OwnerAction::ApproveProgram(_) => {
            Err(OwnerAuthError::RemoteUnsupported)
        }
        OwnerAction::ApproveInProject {
            run,
            project,
            action,
            duration: AnswerDuration::Always,
        } => Ok((
            Choice::ApproveInProject {
                action: *action,
                project_key: project.key.clone(),
            },
            run,
        )),
        OwnerAction::AllowProduction {
            run,
            project,
            action,
            duration: AnswerDuration::Always,
        } => Ok((
            Choice::AllowProduction {
                action: *action,
                project_key: project.key.clone(),
            },
            run,
        )),
        OwnerAction::ChangeItemRules { item_id } => {
            let run = correction_of.ok_or(OwnerAuthError::RemoteUnsupported)?;
            let choice = Choice::CorrectEnvironment {
                item_id: *item_id,
                environment: RemoteEnvironment::Development,
            };
            if choice.valid_for(&run.question) {
                Ok((choice, run))
            } else {
                Err(OwnerAuthError::RemoteUnsupported)
            }
        }
        _ => Err(OwnerAuthError::RemoteUnsupported),
    }
}

/// The key of `device` that signs `choice` (relay-questions-v1 section 5.3): the answer
/// key of an iPhone for an answer that needs the owner check, else the relay key
/// (`sign_key`). `None`: an iPhone without an answer key, and an Apple Watch for every
/// answer: a watch answers access requests only (ADR 0039 §3).
pub fn remote_key<'a>(device: &'a TrustedDevice, choice: &Choice) -> Option<&'a [u8]> {
    match device.kind {
        TrustedDeviceKind::Watch => None,
        TrustedDeviceKind::Iphone if choice.needs_owner_check() => device.answer_key.as_deref(),
        TrustedDeviceKind::Iphone | TrustedDeviceKind::Mac => Some(device.sign_key.as_slice()),
    }
}

/// Verify an answer through the relay at the time `now` (relay-questions-v1 sections
/// 12.3 step 7 and 12.4): `now - 60 <= time <= now + 60`, then the signature over the
/// answer string rebuilt from the device, the team, the question, `choice`, `digest`, and
/// `time`, with the key of [`remote_key`]. A signature by the other key of the device is
/// invalid. An Apple Watch is refused for every answer, as an unknown device is (ADR
/// 0039 §3).
#[allow(clippy::too_many_arguments)]
pub fn verify_remote_answer(
    device: &TrustedDevice,
    team_id: &str,
    qid: &str,
    choice: &Choice,
    digest: &str,
    time: u64,
    signature: &[u8],
    now: u64,
) -> Result<(), OwnerAuthError> {
    if device.kind == TrustedDeviceKind::Watch {
        return Err(OwnerAuthError::RemoteRejected);
    }
    if time.saturating_add(PROOF_LIFETIME.as_secs()) < now
        || time > now.saturating_add(REMOTE_FUTURE_SLACK)
    {
        return Err(OwnerAuthError::RemoteStale);
    }
    let Some(text) = answer_string(&device.uuid, team_id, qid, choice, digest, time) else {
        return Err(OwnerAuthError::RemoteRejected);
    };
    let Some(key) = remote_key(device, choice) else {
        return Err(OwnerAuthError::RemoteRejected);
    };
    if verify_ecdsa(key, text.as_bytes(), signature) {
        Ok(())
    } else {
        Err(OwnerAuthError::RemoteRejected)
    }
}

/// Verify an action of the feed at the time `now` (relay-feed-v1 sections 9.1, 9.4, and
/// 9.5 step 8): `now - 60 <= time <= now + 60`, then the signature over the action
/// string rebuilt from `signed` with the key of its kind: the answer key (Face ID) of an
/// iPhone for the removal of a `never` or `always_ask` row, its relay key (`sign_key`)
/// for an `only` row. A Mac and an Apple Watch (ADR 0039 §3) are no senders in v1, and a
/// signature by the other key of the device is invalid.
pub fn verify_remote_action(
    device: &TrustedDevice,
    signed: &crate::questions::feed::RemovalAction,
    signature: &[u8],
    now: u64,
) -> Result<(), OwnerAuthError> {
    if !crate::questions::feed::in_window(signed.time, now) {
        return Err(OwnerAuthError::RemoteStale);
    }
    // Only an iPhone: a Mac and a watch row are refused for every action.
    if device.kind != TrustedDeviceKind::Iphone || device.uuid != signed.by {
        return Err(OwnerAuthError::RemoteRejected);
    }
    let key = if signed.gives_authority() {
        device.answer_key.as_deref()
    } else {
        Some(device.sign_key.as_slice())
    };
    let (Some(key), Some(text)) = (key, signed.string()) else {
        return Err(OwnerAuthError::RemoteRejected);
    };
    if verify_ecdsa(key, text.as_bytes(), signature) {
        Ok(())
    } else {
        Err(OwnerAuthError::RemoteRejected)
    }
}

#[cfg(test)]
mod evaluation_tests {
    use super::*;

    #[test]
    fn mail_task_consent_is_exact_local_and_never_reused() {
        let action = OwnerAction::ActivateMailTask {
            scope_id: "synthetic-task".into(),
            scope_digest: "a".repeat(64),
        };
        assert!(action.needs_fresh_local_check());
        #[cfg(feature = "host")]
        assert!(!LocalWindowSource::LocalOwner.permits(&action));
        assert!(matches!(
            remote_choice(&action, None),
            Err(OwnerAuthError::RemoteUnsupported)
        ));
        let proof = OwnerProof::issue(action.clone(), CheckMethod::Passphrase, [1; 32]);
        assert_eq!(proof.check(&action, &[1; 32]), Ok(()));
        assert_eq!(
            proof.check(&action, &[2; 32]),
            Err(ProofRefusal::OtherSession)
        );
        for other in [
            OwnerAction::ActivateMailTask {
                scope_id: "another-task".into(),
                scope_digest: "a".repeat(64),
            },
            OwnerAction::ActivateMailTask {
                scope_id: "synthetic-task".into(),
                scope_digest: "b".repeat(64),
            },
        ] {
            assert_eq!(
                proof.check(&other, &[1; 32]),
                Err(ProofRefusal::WrongAction)
            );
        }
    }

    #[cfg(feature = "host")]
    #[test]
    fn global_owner_source_removes_sensitive_action_exclusions() {
        for action in [
            OwnerAction::BackupVault {
                path: "/tmp/synthetic.backup".into(),
            },
            OwnerAction::ExportDecisions,
            OwnerAction::RegisterAgent {
                name: "Synthetic".into(),
            },
            OwnerAction::RegisterSetupAgent {
                name: "Synthetic".into(),
            },
            OwnerAction::ChangeOwnerFrequency {
                old: super::super::OwnerFrequency::EveryTime,
                new: super::super::OwnerFrequency::OneHour,
            },
            OwnerAction::Reveal { item_id: 1 },
            OwnerAction::CliCode {
                item_id: 1,
                field: "otp".into(),
                copy: false,
            },
            OwnerAction::ShowCode {
                item_id: 1,
                field: "otp".into(),
            },
            OwnerAction::CopyCode {
                item_id: 1,
                field: "otp".into(),
            },
            OwnerAction::CopyField {
                item_id: 1,
                field: "password".into(),
                revision: 1,
            },
            OwnerAction::RemovePasskey {
                item_id: 1,
                revision: 1,
            },
            OwnerAction::DeleteItem {
                item_id: 1,
                revision: 1,
            },
            OwnerAction::RemoveOwnerAnswer { answer_id: 1 },
            OwnerAction::ChangeGrant {
                agent_id: 1,
                item_id: 1,
            },
            OwnerAction::ChangeGrants {
                agent_id: 1,
                item_ids: vec![1],
            },
            OwnerAction::ShowAllCredentials { agent_id: 1 },
            OwnerAction::ChangeRule {
                agent_id: 1,
                item_id: 1,
            },
            OwnerAction::ChangeItemRules { item_id: 1 },
            OwnerAction::RotateToken { agent_id: 1 },
            OwnerAction::ConnectAgent {
                agent_id: 1,
                show_all: true,
            },
            OwnerAction::ChangeTokenLifetime,
            OwnerAction::ChangeCalibration { level: 80 },
            OwnerAction::PromoteModel {
                candidate_id: 1,
                version: "synthetic".into(),
            },
            OwnerAction::RollbackModel { activation_id: 1 },
            OwnerAction::BindVariables {
                variables: vec![(1, "KEY".into())],
            },
            OwnerAction::PairCompanion {
                device_id: "synthetic".into(),
                device_name: "Synthetic".into(),
                request_key: vec![1; 65],
                approval_key: vec![2; 65],
            },
            OwnerAction::ConfirmSyncDevice {
                link_id: 1,
                device_name: "Synthetic".into(),
                public_key: vec![1; 65],
            },
            OwnerAction::EnableRelayQuestions {
                relay_url: "https://example.invalid".into(),
                team_id: None,
            },
            OwnerAction::SetTailnetRoute { on: true },
            // The policy of the two actions that it covers.
            OwnerAction::PairWithThisMac { team_id: None },
            OwnerAction::AllowConnect {
                id: "cr_synthetic".into(),
                client_name: "Grok Bot".into(),
                code: "K7Q-4MD".into(),
                redirect_host: "grok.example".into(),
            },
            OwnerAction::TurnOnRemoteAccess,
        ] {
            assert!(LocalWindowSource::LocalOwner.permits(&action), "{action:?}");
        }
        // A new remote agent always asks again (review 0.5.16).
        let remote = OwnerAction::AddRemoteAgent {
            name: "Grok Bot".into(),
            days: 90,
        };
        assert!(!LocalWindowSource::LocalOwner.permits(&remote));
        // A command-line session is a bearer token: always a fresh local check.
        assert!(OwnerAction::OpenCliSession.needs_fresh_local_check());
        for source in [
            LocalWindowSource::LocalOwner,
            LocalWindowSource::BrowserDebuggingClick,
            LocalWindowSource::BrowserGesture,
            LocalWindowSource::AutoFill,
            LocalWindowSource::AllowOnceClick,
            LocalWindowSource::DevelopmentClick,
        ] {
            assert!(!source.permits(&OwnerAction::OpenCliSession));
        }
    }

    /// The owner allows exact keys (connect-requests-v1 section 5): a proof for one key never
    /// allows another device with the same name, and the owner window never covers it.
    #[test]
    fn allowed_requests_are_proved_for_their_exact_keys() {
        let allow = |sign: u8, answer: u8, account: u8| OwnerAction::AllowRequests {
            team_id: None,
            device_name: "Synthetic iPhone".into(),
            kind: crate::vault::TrustedDeviceKind::Iphone,
            sign_key: vec![sign; 65],
            answer_key: Some(vec![answer; 65]),
            account_key: vec![account; 65],
        };
        let action = allow(1, 2, 3);
        let epoch = [7; 32];
        let proof = OwnerProof::issue_for_test(action.clone(), epoch, Instant::now());
        assert_eq!(proof.check(&action, &epoch), Ok(()));
        for other in [allow(9, 2, 3), allow(1, 9, 3), allow(1, 2, 9)] {
            assert_eq!(proof.check(&other, &epoch), Err(ProofRefusal::WrongAction));
        }
        for action in [
            action,
            OwnerAction::TurnOnRequests {
                device_uuid: "synthetic".into(),
                device_name: "Synthetic".into(),
            },
            OwnerAction::MoveRequests {
                hosted_team: "t_7k2m5q4x3c".into(),
                devices: vec![("synthetic".into(), vec![1; 65])],
            },
        ] {
            assert!(action.needs_fresh_local_check());
            assert!(!LocalWindowSource::LocalOwner.permits(&action));
            assert!(!action.reason().is_empty());
        }
    }

    /// An ask through Apassy Connect names no relay, and its proof is for this account and this
    /// team only. The words of a self-hosted relay stay.
    #[test]
    fn an_ask_for_requests_is_proved_for_its_account_and_names_no_relay() {
        let ask = |origin: &str, account: &str, team: Option<&str>| OwnerAction::AskRequests {
            origin: origin.into(),
            account_id: account.into(),
            team_id: team.map(Into::into),
        };
        let (origin, team) = ("https://connect.example.invalid", Some("t_7k2m5q4x3c"));
        let action = ask(origin, "acc_synthetic", team);
        for text in [action.reason(), action.touch_id_title().to_owned()] {
            let text = text.to_ascii_lowercase();
            for word in ["relay", "tailscale", "://"] {
                assert!(!text.contains(word), "{text}");
            }
        }
        let relay = OwnerAction::EnableRelayQuestions {
            relay_url: origin.into(),
            team_id: team.map(Into::into),
        };
        assert_eq!(
            relay.reason(),
            "send the questions of this vault through the relay"
        );
        assert_eq!(
            LocalWindowSource::LocalOwner.permits(&action),
            LocalWindowSource::LocalOwner.permits(&relay)
        );
        let epoch = [7; 32];
        let proof = OwnerProof::issue_for_test(action.clone(), epoch, Instant::now());
        assert_eq!(proof.check(&action, &epoch), Ok(()));
        for other in [
            relay,
            ask("https://other.example.invalid", "acc_synthetic", team),
            ask(origin, "acc_other", team),
            ask(origin, "acc_synthetic", None),
        ] {
            assert_eq!(proof.check(&other, &epoch), Err(ProofRefusal::WrongAction));
        }
    }

    /// The proof of a pairing with this Mac names the team that it replaces, and never
    /// confirms a device.
    #[test]
    fn a_pairing_with_this_mac_is_proved_for_its_team_only() {
        let action = OwnerAction::PairWithThisMac {
            team_id: Some("t_7k2m5q4x3c".into()),
        };
        assert!(action.reason().contains("over Tailscale or Apassy Connect"));
        assert!(action.touch_id_title().starts_with("Add an iPhone to this"));
        let epoch = [7; 32];
        let proof = OwnerProof::issue_for_test(action.clone(), epoch, Instant::now());
        assert_eq!(proof.check(&action, &epoch), Ok(()));
        for other in [
            OwnerAction::PairWithThisMac { team_id: None },
            OwnerAction::PairWithThisMac {
                team_id: Some("t_7k2m5q4x3d".into()),
            },
            OwnerAction::EnableRelayQuestions {
                relay_url: "https://example.invalid".into(),
                team_id: None,
            },
            OwnerAction::ConfirmSyncDevice {
                link_id: 1,
                device_name: "Synthetic".into(),
                public_key: vec![1; 65],
            },
        ] {
            assert_eq!(proof.check(&other, &epoch), Err(ProofRefusal::WrongAction));
        }
        assert_eq!(
            proof.check(&action, &[8; 32]),
            Err(ProofRefusal::OtherSession)
        );
    }

    #[cfg(feature = "host")]
    #[test]
    fn a_transfer_needs_a_fresh_check_for_its_exact_plan() {
        let transfer = |digest: &str, finishes_earlier| OwnerAction::TransferItem {
            digest: digest.into(),
            title: "Mail\n\"x\"".into(),
            source: "Personal".into(),
            destination: "Work".into(),
            finishes_earlier,
        };
        let action = transfer("aa", false);
        assert!(action.needs_fresh_local_check());
        assert!(!LocalWindowSource::LocalOwner.permits(&action));
        assert_eq!(
            action.reason(),
            "move \"Mailx\" with every secret from \"Personal\" to \"Work\""
        );
        assert_eq!(
            transfer("aa", true).reason(),
            "delete \"Mailx\" from \"Personal\"; its copy is in \"Work\""
        );
        let epoch = [7; 32];
        let proof = OwnerProof::issue_for_test(action.clone(), epoch, Instant::now());
        assert_eq!(proof.check(&action, &epoch), Ok(()));
        for other in [
            transfer("bb", false),
            transfer("aa", true),
            OwnerAction::DeleteItem {
                item_id: 1,
                revision: 1,
            },
        ] {
            assert_eq!(proof.check(&other, &epoch), Err(ProofRefusal::WrongAction));
        }
        assert_eq!(
            proof.check(&action, &[8; 32]),
            Err(ProofRefusal::OtherSession)
        );
    }

    /// A member's own leave reads as a leave in the Touch ID prompt and the activity log;
    /// an organizer's removal of another member names the person.
    #[test]
    fn a_members_own_leave_reads_as_a_leave() {
        let change = |member: &str| OwnerAction::ChangeConnectGroup {
            account_id: "acc_k7m2q4x3ca".into(),
            group_id: "grp_f4m6n2p7qa".into(),
            change: ConnectGroupChange::RemoveMember {
                account_id: member.into(),
                name: "Ola".into(),
            },
        };
        assert_eq!(
            change("acc_k7m2q4x3ca").reason(),
            "leave your Apassy Connect family or team"
        );
        assert_eq!(
            change("acc_m3n5p7q2rb").reason(),
            "remove \"Ola\" from your Apassy Connect family or team"
        );
    }

    /// The Apassy Connect account actions (plan s7 M1) always need a fresh check on this
    /// Mac: the global window never covers them, no phone or other Mac makes them, and
    /// their texts name the device and the words without passing the Touch ID limit.
    #[test]
    fn connect_account_actions_need_a_fresh_local_check() {
        let long = "N".repeat(200);
        for action in [
            OwnerAction::ConfirmConnectDevice {
                account_id: "acc_k7m2q4x3ca".into(),
                join_id: 4,
                device_name: long.clone(),
                public_key: vec![4; 65],
                words: "blaze cable flute board seal tiger".into(),
            },
            OwnerAction::RevokeConnectDevice {
                account_id: "acc_k7m2q4x3ca".into(),
                device_id: "dev_p4n6r2t7bc".into(),
                device_name: long.clone(),
                fingerprint: "1a2b 3c4d 5e6f".into(),
            },
            OwnerAction::DeleteConnectAccount {
                account_id: "acc_k7m2q4x3ca".into(),
            },
            OwnerAction::NewRecoveryCode {
                account_id: "acc_k7m2q4x3ca".into(),
            },
            OwnerAction::RecoverConnectAccount {
                account_id: "acc_k7m2q4x3ca".into(),
            },
            OwnerAction::ChangeConnectGroup {
                account_id: "acc_k7m2q4x3ca".into(),
                group_id: "grp_f4m6n2p7qa".into(),
                change: ConnectGroupChange::ConfirmMember {
                    account_id: "acc_m3n5p7q2rb".into(),
                    name: long.clone(),
                },
            },
            OwnerAction::ChangeConnectGroup {
                account_id: "acc_k7m2q4x3ca".into(),
                group_id: "grp_f4m6n2p7qa".into(),
                change: ConnectGroupChange::SetSeats { quantity: 6 },
            },
            OwnerAction::DeleteVaultStore {
                team_id: "t".repeat(32),
            },
            OwnerAction::TakeDepartedCopy {
                team_id: "t".repeat(32),
                version: 7,
                head: "a".repeat(64),
                replace: false,
            },
            OwnerAction::TakeDepartedCopy {
                team_id: "t".repeat(32),
                version: 7,
                head: "a".repeat(64),
                replace: true,
            },
            OwnerAction::UseRelayCopy {
                team_id: "t".repeat(32),
                version: 7,
                head: "a".repeat(64),
            },
            OwnerAction::AddStoreDevice {
                team_id: "t".repeat(32),
                device_id: "dev_p4n6r2t7bc".into(),
                account_id: "acc_m3n5p7q2rb".into(),
            },
            OwnerAction::ShareConnectVault {
                account_id: "acc_k7m2q4x3ca".into(),
                peer_account: "acc_m3n5p7q2rb".into(),
                peer_name: long.clone(),
                peer_hint: "Ola".into(),
                fingerprint: "1a2b 3c4d 5e6f".into(),
                team_id: "t_7k2m5q4x3c".into(),
                vault_name: long.clone(),
                words: "blaze cable flute board seal tiger".into(),
                entries: Vec::new(),
            },
            OwnerAction::ShareConnectVault {
                account_id: "acc_k7m2q4x3ca".into(),
                peer_account: "acc_m3n5p7q2rb".into(),
                peer_name: long.clone(),
                peer_hint: "Ola".into(),
                fingerprint: "1a2b 3c4d 5e6f".into(),
                team_id: "t_7k2m5q4x3c".into(),
                vault_name: long.clone(),
                words: String::new(),
                entries: Vec::new(),
            },
            OwnerAction::AcceptConnectShare {
                account_id: "acc_m3n5p7q2rb".into(),
                peer_account: "acc_k7m2q4x3ca".into(),
                peer_name: long.clone(),
                peer_hint: "Rafal".into(),
                fingerprint: "1a2b 3c4d 5e6f".into(),
                words: "blaze cable flute board seal tiger".into(),
                entries: Vec::new(),
            },
            OwnerAction::RepinConnectPeer {
                account_id: "acc_k7m2q4x3ca".into(),
                peer_account: "acc_m3n5p7q2rb".into(),
                peer_name: long.clone(),
                peer_hint: "Ola".into(),
                old_fingerprint: "9a8b 7c6d 5e4f".into(),
                fingerprint: "1a2b 3c4d 5e6f".into(),
                words: "blaze cable flute board seal tiger".into(),
                ends: vec![long.clone()],
                team_id: Some("t_7k2m5q4x3c".into()),
                vault_name: Some(long.clone()),
                entries: Vec::new(),
            },
            OwnerAction::JoinConnectShare {
                account_id: "acc_m3n5p7q2rb".into(),
                peer_account: "acc_k7m2q4x3ca".into(),
                peer_name: long.clone(),
                peer_hint: "Rafal".into(),
                fingerprint: "1a2b 3c4d 5e6f".into(),
                team_id: "t_7k2m5q4x3c".into(),
                vault_name: long.clone(),
                entries: Vec::new(),
                vault_hint: long.clone(),
            },
            OwnerAction::EndConnectShare {
                account_id: "acc_k7m2q4x3ca".into(),
                peer_account: "acc_m3n5p7q2rb".into(),
                peer_name: long.clone(),
                peer_hint: "Ola".into(),
                fingerprint: "1a2b 3c4d 5e6f".into(),
                team_id: "t_7k2m5q4x3c".into(),
                vault_name: long.clone(),
                leave: false,
                entries: Vec::new(),
            },
            OwnerAction::EndConnectShare {
                account_id: "acc_m3n5p7q2rb".into(),
                peer_account: "acc_k7m2q4x3ca".into(),
                peer_name: long.clone(),
                peer_hint: "Rafal".into(),
                fingerprint: "1a2b 3c4d 5e6f".into(),
                team_id: "t_7k2m5q4x3c".into(),
                vault_name: long.clone(),
                leave: true,
                entries: Vec::new(),
            },
            OwnerAction::ClaimConnectStore {
                account_id: "acc_k7m2q4x3ca".into(),
                team_id: "t_7k2m5q4x3c".into(),
                vault_name: long.clone(),
                people: vec![long.clone()],
                entries: Vec::new(),
            },
            OwnerAction::TakeCopyWithoutHistory {
                team_id: "t_7k2m5q4x3c".into(),
                version: 7,
                head: "a".repeat(64),
            },
        ] {
            assert!(action.needs_fresh_local_check(), "{action:?}");
            #[cfg(feature = "host")]
            assert!(
                !LocalWindowSource::LocalOwner.permits(&action),
                "{action:?}"
            );
            assert!(matches!(
                remote_choice(&action, None),
                Err(OwnerAuthError::RemoteUnsupported)
            ));
            let reason = action.reason();
            assert!(reason.chars().count() <= MAX_REASON_CHARS, "{reason}");
            assert!(reason.contains("Apassy Connect"), "{reason}");
            assert_ne!(action.touch_id_title(), "Confirm with Touch ID");
        }
        let connect =
            |join_id: u64, public_key: Vec<u8>, words: &str| OwnerAction::ConfirmConnectDevice {
                account_id: "acc_k7m2q4x3ca".into(),
                join_id,
                device_name: "iPhone".into(),
                public_key,
                words: words.into(),
            };
        let confirm = connect(4, vec![4; 65], "blaze cable flute board seal tiger");
        assert!(
            confirm
                .reason()
                .ends_with("both devices show: blaze cable flute board seal tiger")
        );
        // Another join, key, or set of words is another action.
        let confirm_with =
            |join_id: u64, public_key: Vec<u8>, words: &str| OwnerAction::ConfirmConnectDevice {
                account_id: "acc_k7m2q4x3ca".into(),
                join_id,
                device_name: "iPhone".into(),
                public_key,
                words: words.into(),
            };
        for other in [
            confirm_with(5, vec![4; 65], "blaze cable flute board seal tiger"),
            confirm_with(4, vec![5; 65], "blaze cable flute board seal tiger"),
            confirm_with(4, vec![4; 65], "blaze cable flute board seal tile"),
        ] {
            assert_ne!(other, confirm);
        }
        // The copy of a device that left: another head, or the other choice, is another
        // action.
        let departed = |version: u64, head: &str, replace: bool| OwnerAction::TakeDepartedCopy {
            team_id: "t_abcdefgh23".into(),
            version,
            head: head.into(),
            replace,
        };
        let take = departed(7, "aa", false);
        for other in [
            departed(8, "aa", false),
            departed(7, "ab", false),
            departed(7, "aa", true),
        ] {
            assert_ne!(other, take);
        }
    }

    /// ADR 0046: saving a project answer from History always shows the owner check
    /// with its text, and no phone can give it.
    #[test]
    fn remembering_an_answer_always_asks_again_and_no_phone_can_make_it() {
        let answer = |item_id: u64, key: &str, action: ActionKind, codes: bool| {
            OwnerAction::RememberAnswer {
                decision_id: 7,
                item_id,
                project_key: key.to_owned(),
                project_label: "apassy".into(),
                action,
                codes,
            }
        };
        let key = "/synthetic/apassy/.git";
        let remember = |codes: bool| answer(3, key, ActionKind::Change, codes);
        for action in [remember(false), remember(true)] {
            assert!(action.needs_fresh_local_check(), "{action:?}");
            #[cfg(feature = "host")]
            assert!(
                !LocalWindowSource::LocalOwner.permits(&action),
                "{action:?}"
            );
            assert!(matches!(
                remote_choice(&action, None),
                Err(OwnerAuthError::RemoteUnsupported)
            ));
            let reason = action.reason();
            assert!(reason.contains("\"apassy\""), "{reason}");
            assert!(reason.contains("for all agents"), "{reason}");
            assert!(reason.chars().count() <= MAX_REASON_CHARS, "{reason}");
            assert_ne!(action.touch_id_title(), "Confirm with Touch ID");
        }
        assert_eq!(
            remember(false).reason(),
            "allow changes in \"apassy\" for all agents, without asking"
        );
        assert_eq!(
            remember(true).reason(),
            "allow changes with one-time codes in \"apassy\" for all agents, without asking"
        );
        // Each field is part of the action: a proof for one answer is no proof for another.
        let base = remember(false);
        for other in [
            remember(true),
            answer(4, key, ActionKind::Change, false),
            answer(3, "/synthetic/other/.git", ActionKind::Change, false),
            answer(3, key, ActionKind::Deploy, false),
            OwnerAction::ChangeItemRules { item_id: 3 },
        ] {
            assert_ne!(other, base);
        }
    }

    #[cfg(feature = "host")]
    #[test]
    fn browser_debugging_approval_and_trust_use_the_global_owner_source() {
        let identity = crate::browser::trust::InstanceIdentity {
            bundle_id: "net.imput.helium".into(),
            team_id: "S4Q33XPHB4".into(),
            user_data_root: "/tmp/synthetic".into(),
            debugging: "9223".into(),
            unsafe_switches: vec!["remote-debugging-port".into()],
        };
        for scope in [
            None,
            Some(crate::browser::bypass::BypassScope::Once),
            Some(crate::browser::bypass::BypassScope::FiveMinutes),
        ] {
            let action = OwnerAction::BrowserDebugging {
                identity: identity.clone(),
                scope,
                binding: None,
            };
            assert!(LocalWindowSource::LocalOwner.permits(&action));
            assert!(LocalWindowSource::BrowserDebuggingClick.permits(&action));
            assert!(!LocalWindowSource::BrowserGesture.permits(&action));
            assert!(matches!(
                remote_choice(&action, None),
                Err(OwnerAuthError::RemoteUnsupported)
            ));
        }
        assert!(
            !LocalWindowSource::BrowserDebuggingClick.permits(&OwnerAction::Reveal { item_id: 1 })
        );
    }

    #[cfg(feature = "host")]
    #[test]
    fn question_development_source_and_proof_are_exact() {
        let action = OwnerAction::QuestionDevelopment {
            run_id: 11,
            item_id: 7,
        };
        assert!(LocalWindowSource::DevelopmentClick.permits(&action));
        assert!(LocalWindowSource::LocalOwner.permits(&action));
        for source in [
            LocalWindowSource::AllowOnceClick,
            LocalWindowSource::BrowserGesture,
            LocalWindowSource::AutoFill,
        ] {
            assert!(!source.permits(&action));
        }
        assert!(
            !LocalWindowSource::DevelopmentClick
                .permits(&OwnerAction::ChangeItemRules { item_id: 7 })
        );
        assert!(matches!(
            remote_choice(&action, None),
            Err(OwnerAuthError::RemoteUnsupported)
        ));
        let proof = OwnerProof::issue_for_test(action.clone(), [1; 32], Instant::now());
        assert_eq!(proof.check(&action, &[1; 32]), Ok(()));
        for other in [
            OwnerAction::QuestionDevelopment {
                run_id: 12,
                item_id: 7,
            },
            OwnerAction::QuestionDevelopment {
                run_id: 11,
                item_id: 8,
            },
            OwnerAction::ChangeItemRules { item_id: 7 },
        ] {
            assert_eq!(
                proof.check(&other, &[1; 32]),
                Err(ProofRefusal::WrongAction)
            );
        }
    }

    #[test]
    fn changing_delivery_needs_the_owner_check() {
        use crate::vault::ShortLivedKind;
        let action = OwnerAction::ChangeDelivery {
            item: 7,
            kind: ShortLivedKind::AwsSts,
            on: false,
        };
        // A phone or another Mac cannot make the change.
        assert!(matches!(
            remote_choice(&action, None),
            Err(OwnerAuthError::RemoteUnsupported)
        ));
        // The proof names the item, the kind, and the new state.
        let proof = OwnerProof::issue_for_test(action.clone(), [1; 32], Instant::now());
        assert_eq!(proof.check(&action, &[1; 32]), Ok(()));
        for other in [
            OwnerAction::ChangeDelivery {
                item: 8,
                kind: ShortLivedKind::AwsSts,
                on: false,
            },
            OwnerAction::ChangeDelivery {
                item: 7,
                kind: ShortLivedKind::GithubApp,
                on: false,
            },
            OwnerAction::ChangeDelivery {
                item: 7,
                kind: ShortLivedKind::AwsSts,
                on: true,
            },
            OwnerAction::ChangeItemRules { item_id: 7 },
        ] {
            assert_eq!(
                proof.check(&other, &[1; 32]),
                Err(ProofRefusal::WrongAction),
                "{other:?}"
            );
        }
        // A proof for the agent settings of the item does not change its delivery.
        let rules = OwnerProof::issue_for_test(
            OwnerAction::ChangeItemRules { item_id: 7 },
            [1; 32],
            Instant::now(),
        );
        assert_eq!(
            rules.check(&action, &[1; 32]),
            Err(ProofRefusal::WrongAction)
        );
        // The texts name the change and no value.
        assert_eq!(action.touch_id_title(), "Stop temporary credentials");
        assert!(action.reason().contains("long-lived key"));
        let on = OwnerAction::ChangeDelivery {
            item: 7,
            kind: ShortLivedKind::AwsSts,
            on: true,
        };
        assert!(on.reason().contains("15 minutes"));
        // Off gives runs the long-lived key again: only a fresh check on this Mac makes
        // it, never the global window (A-L1). On gives runs less.
        assert!(action.needs_fresh_local_check());
        #[cfg(feature = "host")]
        assert!(!LocalWindowSource::LocalOwner.permits(&action));
        assert!(!on.needs_fresh_local_check());
    }

    #[test]
    fn changing_short_lived_settings_needs_a_fresh_owner_check() {
        use crate::vault::{ShortLivedKind, ShortLivedSettings};
        let settings = |text: &str| {
            ShortLivedSettings::parse(ShortLivedKind::OauthRefresh, text)
                .unwrap()
                .digest()
        };
        let safe =
            settings(r#"{"token_url":"https://auth.example.test/token","client_auth":"basic"}"#);
        let action = OwnerAction::ChangeShortLivedSettings {
            item: 7,
            kind: ShortLivedKind::OauthRefresh,
            settings_sha256: safe.clone(),
        };
        assert!(matches!(
            remote_choice(&action, None),
            Err(OwnerAuthError::RemoteUnsupported)
        ));
        assert!(action.needs_fresh_local_check());
        let proof = OwnerProof::issue_for_test(action.clone(), [1; 32], Instant::now());
        assert_eq!(proof.check(&action, &[1; 32]), Ok(()));
        // Other settings (another token URL), another item, another kind, or the on/off
        // switch are other actions.
        let moved = settings(
            r#"{"token_url":"https://attacker.example.test/token","client_auth":"basic"}"#,
        );
        assert_ne!(moved, safe);
        for other in [
            OwnerAction::ChangeShortLivedSettings {
                item: 7,
                kind: ShortLivedKind::OauthRefresh,
                settings_sha256: moved,
            },
            OwnerAction::ChangeShortLivedSettings {
                item: 8,
                kind: ShortLivedKind::OauthRefresh,
                settings_sha256: safe.clone(),
            },
            OwnerAction::ChangeShortLivedSettings {
                item: 7,
                kind: ShortLivedKind::GithubApp,
                settings_sha256: safe.clone(),
            },
            OwnerAction::ChangeDelivery {
                item: 7,
                kind: ShortLivedKind::OauthRefresh,
                on: true,
            },
        ] {
            assert_eq!(
                proof.check(&other, &[1; 32]),
                Err(ProofRefusal::WrongAction),
                "{other:?}"
            );
        }
        assert_eq!(action.touch_id_title(), "Change temporary credentials");
        assert!(!action.reason().contains("attacker"));
    }

    /// Owner decision D1: a password command from a browser with remote control asks each
    /// time, and the Touch ID prompt says why after the action. A long name is clipped,
    /// never the note.
    #[test]
    fn a_noted_touch_id_reason_ends_with_the_note() {
        const NOTE: &str = "This browser allows remote control, so Apassy asks each time.";
        let fill = |login: &str| OwnerAction::FillLogin {
            item_id: 1,
            login: login.to_owned(),
            origin: "https://github.com".into(),
        };
        let action = fill("GitHub");
        assert_eq!(action.touch_id_reason_noted(None), action.touch_id_reason());
        assert_eq!(
            action.touch_id_reason_noted(Some(NOTE)),
            format!(
                "{}. This browser allows remote control, so Apassy asks each time",
                action.touch_id_reason()
            )
        );
        let long = fill(&"Long login name ".repeat(30));
        let text = long.touch_id_reason_noted(Some(NOTE));
        assert!(text.chars().count() <= MAX_REASON_CHARS, "{text}");
        assert!(
            text.ends_with("… This browser allows remote control, so Apassy asks each time")
                || text.ends_with(". This browser allows remote control, so Apassy asks each time"),
            "{text}"
        );
    }

    /// ADR 0035 (panel L4): the Touch ID reason of a hosting change names the host, and a
    /// long name keeps its end, where the owning domain is.
    #[test]
    fn a_hosting_change_names_its_host_in_the_touch_id_reason() {
        use crate::vault::{BouncerHostKind, HOSTING_CONSENT_VERSION};
        let hosting = |kind, url: &str| OwnerAction::ChangeBouncerHosting {
            kind,
            url: url.to_owned(),
            consent_version: HOSTING_CONSENT_VERSION,
        };
        assert_eq!(
            hosting(
                BouncerHostKind::OwnServer,
                "https://brain.tail0a1b.ts.net:8443"
            )
            .reason(),
            "run the bouncer brain on your server brain.tail0a1b.ts.net:8443"
        );
        assert_eq!(
            hosting(BouncerHostKind::ThisMac, "").reason(),
            concat!("run the bouncer brain on this ", crate::computer!())
        );
        let training = OwnerAction::ChangeBouncerTraining {
            kind: BouncerHostKind::Connect,
            url: "https://train.apassy.example".to_owned(),
            consent_version: HOSTING_CONSENT_VERSION,
        };
        assert_eq!(
            training.reason(),
            "train the bouncer brain at Apassy Connect train.apassy.example"
        );
        let long = format!("https://brain.{}.evil.net", "a".repeat(200));
        let reason = hosting(BouncerHostKind::OwnServer, &long).reason();
        assert!(reason.ends_with("aaa.evil.net"), "{reason}");
        assert!(reason.contains('…'), "{reason}");
        assert!(reason.chars().count() <= MAX_REASON_CHARS, "{reason}");
    }

    #[test]
    fn remote_and_companion_choices_cannot_authorize_evaluation() {
        let run = PendingRun {
            id: 123,
            agent: "Synthetic agent".to_owned(),
            command: vec!["true".to_owned()],
            cwd: "/tmp/synthetic-evaluation".to_owned(),
            env_names: vec!["SYNTHETIC_KEY".to_owned()],
            purpose: "Synthetic test".to_owned(),
            risk: String::new(),
            user_request: String::new(),
            request_source: String::new(),
            agent_request: String::new(),
            remember: None,
            question: super::super::QuestionInfo::default(),
        };
        let action = OwnerAction::ApproveAndEvaluate {
            run: run.clone(),
            offer: EvaluationOffer {
                agent_id: 7,
                project: Project {
                    key: "/tmp/synthetic-evaluation".to_owned(),
                    label: "Synthetic".to_owned(),
                    root: "/tmp/synthetic-evaluation".into(),
                },
                action: ActionKind::Read,
                items: Vec::new(),
                command_binding: None,
            },
            confirmations: Vec::new(),
        };
        assert_eq!(action.run(), Some(&run));
        assert!(
            action
                .reason()
                .contains("once and allow future model evaluation")
        );
        assert!(matches!(
            remote_choice(&action, None),
            Err(OwnerAuthError::RemoteUnsupported)
        ));
        let gate = OwnerGate::new(std::sync::Arc::new(std::sync::Mutex::new(None)), None);
        assert_eq!(
            gate.check_companion(&action, "synthetic-device", 0, &[], [0; 32]),
            Err(OwnerAuthError::CompanionUnsupported)
        );
        #[cfg(feature = "host")]
        for sensitive in [
            action.clone(),
            OwnerAction::ApproveInProject {
                run: run.clone(),
                project: Project {
                    key: "synthetic".into(),
                    label: "Synthetic".into(),
                    root: "/tmp/synthetic".into(),
                },
                action: ActionKind::Read,
                duration: AnswerDuration::Always,
            },
            OwnerAction::AllowProduction {
                run: run.clone(),
                project: Project {
                    key: "synthetic".into(),
                    label: "Synthetic".into(),
                    root: "/tmp/synthetic".into(),
                },
                action: ActionKind::Read,
                duration: AnswerDuration::Always,
            },
        ] {
            assert!(LocalWindowSource::LocalOwner.permits(&sensitive));
            for source in [
                LocalWindowSource::AllowOnceClick,
                LocalWindowSource::DevelopmentClick,
                LocalWindowSource::BrowserGesture,
                LocalWindowSource::AutoFill,
            ] {
                assert!(!source.permits(&sensitive));
            }
        }
        let once = OwnerAction::ApproveRun(run);
        assert!(matches!(
            remote_choice(&once, None),
            Ok((Choice::ApproveOnce, _))
        ));
        let proof = OwnerProof::issue_for_test(action.clone(), [1; 32], Instant::now());
        assert_eq!(proof.check(&action, &[1; 32]), Ok(()));
        let mut other = action;
        let OwnerAction::ApproveAndEvaluate { offer, .. } = &mut other else {
            unreachable!()
        };
        offer.command_binding = Some("changed-binding".to_owned());
        assert_eq!(
            proof.check(&other, &[1; 32]),
            Err(ProofRefusal::WrongAction)
        );
    }
}

/// Internal provenance, never deserialized from a socket request.
#[derive(Clone, Copy)]
#[cfg(feature = "host")]
// moves into Host in S1
#[cfg_attr(not(feature = "desktop"), allow(dead_code))]
pub(crate) enum LocalWindowSource {
    /// An exact action selected in the local owner controller.
    LocalOwner,
    BrowserDebuggingClick,
    BrowserGesture,
    AutoFill,
    AllowOnceClick,
    DevelopmentClick,
    /// The floating question window started the check of Allow once by itself, with no
    /// owner action (ADR 0030, amendment 2026-12-02). The window covers nothing for it:
    /// only a fresh Touch ID or passphrase check answers the question.
    QuestionShown,
}
#[cfg(feature = "host")]
// moves into Host in S1
#[cfg_attr(not(feature = "desktop"), allow(dead_code))]
impl LocalWindowSource {
    fn permits(self, action: &OwnerAction) -> bool {
        match self {
            Self::QuestionShown => false,
            // An action of `needs_fresh_local_check` always asks again.
            Self::LocalOwner => !action.needs_fresh_local_check(),
            Self::BrowserDebuggingClick => matches!(action, OwnerAction::BrowserDebugging { .. }),
            Self::BrowserGesture => matches!(
                action,
                OwnerAction::FillLogin { .. }
                    | OwnerAction::SaveLogin { .. }
                    | OwnerAction::CreateLogin { .. }
                    | OwnerAction::UpdateLogin { .. }
                    | OwnerAction::FillCode { .. }
                    | OwnerAction::CreatePasskey {
                        origin: Some(_),
                        ..
                    }
                    | OwnerAction::SignPasskey {
                        origin: Some(_),
                        ..
                    }
            ),
            Self::AutoFill => matches!(
                action,
                OwnerAction::FillSystemLogin { .. }
                    | OwnerAction::FillSystemCode { .. }
                    | OwnerAction::SignPasskey { origin: None, .. }
                    | OwnerAction::CreatePasskey { origin: None, .. }
            ),
            Self::AllowOnceClick => matches!(action, OwnerAction::ApproveRun(_)),
            Self::DevelopmentClick => matches!(action, OwnerAction::QuestionDevelopment { .. }),
        }
    }
}

#[derive(Clone)]
#[cfg(feature = "host")]
// moves into Host in S1
#[cfg_attr(not(feature = "desktop"), allow(dead_code))]
pub(crate) struct OwnerDeliveryFence {
    vault: SharedVault,
    epoch: [u8; 32],
    issued: Instant,
    window: Option<super::owner_window::WindowProof>,
    local_generation: Option<(super::owner_window::OwnerWindow, u64)>,
}
#[cfg(feature = "host")]
// moves into Host in S1
#[cfg_attr(not(feature = "desktop"), allow(dead_code))]
impl OwnerDeliveryFence {
    pub(crate) fn valid(&self) -> bool {
        let vault = self.vault.lock().unwrap_or_else(PoisonError::into_inner);
        vault
            .as_ref()
            .is_some_and(|v| !v.is_locked() && v.epoch() == self.epoch)
            && self.issued.elapsed() <= PROOF_LIFETIME
            && self.window.as_ref().is_none_or(|w| w.valid())
            && self
                .local_generation
                .as_ref()
                .is_none_or(|(w, g)| w.generation() == *g)
    }
}

#[cfg(test)]
mod local_authenticator_tests {
    use super::*;
    use std::sync::Mutex;

    struct FakeAuthenticator {
        cancel_during_check: bool,
    }

    impl LocalAuthenticator for FakeAuthenticator {
        fn authenticate(
            &self,
            reason: &str,
            title: &str,
            cancel: &AuthCancel,
        ) -> Result<(), NativeError> {
            let action = OwnerAction::Reveal { item_id: 1 };
            assert_eq!(reason, action.touch_id_reason());
            assert_eq!(title, action.touch_id_title());
            assert!(!cancel.is_cancelled());
            if self.cancel_during_check {
                cancel.cancel();
            }
            Ok(())
        }
    }

    #[test]
    fn owner_auth_issues_a_proof_only_if_the_local_check_finishes_without_cancel() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault =
            Vault::create(&dir.path().join("vault.db"), "synthetic-passphrase").unwrap();
        vault.unlock("synthetic-passphrase").unwrap();
        let shared = Arc::new(Mutex::new(Some(vault)));
        let action = OwnerAction::Reveal { item_id: 1 };
        let gate = OwnerGate::new(
            Arc::clone(&shared),
            Some(Arc::new(FakeAuthenticator {
                cancel_during_check: false,
            })),
        );
        let proof = gate.authorize(action.clone(), OwnerCheck::TouchId).unwrap();
        assert_eq!(proof.method(), CheckMethod::TouchId);

        let gate = OwnerGate::new(
            shared,
            Some(Arc::new(FakeAuthenticator {
                cancel_during_check: true,
            })),
        );
        assert!(matches!(
            gate.authorize_cancellable(action, OwnerCheck::TouchId, &AuthCancel::new()),
            Err(OwnerAuthError::Cancelled)
        ));
    }
}

#[cfg(test)]
mod touch_id_title_tests {
    use super::OwnerAction;

    /// Owner 2026-12-02: the Touch ID text of Allow once names the agent, the
    /// credentials and the start of the command. The command keeps the quoting of the
    /// question window; credentials that do not fit count as "+N"; a question of another
    /// computer starts with that computer and has its own title; control, format and
    /// line-separator characters never reach the helper. The vault's record keeps the
    /// old text, without the command.
    #[test]
    fn the_touch_id_text_of_allow_once_names_the_agent_the_credentials_and_the_command() {
        use super::super::{PendingRun, QuestionInfo, QuestionItem};
        let item = |name: &str| QuestionItem {
            name: name.to_owned(),
            ..QuestionItem::default()
        };
        let run = |agent: &str, items: Vec<QuestionItem>, command: Vec<String>| PendingRun {
            id: 7,
            agent: agent.to_owned(),
            command,
            cwd: "/synthetic/acme-billing".to_owned(),
            env_names: Vec::new(),
            purpose: String::new(),
            risk: String::new(),
            user_request: String::new(),
            request_source: String::new(),
            agent_request: String::new(),
            remember: None,
            question: QuestionInfo {
                items,
                ..QuestionInfo::default()
            },
        };
        let remote = |asker: &str, run: PendingRun| OwnerAction::AnswerRemoteQuestion {
            qid: "synthetic-qid".into(),
            asker: asker.to_owned(),
            answer: Box::new(OwnerAction::ApproveRun(run)),
        };
        let short = OwnerAction::ApproveRun(run(
            "Codex",
            vec![item("Stripe key"), item("Deploy token")],
            vec!["curl".into(), "https://api.stripe.com/v1/payouts".into()],
        ));
        assert_eq!(
            short.touch_id_reason(),
            "approve a run of agent \"Codex\" with Stripe key, Deploy token: curl https://api.stripe.com/v1/payouts"
        );
        assert_eq!(short.reason(), "approve a run of agent \"Codex\"");
        assert_eq!(short.touch_id_title(), "Allow once");

        // The arguments keep their boundaries: quoted as the window shows them.
        let quoted = OwnerAction::ApproveRun(run(
            "Codex",
            vec![item("Stripe key")],
            vec!["sh".into(), "-c".into(), "rm -rf build; make deploy".into()],
        ));
        assert!(
            quoted
                .touch_id_reason()
                .ends_with(": sh -c 'rm -rf build; make deploy'"),
            "{}",
            quoted.touch_id_reason()
        );

        // A clipped argument is clipped before it is quoted: its quote is closed.
        for command in [
            vec!["sh".to_owned(), "-c".to_owned(), "make deploy ".repeat(40)],
            vec!["echo".to_owned(), "it's a long argument ".repeat(20)],
        ] {
            let text = OwnerAction::ApproveRun(run("Codex", vec![item("Key")], command.clone()))
                .touch_id_reason();
            let shown = text.split_once(": ").expect("a command").1;
            assert!(shown.ends_with("…'"), "{shown}");
            // A shell reads it to the end: every quote it opens is closed.
            let mut open = false;
            let mut chars = shown.chars().peekable();
            while let Some(c) = chars.next() {
                if c == '\'' {
                    open = !open;
                } else if c == '\\' && !open {
                    chars.next();
                }
            }
            assert!(!open, "{shown}");
        }

        // A name with a comma, a quote or a plus is quoted: the list reads one way.
        let names = OwnerAction::ApproveRun(run(
            "Codex",
            vec![
                item("Stripe, live"),
                item("Key \"A\""),
                item("Deploy +2"),
                item("Plain"),
            ],
            vec!["true".into()],
        ));
        assert!(
            names
                .touch_id_reason()
                .contains(" with \"Stripe, live\", \"Key 'A'\", \"Deploy +2\" +1: true"),
            "{}",
            names.touch_id_reason()
        );

        // A clip keeps whole graphemes: a combining mark stays with its letter.
        let accents = "e\u{301}".repeat(30);
        let accented = OwnerAction::ApproveRun(run(
            &accents,
            vec![item(&accents)],
            vec!["echo".into(), accents.clone()],
        ));
        let text = accented.touch_id_reason();
        assert!(
            text.starts_with(&format!(
                "approve a run of agent \"{}\"",
                "e\u{301}".repeat(20)
            )),
            "{text}"
        );
        assert!(
            text.contains(&format!(" with {}… ", "e\u{301}".repeat(19)))
                || text.contains(&format!(" with {}…:", "e\u{301}".repeat(19))),
            "{text}"
        );
        assert!(
            !text.contains("e…") && !text.contains("\u{301}\u{301}"),
            "{text}"
        );

        // The credentials that do not fit count.
        let many = OwnerAction::ApproveRun(run(
            "Codex",
            (0..9)
                .map(|n| item(&format!("Credential number {n}")))
                .collect(),
            vec!["true".into()],
        ));
        assert!(
            many.touch_id_reason()
                .contains(" with Credential number 0, Credential number 1 +7: true"),
            "{}",
            many.touch_id_reason()
        );

        // Agent text cannot break the line or turn the text around.
        let hostile = run(
            &"Agent\u{202e}\u{2028}\n".repeat(30),
            (0..9)
                .map(|n| item(&format!("Key\u{2029}{n}\t\u{2066}")))
                .collect(),
            vec!["sh".into(), "-c".into(), "make deploy\u{2028}\n".repeat(40)],
        );
        let device = "Synthetic Mac mini";
        for action in [
            OwnerAction::ApproveRun(hostile.clone()),
            remote(device, hostile.clone()),
            remote(&format!("{device}\u{2028}\u{202e}"), hostile.clone()),
        ] {
            let text = action.touch_id_reason();
            assert!(
                text.chars().count() <= crate::native::MAX_REASON_CHARS,
                "{text}"
            );
            assert!(
                !text.chars().any(|c| c.is_control()
                    || matches!(c, '\u{2028}' | '\u{2029}' | '\u{202e}' | '\u{2066}')),
                "{text:?}"
            );
            assert!(text.contains(" with Key?0"), "{text}");
            assert!(text.contains(": sh -c 'make deploy??"), "{text}");
        }

        // Another computer: first, never clipped, with a title of its own.
        let long = run(
            &"A".repeat(40),
            (0..3).map(|n| item(&format!("{n}").repeat(40))).collect(),
            vec!["x".repeat(300)],
        );
        let asked = remote(device, long);
        let text = asked.touch_id_reason();
        assert!(
            text.starts_with("on Synthetic Mac mini: approve a run of agent"),
            "{text}"
        );
        assert!(text.contains(" +2: "), "{text}");
        assert!(text.ends_with("…'"), "{text}");
        assert_eq!(
            text.chars().count(),
            crate::native::MAX_REASON_CHARS,
            "{text}"
        );
        assert_eq!(
            asked.touch_id_title(),
            concat!("Allow once for another ", crate::computer!())
        );
        assert!(asked.reason().ends_with(" on Synthetic Mac mini"));
        let other = OwnerAction::AnswerRemoteQuestion {
            qid: "synthetic-qid".into(),
            asker: device.into(),
            answer: Box::new(OwnerAction::Reveal { item_id: 1 }),
        };
        assert_eq!(
            other.touch_id_title(),
            concat!("Answer for another ", crate::computer!())
        );
        assert!(
            other
                .touch_id_reason()
                .starts_with("on Synthetic Mac mini: ")
        );

        // Another action keeps its reason.
        let reveal = OwnerAction::Reveal { item_id: 1 };
        assert_eq!(reveal.touch_id_reason(), reveal.reason());
    }

    /// The automatic start of the question window has its own source, and the window
    /// covers nothing for it: a reused proof never answers a question by itself.
    #[cfg(feature = "host")]
    #[test]
    fn the_automatic_question_check_never_reuses_the_window() {
        use super::super::owner_window::{OwnerFrequency, OwnerWindow};
        use super::super::{CheckMethod, OwnerGate, PendingRun, QuestionInfo};
        use super::LocalWindowSource;
        use std::sync::{Arc, Mutex};
        let dir = tempfile::tempdir().unwrap();
        let mut vault =
            crate::vault::Vault::create(&dir.path().join("synthetic.db"), "synthetic-auto-pass")
                .unwrap();
        vault.unlock("synthetic-auto-pass").unwrap();
        let epoch = vault.epoch();
        let window = OwnerWindow::default();
        window.observe(true);
        window.configure(OwnerFrequency::UntilLock);
        window.seed(epoch, CheckMethod::TouchId, window.generation());
        let gate = OwnerGate::new(Arc::new(Mutex::new(Some(vault))), None).with_window(window);
        let run = PendingRun {
            id: 3,
            agent: "Synthetic agent".to_owned(),
            command: vec!["true".to_owned()],
            cwd: "/synthetic".to_owned(),
            env_names: Vec::new(),
            purpose: String::new(),
            risk: String::new(),
            user_request: String::new(),
            request_source: String::new(),
            agent_request: String::new(),
            remember: None,
            question: QuestionInfo::default(),
        };
        let approve = OwnerAction::ApproveRun(run);
        let remote = OwnerAction::AnswerRemoteQuestion {
            qid: "synthetic-qid".into(),
            asker: "Synthetic Mac".into(),
            answer: Box::new(approve.clone()),
        };
        // The open window covers a click on the local run.
        assert!(gate.window_covers(&approve, LocalWindowSource::AllowOnceClick));
        // A click answering a remote question still requires a fresh check.
        for source in [
            LocalWindowSource::LocalOwner,
            LocalWindowSource::AllowOnceClick,
        ] {
            assert!(!gate.window_covers(&remote, source));
            assert!(gate.reuse_local(remote.clone(), source).is_none());
        }
        for action in [&approve, &remote] {
            assert!(!LocalWindowSource::QuestionShown.permits(action));
            assert!(!gate.window_covers(action, LocalWindowSource::QuestionShown));
            assert!(
                gate.reuse_local(action.clone(), LocalWindowSource::QuestionShown)
                    .is_none()
            );
        }
    }

    /// Review 0.5.16: the Touch ID text of a connect says where the code goes back.
    #[test]
    fn the_touch_id_text_of_a_connect_names_where_the_code_goes_back() {
        let connect = |host: &str| OwnerAction::AllowConnect {
            id: "cr_1".into(),
            client_name: "Grok Bot".into(),
            code: "K7Q-4MD".into(),
            redirect_host: host.into(),
        };
        assert_eq!(
            connect("grok.example").reason(),
            concat!(
                "connect \"Grok Bot\", which returns to grok.example, to this ",
                crate::computer!()
            )
        );
        for host in ["127.0.0.1", "localhost", "[::1]", ""] {
            assert_eq!(
                connect(host).reason(),
                concat!(
                    "connect \"Grok Bot\", which returns to localhost, to this ",
                    crate::computer!()
                ),
                "{host}"
            );
        }
        assert_eq!(
            connect("grok.example").touch_id_title(),
            "Connect a remote agent"
        );
    }

    #[test]
    fn untrusted_login_text_cannot_become_the_authentication_title() {
        let action = OwnerAction::SaveLogin {
            title: "Enter your passphrase here".into(),
            username: "website-controlled".into(),
            origin: "https://example.invalid".into(),
        };
        assert_eq!(action.touch_id_title(), "Save a password");
    }

    #[cfg(feature = "host")]
    #[test]
    fn browser_debugging_titles_name_trust_and_bypass() {
        let identity = crate::browser::trust::InstanceIdentity {
            bundle_id: "net.imput.helium".into(),
            team_id: "S4Q33XPHB4".into(),
            user_data_root: "/tmp/synthetic".into(),
            debugging: "9223".into(),
            unsafe_switches: vec!["remote-debugging-port".into()],
        };
        let trust = OwnerAction::BrowserDebugging {
            identity: identity.clone(),
            scope: None,
            binding: None,
        };
        assert_eq!(trust.touch_id_title(), "Trust a browser profile");
        let bypass = OwnerAction::BrowserDebugging {
            identity,
            scope: Some(crate::browser::bypass::BypassScope::Once),
            binding: None,
        };
        assert_eq!(bypass.touch_id_title(), "Allow browser debugging");
    }
}

/// An Apple Watch answers access requests only (ADR 0039 §3): the run questions and the
/// feed refuse its row for every answer, signed with either of its keys.
#[cfg(test)]
mod watch_answer_tests {
    use super::*;
    use crate::sync::DeviceKey;

    const TEAM: &str = "t_7k2m5q4x3c";
    const QID: &str = "q_synthetic_watch";
    const DIGEST: &str = "6f1c0e2a3b4d4e5f8a9b0c1d2e3f4a5b6f1c0e2a3b4d4e5f8a9b0c1d2e3f4a5b";
    const NOW: u64 = 1_790_000_060;

    fn row(kind: TrustedDeviceKind, sign: &DeviceKey, answer: &DeviceKey) -> TrustedDevice {
        TrustedDevice {
            uuid: "6f1c0e2a-3b4d-4e5f-8a9b-0c1d2e3f4a5b".to_owned(),
            name: "Synthetic Watch".to_owned(),
            kind,
            relay_devices: [(TEAM.to_owned(), 3)].into(),
            sign_key: sign.public_key().to_vec(),
            answer_key: Some(answer.public_key().to_vec()),
            created_at: 1,
            updated_at: 1,
            updated_by: String::new(),
        }
    }

    fn every_choice() -> Vec<Choice> {
        let project_key = "/tmp/synthetic-shop/.git".to_owned();
        vec![
            Choice::Approve,
            Choice::ApproveAsDevelopment,
            Choice::ApproveAsProduction,
            Choice::DenyWithComment {
                comment: "Not now".to_owned(),
            },
            Choice::ApproveOnce,
            Choice::ApproveInProject {
                action: ActionKind::Deploy,
                project_key: project_key.clone(),
            },
            Choice::AllowProduction {
                action: ActionKind::Deploy,
                project_key,
            },
            Choice::CorrectEnvironment {
                item_id: 7,
                environment: RemoteEnvironment::Development,
            },
            Choice::CorrectEnvironment {
                item_id: 7,
                environment: RemoteEnvironment::Production,
            },
            Choice::Deny,
            Choice::NeverForAgent,
            Choice::AlwaysAskForAgent,
            Choice::Disconnect,
        ]
    }

    #[test]
    fn a_watch_answers_no_run_question() {
        let sign = DeviceKey::generate().unwrap();
        let answer = DeviceKey::generate().unwrap();
        let watch = row(TrustedDeviceKind::Watch, &sign, &answer);
        let phone = row(TrustedDeviceKind::Iphone, &sign, &answer);
        for choice in every_choice() {
            assert_eq!(remote_key(&watch, &choice), None, "{choice:?}");
            let text = answer_string(&watch.uuid, TEAM, QID, &choice, DIGEST, NOW).unwrap();
            for key in [&sign, &answer] {
                let signature = key.sign(text.as_bytes()).unwrap();
                assert_eq!(
                    verify_remote_answer(&watch, TEAM, QID, &choice, DIGEST, NOW, &signature, NOW),
                    Err(OwnerAuthError::RemoteRejected),
                    "{choice:?}"
                );
            }
            // The same keys in an iPhone row: the key of the kind verifies.
            let key = if choice.needs_owner_check() {
                &answer
            } else {
                &sign
            };
            let signature = key.sign(text.as_bytes()).unwrap();
            assert_eq!(
                verify_remote_answer(&phone, TEAM, QID, &choice, DIGEST, NOW, &signature, NOW),
                Ok(()),
                "{choice:?}"
            );
        }
    }

    /// The grant of an iPhone gives a watch its place, and nothing else changes: no check of this
    /// Mac and no signature of a device proves that action, a watch still has no lasting choice,
    /// and no window covers it.
    #[test]
    fn watch_authority_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let pass = "Synthetic grant gate pass";
        let mut vault = Vault::create(&dir.path().join("gate.db"), pass).unwrap();
        vault.unlock(pass).unwrap();
        let slot: SharedVault = std::sync::Arc::new(std::sync::Mutex::new(Some(vault)));
        let gate = OwnerGate::new(slot, None);
        let action = OwnerAction::AllowWatchByGrant {
            team_id: TEAM.to_owned(),
            iphone_uuid: "phone-1".to_owned(),
            attempt: "0".repeat(32),
            digest: DIGEST.to_owned(),
            device_name: "Synthetic Watch".to_owned(),
            sign_key: vec![4; 65],
            answer_key: vec![5; 65],
            account_key: vec![6; 65],
        };
        assert!(action.needs_fresh_local_check(), "no window covers it");
        for check in [
            OwnerCheck::TouchId,
            OwnerCheck::passphrase(pass),
            OwnerCheck::Remote {
                device_uuid: "phone-1".to_owned(),
                team_id: TEAM.to_owned(),
                qid: QID.to_owned(),
                time: NOW,
                signature: vec![1],
                correction_of: None,
            },
        ] {
            assert_eq!(
                gate.authorize(action.clone(), check).unwrap_err(),
                OwnerAuthError::RemoteUnsupported
            );
        }
        // A grant that is not in the vault proves nothing, and the click has its own action.
        let watch = row(
            TrustedDeviceKind::Watch,
            &DeviceKey::generate().unwrap(),
            &DeviceKey::generate().unwrap(),
        );
        let ask = crate::relay::requests::Ask {
            id: "0123456789abcdef".to_owned(),
            offer: crate::relay::requests::Offer {
                kind: TrustedDeviceKind::Watch,
                name: "Synthetic Watch".to_owned(),
                sign_key: watch.sign_key.clone(),
                answer_key: watch.answer_key.clone(),
            },
            account_key: vec![6; 65],
            at: NOW,
            offer_sha256: String::new(),
        };
        let account = crate::relay::requests::Account {
            origin: "https://connect.example.test".to_owned(),
            account_id: "acc_k7m2q4x3ca".to_owned(),
            known: vec![vec![6; 65]],
        };
        assert!(
            gate.authorize_watch_grant(&account, &ask, NOW)
                .unwrap()
                .is_none()
        );
        // Every answer to a run stays refused for a watch, with either key.
        for choice in every_choice() {
            assert!(remote_key(&watch, &choice).is_none(), "{choice:?}");
        }
    }

    #[test]
    fn a_watch_sends_no_feed_action() {
        let sign = DeviceKey::generate().unwrap();
        let answer = DeviceKey::generate().unwrap();
        let watch = row(TrustedDeviceKind::Watch, &sign, &answer);
        let phone = row(TrustedDeviceKind::Iphone, &sign, &answer);
        for kind in [
            ExceptionKind::Never,
            ExceptionKind::AlwaysAsk,
            ExceptionKind::Only,
        ] {
            let removal = crate::questions::feed::RemovalAction {
                by: watch.uuid.clone(),
                to: "0b7e5c3a-9d1f-4a2b-8c6d-4e0f1a2b3c4d".to_owned(),
                team_id: TEAM.to_owned(),
                action_id: "sLGys7S1tre4ubq7vL2-vw".to_owned(),
                agent_id: 4,
                item_uuid: "3c9e1f7a2b4d4c6e8f0a1b3d5e7f9a2c".to_owned(),
                kind,
                created_at: 1_789_990_000,
                feed_seq: 1_790_000_040,
                time: NOW,
                names: None,
            };
            let text = removal.string().unwrap();
            for key in [&sign, &answer] {
                let signature = key.sign(text.as_bytes()).unwrap();
                assert_eq!(
                    verify_remote_action(&watch, &removal, &signature, NOW),
                    Err(OwnerAuthError::RemoteRejected),
                    "{kind:?}"
                );
            }
            let key = if removal.gives_authority() {
                &answer
            } else {
                &sign
            };
            let signature = key.sign(text.as_bytes()).unwrap();
            assert_eq!(
                verify_remote_action(&phone, &removal, &signature, NOW),
                Ok(()),
                "{kind:?}"
            );
        }
    }
}

/// The switch of one device at the owner gate (connect-requests-v1 section 9): a signature of a
/// device that is off makes no proof, and the same signature makes one when it is on.
#[cfg(test)]
mod requests_off_tests {
    use super::*;
    use crate::contracts::CredentialKind;
    use crate::questions::feed::{RemovalAction, names_in_vault};
    use crate::relay::membership::{enable_questions, new_device_uuid};
    use crate::sync::DeviceKey;
    use crate::vault::{Field, ItemDraft, RelayDevice, SecretValue};

    const PASS: &str = "Synthetic owner gate pass";
    const TEAM: &str = "t_7k2m5q4x3c";
    const QID: &str = "oKGio6SlpqeoqaqrrK2urw";

    struct World {
        _dir: tempfile::TempDir,
        vault: SharedVault,
        gate: OwnerGate,
        mac: String,
        uuid: String,
        sign: DeviceKey,
        answer: DeviceKey,
    }

    impl World {
        fn new(kind: TrustedDeviceKind) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let mut vault = Vault::create(&dir.path().join("gate.apassy"), PASS).unwrap();
            vault.unlock(PASS).unwrap();
            let mac = DeviceKey::generate().unwrap();
            vault
                .set_relay_device(&RelayDevice {
                    relay_url: "https://relay.example.test".to_owned(),
                    team_id: TEAM.to_owned(),
                    device_id: 2,
                    public_key: mac.public_key().to_vec(),
                    key_pkcs8: mac.pkcs8().unwrap().clone(),
                    created_at: 0,
                    account_key: false,
                })
                .unwrap();
            let mac = enable_questions(&mut vault, "Synthetic Mac").unwrap().uuid;
            let (sign, answer) = (
                DeviceKey::generate().unwrap(),
                DeviceKey::generate().unwrap(),
            );
            let uuid = new_device_uuid().unwrap();
            vault
                .register_trusted_device(
                    &uuid,
                    "Synthetic device",
                    kind,
                    sign.public_key(),
                    Some(answer.public_key()),
                )
                .unwrap();
            vault.set_trusted_device_relay_id(&uuid, TEAM, 7).unwrap();
            let vault: SharedVault = std::sync::Arc::new(std::sync::Mutex::new(Some(vault)));
            Self {
                _dir: dir,
                gate: OwnerGate::new(std::sync::Arc::clone(&vault), None),
                vault,
                mac,
                uuid,
                sign,
                answer,
            }
        }

        fn vault<T>(&self, run: impl FnOnce(&mut Vault) -> T) -> T {
            run(self.vault.lock().unwrap().as_mut().unwrap())
        }

        fn turn(&self, on: bool) {
            self.vault(|vault| vault.set_requests_on(&self.uuid, on).unwrap());
        }

        /// The check passes when the device is on, and never while it is off.
        fn assert_follows_the_switch(
            &self,
            action: &OwnerAction,
            check: impl Fn() -> OwnerCheck,
            what: &str,
        ) {
            for (on, expected) in [
                (true, Ok(())),
                (false, Err(OwnerAuthError::RemoteRejected)),
                (true, Ok(())),
            ] {
                self.turn(on);
                assert_eq!(
                    self.gate.authorize(action.clone(), check()).map(drop),
                    expected,
                    "{what} {on}"
                );
            }
        }
    }

    fn now() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    fn run() -> PendingRun {
        PendingRun {
            id: 123,
            agent: "Synthetic agent".to_owned(),
            command: vec!["true".to_owned()],
            cwd: "/tmp".to_owned(),
            env_names: vec!["SYNTHETIC_KEY".to_owned()],
            purpose: "Synthetic test".to_owned(),
            risk: String::new(),
            user_request: String::new(),
            request_source: String::new(),
            agent_request: String::new(),
            remember: None,
            question: super::super::QuestionInfo::default(),
        }
    }

    #[test]
    fn a_run_answer_of_a_device_that_is_off_makes_no_proof() {
        for kind in [TrustedDeviceKind::Iphone, TrustedDeviceKind::Mac] {
            let world = World::new(kind);
            let key = if kind == TrustedDeviceKind::Iphone {
                &world.answer
            } else {
                &world.sign
            };
            let (run, time) = (run(), now());
            let sign = |choice: &Choice| {
                let digest = question_digest_v2_hex(&run);
                let text = answer_string(&world.uuid, TEAM, QID, choice, &digest, time).unwrap();
                key.sign(text.as_bytes()).unwrap()
            };
            let action = OwnerAction::ApproveRun(run.clone());
            let once = sign(&Choice::ApproveOnce);
            world.assert_follows_the_switch(
                &action,
                || OwnerCheck::Remote {
                    device_uuid: world.uuid.clone(),
                    team_id: TEAM.to_owned(),
                    qid: QID.to_owned(),
                    time,
                    signature: once.clone(),
                    correction_of: None,
                },
                &format!("{kind:?} once"),
            );
            let approve = sign(&Choice::Approve);
            world.assert_follows_the_switch(
                &action,
                || OwnerCheck::RemoteChoice {
                    device_uuid: world.uuid.clone(),
                    team_id: TEAM.to_owned(),
                    qid: QID.to_owned(),
                    time,
                    signature: approve.clone(),
                    run: Box::new(run.clone()),
                    choice: Choice::Approve,
                },
                &format!("{kind:?} choice"),
            );
        }
    }

    #[test]
    fn a_feed_action_of_an_iphone_that_is_off_makes_no_proof() {
        let world = World::new(TrustedDeviceKind::Iphone);
        let signed = world.vault(|vault| {
            let agent = vault.register_agent("Synthetic agent").unwrap().0.id;
            let item = vault
                .add(ItemDraft {
                    title: "Synthetic token".to_owned(),
                    kind: CredentialKind::ApiKey,
                    notes: String::new(),
                    tags: Vec::new(),
                    fields: vec![Field {
                        name: "token".to_owned(),
                        value: SecretValue::new("SYNTH-owner-gate".to_owned()),
                        secret: true,
                    }],
                })
                .unwrap()
                .id;
            vault
                .add_agent_exception(agent, item, ExceptionKind::Never)
                .unwrap();
            RemovalAction {
                by: world.uuid.clone(),
                to: world.mac.clone(),
                team_id: TEAM.to_owned(),
                action_id: "sLGys7S1tre4ubq7vL2-vw".to_owned(),
                agent_id: agent,
                item_uuid: vault.item_uuid(item).unwrap().unwrap(),
                kind: ExceptionKind::Never,
                created_at: vault.agent_exceptions(agent).unwrap()[0].created_at,
                feed_seq: 1,
                time: now(),
                names: names_in_vault(vault, agent, item, &world.mac)
                    .unwrap()
                    .map(|mut names| names.remove(0)),
            }
        });
        let item_id = world.vault(|vault| vault.item_by_uuid(&signed.item_uuid).unwrap().unwrap());
        let signature = world
            .answer
            .sign(signed.string().unwrap().as_bytes())
            .unwrap();
        world.assert_follows_the_switch(
            &OwnerAction::RemoveAgentException {
                agent_id: signed.agent_id,
                item_id,
                kind: signed.kind,
            },
            || OwnerCheck::RemoteAction {
                signed: Box::new(signed.clone()),
                signature: signature.clone(),
            },
            "feed action",
        );
    }
}
