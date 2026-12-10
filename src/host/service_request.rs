//! The requests that egui and the host services use for owner checks.

use std::path::PathBuf;

use crate::broker::action_kind::ActionKind;
use crate::broker::approvals::{EvaluationOffer, OwnerAction, PasskeyExtras, PendingRun};
use crate::broker::project::Project;
use crate::owner::owner_store::{DeclarationForm, field_label};
use crate::questions::Choice;
use crate::vault::bouncer_scopes::EvaluationConfirmation;
use crate::vault::{EnvDelivery, ExecMode, ExecRule, GrantPlace};

/// The decision of a process grant, for the owner check dialog.
/// What a process grant does since ADR 0025: it adds the item to the list of an agent
/// with "Only these items", and it approves no run. Its mode has no effect.
const GRANT_EFFECT: &str = "It adds the credential to the list of an agent with \"Only these items\". It approves no run: the bouncer decides each use.";

/// Whether `field` is a custom detail with the label of a one-time password. The value
/// can also show a setup key: the desktop owner check reads it before the dialog.
pub(crate) fn labelled_setup_key(field: &str) -> bool {
    crate::owner::owner_store::detail_label(field)
        .is_some_and(|label| crate::otp::is_otp_label(&label))
}

/// The action that binds one variable. It names the exact field and the variable.
fn bind_action(
    item_id: u64,
    env_name: &str,
    field: &str,
    delivery: &EnvDelivery,
    setup_key: bool,
) -> OwnerAction {
    OwnerAction::BindVariable {
        item_id,
        field: field.to_owned(),
        env_name: env_name.trim().to_owned(),
        delivery: delivery.clone(),
        setup_key,
    }
}

/// The dialog text that binds one variable, or saves the automatic command settings
/// (an empty name, or the name Apassy derives from the item ID). It names the field by
/// its label and never shows a value.
fn describe_variable(
    item_id: u64,
    env_name: &str,
    field: &str,
    delivery: &EnvDelivery,
    setup_key: bool,
) -> String {
    let label = page_text(&crate::owner::owner_store::field_label(field));
    let automatic =
        env_name.trim().is_empty() || env_name.trim() == format!("APASSY_ITEM_{item_id}");
    let bind = match (automatic, setup_key) {
        (true, false) => {
            format!("Save automatic command settings with the {label} field of this item.")
        }
        (true, true) => format!(
            "Save automatic command settings with the one-time password setup key \"{label}\" of this item."
        ),
        (false, false) => format!(
            "Bind the field \"{label}\" of this item to the environment variable {env_name}."
        ),
        (false, true) => format!(
            "Bind the one-time password setup key \"{label}\" of this item to the environment variable {env_name}."
        ),
    };
    match (delivery, setup_key) {
        (EnvDelivery::Value, false) => format!("{bind} Programs get the real value."),
        (EnvDelivery::Value, true) => format!(
            "{bind} Programs get the setup key, not a password. They can make one-time codes for this account at any time."
        ),
        (EnvDelivery::Placeholder(hosts), false) => format!(
            "{bind} Programs get a placeholder, and Apassy sends the real value only to {}.",
            hosts.join(", ")
        ),
        (EnvDelivery::Placeholder(hosts), true) => format!(
            "{bind} Programs get a placeholder, and Apassy sends the real setup key only to {}. These hosts can make one-time codes for this account at any time.",
            hosts.join(", ")
        ),
    }
}

/// A removal as the owner check names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokeRequest {
    pub team_id: String,
    /// Each device: its relay number (0 when unknown) and its trusted device UUID
    /// (empty for none).
    pub devices: Vec<(u64, String)>,
    pub device_name: String,
    /// The devices are on this Mac's node.
    pub node: bool,
    /// A Linux node that the vault with this list ID syncs through.
    pub linux_vault: Option<String>,
}

/// One variable of [`OwnerRequest::BindVariables`]. `field` is the main secret field of
/// the item. The dialog shows the item name and the variable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VariableBinding {
    pub item_id: u64,
    pub item_name: String,
    pub env_name: String,
    pub field: String,
}

/// One passkey that an assertion can use, without its key. The names come from the
/// vault (the page gave them when the passkey was made).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasskeyAccount {
    pub item_id: u64,
    pub item_name: String,
    pub user_name: String,
    pub user_display_name: String,
    pub credential_id: Vec<u8>,
    /// When its login was added ([`crate::vault::passkey::PasskeyInfo::added`]). The
    /// chooser shows it, so two passkeys of one account differ.
    pub added: Option<u64>,
}

/// The `chosen` value of a passkey request with several accounts that the owner has not
/// chosen from yet. It is no index of the list: the request has no account, no action
/// that a proof can name, and no check starts. A browser request for passkeys of
/// different accounts starts this way; for several passkeys of one account it selects
/// the newest. The dialog and the controller treat any index outside the list this way.
pub const NO_ACCOUNT: usize = usize::MAX;

/// The WebAuthn extensions of an assertion request, before the owner chooses an
/// account. `prf` is the PRF input for any credential (the browser `eval`, or the PRF of
/// the macOS sheet); `prf_by_credential` has the inputs of the browser
/// `evalByCredential`, by credential ID, which win for their credential. The action of
/// the chosen account names the result of
/// [`PasskeyRequestExtensions::for_credential`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PasskeyRequestExtensions {
    pub prf: Option<crate::vault::PasskeyPrfInput>,
    pub prf_by_credential: Vec<(Vec<u8>, crate::vault::PasskeyPrfInput)>,
    pub large_blob: Option<crate::vault::LargeBlobOp>,
}

impl PasskeyRequestExtensions {
    /// The extensions of the request before the owner chooses an account: the PRF of
    /// `eval`, or of some credential of `eval_by_credential`, and the largeBlob
    /// operation. The dialog names them so the owner sees them before the choice.
    pub fn for_any_credential(&self) -> crate::vault::PasskeyAssertionExtensions {
        crate::vault::PasskeyAssertionExtensions {
            prf: self.prf.clone().or_else(|| {
                self.prf_by_credential
                    .first()
                    .map(|(_, input)| input.clone())
            }),
            large_blob: self.large_blob.clone(),
        }
    }

    /// The extensions of the assertion with `credential_id`.
    pub fn for_credential(&self, credential_id: &[u8]) -> crate::vault::PasskeyAssertionExtensions {
        let by_credential = self
            .prf_by_credential
            .iter()
            .find(|(id, _)| id.as_slice() == credential_id)
            .map(|(_, input)| input.clone());
        crate::vault::PasskeyAssertionExtensions {
            prf: by_credential.or_else(|| self.prf.clone()),
            large_blob: self.large_blob.clone(),
        }
    }
}

/// The part of a passkey request that every proof for it names. `origin` is the origin
/// in the client data that the app checked and hashed; `None` for the macOS passkey
/// sheet, where macOS checked the relying party.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasskeyRequest {
    pub origin: Option<String>,
    pub rid: String,
    pub rp_id: String,
    pub client_data_hash: [u8; 32],
}

/// An owner action that waits for the owner check. It has the parameters of the
/// action, so the app does exactly what the owner confirmed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnerRequest {
    /// The immutable local proposal shown in Decisions, never an agent/remote ticket.
    ActivateMailTask {
        task: crate::broker::mail_tasks::MailTaskSnapshot,
    },
    BrowserDebugging {
        request_label: String,
        identity: crate::browser::trust::InstanceIdentity,
        scope: Option<crate::browser::bypass::BypassScope>,
        binding: Option<crate::browser::bypass::RequestBinding>,
    },
    RemoveOlderIphone {
        device: crate::vault::TrustedDevice,
        team: String,
    },
    AllowAccessOnce {
        request_id: u64,
        digest: String,
    },
    BackupVault {
        path: PathBuf,
    },
    ExportDecisions,
    RegisterAgent {
        name: String,
    },
    RegisterSetupAgent {
        name: String,
    },
    ChangeOwnerFrequency {
        old: crate::broker::approvals::OwnerFrequency,
        new: crate::broker::approvals::OwnerFrequency,
    },
    Reveal {
        item_id: u64,
    },
    /// Show the code of one one-time password. `field` is the field of its seed. Only
    /// that field is read: the password and the other secret values stay hidden.
    CliCode {
        item_id: u64,
        field: String,
        copy: bool,
    },
    ShowCode {
        item_id: u64,
        field: String,
    },
    /// Copy the current code of one one-time password. The app computes the code, writes
    /// it to the clipboard, and clears the clipboard soon after if it still holds it.
    CopyCode {
        item_id: u64,
        field: String,
    },
    /// Copy an exact ordinary secret field without revealing it in the window.
    CopyField {
        item_id: u64,
        field: String,
        revision: u64,
    },
    /// Fill one login in the browser (ADR 0021). Only the browser socket asks for it.
    /// The name and the username are for the dialog.
    FillLogin {
        item_id: u64,
        item_name: String,
        username: String,
        origin: String,
    },
    /// Replace one exact login password. The password waits only in its browser ticket.
    UpdateLogin {
        item_id: u64,
        item_name: String,
        username: String,
        origin: String,
        revision: u64,
    },
    /// Save the login that the owner typed on a page (ADR 0021). The password waits in
    /// the browser ticket of the dialog.
    SaveLogin {
        title: String,
        username: String,
        origin: String,
    },
    /// Make a login with a new password and fill it in the browser (ADR 0021).
    CreateLogin {
        title: String,
        username: String,
        origin: String,
        length: u32,
        symbols: bool,
    },
    /// Fill the current code of one one-time password in the browser. Only the browser
    /// socket asks for it. The name is for the dialog.
    FillCode {
        item_id: u64,
        item_name: String,
        field: String,
        origin: String,
    },
    /// Sign in with a passkey: one assertion for the account `accounts[chosen]`. The
    /// browser request lists the accounts newest first and selects the newest (index 0);
    /// a `chosen` outside the list waits until the owner chooses one. The
    /// owner can choose another account of the list before the check.
    SignPasskey {
        request: PasskeyRequest,
        accounts: Vec<PasskeyAccount>,
        chosen: usize,
        extensions: PasskeyRequestExtensions,
    },
    /// Make a passkey. The names come from the page or from macOS. `attach_name` is the
    /// title of the login that gets it, `None` for a new login.
    CreatePasskey {
        request: PasskeyRequest,
        user_handle: Vec<u8>,
        user_name: String,
        user_display_name: String,
        algorithms: Vec<i64>,
        excluded: Vec<Vec<u8>>,
        target: crate::vault::PasskeyTarget,
        attach_name: Option<String>,
    },
    /// Fill the username and the password of one login for one request of macOS AutoFill.
    /// Only the credential bridge asks for it.
    SystemFillLogin {
        rid: String,
        item_id: u64,
        item_name: String,
        username: String,
    },
    /// Fill the current code of one one-time password for one request of macOS AutoFill.
    SystemFillCode {
        rid: String,
        item_id: u64,
        item_name: String,
        field: String,
    },
    /// Remove the passkey of a login at `revision`. `delete_login`: the login has no
    /// password, so the whole login goes with the passkey. `name` is for the dialog.
    RemovePasskey {
        item_id: u64,
        revision: u64,
        name: String,
        delete_login: bool,
    },
    /// "Delete" of a credential at `revision`, for good (FLOW-19). `name` is for the
    /// dialog.
    DeleteItem {
        item_id: u64,
        revision: u64,
        name: String,
    },
    /// "Allow Once": approve one waiting question, exactly as the owner saw it.
    ApproveRun(PendingRun),
    /// Approve one run and add one approval to its pattern (ADR 0010). Only the command
    /// line asks for it.
    ApproveAndRemember(PendingRun),
    /// "Allow This Program": approve one capture and keep its program by its content for
    /// the agent in the project (owner decision D2).
    ApproveProgram(PendingRun),
    /// Allow one run and authorize later matching model evaluation, with explicit
    /// classification. This is never a standing execution allowance.
    ApproveAndEvaluate {
        run: PendingRun,
        offer: EvaluationOffer,
        confirmations: Vec<EvaluationConfirmation>,
    },
    /// "Allow ACTION in PROJECT" (ADR 0025 §3): approve the question and remember the
    /// answer for its credentials, the project, and the kind of action, for every agent.
    ApproveInProject {
        run: PendingRun,
        project: Project,
        action: ActionKind,
    },
    /// "Allow production: ACTION in PROJECT" (ADR 0025 §3b): approve the question and
    /// allow production for the project and the kind of action.
    AllowProduction {
        run: PendingRun,
        project: Project,
        action: ActionKind,
    },
    /// "Development" on a question about a credential that is production only by default
    /// (ADR 0025 §3, §5). The bouncer is then less careful with it, so it needs the
    /// check or its exact local window proof. The question still waits. "Production" is stricter and needs none.
    CorrectEnvironment {
        run: PendingRun,
        agent: String,
        item_id: u64,
        name: String,
        environment: crate::vault::Environment,
    },
    /// Answer a suggestion of Decisions (ADR 0025 §5) so that its credential is not
    /// production: accept "development", choose development instead of production, or
    /// ignore a raise to production. The bouncer is then less careful, so it needs the
    /// check. `environment` is what the credential gets.
    AnswerSuggestion {
        correction_id: u64,
        item_id: u64,
        name: String,
        answer: crate::vault::agent_items::CorrectionAnswer,
        /// The environment that the owner chose instead of the proposal.
        chosen: Option<crate::vault::Environment>,
        environment: crate::vault::Environment,
    },
    /// Apply a calibrated `task_match` level, in hundredths (ADR 0009 step 3).
    ApplyCalibration {
        level: u32,
    },
    /// Make a candidate model the active model of the bouncer (ADR 0010, goal item B9).
    PromoteModel {
        candidate_id: u64,
        version: String,
    },
    /// Return the bouncer to the model before one promotion (goal item B9).
    RollbackModel {
        activation_id: u64,
        from: String,
        to: String,
    },
    /// Change who hosts the bouncer brain (ADR 0035 section 1). `change` has the bearer
    /// of an own server (redacted in `Debug`); the proof names the kind, the address and
    /// the consent screen (`OwnerAction::ChangeBouncerHosting`). The global owner window
    /// never covers it.
    ChangeBouncerHosting {
        change: crate::vault::BouncerHostChange,
    },
    /// Change who trains the bouncer brain (ADR 0035 section 1), with the same rules.
    ChangeBouncerTraining {
        change: crate::vault::BouncerHostChange,
    },
    /// Turn temporary credentials (way C) on or off for one source item
    /// (`OwnerAction::ChangeDelivery`). `name` is the item title for the texts.
    ChangeDelivery {
        item_id: u64,
        name: String,
        kind: crate::vault::ShortLivedKind,
        on: bool,
    },
    AllowOperation {
        agent_id: u64,
        item_id: u64,
        operation: String,
    },
    SetProcessAccess {
        agent_id: u64,
        item_id: u64,
        place: GrantPlace,
        mode: ExecMode,
    },
    /// Give process access to several credentials at once (ADR 0012).
    GrantMany {
        agent_id: u64,
        item_ids: Vec<u64>,
        place: GrantPlace,
        mode: ExecMode,
    },
    /// Let an agent see all credentials without values (ADR 0012).
    ShowAllCredentials {
        agent_id: u64,
        agent_name: String,
    },
    /// Give the access that an agent asked for (ADR 0012).
    GrantRequest {
        request_id: u64,
        agent_id: u64,
        item_id: u64,
        agent_name: String,
        item_name: String,
        place: GrantPlace,
        mode: ExecMode,
    },
    SaveRule {
        agent_id: u64,
        item_id: u64,
        rule: ExecRule,
    },
    SaveDeclaration {
        item_id: u64,
        form: DeclarationForm,
    },
    SaveVariable {
        item_id: u64,
        env_name: String,
        field: String,
        delivery: EnvDelivery,
    },
    /// A [`OwnerRequest::SaveVariable`] after the app read the chosen field:
    /// `DesktopApp::ask_owner` makes it. `setup_key` is true when the field holds the
    /// setup key of a one-time password, by its label or by its value. The dialog says so.
    ConfirmVariable {
        item_id: u64,
        env_name: String,
        field: String,
        delivery: EnvDelivery,
        setup_key: bool,
    },
    SaveConnector {
        item_id: u64,
        base_url: String,
    },
    ConfirmReview {
        item_id: u64,
    },
    /// Bring an archived item back. Agents with a grant can use it again.
    Unarchive {
        item_id: u64,
        name: String,
    },
    /// Set the environment of an item to a value that is not production, as the owner's
    /// answer (ADR 0025 §4). The bouncer is then less careful, so it needs the check.
    /// Production is stricter and needs none: the page sets it without this request.
    SetEnvironment {
        item_id: u64,
        name: String,
        environment: crate::vault::Environment,
    },
    /// Turn "Always ask me" off for an item (ADR 0025 §3). Turning it on is stricter and
    /// needs no check.
    AlwaysAskOff {
        item_id: u64,
        name: String,
    },
    /// Save the project answer that a past question offered (ADR 0046): "Allow ACTION
    /// in PROJECT" for the credential, for every agent. It gives authority: its own owner
    /// action, never covered by the owner window, and the session checks the offer again
    /// under the proof.
    RememberAnswer {
        decision_id: u64,
        item_id: u64,
        name: String,
        project: String,
        project_key: String,
        action: ActionKind,
        codes: bool,
    },
    /// Remove an exception of an agent for an item (ADR 0025 §3f). It gives authority
    /// back.
    RemoveAgentException {
        agent_id: u64,
        agent_name: String,
        item_id: u64,
        kind: crate::vault::exceptions::ExceptionKind,
    },
    RotateToken {
        agent_id: u64,
        agent_name: String,
    },
    /// "Connect" in the agent guide: a new token and, with `show_all`, the catalog of
    /// all credentials without values (ADR 0024).
    ConnectAgent {
        agent_id: u64,
        agent_name: String,
        show_all: bool,
    },
    SetTokenLifetime {
        days: String,
    },
    /// Open a command-line session (ADR 0017). Only the command line asks for it.
    OpenCliSession,
    /// Bind the variables of several items with one check (ADR 0017, D1). Only
    /// `apassy import --bind` asks for it. Programs get the real values.
    BindVariables {
        variables: Vec<VariableBinding>,
    },
    /// Pair an iPhone (ADR 0020). The owner typed the right code. The values are the
    /// device exactly as it asked to pair.
    PairCompanion {
        device_id: String,
        device_name: String,
        request_key: Vec<u8>,
        approval_key: Vec<u8>,
    },
    /// Add a device to the relay sync of the vault `vault` (a list ID; ADR 0022). The
    /// values are the link exactly as the "Add a Device…" sheet showed it with its safety
    /// words.
    ConfirmSyncDevice {
        vault: String,
        link_id: u64,
        device_name: String,
        public_key: Vec<u8>,
        approval_enrollment_digest: Option<String>,
    },
    /// Add an iPhone or a Mac to the notifications-only questions team of the vault
    /// `vault` (plan §A7): the same proof as [`OwnerRequest::ConfirmSyncDevice`] for the
    /// link exactly as the sheet showed it with its safety words. The `device_name` of an
    /// iPhone carries its answer key (`questions::device_link`), so the proof covers it,
    /// and the confirmation writes the row of the iPhone from the keys of the link. The
    /// device gets the questions and can answer them; it gets no vault.
    ConfirmQuestionsDevice {
        vault: String,
        link_id: u64,
        device_name: String,
        public_key: Vec<u8>,
        approval_enrollment_digest: Option<String>,
    },
    /// Turn "Send questions through the relay" on (relay-questions-v1): through the relay
    /// sync team `team_id` of the vault, or through a new notifications-only team on
    /// `relay_url` (`team_id` `None`, with the team code of the sheet). It opens a new
    /// channel that can approve runs.
    EnableRelayQuestions {
        relay_url: String,
        team_id: Option<String>,
    },
    /// An approving answer of this Mac to the question of another Mac (relay-questions-v1
    /// section 5.3): `remote_id` is the question in the view of the questions waiter,
    /// `choice` the answer, and `action` the [`OwnerAction::AnswerRemoteQuestion`] of
    /// both, as the card showed them.
    AnswerRemoteQuestion {
        remote_id: u64,
        choice: Choice,
        action: OwnerAction,
    },
    /// Send the typed values of the credential request `remote_id` of another Mac (ADR
    /// 0049): `action` is the [`OwnerAction::SaveRemoteCredential`] of its card as shown.
    /// The values stay in the form of Decisions until the proof comes.
    SaveRemoteCredential {
        remote_id: u64,
        action: OwnerAction,
    },
    /// Add a device to the Apassy Connect account (connect-account-v1 section 7.1): the
    /// join exactly as "Add a Device…" showed it, with the six safety words. The proof
    /// goes to [`OwnerFlows::take_connect_proof`] for the Connect view (unit M2), which passes it
    /// to `ConnectAccount::confirm_join`.
    ConfirmConnectDevice {
        account_id: String,
        join_id: u64,
        device_name: String,
        public_key: Vec<u8>,
        words: String,
    },
    /// Revoke a device of the Apassy Connect account (section 7.4); `this_device` is
    /// "Forget this device".
    RevokeConnectDevice {
        account_id: String,
        device_id: String,
        device_name: String,
        /// The short fingerprint of the key that the signed removal names.
        fingerprint: String,
        this_device: bool,
    },
    /// "Create Link" of the Share sheet: a public link (connect-share-v1). The fields are
    /// those of `OwnerAction::CreatePublicLink`.
    CreatePublicLink {
        account_id: String,
        link_id: String,
        name: String,
        secrets: Vec<String>,
        expires_at: u64,
        one_time: bool,
        addresses: Vec<String>,
    },
    /// Delete the Apassy Connect account (section 6).
    DeleteConnectAccount {
        account_id: String,
    },
    /// Revoke the exact standalone sync enrollment confirmed by the owner.
    RevokeStandaloneSync {
        vault: String,
        device_id: u64,
        device_name: String,
        action: OwnerAction,
    },
    AuthorizeStandaloneSync {
        vault: String,
        action: OwnerAction,
    },
    EnableConnectPqAuthority {
        account_id: String,
        list_version: u64,
        list_head: String,
        root_fingerprint: String,
    },
    EnableConnectPqLogin {
        account_id: String,
        device_id: String,
    },
    /// "New Recovery Code…" of the Apassy Connect account (section 9.1).
    NewRecoveryCode {
        account_id: String,
    },
    /// "Recover…" of the sheet that recovers an Apassy Connect account (section 9).
    RecoverConnectAccount {
        account_id: String,
    },
    /// Forget an account file of an earlier version of Apassy on this Mac, with its key.
    ForgetOldConnectAccount,
    /// Delete the vault store (relay copy) `team_id` of the vault `vault_name` at Apassy
    /// Connect (section 8).
    DeleteVaultStore {
        team_id: String,
        vault_name: String,
    },
    /// Take the copy that the device "`device_name`" left on the vault store `team_id` of
    /// the vault `vault_name` (the head `head` of version `version`) once, or replace it
    /// with this device's vault (`replace`; connect-account-v1 section 7.5).
    TakeDepartedCopy {
        team_id: String,
        version: u64,
        head: String,
        replace: bool,
        device_name: String,
        vault_name: String,
        /// The start screen: no vault of this device holds the vault yet; the copy becomes
        /// the vault on this device.
        start: bool,
    },
    /// "Use the relay copy…" of the vault store `team_id` of the vault `vault_name`: take
    /// the current head `head` of version `version`, which "`device_name`" signed at `time`
    /// (by its own clock), and replace what this device had merged (section 7.5).
    UseRelayCopy {
        team_id: String,
        version: u64,
        head: String,
        device_name: String,
        time: u64,
        vault_name: String,
    },
    /// Add the device `device_id` ("`device_name`") of the account `account_id` to the
    /// vault store `team_id` of the vault `vault_name` (section 8).
    AddStoreDevice {
        team_id: String,
        device_id: String,
        account_id: String,
        device_name: String,
        vault_name: String,
    },
    /// Change the Family or Team group (connect-billing-v1 section 6).
    ChangeConnectGroup {
        account_id: String,
        group_id: String,
        change: crate::broker::approvals::ConnectGroupChange,
    },
    /// Share the vault store `team_id` with another account (connect-account-v1 section
    /// 16): the words that both devices showed, empty for an account pinned already. The
    /// fields are those of `OwnerAction::ShareConnectVault`.
    ShareConnectVault {
        account_id: String,
        peer_account: String,
        peer_name: String,
        peer_hint: String,
        fingerprint: String,
        team_id: String,
        vault_name: String,
        words: String,
        entries: Vec<crate::broker::approvals::ShareEntry>,
    },
    /// "The Words Match" of a share code of another account.
    AcceptConnectShare {
        account_id: String,
        peer_account: String,
        peer_name: String,
        peer_hint: String,
        fingerprint: String,
        words: String,
        entries: Vec<crate::broker::approvals::ShareEntry>,
    },
    /// A new pin of an account that was reset, with what ends first.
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
        entries: Vec<crate::broker::approvals::ShareEntry>,
    },
    /// "Join" of a store that another account shares: the vault by its name on this
    /// computer when one syncs the store, else as "a vault shared by" the person, with the
    /// name that Connect gives the store as a hint.
    JoinConnectShare {
        account_id: String,
        peer_account: String,
        peer_name: String,
        peer_hint: String,
        fingerprint: String,
        team_id: String,
        vault_name: String,
        entries: Vec<crate::broker::approvals::ShareEntry>,
        vault_hint: String,
    },
    /// "Stop Sharing…" or "Leave…".
    EndConnectShare {
        account_id: String,
        peer_account: String,
        peer_name: String,
        peer_hint: String,
        fingerprint: String,
        team_id: String,
        vault_name: String,
        leave: bool,
        entries: Vec<crate::broker::approvals::ShareEntry>,
    },
    /// "Confirm…" of a vault store made before the `store` entry existed:
    /// the shares with `people` count again.
    ClaimConnectStore {
        account_id: String,
        team_id: String,
        vault_name: String,
        people: Vec<String>,
        entries: Vec<crate::broker::approvals::ShareEntry>,
    },
    /// "Take This Copy Without Its Earlier History…" of the first download of the vault
    /// store `team_id` (the vault `vault_name`): the head `head` of version `version`, which
    /// "`device_name`" signed at `time` (by its own clock). `start`: the start screen, where
    /// the copy becomes the vault on this device.
    TakeCopyWithoutHistory {
        team_id: String,
        version: u64,
        head: String,
        device_name: String,
        time: u64,
        vault_name: String,
        start: bool,
    },
    /// Turn the tailnet route of this Mac's node on or off (Settings > Devices, plan
    /// S2–S3, unit N7). The node checks nothing itself: the caller asks first.
    SetTailnetRoute {
        on: bool,
    },
    /// Explicit local migration of the existing full node certificate fingerprint.
    MigrateNodeIdentity {
        pin: String,
    },
    /// Revoke… in Settings > Devices (unit N7): a device of the node team, a device of
    /// another relay, or a Linux node, as the sheet named it.
    RevokeNodeDevice(RevokeRequest),
    /// "Allow" on a connect request in Decisions (plan "Bouncer section" decision 6):
    /// connect the remote agent of the request to this Mac. The values are the request
    /// exactly as the card showed it; the app allows it only while the node still has it
    /// with this code (`Node::allow_connect`).
    AllowConnect {
        id: String,
        client_name: String,
        code: String,
        /// Where the code goes back (`PendingConnect.redirect_host`, review 0.5.16).
        redirect_host: String,
    },
    /// `apassy agents add-remote NAME [--days N]`: a remote agent with no item and a
    /// bearer token for the command line. Only the command line asks for it.
    AddRemoteAgent {
        name: String,
        days: u32,
    },
    /// The remote access switch on (Bouncer > Agents): Tailscale Funnel to the node.
    TurnOnRemoteAccess,
    /// "Choose Credentials…" on an agent page: the agent may use `add` from now on, as
    /// "only these items" (ADR 0012). Adding gives access, so it needs the check; the
    /// node then sends the new list to a remote agent. Removing needs none.
    ChooseAgentItems {
        agent_id: u64,
        agent_name: String,
        add: Vec<u64>,
    },
}

impl OwnerRequest {
    /// True for a request that requires a live browser or platform ticket. Without
    /// one, no passkey signs, no code is made and no browser login is filled or updated.
    pub fn needs_live_ticket(&self) -> bool {
        matches!(
            self,
            Self::FillCode { .. }
                | Self::SaveLogin { .. }
                | Self::CreateLogin { .. }
                | Self::FillLogin { .. }
                | Self::UpdateLogin { .. }
                | Self::SignPasskey { .. }
                | Self::CreatePasskey { .. }
                | Self::SystemFillLogin { .. }
                | Self::SystemFillCode { .. }
        )
    }

    /// True when Touch ID may start as the dialog opens. With several accounts the owner
    /// reads the dialog first, so a touch never confirms an account that they did not see.
    pub fn starts_touch_id(&self) -> bool {
        self.is_ready()
    }

    /// True when the request names everything that a proof must name. A passkey request
    /// is not ready until it has an account: no check starts and no proof is used.
    pub fn is_ready(&self) -> bool {
        !matches!(self, Self::SignPasskey { .. }) || self.passkey_account().is_some()
    }

    /// The account of an assertion.
    pub fn passkey_account(&self) -> Option<&PasskeyAccount> {
        match self {
            Self::SignPasskey {
                accounts, chosen, ..
            } => accounts.get(*chosen),
            _ => None,
        }
    }

    /// The exact action for a service request. Check `is_ready` before using it.
    pub fn service_action(&self) -> Option<OwnerAction> {
        Some(match self {
            Self::ActivateMailTask { task } => task.owner_action(),
            Self::AllowAccessOnce { request_id, digest } => OwnerAction::AllowAccessOnce {
                request_id: *request_id,
                digest: digest.clone(),
            },
            Self::BrowserDebugging {
                identity,
                scope,
                binding,
                ..
            } => OwnerAction::BrowserDebugging {
                identity: identity.clone(),
                scope: *scope,
                binding: binding.clone(),
            },
            Self::SystemFillLogin {
                rid,
                item_id,
                item_name,
                ..
            } => OwnerAction::FillSystemLogin {
                rid: rid.clone(),
                item_id: *item_id,
                login: item_name.clone(),
            },
            Self::SystemFillCode {
                rid,
                item_id,
                field,
                ..
            } => OwnerAction::FillSystemCode {
                rid: rid.clone(),
                item_id: *item_id,
                field: field.clone(),
            },
            Self::FillCode {
                item_id,
                field,
                origin,
                ..
            } => OwnerAction::FillCode {
                item_id: *item_id,
                field: field.clone(),
                origin: origin.clone(),
            },
            Self::SignPasskey {
                request,
                extensions,
                ..
            } => {
                // A request that is ready has an account. Without one the action names
                // none, and no check starts for it ([`OwnerRequest::is_ready`]).
                let (item_id, credential_id) =
                    self.passkey_account().map_or((0, Vec::new()), |account| {
                        (account.item_id, account.credential_id.clone())
                    });
                OwnerAction::SignPasskey {
                    origin: request.origin.clone(),
                    rid: request.rid.clone(),
                    rp_id: request.rp_id.clone(),
                    item_id,
                    extensions: extensions.for_credential(&credential_id),
                    credential_id,
                    client_data_hash: request.client_data_hash,
                }
            }
            Self::CreatePasskey {
                request,
                user_handle,
                user_name,
                user_display_name,
                algorithms,
                excluded,
                target,
                ..
            } => OwnerAction::CreatePasskey {
                origin: request.origin.clone(),
                rid: request.rid.clone(),
                rp_id: request.rp_id.clone(),
                client_data_hash: request.client_data_hash,
                user_handle: user_handle.clone(),
                user_name: user_name.clone(),
                user_display_name: user_display_name.clone(),
                algorithms: algorithms.clone(),
                excluded: excluded.clone(),
                target: target.clone(),
            },
            Self::CliCode {
                item_id,
                field,
                copy,
            } => OwnerAction::CliCode {
                item_id: *item_id,
                field: field.clone(),
                copy: *copy,
            },
            Self::FillLogin {
                item_id,
                item_name,
                origin,
                ..
            } => OwnerAction::FillLogin {
                item_id: *item_id,
                login: item_name.clone(),
                origin: origin.clone(),
            },
            Self::UpdateLogin {
                item_id,
                item_name,
                username,
                origin,
                revision,
            } => OwnerAction::UpdateLogin {
                item_id: *item_id,
                login: item_name.clone(),
                username: username.clone(),
                origin: origin.clone(),
                revision: *revision,
            },
            Self::SaveLogin {
                title,
                username,
                origin,
            } => OwnerAction::SaveLogin {
                title: title.clone(),
                username: username.clone(),
                origin: origin.clone(),
            },
            Self::CreateLogin {
                title,
                username,
                origin,
                length,
                symbols,
            } => OwnerAction::CreateLogin {
                title: title.clone(),
                username: username.clone(),
                origin: origin.clone(),
                length: *length,
                symbols: *symbols,
            },
            Self::BackupVault { path } => OwnerAction::BackupVault { path: path.clone() },
            Self::ExportDecisions => OwnerAction::ExportDecisions,
            Self::RegisterAgent { name } => OwnerAction::RegisterAgent { name: name.clone() },
            Self::RegisterSetupAgent { name } => {
                OwnerAction::RegisterSetupAgent { name: name.clone() }
            }
            Self::ApproveRun(run) => OwnerAction::ApproveRun(run.clone()),
            Self::ApproveAndRemember(run) => OwnerAction::ApproveAndRemember(run.clone()),
            Self::AllowOperation {
                agent_id, item_id, ..
            }
            | Self::SetProcessAccess {
                agent_id, item_id, ..
            } => OwnerAction::ChangeGrant {
                agent_id: *agent_id,
                item_id: *item_id,
            },
            Self::GrantRequest {
                request_id,
                agent_id,
                item_id,
                place,
                mode,
                ..
            } => OwnerAction::GrantAccessRequest {
                request_id: *request_id,
                agent_id: *agent_id,
                item_id: *item_id,
                place: place.clone(),
                mode: *mode,
            },
            Self::GrantMany {
                agent_id, item_ids, ..
            } => OwnerAction::ChangeGrants {
                agent_id: *agent_id,
                item_ids: item_ids.clone(),
            },
            Self::ShowAllCredentials { agent_id, .. } => OwnerAction::ShowAllCredentials {
                agent_id: *agent_id,
            },
            Self::SaveRule {
                agent_id, item_id, ..
            } => OwnerAction::ChangeRule {
                agent_id: *agent_id,
                item_id: *item_id,
            },
            Self::SaveVariable {
                item_id,
                env_name,
                field,
                delivery,
            } => bind_action(
                *item_id,
                env_name,
                field,
                delivery,
                labelled_setup_key(field),
            ),
            Self::ConfirmVariable {
                item_id,
                env_name,
                field,
                delivery,
                setup_key,
            } => bind_action(*item_id, env_name, field, delivery, *setup_key),
            Self::SaveDeclaration { item_id, .. }
            | Self::SaveConnector { item_id, .. }
            | Self::ConfirmReview { item_id }
            | Self::Unarchive { item_id, .. }
            | Self::SetEnvironment { item_id, .. }
            | Self::AnswerSuggestion { item_id, .. } => {
                OwnerAction::ChangeItemRules { item_id: *item_id }
            }
            Self::ConnectAgent {
                agent_id, show_all, ..
            } => OwnerAction::ConnectAgent {
                agent_id: *agent_id,
                show_all: *show_all,
            },
            Self::RotateToken { agent_id, .. } => OwnerAction::RotateToken {
                agent_id: *agent_id,
            },
            Self::SetTokenLifetime { .. } => OwnerAction::ChangeTokenLifetime,
            Self::OpenCliSession => OwnerAction::OpenCliSession,
            Self::BindVariables { variables } => OwnerAction::BindVariables {
                variables: variables
                    .iter()
                    .map(|binding| (binding.item_id, binding.env_name.clone()))
                    .collect(),
            },
            Self::AllowConnect {
                id,
                client_name,
                code,
                redirect_host,
            } => OwnerAction::AllowConnect {
                id: id.clone(),
                client_name: client_name.clone(),
                code: code.clone(),
                redirect_host: redirect_host.clone(),
            },
            Self::AddRemoteAgent { name, days } => OwnerAction::AddRemoteAgent {
                name: name.clone(),
                days: *days,
            },
            Self::TurnOnRemoteAccess => OwnerAction::TurnOnRemoteAccess,
            Self::ChooseAgentItems { agent_id, add, .. } => OwnerAction::ChangeGrants {
                agent_id: *agent_id,
                item_ids: add.clone(),
            },
            _ => return None,
        })
    }

    /// The text that the owner reads before deciding on a service request.
    pub fn service_reason(&self) -> Option<String> {
        Some(match self {
            Self::ActivateMailTask { .. } => "Let Bouncer decide each send of the mail task below? For each recipient it may send without asking you, ask you, or refuse. It saves no grant and sends no attachments. Confirm on this computer for this task only.".into(),
            Self::AllowAccessOnce{..} => "Allow one scoped use attempt before the original request expires. The bouncer still checks the command and may ask you. This saves no grant.".into(),
            Self::BrowserDebugging { identity, scope, request_label, .. } => format!("{} asks to {}. Request: {}. Other programs can control all its profiles.", identity.description(), match scope { Some(crate::browser::bypass::BypassScope::Once) => "allow only the exact refused passkey or code request once", Some(crate::browser::bypass::BypassScope::FiveMinutes) => "allow owner passkeys and codes for 5 minutes across this instance", None => "trust this instance for agent fills with remote debugging" }, request_label),
            Self::CliCode { copy, .. } => format!("{} the current one-time code for the command line.", if *copy { "Copy" } else { "Show" }),
            Self::FillLogin {
                item_name,
                username,
                origin,
                ..
            } => format!(
                "Fill the login \"{item_name}\" ({username}) on {origin} in your browser. The page gets the username and the password once."
            ),
            Self::UpdateLogin { item_name, username, origin, .. } => format!(
                "For {origin}: update the password of \"{}\" ({}). The new password comes from the page. Other login details stay saved.",
                page_text(item_name),
                dialog_cut(username)
            ),
            // The site comes first: the title and the username come from the browser.
            Self::SaveLogin {
                title,
                username,
                origin,
            } => format!(
                "For {origin}: save the login \"{title}\" ({}). The password comes from the page.",
                dialog_cut(username)
            ),
            Self::CreateLogin {
                title,
                username,
                origin,
                length,
                symbols,
            } => format!(
                "For {origin}: create the login \"{title}\" ({}) with a new {length}-character password{}, and fill it in your browser.",
                dialog_cut(username),
                if *symbols { " with symbols" } else { " of letters and digits" }
            ),
            Self::SystemFillLogin {
                item_name,
                username,
                ..
            } => format!(
                "macOS AutoFill asks for the username and the password of the login \"{}\" ({}). macOS fills them in the app or on the website where you chose this login. If you did not just choose it in the AutoFill list, click Cancel.",
                page_text(item_name),
                page_text(username)
            ),
            Self::SystemFillCode {
                item_name, field, ..
            } => format!(
                "macOS AutoFill asks for the current code of \"{}\" of the login \"{}\". macOS fills this one code where you chose it. The setup key stays in Apassy. If you did not just choose it in the AutoFill list, click Cancel.",
                field_label(field),
                page_text(item_name)
            ),
            Self::FillCode {
                item_name,
                field,
                origin,
                ..
            } => format!(
                "For {origin}: fill the current code of \"{}\" from the login \"{item_name}\" in your browser. The page gets this one code. The setup key stays in Apassy.",
                field_label(field)
            ),
            Self::SignPasskey {
                request,
                accounts,
                extensions,
                ..
            } => describe_sign(request, accounts, self.passkey_account(), extensions),
            Self::CreatePasskey {
                request,
                user_name,
                user_display_name,
                attach_name,
                target,
                ..
            } => {
                let account = account_text(user_name, user_display_name);
                let place = match (attach_name, target) {
                    (Some(name), _) => format!("into the login \"{}\"", page_text(name)),
                    (None, crate::vault::PasskeyTarget::NewItem { title }) => {
                        format!("as the new login \"{}\"", page_text(title))
                    }
                    (None, crate::vault::PasskeyTarget::Attach { .. }) => {
                        "into a login".to_owned()
                    }
                };
                match &request.origin {
                    Some(origin) => format!(
                        "For {origin}: create a passkey for {} with the account {account}, and save it {place}. The page names the account; check it. The page gets the new public key.",
                        request.rp_id
                    ),
                    #[cfg(not(target_os = "linux"))]
                    None => format!(
                        "macOS asks to create a passkey for {} with the account {account}, and save it {place}. The request comes from an app or a website through the macOS passkey sheet; macOS checked that it is for {}. If you did not ask for it just now, click Cancel.",
                        request.rp_id, request.rp_id
                    ),
                    // Linux has no system passkey sheet: a request without a page.
                    #[cfg(target_os = "linux")]
                    None => format!(
                        "An app on this computer asks to create a passkey for {} with the account {account}, and save it {place}. The request has no page address, so Apassy cannot check where it comes from. If you did not ask for it just now, click Cancel.",
                        request.rp_id
                    ),
                }
            }
            Self::BackupVault { path } => format!("Write an encrypted vault backup to {}? The vault locks afterwards.",page_text(&path.display().to_string())),
            Self::ExportDecisions => "Export the decision log to the command line.".to_owned(),
            Self::RegisterSetupAgent { name } => format!("Connect {} and let it see all credential names without values? Its token goes to the command line; the bouncer decides each use.", page_text(name)),
            Self::RegisterAgent { name } => format!("Register {} and issue its agent token to the command line?",page_text(name)),
            Self::ApproveRun(run) => format!(
                "Approve one run of agent \"{}\": {}",
                run.agent,
                run.command.join(" ")
            ),
            Self::ApproveAndRemember(run) => format!(
                "Approve one run of agent \"{}\" and remember its pattern{}: {}. This adds one command-line teaching approval. Repeated approvals can activate this pattern in the bouncer gate; this is separate from a project allowance or evaluation permission. Hard checks still apply.",
                run.agent,
                run.remember
                    .as_ref()
                    .map_or_else(String::new, |offer| format!(
                        " {} (approval {} of {})",
                        offer.pattern,
                        offer.approvals + 1,
                        offer.needed
                    )),
                run.command.join(" ")
            ),
            Self::AllowOperation { operation, .. } => {
                format!("Let the agent use the operation {operation}.")
            }
            Self::SetProcessAccess { place, .. } => format!(
                "Save a process grant in {}. {GRANT_EFFECT}",
                place.describe()
            ),
            Self::GrantMany {
                item_ids, place, ..
            } => format!(
                "Save process grants for {} credentials in {}. {GRANT_EFFECT}",
                item_ids.len(),
                place.describe()
            ),
            Self::ShowAllCredentials { agent_name, .. } => format!(
                "Remove \"Only these items\" from {agent_name}. It sees all your credentials without values: names, usernames, hosts, and visible details. The bouncer decides each use."
            ),
            Self::GrantRequest {
                agent_name,
                item_name,
                place,
                ..
            } => format!(
                "Save a process grant for {agent_name} to {item_name} in {}. {GRANT_EFFECT}",
                place.describe()
            ),
            Self::SaveRule { .. } => "Save the rule of this process grant.".to_owned(),
            Self::SaveDeclaration { form, .. } => format!(
                "Save the declaration: {}, {} risk, provider {}.",
                form.environment.as_str(),
                form.risk.as_str(),
                form.provider
                    .as_deref()
                    .and_then(crate::vault::providers::find)
                    .map_or("none", |provider| provider.label.as_str())
            ),
            Self::SaveVariable {
                item_id,
                env_name,
                field,
                delivery,
            } => describe_variable(
                *item_id,
                env_name,
                field,
                delivery,
                labelled_setup_key(field),
            ),
            Self::ConfirmVariable {
                item_id,
                env_name,
                field,
                delivery,
                setup_key,
            } => describe_variable(*item_id, env_name, field, delivery, *setup_key),
            Self::SaveConnector { base_url, .. } => {
                format!("Send the token of this item to {base_url}.")
            }
            Self::ConfirmReview { .. } => {
                "Confirm the agent settings of this restored item.".to_owned()
            }
            Self::Unarchive { name, .. } => format!(
                "Bring \"{name}\" back from the archive. Agents can use it again; the bouncer decides each use."
            ),
            Self::RotateToken { agent_name, .. } => {
                format!("Give {agent_name} a new token. The old token stops working.")
            }
            Self::ConnectAgent {
                agent_name,
                show_all: true,
                ..
            } => format!(
                "Give {agent_name} a new token, and let it see the names of your credentials without values. The old token stops working."
            ),
            Self::ConnectAgent { agent_name, .. } => {
                format!("Give {agent_name} a new token. The old token stops working.")
            }
            Self::SetTokenLifetime { days } => {
                format!("Set the token lifetime to {} days.", days.trim())
            }
            Self::OpenCliSession => "Start a command-line session. apassy commands in your terminal can then list, add, and change credentials and agents for 30 idle minutes. Owner actions, including showing one-time codes, follow your \"How often to ask\" setting.".to_owned(),
            Self::BindVariables { variables } => match variables.len() {
                1 => "Bind 1 credential to the environment variable below. Programs get the real value.".to_owned(),
                count => format!(
                    "Bind {count} credentials to the environment variables below. Programs get the real values."
                ),
            },
            Self::AllowConnect {
                client_name,
                code,
                redirect_host,
                ..
            } => {
                // Where the code goes back; a loopback address can be any program of this
                // Mac, as the node's listener is on the loopback (review 0.5.16).
                let local = redirect_host.is_empty()
                    || crate::questions::envelope::is_local_redirect_host(redirect_host);
                format!(
                    concat!("Connect {} to this ", crate::computer!(), " as a new agent? {}.{} Allow only if the page in your browser shows this code: {}. The name comes from the agent and is not verified. It sees no credential until you choose some, and every run asks you."),
                    page_text(client_name),
                    page_text(&crate::questions::envelope::connect_returns_to(redirect_host)),
                    if local {
                        format!(" {}", crate::questions::envelope::LOCAL_CONNECT_WARNING)
                    } else {
                        String::new()
                    },
                    page_text(code)
                )
            }
            Self::AddRemoteAgent { name, days } => format!(
                "Add the remote agent {} and issue its token to the command line? The token works for {days} days. The agent sees no credential until you choose some, and every run asks you.",
                page_text(name)
            ),
            Self::TurnOnRemoteAccess => concat!("Turn on remote access? Remote agents can then reach this ", crate::computer!(), " through Tailscale Funnel while it is awake and the vault is unlocked. The name of this ", crate::computer!(), " appears in public certificate logs. Every remote run still asks you.").to_owned(),
            Self::ChooseAgentItems {
                agent_name, add, ..
            } => format!(
                "Let {} use {}? It sees their names, never their values. The bouncer still decides each use.",
                page_text(agent_name),
                if add.len() == 1 {
                    "1 more credential".to_owned()
                } else {
                    format!("{} more credentials", add.len())
                }
            ),
            _ => return None,
        })
    }
}

/// Text from a page or another program for the dialog and the vault: no control
/// character and no bidirectional format character (they could hide the site), trimmed,
/// at most 64 characters.
pub(crate) fn page_text(text: &str) -> String {
    let clean: String = text
        .chars()
        .filter(|c| !crate::browser::wire::hides_text(*c))
        .collect();
    dialog_cut(clean.trim())
}

/// At most 64 characters of a username from the browser, for the dialog.
pub(crate) fn dialog_cut(text: &str) -> String {
    let mut cut: String = text.chars().take(64).collect();
    if cut.len() < text.len() {
        cut.push('…');
    }
    cut
}

/// `"name" (display name)` of an account, cleaned for the dialog.
fn account_text(user_name: &str, display_name: &str) -> String {
    let name = page_text(user_name);
    let display = page_text(display_name);
    if display.is_empty() || display == name {
        format!("\"{name}\"")
    } else {
        format!("\"{name}\" ({display})")
    }
}

/// The dialog text of an assertion. The origin comes first: it is the origin in the
/// signed client data. The other accounts of the site are named, so the owner knows
/// that the check is for one of them.
/// The text of an assertion. Besides the signature it names what the WebAuthn
/// extensions give or store ([`PasskeyExtras::sentences`]), for the chosen account, or
/// for any account before the choice.
fn describe_sign(
    request: &PasskeyRequest,
    accounts: &[PasskeyAccount],
    chosen: Option<&PasskeyAccount>,
    extensions: &PasskeyRequestExtensions,
) -> String {
    let Some(account) = chosen else {
        let extras = PasskeyExtras::of(&extensions.for_any_credential()).sentences();
        return match &request.origin {
            Some(origin) => format!(
                "For {origin}: sign in to {} with a passkey. The page gets one signature.{extras} Choose the account before you confirm.",
                request.rp_id
            ),
            #[cfg(not(target_os = "linux"))]
            None => format!(
                "macOS asks to sign in to {} with a passkey. The request comes from an app or a website through the macOS passkey sheet; macOS checked that it is for {}.{extras} Choose the account before you confirm. If you did not just sign in, click Cancel.",
                request.rp_id, request.rp_id
            ),
            #[cfg(target_os = "linux")]
            None => format!(
                "An app on this computer asks to sign in to {} with a passkey. The request has no page address, so Apassy cannot check where it comes from.{extras} Choose the account before you confirm. If you did not just sign in, click Cancel.",
                request.rp_id
            ),
        };
    };
    let extras = PasskeyExtras::of(&extensions.for_credential(&account.credential_id)).sentences();
    let who = account_text(&account.user_name, &account.user_display_name);
    let login = page_text(&account.item_name);
    let mut text = match &request.origin {
        Some(origin) => format!(
            "For {origin}: sign in to {} as {who} with the passkey of the login \"{login}\". The page gets one signature.{extras}",
            request.rp_id
        ),
        #[cfg(not(target_os = "linux"))]
        None => format!(
            "macOS asks to sign in to {} as {who} with the passkey of the login \"{login}\". The request comes from an app or a website through the macOS passkey sheet; macOS checked that it is for {}.{extras} If you did not just sign in, click Cancel.",
            request.rp_id, request.rp_id
        ),
        #[cfg(target_os = "linux")]
        None => format!(
            "An app on this computer asks to sign in to {} as {who} with the passkey of the login \"{login}\". The request has no page address, so Apassy cannot check where it comes from.{extras} If you did not just sign in, click Cancel.",
            request.rp_id
        ),
    };
    let others: Vec<String> = accounts
        .iter()
        .filter(|other| other.credential_id != account.credential_id)
        .map(|other| account_text(&other.user_name, &other.user_display_name))
        .collect();
    if !others.is_empty() {
        text.push_str(&format!(
            " Other accounts for this site: {}. Choose the account before you confirm.",
            others.join(", ")
        ));
    }
    text
}

#[cfg(test)]
mod service_tests {
    use super::*;

    #[test]
    fn cli_and_connect_service_requests_preserve_the_owner_actions_and_text() {
        let request = OwnerRequest::OpenCliSession;
        assert!(matches!(
            request.service_action(),
            Some(OwnerAction::OpenCliSession)
        ));
        assert_eq!(
            request.service_reason().as_deref(),
            Some(
                "Start a command-line session. apassy commands in your terminal can then list, add, and change credentials and agents for 30 idle minutes. Owner actions, including showing one-time codes, follow your \"How often to ask\" setting."
            )
        );
        let request = OwnerRequest::RegisterAgent {
            name: "Test Agent".into(),
        };
        assert!(
            matches!(request.service_action(), Some(OwnerAction::RegisterAgent { name }) if name == "Test Agent")
        );
        assert_eq!(
            request.service_reason().as_deref(),
            Some("Register Test Agent and issue its agent token to the command line?")
        );
        let request = OwnerRequest::ConfirmReview { item_id: 7 };
        assert!(matches!(
            request.service_action(),
            Some(OwnerAction::ChangeItemRules { item_id: 7 })
        ));
        assert_eq!(
            request.service_reason().as_deref(),
            Some("Confirm the agent settings of this restored item.")
        );
        let request = OwnerRequest::AllowConnect {
            id: "request".into(),
            client_name: "Test Agent".into(),
            code: "123456".into(),
            redirect_host: "localhost".into(),
        };
        assert!(
            matches!(request.service_action(), Some(OwnerAction::AllowConnect { id, client_name, code, redirect_host })
            if id == "request" && client_name == "Test Agent" && code == "123456" && redirect_host == "localhost")
        );
        let reason = request.service_reason().unwrap();
        assert!(reason.contains("Test Agent"));
        assert!(reason.contains("123456"));
        assert!(reason.contains(crate::questions::envelope::LOCAL_CONNECT_WARNING));
    }
}
