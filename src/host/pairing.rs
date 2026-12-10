//! Pair an iPhone or Apple Watch through the vault's questions team.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::devices::{Error, Result, VaultSession, lock};
use super::owner_prompt::{OwnerPrompt, PromptContext, authorize_prompted};
use super::{Host, Topic, Waker};
use crate::broker::approvals::{
    LocalWindowSource, OwnerAction, OwnerAuthError, OwnerGate, OwnerProof,
};
use crate::native::AuthCancel;
use crate::questions::device_link::{LinkedDeviceKind, split_linked_device_name};
use crate::questions::envelope::Sealed;
use crate::questions::{QuestionsClient, QuestionsError};
use crate::relay::connect::{self, ConnectError};
use crate::relay::membership::{
    QuestionsAvailability, adopt_questions_team, enable_questions, on_hosted_relay,
    questions_availability, questions_membership, register_approval_device,
};
use crate::relay::pairing::PairingChannel;
use crate::sync::{DEFAULT_RELAY_URL, LinkCode, PendingLink, SyncError, device_name};
use crate::vault::{RelayMembership, Vault};

const POLL: Duration = Duration::from_secs(1);
const REFUSED_SEND_RETRY: Duration = Duration::from_secs(15);

#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Iphone,
    Watch,
}

#[derive(Clone, Serialize)]
pub struct Device {
    name: String,
    kind: Kind,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Step {
    Code,
    Words,
    Confirming,
    Sending,
    Done,
    Expired,
    Refused,
    Failed,
}

impl Step {
    fn terminal(self) -> bool {
        matches!(
            self,
            Self::Done | Self::Expired | Self::Refused | Self::Failed
        )
    }
}

#[derive(Clone, Serialize)]
pub struct Status {
    step: Step,
    words: Vec<String>,
    device: Option<Device>,
    expires_at: u64,
    error: Option<&'static str>,
}

#[derive(Serialize)]
pub struct Started<'a> {
    pairing: &'a str,
    step: Step,
    expires_at: u64,
}

pub struct Start {
    session: VaultSession,
    gate: OwnerGate,
    wake: Waker,
    name: String,
    plan: Plan,
}

enum Plan {
    Existing,
    EnableSync { team: String, relay: String },
    Create { relay: String },
}

fn hosted_url(url: &str) -> bool {
    on_hosted_relay(url)
        // The FFI integration tests use only an in-process relay on loopback.
        || cfg!(all(debug_assertions, feature = "insecure-test-kdf"))
            && url.strip_prefix("http://127.0.0.1:")
                .is_some_and(|port| port.parse::<u16>().is_ok_and(|port| port != 0))
}

fn hosted_member(member: &RelayMembership) -> bool {
    member.pin.is_none() && !member.key_pkcs8.is_empty() && hosted_url(&member.relay_url)
}

fn plan(vault: &mut Vault, kind: Kind) -> Result<Plan> {
    let unavailable = || {
        Error::new(
            "unavailable",
            "Pair from a Mac that uses the hosted questions team.",
        )
    };
    match questions_availability(vault)? {
        QuestionsAvailability::On { .. } => questions_membership(vault)?
            .filter(hosted_member)
            .map(|_| Plan::Existing)
            .ok_or_else(unavailable),
        QuestionsAvailability::CanTurnOn { team_id } if kind == Kind::Iphone => {
            let device = vault.relay_device()?.ok_or_else(unavailable)?;
            if device.uses_account_key()
                || vault
                    .relay_membership(&team_id)?
                    .is_none_or(|member| member.pin.is_some())
                || !hosted_url(&device.relay_url)
            {
                return Err(unavailable());
            }
            Ok(Plan::EnableSync {
                team: team_id,
                relay: device.relay_url,
            })
        }
        QuestionsAvailability::NeedsTeam if kind == Kind::Iphone => {
            let relay = vault.pending_connect()?.map(|pending| pending.relay_url);
            Ok(Plan::Create {
                relay: relay
                    .filter(|relay| hosted_url(relay))
                    .unwrap_or_else(|| DEFAULT_RELAY_URL.to_owned()),
            })
        }
        _ if kind == Kind::Watch => Err(Error::new(
            "unavailable",
            "Turn on the questions team before you pair an Apple Watch.",
        )),
        _ => Err(unavailable()),
    }
}

pub(super) fn available(vault: &mut Vault) -> Result<()> {
    plan(vault, Kind::Iphone).map(|_| ())
}

impl Start {
    pub fn prepare(host: &Host, kind: Kind) -> Result<Self> {
        let session = VaultSession::open(host)?;
        let name = host
            .registry()
            .get(&session.id)
            .ok_or_else(Error::changed)?
            .name
            .clone();
        let plan = session.with(|vault| plan(vault, kind))?;
        let host_wake = host.waker.clone();
        let questions_wake = host
            .questions
            .as_ref()
            .map(crate::questions::worker::QuestionsWorker::waker);
        let wake = Arc::new(move |topic| {
            if topic == Topic::Questions
                && let Some(wake) = &questions_wake
            {
                wake();
            }
            host_wake(topic);
        });
        Ok(Self {
            session,
            gate: host.owner_gate(),
            wake,
            name,
            plan,
        })
    }

    pub fn run(
        self,
        id: String,
        attempt: u64,
        kind: Kind,
        prompt: &Arc<OwnerPrompt>,
    ) -> Result<Pairing> {
        let device = device_name();
        let changed_team = !matches!(self.plan, Plan::Existing);
        match &self.plan {
            Plan::Existing => {}
            Plan::EnableSync { team, relay } => {
                let action = OwnerAction::EnableRelayQuestions {
                    relay_url: relay.clone(),
                    team_id: Some(team.clone()),
                };
                let (proof, cancel) = self.owner_check(prompt, attempt, &action)?;
                let seed = self.session.with(|vault| {
                    let seed = checked(proof, &action, &cancel, vault)?;
                    enable_sync_team(vault, relay, team, &device)?;
                    Ok(seed)
                })?;
                if let Some(seed) = seed {
                    seed.apply();
                }
            }
            Plan::Create { relay } => {
                let action = OwnerAction::EnableRelayQuestions {
                    relay_url: relay.clone(),
                    team_id: None,
                };
                let (proof, cancel) = self.owner_check(prompt, attempt, &action)?;
                let pending = self.session.with(|vault| {
                    if cancel.is_cancelled() {
                        return Err(Error::cancelled());
                    }
                    proof
                        .check(&action, &vault.epoch())
                        .map_err(|_| Error::changed())?;
                    connect::prepare_connect(vault, relay, &self.name, &device)
                        .map_err(connect_error)
                })?;
                let member = connect::create_connect(&pending).map_err(connect_error)?;
                let seed = self.session.with(|vault| {
                    let seed = checked(proof, &action, &cancel, vault)?;
                    keep_questions_team(vault, &member, &device, true)?;
                    Ok(seed)
                })?;
                if let Some(seed) = seed {
                    seed.apply();
                }
            }
        }
        if changed_team {
            (self.wake)(Topic::Devices);
            (self.wake)(Topic::Questions);
        }

        let client = self.session.with(|vault| {
            let member = questions_membership(vault)?
                .filter(hosted_member)
                .ok_or_else(Error::changed)?;
            if !matches!(
                questions_availability(vault)?,
                QuestionsAvailability::On { .. }
            ) {
                return Err(Error::changed());
            }
            Ok(QuestionsClient::from_membership(&member)?)
        })?;
        Pairing::start(id, kind, self.session, client, self.wake)
    }

    fn owner_check(
        &self,
        prompt: &Arc<OwnerPrompt>,
        attempt: u64,
        action: &OwnerAction,
    ) -> Result<(OwnerProof, AuthCancel)> {
        let cancel = AuthCancel::new();
        let proof = authorize(prompt, &self.gate, attempt, action, &self.session, &cancel)?;
        Ok((proof, cancel))
    }
}

pub(crate) fn enable_sync_team(
    vault: &mut Vault,
    relay: &str,
    team: &str,
    name: &str,
) -> std::result::Result<(), SyncError> {
    if vault
        .relay_device()?
        .is_none_or(|device| device.team_id != team || device.relay_url != relay)
    {
        return Err(SyncError::NotEnabled);
    }
    enable_questions(vault, name).map(|_| ())
}

pub(crate) fn keep_questions_team(
    vault: &mut Vault,
    member: &RelayMembership,
    name: &str,
    codeless: bool,
) -> std::result::Result<(), SyncError> {
    if codeless {
        vault.keep_connect_result(member)?;
    }
    adopt_questions_team(vault, member, name).map(|_| ())
}

pub(crate) fn code_channel(code: &LinkCode) -> Option<PairingChannel> {
    PairingChannel::generate(&code.link)
}

pub(crate) fn handoff_words(
    channel: &PairingChannel,
    client: &QuestionsClient,
    link: &PendingLink,
) -> Option<String> {
    if link.standalone_enrollment.is_some() {
        return None;
    }
    let enrollment = link.approval_enrollment.as_ref()?;
    channel.mac_safety_with_enrollment(
        client.team_id(),
        &link.public_key,
        &link.device_name,
        Some(enrollment),
    )
}

pub(crate) fn confirm_action(link: &PendingLink) -> OwnerAction {
    OwnerAction::ConfirmSyncDevice {
        link_id: link.id,
        device_name: link.device_name.clone(),
        public_key: link.public_key.clone(),
        approval_enrollment_digest: link.enrollment_digest(),
    }
}

pub(crate) fn seal_handoff(
    vault: &Vault,
    channel: &PairingChannel,
    team: &str,
    link: &PendingLink,
) -> std::result::Result<Sealed, crate::vault::VaultError> {
    channel.seal_with_enrollment(
        vault,
        team,
        &link.public_key,
        link.approval_enrollment.as_ref(),
    )
}

fn connect_error(error: ConnectError) -> Error {
    match error {
        ConnectError::Sync(error) => error.into(),
        ConnectError::Unsupported => Error::new(
            "unavailable",
            "The relay does not support a new questions team.",
        ),
        ConnectError::OriginChanged | ConnectError::JoinOtherMac => Error::changed(),
        _ => Error::new(
            "network",
            "The relay could not set up a questions team. Try again.",
        ),
    }
}

fn authorize(
    prompt: &Arc<OwnerPrompt>,
    gate: &OwnerGate,
    attempt: u64,
    action: &OwnerAction,
    session: &VaultSession,
    cancel: &AuthCancel,
) -> Result<OwnerProof> {
    if let Some(proof) = gate.reuse_local(action.clone(), LocalWindowSource::LocalOwner) {
        return Ok(proof);
    }
    let session = session.clone();
    let context = Arc::new(PromptContext {
        attempt,
        subject: "devices",
        question: None,
        item: None,
        deadline: prompt.deadline(),
        still_shown: Box::new(move || session.is_current()),
    });
    authorize_prompted(prompt, gate, action, context, false, cancel, || Ok(())).map_err(|error| {
        let code = match error {
            OwnerAuthError::Cancelled | OwnerAuthError::TouchIdCancelled => "cancelled",
            OwnerAuthError::SessionChanged => "changed",
            OwnerAuthError::VaultLocked => "locked",
            OwnerAuthError::WrongPassphrase => "wrong_passphrase",
            OwnerAuthError::TouchIdUnavailable { .. } => "unavailable",
            _ => "owner_check_failed",
        };
        Error::new(code, error.message())
    })
}

fn checked(
    mut proof: OwnerProof,
    action: &OwnerAction,
    cancel: &AuthCancel,
    vault: &Vault,
) -> Result<Option<crate::broker::approvals::owner_window::WindowSeed>> {
    if cancel.is_cancelled() {
        return Err(Error::cancelled());
    }
    proof
        .check(action, &vault.epoch())
        .map_err(|_| Error::changed())?;
    Ok(proof.take_window_seed())
}

struct Challenge {
    link: PendingLink,
    device: Device,
    words: Vec<String>,
}

struct Code {
    link: LinkCode,
    channel: PairingChannel,
    secret_link: Zeroizing<String>,
    existing_requests: BTreeSet<u64>,
}

struct Session {
    status: Status,
    code: Option<Arc<Code>>,
    challenge: Option<Arc<Challenge>>,
    handoff: Option<Arc<Sealed>>,
    send_after: Option<Instant>,
    committing: bool,
}

impl Session {
    fn finish(&mut self, step: Step, error: Option<&'static str>) {
        self.status.step = step;
        self.status.error = error;
        self.status.words.clear();
        self.code = None;
        self.challenge = None;
        self.handoff = None;
    }

    fn live(&self) -> Result<()> {
        if self.status.expires_at <= crate::vaults::now() || self.status.step == Step::Expired {
            return Err(Error::expired());
        }
        Ok(())
    }
}

struct Worker {
    vault: VaultSession,
    client: QuestionsClient,
    kind: Kind,
    state: Mutex<Session>,
    cancel: AuthCancel,
    wake: Waker,
}

pub struct Pairing {
    id: String,
    worker: Arc<Worker>,
    stop: mpsc::Sender<()>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl Pairing {
    fn start(
        id: String,
        kind: Kind,
        vault: VaultSession,
        client: QuestionsClient,
        wake: Waker,
    ) -> Result<Self> {
        // The relay can list pending requests from other sheets or an older code.
        // Keep those out even if the relay's coarse expiry filter includes them.
        let existing_requests = client
            .pending_links(None)?
            .into_iter()
            .map(|link| link.id)
            .collect();
        let link = client.create_link()?;
        let channel = code_channel(&link).ok_or_else(|| {
            Error::new(
                "unavailable",
                "Apassy could not make a secure pairing code.",
            )
        })?;
        let secret_link = channel.link(&link.link);
        if !vault.is_current() {
            return Err(Error::changed());
        }
        let worker = Arc::new(Worker {
            vault,
            client,
            kind,
            wake,
            state: Mutex::new(Session {
                status: Status {
                    step: Step::Code,
                    words: Vec::new(),
                    device: None,
                    expires_at: link.expires_at,
                    error: None,
                },
                code: Some(Arc::new(Code {
                    link,
                    channel,
                    secret_link,
                    existing_requests,
                })),
                challenge: None,
                handoff: None,
                send_after: None,
                committing: false,
            }),
            cancel: AuthCancel::new(),
        });
        let (stop, inbox) = mpsc::channel();
        let polling = worker.clone();
        let thread = thread::Builder::new()
            .name("apassy-mac-pair".to_owned())
            .spawn(move || {
                loop {
                    polling.poll();
                    if polling.cancel.is_cancelled() || lock(&polling.state).status.step.terminal()
                    {
                        break;
                    }
                    if !matches!(
                        inbox.recv_timeout(POLL),
                        Err(mpsc::RecvTimeoutError::Timeout)
                    ) {
                        break;
                    }
                }
            })
            .map_err(|_| Error::new("io", "Apassy could not start pairing."))?;
        worker.wake();
        Ok(Self {
            id,
            worker,
            stop,
            thread: Mutex::new(Some(thread)),
        })
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn started(&self) -> Started<'_> {
        Started {
            pairing: &self.id,
            step: Step::Code,
            expires_at: lock(&self.worker.state).status.expires_at,
        }
    }

    pub fn is_current(&self) -> bool {
        self.worker.vault.is_current()
    }

    pub fn terminal(&self) -> bool {
        lock(&self.worker.state).status.step.terminal()
    }

    pub fn status(&self) -> Result<Status> {
        if !self.is_current() {
            return Err(Error::changed());
        }
        Ok(lock(&self.worker.state).status.clone())
    }

    pub fn code(&self) -> Result<Zeroizing<String>> {
        if !self.is_current() {
            return Err(Error::changed());
        }
        let state = lock(&self.worker.state);
        state.live()?;
        let code = state
            .code
            .as_ref()
            .filter(|_| state.status.step == Step::Code)
            .ok_or_else(Error::changed)?;
        Ok(code.secret_link.clone())
    }

    pub fn confirm(&self, prompt: &Arc<OwnerPrompt>, gate: &OwnerGate, attempt: u64) -> Result<()> {
        let worker = &self.worker;
        let challenge = {
            let mut state = lock(&worker.state);
            state.live()?;
            if state.status.step != Step::Words {
                return Err(Error::changed());
            }
            let challenge = state.challenge.clone().ok_or_else(Error::changed)?;
            state.status.step = Step::Confirming;
            challenge
        };
        worker.wake();
        let result = worker.confirm(prompt, gate, attempt, &challenge);
        if result.is_err() {
            let mut state = lock(&worker.state);
            if state.status.step == Step::Confirming {
                let committed = state.committing;
                state.committing = false;
                if committed {
                    state.finish(
                        Step::Failed,
                        Some("Apassy could not complete the device confirmation."),
                    );
                } else {
                    state.status.step = Step::Words;
                }
            }
        }
        worker.wake();
        result
    }

    pub fn refuse(&self) -> Result<()> {
        let worker = &self.worker;
        worker.vault.with(|_| Ok(()))?;
        let link_id = {
            let mut state = lock(&worker.state);
            state.live()?;
            if state.status.step != Step::Words {
                return Err(Error::changed());
            }
            let id = state.challenge.as_ref().ok_or_else(Error::changed)?.link.id;
            state.status.step = Step::Confirming;
            state.committing = true;
            id
        };
        let result = worker.client.refuse_link(link_id);
        {
            let mut state = lock(&worker.state);
            state.committing = false;
            if result.is_ok() {
                state.finish(Step::Refused, None);
            } else {
                state.status.step = Step::Words;
            }
        }
        worker.wake();
        Ok(result?)
    }

    pub fn cancel(&self) -> Result<()> {
        let mut state = lock(&self.worker.state);
        if state.committing || state.status.step == Step::Sending {
            return Err(Error::new(
                "busy",
                "Apassy is completing the device confirmation.",
            ));
        }
        self.worker.cancel.cancel();
        state.finish(Step::Failed, None);
        drop(state);
        self.worker.client.close();
        let _ = self.stop.send(());
        self.worker.wake();
        Ok(())
    }

    pub fn shutdown(&self) {
        self.stop();
        if let Some(thread) = lock(&self.thread).take() {
            let _ = thread.join();
        }
    }

    fn stop(&self) {
        self.worker.cancel.cancel();
        self.worker.client.close();
        let _ = self.stop.send(());
    }

    pub fn restart(&self, id: String) -> Result<Self> {
        let worker = &self.worker;
        // Closing the old session also closes its relay client. Read a fresh client.
        let client = worker.vault.with(|vault| {
            Ok(QuestionsClient::from_membership(
                &worker.membership(vault)?,
            )?)
        })?;
        self.cancel()?;
        Self::start(
            id,
            worker.kind,
            worker.vault.clone(),
            client,
            worker.wake.clone(),
        )
    }
}

impl Drop for Pairing {
    fn drop(&mut self) {
        self.stop();
    }
}

impl Worker {
    fn wake(&self) {
        (self.wake)(Topic::Devices);
    }

    fn membership(&self, vault: &Vault) -> Result<RelayMembership> {
        questions_membership(vault)?
            .filter(|member| {
                hosted_member(member)
                    && member.team_id == self.client.team_id()
                    && Some(member.device_id) == self.client.device_id()
                    && member.public_key == self.client.public_key()
            })
            .ok_or_else(Error::changed)
    }

    fn poll(&self) {
        let current = self
            .vault
            .with(|vault| self.membership(vault).map(|_| ()))
            .is_ok();
        let (code, handoff) = {
            let mut state = lock(&self.state);
            if self.cancel.is_cancelled() || state.status.step.terminal() || state.committing {
                return;
            }
            if !current || state.live().is_err() {
                self.cancel.cancel();
                if !current {
                    state.finish(
                        Step::Failed,
                        Some("The open vault or its questions team changed."),
                    );
                } else if state.status.step == Step::Sending {
                    state.finish(
                        Step::Failed,
                        Some("The relay did not confirm the transfer of connection keys."),
                    );
                } else {
                    state.finish(Step::Expired, None);
                }
                drop(state);
                self.client.close();
                self.wake();
                return;
            }
            if state.status.step == Step::Confirming
                || state.send_after.is_some_and(|at| Instant::now() < at)
            {
                return;
            }
            (state.code.clone(), state.handoff.clone())
        };
        let Some(code) = code else { return };
        if let Some(sealed) = handoff {
            let result = code
                .channel
                .send(&self.client, code.link.expires_at, &sealed);
            let mut state = lock(&self.state);
            if state.status.step != Step::Sending {
                return;
            }
            if result.is_ok() {
                state.finish(Step::Done, None);
                drop(state);
                self.client.close();
                (self.wake)(Topic::Questions);
                self.wake();
            } else if matches!(
                result,
                Err(QuestionsError::Relay {
                    status: 400..=499,
                    ..
                })
            ) {
                state.send_after = Some(Instant::now() + REFUSED_SEND_RETRY);
            }
            return;
        }
        // Keep the shown link stable while the owner compares the words.
        if lock(&self.state).status.step != Step::Code {
            return;
        }
        let links = self.client.pending_links(Some(&code.link));
        let next = links
            .as_ref()
            .ok()
            .and_then(|links| links.iter().find_map(|link| self.challenge(&code, link)));
        let mut state = lock(&self.state);
        if state.status.step != Step::Code {
            return;
        }
        let error = links
            .is_err()
            .then_some("The relay did not answer. Apassy will try again.");
        let changed = state.status.error != error || next.is_some();
        state.status.error = error;
        if let Some(challenge) = next {
            state.status.step = Step::Words;
            state.status.words.clone_from(&challenge.words);
            state.status.device = Some(challenge.device.clone());
            state.challenge = Some(Arc::new(challenge));
        }
        drop(state);
        if changed {
            self.wake();
        }
    }

    fn challenge(&self, code: &Code, link: &PendingLink) -> Option<Challenge> {
        if code.existing_requests.contains(&link.id)
            || link.safety.is_none()
            || link.expires_at <= crate::vaults::now()
        {
            return None;
        }
        let (name, found) = split_linked_device_name(&link.device_name);
        let kind = match found?.0 {
            LinkedDeviceKind::Iphone => Kind::Iphone,
            LinkedDeviceKind::Watch => Kind::Watch,
        };
        let handoff_key = code
            .secret_link
            .rsplit_once("&handoff=")
            .and_then(|(_, handoff)| handoff.split('.').nth(2))?;
        if kind != self.kind
            || name.contains("apassy_lnk_")
            || name.contains("handoff=")
            || name.contains(handoff_key)
        {
            return None;
        }
        let words = handoff_words(&code.channel, &self.client, link)?;
        Some(Challenge {
            link: link.clone(),
            device: Device { name, kind },
            words: words.split_whitespace().map(str::to_owned).collect(),
        })
    }

    fn confirm(
        &self,
        prompt: &Arc<OwnerPrompt>,
        gate: &OwnerGate,
        attempt: u64,
        challenge: &Challenge,
    ) -> Result<()> {
        let action = confirm_action(&challenge.link);
        let mut proof = authorize(prompt, gate, attempt, &action, &self.vault, &self.cancel)?;
        let (seed, code) = self.vault.with(|vault| {
            self.membership(vault)?;
            if self.cancel.is_cancelled() {
                return Err(Error::cancelled());
            }
            proof
                .check(&action, &vault.epoch())
                .map_err(|_| Error::changed())?;
            let seed = proof.take_window_seed();
            let mut state = lock(&self.state);
            state.live()?;
            if challenge.link.expires_at <= crate::vaults::now() {
                return Err(Error::expired());
            }
            let code = state.code.clone().ok_or_else(Error::changed)?;
            if handoff_words(&code.channel, &self.client, &challenge.link).is_none() {
                return Err(Error::changed());
            }
            state.committing = true;
            Ok((seed, code))
        })?;
        let device = self.client.confirm_link(&challenge.link)?;
        let handoff = self.vault.with(|vault| {
            let member = self.membership(vault)?;
            register_approval_device(vault, &code.channel, &challenge.link, device.id, &proof)?;
            Ok(seal_handoff(
                vault,
                &code.channel,
                &member.team_id,
                &challenge.link,
            )?)
        })?;
        {
            let mut state = lock(&self.state);
            state.handoff = Some(Arc::new(handoff));
            state.committing = false;
            state.status.step = Step::Sending;
            state.status.error = None;
        }
        if let Some(seed) = seed {
            seed.apply();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::questions::device_link::{ApprovalLinkEnrollment, link_device_name};
    use crate::sync::{DeviceKey, encode_b64u};
    use aws_lc_rs::signature::{KeyPair, ML_DSA_65_SIGNING, PqdsaKeyPair};

    #[test]
    fn native_pairing_words_require_enrollment_bound_to_this_channel_and_device() {
        const TEAM: &str = "t_7k2m5q4x3c";
        let raw = format!(
            "https://relay.example.test/link#apassy_lnk_{TEAM}_{}",
            "ab".repeat(32)
        );
        let channel = PairingChannel::generate(&raw).unwrap();
        let mac = DeviceKey::generate().unwrap();
        let client = QuestionsClient::new(
            "https://relay.example.test",
            TEAM,
            1,
            mac.pkcs8().unwrap().clone(),
        )
        .unwrap();
        let recipient = DeviceKey::generate().unwrap();
        let presence = DeviceKey::generate().unwrap();
        let name = link_device_name("Phone", presence.public_key()).unwrap();
        let key = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &[91; 32]).unwrap();
        let mut enrollment = ApprovalLinkEnrollment {
            v: 2,
            key_id: "8f6cd820-d964-4ce7-bfeb-f4ffbaf82eba".to_owned(),
            epoch: 1,
            public_key: encode_b64u(key.public_key().as_ref()),
            proof: String::new(),
        };
        let transcript = channel
            .approval_enrollment_message(TEAM, recipient.public_key(), &name, &enrollment)
            .unwrap();
        let mut signature = vec![0; crate::questions::owner_approval_v2::SIGNATURE_BYTES];
        key.sign(&transcript, &mut signature).unwrap();
        enrollment.proof = encode_b64u(&signature);
        let mut link = PendingLink {
            id: 17,
            device_name: name,
            public_key: recipient.public_key().to_vec(),
            created_at: 1,
            expires_at: u64::MAX,
            safety: Some("owner compares the words".into()),
            approval_enrollment: Some(enrollment),
            standalone_enrollment: None,
        };
        assert!(handoff_words(&channel, &client, &link).is_some());
        let other_channel = PairingChannel::generate(&raw).unwrap();
        assert!(handoff_words(&other_channel, &client, &link).is_none());
        let shown = confirm_action(&link);
        link.approval_enrollment.as_mut().unwrap().epoch += 1;
        assert!(handoff_words(&channel, &client, &link).is_none());
        assert_ne!(shown, confirm_action(&link));
        link.approval_enrollment = None;
        assert!(handoff_words(&channel, &client, &link).is_none());
    }
}
