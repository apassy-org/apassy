//! Pair an iPhone or Apple Watch through the vault's questions team.
//!
//! The team lives on this Mac's own node ([`Route::ThisMac`]: an iPhone reaches it over
//! Tailscale, else through Apassy Connect) or on the hosted Apassy relay
//! ([`Route::Relay`]). [`choices`] says what the open vault allows; a team with a device
//! never changes its route.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::devices::{Error, Result, VaultSession, lock};
use super::node::RemoteControl;
use super::owner_prompt::{OwnerPrompt, PromptContext, authorize_prompted};
use super::{Host, Topic, Waker};
use crate::broker::approvals::{
    LocalWindowSource, OwnerAction, OwnerAuthError, OwnerGate, OwnerProof,
};
use crate::native::AuthCancel;
use crate::node::backend::NodeError;
use crate::node::tunnel::{ConnectReason, TunnelState};
use crate::node::{Node, PairingHold, PairingWay, has_other_device, has_pending_removal};
use crate::questions::device_link::{LinkedDeviceKind, split_linked_device_name};
use crate::questions::envelope::Sealed;
use crate::questions::{QuestionsClient, QuestionsError};
use crate::relay::connect::{self, ConnectError};
use crate::relay::membership::{
    QuestionsAvailability, adopt_questions_team, enable_questions, existing_questions_team,
    move_questions_to_relay, on_hosted_relay, primary_membership, questions_availability,
    questions_only, register_linked_device,
};
use crate::relay::pairing::{PairingChannel, pairing_route};
use crate::sync::{
    DEFAULT_RELAY_URL, LinkCode, PendingLink, RelayRefusal, RelayUrl, SyncError, TunnelRoute,
    device_name,
};
use crate::vault::{RelayMembership, Vault};

const POLL: Duration = Duration::from_secs(1);
const REFUSED_SEND_RETRY: Duration = Duration::from_secs(15);
/// The node of this Mac is ready for a code within this, or the start fails.
const READY_LIMIT: Duration = Duration::from_secs(60);
const READY_STEP: Duration = Duration::from_millis(200);
/// With the Tailscale route ready, a code waits this long for the tunnel to answer.
const TUNNEL_WAIT: Duration = Duration::from_secs(10);
/// A node that runs without its tunnel starts again within this.
const RESTART_WAIT: Duration = Duration::from_secs(20);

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
    via: Vec<&'static str>,
}

#[derive(Serialize)]
pub struct Started<'a> {
    pairing: &'a str,
    step: Step,
    expires_at: u64,
    via: &'a [&'static str],
}

/// Where the questions team of a pairing lives.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Route {
    /// This Mac's own node, over Tailscale or Apassy Connect.
    ThisMac,
    /// The hosted Apassy relay.
    Relay,
}

/// Why a route is missing in [`PairChoices`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reason {
    OtherMac,
    RemovedHere,
    RemoveFirst,
    Removing,
}

impl Reason {
    fn code(self) -> &'static str {
        match self {
            Self::OtherMac => "other_mac",
            Self::RemovedHere => "removed_here",
            Self::RemoveFirst => "remove_first",
            Self::Removing => "removing",
        }
    }

    fn text(self) -> &'static str {
        match self {
            Self::OtherMac => "Another computer holds these requests. Add the iPhone there.",
            Self::RemovedHere => "This Mac was removed. Add it again from another Mac.",
            Self::RemoveFirst => "To change the route, remove the paired devices first.",
            Self::Removing => "A device is still being removed. Try again soon.",
        }
    }

    fn error(self) -> Error {
        Error::new(self.code(), self.text())
    }
}

/// What the open vault allows for a new pairing (contract mac-core-v1 devices.md, `pair`).
/// It reads the vault and small files only: it says nothing about Tailscale or Connect.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PairChoices {
    /// Where the team of the vault is now.
    team: Option<Route>,
    routes: Vec<Route>,
    /// An Apple Watch can pair with the team of now.
    watch: bool,
    reason: Option<&'static str>,
    text: Option<&'static str>,
    #[serde(skip)]
    why: Option<Reason>,
}

impl PairChoices {
    fn new(team: Option<Route>, routes: &[Route], why: Option<Reason>, has_node: bool) -> Self {
        Self {
            team,
            routes: routes
                .iter()
                .copied()
                .filter(|route| has_node || *route != Route::ThisMac)
                .collect(),
            watch: team == Some(Route::Relay),
            reason: why.map(Reason::code),
            text: why.map(Reason::text),
            why,
        }
    }

    pub(super) fn can_add(&self) -> bool {
        !self.routes.is_empty()
    }

    pub(super) fn add_note(&self) -> Option<&'static str> {
        self.text.filter(|_| self.routes.is_empty())
    }
}

/// The routes that a new pairing of the open vault can take, by the table of the
/// contract: the first row that matches. `node`: this Mac's node, when this build has one.
pub(super) fn choices(vault: &Vault, node: Option<&Node>) -> Result<PairChoices> {
    use Route::{Relay, ThisMac};
    let row = |team, routes: &[Route], why| Ok(PairChoices::new(team, routes, why, node.is_some()));
    let member = primary_membership(vault)?;
    let own = node.and_then(|node| node.own_questions_team(vault));
    // A team that this Mac is not in: the one that the vault names, and without a
    // membership also the one that its devices are in.
    let elsewhere = existing_questions_team(vault)?.filter(|team| {
        member.is_none() || vault.questions_team().ok().flatten().as_ref() == Some(team)
    });
    if let Some(team) = elsewhere {
        let mine = vault
            .pending_connect()?
            .and_then(|pending| pending.created)
            .is_some_and(|(created, _)| created == team);
        return if mine {
            row(None, &[Relay], None)
        } else {
            row(None, &[], Some(Reason::OtherMac))
        };
    }
    if own.is_none() && member.as_ref().is_some_and(|member| !hosted_member(member)) {
        return row(None, &[], Some(Reason::OtherMac));
    }
    if matches!(
        questions_availability(vault)?,
        QuestionsAvailability::Removed { .. }
    ) {
        return row(None, &[], Some(Reason::RemovedHere));
    }
    if let Some(own) = own {
        return if has_other_device(vault, &own) {
            row(Some(ThisMac), &[ThisMac], Some(Reason::RemoveFirst))
        } else if has_pending_removal(vault, &own) {
            row(Some(ThisMac), &[ThisMac], Some(Reason::Removing))
        } else {
            row(Some(ThisMac), &[ThisMac, Relay], None)
        };
    }
    if let Some(hosted) = member {
        return if has_pending_removal(vault, &hosted) {
            row(Some(Relay), &[Relay], Some(Reason::Removing))
        } else if has_other_device(vault, &hosted) {
            row(Some(Relay), &[Relay], Some(Reason::RemoveFirst))
        } else {
            row(Some(Relay), &[ThisMac, Relay], None)
        };
    }
    row(None, &[ThisMac, Relay], None)
}

pub struct Start {
    session: VaultSession,
    gate: OwnerGate,
    wake: Waker,
    name: String,
    plan: Plan,
    /// This Mac's node, when this build has one.
    control: Option<Arc<RemoteControl>>,
}

/// A hosted team for the questions, when the vault has none there.
enum Hosted {
    /// The relay sync team of the vault gets the questions too. No relay call.
    Sync { team: String, relay: String },
    /// A new notifications-only team.
    New { relay: String },
}

impl Hosted {
    fn action(&self) -> OwnerAction {
        let (relay_url, team_id) = match self {
            Self::Sync { team, relay } => (relay.clone(), Some(team.clone())),
            Self::New { relay } => (relay.clone(), None),
        };
        OwnerAction::EnableRelayQuestions { relay_url, team_id }
    }
}

enum Plan {
    /// The hosted team of now.
    Existing,
    /// The vault has no team: one on the hosted relay.
    Relay(Hosted),
    /// Only this Mac is in the team `node_team` of its node: the questions go to the
    /// hosted relay.
    RelayFromNode {
        node_team: String,
        hosted: Hosted,
    },
    Node(NodePlan),
}

/// A pairing with this Mac's node.
struct NodePlan {
    /// The team of the vault now, on the node or on the hosted relay.
    team: Option<String>,
    /// The team is on the hosted relay, with only this Mac in it: the questions move to
    /// the node.
    swap: bool,
    /// The owner did not permit this route yet.
    check: bool,
}

impl NodePlan {
    /// Whether this plan changes nothing about the questions team: `own`, the one on this Mac's
    /// node now, is `team`, as it was when the plan was made.
    fn keeps(&self, team: &str, own: Option<&RelayMembership>) -> bool {
        !self.swap
            && self.team.as_deref() == Some(team)
            && own.is_some_and(|own| own.team_id == team)
    }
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

/// The membership of the questions of the vault, when it is one of `route`.
fn member_of(route: Route, vault: &Vault) -> Result<Option<RelayMembership>> {
    Ok(primary_membership(vault)?.filter(|member| match route {
        Route::ThisMac => member.pin.is_some(),
        Route::Relay => hosted_member(member),
    }))
}

pub(super) fn unavailable() -> Error {
    Error::new("unavailable", "This Mac cannot pair a device now.")
}

/// The hosted team that the questions of the vault can use: its relay sync team with a
/// key of its own, else a new one.
fn hosted_team(vault: &Vault) -> Result<Hosted> {
    if let Some(device) = vault.relay_device()?
        && !device.uses_account_key()
        && hosted_url(&device.relay_url)
        && vault
            .relay_membership(&device.team_id)?
            .is_some_and(|member| member.pin.is_none())
    {
        return Ok(Hosted::Sync {
            team: device.team_id,
            relay: device.relay_url,
        });
    }
    let relay = vault.pending_connect()?.map(|pending| pending.relay_url);
    Ok(Hosted::New {
        relay: relay
            .filter(|relay| hosted_url(relay))
            .unwrap_or_else(|| DEFAULT_RELAY_URL.to_owned()),
    })
}

fn plan(vault: &Vault, node: Option<&Node>, kind: Kind, route: Option<Route>) -> Result<Plan> {
    let choices = choices(vault, node)?;
    if kind == Kind::Watch {
        if route == Some(Route::ThisMac) || choices.team == Some(Route::ThisMac) {
            return Err(Error::new(
                "watch_needs_relay",
                "An Apple Watch needs the Apassy relay.",
            ));
        }
        return match choices.why {
            _ if choices.watch => Ok(Plan::Existing),
            Some(why) => Err(why.error()),
            None => Err(Error::new(
                "unavailable",
                "Turn on the questions team before you pair an Apple Watch.",
            )),
        };
    }
    let route = route.or(choices.team).unwrap_or(Route::Relay);
    if !choices.routes.contains(&route) {
        return Err(choices.why.map_or_else(unavailable, Reason::error));
    }
    let team = primary_membership(vault)?.map(|member| member.team_id);
    Ok(match (route, choices.team, team) {
        (Route::ThisMac, now, team) => Plan::Node(NodePlan {
            swap: now == Some(Route::Relay),
            check: now != Some(Route::ThisMac) || !vault.cloud_node_setting()?.tailnet_on,
            team,
        }),
        (Route::Relay, Some(Route::Relay), _) => Plan::Existing,
        (Route::Relay, Some(Route::ThisMac), Some(node_team)) => Plan::RelayFromNode {
            node_team,
            hosted: hosted_team(vault)?,
        },
        (Route::Relay, _, _) => Plan::Relay(hosted_team(vault)?),
    })
}

/// What one pairing talks to, and what its codes name.
pub(super) struct Target {
    pub(super) client: QuestionsClient,
    route: Route,
    via: Vec<&'static str>,
    /// The address and the name of this Mac's node in the code; `None`: the hosted relay,
    /// whose link names itself.
    pub(super) address: Option<(RelayUrl, String)>,
    /// The node keeps its tunnel for this pairing.
    hold: Option<PairingHold>,
    control: Option<Arc<RemoteControl>>,
}

impl Start {
    /// `route`: the choice of the owner. `None`: the route of the team of now, else the
    /// hosted relay.
    pub fn prepare(host: &Host, kind: Kind, route: Option<Route>) -> Result<Self> {
        let session = VaultSession::open(host)?;
        let name = host
            .registry()
            .get(&session.id)
            .ok_or_else(Error::changed)?
            .name
            .clone();
        let control = host.pairing_control();
        let node = control.as_ref().and_then(|control| control.node());
        let plan = session.with(|vault| plan(vault, node.as_deref(), kind, route))?;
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
            control,
        })
    }

    /// Make the first code. It blocks for the owner check, a relay call, and the start of
    /// this Mac's node; `cancel` ends each of them.
    pub fn run(
        self,
        id: String,
        attempt: u64,
        kind: Kind,
        prompt: &Arc<OwnerPrompt>,
        cancel: &AuthCancel,
    ) -> Result<Pairing> {
        let target = match &self.plan {
            Plan::Node(plan) => self.node_target(plan, attempt, prompt, cancel)?,
            Plan::Existing => self.hosted_target()?,
            Plan::Relay(hosted) => {
                self.use_relay(hosted, None, attempt, prompt, cancel)?;
                self.hosted_target()?
            }
            Plan::RelayFromNode { node_team, hosted } => {
                self.use_relay(hosted, Some(node_team), attempt, prompt, cancel)?;
                self.hosted_target()?
            }
        };
        if cancel.is_cancelled() {
            return Err(Error::cancelled());
        }
        Pairing::start(id, kind, self.session, target, self.wake)
    }

    fn team_changed(&self) {
        (self.wake)(Topic::Devices);
        (self.wake)(Topic::Questions);
    }

    /// Put the questions of the vault on `hosted` after the owner check: in place of the
    /// team `node_team` of this Mac's node, or as the first team. A relay that does not
    /// answer changes nothing.
    fn use_relay(
        &self,
        hosted: &Hosted,
        node_team: Option<&str>,
        attempt: u64,
        prompt: &Arc<OwnerPrompt>,
        cancel: &AuthCancel,
    ) -> Result<()> {
        let device = device_name();
        let action = hosted.action();
        let proof = self.owner_check(prompt, attempt, &action, cancel)?;
        let seed = match hosted {
            Hosted::Sync { team, relay } => self.session.with(|vault| {
                let seed = checked(proof, &action, cancel, vault)?;
                match node_team {
                    None => enable_sync_team(vault, relay, team, &device)?,
                    Some(node_team) => {
                        self.only_this_mac(vault, node_team)?;
                        let member = vault.relay_membership(team)?.ok_or_else(Error::changed)?;
                        // No device uses the direct connection any more.
                        vault.set_cloud_tailnet_on(false)?;
                        move_questions_to_relay(vault, &member, node_team, &device)?;
                    }
                }
                Ok(seed)
            })?,
            Hosted::New { relay } => {
                let pending = self.session.with(|vault| {
                    if cancel.is_cancelled() {
                        return Err(Error::cancelled());
                    }
                    proof
                        .check(&action, &vault.epoch())
                        .map_err(|_| Error::changed())?;
                    match node_team {
                        None => connect::prepare_connect(vault, relay, &self.name, &device),
                        Some(_) => connect::prepare_connect_move(vault, relay, &self.name, &device),
                    }
                    .map_err(connect_error)
                })?;
                let member = connect::create_connect(&pending).map_err(connect_error)?;
                self.session.with(|vault| {
                    let seed = checked(proof, &action, cancel, vault)?;
                    match node_team {
                        None => keep_questions_team(vault, &member, &device, true)?,
                        Some(node_team) => {
                            self.only_this_mac(vault, node_team)?;
                            vault.keep_connect_result(&member)?;
                            vault.set_cloud_tailnet_on(false)?;
                            move_questions_to_relay(vault, &member, node_team, &device)?;
                        }
                    }
                    Ok(seed)
                })?
            }
        };
        if let Some(seed) = seed {
            seed.apply();
        }
        self.team_changed();
        Ok(())
    }

    /// The questions are still on `team`, and only this Mac is in it: its route can
    /// change.
    fn only_this_mac(&self, vault: &Vault, team: &str) -> Result<()> {
        let member = primary_membership(vault)?
            .filter(|member| member.team_id == team)
            .ok_or_else(Error::changed)?;
        if has_other_device(vault, &member) {
            return Err(Reason::RemoveFirst.error());
        }
        if has_pending_removal(vault, &member) {
            return Err(Reason::Removing.error());
        }
        Ok(())
    }

    fn hosted_target(&self) -> Result<Target> {
        let client = self.session.with(|vault| {
            let member = member_of(Route::Relay, vault)?.ok_or_else(Error::changed)?;
            if !matches!(
                questions_availability(vault)?,
                QuestionsAvailability::On { .. }
            ) {
                return Err(Error::changed());
            }
            Ok(QuestionsClient::from_membership(&member)?)
        })?;
        Ok(Target {
            client,
            route: Route::Relay,
            via: vec!["relay"],
            address: None,
            hold: None,
            control: self.control.clone(),
        })
    }

    /// The team on this Mac's node: the route must be possible, the owner permits it,
    /// the node gets ready, and then the team is made or moved. The setting of the direct
    /// connection goes on only with the first device ([`Worker::confirm`]): until then the
    /// node runs for the hold of this pairing, so nothing stays on after it.
    fn node_target(
        &self,
        plan: &NodePlan,
        attempt: u64,
        prompt: &Arc<OwnerPrompt>,
        cancel: &AuthCancel,
    ) -> Result<Target> {
        let control = self.control.as_ref().ok_or_else(unavailable)?;
        let node = control.node().ok_or_else(unavailable)?;
        // No Touch ID for a route that cannot work.
        node_way(&node, &self.session, cancel)?;
        if plan.check {
            let action = OwnerAction::PairWithThisMac {
                team_id: plan.team.clone(),
            };
            let proof = self.owner_check(prompt, attempt, &action, cancel)?;
            let seed = self
                .session
                .with(|vault| checked(proof, &action, cancel, vault))?;
            if let Some(seed) = seed {
                seed.apply();
            }
        }
        self.team_on_node(plan, control, &node, cancel)
    }

    /// The team on this Mac's node for the owner action `action`, which covers the route
    /// too (`OwnerAction::AllowRequests`): a pairing without a code.
    ///
    /// The grant of an iPhone covers one watch in the team that is on this node now. It never makes
    /// a team, and it never moves the requests: with another team, or none, nothing goes on.
    pub(super) fn node_target_for(
        &self,
        action: &OwnerAction,
        cancel: &AuthCancel,
        check: impl FnOnce(&OwnerGate) -> Result<OwnerProof>,
    ) -> Result<Target> {
        let Plan::Node(plan) = &self.plan else {
            return Err(unavailable());
        };
        let control = self.control.as_ref().ok_or_else(unavailable)?;
        let node = control.node().ok_or_else(unavailable)?;
        let granted = match action {
            OwnerAction::AllowWatchByGrant { team_id, .. } => Some(team_id.as_str()),
            _ => None,
        };
        let same_team = |vault: &Vault| match granted {
            Some(team) if !plan.keeps(team, node.own_questions_team(vault).as_ref()) => {
                Err(Error::changed())
            }
            _ => Ok(()),
        };
        self.session.with(|vault| same_team(vault))?;
        node_way(&node, &self.session, cancel)?;
        let proof = check(&self.gate)?;
        self.session.with(|vault| {
            same_team(vault)?;
            checked(proof, action, cancel, vault).map(|_| ())
        })?;
        if granted.is_none() {
            return self.team_on_node(plan, control, &node, cancel);
        }
        let (hold, ready) = hold_ready(&self.session, control, &node, cancel)?;
        self.session.with(|vault| same_team(vault))?;
        ready.target(&self.session, control, &node, hold)
    }

    /// The questions team that the vault has before this step.
    pub(super) fn node_team(&self) -> Option<String> {
        match &self.plan {
            Plan::Node(plan) => plan.team.clone(),
            _ => None,
        }
    }

    fn team_on_node(
        &self,
        plan: &NodePlan,
        control: &Arc<RemoteControl>,
        node: &Arc<Node>,
        cancel: &AuthCancel,
    ) -> Result<Target> {
        let device = device_name();
        let (hold, ready) = hold_ready(&self.session, control, node, cancel)?;
        if plan.swap {
            let hosted = plan.team.as_deref().ok_or_else(Error::changed)?;
            self.swap_to_node(node, hosted, &device)?;
        } else {
            node.ensure_questions_team(self.session.slot(), &device)
                .map_err(node_error)?;
        }
        if plan.swap || plan.team.is_none() {
            self.team_changed();
        }
        ready.target(&self.session, control, node, hold)
    }

    /// Move the questions from the hosted team `hosted`, which only this Mac is in, to a
    /// new team on the node. Relay sync stays as it is.
    fn swap_to_node(&self, node: &Node, hosted: &str, device: &str) -> Result<()> {
        // The relay can know a device that this vault has not synced yet, and that device
        // would lose the requests: a relay that does not answer stops the move.
        let member = self.session.with(|vault| {
            self.only_this_mac(vault, hosted)?;
            Ok(primary_membership(vault)?.filter(questions_only))
        })?;
        if let Some(member) = member {
            let client = QuestionsClient::from_membership(&member)?;
            let devices = client.devices();
            client.close();
            let others = match devices {
                Ok(devices) => devices
                    .iter()
                    .any(|device| device.id != member.device_id && !device.current),
                // The relay ended this team, or this Mac's part in it: no request goes
                // through it any more.
                Err(
                    SyncError::RemovedFromRelay
                    | SyncError::Relay(
                        RelayRefusal::NotFound
                        | RelayRefusal::FreeEnded
                        | RelayRefusal::HostedRetired,
                    ),
                ) => false,
                Err(_) => {
                    return Err(Error::new(
                        "network",
                        "The Apassy relay did not answer. Try again.",
                    ));
                }
            };
            if others {
                return Err(Reason::RemoveFirst.error());
            }
        }
        let slot = self.session.slot();
        node.move_approvals(slot, device).map_err(node_error)?;
        if let Err(error) = self.session.with(|vault| self.only_this_mac(vault, hosted)) {
            node.cancel_move();
            return Err(error);
        }
        node.finish_move_alone(slot, device).map_err(node_error)?;
        Ok(())
    }

    pub(super) fn owner_check(
        &self,
        prompt: &Arc<OwnerPrompt>,
        attempt: u64,
        action: &OwnerAction,
        cancel: &AuthCancel,
    ) -> Result<OwnerProof> {
        authorize(prompt, &self.gate, attempt, action, &self.session, cancel)
    }
}

/// This Mac's node can get a route for its devices: `Ok`, else the reason.
pub(super) fn node_way(node: &Node, session: &VaultSession, cancel: &AuthCancel) -> Result<()> {
    match node.pairing_way(&|| cancel.is_cancelled() || !session.is_current()) {
        PairingWay::Ready => Ok(()),
        PairingWay::NoAccount => Err(connect_setup()),
        _ if cancel.is_cancelled() => Err(Error::cancelled()),
        PairingWay::Opening => Err(start_timeout()),
        PairingWay::Refused(reason) => Err(no_route(reason)),
    }
}

/// This Mac's node serves the vault session, and these are the routes of a code now.
pub(super) struct Ready {
    tailscale: bool,
    tunnel: Option<TunnelRoute>,
}

impl Ready {
    pub(super) fn target(
        self,
        session: &VaultSession,
        control: &Arc<RemoteControl>,
        node: &Node,
        hold: PairingHold,
    ) -> Result<Target> {
        let via = [
            self.tailscale.then_some("tailscale"),
            self.tunnel.as_ref().map(|_| "connect"),
        ]
        .into_iter()
        .flatten()
        .collect();
        let (client, url, name) = node
            .pairing_client(session.slot(), self.tunnel)
            .map_err(node_error)?;
        Ok(Target {
            client,
            route: Route::ThisMac,
            via,
            address: Some((url, name)),
            hold: Some(hold),
            control: Some(Arc::clone(control)),
        })
    }
}

/// Hold the node for a pairing and wait until it is ready for a code.
pub(super) fn hold_ready(
    session: &VaultSession,
    control: &RemoteControl,
    node: &Arc<Node>,
    cancel: &AuthCancel,
) -> Result<(PairingHold, Ready)> {
    // A node that waits for Tailscale takes it now, before the hold keeps it as it is.
    if node.is_running() {
        node.maintain();
        node.take_tailnet();
    }
    let hold = node.hold_pairing(session.epoch());
    let wake = control.wake_node();
    let ready = wait_ready(session, control, node, wake, cancel)?;
    Ok((hold, ready))
}

/// Wait until the node serves this vault session with a route for a code. A node that
/// must start again for this pairing does not count: its routes are the ones of before. It
/// holds no lock while it waits. It ends early on a cancel, a change of the vault session,
/// a start that failed after `wake`, or a Connect that refuses this Mac.
fn wait_ready(
    session: &VaultSession,
    control: &RemoteControl,
    node: &Node,
    wake: u64,
    cancel: &AuthCancel,
) -> Result<Ready> {
    let began = Instant::now();
    // Since when the node serves without an answer of the tunnel.
    let mut serving: Option<Instant> = None;
    loop {
        if cancel.is_cancelled() {
            return Err(Error::cancelled());
        }
        if !session.is_current() {
            return Err(Error::changed());
        }
        if node.serves() == Some(session.epoch()) && control.settled_after(wake) {
            let since = serving.get_or_insert_with(Instant::now).elapsed();
            let status = node.connect_status();
            let tailscale = node.tailnet_running();
            let origin = node.pairing_origin().is_some();
            let tunnel = status.tunnel.as_ref();
            let on = tunnel.is_some_and(|tunnel| tunnel.state == TunnelState::On);
            let wait = match tunnel {
                // It starts again for this pairing, with the tunnel.
                None if status.available => since < RESTART_WAIT,
                None => false,
                Some(tunnel) => {
                    tunnel.state == TunnelState::Connecting && (!tailscale || since < TUNNEL_WAIT)
                }
            };
            if on && !origin {
                // Connect named this Mac after the start: start again with that name.
                node.maintain();
            } else if origin && !wait && (tailscale || on) {
                let tunnel = on
                    .then(|| pairing_route(&status, &crate::connect::configured_origin()))
                    .flatten();
                if tailscale || tunnel.is_some() {
                    return Ok(Ready { tailscale, tunnel });
                }
                return Err(no_route(ConnectReason::Failed));
            } else if !tailscale
                && let Some(reason) = tunnel.and_then(|tunnel| tunnel.reason)
                && (reason != ConnectReason::Offline || since >= TUNNEL_WAIT)
            {
                return Err(match reason {
                    ConnectReason::NoAccount => connect_setup(),
                    reason => no_route(reason),
                });
            }
        } else {
            serving = None;
            if let Some(error) = control.failure_after(wake)
                && !matches!(error.code.as_str(), "connect_not_ready" | "node_stopped")
            {
                return Err(node_error(error));
            }
        }
        if began.elapsed() >= READY_LIMIT {
            return Err(start_timeout());
        }
        thread::sleep(READY_STEP);
    }
}

fn connect_setup() -> Error {
    Error::new(
        "connect_setup",
        "Turn on Tailscale, or set up Apassy Connect.",
    )
}

fn start_timeout() -> Error {
    Error::new(
        "start_timeout",
        "This Mac did not get ready in time. Try again.",
    )
}

fn no_route(reason: ConnectReason) -> Error {
    Error::new(
        "no_route",
        match reason {
            ConnectReason::NoPlan => "Turn on Tailscale. Your Connect plan has no remote access.",
            ConnectReason::SignedOut => "Turn on Tailscale. Apassy Connect is signed out.",
            ConnectReason::Offline => "Turn on Tailscale. Apassy Connect does not answer.",
            ConnectReason::TooManyMacs => {
                "Turn on Tailscale. Your Connect account has too many Macs."
            }
            ConnectReason::KeyInOtherVault => {
                "Turn on Tailscale. The Connect key is in another vault."
            }
            ConnectReason::Removed => {
                "Turn on Tailscale. This Mac was removed from your Connect account."
            }
            ConnectReason::NoAccount | ConnectReason::Failed => {
                "Turn on Tailscale. Apassy Connect did not accept this Mac."
            }
        },
    )
    .because(reason.word())
}

/// The error of a node step. The message of the node can name an address or a path, so
/// the owner reads a short text for its code.
pub(super) fn node_error(error: NodeError) -> Error {
    if let Some(reason) = ConnectReason::of_code(&error.code) {
        return match reason {
            ConnectReason::NoAccount => connect_setup(),
            reason => no_route(reason),
        };
    }
    let text = match error.code.as_str() {
        "vault_locked" | "conflict" | "not_found" => return Error::changed(),
        "vault_error" => return Error::new("io", "Apassy cannot read or save the vault."),
        "no_tailscale" | "tailscale_not_connected" | "tailscale_no_address" => {
            return connect_setup();
        }
        "service_off" => "Apassy’s agent service is off. Start it, then try again.",
        "tailnet_port_taken" => "Another program uses the port of this Mac.",
        "tailnet_serve_failed" => "Tailscale did not open the port of this Mac.",
        "cancelled" | "key_failed" | "node_key" => "Apassy could not read the key of this Mac.",
        _ => "This Mac could not start the direct connection.",
    };
    Error::new("start_failed", text)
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
    channel.mac_safety(client.team_id(), &link.public_key, &link.device_name)
}

pub(crate) fn confirm_action(link: &PendingLink) -> OwnerAction {
    OwnerAction::ConfirmSyncDevice {
        link_id: link.id,
        device_name: link.device_name.clone(),
        public_key: link.public_key.clone(),
    }
}

pub(crate) fn seal_handoff(
    vault: &Vault,
    channel: &PairingChannel,
    team: &str,
    link: &PendingLink,
) -> std::result::Result<Sealed, crate::vault::VaultError> {
    channel.seal(vault, team, &link.public_key)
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

pub(super) fn authorize(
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

pub(super) fn checked(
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
    route: Route,
    /// The routes that the code carries.
    via: Vec<&'static str>,
    /// Until the device is paired, or the pairing closes.
    hold: Mutex<Option<PairingHold>>,
    control: Option<Arc<RemoteControl>>,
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
        target: Target,
        wake: Waker,
    ) -> Result<Self> {
        let Target {
            client,
            route,
            via,
            address,
            hold,
            control,
        } = target;
        // The relay can list pending requests from other sheets or an older code.
        // Keep those out even if the relay's coarse expiry filter includes them.
        let existing_requests = client
            .pending_links(None)?
            .into_iter()
            .map(|link| link.id)
            .collect();
        let mut link = client.create_link()?;
        if let Some((url, name)) = &address {
            link = link.for_origin(url, Some(name))?;
        }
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
            route,
            hold: Mutex::new(hold),
            control,
            wake,
            state: Mutex::new(Session {
                status: Status {
                    step: Step::Code,
                    words: Vec::new(),
                    device: None,
                    expires_at: link.expires_at,
                    error: None,
                    via: via.clone(),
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
            via,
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
            via: &self.worker.via,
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
        self.can_cancel(&state)?;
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

    /// A new code on the same route, also after the old one expired. This Mac's node can
    /// have stopped or lost a route meanwhile: it waits for it again.
    pub fn restart(&self, id: String, cancel: &AuthCancel) -> Result<Self> {
        let worker = &self.worker;
        self.can_cancel(&lock(&worker.state))?;
        let target = match worker.route {
            Route::Relay => Target {
                // Closing the old session also closes its relay client: a fresh one.
                client: worker.vault.with(|vault| {
                    Ok(QuestionsClient::from_membership(
                        &worker.membership(vault)?,
                    )?)
                })?,
                route: worker.route,
                via: worker.via.clone(),
                address: None,
                hold: None,
                control: worker.control.clone(),
            },
            Route::ThisMac => {
                let control = worker.control.as_ref().ok_or_else(unavailable)?;
                let node = control.node().ok_or_else(unavailable)?;
                let (hold, ready) = hold_ready(&worker.vault, control, &node, cancel)?;
                // The team must still be the one of this pairing.
                worker.vault.with(|vault| worker.membership(vault))?;
                ready.target(&worker.vault, control, &node, hold)?
            }
        };
        self.cancel()?;
        Self::start(
            id,
            worker.kind,
            worker.vault.clone(),
            target,
            worker.wake.clone(),
        )
    }

    /// A confirmation that is on its way must end first.
    fn can_cancel(&self, state: &Session) -> Result<()> {
        if state.committing || state.status.step == Step::Sending {
            return Err(Error::new(
                "busy",
                "Apassy is completing the device confirmation.",
            ));
        }
        Ok(())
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
        member_of(self.route, vault)?
            .filter(|member| {
                member.team_id == self.client.team_id()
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
                // The device itself keeps the tunnel of the node now.
                lock(&self.hold).take();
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
        let error = links.is_err().then_some(match self.route {
            Route::ThisMac => "This Mac did not answer. Apassy will try again.",
            Route::Relay => "The relay did not answer. Apassy will try again.",
        });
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
        let proof = authorize(prompt, gate, attempt, &action, &self.vault, &self.cancel)?;
        let (seed, code) = self.vault.with(|vault| {
            self.membership(vault)?;
            let seed = checked(proof, &action, &self.cancel, vault)?;
            let mut state = lock(&self.state);
            state.live()?;
            if challenge.link.expires_at <= crate::vaults::now() {
                return Err(Error::expired());
            }
            let code = state.code.clone().ok_or_else(Error::changed)?;
            state.committing = true;
            Ok((seed, code))
        })?;
        let device = self.client.confirm_link(&challenge.link)?;
        let handoff = self.vault.with(|vault| {
            let member = self.membership(vault)?;
            if self.route == Route::ThisMac {
                vault.set_cloud_tailnet_on(true)?;
            }
            register_linked_device(
                vault,
                &member.team_id,
                device.id,
                &challenge.link.device_name,
                &challenge.link.public_key,
            )?;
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

    /// A grant of an iPhone stays in the team that is on the node: another team, none, a team that
    /// went meanwhile, and a team that would move are all refused.
    #[test]
    fn a_grant_never_makes_or_moves_a_team() {
        let plan = |team: Option<&str>, swap| NodePlan {
            team: team.map(str::to_owned),
            swap,
            check: false,
        };
        let own = |team: &str| RelayMembership {
            team_id: team.to_owned(),
            relay_url: "https://100.64.0.7:8444".to_owned(),
            device_id: 1,
            public_key: vec![4],
            key_pkcs8: Zeroizing::new(vec![1]),
            purposes: BTreeSet::new(),
            created_at: 0,
            pin: None,
            alt: Vec::new(),
        };
        assert!(plan(Some("t_a"), false).keeps("t_a", Some(&own("t_a"))));
        assert!(!plan(Some("t_a"), true).keeps("t_a", Some(&own("t_a"))));
        assert!(!plan(None, false).keeps("t_a", Some(&own("t_a"))));
        assert!(!plan(Some("t_a"), false).keeps("t_a", None));
        assert!(!plan(Some("t_a"), false).keeps("t_a", Some(&own("t_b"))));
        assert!(!plan(Some("t_b"), false).keeps("t_a", Some(&own("t_a"))));
    }
}
