//! Settings › Devices in the vault build: the view from the vault, the account of Apassy
//! Connect, and [`NodeCache`]; the route of "Add a Device…"; and the owner checks of the
//! direct connection and of each removal.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use eframe::egui;

use super::{
    AccountDevice, Action, AddKind, AddRoute, Address, Choice, DeviceEntry, DevicesSheet,
    DevicesView, Ended, GuideStep, Kind, Legacy, NodeProblem, NodeState, OwnServerView, Questions,
    RequestsView, RevokeIdentity, Route, RouteFacts, StepChoice, Target, TeamPlace,
};
use crate::broker::approvals::{OwnerAction, OwnerProof};
use crate::desktop::DesktopApp;
use crate::desktop::owner_check::{OwnerRequest, Task, TaskPoll};
use crate::node::NodeStatus;
use crate::node::funnel::Tailscale;
use crate::relay::membership::{
    FREE_RELAY_PATHS_END_VERSION, QuestionsAvailability, on_hosted_relay, questions_availability,
    questions_membership, this_device,
};
use crate::vault::{RelayMembership, TrustedDeviceKind};

/// While Settings › Devices shows, the node status is read again this often (on a
/// worker thread: it runs the Tailscale command line).
pub(crate) const READ_EVERY: Duration = Duration::from_secs(10);
/// While the guide waits for the Apassy Connect route of the node, it is read this often.
const READ_STARTING_EVERY: Duration = Duration::from_secs(2);
/// The guide gives up waiting for the Apassy Connect route after this long.
const START_AT_MOST: Duration = Duration::from_secs(45);
/// The words of a start that failed because the port is taken (`tailnet_port_taken`).
const PORT_TAKEN: &str = concat!(
    "on the tailnet address of this ",
    crate::computer!(),
    " is taken"
);

/// Why a change of the route or a removal failed: the device of a failed removal, and
/// the words.
type CallFailed = (Option<RevokeIdentity>, String);

/// The node status as the last read on a worker thread saw it. The section draws this
/// copy; a frame never runs the Tailscale command line.
#[derive(Default)]
pub(crate) struct NodeCache {
    /// `None` until the first read ends.
    pub(crate) status: Option<NodeStatus>,
    reading: Option<Task<NodeStatus>>,
    read_at: Option<Instant>,
    /// A change of the owner: read again at once.
    pub(crate) stale: bool,
    /// How many reads started (a test counts them).
    pub(crate) reads: u64,
    /// Since when the route is on without a bound front.
    starting_since: Option<Instant>,
    /// The direct connection was on in the last unlocked read.
    last_on: bool,
    /// A change of the route or a removal on its way.
    call: Option<Task<Result<String, CallFailed>>>,
    /// A lost worker reply may follow a committed identity migration.
    identity_call: bool,
    /// The same device in the Apassy Connect account as the removal on its way: due
    /// when the node confirms the removal.
    call_then: Option<String>,
    /// Wakes the window when a read or a call ends.
    repaint: Option<egui::Context>,
}

impl NodeCache {
    /// Read again at the next frame.
    pub(crate) fn invalidate(&mut self) {
        self.stale = true;
    }
}

impl DesktopApp {
    /// Read the node status again when the copy is older than [`READ_EVERY`] or a
    /// change made it stale, on a worker thread; take the result of a read that
    /// ended. The section calls it each frame: a frame reads only memory.
    pub(crate) fn poll_devices(&mut self, ctx: &egui::Context) {
        self.poll_devices_call();
        let Some(node) = self.cloud_node() else {
            return;
        };
        let cache = &mut self.ui.devices.cache;
        if cache.repaint.is_none() {
            cache.repaint = Some(ctx.clone());
        }
        if let Some(task) = &cache.reading {
            match task.poll() {
                TaskPoll::Waiting => return,
                TaskPoll::Done(status) => {
                    if status.tailnet.on || status.route_on {
                        cache.last_on = status.tailnet.on;
                    } else if self.owner_ui.session.epoch().is_some() {
                        cache.last_on = false;
                    }
                    cache.status = Some(status);
                }
                TaskPoll::Lost => {}
            }
            cache.reading = None;
            cache.read_at = Some(Instant::now());
        }
        let due = cache.stale || cache.read_at.is_none_or(|at| at.elapsed() >= READ_EVERY);
        if !due {
            if let Some(at) = cache.read_at {
                ctx.request_repaint_after(READ_EVERY.saturating_sub(at.elapsed()));
            }
            return;
        }
        cache.stale = false;
        cache.reads += 1;
        let vault = self.owner_ui.session.shared_vault();
        cache.reading = Some(Task::spawn(Some(ctx.clone()), move || node.status(&vault)));
    }

    /// The end of a change of the route or of a removal.
    fn poll_devices_call(&mut self) {
        let cache = &mut self.ui.devices.cache;
        let Some(task) = &cache.call else {
            return;
        };
        let done = match task.poll() {
            TaskPoll::Waiting => return,
            TaskPoll::Done(done) => Some(done),
            TaskPoll::Lost => None,
        };
        cache.call = None;
        let identity_call = std::mem::take(&mut cache.identity_call);
        cache.stale = true;
        // The account part of a removal waits for the part of the team.
        let then_account = cache.call_then.take();
        match done {
            Some(Ok(message)) => {
                if identity_call {
                    self.ui.devices.sheet = None;
                    self.ui.devices.adding = None;
                }
                self.ui.devices.accounts_due.extend(then_account);
                self.node_changed();
                self.set_ok(message);
            }
            Some(Err((device, message))) => {
                if let Some(device) = device {
                    self.ui.devices.failed.insert(device);
                }
                self.node_changed();
                self.set_err(message);
            }
            None if identity_call => {
                self.node_changed();
                self.set_err("The identity upgrade result was interrupted. Read the current full fingerprint in Settings > Devices before pairing again; the committed identity will not be replaced on retry.");
            }
            None => self.set_err("The node did not answer. Nothing changed."),
        }
    }

    /// After the owner check of the direct connection switch
    /// (`OwnerRequest::SetTailnetRoute`): the setting on its own thread, then the node
    /// starts or stops at the next comparison.
    pub(crate) fn devices_set_route(&mut self, on: bool, proof: OwnerProof) {
        if self.ui.devices.cache.identity_call {
            return self.set_err(
                "Wait for the node identity upgrade to finish before changing its route.",
            );
        }
        let Some(epoch) = self.owner_ui.session.epoch() else {
            return self.set_err("Unlock the vault first.");
        };
        if proof
            .check(&OwnerAction::SetTailnetRoute { on }, &epoch)
            .is_err()
        {
            return self.set_err("The owner check did not match. Nothing changed.");
        }
        let Some(node) = self.cloud_node() else {
            return self.set_err("This build has no node. Nothing changed.");
        };
        let vault = self.owner_ui.session.shared_vault();
        let repaint = self.ui.devices.cache.repaint.clone();
        self.ui.devices.cache.call_then = None;
        self.ui.devices.cache.call = Some(Task::spawn(repaint, move || {
            node.set_tailnet(&vault, on)
                .map(|()| {
                    if on {
                        "The direct connection (Tailscale) is on.".to_owned()
                    } else {
                        "The direct connection (Tailscale) is off.".to_owned()
                    }
                })
                .map_err(|error| (None, error.message))
        }));
        self.ui.devices.cache.starting_since = on.then(Instant::now);
    }

    /// Fresh local owner check names exactly the fingerprint shown in Settings.
    pub(crate) fn devices_migrate_identity(&mut self, pin: String, proof: OwnerProof) {
        if self.ui.devices.cache.call.is_some() {
            return self.set_err(
                "Wait for the current device change, then confirm the identity upgrade again.",
            );
        }
        let Some(node) = self.cloud_node() else {
            return self.set_err("This build has no node.");
        };
        let vault = self.owner_ui.session.shared_vault();
        self.ui.devices.cache.call_then = None;
        self.ui.devices.cache.identity_call = true;
        let repaint = self.ui.devices.cache.repaint.clone();
        self.ui.devices.cache.call = Some(Task::spawn(repaint, move || {
            node.migrate_identity(&vault, &pin, proof)
                .map(|new_pin| format!("Node identity upgraded. New full fingerprint: {new_pin}. Use Settings > Devices > Add a Device… to pair each device again and verify this fingerprint."))
                .map_err(|why| (None, why.message))
        }));
    }

    /// After the owner check of a removal (`OwnerRequest::RevokeNodeDevice`): a device
    /// of the node team on its own thread; a device of another server with today's
    /// removal and a relay revocation that is kept until the relay confirms it
    /// (`DesktopApp::questions_revoke_devices`); or this Mac leaves a Linux node. The
    /// same device in the Apassy Connect account goes next, with its own owner check
    /// ([`overlays`]), once the removal from the team is confirmed: by the node, by the
    /// Linux node, or by the relay for each device. A removal that fails or is not
    /// confirmed leaves it.
    pub(crate) fn devices_revoke(&mut self, request: &RevokeRequest, proof: OwnerProof) {
        if self.ui.devices.cache.identity_call {
            return self
                .set_err("Wait for the node identity upgrade to finish before removing a device.");
        }
        let then_account = self.ui.devices.then_account.take();
        let Some(epoch) = self.owner_ui.session.epoch() else {
            return self.set_err("Unlock the vault first.");
        };
        if proof.check(&request.action(), &epoch).is_err() {
            return self.set_err("The owner check did not match. Nothing was removed.");
        }
        drop(proof);
        let identity = request.identity();
        if let Some(identity) = &identity {
            self.ui.devices.failed.remove(identity);
        }
        let name = request.device_name.clone();
        if let Some(vault_id) = &request.linux_vault {
            return match self.relay_turn_off(vault_id, false, None) {
                Ok(()) => {
                    self.ui.devices.accounts_due.extend(then_account);
                    self.set_ok(format!("{name} revoked"));
                }
                Err(message) => {
                    self.ui.devices.failed.extend(identity);
                    self.set_err(message);
                }
            };
        }
        if !request.node {
            // One removal for the iPhone and its watches: "revoked" only after the relay
            // confirmed each device; until then each waits in the list. The account part
            // waits for that confirmation too.
            let uuids: Vec<String> = request
                .devices
                .iter()
                .filter(|(_, uuid)| !uuid.is_empty())
                .map(|(_, uuid)| uuid.clone())
                .collect();
            self.ui.devices.cache.stale = true;
            if !self.questions_revoke_devices(&name, &uuids, then_account) {
                self.ui.devices.failed.extend(identity);
            }
            return;
        }
        let Some(node) = self.cloud_node() else {
            return self.set_err("This build has no node. Nothing was removed.");
        };
        let vault = self.owner_ui.session.shared_vault();
        let devices = request.devices.clone();
        let repaint = self.ui.devices.cache.repaint.clone();
        self.ui.devices.cache.call_then = then_account;
        self.ui.devices.cache.call = Some(Task::spawn(repaint, move || {
            for (id, uuid) in devices {
                node.revoke_device(&vault, id, &uuid)
                    .map_err(|error| (identity.clone(), error.message))?;
            }
            Ok(format!("{name} revoked"))
        }));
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

impl RevokeRequest {
    /// The identity of the device that the removal is for (its first device), as
    /// [`Target::revoke_identity`] gives it for its row.
    pub(crate) fn identity(&self) -> Option<RevokeIdentity> {
        let (id, uuid) = self.devices.first()?;
        Some(match (&self.linux_vault, self.node) {
            (Some(vault), _) => RevokeIdentity::Linux {
                vault: vault.clone(),
                team_id: self.team_id.clone(),
                device_id: *id,
            },
            (None, true) => RevokeIdentity::Node {
                team_id: self.team_id.clone(),
                id: *id,
                uuid: Some(uuid.clone()).filter(|uuid| !uuid.is_empty()),
            },
            (None, false) => RevokeIdentity::Hosted {
                team_id: self.team_id.clone(),
                id: Some(*id).filter(|id| *id != 0),
                uuid: uuid.clone(),
            },
        })
    }

    pub fn action(&self) -> OwnerAction {
        OwnerAction::RevokeNodeDevice {
            team_id: self.team_id.clone(),
            device_ids: self.devices.iter().map(|(id, _)| *id).collect(),
            device_name: self.device_name.clone(),
        }
    }
}

/// The status line of Settings › Devices in the list of sections.
pub(crate) fn status_line(app: &DesktopApp) -> String {
    let broken = app
        .owner
        .notifications
        .as_ref()
        .is_some_and(|center| !center.view().channel.can_deliver());
    let line = view(app).status_line();
    if broken {
        format!("Notifications off · {line}")
    } else {
        line
    }
}

/// The owner's setting of the direct connection, without Tailscale.
fn direct_setting(app: &DesktopApp) -> bool {
    app.owner_ui
        .session
        .with_vault(|vault| vault.cloud_node_setting().ok().map(|s| s.tailnet_on))
        .flatten()
        .unwrap_or(false)
}

/// The state of the direct connection from the cache, the vault, and the failure of the
/// start.
fn node_state(app: &DesktopApp) -> (NodeState, Option<NodeProblem>, bool) {
    let locked = app
        .owner_ui
        .session
        .with_vault(|vault| vault.is_locked())
        .unwrap_or(true);
    let cache = &app.ui.devices.cache;
    if locked {
        let state = if cache.last_on {
            NodeState::Locked
        } else {
            NodeState::Off
        };
        return (state, None, true);
    }
    if app.cloud_node().is_none() {
        return (NodeState::Missing, None, false);
    }
    // Before the first read: the setting of the vault, without Tailscale.
    let setting_on = direct_setting(app);
    let Some(status) = &cache.status else {
        let state = if setting_on {
            NodeState::On { address: None }
        } else {
            NodeState::Off
        };
        return (state, None, false);
    };
    let tailnet = &status.tailnet;
    match &status.tailscale {
        Tailscale::Missing => return (NodeState::Missing, None, false),
        Tailscale::NotConnected { .. } if !tailnet.running => {
            return (NodeState::NotConnected, None, false);
        }
        _ => {}
    }
    if !setting_on {
        return (NodeState::Off, None, false);
    }
    let origin = tailnet.origin.clone().filter(|_| tailnet.running);
    let Some(origin) = origin else {
        // On, without a bound front: "Starting…", then the problem.
        let failure = app.node.failed.as_ref().map(|(_, message)| message.clone());
        let waited = cache
            .starting_since
            .is_none_or(|since| since.elapsed() >= super::STARTING_FOR);
        let problem = match failure {
            Some(message) if message.contains(PORT_TAKEN) => Some(NodeProblem::PortTaken {
                port: tailnet.port,
                before_pairing: before_pairing(app),
            }),
            Some(message) if waited => Some(NodeProblem::Failed(message)),
            _ => None,
        };
        return (NodeState::On { address: None }, problem, false);
    };
    let address = Address {
        ipv4: super::origin_host(&origin),
        origin: origin.clone(),
        port: tailnet.port,
        words: tailnet.pin_words.clone(),
    };
    // The paired devices know another address of this Mac.
    let changed = app
        .owner_ui
        .session
        .with_vault(|vault| questions_membership(vault).ok().flatten())
        .flatten()
        .is_some_and(|membership| membership.pin.is_some() && membership.relay_url != origin);
    let problem = changed.then_some(NodeProblem::AddressChanged);
    (
        NodeState::On {
            address: Some(address),
        },
        problem,
        false,
    )
}

/// No device paired with this Mac's node yet: the port may still change.
fn before_pairing(app: &DesktopApp) -> bool {
    !app.owner_ui
        .session
        .with_vault(|vault| questions_membership(vault).ok().flatten())
        .flatten()
        .is_some_and(|membership| membership.pin.is_some())
}

/// The node of this Mac runs on Apassy Connect now, from the cached status (a frame reads
/// no file).
fn connect_running(app: &DesktopApp) -> bool {
    app.ui.devices.cache.status.as_ref().is_some_and(|status| {
        status.connect.available
            && status.connect.on
            && status.connect.running
            && status.connect.public_name.is_some()
    })
}

/// The node of this Mac has the account of Apassy Connect for its route.
fn connect_route_available(app: &DesktopApp) -> bool {
    app.ui
        .devices
        .cache
        .status
        .as_ref()
        .is_some_and(|status| status.connect.available)
}

/// The direct connection runs: the node has its origin on the tailnet.
fn direct_running(app: &DesktopApp) -> bool {
    app.ui
        .devices
        .cache
        .status
        .as_ref()
        .is_some_and(|status| status.tailnet.running && status.tailnet.origin.is_some())
}

/// Where a team runs, from its membership: pinned is this Mac's node.
fn place_of(membership: &RelayMembership) -> TeamPlace {
    if membership.pin.is_some() {
        TeamPlace::Node
    } else if on_hosted_relay(&membership.relay_url) {
        TeamPlace::Hosted
    } else {
        TeamPlace::OwnServer
    }
}

/// The team of the open, unlocked vault: its availability and the membership of this Mac.
fn team_of(app: &DesktopApp) -> Option<(QuestionsAvailability, Option<RelayMembership>)> {
    app.owner_ui
        .session
        .with_vault(|vault| {
            if vault.is_locked() {
                return None;
            }
            let availability = questions_availability(vault).ok()?;
            let membership = questions_membership(vault).ok().flatten();
            Some((availability, membership))
        })
        .flatten()
}

/// What the route of "Add a Device…" decides from, now.
pub(crate) fn route_facts(app: &DesktopApp) -> RouteFacts {
    let team = team_of(app);
    let join_team = matches!(team, Some((QuestionsAvailability::JoinTeam { .. }, _)));
    let place = match &team {
        Some((QuestionsAvailability::NeedsTeam | QuestionsAvailability::JoinTeam { .. }, _))
        | None => None,
        Some((_, membership)) => membership.as_ref().map(place_of),
    };
    RouteFacts {
        connect: super::super::connect::live::account_devices(app).is_some(),
        connect_route: connect_route_available(app),
        connect_running: connect_running(app),
        team: place,
        join_team,
        direct: direct_running(app),
    }
}

/// The view of the section now.
pub(crate) fn view(app: &DesktopApp) -> DevicesView {
    let (node, problem, locked) = node_state(app);
    let direct_on = !locked && direct_setting(app);
    let cache = &app.ui.devices.cache;
    let tailnet = cache.status.as_ref().map(|status| &status.tailnet);
    let on_node = matches!(node, NodeState::On { address: Some(_) });
    let elsewhere = tailnet.is_some_and(|tailnet| tailnet.questions_elsewhere.is_some());
    let can_move = on_node && problem.is_none() && elsewhere && app.questions_can_move();
    let can_move_connect = !locked && connect_running(app) && elsewhere && app.questions_can_move();
    let connect_pending = !locked && app.questions_connect_pending().is_some();
    let account = if locked {
        None
    } else {
        super::super::connect::live::account_devices(app)
    };
    let mut devices = if locked {
        Vec::new()
    } else {
        device_rows(app, account.as_ref())
    };
    if devices.is_empty() {
        devices.push(this_mac_row(false));
    }
    for device in &mut devices {
        device.failed |= device
            .target
            .revoke_identity()
            .is_some_and(|identity| app.ui.devices.failed.contains(&identity));
    }
    let mut notes = notes(app);
    // The code of Apassy Connect that the guide asked for a Mac, and did not get.
    if app.ui.devices.adding == Some(AddKind::Mac)
        && app.ui.connect.sheet.is_none()
        && let Some(error) = app.ui.connect.live.last_error()
    {
        notes.push((error.to_owned(), super::Tone::Critical));
    }
    if let Some(account) = &account {
        if !account.verified {
            notes.push((
                super::super::connect::LIST_NOT_VERIFIED.to_owned(),
                super::Tone::Critical,
            ));
        } else if account.nearly_full {
            notes.push((
                super::super::connect::LIST_NEARLY_FULL.to_owned(),
                super::Tone::Warning,
            ));
        }
    }
    let team = if locked { None } else { team_of(app) };
    let place = team
        .as_ref()
        .and_then(|(_, membership)| membership.as_ref().map(place_of));
    let ended = app.questions_ended().map(|why| match why {
        crate::relay::membership::PathEnded::FreeEnded => Ended::Free,
        crate::relay::membership::PathEnded::Retired => Ended::Retired,
    });
    // The old hosted team: the D14 notice of its server, or the end that it said (`410`).
    let hosted = place == Some(TeamPlace::Hosted) || app.questions_free_notice().is_some();
    let legacy = (!locked && (hosted || ended.is_some())).then(|| Legacy {
        ended,
        version: FREE_RELAY_PATHS_END_VERSION.to_owned(),
        blocks: account.is_none() && !direct_running(app),
    });
    let own_server = (!locked).then(|| OwnServerView {
        host: team
            .as_ref()
            .and_then(|(_, membership)| membership.as_ref())
            .filter(|membership| place_of(membership) == TeamPlace::OwnServer)
            .map(|membership| super::origin_host(&membership.relay_url)),
        can_set_up: matches!(team, Some((QuestionsAvailability::NeedsTeam, _))),
    });
    DevicesView {
        node,
        problem,
        locked,
        direct_on,
        can_move,
        can_move_connect,
        connect_pending,
        devices,
        notes,
        wifi: None,
        requests: Some(requests_view(app, ended.is_some())),
        own_server,
        legacy,
        old_server_entry: !locked && app.questions_old_hosted_entry(),
        advanced: app.ui.devices.advanced,
        now: crate::desktop::companion::now(),
    }
}

/// The requests of the open vault ("Unlock the vault to change it." while locked) and the
/// feed switch.
fn requests_view(app: &DesktopApp, ended: bool) -> RequestsView {
    let questions = match team_of(app).map(|(availability, _)| availability) {
        Some(QuestionsAvailability::On { .. }) if ended => Questions::Ended,
        Some(QuestionsAvailability::On { .. }) => Questions::On,
        Some(QuestionsAvailability::CanTurnOn { .. }) => Questions::CanTurnOn,
        Some(QuestionsAvailability::NeedsTeam) => Questions::NeedsTeam,
        Some(QuestionsAvailability::JoinTeam { .. }) => Questions::JoinTeam,
        Some(QuestionsAvailability::Removed { sync: false, .. }) => Questions::Removed,
        Some(QuestionsAvailability::Removed { sync: true, .. }) => Questions::RemovedSync,
        None => Questions::Locked,
    };
    RequestsView {
        questions,
        feed_shown: !app.ui.feed_off,
    }
}

/// "Show Agents on My Other Devices" on or off. Off: the questions waiter deletes the
/// feed of this Mac from the server on its own thread, and takes no action from the
/// other devices.
pub(crate) fn set_feed_shown(app: &mut DesktopApp, on: bool) {
    app.ui.set_feed_off(!on);
    if let Some(questions) = &app.owner.questions {
        questions.set_feed(on);
    }
}

/// The row of this Mac: it hosts the approvals on its node, or asks for them.
fn this_mac_row(hosts: bool) -> DeviceEntry {
    let mut row = DeviceEntry::new(
        &crate::sync::device_name(),
        Kind::Mac,
        None,
        Target::ThisMac,
    );
    row.roles = vec![if hosts {
        "Hosts approvals".to_owned()
    } else {
        "Asks for approvals".to_owned()
    }];
    row
}

/// The problems of the questions waiter and of the feed, one line each.
fn notes(app: &DesktopApp) -> Vec<(String, super::Tone)> {
    let mut notes = Vec::new();
    if app
        .node
        .node
        .as_ref()
        .is_some_and(|node| node.serve_without_peer_addresses())
    {
        notes.push((
            crate::net::tailnet::SERVE_WITHOUT_PEER_ADDRESSES.to_owned(),
            super::Tone::Warning,
        ));
    }
    // Removed devices whose rows cannot be read: the others still revoke.
    if let Some(note) = app.questions_unreadable_note() {
        notes.push((note, super::Tone::Warning));
    }
    let Some(view) = app
        .owner
        .questions
        .as_ref()
        .map(|questions| questions.view())
    else {
        return notes;
    };
    if view.unsupported
        && let Some(problem) = view.problem
    {
        notes.push((problem, super::Tone::Critical));
    }
    if !app.ui.feed_off
        && let Some(problem) = view.feed_problem
    {
        notes.push((problem, super::Tone::Warning));
    }
    notes
}

/// One row for each device of the owner: this Mac first, then the trusted devices of the
/// questions team (through the node or another server), the Linux nodes that a vault of
/// the list syncs through, and the devices of the Apassy Connect account; a device of the
/// account with the name and kind of a row is that row. Each Apple Watch follows the
/// iPhone of its route.
fn device_rows(
    app: &DesktopApp,
    account: Option<&super::super::connect::live::AccountDevices>,
) -> Vec<DeviceEntry> {
    let entry = app.current_vault();
    let vault_name = entry.map(|entry| entry.name.clone()).unwrap_or_default();
    let syncs = entry.is_some_and(|entry| entry.sync_relay().is_some());
    let found = app.owner_ui.session.with_vault(|vault| {
        let membership = questions_membership(vault).ok().flatten();
        let me = membership
            .as_ref()
            .and_then(|membership| this_device(vault, membership).ok().flatten());
        let devices = vault.trusted_devices().unwrap_or_default();
        (membership, me, devices)
    });
    let Some((membership, me, trusted)) = found else {
        return Vec::new();
    };
    let tailnet = app
        .ui
        .devices
        .cache
        .status
        .as_ref()
        .map(|status| &status.tailnet);
    let node_seen: BTreeMap<u64, Option<u64>> = tailnet
        .map(|tailnet| {
            tailnet
                .devices
                .iter()
                .map(|device| (device.id, device.last_seen_at))
                .collect()
        })
        .unwrap_or_default();
    let on_node = membership.as_ref().is_some_and(|membership| {
        membership.pin.is_some() && tailnet.is_some_and(|tailnet| tailnet.questions_team.is_some())
    });
    // A node with only the Apassy Connect route: its devices reach it through Connect.
    let node_route = match app.ui.devices.cache.status.as_ref() {
        Some(status) if !status.tailnet.running && status.connect.running => Route::Connect,
        _ => Route::Direct,
    };
    let team_route = membership
        .as_ref()
        .map(|membership| match place_of(membership) {
            TeamPlace::Node => node_route,
            TeamPlace::Hosted => Route::Hosted,
            TeamPlace::OwnServer => Route::OwnServer,
        });
    let mut rows = vec![this_mac_row(on_node)];
    let me_uuid = me.map(|me| me.uuid);
    for device in trusted {
        if me_uuid.as_deref() == Some(device.uuid.as_str()) {
            continue;
        }
        let team = membership
            .as_ref()
            .map(|membership| membership.team_id.clone());
        let relay_id = team
            .as_ref()
            .and_then(|team| device.relay_devices.get(team).copied());
        let kind = match device.kind {
            TrustedDeviceKind::Mac => Kind::Mac,
            TrustedDeviceKind::Iphone => Kind::Iphone,
            TrustedDeviceKind::Watch => Kind::Watch,
        };
        let role = match kind {
            Kind::Iphone => "Approves runs".to_owned(),
            Kind::Watch => "Sees requests".to_owned(),
            Kind::Mac if syncs => format!("Syncs {vault_name}"),
            _ => "Asks for approvals".to_owned(),
        };
        let route = team_route;
        let target = match (&team, on_node) {
            (Some(team_id), true) => Target::Node {
                team_id: team_id.clone(),
                id: relay_id.unwrap_or(0),
                uuid: Some(device.uuid.clone()),
            },
            (Some(team_id), false) => Target::Hosted {
                team_id: team_id.clone(),
                id: relay_id,
                uuid: device.uuid.clone(),
            },
            (None, _) => Target::Hosted {
                team_id: String::new(),
                id: None,
                uuid: device.uuid.clone(),
            },
        };
        let mut row = DeviceEntry::new(&device.name, kind, route, target);
        row.roles = vec![role];
        row.last_contact = relay_id.and_then(|id| node_seen.get(&id).copied().flatten());
        rows.push(row);
    }
    // Removed devices whose revocation on another server is not confirmed yet: they can
    // no longer answer, but the server may still route to them. Try Again sends the
    // revocation again. A device removed under 0.5.22 that the relay still lists shows
    // here too, and goes at the first unlock.
    if !on_node && membership.is_some() {
        for (pending, failed) in app.questions_unconfirmed_revocations() {
            let kind = match pending.kind {
                TrustedDeviceKind::Mac => Kind::Mac,
                TrustedDeviceKind::Iphone => Kind::Iphone,
                TrustedDeviceKind::Watch => Kind::Watch,
            };
            let mut row = DeviceEntry::new(
                &pending.name,
                kind,
                team_route,
                Target::Hosted {
                    team_id: pending.team_id,
                    id: Some(pending.relay_device_id),
                    uuid: pending.uuid,
                },
            );
            row.roles = vec![super::REVOKING.to_owned()];
            row.failed = failed;
            rows.push(row);
        }
    }
    // Devices of the node team that the vault has no row for.
    if on_node && let Some(tailnet) = tailnet {
        let known: Vec<u64> = rows
            .iter()
            .filter_map(|row| match &row.target {
                Target::Node { id, .. } => Some(*id),
                _ => None,
            })
            .collect();
        for device in &tailnet.devices {
            if device.this_mac || known.contains(&device.id) {
                continue;
            }
            let kind = match device.kind {
                Some(TrustedDeviceKind::Iphone) => Kind::Iphone,
                Some(TrustedDeviceKind::Watch) => Kind::Watch,
                _ => Kind::Mac,
            };
            let mut row = DeviceEntry::new(
                &device.name,
                kind,
                Some(node_route),
                Target::Node {
                    team_id: tailnet.questions_team.clone().unwrap_or_default(),
                    id: device.id,
                    uuid: None,
                },
            );
            row.last_contact = device.last_seen_at;
            rows.push(row);
        }
    }
    // The Linux nodes: a pinned sync link that is not this Mac's node.
    let own = tailnet.and_then(|tailnet| tailnet.origin.clone());
    for entry in app.vault_list.registry.entries() {
        let Some(link) = entry.sync_relay() else {
            continue;
        };
        if link.pin.is_none() || own.as_deref() == Some(link.url.as_str()) {
            continue;
        }
        let mut row = DeviceEntry::new(
            &super::origin_host(&link.url),
            Kind::LinuxNode,
            Some(Route::OwnServer),
            Target::Linux {
                vault: entry.id.clone(),
                team_id: link.team_id.clone(),
                device_id: link.device_id,
            },
        );
        row.roles = vec![format!("Syncs {}", entry.name)];
        rows.push(row);
    }
    if let Some(account) = account {
        account_rows(&mut rows, account);
    }
    ordered(rows)
}

/// The devices of the Apassy Connect account: this Mac's key on its row, a device with
/// the name and kind of a row on that row, every other one as its own row.
fn account_rows(
    rows: &mut Vec<DeviceEntry>,
    account: &super::super::connect::live::AccountDevices,
) {
    for device in &account.devices {
        let key = (!device.fingerprint.is_empty()).then(|| format!("Key {}", device.fingerprint));
        if device.this {
            if let (Some(this), Some(key)) = (rows.first_mut(), key) {
                this.roles.push(key);
            }
            continue;
        }
        let kind = match device.platform.as_str() {
            "iphone" => Kind::Iphone,
            "linux" => Kind::LinuxNode,
            _ => Kind::Mac,
        };
        let reference = AccountDevice {
            id: device.id.clone(),
        };
        let same = rows.iter_mut().find(|row| {
            row.kind == kind
                && row.account.is_none()
                && row.target != Target::ThisMac
                && !matches!(row.target, Target::Account(_))
                && row.name.eq_ignore_ascii_case(&device.name)
        });
        if let Some(row) = same {
            if device.verified {
                row.account = Some(reference);
            }
            if row.last_contact.is_none() {
                row.last_contact = device.last_seen_at;
            }
            row.roles.extend(key);
            continue;
        }
        let mut row = DeviceEntry::new(
            &device.name,
            kind,
            Some(Route::Connect),
            Target::Account(reference),
        );
        row.roles = vec![format!(
            "Added {}",
            super::super::connect::day(device.created_at)
        )];
        row.roles.extend(key);
        row.last_contact = device.last_seen_at;
        row.unverified = !device.verified;
        rows.push(row);
    }
}

/// This Mac first, then each iPhone with the Apple Watches of its route, the watches left,
/// the Macs, and the Linux servers.
fn ordered(rows: Vec<DeviceEntry>) -> Vec<DeviceEntry> {
    let (mut out, rest): (Vec<_>, Vec<_>) = rows
        .into_iter()
        .partition(|row| row.target == Target::ThisMac);
    let of = |kind: Kind| -> Vec<DeviceEntry> {
        rest.iter()
            .filter(|row| row.kind == kind)
            .cloned()
            .collect()
    };
    let mut watches = of(Kind::Watch);
    for phone in of(Kind::Iphone) {
        let route = phone.route;
        out.push(phone);
        let (mine, others): (Vec<_>, Vec<_>) =
            watches.into_iter().partition(|watch| watch.route == route);
        out.extend(mine);
        watches = others;
    }
    out.extend(watches);
    out.extend(of(Kind::Mac));
    out.extend(of(Kind::LinuxNode));
    out
}

/// Settings › Devices.
pub(crate) fn section(app: &mut DesktopApp, ui: &mut egui::Ui) {
    let ctx = ui.ctx().clone();
    app.poll_devices(&ctx);
    let starting = matches!(node_state(app).0, NodeState::On { address: None });
    if starting {
        app.ui
            .devices
            .cache
            .starting_since
            .get_or_insert_with(Instant::now);
    } else {
        app.ui.devices.cache.starting_since = None;
    }
    let view = view(app);
    let mut notify = None;
    let action = super::draw(ui, &view, |g| {
        notify = super::super::settings::notification_rows(app, g);
    });
    // Wi-Fi pairing is the last group of "How devices connect".
    if view.advanced {
        draw_node_identity(app, ui);
        super::super::companion::draw(app, ui);
    }
    if let Some(notify) = notify {
        super::super::settings::notify(app, notify);
    }
    if let Some(action) = action {
        act(app, &ctx, &view, action);
    }
    // The code, the words, and the end of a Mac on Apassy Connect are the sheets of the
    // account.
    if matches!(
        app.ui.connect.sheet,
        Some(
            super::super::connect::Sheet::AddDevice { .. }
                | super::super::connect::Sheet::Words { .. }
                | super::super::connect::Sheet::DeviceAdded { .. }
        )
    ) {
        super::super::connect::live::sheets(app, &ctx);
    }
}

/// Kept in the live Settings pane: status is read by its existing worker, so drawing
/// never opens the Keychain or certificate files.
fn draw_node_identity(app: &mut DesktopApp, ui: &mut egui::Ui) {
    let Some((pin, migrated)) = app.ui.devices.cache.status.as_ref().and_then(|status| {
        status
            .identity_pin
            .clone()
            .map(|pin| (pin, status.identity_migrated))
    }) else {
        return;
    };
    let mut upgrade = false;
    ui.group(|ui| {
        ui.label("Node identity");
        ui.label("Full fingerprint");
        ui.monospace(&pin);
        if migrated {
            ui.label("Post-quantum identity upgrade recorded. Pair each device again with Add a Device… and verify this fingerprint.");
        } else {
            ui.label("Upgrading a legacy identity stops the node and requires every device to pair again. Your vault and account stay unchanged.");
            let enabled = app.owner_ui.session.epoch().is_some() && app.ui.devices.cache.call.is_none();
            upgrade = ui.add_enabled(enabled, egui::Button::new("Upgrade Node Identity…")).clicked();
        }
    });
    if upgrade {
        app.ask_owner(OwnerRequest::MigrateNodeIdentity { pin }, Some(ui.ctx()));
    }
}

/// "Move to Apassy Connect…": the move when the node runs on Apassy Connect; else the
/// node turns its Apassy Connect route on and the move follows; else Settings › Connect,
/// where the account starts.
fn move_to_connect(app: &mut DesktopApp, ctx: &egui::Context) {
    if app.questions_can_move_to_connect() {
        return app.questions_move_to_connect(Some(ctx));
    }
    if connect_route_available(app) {
        app.set_connect_route(true);
        app.ui.devices.cache.invalidate();
        app.ui.devices.move_after_connect = true;
        app.ui.devices.starting_at = Some(Instant::now());
        return;
    }
    super::super::settings_view::open(app, super::super::settings_view::SettingsSection::Connect);
}

fn act(app: &mut DesktopApp, ctx: &egui::Context, view: &DevicesView, action: Action) {
    match action {
        Action::SetRoute(on) => {
            app.ask_owner(OwnerRequest::SetTailnetRoute { on }, Some(ctx));
        }
        Action::GetTailscale => {
            ctx.open_url(egui::OpenUrl::new_tab(super::TAILSCALE_DOWNLOAD));
        }
        Action::CheckAgain => {
            app.ui.devices.cache.invalidate();
            app.ui.devices.cache.starting_since = Some(Instant::now());
            app.retry_node();
        }
        Action::UsePort(port) => {
            let Some(node) = app.cloud_node() else {
                return;
            };
            let vault = app.owner_ui.session.shared_vault();
            match node.set_tailnet_port(&vault, Some(port)) {
                Ok(()) => {
                    app.ui.devices.cache.invalidate();
                    app.node_changed();
                    app.set_ok(format!("The direct connection uses port {port} now."));
                }
                Err(error) => app.set_err(error.message),
            }
        }
        Action::PairAgain | Action::Move => {
            app.ui.devices.adding = None;
            app.questions_move_to_node(Some(ctx));
        }
        Action::MoveConnect => {
            app.ui.devices.adding = None;
            move_to_connect(app, ctx);
        }
        Action::UndoConnectMove => app.questions_undo_connect_move(),
        Action::Copy(origin) => {
            ctx.copy_text(origin);
            app.set_ok(concat!(
                "The address of this ",
                crate::computer!(),
                " is copied."
            ));
        }
        Action::Add => {
            app.ui.devices.adding = None;
            app.ui.devices.sheet = Some(DevicesSheet::Guide(GuideStep::Choose));
        }
        Action::Remove(index) => {
            let Some(device) = view.devices.get(index) else {
                return;
            };
            // An iPhone offers the Apple Watches of its route: chosen when it is the only
            // iPhone there, else the owner ticks the ones that go.
            let watches = super::watch_choices(&view.devices, index);
            app.ui.devices.revoke_binding =
                Some(super::bind_watches(&view.devices, device, &watches));
            let vault = device
                .roles
                .iter()
                .find_map(|role| role.strip_prefix("Syncs ").map(str::to_owned));
            app.ui.devices.sheet = Some(DevicesSheet::Remove {
                device: device.clone(),
                vault,
                watches,
            });
        }
        // On is a new channel that can approve runs: the owner check first, for the
        // sync team of the vault, or the sheet of a new team. Off needs no check and
        // takes the purpose `questions` away; sync never changes.
        Action::SetQuestions(true) => {
            app.ui.devices.adding = None;
            app.questions_turn_on(Some(ctx));
        }
        Action::SetQuestions(false) => app.questions_turn_off(),
        Action::ShowAgents(on) => set_feed_shown(app, on),
        Action::Advanced(open) => app.ui.devices.advanced = open,
        Action::OwnServer => {
            app.ui.devices.adding = None;
            app.questions_own_server(Some(ctx));
        }
        Action::Listen(_) | Action::RemoveWifi(..) | Action::ResetWifi | Action::RetryWifi => {}
    }
}

/// Step 1 chose `kind`: the route, then its flow. A route that waits for the Apassy
/// Connect route of the node keeps the guide open until it runs.
pub(crate) fn start(app: &mut DesktopApp, ctx: &egui::Context, kind: AddKind) {
    let facts = route_facts(app);
    let route = super::add_route(kind, facts);
    app.ui.devices.adding = Some(kind);
    app.ui.devices.sheet = None;
    app.ui.devices.starting_at = None;
    match route {
        AddRoute::Team | AddRoute::JoinTeam => app.questions_add_iphone(Some(ctx)),
        AddRoute::NewTeam => app.questions_turn_on(Some(ctx)),
        AddRoute::MoveToConnect => app.questions_move_to_connect(Some(ctx)),
        AddRoute::MoveHere => app.questions_move_to_node(Some(ctx)),
        AddRoute::Account => {
            super::super::connect::live::act(app, ctx, super::super::connect::Action::AddDevice);
        }
        AddRoute::StartConnect => {
            app.set_connect_route(true);
            app.ui.devices.cache.invalidate();
            app.ui.devices.starting_at = Some(Instant::now());
            app.ui.devices.sheet = Some(DevicesSheet::Guide(GuideStep::Starting {
                kind,
                failed: false,
            }));
        }
        AddRoute::Setup => {
            app.ui.devices.sheet = Some(DevicesSheet::Guide(GuideStep::Setup));
        }
    }
}

/// While the guide or a move waits for the Apassy Connect route of the node: read the
/// node again every two seconds, go on once it runs, and give up after a while.
fn wait_for_connect(app: &mut DesktopApp, ctx: &egui::Context) {
    let waiting_guide = match &app.ui.devices.sheet {
        Some(DevicesSheet::Guide(GuideStep::Starting {
            kind,
            failed: false,
        })) => Some(*kind),
        _ => None,
    };
    if waiting_guide.is_none() && !app.ui.devices.move_after_connect {
        return;
    }
    if connect_running(app) {
        app.ui.devices.starting_at = None;
        if std::mem::take(&mut app.ui.devices.move_after_connect) {
            app.questions_move_to_connect(Some(ctx));
        }
        if let Some(kind) = waiting_guide {
            start(app, ctx, kind);
        }
        return;
    }
    let since = *app.ui.devices.starting_at.get_or_insert_with(Instant::now);
    if since.elapsed() >= START_AT_MOST {
        app.ui.devices.starting_at = None;
        app.ui.devices.move_after_connect = false;
        match waiting_guide {
            Some(kind) => {
                app.ui.devices.sheet = Some(DevicesSheet::Guide(GuideStep::Starting {
                    kind,
                    failed: true,
                }));
            }
            None => app.set_err(super::CONNECT_FAILED),
        }
        return;
    }
    // The section reads the node while it shows; a read every two seconds here.
    let cache = &mut app.ui.devices.cache;
    if cache
        .read_at
        .is_none_or(|at| at.elapsed() >= READ_STARTING_EVERY)
    {
        cache.invalidate();
    }
    app.poll_devices(ctx);
    ctx.request_repaint_after(Duration::from_millis(500));
}

/// The owner check of a removal of `device` (and the watches that go with it).
fn ask_remove(
    app: &mut DesktopApp,
    ctx: &egui::Context,
    device: &DeviceEntry,
    watches: &[DeviceEntry],
) {
    let mut request = match &device.target {
        Target::ThisMac => return,
        Target::Account(account) => {
            super::super::connect::live::remove_device(app, ctx, &account.id);
            return;
        }
        Target::Node { team_id, id, uuid } => RevokeRequest {
            team_id: team_id.clone(),
            devices: vec![(*id, uuid.clone().unwrap_or_default())],
            device_name: device.name.clone(),
            node: true,
            linux_vault: None,
        },
        Target::Hosted { team_id, id, uuid } => RevokeRequest {
            team_id: team_id.clone(),
            devices: vec![(id.unwrap_or(0), uuid.clone())],
            device_name: device.name.clone(),
            node: false,
            linux_vault: None,
        },
        Target::Linux {
            vault,
            team_id,
            device_id,
            ..
        } => RevokeRequest {
            team_id: team_id.clone(),
            devices: vec![(*device_id, String::new())],
            device_name: device.name.clone(),
            node: false,
            linux_vault: Some(vault.clone()),
        },
    };
    for watch in watches {
        match &watch.target {
            Target::Node { id, uuid, .. } => request
                .devices
                .push((*id, uuid.clone().unwrap_or_default())),
            Target::Hosted { id, uuid, .. } => {
                request.devices.push((id.unwrap_or(0), uuid.clone()));
            }
            Target::ThisMac | Target::Linux { .. } | Target::Account(_) => {}
        }
    }
    app.ui.devices.then_account = device.account.as_ref().map(|account| account.id.clone());
    app.ask_owner(OwnerRequest::RevokeNodeDevice(request), Some(ctx));
}

/// The sheets of the section, the Wi-Fi notice, the wait for Apassy Connect, and the
/// account part of a removal.
pub(crate) fn overlays(app: &mut DesktopApp, ctx: &egui::Context) {
    wait_for_connect(app, ctx);
    // The same device in the Apassy Connect account, once the node, the Linux node, or
    // the relay (for each device) confirmed its removal from the vault's team.
    if app.owner.check.is_none()
        && app.ui.devices.cache.call.is_none()
        && let Some(id) = app.ui.devices.accounts_due.pop_front()
    {
        super::super::connect::live::remove_device(app, ctx, &id);
    }
    if app.ui.devices.sheet.is_none() {
        notice_due(app);
    }
    let Some(sheet) = app.ui.devices.sheet.clone() else {
        return;
    };
    let checking = app.owner.check.is_some();
    match sheet {
        DevicesSheet::Remove {
            device,
            vault,
            mut watches,
        } => {
            let (choice, escape) =
                super::removal_sheet(ctx, &device, vault.as_deref(), &mut watches);
            match choice {
                Some(Choice::Confirm) => {
                    app.ui.devices.sheet = None;
                    let binding = app.ui.devices.revoke_binding.take();
                    let view = view(app);
                    match super::chosen_watches(&view.devices, &device, &watches, binding.as_ref())
                    {
                        Ok(chosen) => ask_remove(app, ctx, &device, &chosen),
                        Err(super::WatchesChanged) => app.set_err(super::WATCHES_CHANGED),
                    }
                }
                Some(_) => {
                    app.ui.devices.sheet = None;
                    app.ui.devices.revoke_binding = None;
                }
                None if escape && !checking => {
                    app.ui.devices.sheet = None;
                    app.ui.devices.revoke_binding = None;
                }
                None => {
                    app.ui.devices.sheet = Some(DevicesSheet::Remove {
                        device,
                        vault,
                        watches,
                    });
                }
            }
        }
        DevicesSheet::WifiNotice { tailnet } => {
            let (choice, escape) = super::wifi_notice(ctx, tailnet);
            let choice = choice.or(escape.then_some(Choice::Cancel));
            if let Some(choice) = choice {
                app.ui.devices.sheet = None;
                app.ui.set_wifi_notice_seen();
                if choice == Choice::Open {
                    super::super::settings_view::open(
                        app,
                        super::super::settings_view::SettingsSection::Devices,
                    );
                }
            }
        }
        DevicesSheet::Guide(step) => {
            let (choice, escape) = super::guide_sheet(ctx, step);
            let choice = choice.or((escape && !checking).then_some(StepChoice::Cancel));
            match (step, choice) {
                (_, Some(StepChoice::Cancel)) => {
                    app.ui.devices.sheet = None;
                    app.ui.devices.adding = None;
                    app.ui.devices.starting_at = None;
                }
                (GuideStep::Choose, Some(StepChoice::Kind(kind))) => start(app, ctx, kind),
                (GuideStep::Starting { kind, .. }, Some(StepChoice::TryAgain)) => {
                    start(app, ctx, kind);
                }
                (GuideStep::Setup, Some(StepChoice::SetUp)) => {
                    app.ui.devices.sheet = None;
                    app.ui.devices.adding = None;
                    super::super::settings_view::open(
                        app,
                        super::super::settings_view::SettingsSection::Connect,
                    );
                }
                _ => {}
            }
        }
    }
}

/// Once per Mac, at the first unlock after the update, only with a paired Wi-Fi iPhone.
/// Considered once per vault session.
fn notice_due(app: &mut DesktopApp) {
    if app.ui.wifi_notice_seen || app.ui.sheet.is_some() || app.owner.check.is_some() {
        return;
    }
    let Some(epoch) = app.owner_ui.session.epoch() else {
        return;
    };
    if app.ui.devices.notice_epoch == Some(epoch) {
        return;
    }
    app.ui.devices.notice_epoch = Some(epoch);
    let paired = !app
        .owner_ui
        .session
        .companion_devices()
        .unwrap_or_default()
        .is_empty();
    if !paired {
        return;
    }
    let tailnet = direct_setting(app);
    app.ui.devices.sheet = Some(DevicesSheet::WifiNotice { tailnet });
}
