//! Settings › Devices (finding DESK-18 of the UI review of 0.5.21): one list of every
//! device of the owner, one "Add a Device…" guide, and "How devices connect", closed by
//! default.
//!
//! - The list has this Mac, each iPhone with its Apple Watches under it, the other Macs,
//!   the owner's own servers, and the devices of the Apassy Connect account. A row has
//!   the name, one plain line of how the device connects ([`Route::line`]), the last
//!   contact, and "Remove Device…": one removal sheet and one owner check for every route
//!   ([`removal_sheet`]).
//! - "Add a Device…" is a short guide: what the owner adds ([`choose_step`]), the code to
//!   scan or the link to paste ([`code_step`]), the safety words ([`words_step`]), and
//!   the end ([`added_step`]). Apassy picks the route ([`add_route`]): Apassy Connect when
//!   this Mac is on it, else the team that the vault uses, else the direct connection,
//!   else one choice, "Set Up Apassy Connect…". The steps draw inside the sheets of the
//!   existing flows (the questions team of `sync/questions.rs` and `sync/relay.rs`, the
//!   account of `connect.rs`); no wire changes.
//! - "How devices connect" holds the direct connection (Tailscale) with its address and
//!   safety words, your own server, the moves of the approvals, the switches of the
//!   requests and of the agents feed, and Wi-Fi pairing. No line names Tailscale unless
//!   the owner turned the direct connection on, and no line names a route that the vault
//!   does not use.
//!
//! The words follow the glossary of the review (section 4): "Apassy Connect", "your own
//! server", "direct connection (Tailscale)", "safety words", "Remove Device".
//!
//! The drawing is pure: [`draw`] takes a [`DevicesView`] and returns the [`Action`] that
//! the owner chose. The vault build makes the view from the vault, the account of Apassy
//! Connect, and [`NodeCache`] (the copy of `Node::status` that a worker thread reads; a
//! frame never runs the Tailscale command line); the demo build makes it from fixtures
//! (`demo.rs`).
//!
//! The direct connection switch and every removal go through the owner check first
//! (`OwnerRequest::SetTailnetRoute`, `OwnerRequest::RevokeNodeDevice`,
//! `OwnerRequest::RevokeConnectDevice`); the node itself checks nothing (plan unit N4).

// The demo build draws the fixtures only: the parts of the vault build stay unused there.
#![cfg_attr(not(feature = "vault"), allow(dead_code))]

use eframe::egui::{self, Align, Label, Layout, Rect, Sense, Stroke, Ui, Vec2};

use super::kit::{self, Font, Icon, Style, Tone};

#[cfg(feature = "vault")]
pub(super) use super::settings::rows;
#[cfg(not(feature = "vault"))]
#[allow(dead_code)]
#[path = "settings_rows.rs"]
pub(super) mod rows;

// ---- Texts of the pane. ----

/// The one button of the pane.
pub(crate) const ADD_DEVICE: &str = "Add a Device…";
/// The button of each row but this Mac's.
pub(crate) const REMOVE_DEVICE: &str = "Remove Device…";
/// The tag of this Mac's row.
pub(crate) const THIS_DEVICE: &str = concat!("This ", crate::computer_cap!());
/// The disclosure of the routes, closed by default.
pub(crate) const ADVANCED: &str = "How devices connect";
/// The switch of the direct connection, and its name for VoiceOver.
pub(crate) const DIRECT: &str = "Direct connection (Tailscale)";
/// The subline of the switch while the vault is locked and the connection was on.
pub(crate) const DIRECT_LOCKED: &str = "Stopped while the vault is locked.";
/// The row of the six words of the certificate of this Mac's node.
pub(crate) const SAFETY_WORDS: &str = "Safety words";
/// The row of a server that the owner runs.
pub(crate) const OWN_SERVER: &str = "Your own server";
/// Its button while the vault has no team, and the button's spoken name.
pub(crate) const USE_OWN_SERVER: &str = "Set Up…";
pub(crate) const USE_OWN_SERVER_SPOKEN: &str = "Use Your Own Server";
/// The group of the approvals in "How devices connect".
pub(crate) const APPROVALS: &str = "Approvals";
/// The row of the moves of the approvals.
pub(crate) const MOVE_ROW: &str = "Move approvals";
/// The move to this Mac's node over the direct connection.
pub(crate) const MOVE_HERE: &str = concat!("Move to This ", crate::computer_cap!(), "…");
/// The move to this Mac's node through Apassy Connect (plan s7 unit M5).
pub(crate) const MOVE_TO_CONNECT: &str = "Move to Apassy Connect…";
/// Its spoken name: what moves, and where.
pub(crate) const MOVE_TO_CONNECT_SPOKEN: &str = "Move Approvals to Apassy Connect";
/// The row of a move to Apassy Connect that waits for its first approval.
pub(crate) const CONNECT_PENDING: &str = "Moving to Apassy Connect";
pub(crate) const CONNECT_PENDING_NOTE: &str =
    "The old way works until a request goes through Apassy Connect.";
/// Its button: the old team carries the approvals again.
pub(crate) const CONNECT_UNDO: &str = "Undo";
/// The line after a move whose old server did not answer the removal of the old devices.
pub(crate) const OLD_SERVER_ENTRY: &str = "Old devices still on the old server";
/// The switch of the requests to the other devices of the vault (ADR 0025 §3e, contract
/// relay-questions-v1), and its name for VoiceOver.
pub(crate) const REQUESTS: &str = "Send Requests to My Devices";
pub(crate) const REQUESTS_OFF: &str =
    concat!("Off. Only this ", crate::computer!(), " sees requests.");
pub(crate) const REQUESTS_JOIN: &str = "Off. Turning it on joins this vault's devices.";
pub(crate) const REQUESTS_REMOVED: &str = concat!(
    "This ",
    crate::computer!(),
    " was removed. Turning it on needs a new link."
);
pub(crate) const REQUESTS_REMOVED_SYNC: &str = concat!(
    "This ",
    crate::computer!(),
    " was removed from this vault's requests."
);
/// The line under a Mac whose sync key was removed from the requests.
pub(crate) const REQUESTS_REMOVED_SYNC_FIX: &str = concat!(
    "Turn sync off, then join the vault again from another ",
    crate::computer!(),
    "."
);
pub(crate) const REQUESTS_LOCKED: &str = "Unlock the vault to change it.";
/// The subline while the old server ended the requests of the vault.
pub(crate) const REQUESTS_ENDED: &str =
    concat!("Stopped. Requests wait on this ", crate::computer!(), ".");
/// The switch of the feed of the agents for the other devices of the vault (relay-feed-v1
/// section 8), and its name for VoiceOver. On by default; `ui.json` keeps it.
pub(crate) const SHOW_AGENTS: &str = "Show Agents on My Other Devices";
pub(crate) const SHOW_AGENTS_NOTE: &str =
    concat!("Only this ", crate::computer!(), " changes them.");
/// The line of a removed device whose revocation on the relay is not confirmed yet.
pub(crate) const REVOKING: &str = "Revoking on the relay";
/// The line of a device whose last removal failed, or whose revocation the relay did not
/// confirm, in red; its button is "Try Again".
pub(crate) const NOT_REVOKED: &str = "Not revoked";
/// The group of the Wi-Fi iPhones (ADR 0028 stage 3).
pub(crate) const WIFI_GROUP: &str = "Wi-Fi Pairing";
/// The switch of the Wi-Fi listener.
pub(crate) const WIFI_LISTEN: &str = "Listen on This Network";
/// The title of the once-only alert of the end of Wi-Fi pairing.
pub(crate) const WIFI_NOTICE_TITLE: &str = "Wi-Fi Pairing Is Ending";
/// Where "Get Tailscale…" goes.
pub(crate) const TAILSCALE_DOWNLOAD: &str = "https://tailscale.com/download";
/// After this long without a bound front, "Starting…" gives way to the problem.
pub(crate) const STARTING_FOR: std::time::Duration = std::time::Duration::from_secs(15);

/// The help of the direct connection switch.
pub(crate) const DIRECT_HELP: [&str; 2] = [
    "Only devices in your Tailscale network can connect. Nothing opens to the internet.",
    concat!(
        "Switching needs ",
        crate::touch_id!(),
        ". It stops when the vault locks."
    ),
];
/// The help of the safety words: words to compare, never proof of the node (N8-7).
pub(crate) const WORDS_HELP: [&str; 4] = [
    concat!(
        "Six words from this ",
        crate::computer!(),
        "'s certificate."
    ),
    "Your iPhone shows them in Settings → Devices.",
    "Other words there: remove that iPhone and add it again.",
    concat!(
        "The same words are not proof of this ",
        crate::computer!(),
        ". The iPhone checks the whole certificate."
    ),
];
/// The help of the Wi-Fi Pairing group.
pub(crate) const WIFI_HELP: [&str; 2] = [
    "The iPhone app now uses Apassy Connect or the direct connection (Tailscale), on any network.",
    "Paired iPhones keep working until the removal.",
];
/// The help of the requests switch.
pub(crate) const REQUESTS_HELP: [&str; 3] = [
    "End-to-end encrypted. The server sees no command or credential.",
    "Requests also reach your other devices of this vault.",
    concat!(
        "Turning it on needs ",
        crate::touch_id!(),
        ". Off needs none."
    ),
];
/// The help of the feed switch.
pub(crate) const SHOW_AGENTS_HELP: [&str; 3] = [
    concat!(
        "Your iPhone and your other ",
        crate::computers!(),
        " of this vault show this ",
        crate::computer!(),
        "'s agents."
    ),
    SHOW_AGENTS_NOTE,
    concat!(
        "Off: Apassy deletes this ",
        crate::computer!(),
        "'s feed from the server."
    ),
];
/// The help of the old entry line.
pub(crate) const OLD_SERVER_ENTRY_HELP: [&str; 2] = [
    concat!(
        "Approvals already go through this ",
        crate::computer!(),
        "."
    ),
    "The old server did not answer the removal of the old devices.",
];

// ---- The view. ----

/// How a device reaches the approvals of this Mac: the one plain line of its row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Route {
    /// This Mac's node over the tailnet.
    Direct,
    /// This Mac's node through the Apassy Connect dial (plan s7 unit M5), or a device of
    /// the Apassy Connect account.
    Connect,
    /// The old hosted server of the free approvals (ADR 0037 D14): it needs Apassy
    /// Connect now.
    Hosted,
    /// A server that the owner runs: a relay, or a Linux node.
    OwnServer,
}

impl Route {
    /// The line under the name of a device.
    pub(crate) fn line(self) -> &'static str {
        match self {
            Self::Direct => DIRECT,
            Self::Connect => "Connected through Apassy Connect",
            Self::Hosted => "Needs Apassy Connect",
            Self::OwnServer => OWN_SERVER,
        }
    }

    /// The old hosted server is the one route that needs the owner: orange.
    fn tone(self) -> Tone {
        match self {
            Self::Hosted => Tone::Warning,
            _ => Tone::Neutral,
        }
    }
}

/// Why the old hosted server refuses the approvals of the vault for good (`410`, plan s7
/// unit M5; `crate::relay::membership::PathEnded`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ended {
    /// `410 free_connect_ended`: the free approvals ended with the release of the notice.
    Free,
    /// `410 hosted_retired`: the hosted server serves Apassy Connect only.
    Retired,
}

/// The one line of the old hosted team of a vault (ADR 0037 D14): its approvals need
/// Apassy Connect now. The server's host name is never shown.
pub(crate) fn legacy_line(ended: Option<Ended>, version: &str) -> String {
    match ended {
        Some(Ended::Retired) => "These approvals now need Apassy Connect.".to_owned(),
        Some(Ended::Free) | None => format!("Free approvals ended with Apassy {version}."),
    }
}

/// The kind of a device row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Mac,
    Iphone,
    Watch,
    LinuxNode,
}

impl Kind {
    pub(crate) fn words(self) -> &'static str {
        match self {
            Self::Mac => crate::computer_cap!(),
            Self::Iphone => "iPhone",
            Self::Watch => "Apple Watch",
            Self::LinuxNode => "Linux server",
        }
    }
}

/// A device of the Apassy Connect account: its removal finds it by this ID, and the owner
/// check names its key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AccountDevice {
    /// The device ID of the account.
    pub(crate) id: String,
}

/// What "Remove Device…" of a row acts on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Target {
    /// This Mac: no button.
    ThisMac,
    /// A device of the questions team of the vault on this Mac's node.
    Node {
        team_id: String,
        id: u64,
        uuid: Option<String>,
    },
    /// A trusted device of a team on another server.
    Hosted {
        team_id: String,
        id: Option<u64>,
        uuid: String,
    },
    /// A Linux node that the vault `vault` syncs through: this Mac leaves its team.
    Linux {
        vault: String,
        team_id: String,
        device_id: u64,
    },
    /// A device of the Apassy Connect account only.
    Account(AccountDevice),
}

/// One row of the list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DeviceEntry {
    pub(crate) name: String,
    pub(crate) kind: Kind,
    /// "Approves runs", "Syncs Personal", "Key c815 2d6e a093": the hover text.
    pub(crate) roles: Vec<String>,
    pub(crate) route: Option<Route>,
    /// Unix seconds of the last contact, when a server knows it.
    pub(crate) last_contact: Option<u64>,
    pub(crate) target: Target,
    /// The last removal of this device failed, or the relay did not revoke it yet: "Not
    /// revoked" under the name, and "Try Again".
    pub(crate) failed: bool,
    /// The same device in the Apassy Connect account: its removal goes with this one.
    pub(crate) account: Option<AccountDevice>,
    /// The device list of Apassy Connect did not verify this device: no removal.
    pub(crate) unverified: bool,
}

impl DeviceEntry {
    /// A row with no roles, contact, account, or failure.
    pub(crate) fn new(name: &str, kind: Kind, route: Option<Route>, target: Target) -> Self {
        Self {
            name: name.to_owned(),
            kind,
            roles: Vec::new(),
            route,
            last_contact: None,
            target,
            failed: false,
            account: None,
            unverified: false,
        }
    }

    /// `<Kind> · <Role>[ · <Role>]`: the hover text of the name.
    pub(crate) fn subline(&self) -> String {
        std::iter::once(self.kind.words().to_owned())
            .chain(self.roles.iter().cloned())
            .collect::<Vec<_>>()
            .join(" · ")
    }

    /// The line under the name and its tone: how the device connects, that its last
    /// removal failed ([`NOT_REVOKED`]), that its removal waits for the relay
    /// ([`REVOKING`]), or that Apassy Connect did not verify it. This Mac has none.
    pub(crate) fn line(&self) -> Option<(&'static str, Tone)> {
        if self.unverified {
            return Some(("Not verified", Tone::Warning));
        }
        if self.failed {
            return Some((NOT_REVOKED, Tone::Critical));
        }
        if self.revoking() {
            return Some((REVOKING, Tone::Neutral));
        }
        self.route.map(|route| (route.line(), route.tone()))
    }

    /// A removed device whose revocation on the relay is on its way: no button, a
    /// spinner, and a dimmed name.
    pub(crate) fn waiting(&self) -> bool {
        self.revoking() && !self.failed
    }

    /// The button of the row: "Remove Device…", "Try Again" after a failed removal, none
    /// for this Mac, a device that Apassy Connect did not verify, or a removal that waits
    /// for the relay.
    pub(crate) fn button(&self) -> Option<&'static str> {
        match self.target {
            Target::ThisMac => None,
            _ if self.unverified => None,
            _ if self.failed => Some("Try Again"),
            _ if self.waiting() => None,
            _ => Some(REMOVE_DEVICE),
        }
    }
}

/// The tailnet address of this Mac's node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Address {
    /// The Tailscale IPv4 only.
    pub(crate) ipv4: String,
    /// The node origin, `https://100.101.7.12:8444`, for Copy.
    pub(crate) origin: String,
    pub(crate) port: u16,
    /// Six words of the pin, once the front runs.
    pub(crate) words: Option<String>,
}

/// The state of the direct connection of this Mac.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum NodeState {
    /// No Tailscale command line.
    Missing,
    /// Tailscale is not running or not signed in.
    NotConnected,
    /// The direct connection is off.
    Off,
    /// The vault is locked; the direct connection was on.
    Locked,
    /// The direct connection is on (`address` `None` while it starts).
    On { address: Option<Address> },
}

/// A problem of a direct connection that is on: one line, at most one button.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum NodeProblem {
    /// Another program listens on the port. Before the first pairing the route can take
    /// the next port.
    PortTaken { port: u16, before_pairing: bool },
    /// The tailnet address is not the one that the paired devices know.
    AddressChanged,
    /// Any other failure of the start, as the node said it.
    Failed(String),
}

/// A paired Wi-Fi iPhone (ADR 0020).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WifiDevice {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) paired_at: u64,
    pub(crate) last_seen_at: Option<u64>,
}

/// Which release of the end of Wi-Fi pairing this is (ADR 0028 stage 3, plan D9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WifiEnd {
    /// R1: "in two versions".
    TwoVersions,
    /// R2: "in the next version".
    #[allow(dead_code)]
    NextVersion,
}

impl WifiEnd {
    /// The release of this build.
    pub(crate) const NOW: Self = Self::TwoVersions;

    pub(crate) fn line(self) -> &'static str {
        match self {
            Self::TwoVersions => "Wi-Fi pairing ends in two versions.",
            Self::NextVersion => "Wi-Fi pairing ends in the next version.",
        }
    }
}

/// The Wi-Fi Pairing group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WifiView {
    pub(crate) listening: bool,
    /// The listener is on but not running yet.
    pub(crate) starting: bool,
    /// Why the listener failed.
    pub(crate) failed: Option<String>,
    pub(crate) devices: Vec<WifiDevice>,
    pub(crate) end: WifiEnd,
}

/// The state of "Send Requests to My Devices" for the open vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Questions {
    On,
    CanTurnOn,
    /// The vault has no team: the guide makes one, and the switch does not show.
    NeedsTeam,
    JoinTeam,
    /// This Mac was removed; a new link turns it on again.
    Removed,
    /// The sync key of this Mac was removed: the switch cannot move.
    RemovedSync,
    /// The vault is locked or not open.
    Locked,
    /// The old hosted server ended the requests of the team (`410`): they wait on this Mac.
    Ended,
}

impl Questions {
    /// The subline of the switch (none while on), and whether the switch can move.
    pub(crate) fn subline(self) -> (Option<&'static str>, bool) {
        match self {
            Self::On => (None, true),
            Self::CanTurnOn | Self::NeedsTeam => (Some(REQUESTS_OFF), true),
            Self::JoinTeam => (Some(REQUESTS_JOIN), true),
            Self::Removed => (Some(REQUESTS_REMOVED), true),
            Self::RemovedSync => (Some(REQUESTS_REMOVED_SYNC), false),
            Self::Locked => (Some(REQUESTS_LOCKED), false),
            Self::Ended => (Some(REQUESTS_ENDED), true),
        }
    }
}

/// The switches of the requests and of the feed, in the Approvals group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RequestsView {
    pub(crate) questions: Questions,
    /// "Show Agents on My Other Devices": shown only while the requests are on.
    pub(crate) feed_shown: bool,
}

/// The owner's own server, in "How devices connect".
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OwnServerView {
    /// The host of the server that the vault's approvals go through, when it is one.
    pub(crate) host: Option<String>,
    /// The vault has no team yet: "Set Up…" makes one on a server of the owner.
    pub(crate) can_set_up: bool,
}

/// The old hosted team of the vault (ADR 0037 D14): one line, one action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Legacy {
    /// The server ended the approvals (`410`), or `None` before it said so.
    pub(crate) ended: Option<Ended>,
    /// The version with which the free approvals ended.
    pub(crate) version: String,
    /// No other route can add a device: the line shows above the list, not in "How
    /// devices connect".
    pub(crate) blocks: bool,
}

/// Everything that Settings › Devices shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DevicesView {
    pub(crate) node: NodeState,
    pub(crate) problem: Option<NodeProblem>,
    /// The vault is locked or not open: no switch moves and no device is added.
    pub(crate) locked: bool,
    /// The owner turned the direct connection on (also while Tailscale is missing).
    pub(crate) direct_on: bool,
    /// The approvals go through another server and the direct connection runs: "Move
    /// to This Mac…".
    pub(crate) can_move: bool,
    /// The approvals go through another server and the node runs on Apassy Connect:
    /// "Move to Apassy Connect…".
    pub(crate) can_move_connect: bool,
    /// A move to Apassy Connect waits for its first approval through Connect.
    pub(crate) connect_pending: bool,
    pub(crate) devices: Vec<DeviceEntry>,
    /// Problems of the requests, of the feed, or of the device list of Apassy Connect,
    /// one line each, under the list.
    pub(crate) notes: Vec<(String, Tone)>,
    pub(crate) wifi: Option<WifiView>,
    /// The requests and the feed of the open vault.
    pub(crate) requests: Option<RequestsView>,
    pub(crate) own_server: Option<OwnServerView>,
    pub(crate) legacy: Option<Legacy>,
    /// A move left the old devices on the old server.
    pub(crate) old_server_entry: bool,
    /// "How devices connect" is open.
    pub(crate) advanced: bool,
    /// Unix seconds now, for the last contact.
    pub(crate) now: u64,
}

impl DevicesView {
    /// The direct connection switch is on.
    pub(crate) fn route_on(&self) -> bool {
        self.direct_on || matches!(self.node, NodeState::On { .. } | NodeState::Locked)
    }

    /// The status line of the section: "3 devices", "This Mac only". It counts the live
    /// devices: a removed device whose relay revocation waits or failed is not one.
    pub(crate) fn status_line(&self) -> String {
        match self
            .devices
            .iter()
            .filter(|device| !device.revoking())
            .count()
        {
            0 | 1 => concat!("This ", crate::computer!(), " only").to_owned(),
            count => format!("{count} devices"),
        }
    }
}

/// What the owner chose in the section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Action {
    /// The direct connection switch moved: the owner check first.
    SetRoute(bool),
    GetTailscale,
    CheckAgain,
    UsePort(u16),
    PairAgain,
    Copy(String),
    /// "Move to This Mac…".
    Move,
    /// "Move to Apassy Connect…" (plan s7 unit M5), also of the old hosted team.
    MoveConnect,
    /// "Undo" of a move to Apassy Connect that waits for its first approval.
    UndoConnectMove,
    /// "Add a Device…": the guide.
    Add,
    /// "Remove Device…" or "Try Again" of the row with this index.
    Remove(usize),
    Listen(bool),
    /// "Remove Device…" of a Wi-Fi iPhone: its ID and name.
    RemoveWifi(String, String),
    ResetWifi,
    RetryWifi,
    /// "Send Requests to My Devices" moved: on runs the owner check first.
    SetQuestions(bool),
    /// "Show Agents on My Other Devices" moved.
    ShowAgents(bool),
    /// "How devices connect" opened or closed.
    Advanced(bool),
    /// "Set Up…" of your own server.
    OwnServer,
}

// ---- Words. ----

/// The last contact: "Now" under a minute, then "4 min ago", "3 h ago", "Yesterday",
/// "12 Sep".
pub(crate) fn last_contact(at: u64, now: u64) -> String {
    let age = now.saturating_sub(at);
    match age {
        0..60 => "Now".to_owned(),
        60..3_600 => format!("{} min ago", age / 60),
        3_600..86_400 => format!("{} h ago", age / 3_600),
        86_400..172_800 => "Yesterday".to_owned(),
        _ => day_month(at),
    }
}

/// "12 Sep": the UTC day and the English month abbreviation.
pub(crate) fn day_month(at: u64) -> String {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let (_, month, day) = civil_day(at);
    format!("{day} {}", MONTHS[(month - 1) as usize])
}

/// The UTC year, month (1–12), and day (1–31) of `at` (H. Hinnant's algorithm).
fn civil_day(at: u64) -> (i64, u32, u32) {
    let days = (at / 86_400) as i64 + 719_468;
    let era = days.div_euclid(146_097);
    let doe = days.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

/// The host of an `https://host:port` origin.
pub(crate) fn origin_host(origin: &str) -> String {
    let rest = origin
        .strip_prefix("https://")
        .or_else(|| origin.strip_prefix("http://"))
        .unwrap_or(origin);
    let host = rest.split('/').next().unwrap_or(rest);
    match host.rsplit_once(':') {
        Some((host, port)) if port.chars().all(|c| c.is_ascii_digit()) => host.to_owned(),
        _ => host.to_owned(),
    }
}

// ---- The route of "Add a Device…". ----

/// What the owner adds (step 1 of the guide).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum AddKind {
    Iphone,
    Watch,
    Mac,
}

impl AddKind {
    pub(crate) const ALL: [Self; 3] = [Self::Iphone, Self::Watch, Self::Mac];

    pub(crate) fn words(self) -> &'static str {
        self.kind().words()
    }

    pub(crate) fn kind(self) -> Kind {
        match self {
            Self::Iphone => Kind::Iphone,
            Self::Watch => Kind::Watch,
            Self::Mac => Kind::Mac,
        }
    }
}

/// Where the approvals team of the vault runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TeamPlace {
    /// This Mac's node (over the direct connection, Apassy Connect, or both).
    Node,
    /// A server that the owner runs.
    OwnServer,
    /// The old hosted server of the free approvals (ADR 0037 D14).
    Hosted,
}

/// What [`add_route`] decides from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct RouteFacts {
    /// This Mac is on Apassy Connect: its account is open here.
    pub(crate) connect: bool,
    /// The node of this Mac can run with the Apassy Connect route (the account is set up
    /// for it).
    pub(crate) connect_route: bool,
    /// The node of this Mac runs on Apassy Connect now.
    pub(crate) connect_running: bool,
    /// The approvals team of the vault that this Mac is in.
    pub(crate) team: Option<TeamPlace>,
    /// The vault has a team that this Mac is not in.
    pub(crate) join_team: bool,
    /// The direct connection runs (the node has a pairing origin on the tailnet).
    pub(crate) direct: bool,
}

/// The route of "Add a Device…", which Apassy picks so that the owner never has to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AddRoute {
    /// The code of the vault's team (`questions_add_iphone`).
    Team,
    /// This Mac joins the vault's team first, with the link of the other Mac.
    JoinTeam,
    /// A new team on this Mac's node, then its code.
    NewTeam,
    /// The approvals move to this Mac's node through Apassy Connect, then its code.
    MoveToConnect,
    /// The approvals move to this Mac's node over the direct connection, then its code.
    MoveHere,
    /// The node turns its Apassy Connect route on first; then the route is picked again.
    StartConnect,
    /// The Apassy Connect account adds the Mac (`connect.rs`, "Add a Device…").
    Account,
    /// No route yet: "Set Up Apassy Connect…" (or your own server, in "How devices
    /// connect").
    Setup,
}

/// Pick the route: Apassy Connect when this Mac is on it, else the team that the vault
/// already uses, else the direct connection if the owner turned it on, else the setup of
/// Apassy Connect. A team on the owner's own server stays the owner's choice. An iPhone
/// and an Apple Watch need the vault's team (their code carries the keys of the
/// requests); a Mac on Apassy Connect joins the account.
pub(crate) fn add_route(kind: AddKind, facts: RouteFacts) -> AddRoute {
    if facts.join_team {
        return AddRoute::JoinTeam;
    }
    if kind == AddKind::Mac && facts.connect {
        return AddRoute::Account;
    }
    if facts.team == Some(TeamPlace::OwnServer) {
        return AddRoute::Team;
    }
    if facts.connect && facts.connect_route {
        if !facts.connect_running {
            return AddRoute::StartConnect;
        }
        return match facts.team {
            Some(TeamPlace::Node | TeamPlace::OwnServer) => AddRoute::Team,
            Some(TeamPlace::Hosted) => AddRoute::MoveToConnect,
            None => AddRoute::NewTeam,
        };
    }
    match facts.team {
        Some(TeamPlace::Node | TeamPlace::OwnServer) => AddRoute::Team,
        Some(TeamPlace::Hosted) if facts.direct => AddRoute::MoveHere,
        None if facts.direct => AddRoute::NewTeam,
        Some(TeamPlace::Hosted) | None => AddRoute::Setup,
    }
}

// ---- Drawing of the pane. ----

/// Draw the section. `notifications` draws the notification rows of this Mac.
pub(crate) fn draw(
    ui: &mut Ui,
    view: &DevicesView,
    notifications: impl FnOnce(&mut rows::Group<'_>),
) -> Option<Action> {
    let mut action = None;
    // The old hosted team blocks every way to add a device: its line comes first.
    if let Some(legacy) = view.legacy.as_ref().filter(|legacy| legacy.blocks) {
        rows::group(ui, None, |g| legacy_row(g, legacy, &mut action));
    }
    devices_group(ui, view, &mut action);
    rows::group(ui, None, notifications);
    advanced(ui, view, &mut action);
    action
}

/// One problem line in the warning or critical tone, with a warning glyph, and at most
/// one button on the right (also the problem lines of Settings › Connect).
pub(super) fn problem_line(
    g: &mut rows::Group<'_>,
    text: &str,
    tone: Tone,
    button: Option<&str>,
    help: Option<(&str, &[&str])>,
) -> bool {
    let mut clicked = false;
    g.row(|ui| {
        ui.allocate_ui_with_layout(
            Vec2::new(ui.available_width(), rows::LINE),
            Layout::left_to_right(Align::Center),
            |ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                kit::paint_icon_in(ui, Icon::Warning, 13.0, tone.text());
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if let Some(label) = button {
                        clicked = kit::small_button(ui, label, Style::Bordered).clicked();
                    }
                    if let Some((title, lines)) = help {
                        kit::help_button(ui, title, lines);
                    }
                    ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                        ui.add(
                            Label::new(kit::text(text, Font::Callout).color(tone.text())).wrap(),
                        );
                    });
                });
            },
        );
    });
    clicked
}

/// A row with a value and an optional small button on the right.
fn value_row(
    g: &mut rows::Group<'_>,
    label: &str,
    value: egui::RichText,
    button: Option<&str>,
) -> bool {
    let mut clicked = false;
    g.line(label, Some(value), |ui| {
        if let Some(label) = button {
            clicked = kit::small_button(ui, label, Style::Bordered).clicked();
        }
    });
    clicked
}

/// The switch row: the label and its subline on the left, the ⓘ and the switch on the
/// right.
fn switch_row(
    g: &mut rows::Group<'_>,
    title: &str,
    subline: Option<&str>,
    on: &mut bool,
    enabled: bool,
    help: Option<&[&str]>,
) {
    g.row(|ui| {
        egui::Sides::new()
            .shrink_left()
            .wrap_mode(egui::TextWrapMode::Wrap)
            .height(rows::LINE)
            .show(
                ui,
                |ui| {
                    // A title alone is centered on the switch; with a subline, the two
                    // lines are a column.
                    if let Some(subline) = subline {
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 1.0;
                            ui.label(rows::label_text(title));
                            ui.add(Label::new(rows::note(subline)).wrap());
                        });
                    } else {
                        ui.label(rows::label_text(title));
                    }
                },
                |ui| {
                    ui.add_enabled_ui(enabled, |ui| kit::toggle(ui, on, title));
                    if let Some(lines) = help {
                        kit::help_button(ui, title, lines);
                    }
                },
            );
    });
}

/// A small button whose spoken name says more than its label.
fn named_button(ui: &mut Ui, label: &str, spoken: &str, style: Style) -> egui::Response {
    let button = kit::small_button(ui, label, style);
    let spoken = spoken.to_owned();
    ui.ctx()
        .accesskit_node_builder(button.id, |node| node.set_label(spoken));
    button
}

/// The list and the one button.
fn devices_group(ui: &mut Ui, view: &DevicesView, action: &mut Option<Action>) {
    rows::group(ui, None, |g| {
        // A watch under the iPhone before it (the list puts them there).
        let mut after_phone = false;
        for (index, device) in view.devices.iter().enumerate() {
            let under = device.kind == Kind::Watch && after_phone;
            after_phone = device.kind == Kind::Iphone || under;
            if device_row(g, device, under, view.now) {
                *action = Some(Action::Remove(index));
            }
        }
        for (note, tone) in &view.notes {
            g.tone_row(note.as_str(), tone.text());
        }
    });
    ui.add_space(12.0);
    ui.horizontal(|ui| {
        ui.add_enabled_ui(!view.locked, |ui| {
            if kit::button(ui, ADD_DEVICE, Style::Prominent).clicked() {
                *action = Some(Action::Add);
            }
        });
    });
}

/// The small tile of a device kind: a gray rounded square with its glyph.
pub(crate) fn device_glyph(ui: &mut Ui, kind: Kind) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(28.0), Sense::hover());
    if !ui.is_rect_visible(rect) {
        return;
    }
    let painter = ui.painter();
    painter.rect_filled(rect, 7, kit::palette().fill_hover);
    let inner = Rect::from_center_size(rect.center(), Vec2::splat(17.0));
    let stroke = Stroke::new(1.4, kit::palette().label);
    match kind {
        Kind::Mac => kit::paint_icon(painter, inner, Icon::Laptop, kit::palette().label),
        Kind::LinuxNode => kit::paint_icon(painter, inner, Icon::Terminal, kit::palette().label),
        Kind::Iphone => {
            let body = Rect::from_center_size(inner.center(), Vec2::new(9.0, 15.0));
            painter.rect_stroke(body, 2.5, stroke, egui::StrokeKind::Middle);
            painter.hline(
                (body.center().x - 1.5)..=(body.center().x + 1.5),
                body.bottom() - 2.2,
                Stroke::new(1.2, kit::palette().label),
            );
        }
        Kind::Watch => {
            let face = Rect::from_center_size(inner.center(), Vec2::new(10.0, 11.0));
            painter.rect_stroke(face, 3.0, stroke, egui::StrokeKind::Middle);
            let band = |top: f32, bottom: f32| {
                Rect::from_min_max(
                    egui::pos2(face.left() + 2.0, top),
                    egui::pos2(face.right() - 2.0, bottom),
                )
            };
            painter.rect_filled(band(inner.top(), face.top()), 1, kit::palette().label);
            painter.rect_filled(band(face.bottom(), inner.bottom()), 1, kit::palette().label);
        }
    }
}

/// One device row: the glyph, the name (this Mac with its tag), the line of how it
/// connects, the last contact, and "Remove Device…". A watch under its iPhone is indented.
/// Returns whether the button was pressed.
fn device_row(g: &mut rows::Group<'_>, device: &DeviceEntry, under: bool, now: u64) -> bool {
    let mut clicked = false;
    let detail = device.subline();
    g.row(|ui| {
        egui::Sides::new()
            .shrink_left()
            .wrap_mode(egui::TextWrapMode::Truncate)
            .height(rows::LINE)
            .show(
                ui,
                |ui| {
                    ui.spacing_mut().item_spacing.x = 10.0;
                    if under {
                        ui.add_space(18.0);
                    }
                    device_glyph(ui, device.kind);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 1.0;
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 6.0;
                            // The kind and the roles ("iPhone · Approves runs") are the
                            // hover text of the name and its VoiceOver description. A
                            // removal that waits for the relay dims the name.
                            let text = if device.waiting() {
                                kit::text(&device.name, Font::Body).color(kit::palette().secondary)
                            } else {
                                rows::label_text(&device.name)
                            };
                            let name = ui.add(Label::new(text).truncate());
                            ui.ctx().accesskit_node_builder(name.id, |node| {
                                node.set_description(detail.as_str());
                            });
                            name.on_hover_text(detail.as_str());
                            if device.target == Target::ThisMac {
                                kit::cap_toned(ui, THIS_DEVICE, Tone::Neutral);
                            }
                        });
                        if let Some((line, tone)) = device.line() {
                            let color = match tone {
                                Tone::Neutral => kit::palette().secondary,
                                tone => tone.text(),
                            };
                            ui.add(
                                Label::new(kit::text(line, Font::Callout).color(color)).truncate(),
                            );
                        }
                    });
                },
                |ui| {
                    ui.spacing_mut().item_spacing.x = 10.0;
                    if let Some(label) = device.button() {
                        // "Remove MacBook Pro".
                        let spoken = format!("Remove {}", device.name);
                        clicked = named_button(ui, label, &spoken, Style::Bordered).clicked();
                    } else if device.waiting() {
                        row_spinner(ui);
                    }
                    if let Some(at) = device.last_contact {
                        ui.label(rows::value(last_contact(at, now)).size(12.0));
                    }
                },
            );
    });
    clicked
}

/// The spinner of a row whose removal waits for the relay: a light arc of three quarters
/// that turns once a second, in the secondary color, so each frame shows it whole.
fn row_spinner(ui: &mut Ui) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(14.0), Sense::hover());
    if !ui.is_rect_visible(rect) {
        return;
    }
    ui.ctx().request_repaint();
    let turn = ui.input(|input| input.time).fract() as f32;
    let start = turn * std::f32::consts::TAU;
    const POINTS: usize = 24;
    let points: Vec<egui::Pos2> = (0..=POINTS)
        .map(|i| {
            let angle = start + i as f32 / POINTS as f32 * 1.5 * std::f32::consts::PI;
            rect.center() + 5.5 * Vec2::new(angle.cos(), angle.sin())
        })
        .collect();
    ui.painter().add(egui::Shape::line(
        points,
        Stroke::new(1.6, kit::palette().secondary),
    ));
}

/// The line of the old hosted team with its one action, "Move to Apassy Connect…".
fn legacy_row(g: &mut rows::Group<'_>, legacy: &Legacy, action: &mut Option<Action>) {
    let line = legacy_line(legacy.ended, &legacy.version);
    if problem_line(g, &line, Tone::Warning, Some(MOVE_TO_CONNECT), None) {
        *action = Some(Action::MoveConnect);
    }
}

/// "How devices connect": the disclosure, and while it is open the direct connection,
/// your own server, the approvals, and Wi-Fi pairing.
fn advanced(ui: &mut Ui, view: &DevicesView, action: &mut Option<Action>) {
    ui.add_space(14.0);
    let mut open = view.advanced;
    kit::disclosure(ui, &mut open, ADVANCED);
    if open != view.advanced {
        *action = Some(Action::Advanced(open));
    }
    if !view.advanced {
        return;
    }
    direct_group(ui, view, action);
    own_server_group(ui, view, action);
    approvals_group(ui, view, action);
    if let Some(wifi) = &view.wifi
        && let Some(chosen) = wifi_group(ui, wifi, view.now)
    {
        *action = Some(chosen);
    }
}

/// The direct connection: its switch, and while the owner has it on, its address, its
/// safety words, and its problems. Nothing names Tailscale while it is off.
fn direct_group(ui: &mut Ui, view: &DevicesView, action: &mut Option<Action>) {
    rows::group(ui, None, |g| {
        let was = view.route_on();
        let subline = matches!(view.node, NodeState::Locked).then_some(DIRECT_LOCKED);
        let mut on = was;
        switch_row(
            g,
            DIRECT,
            subline,
            &mut on,
            !view.locked,
            Some(&DIRECT_HELP),
        );
        if on != was {
            *action = Some(Action::SetRoute(on));
        }
        if !view.route_on() {
            return;
        }
        match &view.node {
            NodeState::Missing => {
                if problem_line(
                    g,
                    "Tailscale is not installed.",
                    Tone::Warning,
                    Some("Get Tailscale…"),
                    None,
                ) {
                    *action = Some(Action::GetTailscale);
                }
            }
            NodeState::NotConnected => {
                if problem_line(
                    g,
                    "Tailscale is not connected.",
                    Tone::Warning,
                    Some("Check Again"),
                    None,
                ) {
                    *action = Some(Action::CheckAgain);
                }
            }
            NodeState::Off | NodeState::Locked => {}
            NodeState::On { address } => on_rows(g, view, address.as_ref(), action),
        }
    });
}

/// The rows of a direct connection that is on.
fn on_rows(
    g: &mut rows::Group<'_>,
    view: &DevicesView,
    address: Option<&Address>,
    action: &mut Option<Action>,
) {
    match &view.problem {
        Some(NodeProblem::PortTaken {
            port,
            before_pairing,
        }) => {
            if *before_pairing {
                let next = port.saturating_add(1);
                if problem_line(
                    g,
                    &format!("Another app uses port {port}."),
                    Tone::Warning,
                    Some(&format!("Use Port {next}")),
                    None,
                ) {
                    *action = Some(Action::UsePort(next));
                }
            } else {
                problem_line(
                    g,
                    &format!("Another app uses port {port}. Quit it."),
                    Tone::Warning,
                    None,
                    None,
                );
            }
            return;
        }
        Some(NodeProblem::Failed(text)) => {
            if problem_line(g, text, Tone::Warning, Some("Check Again"), None) {
                *action = Some(Action::CheckAgain);
            }
            return;
        }
        Some(NodeProblem::AddressChanged) | None => {}
    }
    let Some(address) = address else {
        g.row(|ui| {
            rows::one_line(ui, rows::label_text("Address").into(), None, |ui| {
                ui.label(rows::value("Starting…"));
                kit::spinner(ui, 12.0);
            });
        });
        return;
    };
    let shown = format!("{}:{}", address.ipv4, address.port);
    let mono = kit::text(shown, Font::Mono).color(kit::palette().label);
    if value_row(g, "Address", mono, Some("Copy")) {
        *action = Some(Action::Copy(address.origin.clone()));
    }
    if view.problem == Some(NodeProblem::AddressChanged) {
        if problem_line(
            g,
            "The address changed. Add your devices again.",
            Tone::Critical,
            Some("Add Again…"),
            None,
        ) {
            *action = Some(Action::PairAgain);
        }
        return;
    }
    if let Some(words) = &address.words {
        g.line(
            SAFETY_WORDS,
            Some(kit::text(words, Font::Mono).color(kit::palette().label)),
            |ui| {
                kit::help_button(ui, SAFETY_WORDS, &WORDS_HELP);
            },
        );
    }
}

/// Your own server: the host that the approvals go through, or "Set Up…" while the vault
/// has no team.
fn own_server_group(ui: &mut Ui, view: &DevicesView, action: &mut Option<Action>) {
    let Some(server) = view
        .own_server
        .as_ref()
        .filter(|server| server.host.is_some() || server.can_set_up)
    else {
        return;
    };
    rows::group(ui, None, |g| {
        let host = server
            .host
            .as_deref()
            .map(|host| kit::text(host, Font::Mono).color(kit::palette().label));
        g.line(OWN_SERVER, host, |ui| {
            if server.can_set_up
                && ui
                    .add_enabled_ui(!view.locked, |ui| {
                        named_button(ui, USE_OWN_SERVER, USE_OWN_SERVER_SPOKEN, Style::Bordered)
                    })
                    .inner
                    .clicked()
            {
                *action = Some(Action::OwnServer);
            }
        });
    });
}

/// The moves of the approvals: (to this Mac, to Apassy Connect), or `None` without a
/// row. The old hosted team has its own line with the move to Apassy Connect.
fn move_choices(view: &DevicesView) -> Option<(bool, bool)> {
    if view.legacy.is_some() {
        return None;
    }
    let here = view.can_move && matches!(view.node, NodeState::On { address: Some(_) });
    (here || view.can_move_connect).then_some((here, view.can_move_connect))
}

/// The Approvals group: the old hosted team, the moves, a move that waits, an old entry,
/// and the switches of the requests and of the feed. No group without a row.
fn approvals_group(ui: &mut Ui, view: &DevicesView, action: &mut Option<Action>) {
    let legacy = view.legacy.as_ref().filter(|legacy| !legacy.blocks);
    let moves = move_choices(view);
    let requests = view
        .requests
        .as_ref()
        .filter(|requests| requests.questions != Questions::NeedsTeam);
    if legacy.is_none()
        && moves.is_none()
        && !view.connect_pending
        && !view.old_server_entry
        && requests.is_none()
    {
        return;
    }
    rows::group(ui, Some(APPROVALS), |g| {
        if let Some(legacy) = legacy {
            legacy_row(g, legacy, action);
        }
        if let Some((here, connect)) = moves {
            g.line(MOVE_ROW, None, |ui| {
                // Right to left: the second button first.
                if connect
                    && named_button(ui, MOVE_TO_CONNECT, MOVE_TO_CONNECT_SPOKEN, Style::Bordered)
                        .clicked()
                {
                    *action = Some(Action::MoveConnect);
                }
                if here && named_button(ui, MOVE_HERE, MOVE_TITLE, Style::Bordered).clicked() {
                    *action = Some(Action::Move);
                }
            });
        }
        if view.connect_pending {
            g.line_note(
                CONNECT_PENDING,
                None,
                Some(rows::note(CONNECT_PENDING_NOTE)),
                |ui| {
                    if kit::small_button(ui, CONNECT_UNDO, Style::Bordered).clicked() {
                        *action = Some(Action::UndoConnectMove);
                    }
                },
            );
        }
        if view.old_server_entry {
            problem_line(
                g,
                OLD_SERVER_ENTRY,
                Tone::Warning,
                None,
                Some((OLD_SERVER_ENTRY, &OLD_SERVER_ENTRY_HELP)),
            );
        }
        if let Some(requests) = requests {
            requests_rows(g, requests, action);
        }
    });
}

/// "Send Requests to My Devices" with its ⓘ, and "Show Agents on My Other Devices"
/// while it is on.
fn requests_rows(g: &mut rows::Group<'_>, requests: &RequestsView, action: &mut Option<Action>) {
    let was = matches!(requests.questions, Questions::On | Questions::Ended);
    let (subline, enabled) = requests.questions.subline();
    let mut on = was;
    switch_row(g, REQUESTS, subline, &mut on, enabled, Some(&REQUESTS_HELP));
    if on != was {
        *action = Some(Action::SetQuestions(on));
    }
    if requests.questions == Questions::RemovedSync {
        g.note_row(REQUESTS_REMOVED_SYNC_FIX);
    }
    if requests.questions == Questions::On {
        let mut shown = requests.feed_shown;
        switch_row(
            g,
            SHOW_AGENTS,
            None,
            &mut shown,
            true,
            Some(&SHOW_AGENTS_HELP),
        );
        if shown != requests.feed_shown {
            *action = Some(Action::ShowAgents(shown));
        }
    }
}

/// The Wi-Fi Pairing group. Shown only while a Wi-Fi iPhone is paired.
pub(crate) fn wifi_group(ui: &mut Ui, wifi: &WifiView, now: u64) -> Option<Action> {
    let mut action = None;
    rows::group(ui, Some(WIFI_GROUP), |g| {
        problem_line(
            g,
            wifi.end.line(),
            Tone::Warning,
            None,
            Some((WIFI_GROUP, &WIFI_HELP)),
        );
        let mut on = wifi.listening;
        let subline = wifi.starting.then_some("Starting");
        switch_row(g, WIFI_LISTEN, subline, &mut on, true, None);
        if on != wifi.listening {
            action = Some(Action::Listen(on));
        }
        if let Some(message) = &wifi.failed
            && problem_line(g, message, Tone::Critical, Some("Try Again"), None)
        {
            action = Some(Action::RetryWifi);
        }
        for device in &wifi.devices {
            g.row(|ui| {
                egui::Sides::new()
                    .shrink_left()
                    .wrap_mode(egui::TextWrapMode::Truncate)
                    .height(rows::LINE)
                    .show(
                        ui,
                        |ui| {
                            ui.spacing_mut().item_spacing.x = 10.0;
                            device_glyph(ui, Kind::Iphone);
                            let paired = format!("Paired {}", day_month(device.paired_at));
                            let name =
                                ui.add(Label::new(rows::label_text(&device.name)).truncate());
                            ui.ctx().accesskit_node_builder(name.id, |node| {
                                node.set_description(paired.as_str());
                            });
                            name.on_hover_text(paired);
                        },
                        |ui| {
                            ui.spacing_mut().item_spacing.x = 10.0;
                            let spoken = format!("Remove {}", device.name);
                            if named_button(ui, REMOVE_DEVICE, &spoken, Style::Bordered).clicked() {
                                action = Some(Action::RemoveWifi(
                                    device.id.clone(),
                                    device.name.clone(),
                                ));
                            }
                            if let Some(at) = device.last_seen_at {
                                ui.label(rows::value(last_contact(at, now)).size(12.0));
                            }
                        },
                    );
            });
        }
        let reset = g
            .clickable_row("Reset Pairing…", |ui| {
                ui.label(kit::text("Reset Pairing…", Font::Body).color(Tone::Critical.text()));
            })
            .on_hover_text(
                "Removes every iPhone and makes a new certificate, so an iPhone that pinned the old one cannot connect.",
            );
        if reset.clicked() {
            action = Some(Action::ResetWifi);
        }
    });
    action
}

// ---- Sheets of the pane. ----

/// What a confirmation sheet gave.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Choice {
    Cancel,
    Confirm,
    /// The second button of the Wi-Fi notice: "Open Devices".
    Open,
}

/// A watch of the iPhone in the removal sheet, and whether it goes too.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WatchChoice {
    pub(crate) index: usize,
    pub(crate) name: String,
    pub(crate) remove: bool,
}

/// A step of the guide that the pane draws itself (the code, the words, and the end are
/// steps of the sheets of the flows).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GuideStep {
    /// Step 1: "What are you adding?".
    Choose,
    /// The node of this Mac turns its Apassy Connect route on before the code of `kind`.
    /// `failed`: it did not run in time.
    Starting { kind: AddKind, failed: bool },
    /// No route: "Set Up Apassy Connect…".
    Setup,
}

impl DeviceEntry {
    /// A removed device whose revocation on the relay waits ([`REVOKING`]).
    pub(crate) fn revoking(&self) -> bool {
        self.roles.iter().any(|role| role == REVOKING)
    }
}

/// The watches that the removal sheet of the row `index` offers: for an iPhone of the
/// vault's team, the watches of its route in the same state, by name (never a device of
/// the Apassy Connect account only, whose removal is the account's). The vault, the relay, and the link
/// of a watch do not record which iPhone the watch belongs to. When the iPhone is the
/// only iPhone of its route in that state, its watches are chosen: they go with it
/// unless the owner unticks one. When the route has another iPhone in that state, no
/// watch is chosen: a watch can belong to the other iPhone, so it goes only when the
/// owner ticks it. A live iPhone offers live watches. The row of a removed iPhone whose
/// relay revocation waits (Try Again) offers only watches that wait too (they are
/// removed already; only their relay revocation goes again), never a live watch, which
/// that retry must not revoke.
pub(crate) fn watch_choices(devices: &[DeviceEntry], index: usize) -> Vec<WatchChoice> {
    let Some(device) = devices.get(index) else {
        return Vec::new();
    };
    if device.kind != Kind::Iphone || matches!(device.target, Target::Account(_)) {
        return Vec::new();
    }
    let same = |other: &DeviceEntry, kind: Kind| {
        other.kind == kind && other.route == device.route && other.revoking() == device.revoking()
    };
    let only_iphone = devices
        .iter()
        .filter(|other| same(other, Kind::Iphone))
        .count()
        == 1;
    devices
        .iter()
        .enumerate()
        .filter(|(_, other)| {
            same(other, Kind::Watch) && !matches!(other.target, Target::Account(_))
        })
        .map(|(index, other)| WatchChoice {
            index,
            name: other.name.clone(),
            remove: only_iphone,
        })
        .collect()
}

/// A watch that a removal sheet offers, as its row was when the sheet opened: the choice
/// it answers (index and name) and the watch itself (its target: team, number, UUID)
/// with whether its relay revocation waited.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WatchBinding {
    pub(crate) index: usize,
    pub(crate) name: String,
    pub(crate) target: Target,
    pub(crate) pending: bool,
}

/// The watches of the removal sheet of `device`, bound when the sheet opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RevokeBinding {
    pub(crate) device: Target,
    pub(crate) watches: Vec<WatchBinding>,
}

/// Bind the choices `watches` of the removal sheet of `device` to the rows `devices`
/// that the sheet opened with.
pub(crate) fn bind_watches(
    devices: &[DeviceEntry],
    device: &DeviceEntry,
    watches: &[WatchChoice],
) -> RevokeBinding {
    RevokeBinding {
        device: device.target.clone(),
        watches: watches
            .iter()
            .filter_map(|watch| {
                let row = devices.get(watch.index)?;
                (row.kind == Kind::Watch && row.name == watch.name).then(|| WatchBinding {
                    index: watch.index,
                    name: watch.name.clone(),
                    target: row.target.clone(),
                    pending: row.revoking(),
                })
            })
            .collect(),
    }
}

/// A chosen watch is gone, or is no longer the watch that the sheet showed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WatchesChanged;

/// The words when a chosen watch changed while the removal sheet was open.
pub(crate) const WATCHES_CHANGED: &str =
    "The devices changed while the sheet was open. Nothing changed.";

/// The watches chosen in the removal sheet of `device`, from the rows `devices` now. Each
/// choice resolves through `binding`, by its target and its state, to exactly one watch
/// row: never by index or name, which another watch can take while the sheet is open (a
/// list change, two watches of one name). A chosen watch that is gone, that changed
/// state (live or waiting), or that has no binding of this sheet refuses the whole
/// revoke, so a choice never revokes another device.
pub(crate) fn chosen_watches(
    devices: &[DeviceEntry],
    device: &DeviceEntry,
    watches: &[WatchChoice],
    binding: Option<&RevokeBinding>,
) -> Result<Vec<DeviceEntry>, WatchesChanged> {
    let mut chosen = Vec::new();
    for watch in watches.iter().filter(|watch| watch.remove) {
        let bound = binding
            .filter(|binding| binding.device == device.target)
            .and_then(|binding| {
                binding
                    .watches
                    .iter()
                    .find(|bound| bound.index == watch.index && bound.name == watch.name)
            })
            .ok_or(WatchesChanged)?;
        let mut rows = devices.iter().filter(|row| {
            row.kind == Kind::Watch && row.target == bound.target && row.revoking() == bound.pending
        });
        let (Some(row), None) = (rows.next(), rows.next()) else {
            return Err(WatchesChanged);
        };
        if chosen.contains(row) {
            return Err(WatchesChanged);
        }
        chosen.push(row.clone());
    }
    Ok(chosen)
}

/// A sheet of the section, over the window.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)] // One sheet at a time; a box buys nothing.
pub(crate) enum DevicesSheet {
    /// "Remove <Device>?".
    Remove {
        device: DeviceEntry,
        /// The vault that the device syncs, for a Mac or a Linux node.
        vault: Option<String>,
        watches: Vec<WatchChoice>,
    },
    /// Once: the end of Wi-Fi pairing.
    WifiNotice { tailnet: bool },
    /// "Add a Device…".
    Guide(GuideStep),
}

/// The one line of what a removal of `device` changes; `vault`: the vault that it syncs.
pub(crate) fn removal_lead(device: &DeviceEntry, vault: Option<&str>) -> String {
    match (&device.target, device.kind, vault) {
        (Target::Linux { .. }, _, Some(vault)) => format!(
            concat!("This ", crate::computer!(), " stops syncing {} through it."),
            vault
        ),
        (_, Kind::Mac, Some(vault)) => format!("It stops syncing {vault} and seeing requests."),
        (Target::Account(_), _, _) => "It leaves your Apassy Connect account.".to_owned(),
        _ => "It can no longer see or answer requests.".to_owned(),
    }
}

/// "Remove <Device>?": one line of what changes, the watches of an iPhone, and "Remove
/// Device" in red. Cancel is the default, so Return never removes.
pub(crate) fn removal_sheet(
    ctx: &egui::Context,
    device: &DeviceEntry,
    vault: Option<&str>,
    watches: &mut [WatchChoice],
) -> (Option<Choice>, bool) {
    let mut choice = None;
    let response = kit::sheet(ctx, "devices-remove", 400.0, |ui| {
        let title = format!("Remove {}?", device.name);
        let lead = removal_lead(device, vault);
        kit::sheet_title(ui, &title, Some(&lead));
        if !watches.is_empty() {
            rows::group(ui, None, |g| {
                for watch in watches.iter_mut() {
                    g.row(|ui| {
                        ui.checkbox(
                            &mut watch.remove,
                            rows::label_text(&format!("Also remove {}", watch.name)),
                        );
                    });
                }
            });
            ui.add_space(8.0);
        }
        kit::sheet_buttons(
            ui,
            |_| {},
            |ui| {
                if kit::button(ui, "Remove Device", Style::DestructiveBordered).clicked() {
                    choice = Some(Choice::Confirm);
                }
                if kit::alert_cancel(ui).clicked() {
                    choice = Some(Choice::Cancel);
                }
            },
        );
    });
    (choice, response.escape)
}

/// Once, after the update, with a paired Wi-Fi iPhone. Either button dismisses it for
/// good.
pub(crate) fn wifi_notice(ctx: &egui::Context, tailnet: bool) -> (Option<Choice>, bool) {
    let mut choice = None;
    let response = kit::sheet(ctx, "devices-wifi-notice", 340.0, |ui| {
        ui.vertical_centered(|ui| {
            kit::paint_icon_in(ui, Icon::Warning, 30.0, Tone::Warning.mark());
            ui.add_space(6.0);
            ui.label(kit::text(WIFI_NOTICE_TITLE, Font::Title3).color(kit::palette().label));
            ui.add_space(4.0);
            let way = if tailnet {
                "Your iPhone can use the direct connection (Tailscale) instead."
            } else {
                "Add your iPhone again with Add a Device…."
            };
            kit::paragraph(ui, way, Font::Callout, kit::palette().secondary);
            kit::paragraph(
                ui,
                WifiEnd::NOW.line(),
                Font::Callout,
                kit::palette().secondary,
            );
        });
        ui.add_space(10.0);
        kit::sheet_buttons(
            ui,
            |_| {},
            |ui| {
                if kit::button(ui, "Open Devices", Style::Prominent).clicked() {
                    choice = Some(Choice::Open);
                }
                if kit::button(ui, "OK", Style::Bordered).clicked() {
                    choice = Some(Choice::Cancel);
                }
            },
        );
    });
    (choice, response.escape)
}

// ---- The guide of "Add a Device…". ----
//
// Step 1 and the states before a code are sheets of this pane ([`DevicesSheet::Guide`]).
// Steps 2 and 3 and the end are drawn by these functions inside the sheets of the flow
// that the route picked: the questions team (`sync/relay.rs`, `questions_add_sheet`) or
// the Apassy Connect account (`connect.rs`). The demo build draws them from fixtures.

/// The title of the guide.
pub(crate) const ADD_TITLE: &str = "Add a Device";
/// Step 1.
pub(crate) const CHOOSE_LEAD: &str = "What are you adding?";
/// Step 2 for an iPhone and an Apple Watch: the iPhone scans.
pub(crate) const SCAN_TITLE: &str = "Scan with Your iPhone";
/// The iPhone's own entry point for this code (Agents › "Connect this iPhone").
pub(crate) const SCAN_IPHONE: &str =
    "On the iPhone: Apassy › Agents › Connect this iPhone, then scan this code.";
/// ADR 0039 section 6: the iPhone scans the Mac's code and forwards the link to the watch.
pub(crate) const SCAN_WATCH: &str =
    "On the iPhone: Apassy › Settings › Devices › Add Apple Watch, then scan this code.";
/// Step 2 for a Mac: it pastes.
pub(crate) const PASTE_TITLE: &str = concat!("Paste on the Other ", crate::computer_cap!());
/// The link of the vault's team: the other Mac opens the same vault first.
pub(crate) const PASTE_TEAM: &str = concat!(
    "On the other ",
    crate::computer!(),
    ", open this vault, then paste this link in Add a Device…."
);
/// The code of the Apassy Connect account.
pub(crate) const PASTE_ACCOUNT: &str = concat!(
    "On the other ",
    crate::computer!(),
    ": Settings › Connect › Add This ",
    crate::computer_cap!(),
    "…, then paste this code."
);
pub(crate) const EXPIRES_IN: &str = "Expires in";
pub(crate) const CODE_EXPIRED: &str = "The code expired.";
pub(crate) const NEW_CODE: &str = "New Code";
/// Step 3: the same words on every route (six).
pub(crate) const WORDS_LEAD: &str = "Check that both show the same words.";
/// What an Apple Watch can do (ADR 0039 §2): visible before Touch ID.
pub(crate) const WATCH_LINE: &str = "An Apple Watch allows a request once, on a wrist.";
/// The end of an iPhone on the direct connection.
pub(crate) const DIRECT_NOTE: &str = "The iPhone needs Tailscale on.";
/// The end of a Mac whose vault does not sync yet.
pub(crate) const KEEP_VAULT: &str = "Also keep your vault there?";
pub(crate) const TURN_ON_SYNC: &str = "Turn On Sync";
/// Before the code: the node turns its Apassy Connect route on.
pub(crate) const CONNECTING: &str = "Connecting to Apassy Connect…";
pub(crate) const CONNECT_FAILED: &str = "Apassy Connect did not answer.";
/// No route: one choice.
pub(crate) const SETUP_TITLE: &str = "Set Up Apassy Connect";
pub(crate) const SETUP_LEAD: &str = "Your devices reach this vault through it, on any network.";
pub(crate) const SET_UP_CONNECT: &str = "Set Up Apassy Connect…";
/// The steps that the moves of "How devices connect" show (not the guide).
pub(crate) const MOVE_TITLE: &str = concat!("Move Approvals to This ", crate::computer_cap!());
pub(crate) const MOVE_LEAD: &str = concat!(
    "Your iPhone is added again, to this ",
    crate::computer!(),
    "."
);
pub(crate) const MOVE_STEP_TEAM: &str = "Approvals team made here";
pub(crate) const MOVE_STEP_WORDS: &str = "Then check the words on both.";
pub(crate) const MOVE_STEP_REMOVE: &str = "Remove from the old server";
pub(crate) const MOVED_TITLE: &str = "Approvals Moved";
pub(crate) const MOVED_LEAD: &str =
    concat!("Requests now go through this ", crate::computer!(), ".");
pub(crate) const MOVED_REMOVED: &str = "Removed from the old server";
pub(crate) const OLD_ENTRY_TITLE: &str = "Old Devices Still Listed";
pub(crate) const OLD_ENTRY_LEAD: &str =
    concat!("Approvals already use this ", crate::computer!(), ".");
pub(crate) const OLD_ENTRY_NOTE: &str = "The old server did not answer the removal.";
/// The state of the end of a move of the guide.
pub(crate) const FINISHING: &str = "Finishing…";

/// "Rafal's iPhone Wants to Join".
pub(crate) fn join_title(name: &str) -> String {
    format!("{name} Wants to Join")
}

/// "Rafal's iPhone Is Added".
pub(crate) fn added_title(name: &str) -> String {
    format!("{name} Is Added")
}

/// "Scan with Rafal's iPhone".
pub(crate) fn move_scan(iphone: &str) -> String {
    format!("Scan with {iphone}")
}

/// "Add Rafal's Apple Watch again from the iPhone."
pub(crate) fn pair_watch_again(watch: &str) -> String {
    format!("Add {watch} again from the iPhone.")
}

/// The countdown of "Expires in": "9:41".
pub(crate) fn expires_in(seconds: u64) -> String {
    format!("{}:{:02}", seconds / 60, seconds % 60)
}

/// The link field: the origin and "/link#…"; Copy copies the whole link.
pub(crate) fn shown_link(link: &str) -> String {
    match link.split_once('#') {
        Some((before, _)) => format!("{before}#…"),
        None => link.to_owned(),
    }
}

/// "Step 2 of 3", above the title of a step.
pub(crate) fn step_caption(number: u8) -> String {
    format!("Step {number} of 3")
}

/// What the owner chose in a step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StepChoice {
    /// Step 1: the kind of device.
    Kind(AddKind),
    Copy,
    NewLink,
    Cancel,
    Refuse,
    Confirm,
    Done,
    Later,
    TryAgain,
    /// "Set Up Apassy Connect…".
    SetUp,
    /// "Turn On Sync" at the end of a Mac.
    TurnOnSync,
}

/// The code of step 2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CodeStep {
    pub(crate) kind: AddKind,
    /// The code of the Apassy Connect account (a Mac on Apassy Connect), not a link of
    /// the vault's team.
    pub(crate) account: bool,
    /// The link or code as the field shows it, for a code that may go to the pasteboard.
    /// `None`: no field and no Copy (a link of the old hosted server never goes there).
    pub(crate) shown: Option<String>,
    /// Seconds until the code expires; `None` while it is made.
    pub(crate) seconds_left: Option<u64>,
}

impl CodeStep {
    pub(crate) fn expired(&self) -> bool {
        self.seconds_left == Some(0)
    }

    /// The title and the one line of the step.
    pub(crate) fn texts(&self) -> (&'static str, &'static str) {
        match (self.kind, self.account) {
            (AddKind::Iphone, _) => (SCAN_TITLE, SCAN_IPHONE),
            (AddKind::Watch, _) => (SCAN_TITLE, SCAN_WATCH),
            (AddKind::Mac, false) => (PASTE_TITLE, PASTE_TEAM),
            (AddKind::Mac, true) => (PASTE_TITLE, PASTE_ACCOUNT),
        }
    }
}

/// The caption of a step, small and secondary, above its title.
fn caption(ui: &mut Ui, number: u8) {
    ui.label(kit::text(step_caption(number), Font::Callout).color(kit::palette().secondary));
    ui.add_space(2.0);
}

/// Step 1: "What are you adding?" with iPhone, Apple Watch, and Mac, and Cancel.
pub(crate) fn choose_step(ui: &mut Ui) -> Option<StepChoice> {
    let mut choice = None;
    caption(ui, 1);
    kit::sheet_title(ui, ADD_TITLE, Some(CHOOSE_LEAD));
    rows::group_box(ui, |g| {
        for kind in AddKind::ALL {
            let row = g.clickable_row(kind.words(), |ui| {
                ui.spacing_mut().item_spacing.x = 10.0;
                device_glyph(ui, kind.kind());
                ui.label(rows::label_text(kind.words()));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    kit::paint_icon_in(ui, Icon::ChevronRight, 10.0, kit::palette().secondary);
                });
            });
            if row.clicked() {
                choice = Some(StepChoice::Kind(kind));
            }
        }
    });
    ui.add_space(10.0);
    kit::sheet_buttons(
        ui,
        |_| {},
        |ui| {
            if kit::alert_cancel(ui).clicked() {
                choice = Some(StepChoice::Cancel);
            }
        },
    );
    choice
}

/// Before a code: the node turns its Apassy Connect route on. Cancel; after a failure,
/// Try Again.
pub(crate) fn starting_step(ui: &mut Ui, failed: bool) -> Option<StepChoice> {
    let mut choice = None;
    caption(ui, 2);
    kit::sheet_title(ui, ADD_TITLE, None);
    if failed {
        kit::tone_note(ui, CONNECT_FAILED, Tone::Critical);
    } else {
        ui.horizontal(|ui| {
            kit::spinner(ui, 12.0);
            ui.label(rows::value(CONNECTING));
        });
    }
    ui.add_space(10.0);
    kit::sheet_buttons(
        ui,
        |_| {},
        |ui| {
            if failed && kit::button(ui, "Try Again", Style::Prominent).clicked() {
                choice = Some(StepChoice::TryAgain);
            }
            if kit::alert_cancel(ui).clicked() {
                choice = Some(StepChoice::Cancel);
            }
        },
    );
    choice
}

/// No route yet: one choice, "Set Up Apassy Connect…" (your own server is in "How devices
/// connect").
pub(crate) fn setup_step(ui: &mut Ui) -> Option<StepChoice> {
    let mut choice = None;
    kit::sheet_title(ui, SETUP_TITLE, Some(SETUP_LEAD));
    kit::sheet_buttons(
        ui,
        |_| {},
        |ui| {
            if kit::button(ui, SET_UP_CONNECT, Style::Prominent).clicked() {
                choice = Some(StepChoice::SetUp);
            }
            if kit::alert_cancel(ui).clicked() {
                choice = Some(StepChoice::Cancel);
            }
        },
    );
    choice
}

/// Step 2: the code to scan (an iPhone, for itself or for its Apple Watch) or the link to
/// paste (a Mac), one line of where, the countdown, and Cancel; expired, "The code
/// expired." and New Code. `extra` draws the progress or the error of the sheet above the
/// buttons.
pub(crate) fn code_step(
    ui: &mut Ui,
    step: &CodeStep,
    qr: impl FnOnce(&mut Ui),
    extra: impl FnOnce(&mut Ui),
) -> Option<StepChoice> {
    let mut choice = None;
    let expired = step.expired();
    let (title, line) = step.texts();
    caption(ui, 2);
    kit::sheet_title(ui, title, Some(if expired { CODE_EXPIRED } else { line }));
    let ready = !expired && step.seconds_left.is_some();
    if ready {
        // A Mac cannot scan: its step has the field only.
        if step.kind != AddKind::Mac {
            ui.vertical_centered(|ui| qr(ui));
            ui.add_space(10.0);
        }
        rows::group(ui, None, |g| {
            if let Some(shown) = &step.shown {
                let label = if step.account { "Code" } else { "Link" };
                g.line(
                    label,
                    Some(kit::text(shown, Font::Mono).color(kit::palette().label)),
                    |ui| {
                        if kit::small_button(ui, "Copy", Style::Bordered).clicked() {
                            choice = Some(StepChoice::Copy);
                        }
                    },
                );
            }
            if let Some(seconds) = step.seconds_left {
                g.labeled(
                    EXPIRES_IN,
                    rows::value(expires_in(seconds)).color(Tone::Warning.text()),
                );
            }
        });
    } else if !expired {
        ui.horizontal(|ui| {
            kit::spinner(ui, 12.0);
            ui.label(rows::value("Making the code…"));
        });
    }
    extra(ui);
    ui.add_space(8.0);
    kit::sheet_buttons(
        ui,
        |_| {},
        |ui| {
            if expired {
                if kit::button(ui, NEW_CODE, Style::Prominent).clicked() {
                    choice = Some(StepChoice::NewLink);
                }
            } else if kit::alert_cancel(ui).clicked() {
                choice = Some(StepChoice::Cancel);
            }
        },
    );
    choice
}

/// Step 3: "<Device> Wants to Join", "Check that both show the same words.", the six
/// words, a line for an Apple Watch, Refuse and Confirm…. `extra` draws the progress or
/// the error of the sheet under the words.
pub(crate) fn words_step(
    ui: &mut Ui,
    name: &str,
    kind: Kind,
    words: &str,
    enabled: bool,
    extra: impl FnOnce(&mut Ui),
) -> Option<StepChoice> {
    caption(ui, 3);
    kit::sheet_title(ui, &join_title(name), Some(WORDS_LEAD));
    ui.add_space(2.0);
    kit::word_chips(ui, words);
    if kind == Kind::Watch {
        ui.add_space(4.0);
        kit::note(ui, WATCH_LINE);
    }
    extra(ui);
    ui.add_space(8.0);
    let mut refuse = false;
    let mut confirm = false;
    ui.add_enabled_ui(enabled, |ui| {
        kit::sheet_buttons(
            ui,
            |ui| refuse = kit::button(ui, "Refuse", Style::DestructiveBordered).clicked(),
            |ui| confirm = kit::button(ui, "Confirm…", Style::Prominent).clicked(),
        );
    });
    if confirm {
        Some(StepChoice::Confirm)
    } else if refuse {
        Some(StepChoice::Refuse)
    } else {
        None
    }
}

/// The centred head of a result: a glyph, the title, and its lines.
fn result_head(ui: &mut Ui, icon: Icon, tone: Tone, title: &str, lines: &[(&str, bool)]) {
    ui.vertical_centered(|ui| {
        ui.add_space(6.0);
        if matches!(icon, Icon::CheckCircle) {
            // Done: a white check in a filled circle.
            let (rect, _) = ui.allocate_exact_size(Vec2::splat(30.0), Sense::hover());
            ui.painter().circle_filled(rect.center(), 15.0, tone.mark());
            let inner = Rect::from_center_size(rect.center(), Vec2::splat(15.0));
            kit::paint_icon(ui.painter(), inner, Icon::Check, kit::palette().on_accent);
        } else {
            kit::paint_icon_in(ui, icon, 30.0, tone.mark());
        }
        ui.add_space(6.0);
        ui.label(kit::text(title, Font::Title3).color(kit::palette().label));
        ui.add_space(4.0);
        for (line, secondary) in lines {
            let color = if *secondary {
                kit::palette().secondary
            } else {
                kit::palette().label
            };
            kit::paragraph(ui, *line, Font::Callout, color);
        }
    });
    ui.add_space(10.0);
}

/// What the end of the guide says besides the name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct AddedFacts {
    /// The iPhone reaches this Mac over the direct connection only.
    pub(crate) direct: bool,
    /// A Mac whose vault does not sync yet: "Also keep your vault there?".
    pub(crate) offer_sync: bool,
    /// Watches that the owner adds again from the iPhone (after a move).
    pub(crate) watches: Vec<String>,
}

/// The end: "<Device> Is Added", a line for an Apple Watch or an iPhone on the direct
/// connection, and for a Mac whose vault does not sync "Also keep your vault there?"
/// with Turn On Sync. `extra` draws the question about an older device of the same kind.
pub(crate) fn added_step(
    ui: &mut Ui,
    name: &str,
    kind: Kind,
    facts: &AddedFacts,
    extra: impl FnOnce(&mut Ui),
) -> Option<StepChoice> {
    let mut choice = None;
    let mut lines: Vec<(&str, bool)> = Vec::new();
    match kind {
        Kind::Watch => lines.push((WATCH_LINE, true)),
        Kind::Iphone if facts.direct => lines.push((DIRECT_NOTE, true)),
        _ => {}
    }
    if facts.offer_sync {
        lines.push((KEEP_VAULT, false));
    }
    result_head(
        ui,
        Icon::CheckCircle,
        Tone::Good,
        &added_title(name),
        &lines,
    );
    for watch in &facts.watches {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 6.0;
            kit::paint_icon_in(ui, Icon::Info, 13.0, Tone::Accent.text());
            ui.add(
                Label::new(
                    kit::text(pair_watch_again(watch), Font::Callout).color(Tone::Accent.text()),
                )
                .wrap(),
            );
        });
        ui.add_space(6.0);
    }
    extra(ui);
    kit::sheet_buttons(
        ui,
        |_| {},
        |ui| {
            if facts.offer_sync {
                if kit::button(ui, TURN_ON_SYNC, Style::Prominent).clicked() {
                    choice = Some(StepChoice::TurnOnSync);
                }
                if kit::button(ui, "Done", Style::Bordered).clicked() {
                    choice = Some(StepChoice::Done);
                }
            } else if kit::button(ui, "Done", Style::Prominent).clicked() {
                choice = Some(StepChoice::Done);
            }
        },
    );
    choice
}

/// The end of a move of the guide, while the old devices leave the old server: a
/// spinner, no Cancel.
pub(crate) fn finishing_step(ui: &mut Ui, extra: impl FnOnce(&mut Ui)) {
    caption(ui, 3);
    kit::sheet_title(ui, ADD_TITLE, None);
    ui.horizontal(|ui| {
        kit::spinner(ui, 12.0);
        ui.label(rows::value(FINISHING));
    });
    extra(ui);
    ui.add_space(8.0);
}

/// The step of the move sheet of "How devices connect".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MovePhase {
    /// Step 2: the iPhone scans; Cancel deletes the new node team.
    Scan,
    /// Step 3: the join was confirmed; the old devices leave the old server. No Cancel.
    Removing,
}

/// One step of the move: a numbered circle (a check when done), its title, its line.
fn move_step_row(g: &mut rows::Group<'_>, number: u8, title: &str, line: Option<&str>, state: i8) {
    g.row(|ui| {
        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = 10.0;
            let (rect, _) = ui.allocate_exact_size(Vec2::splat(18.0), Sense::hover());
            let painter = ui.painter();
            let fill = match state {
                ..0 => kit::palette().fill_hover,
                0 => kit::palette().accent,
                _ => Tone::Good.mark(),
            };
            painter.circle_filled(rect.center(), 9.0, fill);
            if state > 0 {
                let inner = Rect::from_center_size(rect.center(), Vec2::splat(10.0));
                kit::paint_icon(painter, inner, Icon::Check, kit::palette().on_accent);
            } else {
                let color = if state == 0 {
                    kit::palette().on_accent
                } else {
                    kit::palette().secondary
                };
                painter.text(
                    rect.center(),
                    egui::Align2::CENTER_CENTER,
                    number.to_string(),
                    egui::FontId::proportional(10.5),
                    color,
                );
            }
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 1.0;
                let text = if state < 0 {
                    kit::text(title, Font::Body).color(kit::palette().secondary)
                } else {
                    kit::medium(title, Font::Body).color(kit::palette().label)
                };
                ui.label(text);
                if let Some(line) = line {
                    ui.label(rows::note(line));
                }
            });
            if state == 0 && number == 3 {
                kit::spinner(ui, 12.0);
            }
        });
    });
}

/// The move sheet of "Move to This Mac…" and "Move to Apassy Connect…": the three steps,
/// the code while the iPhone scans, and Cancel before the join (none after it). An
/// expired code shows "The code expired." and New Code.
pub(crate) fn move_step(
    ui: &mut Ui,
    iphone: &str,
    phase: MovePhase,
    code: Option<&CodeStep>,
    qr: impl FnOnce(&mut Ui),
    extra: impl FnOnce(&mut Ui),
) -> Option<StepChoice> {
    let mut choice = None;
    kit::sheet_title(ui, MOVE_TITLE, Some(MOVE_LEAD));
    let scanning = phase == MovePhase::Scan;
    rows::group(ui, None, |g| {
        move_step_row(g, 1, MOVE_STEP_TEAM, None, 1);
        move_step_row(
            g,
            2,
            &move_scan(iphone),
            scanning.then_some(MOVE_STEP_WORDS),
            if scanning { 0 } else { 1 },
        );
        move_step_row(g, 3, MOVE_STEP_REMOVE, None, if scanning { -1 } else { 0 });
    });
    ui.add_space(10.0);
    let expired = code.is_some_and(CodeStep::expired);
    let shows_qr = scanning && !expired && code.is_some_and(|code| code.seconds_left.is_some());
    if shows_qr {
        ui.vertical_centered(|ui| qr(ui));
        ui.add_space(8.0);
    }
    if expired {
        kit::note(ui, CODE_EXPIRED);
    }
    extra(ui);
    ui.add_space(8.0);
    kit::sheet_buttons(
        ui,
        |_| {},
        |ui| {
            if !scanning {
                return;
            }
            if expired {
                if kit::button(ui, NEW_CODE, Style::Prominent).clicked() {
                    choice = Some(StepChoice::NewLink);
                }
            } else if kit::alert_cancel(ui).clicked() {
                choice = Some(StepChoice::Cancel);
            }
        },
    );
    choice
}

/// "Approvals Moved", each device that joined, "Removed from the old server" when the old
/// devices left it, and a line for each watch that must be added again.
pub(crate) fn moved_step(
    ui: &mut Ui,
    joined: &[String],
    removed: bool,
    watches: &[String],
) -> Option<StepChoice> {
    let mut choice = None;
    result_head(
        ui,
        Icon::CheckCircle,
        Tone::Good,
        MOVED_TITLE,
        &[(MOVED_LEAD, false)],
    );
    let ok = |ui: &mut Ui| {
        kit::paint_icon_in(ui, Icon::CheckCircle, 14.0, Tone::Good.mark());
    };
    rows::group(ui, None, |g| {
        for name in joined {
            g.row(|ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    ok(ui);
                    ui.label(rows::label_text(name));
                });
            });
        }
        if removed {
            g.row(|ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    ok(ui);
                    ui.label(rows::label_text(MOVED_REMOVED));
                });
            });
        }
    });
    for watch in watches {
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 6.0;
            kit::paint_icon_in(ui, Icon::Info, 13.0, Tone::Accent.text());
            ui.add(
                Label::new(
                    kit::text(pair_watch_again(watch), Font::Callout).color(Tone::Accent.text()),
                )
                .wrap(),
            );
        });
    }
    ui.add_space(8.0);
    kit::sheet_buttons(
        ui,
        |_| {},
        |ui| {
            if kit::button(ui, "Done", Style::Prominent).clicked() {
                choice = Some(StepChoice::Done);
            }
        },
    );
    choice
}

/// The old server did not answer the removal of the old devices. Later keeps the line
/// "Old devices still on the old server" in the Approvals group. Try Again shows only
/// with `retry`: a move that ended keeps no old team to ask again.
pub(crate) fn old_entry_step(ui: &mut Ui, retry: bool) -> Option<StepChoice> {
    let mut choice = None;
    result_head(
        ui,
        Icon::Warning,
        Tone::Warning,
        OLD_ENTRY_TITLE,
        &[(OLD_ENTRY_LEAD, false), (OLD_ENTRY_NOTE, true)],
    );
    kit::sheet_buttons(
        ui,
        |_| {},
        |ui| {
            if retry && kit::button(ui, "Try Again", Style::Prominent).clicked() {
                choice = Some(StepChoice::TryAgain);
            }
            let later = if retry {
                kit::button(ui, "Later", Style::Bordered)
            } else {
                kit::button(ui, "Later", Style::Prominent)
            };
            if later.clicked() {
                choice = Some(StepChoice::Later);
            }
        },
    );
    choice
}

/// Draw a step of the guide that the pane owns ([`GuideStep`]) as a sheet.
pub(crate) fn guide_sheet(ctx: &egui::Context, step: GuideStep) -> (Option<StepChoice>, bool) {
    let mut choice = None;
    let response = kit::sheet(ctx, "devices-guide", 420.0, |ui| {
        choice = match step {
            GuideStep::Choose => choose_step(ui),
            GuideStep::Starting { failed, .. } => starting_step(ui, failed),
            GuideStep::Setup => setup_step(ui),
        };
    });
    (choice, response.escape)
}

/// The state of the section in the window.
#[derive(Default)]
pub(crate) struct State {
    /// The sheet of the section, over the window.
    pub(crate) sheet: Option<DevicesSheet>,
    /// "How devices connect" is open.
    pub(crate) advanced: bool,
    /// The kind that the guide adds, while its flow runs: the steps of the sheets of the
    /// flow say where to scan or paste. `None`: a move of "How devices connect".
    pub(crate) adding: Option<AddKind>,
    /// The copy of the node status, read on a worker thread.
    #[cfg(feature = "vault")]
    pub(crate) cache: NodeCache,
    /// The vault session in which the Wi-Fi notice was considered last.
    #[cfg(feature = "vault")]
    pub(crate) notice_epoch: Option<[u8; 32]>,
    /// The devices whose last removal failed, by identity, never by name: a new device
    /// can have the name of one that failed.
    #[cfg(feature = "vault")]
    pub(crate) failed: std::collections::BTreeSet<RevokeIdentity>,
    /// The watches of the open removal sheet, bound to their rows when it opened.
    #[cfg(feature = "vault")]
    pub(crate) revoke_binding: Option<RevokeBinding>,
    /// A device of the Apassy Connect account that goes after the removal of the same
    /// device from the vault's team: its account device ID. Remove Device… sets it; the
    /// owner check of that removal takes it, so a cancelled check removes nothing.
    #[cfg(feature = "vault")]
    pub(crate) then_account: Option<String>,
    /// Devices of the Apassy Connect account whose removal is due: the node, the Linux
    /// node, or the relay (for each device) confirmed the removal of the same device from
    /// the vault's team. Each goes with its own owner check, one at a time.
    #[cfg(feature = "vault")]
    pub(crate) accounts_due: std::collections::VecDeque<String>,
    /// Since when the guide waits for the Apassy Connect route of the node.
    #[cfg(feature = "vault")]
    pub(crate) starting_at: Option<std::time::Instant>,
    /// "Move to Apassy Connect…" waits for the Apassy Connect route of the node.
    #[cfg(feature = "vault")]
    pub(crate) move_after_connect: bool,
    /// The demo build: the frame that the section shows.
    #[cfg(not(feature = "vault"))]
    pub(crate) demo: super::demo::DevicesFrame,
}

/// Draw the sheets of the section and the once-only Wi-Fi notice. The window calls it
/// in each frame, after the page and before the other sheets.
pub(super) fn overlays(app: &mut crate::desktop::DesktopApp, ctx: &egui::Context) {
    #[cfg(feature = "vault")]
    live::overlays(app, ctx);
    #[cfg(not(feature = "vault"))]
    super::demo::devices_overlays(app, ctx);
}

#[cfg(feature = "vault")]
pub(super) use live::{NodeCache, section, status_line};

#[cfg(feature = "vault")]
pub(crate) use live::RevokeRequest;
/// The parts of the vault build that the native window calls (`headless/devices.rs`).
#[cfg(feature = "vault")]
pub(crate) use live::{act, confirm_remove, poll, route_facts, start, tick, view};
#[cfg(all(test, feature = "vault"))]
pub(crate) use live::{start as guide_pick_for_test, view as view_for_test};

/// The vault build: the view from the vault, the node cache, the account of Apassy
/// Connect, and the owner check.
#[cfg(feature = "vault")]
#[path = "devices_live.rs"]
mod live;

/// The device that a removal is for, by what it is: its [`Target`] without the address
/// of a Linux node, which can change while the node stays the same. A failed removal is
/// kept by it, so "Not revoked" never marks another device of the same name.
#[cfg(feature = "vault")]
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum RevokeIdentity {
    Node {
        team_id: String,
        id: u64,
        uuid: Option<String>,
    },
    Hosted {
        team_id: String,
        id: Option<u64>,
        uuid: String,
    },
    Linux {
        vault: String,
        team_id: String,
        device_id: u64,
    },
}

#[cfg(feature = "vault")]
impl Target {
    /// The identity of the device of this row; `None` for this Mac and for a device of
    /// the Apassy Connect account only (its removal is the account's). An empty UUID and
    /// the number 0 are none, as a [`RevokeRequest`] writes them.
    pub(crate) fn revoke_identity(&self) -> Option<RevokeIdentity> {
        match self {
            Self::ThisMac | Self::Account(_) => None,
            Self::Node { team_id, id, uuid } => Some(RevokeIdentity::Node {
                team_id: team_id.clone(),
                id: *id,
                uuid: uuid.clone().filter(|uuid| !uuid.is_empty()),
            }),
            Self::Hosted { team_id, id, uuid } => Some(RevokeIdentity::Hosted {
                team_id: team_id.clone(),
                id: id.filter(|id| *id != 0),
                uuid: uuid.clone(),
            }),
            Self::Linux {
                vault,
                team_id,
                device_id,
                ..
            } => Some(RevokeIdentity::Linux {
                vault: vault.clone(),
                team_id: team_id.clone(),
                device_id: *device_id,
            }),
        }
    }
}

#[cfg(test)]
mod revoke_choice_tests {
    use super::*;

    fn entry(name: &str, kind: Kind, pending: bool, id: u64) -> DeviceEntry {
        let mut row = DeviceEntry::new(
            name,
            kind,
            Some(Route::OwnServer),
            Target::Hosted {
                team_id: "t_7k2m5q4x3c".to_owned(),
                id: Some(id),
                uuid: format!("{name}-uuid"),
            },
        );
        row.roles = vec![if pending {
            REVOKING.to_owned()
        } else {
            "Approves runs".to_owned()
        }];
        row.failed = pending;
        row
    }

    /// Try Again on the row of a removed iPhone whose relay revocation waits never
    /// offers a live watch: only watches whose revocation waits too, chosen. A live iPhone
    /// offers the live watches of its route, chosen: they go with it unless the owner
    /// unticks one.
    #[test]
    fn try_again_of_a_pending_iphone_never_chooses_a_live_watch() {
        let devices = vec![
            entry("Old iPhone", Kind::Iphone, true, 7),
            entry("Live Watch", Kind::Watch, false, 8),
            entry("New iPhone", Kind::Iphone, false, 9),
            entry("Old Watch", Kind::Watch, true, 10),
            entry("Other Watch", Kind::Watch, false, 11),
        ];
        let choices = |index| {
            watch_choices(&devices, index)
                .into_iter()
                .map(|choice| (choice.name, choice.remove))
                .collect::<Vec<_>>()
        };
        assert_eq!(choices(0), [("Old Watch".to_owned(), true)]);
        // A live iPhone offers its live watches, never a removed one, each chosen.
        assert_eq!(
            choices(2),
            [
                ("Live Watch".to_owned(), true),
                ("Other Watch".to_owned(), true)
            ]
        );
        assert!(choices(1).is_empty(), "a watch row offers no watches");
        assert!(choices(9).is_empty());
    }

    /// Revoke… of a live iPhone removes its live watches too by default, as before this
    /// change; a watch that the owner unticks stays.
    #[test]
    fn a_live_iphone_revokes_its_watches_unless_the_owner_unticks_one() {
        let devices = vec![
            entry("iPhone", Kind::Iphone, false, 9),
            watch("Apple Watch", "watch-a", false, 20),
            entry("Old Watch", Kind::Watch, true, 10),
            watch("Second Watch", "watch-b", false, 21),
        ];
        let mut watches = watch_choices(&devices, 0);
        let binding = bind_watches(&devices, &devices[0], &watches);
        assert_eq!(
            chosen_watches(&devices, &devices[0], &watches, Some(&binding))
                .map(|rows| names(&rows)),
            Ok(vec!["watch-a".to_owned(), "watch-b".to_owned()]),
            "both live watches go by default, never the removed one"
        );
        watches[1].remove = false;
        assert_eq!(
            chosen_watches(&devices, &devices[0], &watches, Some(&binding))
                .map(|rows| names(&rows)),
            Ok(vec!["watch-a".to_owned()])
        );
    }

    /// Two iPhones in one route, each with a watch: revoking one iPhone chooses no watch,
    /// so the other iPhone's watch never goes by default. A watch that the owner ticks
    /// goes.
    #[test]
    fn two_iphones_of_a_route_choose_no_watch_by_default() {
        let devices = vec![
            entry("First iPhone", Kind::Iphone, false, 9),
            watch("First Watch", "watch-a", false, 20),
            entry("Second iPhone", Kind::Iphone, false, 10),
            watch("Second Watch", "watch-b", false, 21),
        ];
        for phone in [0, 2] {
            let mut watches = watch_choices(&devices, phone);
            assert_eq!(watches.len(), 2, "the sheet lists each watch of the route");
            assert!(
                watches.iter().all(|watch| !watch.remove),
                "no watch is chosen: {watches:?}"
            );
            let binding = bind_watches(&devices, &devices[phone], &watches);
            assert_eq!(
                chosen_watches(&devices, &devices[phone], &watches, Some(&binding)),
                Ok(Vec::new()),
                "revoking one iPhone revokes no watch by default"
            );
            watches[0].remove = true;
            assert_eq!(
                chosen_watches(&devices, &devices[phone], &watches, Some(&binding))
                    .map(|rows| names(&rows)),
                Ok(vec!["watch-a".to_owned()]),
                "a watch that the owner ticks goes"
            );
        }
    }

    /// One iPhone with one watch in its route: the watch is chosen, as before. An iPhone
    /// of another route does not count.
    #[test]
    fn the_only_iphone_of_a_route_chooses_its_watch() {
        let mut other = entry("Node iPhone", Kind::Iphone, false, 12);
        other.route = Some(Route::Direct);
        let devices = vec![
            entry("iPhone", Kind::Iphone, false, 9),
            watch("Apple Watch", "watch-a", false, 20),
            other,
        ];
        let watches = watch_choices(&devices, 0);
        assert_eq!(
            watches,
            [WatchChoice {
                index: 1,
                name: "Apple Watch".to_owned(),
                remove: true,
            }]
        );
    }

    /// A watch of another route is never offered.
    #[test]
    fn a_live_iphone_offers_only_watches_of_its_route() {
        let mut other = entry("Node Watch", Kind::Watch, false, 12);
        other.route = Some(Route::Direct);
        let devices = vec![entry("iPhone", Kind::Iphone, false, 9), other];
        assert!(watch_choices(&devices, 0).is_empty());
    }

    /// A device of the Apassy Connect account only goes with the account: the sheet of
    /// such an iPhone offers no watch, and such a watch is never offered. The account
    /// iPhone still counts as an iPhone of the route, so no watch is chosen by default.
    #[test]
    fn account_devices_offer_no_watch_and_are_never_offered() {
        let account = |name: &str, kind: Kind, id: &str| {
            let mut row = entry(name, kind, false, 0);
            row.target = Target::Account(AccountDevice { id: id.to_owned() });
            row
        };
        let devices = vec![
            entry("iPhone", Kind::Iphone, false, 9),
            watch("Apple Watch", "watch-a", false, 20),
            account("Account Watch", Kind::Watch, "dev_watch"),
            account("Account iPhone", Kind::Iphone, "dev_phone"),
        ];
        assert_eq!(
            watch_choices(&devices, 0),
            [WatchChoice {
                index: 1,
                name: "Apple Watch".to_owned(),
                remove: false,
            }]
        );
        assert!(watch_choices(&devices, 3).is_empty());
    }

    /// A removed device whose relay revocation is on its way says so under its name and
    /// has no button; one whose revocation failed says "Not revoked" in red, with Try
    /// Again. A live device has Remove Device….
    #[test]
    fn a_pending_row_has_no_button_and_a_failed_one_tries_again() {
        let failed = entry("Old iPhone", Kind::Iphone, true, 7);
        assert_eq!(failed.line(), Some((NOT_REVOKED, Tone::Critical)));
        assert_eq!(failed.button(), Some("Try Again"));
        assert!(!failed.waiting());
        let mut waiting = failed.clone();
        waiting.failed = false;
        assert_eq!(waiting.line(), Some((REVOKING, Tone::Neutral)));
        assert_eq!(waiting.button(), None);
        assert!(waiting.waiting());
        let live = entry("iPhone", Kind::Iphone, false, 9);
        assert_eq!(live.line(), Some((OWN_SERVER, Tone::Neutral)));
        assert_eq!(live.button(), Some(REMOVE_DEVICE));
        // A failed removal of a live device (the node did not answer) says the same.
        let mut node_failed = live.clone();
        node_failed.failed = true;
        assert_eq!(node_failed.line(), Some((NOT_REVOKED, Tone::Critical)));
        assert_eq!(node_failed.button(), Some("Try Again"));
    }

    /// The header counts the live devices: a removal that waits for the relay or failed
    /// there is no device any more.
    #[test]
    fn the_count_leaves_out_removals_that_wait_or_failed() {
        let view = |devices: Vec<DeviceEntry>| DevicesView {
            node: NodeState::Off,
            problem: None,
            locked: false,
            direct_on: false,
            can_move: false,
            can_move_connect: false,
            connect_pending: false,
            devices,
            notes: Vec::new(),
            wifi: None,
            requests: None,
            own_server: None,
            legacy: None,
            old_server_entry: false,
            advanced: false,
            now: 0,
        };
        let this = DeviceEntry::new("Studio", Kind::Mac, None, Target::ThisMac);
        let mut waiting = entry("Old Watch", Kind::Watch, true, 10);
        waiting.failed = false;
        let failed = entry("Old iPhone", Kind::Iphone, true, 7);
        let live = entry("iPhone", Kind::Iphone, false, 9);
        assert_eq!(
            view(vec![this.clone(), live, waiting.clone(), failed.clone()]).status_line(),
            "2 devices"
        );
        assert_eq!(
            view(vec![this, waiting, failed]).status_line(),
            concat!("This ", crate::computer!(), " only")
        );
    }

    fn names(rows: &[DeviceEntry]) -> Vec<String> {
        rows.iter()
            .map(|row| match &row.target {
                Target::Hosted { uuid, .. } => uuid.clone(),
                _ => row.name.clone(),
            })
            .collect()
    }

    /// A watch row like `entry`, with its own UUID: two watches can share a name.
    fn watch(name: &str, uuid: &str, pending: bool, id: u64) -> DeviceEntry {
        let mut row = entry(name, Kind::Watch, pending, id);
        row.target = Target::Hosted {
            team_id: "t_7k2m5q4x3c".to_owned(),
            id: Some(id),
            uuid: uuid.to_owned(),
        };
        row
    }

    /// The choice of the sheet resolves to the watch that the sheet showed: a list that
    /// changed while the sheet was open never revokes the device now at that index.
    #[test]
    fn a_chosen_watch_never_resolves_to_another_device() {
        let before = vec![
            entry("iPhone", Kind::Iphone, false, 9),
            entry("Watch", Kind::Watch, false, 8),
        ];
        let mut watches = watch_choices(&before, 0);
        let binding = bind_watches(&before, &before[0], &watches);
        watches[0].remove = true;
        assert_eq!(
            names(&chosen_watches(&before, &before[0], &watches, Some(&binding)).expect("same")),
            ["Watch-uuid"]
        );
        // A row came in before the watch: index 1 is now a Mac. The watch is still that
        // watch, by its target.
        let after = vec![
            entry("iPhone", Kind::Iphone, false, 9),
            entry("Studio", Kind::Mac, false, 3),
            entry("Watch", Kind::Watch, false, 8),
        ];
        assert_eq!(
            names(&chosen_watches(&after, &after[0], &watches, Some(&binding)).expect("same")),
            ["Watch-uuid"]
        );
        // No binding (a sheet that this list never opened): refused.
        assert_eq!(
            chosen_watches(&after, &after[0], &watches, None),
            Err(WatchesChanged)
        );
        // The binding of another iPhone's sheet: refused.
        let other = entry("Other iPhone", Kind::Iphone, false, 5);
        assert_eq!(
            chosen_watches(&after, &other, &watches, Some(&binding)),
            Err(WatchesChanged)
        );
    }

    /// Two watches with the same default name: the chosen one goes, the other never,
    /// when the list changes while the sheet is open (reordered, the chosen one gone,
    /// or its state changed); a choice that no longer names its watch refuses.
    #[test]
    fn duplicate_watch_names_never_revoke_the_other_watch() {
        let phone = entry("iPhone", Kind::Iphone, false, 9);
        let before = vec![
            phone.clone(),
            watch("Apple Watch", "watch-a", false, 20),
            watch("Apple Watch", "watch-b", false, 21),
        ];
        let mut watches = watch_choices(&before, 0);
        assert_eq!(watches.len(), 2);
        let binding = bind_watches(&before, &phone, &watches);
        // The owner keeps the first "Apple Watch" (watch-a) and unticks the second.
        assert!(watches.iter().all(|watch| watch.remove));
        watches[1].remove = false;
        let chosen = |devices: &[DeviceEntry]| {
            chosen_watches(devices, &phone, &watches, Some(&binding)).map(|rows| names(&rows))
        };
        assert_eq!(chosen(&before), Ok(vec!["watch-a".to_owned()]));
        // The list swaps the two: index 1 is now watch-b, with the same name. Still a.
        let swapped = vec![phone.clone(), before[2].clone(), before[1].clone()];
        assert_eq!(chosen(&swapped), Ok(vec!["watch-a".to_owned()]));
        // watch-a went (another Mac removed it): watch-b is at index 1 with its name, and
        // is never revoked: the revoke is refused.
        let gone = vec![phone.clone(), before[2].clone()];
        assert_eq!(chosen(&gone), Err(WatchesChanged));
        // A new watch of the same name took index 1, watch-a moved on: still a, never
        // the new one.
        let added = vec![
            phone.clone(),
            watch("Apple Watch", "watch-c", false, 22),
            before[1].clone(),
            before[2].clone(),
        ];
        assert_eq!(chosen(&added), Ok(vec!["watch-a".to_owned()]));
        // watch-a changed state (its revocation waits now): refused, not revoked as live.
        let pending = vec![
            phone.clone(),
            watch("Apple Watch", "watch-a", true, 20),
            before[2].clone(),
        ];
        assert_eq!(chosen(&pending), Err(WatchesChanged));
        // A choice whose index and name the binding never had: refused.
        let mut stray = watches.clone();
        stray[0].index = 5;
        assert_eq!(
            chosen_watches(&before, &phone, &stray, Some(&binding)),
            Err(WatchesChanged)
        );
    }

    /// Try Again of a removed iPhone binds only watches that wait: when such a watch is
    /// live again by the time the owner confirms, it is never revoked.
    #[test]
    fn a_pending_retry_never_revokes_a_watch_that_is_live_now() {
        let phone = entry("Old iPhone", Kind::Iphone, true, 7);
        let before = vec![
            phone.clone(),
            watch("Apple Watch", "watch-a", true, 20),
            watch("Apple Watch", "watch-b", false, 21),
        ];
        let watches = watch_choices(&before, 0);
        assert_eq!(watches.len(), 1, "only the waiting watch");
        assert!(watches[0].remove);
        let binding = bind_watches(&before, &phone, &watches);
        assert_eq!(
            chosen_watches(&before, &phone, &watches, Some(&binding)).map(|rows| names(&rows)),
            Ok(vec!["watch-a".to_owned()])
        );
        // watch-a is live again and watch-b took its index with the same name.
        let after = vec![
            phone.clone(),
            watch("Apple Watch", "watch-b", false, 21),
            watch("Apple Watch", "watch-a", false, 20),
        ];
        assert_eq!(
            chosen_watches(&after, &phone, &watches, Some(&binding)),
            Err(WatchesChanged)
        );
    }
}
