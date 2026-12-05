//! Status and result text shared by both Mac shells.

use std::time::{SystemTime, UNIX_EPOCH};

use crate::host::sync_worker::{ConnectState, UiStatus};
use crate::sync::{Receipt, RelayRefusal, SyncError};
use crate::vault::{VaultErrorKind, format_utc};

#[derive(Clone, Copy)]
pub(crate) enum SyncTone {
    Good,
    Accent,
    Neutral,
    Warning,
}

pub(crate) const STORE_REFUSED_WORDS: &str = concat!(
    "Apassy Connect no longer lets this ",
    crate::computer!(),
    " into this vault's copy. The vault stays on this ",
    crate::computer!(),
    ". Check Settings › Connect."
);

pub(crate) const CONNECT_UNREACHABLE: &str =
    "Apassy Connect cannot be reached. Apassy syncs when it is back.";

impl UiStatus {
    /// The short tag and its tone.
    pub(crate) fn folder_tag(&self) -> (&'static str, SyncTone) {
        match self {
            Self::UpToDate(_) => ("Saved to sync folder", SyncTone::Good),
            Self::Syncing => ("Sync pending", SyncTone::Accent),
            Self::Waiting => ("Waiting for file", SyncTone::Neutral),
            Self::NeedsPassphrase => ("Needs the new passphrase", SyncTone::Warning),
            Self::FolderUnavailable => ("Folder not available", SyncTone::Warning),
            Self::Damaged => ("Damaged copy", SyncTone::Warning),
            Self::Problem(_) => ("Problem", SyncTone::Warning),
            Self::Connect(state) => connect_tag(*state),
        }
    }

    /// The status in a sentence.
    pub(crate) fn folder_words(&self, icloud: bool) -> String {
        match self {
            Self::UpToDate(Some(at)) => format!(
                concat!(
                    "This ",
                    crate::computer!(),
                    " matches the local file in the sync folder. Last folder sync {}. Receipt on another ",
                    crate::computer!(),
                    " is not confirmed."
                ),
                ago(*at)
            ),
            Self::UpToDate(None) => concat!(
                "This ",
                crate::computer!(),
                " matches the local file in the sync folder. Receipt on another ",
                crate::computer!(),
                " is not confirmed."
            )
            .to_owned(),
            Self::Syncing => concat!(
                "Saved on this ",
                crate::computer!(),
                ". A change waits for the sync folder."
            )
            .to_owned(),
            Self::Waiting if icloud => "Waiting for iCloud to download the synced file.".to_owned(),
            Self::Waiting => "Waiting for the synced file to download.".to_owned(),
            Self::NeedsPassphrase => concat!(
                "The passphrase changed on another ",
                crate::computer!(),
                ". Type the new passphrase."
            )
            .to_owned(),
            Self::FolderUnavailable => {
                "The synced folder is not available. Apassy syncs when it is back.".to_owned()
            }
            Self::Damaged => "The synced copy is damaged. Apassy did not use it.".to_owned(),
            Self::Problem(text) => format!("Sync: {text}."),
            Self::Connect(state) => connect_words(*state),
        }
    }
}

pub(crate) fn ago(unix: u64) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs());
    let secs = now.saturating_sub(unix);
    match secs {
        0..=59 => "just now".to_owned(),
        60..=119 => "1 minute ago".to_owned(),
        120..=3599 => format!("{} minutes ago", secs / 60),
        3600..=7199 => "1 hour ago".to_owned(),
        7200..=86_399 => format!("{} hours ago", secs / 3600),
        _ => format!("on {}", &format_utc(unix)[..10]),
    }
}

/// An error text of the engine as a sentence: a capital first letter and a full stop.
pub(crate) fn sentence(text: &str) -> String {
    let mut chars = text.chars();
    let mut line: String = match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::new(),
    };
    if !line.ends_with('.') {
        line.push('.');
    }
    line
}

/// The relay problem of a status text ([`UiStatus::from_error`] keeps the text only).
pub(crate) fn problem(text: &str) -> Option<SyncError> {
    [
        SyncError::RelayUnreachable,
        SyncError::RelayBusy,
        SyncError::RemovedFromRelay,
        SyncError::StaleCopy,
        SyncError::ForkedCopy,
        SyncError::WaitsForAccountDevice,
        SyncError::ChecksDeviceList,
        SyncError::UnknownSigner,
        SyncError::Relay(RelayRefusal::RateLimited),
        SyncError::Relay(RelayRefusal::Busy),
        SyncError::Relay(RelayRefusal::TeamLimit),
    ]
    .into_iter()
    .find(|error| error.to_string() == text)
}

/// The short tag of the status of a vault on the relay, and its tone.
pub(crate) fn tag(status: &UiStatus) -> (&'static str, SyncTone) {
    match status {
        UiStatus::UpToDate(_) => ("Saved to the relay", SyncTone::Good),
        UiStatus::Syncing => ("Sync pending", SyncTone::Accent),
        // Either the passphrase of another Mac, or the one of an older copy.
        UiStatus::NeedsPassphrase => ("Needs a passphrase", SyncTone::Warning),
        UiStatus::Damaged => ("Damaged copy", SyncTone::Warning),
        UiStatus::Problem(text) => match problem(text) {
            // The worker tries again on its own after a wait.
            Some(
                SyncError::RelayBusy
                | SyncError::Relay(RelayRefusal::RateLimited | RelayRefusal::Busy),
            ) => ("Sync pending", SyncTone::Accent),
            Some(SyncError::Relay(RelayRefusal::TeamLimit)) => ("Sync paused", SyncTone::Warning),
            Some(SyncError::RemovedFromRelay) => ("Removed from the relay", SyncTone::Warning),
            Some(SyncError::StaleCopy | SyncError::ForkedCopy | SyncError::UnknownSigner) => {
                ("Relay copy refused", SyncTone::Warning)
            }
            Some(SyncError::WaitsForAccountDevice) => {
                ("Waiting for another device", SyncTone::Accent)
            }
            Some(SyncError::ChecksDeviceList) => ("Checking the device list", SyncTone::Accent),
            Some(_) => ("Relay not reachable", SyncTone::Warning),
            None => ("Problem", SyncTone::Warning),
        },
        // Folder statuses; the relay has no file to wait for.
        UiStatus::Waiting | UiStatus::FolderUnavailable => {
            ("Relay not reachable", SyncTone::Warning)
        }
        UiStatus::Connect(state) => connect_tag(*state),
    }
}

/// The tag of a vault on the relay, or of a vault store of Apassy Connect (`connect`):
/// the same states, named after the place of the copy.
pub(crate) fn tag_of(status: &UiStatus, connect: bool) -> (&'static str, SyncTone) {
    let (tag, tone) = tag(status);
    if !connect {
        return (tag, tone);
    }
    let tag = match tag {
        "Saved to the relay" => "Saved to Apassy Connect",
        "Relay not reachable" => "Connect not reachable",
        "Removed from the relay" => "Removed from the store",
        "Relay copy refused" => "Copy at Connect refused",
        other => other,
    };
    (tag, tone)
}

/// The short tag of a vault store of Apassy Connect in a plan state (plan s7 unit M3).
pub(crate) fn connect_tag(state: ConnectState) -> (&'static str, SyncTone) {
    match state {
        ConnectState::PastDue { .. } => ("Connect: past due", SyncTone::Warning),
        ConnectState::ReadOnly { .. } => ("Connect: read-only", SyncTone::Warning),
        ConnectState::Suspended { .. } => ("Connect: suspended", SyncTone::Warning),
        ConnectState::SignedOut => ("Connect: signed out", SyncTone::Warning),
        ConnectState::HostedEnded(_) => ("Relay copy ended", SyncTone::Warning),
        ConnectState::StoreDeleted(_) => ("Copy at Connect deleted", SyncTone::Warning),
    }
}

/// The plan state of a vault store in a sentence: what works and what to do. No price
/// and no purchase words (plans section 5).
pub(crate) fn connect_words(state: ConnectState) -> String {
    match state {
        ConnectState::PastDue { grace_until, .. } => match grace_until {
            Some(until) => format!(
                "Connect: past due. Sync works until {}. Update the payment in Settings › Connect.",
                day(until)
            ),
            None => {
                "Connect: past due. Sync still works. Update the payment in Settings › Connect."
                    .to_owned()
            }
        },
        ConnectState::ReadOnly { until } => format!(
            "{}. Changes made here upload when the plan is active again.",
            match until {
                Some(until) => format!("Connect: read-only until {}", day(until)),
                None => "Connect: read-only".to_owned(),
            }
        ),
        ConnectState::Suspended { delete_at } => match delete_at {
            Some(at) => format!(
                concat!(
                    "Connect: suspended. The copy at Connect is kept until {}. The vault stays on this ",
                    crate::computer!(),
                    "."
                ),
                day(at)
            ),
            None => concat!(
                "Connect: suspended. The vault stays on this ",
                crate::computer!(),
                ". See Settings › Connect."
            )
            .to_owned(),
        },
        ConnectState::SignedOut => {
            "Connect: signed out. Choose Sign In… in Settings › Connect.".to_owned()
        }
        ConnectState::HostedEnded(why) => crate::host::sync_worker::ended_copy_words(why),
        ConnectState::StoreDeleted(why) => {
            crate::host::sync_worker::deleted_copy_words(why).to_owned()
        }
    }
}

/// The status of a vault on the relay, or for a vault store of Apassy Connect
/// (`connect`), whose copy is at Apassy Connect.
pub(crate) fn words_of(status: &UiStatus, received: Option<&Receipt>, connect: bool) -> String {
    match status {
        UiStatus::UpToDate(at) => {
            let mut line = if connect {
                "Saved to Apassy Connect.".to_owned()
            } else {
                "Saved to the relay.".to_owned()
            };
            match (received, at) {
                (Some(receipt), _) => line.push_str(&format!(
                    " Received by {} {}.",
                    match receipt.device_name.trim() {
                        "" => concat!("another ", crate::computer!()),
                        name => name,
                    },
                    ago(receipt.at)
                )),
                (None, Some(at)) => line.push_str(&format!(" Last sync {}.", ago(*at))),
                (None, None) => {}
            }
            line
        }
        UiStatus::Syncing if connect => concat!("Saved on this ", crate::computer!(), ". A change waits for Apassy Connect.").to_owned(),
        UiStatus::Syncing => concat!("Saved on this ", crate::computer!(), ". A change waits for the relay.").to_owned(),
        UiStatus::NeedsPassphrase => {
            concat!("The passphrase changed on another ", crate::computer!(), ". Type the new passphrase.").to_owned()
        }
        UiStatus::Damaged if connect => {
            "The copy at Apassy Connect fails a check. Apassy did not use it, and does not download it again until it changes.".to_owned()
        }
        UiStatus::Damaged => {
            "The copy on the relay fails a check. Apassy did not use it, and does not download it again until it changes.".to_owned()
        }
        UiStatus::Problem(text)
            if connect && problem(text) == Some(SyncError::RelayUnreachable) =>
        {
            CONNECT_UNREACHABLE.to_owned()
        }
        // A vault store has no device link: never "join again with a link".
        UiStatus::Problem(text)
            if connect && problem(text) == Some(SyncError::RemovedFromRelay) =>
        {
            STORE_REFUSED_WORDS.to_owned()
        }
        UiStatus::Problem(text) => match problem(text) {
            Some(SyncError::Relay(RelayRefusal::RateLimited)) => {
                "The relay asks Apassy to wait a minute. Apassy syncs after that.".to_owned()
            }
            Some(SyncError::Relay(RelayRefusal::TeamLimit)) => {
                concat!("The relay limits the pushes of this vault for this hour. The changes stay on this ", crate::computer!(), " and sync later.").to_owned()
            }
            _ => sentence(text),
        },
        UiStatus::Waiting | UiStatus::FolderUnavailable if connect => {
            CONNECT_UNREACHABLE.to_owned()
        }
        UiStatus::Waiting | UiStatus::FolderUnavailable => {
            sentence(&SyncError::RelayUnreachable.to_string())
        }
        UiStatus::Connect(state) => connect_words(*state),
    }
}

/// The text of a failed relay call of an owner action.
pub(crate) fn relay_error(error: SyncError) -> String {
    match error {
        SyncError::RelayUnreachable => {
            "Relay not reachable. Check the relay address and the network, then try again."
                .to_owned()
        }
        SyncError::Relay(RelayRefusal::RateLimited) => {
            "The relay asks Apassy to wait a minute. Try again then.".to_owned()
        }
        SyncError::Vault(VaultErrorKind::Locked) => "Unlock the vault first.".to_owned(),
        other => sentence(&other.to_string()),
    }
}

/// The UTC day of `at`: "10 Dec 2026".
pub(crate) fn day(at: u64) -> String {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    // H. Hinnant's days-to-civil, as `devices::day_month`.
    let days = (at / 86_400) as i64 + 719_468;
    let era = days.div_euclid(146_097);
    let doe = days.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{day} {} {year}", MONTHS[(month - 1) as usize])
}
