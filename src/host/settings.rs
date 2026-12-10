//! Settings and vault maintenance shared by the owner shells.

use std::path::Path;

use super::{Host, Topic, unlock};
use crate::broker::approvals::OwnerProof;
use crate::native::NativeHelper;
use crate::owner::model::ModelResult;

impl Host {
    pub(crate) fn complete_checked_backup(
        &mut self,
        path: &Path,
        proof: OwnerProof,
    ) -> ModelResult<()> {
        // The backup closes the vault, and the node records the end of its sessions while
        // the vault is still open. After a refused backup the node starts again.
        self.record_remote_sessions_before_lock();
        self.stop_node();
        let result = self.session.backup_checked(path, proof);
        self.end_waiting_runs();
        self.cli.sessions.clear();
        result
    }

    pub(crate) fn finish_passphrase_change(&mut self) {
        self.end_waiting_runs();
        (self.waker)(Topic::Session);
        (self.waker)(Topic::Settings);
    }
}

pub(crate) fn remove_touch_id_key(helper: &NativeHelper, path: &Path) -> Result<(), String> {
    unlock::turn_off(helper, path)
        .map(|_| ())
        .map_err(|err| format!("Apassy could not remove the Touch ID unlock key: {err}"))
}

#[cfg(target_os = "macos")]
mod mac;

#[cfg(target_os = "macos")]
pub use mac::{RestoreInbox, SettingsDesk};

/// UTC bounds of the owner's calendar day. Resolve both boundaries in the system
/// timezone: subtracting today's offset or adding 24 hours fails on DST days.
#[cfg(any(feature = "desktop", target_os = "macos"))]
pub(crate) fn local_day_bounds(now: u64) -> Option<(u64, u64)> {
    local_day_bounds_with(now, |at| time::UtcOffset::local_offset_at(at).ok())
}

#[cfg(any(feature = "desktop", target_os = "macos"))]
pub(crate) fn local_day_bounds_with(
    now: u64,
    offset_at: impl Fn(time::OffsetDateTime) -> Option<time::UtcOffset>,
) -> Option<(u64, u64)> {
    let now = time::OffsetDateTime::from_unix_timestamp(now.try_into().ok()?).ok()?;
    let date = now.to_offset(offset_at(now)?).date();
    let boundary = |date: time::Date| -> Option<u64> {
        let nominal = date.midnight().assume_utc().unix_timestamp();
        let (mut low, mut high) = (nominal - 172_800, nominal + 172_800);
        // Search calendar dates rather than assuming that local midnight exists
        // or has the same UTC offset as noon (some zones change at midnight).
        while low < high {
            let mid = low + (high - low) / 2;
            let at = time::OffsetDateTime::from_unix_timestamp(mid).ok()?;
            if at.to_offset(offset_at(at)?).date() < date {
                low = mid + 1;
            } else {
                high = mid;
            }
        }
        low.try_into().ok()
    };
    Some((boundary(date)?, boundary(date.next_day()?)?))
}
