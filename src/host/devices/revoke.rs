//! Relay verification for a trusted-device revocation.

use std::time::Duration;

use crate::sync::{RelayRefusal, SyncError};
use crate::vault::questions::PendingRelayRevocation;

/// The UUID, relay team and device number of a pending relay revocation.
pub(crate) type RevokeKey = (String, String, u64);

/// The first wait before a relay revocation that failed goes again by itself. Each
/// further failure doubles it, up to [`REVOKE_RETRY_MOST`], plus up to a quarter at
/// random, so the Macs of a team do not call the relay together.
pub(crate) const REVOKE_RETRY_EVERY: Duration = Duration::from_secs(30);
/// The longest wait between two automatic tries of one relay revocation.
pub(crate) const REVOKE_RETRY_MOST: Duration = Duration::from_secs(30 * 60);
/// How the relay answered for one pending relay revocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RevokeOutcome {
    /// The relay revoked the device at this call (a `2xx`), or this Mac, signed in as an
    /// owner of the team, which sees every live device, sees it no more. A `404` is never
    /// a confirmation: the relay says `404` also to a member that may not revoke the
    /// device.
    Confirmed,
    /// Not confirmed, for a reason that can pass (the network, the relay): it goes
    /// again after a wait.
    Retry(String),
    /// Not confirmed, for an answer that does not change by itself (the sign-in, a
    /// conflict, another device with that number, no owner authority): no automatic
    /// try in this vault session. Try Again or the next unlock sends it again.
    Stop(String),
}

/// Why a revocation was not sent or not confirmed, in the words of the end of a revoke.
pub(crate) const REVOKE_OWN: &str = concat!(
    "The relay uses that number for this ",
    crate::computer!(),
    ". Nothing was revoked."
);
pub(crate) const REVOKE_OTHER: &str =
    "The relay has another device with that number. Nothing was revoked.";
pub(crate) const REVOKE_NEEDS_OWNER: &str = concat!(
    "The relay does not show that device to this ",
    crate::computer!(),
    ". An owner ",
    crate::computer!(),
    " of the team can finish the revocation."
);
pub(crate) const REVOKE_UNCONFIRMED: &str = "The relay did not confirm the revocation.";
pub(crate) const REVOKE_SIGN_IN: &str = concat!("The relay refused this ", crate::computer!(), ".");
pub(crate) const REVOKE_CONFLICT: &str = "The relay refused: the team still needs that device.";
pub(crate) const REVOKE_UNREADABLE: &str = "The answer of the relay could not be read.";
pub(crate) const REVOKE_LOST: &str = "The relay did not answer.";
pub(crate) fn revoke_key(pending: &PendingRelayRevocation) -> RevokeKey {
    (
        pending.uuid.clone(),
        pending.team_id.clone(),
        pending.relay_device_id,
    )
}

/// The wait before the automatic try after `failures` failed tries: [`REVOKE_RETRY_EVERY`]
/// doubled for each failure after the first, at most [`REVOKE_RETRY_MOST`], plus up to a
/// quarter of it at random.
pub(crate) fn revoke_wait(failures: u32) -> Duration {
    let doublings = failures.saturating_sub(1).min(16);
    let base = REVOKE_RETRY_EVERY
        .saturating_mul(1u32 << doublings)
        .min(REVOKE_RETRY_MOST);
    let mut byte = [0u8; 1];
    let spread = if getrandom::fill(&mut byte).is_ok() {
        u32::from(byte[0])
    } else {
        0
    };
    base + base / 4 * spread / 255
}

/// What `GET /v1/me` says of the token of this Mac.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RelayMe {
    pub(crate) owner: bool,
    /// A member token (not an agent token).
    pub(crate) member: bool,
    pub(crate) team_id: Option<String>,
    pub(crate) device_id: Option<u64>,
}

/// The token of a `GET /v1/me` answer (`MeView`), or `None` for an answer without its
/// `role` and `kind`: such an answer proves nothing of the authority of this Mac.
pub(crate) fn relay_me(value: &serde_json::Value) -> Option<RelayMe> {
    Some(RelayMe {
        owner: value["role"].as_str()? == "owner",
        member: value["kind"].as_str()? == "member",
        team_id: value["team_id"].as_str().map(str::to_owned),
        device_id: value["device_id"].as_u64(),
    })
}

/// What a round learned from `GET /v1/me`: the token, or, for a call that failed or an
/// answer that could not be read, how that ends the revocation (as any other relay call:
/// [`revoke_call_outcome`]). Only a token that the relay showed can prove that this Mac
/// has no owner authority.
pub(crate) type MeAnswer = Result<RelayMe, RevokeOutcome>;

/// One live device of `GET /v1/devices` (`DeviceView`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LiveDevice {
    pub(crate) id: u64,
    pub(crate) member_id: Option<u64>,
    pub(crate) public_key: Option<Vec<u8>>,
    pub(crate) current: bool,
    pub(crate) last_seen_at: Option<u64>,
}

/// The live devices of `GET /v1/devices`, or `None` for an answer of another shape.
pub(crate) fn live_devices(value: &serde_json::Value) -> Option<Vec<LiveDevice>> {
    value
        .as_array()?
        .iter()
        .map(|device| {
            Some(LiveDevice {
                id: device["id"].as_u64()?,
                member_id: device["member_id"].as_u64(),
                public_key: device["public_key"]
                    .as_str()
                    .and_then(crate::sync::decode_b64u),
                current: device["current"].as_bool().unwrap_or(false),
                last_seen_at: device["last_seen_at"].as_u64(),
            })
        })
        .collect()
}

/// The relay lists every live device of the team only to an owner; a member sees the
/// devices of its own member. So a device that the relay does not list is not live only
/// when this Mac's token is the member token of an owner of this team, signed in as this
/// Mac's device (`own`).
pub(crate) fn sees_every_device(me: Option<&RelayMe>, team_id: &str, own: u64) -> bool {
    me.is_some_and(|me| {
        me.owner && me.member && me.device_id == Some(own) && me.team_id.as_deref() == Some(team_id)
    })
}

/// What a round does for the pending revocation of the device `target` with the relay key
/// `sign_key`, from the live devices `live` that the relay listed to this Mac (`own`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RevokeStep {
    /// The relay lists the device with its key: `DELETE /v1/devices/{target}`.
    Delete,
    /// Decided without a call.
    Done(RevokeOutcome),
}

pub(crate) fn revoke_step(
    me: Option<&MeAnswer>,
    team_id: &str,
    own: u64,
    live: &[LiveDevice],
    target: u64,
    sign_key: &[u8],
) -> RevokeStep {
    if target == own
        || live
            .iter()
            .any(|device| device.current && device.id == target)
    {
        return RevokeStep::Done(RevokeOutcome::Stop(REVOKE_OWN.to_owned()));
    }
    if let Some(device) = live.iter().find(|device| device.id == target) {
        // The number names the removed device only with its key: another key is another
        // device, which this revocation must never touch.
        return if device.public_key.as_deref() == Some(sign_key) {
            RevokeStep::Delete
        } else {
            RevokeStep::Done(RevokeOutcome::Stop(REVOKE_OTHER.to_owned()))
        };
    }
    RevokeStep::Done(match me {
        Some(Ok(me)) if sees_every_device(Some(me), team_id, own) => RevokeOutcome::Confirmed,
        // The relay showed the token of this Mac, and it is no owner of this team as this
        // device: it cannot see whether the device is live.
        Some(Ok(_)) => RevokeOutcome::Stop(REVOKE_NEEDS_OWNER.to_owned()),
        // `GET /v1/me` failed: nothing is known of the authority of this Mac.
        Some(Err(outcome)) => outcome.clone(),
        None => RevokeOutcome::Retry(REVOKE_UNCONFIRMED.to_owned()),
    })
}

/// The `DELETE` of a device that the relay listed answered `404`: no confirmation by
/// itself. The device is revoked only when the relay no longer lists it (`again`) to a
/// Mac that sees it either way: an owner, or a device of the same member.
pub(crate) fn after_not_found(
    me: Option<&MeAnswer>,
    team_id: &str,
    own: u64,
    before: &LiveDevice,
    own_member: Option<u64>,
    again: Option<&[LiveDevice]>,
) -> RevokeOutcome {
    let gone = again.is_some_and(|live| !live.iter().any(|device| device.id == before.id));
    let same_member = before.member_id.is_some() && before.member_id == own_member;
    let token = me.and_then(|me| me.as_ref().ok());
    if gone && (same_member || sees_every_device(token, team_id, own)) {
        return RevokeOutcome::Confirmed;
    }
    match me {
        // The device is gone, but whether this Mac would see it is not known: the
        // failure of `GET /v1/me` decides when it goes again.
        Some(Err(outcome)) if gone => outcome.clone(),
        _ => RevokeOutcome::Retry(REVOKE_UNCONFIRMED.to_owned()),
    }
}

pub(crate) fn revoke_call_outcome(error: crate::sync::RelayCallError) -> RevokeOutcome {
    use crate::sync::RelayCallError;
    match error {
        RelayCallError::Unreachable => RevokeOutcome::Retry(REVOKE_LOST.to_owned()),
        RelayCallError::Relay {
            status: 401 | 403, ..
        } => RevokeOutcome::Stop(REVOKE_SIGN_IN.to_owned()),
        RelayCallError::Relay { status: 409, .. } => {
            RevokeOutcome::Stop(REVOKE_CONFLICT.to_owned())
        }
        RelayCallError::Relay { status: 429, .. } => RevokeOutcome::Retry(
            super::sync_words::relay_error(SyncError::Relay(RelayRefusal::RateLimited)),
        ),
        RelayCallError::Relay { status, .. } => {
            RevokeOutcome::Retry(format!("The relay answered {status}."))
        }
        RelayCallError::Sync(error) => RevokeOutcome::Retry(super::sync_words::relay_error(error)),
    }
}

/// One round of relay revocations as the device `own` of `member`, on a worker thread:
/// `GET /v1/devices` first, `GET /v1/me` when a device is not listed, then
/// `DELETE /v1/devices/{id}` only for a device that the relay lists with the relay key of
/// the removed device. Each pending revocation gets its answer.
pub(crate) fn revoke_round(
    member: &crate::sync::RelayMember,
    own: u64,
    work: Vec<(RevokeKey, Vec<u8>)>,
) -> Vec<(RevokeKey, RevokeOutcome)> {
    let team_id = member.team_id().to_owned();
    let list = || -> Result<Vec<LiveDevice>, RevokeOutcome> {
        let value = member
            .call("GET", "/v1/devices", None, Duration::ZERO)
            .map_err(revoke_call_outcome)?;
        live_devices(&value).ok_or_else(|| RevokeOutcome::Retry(REVOKE_UNREADABLE.to_owned()))
    };
    let me = || -> MeAnswer {
        let value = member
            .call("GET", "/v1/me", None, Duration::ZERO)
            .map_err(revoke_call_outcome)?;
        relay_me(&value).ok_or_else(|| RevokeOutcome::Retry(REVOKE_UNREADABLE.to_owned()))
    };
    let live = match list() {
        Ok(live) => live,
        Err(outcome) => {
            return work
                .into_iter()
                .map(|(key, _)| (key, outcome.clone()))
                .collect();
        }
    };
    let own_member = live
        .iter()
        .find(|device| device.current)
        .and_then(|device| device.member_id);
    // One `GET /v1/me` a round at most, also when it failed.
    let mut asked: Option<MeAnswer> = None;
    let mut out = Vec::new();
    for (key, sign_key) in work {
        let listed = live.iter().find(|device| device.id == key.2);
        if listed.is_none() && asked.is_none() {
            asked = Some(me());
        }
        let step = revoke_step(asked.as_ref(), &team_id, own, &live, key.2, &sign_key);
        let outcome = match (step, listed) {
            (RevokeStep::Done(outcome), _) => outcome,
            (RevokeStep::Delete, Some(listed)) => {
                let path = format!("/v1/devices/{}", key.2);
                match member.call("DELETE", &path, None, Duration::ZERO) {
                    Ok(_) => RevokeOutcome::Confirmed,
                    Err(crate::sync::RelayCallError::Relay { status: 404, .. }) => {
                        if asked.is_none() {
                            asked = Some(me());
                        }
                        match list() {
                            Ok(again) => after_not_found(
                                asked.as_ref(),
                                &team_id,
                                own,
                                listed,
                                own_member,
                                Some(again.as_slice()),
                            ),
                            // The listing failed: that failure decides when it goes again.
                            Err(outcome) => outcome,
                        }
                    }
                    Err(error) => revoke_call_outcome(error),
                }
            }
            (RevokeStep::Delete, None) => RevokeOutcome::Retry(REVOKE_UNCONFIRMED.to_owned()),
        };
        out.push((key, outcome));
    }
    out
}
