//! Standalone writer authority. Only the local creation/operator boundary may pin
//! a root. Network calls transport signatures under that immutable root.
use apassy::sync::standalone_authority as pq;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::api::TeamKind;
use crate::error::{RelayError, RelayResult, codes};
use crate::hostkeys::{decode_b64, encode_b64};
use crate::ids::{DeviceId, TeamId};
use crate::server::{
    Core,
    store::{db, to_i},
};

pub(crate) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS standalone_authority (
 id INTEGER PRIMARY KEY CHECK(id=1), pin TEXT NOT NULL, root_public_key TEXT NOT NULL,
 records TEXT NOT NULL DEFAULT '[]');
CREATE TABLE IF NOT EXISTS standalone_sync_retention (
 id INTEGER PRIMARY KEY CHECK(id=1), deleted_through INTEGER NOT NULL);";
/// Bound unauthenticated challenge responses as well as persisted registry growth.
const MAX_REGISTRY_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    pub pin: pq::RootPin,
    pub root_public_key: String,
    pub records: Vec<pq::SignedRecord>,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstallRequest {
    pub team_id: TeamId,
    pub records: Vec<pq::SignedRecord>,
}
fn denied() -> RelayError {
    RelayError::new(
        codes::CONFLICT,
        "Standalone sync requires its locally pinned owner PQ authority and current signed writer registry.",
    )
}
fn encode<T: Serialize>(value: &T) -> RelayResult<String> {
    serde_json::to_string(value).map_err(|_| denied())
}
fn parse<T: serde::de::DeserializeOwned>(text: &str) -> RelayResult<T> {
    serde_json::from_str(text).map_err(|_| denied())
}
pub fn validate_root(root: &crate::api::StandaloneRoot) -> RelayResult<()> {
    let bytes = decode_b64(&root.root_public_key, 1952).map_err(|_| denied())?;
    if root.epoch == 0
        || bytes.len() != 1952
        || encode_b64(&bytes) != root.root_public_key
        || apassy::sync::sha256_hex(&bytes) != root.root_sha256
    {
        return Err(denied());
    }
    Ok(())
}
/// This is deliberately not exposed by a remote root-enrollment endpoint.
/// The caller must be fresh team creation or the protected local operator path.
pub fn provision_root_on(
    conn: &Connection,
    team: &TeamId,
    origin: &str,
    pin: &pq::RootPin,
    public: &str,
) -> RelayResult<()> {
    pin.validate().map_err(|_| denied())?;
    if pin.scope.team_id != team.as_str() || pin.scope.origin != origin.trim_end_matches('/') {
        return Err(denied());
    }
    let bytes = decode_b64(public, 1952).map_err(|_| denied())?;
    if bytes.len() != 1952
        || encode_b64(&bytes) != public
        || apassy::sync::sha256_hex(&bytes) != pin.root_sha256
        || pin.epoch == 0
    {
        return Err(denied());
    }
    if let Some(old) = load(conn)? {
        return if old.pin == *pin && old.root_public_key == public {
            Ok(())
        } else {
            Err(denied())
        };
    }
    conn.execute(
        "INSERT INTO standalone_authority(id,pin,root_public_key) VALUES(1,?1,?2)",
        params![encode(pin)?, public],
    )
    .map_err(db)?;
    Ok(())
}
pub fn provision_root(core: &Core, pin: &pq::RootPin, public: &str) -> RelayResult<()> {
    if core.kind == TeamKind::Account
        || !core
            .config
            .sign_in_origins()
            .contains(&pin.scope.origin.as_str())
    {
        return Err(denied());
    }
    core.store
        .tx(|conn| provision_root_on(conn, &core.team, &pin.scope.origin, pin, public))
}
pub fn load(conn: &Connection) -> RelayResult<Option<Envelope>> {
    let row: Option<(String, String, String)> = conn
        .query_row(
            "SELECT pin,root_public_key,records FROM standalone_authority WHERE id=1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(db)?;
    row.map(|(pin, root_public_key, records)| {
        Ok(Envelope {
            pin: parse(&pin)?,
            root_public_key,
            records: parse(&records)?,
        })
    })
    .transpose()
}
pub fn current(conn: &Connection) -> RelayResult<pq::Authority> {
    let state = load(conn)?.ok_or_else(denied)?;
    pq::Authority::bootstrap(state.pin, &state.root_public_key, &state.records)
        .map_err(|_| denied())
}
fn scoped(core: &Core, state: &Envelope) -> RelayResult<()> {
    if core.kind == TeamKind::Account
        || state.pin.scope.team_id != core.team.as_str()
        || !core
            .config
            .sign_in_origins()
            .contains(&state.pin.scope.origin.as_str())
    {
        return Err(denied());
    }
    Ok(())
}
/// Only transport this result to a member or in an existing live-device challenge.
pub fn get(core: &Core) -> RelayResult<Value> {
    core.store.with(|conn| {
        let state = load(conn)?.ok_or_else(denied)?;
        scoped(core, &state)?;
        serde_json::to_value(state).map_err(|_| denied())
    })
}
fn check_writer(conn: &Connection, writer: &pq::Writer) -> RelayResult<()> {
    let key: Option<Vec<u8>> = conn.query_row("SELECT d.public_key FROM device d JOIN member m ON m.id=d.member_id WHERE d.id=?1 AND d.revoked_at IS NULL AND m.revoked_at IS NULL", [to_i(writer.device_id)], |r| r.get(0)).optional().map_err(db)?;
    if key.as_deref().map(encode_b64).as_deref() != Some(writer.identity.as_str()) {
        return Err(denied());
    }
    Ok(())
}
/// Exact signed prefix retries do not reset sessions or append another record.
/// Every changed registry invalidates outstanding grants while holding the same
/// transaction mutex as sign-in and the final snapshot write authorization.
pub fn install(core: &Core, records: &[pq::SignedRecord], now: u64) -> RelayResult<Value> {
    if core.kind == TeamKind::Account
        || records.is_empty()
        || encode(&records)?.len() > crate::api::MAX_JSON_BODY
    {
        return Err(denied());
    }
    let _commit = core
        .sync_commit
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let result = core.store.tx(|conn| install_on(core, conn, records, now))?;
    core.notify.notify();
    Ok(result)
}
/// Protected operator enrollment: failed checkpoint/writer validation rolls back
/// the root too, so no half-enrolled immutable pin can strand an existing team.
pub fn provision_and_install(
    core: &Core,
    pin: &pq::RootPin,
    public: &str,
    records: &[pq::SignedRecord],
    now: u64,
) -> RelayResult<Value> {
    if core.kind == TeamKind::Account
        || records.is_empty()
        || encode(&records)?.len() > crate::api::MAX_JSON_BODY
    {
        return Err(denied());
    }
    if !core
        .config
        .sign_in_origins()
        .contains(&pin.scope.origin.as_str())
    {
        return Err(denied());
    }
    let _commit = core
        .sync_commit
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let result = core.store.tx(|conn| {
        provision_root_on(conn, &core.team, &pin.scope.origin, pin, public)?;
        install_on(core, conn, records, now)
    })?;
    core.notify.notify();
    Ok(result)
}
fn install_on(
    core: &Core,
    conn: &Connection,
    records: &[pq::SignedRecord],
    now: u64,
) -> RelayResult<Value> {
    let mut state = load(conn)?.ok_or_else(denied)?;
    scoped(core, &state)?;
    let mut next = state.records.clone();
    for record in records {
        let index = usize::try_from(record.record.sequence.checked_sub(1).ok_or_else(denied)?)
            .map_err(|_| denied())?;
        if index < next.len() {
            if next[index] != *record {
                return Err(denied());
            }
        } else if index == next.len() {
            next.push(record.clone());
        } else {
            return Err(denied());
        }
    }
    if next == state.records {
        return serde_json::to_value(state).map_err(|_| denied());
    }
    let authority = pq::Authority::bootstrap(state.pin.clone(), &state.root_public_key, &next)
        .map_err(|_| denied())?;
    for record in &next[state.records.len()..] {
        match &record.record.action {
            pq::Action::Bootstrap { writer, checkpoint } => {
                check_writer(conn, writer)?;
                // A legacy store can activate only at its exact persisted head;
                // neither omission nor an attacker-selected prefix is accepted.
                let head: Option<(String,i64,Vec<u8>)> = conn.query_row("SELECT vault_id,version,head_sha256 FROM sync_head ORDER BY version DESC LIMIT 1", [], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional().map_err(db)?;
                match (head, checkpoint) {
                    (None, None) => {}
                    (Some((vault, version, hash)), Some(checkpoint))
                        if checkpoint.vault_id == vault
                            && checkpoint.version == version as u64
                            && checkpoint.head_sha256 == hex(&hash) => {}
                    _ => return Err(denied()),
                }
            }
            pq::Action::Add { writer } => check_writer(conn, writer)?,
            _ => {}
        }
    }
    state.records = next;
    if encode(&state)?.len() > MAX_REGISTRY_BYTES {
        return Err(denied());
    }
    // Force evaluation of the verified latest state before any durable mutation.
    let _ = authority.head_hash();
    conn.execute(
        "UPDATE standalone_authority SET records=?1 WHERE id=1",
        [encode(&state.records)?],
    )
    .map_err(db)?;
    crate::server::approvals::invalidate_pending(
        core,
        conn,
        now,
        "standalone_owner",
        "standalone_authority_changed",
        |_| true,
    )?;
    core.device_auth.clear();
    core.run_keys.clear();
    core.sessions.clear();
    core.audit.write_on(
        conn,
        now,
        "standalone_owner",
        "standalone_authority_changed",
        None,
        &json!({"records":state.records.len()}),
    )?;
    serde_json::to_value(state).map_err(|_| denied())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn verify_login_on(
    core: &Core,
    conn: &Connection,
    device: DeviceId,
    identity: &[u8],
    nonce: &str,
    head: Option<&str>,
    signature: Option<&str>,
) -> RelayResult<()> {
    scoped(core, &load(conn)?.ok_or_else(denied)?)?;
    let authority = current(conn)?;
    let writer = authority
        .live_writer(device.0)
        .ok_or_else(RelayError::unauthenticated)?;
    if writer.identity != encode_b64(identity)
        || !authority.verify_login(
            device.0,
            nonce,
            head.ok_or_else(RelayError::unauthenticated)?,
            signature.ok_or_else(RelayError::unauthenticated)?,
        )
    {
        return Err(RelayError::unauthenticated());
    }
    Ok(())
}
pub fn verifies_head_on(
    core: &Core,
    conn: &Connection,
    device: DeviceId,
    identity: &[u8],
    head: &crate::sync_head::SignedHead,
) -> RelayResult<bool> {
    scoped(core, &load(conn)?.ok_or_else(denied)?)?;
    let authority = current(conn)?;
    let Some(writer) = authority.live_writer(device.0) else {
        return Ok(false);
    };
    if writer.identity != encode_b64(identity)
        || head.head.team.as_str() != authority.root_pin().scope.team_id
    {
        return Ok(false);
    }
    let key = decode_b64(&writer.public_key, 1952).map_err(|_| denied())?;
    Ok(head.head.device == device && head.verifies_pq(&key))
}

/// Verify the sync capability as well as today's root-scoped live membership.
/// The separate generic device profile cannot gain this capability with P-256.
pub fn authorize_session(core: &Core, token: &str, now: u64) -> RelayResult<()> {
    let device = core.device_auth.resolve_sync(token, now)?;
    core.store.with(|conn| {
        let state = load(conn)?.ok_or_else(denied)?;
        scoped(core, &state)?;
        let authority = current(conn)?;
        check_writer(
            conn,
            authority
                .live_writer(device.0)
                .ok_or_else(RelayError::unauthenticated)?,
        )
    })
}

/// Ordinary credential revocation must not remove a registered writer until the
/// owner-signed registry has removed it. Non-sync devices retain their old flow.
pub fn require_writer_revoked_on(conn: &Connection, devices: &[DeviceId]) -> RelayResult<()> {
    let Some(state) = load(conn)? else {
        return Ok(());
    };
    if state.records.is_empty() {
        return Ok(());
    }
    let authority = current(conn)?;
    if devices
        .iter()
        .any(|id| authority.live_writer(id.0).is_some())
    {
        return Err(RelayError::new(
            codes::CONFLICT,
            "Revoke this sync writer with the pinned owner's signed registry before removing its device or member.",
        ));
    }
    Ok(())
}
