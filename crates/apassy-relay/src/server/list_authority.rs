//! PQ co-authority for the existing Connect member list. Staging never authorizes
//! an operation by itself: the existing mutation consumes the exact staged message
//! and writes its proof in the same directory transaction as the legacy entry.

use apassy::connect::{device_key, list_authority as pq, trust};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{RelayError, RelayResult, codes};
use crate::hostkeys::{decode_b64, encode_b64};
use crate::server::{
    account,
    hub::Hub,
    store::{db, to_i},
};
use account::AccountCaller;

pub(crate) const MAX_CHECKPOINT_BODY: usize = 256 * 1024;

pub(crate) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS account_list_authority (
 account_id TEXT PRIMARY KEY REFERENCES account(id) ON DELETE CASCADE,
 authority TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS account_list_authority_pending (
 account_id TEXT NOT NULL REFERENCES account(id) ON DELETE CASCADE,
 version INTEGER NOT NULL, staged TEXT NOT NULL,
 PRIMARY KEY(account_id, version));
CREATE TABLE IF NOT EXISTS account_list_authority_reset (
 account_id TEXT PRIMARY KEY REFERENCES account(id) ON DELETE CASCADE,
 authority TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS account_recovery_cleanup (
 account_id TEXT NOT NULL REFERENCES account(id) ON DELETE CASCADE,
 recover_hash BLOB NOT NULL CHECK(length(recover_hash)=32), team_id TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS account_list_mutation_receipt (
 account_id TEXT NOT NULL REFERENCES account(id) ON DELETE CASCADE,
 version INTEGER NOT NULL, actor TEXT NOT NULL, kind TEXT NOT NULL,
 request TEXT NOT NULL, result TEXT NOT NULL, PRIMARY KEY(account_id,version));
CREATE TABLE IF NOT EXISTS account_join_pq (
 join_id INTEGER PRIMARY KEY REFERENCES account_join(id) ON DELETE CASCADE,
 public_key BLOB NOT NULL CHECK(length(public_key) = 1952), signature TEXT NOT NULL);
";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Staged {
    entry: trust::ListEntry,
    proof: pq::EntryProof,
}

fn denied() -> RelayError {
    RelayError::new(
        codes::CONFLICT,
        "The exact operation needs an owner-pinned PQ list proof. Refresh the verified list and sign again.",
    )
}
fn json<T: Serialize>(value: &T) -> RelayResult<String> {
    serde_json::to_string(value).map_err(|_| RelayError::internal("Cannot encode list authority."))
}
fn parse<T: serde::de::DeserializeOwned>(value: &str) -> RelayResult<T> {
    serde_json::from_str(value).map_err(|_| RelayError::internal("Invalid stored list authority."))
}
fn entries(conn: &Connection, account_id: &str) -> RelayResult<Vec<trust::ListEntry>> {
    let rows = account::list_entries(conn, account_id)?;
    serde_json::from_value(serde_json::to_value(rows).map_err(|_| denied())?).map_err(|_| denied())
}
fn root(entries: &[trust::ListEntry]) -> RelayResult<Vec<u8>> {
    entries
        .first()
        .and_then(|entry| entry.key.as_deref())
        .and_then(trust::point)
        .ok_or_else(denied)
}
pub(crate) fn load(conn: &Connection, account: &str) -> RelayResult<Option<pq::Authority>> {
    let text: Option<String> = conn
        .query_row(
            "SELECT authority FROM account_list_authority WHERE account_id = ?1",
            [account],
            |row| row.get(0),
        )
        .optional()
        .map_err(db)?;
    text.as_deref().map(parse).transpose()
}
fn initial_pin(
    origin: &str,
    account: &str,
    entries: &[trust::ListEntry],
    authority: &pq::Authority,
) -> RelayResult<pq::Pin> {
    let checkpoint = &authority.checkpoint;
    let prefix = usize::try_from(checkpoint.version).map_err(|_| denied())?;
    let prefix = entries.get(..prefix).ok_or_else(denied)?;
    let local = trust::verify_list(origin, account, &root(entries)?, prefix).ok_or_else(denied)?;
    let public = &checkpoint
        .devices
        .iter()
        .find(|binding| binding.identity == checkpoint.by)
        .ok_or_else(denied)?
        .public_key;
    pq::pin_checkpoint(origin, account, &local, checkpoint, &checkpoint.by, public)
        .ok_or_else(denied)
}
fn current(
    conn: &Connection,
    origin: &str,
    account: &str,
) -> RelayResult<(pq::Authority, Vec<trust::ListEntry>, pq::Verified)> {
    let authority = load(conn, account)?.ok_or_else(denied)?;
    let entries = entries(conn, account)?;
    let pin = initial_pin(origin, account, &entries, &authority)?;
    let verified = pq::verify(
        origin,
        account,
        &root(&entries)?,
        &entries,
        &authority,
        &pin,
    )
    .ok_or_else(denied)?;
    Ok((authority, entries, verified))
}
fn check_caller(conn: &Connection, caller: &AccountCaller) -> RelayResult<Vec<u8>> {
    let key: Option<Vec<u8>> = conn.query_row(
        "SELECT p.public_key FROM account_device d JOIN account_login_pq p ON p.device_id = d.id WHERE d.id = ?1 AND d.account_id = ?2 AND d.public_key = ?3 AND d.revoked_at IS NULL",
        params![caller.device, caller.account, caller.public_key], |row| row.get(0)).optional().map_err(db)?;
    key.ok_or_else(RelayError::unauthenticated)
}

/// Each page stays below the existing 2 MiB response limit even when every proof
/// carries an added key or a peer root. The client must match checkpoints, demand
/// contiguous versions, and verify the assembled chain before accepting any key.
fn page(authority: pq::Authority, after: u64) -> RelayResult<Value> {
    const PAGE: usize = 128;
    let first = authority.checkpoint.version;
    let head = first
        .checked_add(authority.entries.len() as u64)
        .ok_or_else(denied)?;
    let cursor = if after == 0 { first } else { after };
    if cursor < first || cursor > head {
        return Err(denied());
    }
    let start = usize::try_from(cursor - first).map_err(|_| denied())?;
    let end = (start + PAGE).min(authority.entries.len());
    let next_version = (end < authority.entries.len()).then_some(first + end as u64);
    Ok(
        serde_json::json!({"checkpoint":authority.checkpoint,"entries":authority.entries[start..end],"next_version":next_version}),
    )
}

pub(crate) fn get(hub: &Hub, account: &str, after: u64) -> RelayResult<Value> {
    hub.directory.store.with(|conn| {
        let authority =
            load(conn, account)?.ok_or_else(|| RelayError::not_found("list authority"))?;
        page(authority, after)
    })
}

pub(crate) fn get_reset(hub: &Hub, account: &str, after: u64) -> RelayResult<Value> {
    hub.directory.store.with(|conn| {
        let text: Option<String> = conn
            .query_row(
                "SELECT authority FROM account_list_authority_reset WHERE account_id = ?1",
                [account],
                |row| row.get(0),
            )
            .optional()
            .map_err(db)?;
        let authority: pq::Authority =
            parse(&text.ok_or_else(|| RelayError::not_found("reset list authority"))?)?;
        page(authority, after)
    })
}

/// The immutable owner checkpoint is bound to the exact already signed list and
/// every device's established login key. It is not a server-generated replacement root.
pub(crate) fn install_on(
    conn: &Connection,
    origin: &str,
    caller: &AccountCaller,
    checkpoint: &pq::Checkpoint,
) -> RelayResult<()> {
    let public = check_caller(conn, caller)?;
    let recovery: Vec<u8> = conn
        .query_row(
            "SELECT recovery_key FROM account WHERE id = ?1",
            [&caller.account],
            |row| row.get(0),
        )
        .map_err(db)?;
    if !crate::device::is_pq_recovery_key(&recovery) {
        return Err(denied());
    }
    if let Some(existing) = load(conn, &caller.account)? {
        return if existing.checkpoint == *checkpoint {
            Ok(())
        } else {
            Err(denied())
        };
    }
    if checkpoint.by != encode_b64(&caller.public_key) || checkpoint.epoch != 1 {
        return Err(denied());
    }
    let entries = entries(conn, &caller.account)?;
    let local = trust::verify_list(origin, &caller.account, &root(&entries)?, &entries)
        .ok_or_else(denied)?;
    pq::pin_checkpoint(
        origin,
        &caller.account,
        &local,
        checkpoint,
        &checkpoint.by,
        &encode_b64(&public),
    )
    .ok_or_else(denied)?;
    for binding in &checkpoint.devices {
        let identity = trust::point(&binding.identity).ok_or_else(denied)?;
        let held: Option<Vec<u8>> = conn.query_row(
            "SELECT p.public_key FROM account_device d JOIN account_login_pq p ON p.device_id = d.id WHERE d.account_id = ?1 AND d.public_key = ?2 AND d.revoked_at IS NULL",
            params![caller.account, identity], |row| row.get(0)).optional().map_err(db)?;
        if held.as_deref().map(encode_b64).as_deref() != Some(&binding.public_key) {
            return Err(denied());
        }
    }
    let authority = pq::Authority {
        checkpoint: checkpoint.clone(),
        entries: Vec::new(),
    };
    conn.execute(
        "INSERT INTO account_list_authority(account_id, authority) VALUES (?1, ?2)",
        params![caller.account, json(&authority)?],
    )
    .map_err(db)?;
    Ok(())
}

pub(crate) fn install(
    hub: &Hub,
    caller: &AccountCaller,
    checkpoint: &pq::Checkpoint,
) -> RelayResult<Value> {
    hub.directory
        .store
        .tx(|tx| install_on(tx, &hub.config.public_url, caller, checkpoint))?;
    get(hub, &caller.account, 0)
}

fn validate_stage(
    conn: &Connection,
    origin: &str,
    caller: &AccountCaller,
    staged: &Staged,
) -> RelayResult<pq::Authority> {
    let held = check_caller(conn, caller)?;
    let (mut authority, mut entries, verified) = current(conn, origin, &caller.account)?;
    if staged.entry.by != encode_b64(&caller.public_key)
        || verified
            .live
            .iter()
            .find(|binding| binding.identity == staged.entry.by)
            .map(|binding| &binding.public_key)
            != Some(&encode_b64(&held))
        || staged.entry.version != verified.list.version.checked_add(1).ok_or_else(denied)?
    {
        return Err(denied());
    }
    entries.push(staged.entry.clone());
    authority.entries.push(staged.proof.clone());
    pq::verify(
        origin,
        &caller.account,
        &root(&entries)?,
        &entries,
        &authority,
        &verified.pin,
    )
    .ok_or_else(denied)?;
    Ok(authority)
}

pub(crate) fn stage(hub: &Hub, caller: &AccountCaller, staged: &Staged) -> RelayResult<Value> {
    hub.directory.store.tx(|tx| {
        // Retry of an already committed operation also succeeds, only for the exact
        // legacy entry and PQ proof; it cannot change the operation or its actor.
        check_caller(tx, caller)?;
        if staged.entry.by != encode_b64(&caller.public_key) { return Err(denied()); }
        let (authority, entries, _) = current(tx, &hub.config.public_url, &caller.account)?;
        if staged.entry.version <= entries.len() as u64 {
            let index = usize::try_from(staged.entry.version).ok().and_then(|v| v.checked_sub(1)).ok_or_else(denied)?;
            let proof_index = staged.entry.version.checked_sub(authority.checkpoint.version + 1).and_then(|v| usize::try_from(v).ok()).ok_or_else(denied)?;
            return if entries.get(index) == Some(&staged.entry) && authority.entries.get(proof_index) == Some(&staged.proof) { Ok(()) } else { Err(denied()) };
        }
        validate_stage(tx, &hub.config.public_url, caller, staged)?;
        // A valid signer can replace an uncommitted proposal: an otherwise signed
        // operation may fail a plan/group rule, and must not lock this version forever.
        // The authorized mutation still consumes only its exact canonical message.
        tx.execute("INSERT INTO account_list_authority_pending(account_id,version,staged) VALUES (?1,?2,?3) ON CONFLICT(account_id,version) DO UPDATE SET staged = excluded.staged", params![caller.account, to_i(staged.entry.version), json(staged)?]).map_err(db)?;
        Ok(())
    })?;
    Ok(serde_json::json!({"version": staged.entry.version}))
}

fn pending(conn: &Connection, account: &str, version: u64) -> RelayResult<Staged> {
    let text: Option<String> = conn.query_row("SELECT staged FROM account_list_authority_pending WHERE account_id = ?1 AND version = ?2", params![account, to_i(version)], |row| row.get(0)).optional().map_err(db)?;
    parse(&text.ok_or_else(denied)?)
}

/// Called before the legacy INSERT, inside its authorized transaction. If a later
/// business rule fails, both the proof and its pending row roll back with that mutation.
pub(crate) fn consume(
    conn: &Connection,
    origin: &str,
    caller: &AccountCaller,
    version: u64,
    message: &[u8],
) -> RelayResult<()> {
    let staged = pending(conn, &caller.account, version)?;
    let previous = account::list_head(conn, &caller.account)?.1;
    if pq::legacy_message(origin, &caller.account, &previous, &staged.entry).as_deref()
        != Some(message)
    {
        return Err(denied());
    }
    let authority = validate_stage(conn, origin, caller, &staged)?;
    conn.execute(
        "UPDATE account_list_authority SET authority = ?2 WHERE account_id = ?1",
        params![caller.account, json(&authority)?],
    )
    .map_err(db)?;
    conn.execute(
        "DELETE FROM account_list_authority_pending WHERE account_id = ?1 AND version <= ?2",
        params![caller.account, to_i(version)],
    )
    .map_err(db)?;
    Ok(())
}

/// The `add` must name the exact PQ possession key retained from the pending join.
pub(crate) fn check_added_key(
    conn: &Connection,
    account: &str,
    version: u64,
    key: &[u8],
    public: &[u8],
) -> RelayResult<()> {
    let staged = pending(conn, account, version)?;
    if staged.entry.op != "add"
        || staged.entry.key.as_deref() != Some(&encode_b64(key))
        || staged.proof.public_key.as_deref() != Some(&encode_b64(public))
    {
        return Err(denied());
    }
    Ok(())
}

/// Only the independently authenticated recovery path may retire the old checkpoint.
/// Keep its proofs beside the legacy reset list so peers can verify their old epoch.
pub(crate) fn reset_for_recovery(conn: &Connection, account: &str) -> RelayResult<()> {
    conn.execute(
        "DELETE FROM account_list_authority_reset WHERE account_id = ?1",
        [account],
    )
    .map_err(db)?;
    conn.execute("INSERT INTO account_list_authority_reset(account_id,authority) SELECT account_id,authority FROM account_list_authority WHERE account_id = ?1", [account]).map_err(db)?;
    conn.execute(
        "DELETE FROM account_list_authority WHERE account_id = ?1",
        [account],
    )
    .map_err(db)?;
    conn.execute(
        "DELETE FROM account_list_authority_pending WHERE account_id = ?1",
        [account],
    )
    .map_err(db)?;
    conn.execute(
        "DELETE FROM account_list_mutation_receipt WHERE account_id = ?1",
        [account],
    )
    .map_err(db)?;
    Ok(())
}

pub(crate) fn join_key(origin: &str, request: &crate::api::AccountJoin) -> RelayResult<Vec<u8>> {
    let public_text = request.login_pq_public_key.as_deref().ok_or_else(denied)?;
    let public =
        decode_b64(public_text, device_key::LOGIN_PQ_PUBLIC_BYTES).map_err(|_| denied())?;
    let signature = decode_b64(
        request.login_pq_signature.as_deref().ok_or_else(denied)?,
        device_key::LOGIN_PQ_SIGNATURE_BYTES,
    )
    .map_err(|_| denied())?;
    let message = pq::join_message(
        origin,
        &request.account_id,
        &request.link_hash,
        &request.public_key,
        public_text,
        crate::device::canonical_name(&request.device_name).ok_or_else(denied)?,
    );
    if public.len() != device_key::LOGIN_PQ_PUBLIC_BYTES
        || encode_b64(&public) != public_text
        || !device_key::verify_login_pq(&public, &message, &signature)
    {
        return Err(denied());
    }
    Ok(public)
}

/// Exact committed retries return their original result, without repeating side effects.
pub(crate) fn receipt<T: Serialize>(
    conn: &Connection,
    caller: &AccountCaller,
    version: u64,
    kind: &str,
    request: &T,
) -> RelayResult<Option<Value>> {
    check_caller(conn, caller)?;
    let row: Option<(String,String,String,String)> = conn.query_row("SELECT actor,kind,request,result FROM account_list_mutation_receipt WHERE account_id = ?1 AND version = ?2", params![caller.account, to_i(version)], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?))).optional().map_err(db)?;
    match row {
        None => Ok(None),
        Some((actor, held_kind, held_request, result))
            if actor == caller.device && held_kind == kind && held_request == json(request)? =>
        {
            Ok(Some(parse(&result)?))
        }
        Some(_) => Err(denied()),
    }
}

pub(crate) fn remember<T: Serialize, R: Serialize>(
    conn: &Connection,
    caller: &AccountCaller,
    version: u64,
    kind: &str,
    request: &T,
    result: &R,
) -> RelayResult<()> {
    conn.execute("INSERT INTO account_list_mutation_receipt(account_id,version,actor,kind,request,result) VALUES (?1,?2,?3,?4,?5,?6)", params![caller.account,to_i(version),caller.device,kind,json(request)?,json(result)?]).map_err(db)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::DeviceKey;
    use aws_lc_rs::signature::{KeyPair, ML_DSA_65_SIGNING, PqdsaKeyPair};

    const ORIGIN: &str = "https://synthetic.invalid";
    const ACCOUNT: &str = "acc_abcdefghij";

    struct Fixture {
        conn: Connection,
        key: DeviceKey,
        pq: PqdsaKeyPair,
        caller: AccountCaller,
        checkpoint: pq::Checkpoint,
    }

    fn pq_sign(key: &PqdsaKeyPair, message: &[u8]) -> String {
        let mut signature = vec![0; device_key::LOGIN_PQ_SIGNATURE_BYTES];
        let used = key.sign(message, &mut signature).unwrap();
        encode_b64(&signature[..used])
    }

    impl Fixture {
        fn new() -> Self {
            let conn = Connection::open_in_memory().unwrap();
            // Deliberately minimal synthetic schema, no production account or key data.
            conn.execute_batch("PRAGMA foreign_keys=ON;
                CREATE TABLE account(id TEXT PRIMARY KEY,recovery_key BLOB);
                CREATE TABLE account_device(id TEXT PRIMARY KEY,account_id TEXT,public_key BLOB,revoked_at INTEGER);
                CREATE TABLE account_login_pq(device_id TEXT PRIMARY KEY,public_key BLOB);
                CREATE TABLE account_join(id INTEGER PRIMARY KEY);
                CREATE TABLE account_list(account_id TEXT,version INTEGER,op TEXT,key BLOB,link_hash TEXT,name TEXT,by_key BLOB,signature BLOB,hash TEXT,created_at INTEGER,peer_account TEXT,peer_root BLOB,team_id TEXT,PRIMARY KEY(account_id,version));").unwrap();
            conn.execute_batch(SCHEMA).unwrap();
            let key = DeviceKey::generate().unwrap();
            let pq = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &[17; 32]).unwrap();
            let caller = AccountCaller {
                account: ACCOUNT.to_owned(),
                device: "dev_abcdefghij".to_owned(),
                public_key: key.public_key().to_vec(),
            };
            let recovery = crate::device::RecoveryKey::from_code(&[19; 32]).unwrap();
            conn.execute(
                "INSERT INTO account(id,recovery_key) VALUES (?1,?2)",
                params![ACCOUNT, recovery.public_key()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO account_device(id,account_id,public_key) VALUES (?1,?2,?3)",
                params![caller.device, ACCOUNT, caller.public_key],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO account_login_pq(device_id,public_key) VALUES (?1,?2)",
                params![caller.device, pq.public_key().as_ref()],
            )
            .unwrap();
            let message = device_key::list_message(
                ORIGIN,
                ACCOUNT,
                1,
                "-",
                "root",
                &key.public_key_b64(),
                "-",
                "synthetic",
                &key.public_key_b64(),
            );
            conn.execute("INSERT INTO account_list(account_id,version,op,key,name,by_key,signature,hash,created_at) VALUES (?1,1,'root',?2,'synthetic',?2,?3,?4,1)", params![ACCOUNT,caller.public_key,key.sign(&message).unwrap(),device_key::list_hash(&message)]).unwrap();
            let mut checkpoint = pq::Checkpoint {
                epoch: 1,
                version: 1,
                head: device_key::list_hash(&message),
                by: key.public_key_b64(),
                devices: vec![pq::DeviceBinding {
                    identity: key.public_key_b64(),
                    public_key: encode_b64(pq.public_key().as_ref()),
                }],
                peers: vec![],
                signature: String::new(),
            };
            checkpoint.signature =
                pq_sign(&pq, &pq::checkpoint_message(ORIGIN, ACCOUNT, &checkpoint));
            Self {
                conn,
                key,
                pq,
                caller,
                checkpoint,
            }
        }
        fn install(&self) {
            install_on(&self.conn, ORIGIN, &self.caller, &self.checkpoint).unwrap();
        }
        fn removal(&self) -> (Staged, Vec<u8>) {
            let (_, _, verified) = current(&self.conn, ORIGIN, ACCOUNT).unwrap();
            let mut entry = trust::ListEntry {
                version: 2,
                op: "remove".to_owned(),
                key: Some(self.key.public_key_b64()),
                link_hash: None,
                name: None,
                by: self.key.public_key_b64(),
                signature: None,
                account_id: None,
                root: None,
                team_id: None,
            };
            let legacy = pq::legacy_message(ORIGIN, ACCOUNT, verified.list.head(), &entry).unwrap();
            entry.signature = Some(encode_b64(&self.key.sign(&legacy).unwrap()));
            let mut proof = pq::EntryProof {
                epoch: 1,
                version: 2,
                public_key: None,
                peer: None,
                signature: String::new(),
            };
            proof.signature = pq_sign(
                &self.pq,
                &pq::entry_message(ORIGIN, ACCOUNT, &verified.pin.head, &legacy, &proof),
            );
            (Staged { entry, proof }, legacy)
        }
    }

    #[test]
    fn checkpoint_is_exact_prefix_bound_to_real_login_key_and_immutable() {
        let fixture = Fixture::new();
        let mut wrong = fixture.checkpoint.clone();
        wrong.head = "wrong-prefix".to_owned();
        wrong.signature = pq_sign(
            &fixture.pq,
            &pq::checkpoint_message(ORIGIN, ACCOUNT, &wrong),
        );
        assert!(install_on(&fixture.conn, ORIGIN, &fixture.caller, &wrong).is_err());
        let other = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &[18; 32]).unwrap();
        wrong = fixture.checkpoint.clone();
        wrong.devices[0].public_key = encode_b64(other.public_key().as_ref());
        wrong.signature = pq_sign(&other, &pq::checkpoint_message(ORIGIN, ACCOUNT, &wrong));
        assert!(install_on(&fixture.conn, ORIGIN, &fixture.caller, &wrong).is_err());
        assert!(load(&fixture.conn, ACCOUNT).unwrap().is_none());
        fixture.install();
        fixture.install(); // exact bootstrap retry
        assert!(install_on(&fixture.conn, ORIGIN, &fixture.caller, &wrong).is_err());
    }

    #[test]
    fn proof_cannot_downgrade_change_actor_key_epoch_or_exact_operation() {
        let fixture = Fixture::new();
        fixture.install();
        let (staged, legacy) = fixture.removal();
        assert!(validate_stage(&fixture.conn, ORIGIN, &fixture.caller, &staged).is_ok());
        assert!(consume(&fixture.conn, ORIGIN, &fixture.caller, 2, &legacy).is_err());
        let mut bad = staged.clone();
        bad.proof.signature.clear();
        assert!(validate_stage(&fixture.conn, ORIGIN, &fixture.caller, &bad).is_err());
        bad = staged.clone();
        bad.proof.epoch = 2;
        assert!(validate_stage(&fixture.conn, ORIGIN, &fixture.caller, &bad).is_err());
        bad = staged.clone();
        bad.proof.public_key = Some(fixture.checkpoint.devices[0].public_key.clone());
        assert!(validate_stage(&fixture.conn, ORIGIN, &fixture.caller, &bad).is_err());
        let mut caller = fixture.caller.clone();
        caller.device = "dev_wrongactor".to_owned();
        assert!(validate_stage(&fixture.conn, ORIGIN, &caller, &staged).is_err());
        fixture
            .conn
            .execute(
                "INSERT INTO account_list_authority_pending VALUES (?1,2,?2)",
                params![ACCOUNT, json(&staged).unwrap()],
            )
            .unwrap();
        let mut changed = legacy.clone();
        changed.push(0);
        assert!(consume(&fixture.conn, ORIGIN, &fixture.caller, 2, &changed).is_err());
        assert_eq!(
            load(&fixture.conn, ACCOUNT).unwrap().unwrap().entries.len(),
            0
        );
    }

    #[test]
    fn proof_consumption_rolls_back_with_failed_mutation_then_commits_together() {
        let mut fixture = Fixture::new();
        fixture.install();
        let (staged, legacy) = fixture.removal();
        fixture
            .conn
            .execute(
                "INSERT INTO account_list_authority_pending VALUES (?1,2,?2)",
                params![ACCOUNT, json(&staged).unwrap()],
            )
            .unwrap();
        {
            let tx = fixture.conn.transaction().unwrap();
            consume(&tx, ORIGIN, &fixture.caller, 2, &legacy).unwrap();
            remember(
                &tx,
                &fixture.caller,
                2,
                "synthetic/remove",
                &staged,
                &serde_json::json!({"version":2}),
            )
            .unwrap();
            // A later business rule fails: dropping the transaction restores both.
        }
        assert_eq!(
            load(&fixture.conn, ACCOUNT).unwrap().unwrap().entries.len(),
            0
        );
        assert_eq!(pending(&fixture.conn, ACCOUNT, 2).unwrap(), staged);
        assert!(
            receipt(
                &fixture.conn,
                &fixture.caller,
                2,
                "synthetic/remove",
                &staged
            )
            .unwrap()
            .is_none()
        );
        {
            let tx = fixture.conn.transaction().unwrap();
            consume(&tx, ORIGIN, &fixture.caller, 2, &legacy).unwrap();
            tx.execute("INSERT INTO account_list(account_id,version,op,key,by_key,signature,hash,created_at) VALUES (?1,2,'remove',?2,?2,?3,?4,2)", params![ACCOUNT,fixture.caller.public_key,fixture.key.sign(&legacy).unwrap(),device_key::list_hash(&legacy)]).unwrap();
            remember(
                &tx,
                &fixture.caller,
                2,
                "synthetic/remove",
                &staged,
                &serde_json::json!({"version":2}),
            )
            .unwrap();
            tx.commit().unwrap();
        }
        assert_eq!(
            receipt(
                &fixture.conn,
                &fixture.caller,
                2,
                "synthetic/remove",
                &staged
            )
            .unwrap(),
            Some(serde_json::json!({"version":2}))
        );
        let mut changed_request = staged.clone();
        changed_request.entry.op = "add".to_owned();
        assert!(
            receipt(
                &fixture.conn,
                &fixture.caller,
                2,
                "synthetic/remove",
                &changed_request
            )
            .is_err()
        );
        assert!(pending(&fixture.conn, ACCOUNT, 2).is_err());
        let (_, _, verified) = current(&fixture.conn, ORIGIN, ACCOUNT).unwrap();
        assert_eq!(verified.list.version, 2);
        assert!(verified.live.is_empty());
    }

    #[test]
    fn largest_checkpoint_fits_its_scoped_body_budget() {
        let public = "a".repeat(2603);
        let identity = "a".repeat(87);
        let checkpoint = pq::Checkpoint {
            epoch: 1,
            version: 1024,
            head: "a".repeat(43),
            by: identity.clone(),
            devices: (0..10)
                .map(|_| pq::DeviceBinding {
                    identity: identity.clone(),
                    public_key: public.clone(),
                })
                .collect(),
            peers: (0..64)
                .map(|_| pq::PeerRoot {
                    account_id: "acc_abcdefghij".to_owned(),
                    identity: identity.clone(),
                    public_key: public.clone(),
                    epoch: u64::MAX,
                })
                .collect(),
            signature: "a".repeat(4412),
        };
        let size = json(&checkpoint).unwrap().len();
        assert!(size > crate::api::MAX_JSON_BODY);
        assert!(size < MAX_CHECKPOINT_BODY);
    }
    #[test]
    fn pagination_keeps_maximum_history_within_existing_response_budget() {
        let fixture = Fixture::new();
        let proof = pq::EntryProof {
            epoch: 1,
            version: 0,
            public_key: Some("a".repeat(2603)),
            peer: Some(pq::PeerRoot {
                account_id: "acc_abcdefghij".to_owned(),
                identity: "a".repeat(87),
                public_key: "a".repeat(2603),
                epoch: u64::MAX,
            }),
            signature: "a".repeat(4412),
        };
        // Both optional fields is an intentionally larger upper bound than a valid op.
        let mut checkpoint = fixture.checkpoint.clone();
        checkpoint.devices = vec![checkpoint.devices[0].clone(); 10];
        checkpoint.peers = vec![proof.peer.clone().unwrap(); 64];
        let authority = pq::Authority {
            checkpoint,
            entries: (2..=1024)
                .map(|version| pq::EntryProof {
                    version,
                    ..proof.clone()
                })
                .collect(),
        };
        let mut after = 0;
        let mut collected = Vec::new();
        loop {
            let response = page(authority.clone(), after).unwrap();
            assert!(json(&response).unwrap().len() < 2 * 1024 * 1024);
            let entries: Vec<pq::EntryProof> =
                serde_json::from_value(response["entries"].clone()).unwrap();
            assert!(entries.len() <= 128);
            collected.extend(entries);
            let Some(next) = response["next_version"].as_u64() else {
                break;
            };
            assert!(next > after);
            after = next;
        }
        assert_eq!(collected, authority.entries);
        assert!(page(authority, 1025).is_err());
    }
    #[test]
    fn authority_page_routes_keep_strict_cursors_and_auth_boundaries() {
        use crate::server::account::{AccountEndpoint, route};
        use crate::server::auth::Need;
        assert!(matches!(
            route("GET", "/v1/account/list-authority?after=129").unwrap(),
            (Need::Account, AccountEndpoint::ListAuthority(129))
        ));
        assert!(matches!(
            route(
                "GET",
                "/v1/account/list-authority/acc_abcdefghij/reset?after=129"
            )
            .unwrap(),
            (Need::Edge, AccountEndpoint::ListAuthorityReset(_, 129))
        ));
        for path in [
            "/v1/account/list-authority?after=",
            "/v1/account/list-authority?after=1&after=2",
            "/v1/account/list-authority?after=-1",
            "/v1/account/list-authority?other=1",
        ] {
            assert!(route("GET", path).is_err());
        }
        assert!(route("POST", "/v1/account/list-authority/acc_abcdefghij").is_err());
    }
}
