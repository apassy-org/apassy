//! The Apple Watch switch of an iPhone (connect-requests-v1 sections 8.1 to 8.4).
//!
//! - A **grant** ([`write_grant`], [`check_grant`]) is the owner's fresh Face ID on the iPhone for
//!   the ask of exactly one watch. The answer key of the iPhone signs it under a tag of its own.
//!   On the Mac that holds the requests it replaces the owner's click for that ask, and nothing
//!   else. Without a valid grant the ask waits for the click as before.
//! - A **revoke** ([`revoke_watch`]) ends exactly the keys of one watch, for good
//!   (`Vault::revoke_watch_keys`). It wins over a grant and over an allowance in every order.
//! - A **removal** ([`publish_removals`]) is the signed word of one Mac that a revoked key is in no
//!   team of its node any more. [`watch_removal`] needs it from every Mac that serves requests.
//! - The **switch** ([`WatchSwitch`]) is what one iPhone turned on: the keys of its attempt. It is
//!   in the vault, so a restart changes nothing.
//!
//! Both sides build the text of a grant from their own vault ([`Parties`]), and compare the whole
//! text. The Mac takes only the iPhone, the attempt, and the time from the record.

use super::*;

/// The grant for an ask: this prefix and the id of the ask.
pub const GRANT_PREFIX: &str = "requests-grant-v1:";
/// The removal of a revoked key by one Mac: this prefix and [`removal_id`].
pub const REMOVED_PREFIX: &str = "requests-removed-v1:";
/// The switch of an iPhone: this prefix and the UUID of its row.
pub const SWITCH_PREFIX: &str = "requests-switch-v1:";
/// What the answer key of the iPhone signs, before the text. No answer and no action has it.
const GRANT_TAG: &str = "apassy-connect watch-grant v1";
/// A grant counts this long after the Face ID. It travels with two syncs: the iPhone sends its
/// vault at once, and the Mac reads it with its next round, after at most a few minutes for a file
/// in iCloud Drive. A Mac that sleeps longer shows the ordinary ask.
pub const GRANT_SECONDS: u64 = 10 * 60;
/// The clock of the iPhone may be ahead by this much.
const GRANT_AHEAD: u64 = 60;
/// A watch that never confirmed its keys gets this long before another identity ends them: its
/// report from before the offer can arrive late.
const FIRST_REPORT_SECONDS: u64 = 2 * 60;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantBody {
    v: u8,
    vault_id: String,
    account_id: String,
    origin: String,
    team_id: String,
    /// The Mac that holds the requests: the UUID of its row and its relay key.
    mac: String,
    mac_key: String,
    /// The iPhone: the UUID of its row and its number in the team.
    iphone: String,
    iphone_number: u64,
    ask: String,
    sign_key: String,
    answer_key: String,
    name: String,
    /// The SHA-256 of the whole signed offer.
    offer: String,
    attempt: String,
    at: u64,
    expires_at: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantRecord {
    v: u8,
    body: String,
    signature: String,
}

/// What the owner confirms with Face ID: the core gives it, and Swift signs `message` as it is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantText {
    pub body: String,
    /// The exact bytes for the answer key.
    pub message: Vec<u8>,
    pub expires_at: u64,
    /// For the screen: the watch and the Mac.
    pub watch_name: String,
    pub mac_name: String,
}

/// A grant that holds now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WatchGrant {
    pub iphone: TrustedDevice,
    pub team_id: String,
    pub attempt: String,
    /// The SHA-256 of the signed text.
    pub digest: String,
}

/// The two devices of a grant, as this vault has them now.
struct Parties {
    team_id: String,
    mac: TrustedDevice,
    iphone: TrustedDevice,
    number: u64,
}

impl Parties {
    /// `mac_key`: the relay key of the Mac that holds the requests; `iphone`: the UUID of the
    /// iPhone. `None` when one of them may not take part now.
    fn of(vault: &Vault, team_id: &str, mac_key: &[u8], iphone: &str) -> VaultResult<Option<Self>> {
        if vault.questions_team()?.as_deref() != Some(team_id) {
            return Ok(None);
        }
        let mut macs = vault.trusted_devices()?.into_iter().filter(|device| {
            device.kind == TrustedDeviceKind::Mac
                && device.sign_key == mac_key
                && device.relay_devices.contains_key(team_id)
        });
        let (Some(mac), None) = (macs.next(), macs.next()) else {
            return Ok(None);
        };
        // Live, and its requests are on.
        let Some(iphone) = vault.answering_device(iphone)? else {
            return Ok(None);
        };
        let own_answer_key = iphone
            .answer_key
            .as_ref()
            .is_some_and(|key| *key != iphone.sign_key);
        let Some(number) = iphone.relay_devices.get(team_id).copied() else {
            return Ok(None);
        };
        Ok(
            (iphone.kind == TrustedDeviceKind::Iphone && own_answer_key).then(|| Self {
                team_id: team_id.to_owned(),
                mac,
                iphone,
                number,
            }),
        )
    }

    /// The text of the grant for `offer`, from this vault only.
    fn body(
        &self,
        vault: &Vault,
        account: &Account,
        (offer, offer_sha256): (&Offer, &str),
        attempt: &str,
        at: u64,
    ) -> VaultResult<String> {
        serde_json::to_string(&GrantBody {
            v: 1,
            vault_id: vault.sync_identity()?.vault_id,
            account_id: account.account_id.clone(),
            origin: account.origin.clone(),
            team_id: self.team_id.clone(),
            mac: self.mac.uuid.clone(),
            mac_key: encode_b64u(&self.mac.sign_key),
            iphone: self.iphone.uuid.clone(),
            iphone_number: self.number,
            ask: ask_id(&offer.sign_key),
            sign_key: encode_b64u(&offer.sign_key),
            answer_key: encode_b64u(offer.answer_key.as_deref().ok_or_else(invalid)?),
            name: offer.name.clone(),
            offer: offer_sha256.to_owned(),
            attempt: attempt.to_owned(),
            at,
            expires_at: at.saturating_add(GRANT_SECONDS),
        })
        .map_err(|_| invalid())
    }

    fn signed(&self, body: &str, signature: &[u8]) -> bool {
        self.iphone
            .answer_key
            .as_deref()
            .is_some_and(|key| verify_signature(key, &grant_message(body), signature))
    }
}

fn grant_message(body: &str) -> Vec<u8> {
    tagged(GRANT_TAG, "watch", body)
}

fn grant_name(ask: &str) -> String {
    format!("{GRANT_PREFIX}{ask}")
}

fn valid_attempt(attempt: &str) -> bool {
    attempt.len() == 32
        && attempt
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn new_attempt() -> VaultResult<String> {
    use std::fmt::Write as _;
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| VaultError::new(VaultErrorKind::Storage))?;
    let mut out = String::new();
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    Ok(out)
}

/// The end of the grant of `ask`, when there is one: it goes with the end of the ask.
pub(super) fn closed_grant(vault: &Vault, ask: &str) -> VaultResult<Option<(String, Vec<u8>)>> {
    let name = grant_name(ask);
    Ok(vault
        .read_vault_secret(&name)?
        .map(|_| (name, CLOSED.to_vec())))
}

/// The iPhone side: this iPhone and the Mac that holds the requests, by the route of the vault.
/// `NotFound`: the requests of this iPhone do not come from a Mac of the account.
fn own_parties(vault: &Vault, account: &Account, now: u64) -> VaultResult<Parties> {
    let missing = || VaultError::new(VaultErrorKind::NotFound);
    let route = read_route(vault, account, now)?.ok_or_else(missing)?;
    let own = own_iphone(vault)?.ok_or_else(missing)?;
    Parties::of(vault, &route.team_id, &route.mac_key, &own.uuid)?.ok_or_else(missing)
}

/// The live row of this iPhone.
fn own_iphone(vault: &Vault) -> VaultResult<Option<TrustedDevice>> {
    let Some(member) = primary_membership(vault)? else {
        return Ok(None);
    };
    Ok(vault.trusted_devices()?.into_iter().find(|device| {
        device.kind == TrustedDeviceKind::Iphone && device.sign_key == member.public_key
    }))
}

/// The offer of a watch with keys that this vault never saw: every attempt has new ones.
/// `AlreadyExists`: they were asked for, allowed, removed, or revoked before.
fn new_watch(vault: &Vault, offer: &SignedOffer, now: u64) -> VaultResult<Offer> {
    let opened = offer
        .open(now)
        .filter(|offer| offer.kind == TrustedDeviceKind::Watch)
        .ok_or_else(invalid)?;
    let answer_key = opened.answer_key.as_deref().ok_or_else(invalid)?;
    let known = vault
        .read_vault_secret(&format!("{ASK_PREFIX}{}", ask_id(&opened.sign_key)))?
        .is_some()
        || vault.trusted_key_removed(&opened.sign_key)?
        || vault.trusted_key_removed(answer_key)?
        || vault.trusted_devices()?.iter().any(|device| {
            [Some(&device.sign_key), device.answer_key.as_ref()]
                .into_iter()
                .flatten()
                .any(|key| *key == opened.sign_key || key == answer_key)
        });
    if known {
        return Err(VaultError::new(VaultErrorKind::AlreadyExists));
    }
    Ok(opened)
}

/// The text that the owner confirms with Face ID on this iPhone for the watch of `offer`. Nothing
/// is written. `NotFound`: see [`own_parties`]. `AlreadyExists`: see [`new_watch`].
pub fn prepare_grant(
    vault: &Vault,
    account: &Account,
    offer: &SignedOffer,
    now: u64,
) -> VaultResult<GrantText> {
    let opened = new_watch(vault, offer, now)?;
    let parties = own_parties(vault, account, now)?;
    let hash = offer.sha256()?;
    let body = parties.body(vault, account, (&opened, &hash), &new_attempt()?, now)?;
    Ok(GrantText {
        message: grant_message(&body),
        body,
        expires_at: now.saturating_add(GRANT_SECONDS),
        watch_name: opened.name,
        mac_name: parties.mac.name,
    })
}

/// Write the ask of the watch of `offer`, its grant, and the switch of this iPhone, in one
/// transaction. `body` is the text of [`prepare_grant`] and `signature` the one of the answer key
/// over its message; both are checked against the live rows of now first. `InvalidInput`: another
/// text or signature. `Expired`: the grant ended. `AlreadyExists`: the keys are not new, or an
/// earlier watch of this iPhone is still allowed or not removed yet.
pub fn write_grant(
    vault: &mut Vault,
    account: &Account,
    signer: &AccountSigner,
    offer: &SignedOffer,
    (body, signature): (&str, &[u8]),
    now: u64,
) -> VaultResult<()> {
    let opened = new_watch(vault, offer, now)?;
    let parties = own_parties(vault, account, now)?;
    let given: GrantBody = serde_json::from_str(body).map_err(|_| invalid())?;
    if !valid_attempt(&given.attempt) {
        return Err(invalid());
    }
    let hash = offer.sha256()?;
    let expected = parties.body(vault, account, (&opened, &hash), &given.attempt, given.at)?;
    if expected != body || !parties.signed(body, signature) {
        return Err(invalid());
    }
    if given.at > now || now >= given.expires_at {
        return Err(VaultError::new(VaultErrorKind::Expired));
    }
    let mut records = Vec::new();
    if let Some(before) = read_switch(vault, &parties.iphone.uuid)? {
        let (sign_key, answer_key) = before.keys().ok_or_else(invalid)?;
        let live = vault
            .trusted_devices()?
            .iter()
            .any(|device| device.sign_key == sign_key);
        if live || !before.on && !before.done {
            return Err(VaultError::new(VaultErrorKind::AlreadyExists));
        }
        // An attempt that a Mac refused, or that nobody answered: its keys never count again.
        records.extend(revoke_records(vault, &sign_key)?);
        vault.revoke_watch_keys(&sign_key, Some(&answer_key), &records)?;
        records.clear();
    }
    let ask = ask_id(&opened.sign_key);
    let switch = WatchSwitch {
        v: 1,
        on: true,
        done: false,
        seen: false,
        sign_key: given.sign_key,
        answer_key: given.answer_key,
        name: opened.name.clone(),
        attempt: given.attempt,
        at: given.at,
    };
    let grant = GrantRecord {
        v: 1,
        body: body.to_owned(),
        signature: encode_b64u(signature),
    };
    records.push((
        format!("{ASK_PREFIX}{ask}"),
        ask_record(vault, account, signer, offer, given.at)?,
    ));
    records.push((
        grant_name(&ask),
        serde_json::to_vec(&grant).map_err(|_| invalid())?,
    ));
    records.push(switch.record(&parties.iphone.uuid)?);
    vault.write_requests_records(&records)
}

/// The Mac side: the grant for `ask` when it holds now, else `None`, and the ask waits for the
/// owner's click. This Mac must be the one that the grant names. Call it again under the lock of
/// the write that it allows.
///
/// A grant counts once: only for keys without a row. After an allowance the row is there, after a
/// removal the keys never come back, and a refused or cancelled ask takes its grant along.
pub fn check_grant(
    vault: &Vault,
    account: &Account,
    ask: &Ask,
    now: u64,
) -> VaultResult<Option<WatchGrant>> {
    let offer = &ask.offer;
    if offer.kind != TrustedDeviceKind::Watch {
        return Ok(None);
    }
    let Some(value) = vault.read_vault_secret(&grant_name(&ask.id))? else {
        return Ok(None);
    };
    let Ok(record) = serde_json::from_slice::<GrantRecord>(&value) else {
        return Ok(None);
    };
    let (Ok(given), Some(signature)) = (
        serde_json::from_str::<GrantBody>(&record.body),
        decode_b64u(&record.signature),
    ) else {
        return Ok(None);
    };
    let Some(member) = primary_membership(vault)? else {
        return Ok(None);
    };
    let Some(parties) = Parties::of(vault, &member.team_id, &member.public_key, &given.iphone)?
    else {
        return Ok(None);
    };
    let expected = parties.body(
        vault,
        account,
        (offer, &ask.offer_sha256),
        &given.attempt,
        given.at,
    )?;
    let phone = &parties.iphone;
    let holds = record.v == 1
        && expected == record.body
        && valid_attempt(&given.attempt)
        && given.at == ask.at
        && given.at <= now.saturating_add(GRANT_AHEAD)
        && now < given.expires_at
        && read_link(vault, account, &phone.uuid, &phone.sign_key)?.as_deref()
            == Some(ask.account_key.as_slice())
        && matches!(existing_device(vault, offer), Ok(None))
        && !vault.trusted_key_removed(&offer.sign_key)?
        && match &offer.answer_key {
            Some(key) => !vault.trusted_key_removed(key)?,
            None => false,
        }
        && parties.signed(&record.body, &signature);
    Ok(holds.then(|| WatchGrant {
        digest: sha256_hex(&grant_message(&record.body)),
        attempt: given.attempt,
        team_id: parties.team_id.clone(),
        iphone: parties.iphone,
    }))
}

// ---- The end of a watch. ----

/// The end of the ask and of the grant of `sign_key`, when they are there.
fn revoke_records(vault: &Vault, sign_key: &[u8]) -> VaultResult<Vec<(String, Vec<u8>)>> {
    let id = ask_id(sign_key);
    let ask = format!("{ASK_PREFIX}{id}");
    let mut out = Vec::new();
    if vault.read_vault_secret(&ask)?.is_some() {
        out.push((ask, CLOSED.to_vec()));
    }
    out.extend(closed_grant(vault, &id)?);
    Ok(out)
}

/// Turn the watch with the relay key `sign_key` off for good, and keep that this iPhone waits for
/// the Macs. The watch is the one of the switch of this iPhone, or a live watch that a code or a
/// click on a Mac added. `NotFound`: neither, or this iPhone has no live row.
pub fn revoke_watch(vault: &mut Vault, sign_key: &[u8], now: u64) -> VaultResult<()> {
    let missing = || VaultError::new(VaultErrorKind::NotFound);
    let own = own_iphone(vault)?.ok_or_else(missing)?;
    let kept = read_switch(vault, &own.uuid)?
        .filter(|kept| kept.keys().is_some_and(|(key, _)| key == sign_key));
    let row = vault
        .trusted_devices()?
        .into_iter()
        .find(|device| device.kind == TrustedDeviceKind::Watch && device.sign_key == sign_key);
    let switch = match (kept, row) {
        (Some(kept), _) => WatchSwitch {
            on: false,
            done: false,
            ..kept
        },
        (None, Some(row)) => WatchSwitch {
            v: 1,
            on: false,
            done: false,
            seen: true,
            sign_key: encode_b64u(&row.sign_key),
            answer_key: row
                .answer_key
                .as_deref()
                .map(encode_b64u)
                .unwrap_or_default(),
            name: row.name,
            attempt: String::new(),
            at: now,
        },
        (None, None) => return Err(missing()),
    };
    let answer_key = point(&switch.answer_key);
    let mut records = revoke_records(vault, sign_key)?;
    records.push(switch.record(&own.uuid)?);
    vault.revoke_watch_keys(sign_key, answer_key.as_deref(), &records)
}

/// The body of a [`REMOVED_PREFIX`] record.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RemovedBody {
    v: u8,
    vault_id: String,
    account_id: String,
    origin: String,
    mac: String,
    mac_key: String,
    /// The team on the node of this Mac that the key is not in any more.
    team_id: String,
    /// The hex SHA-256 of the revoked relay key.
    revoked: String,
    at: u64,
}

fn removal_id(mac_key: &[u8], revoked: &str) -> String {
    let mut text = mac_key.to_vec();
    text.extend_from_slice(revoked.as_bytes());
    sha256_hex(&text)
}

/// Whether the Mac with the relay key `mac_key` said that the key `revoked` is not in its team
/// `team_id` any more: signed by a verified account key and by its relay key, as a queue is.
fn removal_holds(
    vault: &Vault,
    account: &Account,
    (mac_key, team_id): (&[u8], &str),
    revoked: &str,
) -> VaultResult<bool> {
    let name = format!("{REMOVED_PREFIX}{}", removal_id(mac_key, revoked));
    let Some(value) = vault.read_vault_secret(&name)? else {
        return Ok(false);
    };
    let Some(body) = read_removal(&value, account) else {
        return Ok(false);
    };
    Ok(body.v == 1
        && body.vault_id == vault.sync_identity()?.vault_id
        && body.account_id == account.account_id
        && body.origin == account.origin
        && point(&body.mac_key).as_deref() == Some(mac_key)
        && body.team_id == team_id
        && body.revoked == revoked)
}

fn read_removal(value: &[u8], account: &Account) -> Option<RemovedBody> {
    let signed: MacSigned = serde_json::from_slice(value).ok()?;
    let account_key = point(&signed.account_key).filter(|key| account.known.contains(key))?;
    let body: RemovedBody = serde_json::from_str(&signed.body).ok()?;
    let mac_key = point(&body.mac_key)?;
    (signed.v == 1
        && verify_signature(
            &account_key,
            &tagged(REQUESTS_TAG, "removed", &signed.body),
            &decode_b64u(&signed.signature)?,
        )
        && verify_signature(
            &mac_key,
            &tagged(KEY_TAG, "removed", &signed.body),
            &decode_b64u(&signed.key_signature)?,
        ))
    .then_some(body)
}

/// The revoked relay keys (hex SHA-256) that this Mac did not confirm yet for the team of `member`
/// on its node. A key whose row is still live is not one of them: the row goes first.
pub fn removals_due(
    vault: &Vault,
    account: &Account,
    member: &RelayMembership,
) -> VaultResult<Vec<String>> {
    let live: BTreeSet<String> = vault
        .trusted_devices()?
        .iter()
        .map(|device| sha256_hex(&device.sign_key))
        .collect();
    let mut out = Vec::new();
    for id in vault.revoked_relay_keys()? {
        let team = (member.public_key.as_slice(), member.team_id.as_str());
        if !live.contains(&id) && !removal_holds(vault, account, team, &id)? {
            out.push(id);
        }
    }
    Ok(out)
}

/// Say that the keys `gone` are in no list of the team of `member` on this Mac's node. The caller
/// read that list after it removed them.
pub fn publish_removals(
    vault: &mut Vault,
    account: &Account,
    signer: &AccountSigner,
    member: &RelayMembership,
    gone: &[String],
    now: u64,
) -> VaultResult<()> {
    let mac = vault
        .live_mac_uuid(&member.public_key)?
        .ok_or_else(invalid)?;
    let key = DeviceKey::from_pkcs8(member.key_pkcs8.clone()).map_err(|_| invalid())?;
    let due = removals_due(vault, account, member)?;
    let mut records = Vec::new();
    for revoked in gone.iter().filter(|id| due.contains(id)) {
        let body = serde_json::to_string(&RemovedBody {
            v: 1,
            vault_id: vault.sync_identity()?.vault_id,
            account_id: account.account_id.clone(),
            origin: account.origin.clone(),
            mac: mac.clone(),
            mac_key: encode_b64u(&member.public_key),
            team_id: member.team_id.clone(),
            revoked: revoked.clone(),
            at: now,
        })
        .map_err(|_| invalid())?;
        let signature = signer
            .sign(&tagged(REQUESTS_TAG, "removed", &body))
            .map_err(|_| invalid())?;
        let key_signature = key
            .sign(&tagged(KEY_TAG, "removed", &body))
            .map_err(|_| invalid())?;
        let value = serde_json::to_vec(&MacSigned {
            v: 1,
            body,
            account_key: signer.public_key_b64u(),
            signature: encode_b64u(&signature),
            key_signature: encode_b64u(&key_signature),
        })
        .map_err(|_| invalid())?;
        let id = removal_id(&member.public_key, revoked);
        records.push((format!("{REMOVED_PREFIX}{id}"), value));
    }
    if records.is_empty() {
        return Ok(());
    }
    vault.write_requests_records(&records)
}

/// The relay key of the watch that this iPhone turned off and that a Mac did not confirm yet.
pub fn pending_removal(vault: &Vault) -> VaultResult<Option<Vec<u8>>> {
    let Some(own) = own_iphone(vault)? else {
        return Ok(None);
    };
    Ok(read_switch(vault, &own.uuid)?
        .filter(|kept| !kept.on && !kept.done)
        .and_then(|kept| point(&kept.sign_key)))
}

/// Whether every Mac that serves requests confirmed that a watch is gone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Removal {
    pub done: bool,
    /// The names of the Macs that did not confirm it yet.
    pub waits_for: Vec<String>,
}

/// How far the removal of the watch key `sign_key` is. It is done only when its revoke is here, no
/// row of it is live, the Mac that holds the requests confirmed it, and each other Mac with a queue
/// of its own confirmed it and names it in its queue no more. Anything that cannot be read is a no.
///
/// The word of a Mac says that its relay has no number of the key: it read the list of its node. The
/// numbers in the removed row do not count here, because a merge with an older live row brings them
/// back for one more round.
pub fn watch_removal(
    vault: &Vault,
    account: &Account,
    sign_key: &[u8],
    now: u64,
) -> VaultResult<Removal> {
    let id = sha256_hex(sign_key);
    let mut out = Removal {
        done: false,
        waits_for: Vec::new(),
    };
    let route = read_route(vault, account, now)?;
    let trusted = vault.trusted_devices()?;
    let Some(route) = route else {
        return Ok(out);
    };
    let gone =
        vault.key_revoked(sign_key)? && !trusted.iter().any(|device| device.sign_key == sign_key);
    let primary = (route.mac_key.as_slice(), route.team_id.as_str());
    let confirmed = gone && removal_holds(vault, account, primary, &id)?;
    if !confirmed {
        out.waits_for.extend(
            trusted
                .iter()
                .find(|device| device.sign_key == route.mac_key)
                .map(|device| device.name.clone()),
        );
    }
    let mut queues = true;
    for queue in signed_queues(vault, account, &route.team_id)? {
        let team = (queue.mac.sign_key.as_slice(), queue.body.team_id.as_str());
        if queue.numbers.contains_key(sign_key) || !removal_holds(vault, account, team, &id)? {
            queues = false;
            out.waits_for.push(queue.mac.name);
        }
    }
    out.done = confirmed && queues;
    Ok(out)
}

// ---- The switch. ----

/// The record of the switch of one iPhone: the watch of its last attempt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WatchSwitch {
    v: u8,
    /// The owner turned this watch on, and not off again.
    on: bool,
    /// Every Mac confirmed the removal. It stays so: the keys never come back.
    done: bool,
    /// The watch said once that it has these keys.
    seen: bool,
    sign_key: String,
    answer_key: String,
    name: String,
    attempt: String,
    at: u64,
}

impl WatchSwitch {
    fn keys(&self) -> Option<(Vec<u8>, Vec<u8>)> {
        Some((point(&self.sign_key)?, point(&self.answer_key)?))
    }

    fn record(&self, iphone: &str) -> VaultResult<(String, Vec<u8>)> {
        Ok((
            switch_name(iphone),
            serde_json::to_vec(self).map_err(|_| invalid())?,
        ))
    }
}

fn switch_name(iphone: &str) -> String {
    format!("{SWITCH_PREFIX}{}", iphone.to_ascii_lowercase())
}

fn read_switch(vault: &Vault, iphone: &str) -> VaultResult<Option<WatchSwitch>> {
    Ok(vault
        .read_vault_secret(&switch_name(iphone))?
        .and_then(|value| serde_json::from_slice::<WatchSwitch>(&value).ok())
        .filter(|switch| switch.v == 1 && point(&switch.sign_key).is_some()))
}

/// What the watch that is connected with this iPhone says about itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WatchReport {
    /// The hex SHA-256 of its relay key; `None`: it has no key.
    pub identity: Option<String>,
    /// It has the keys of a vault and can show requests.
    pub connected: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SwitchState {
    Off,
    /// The Mac did not take the grant or the ask yet.
    Asking,
    /// A Mac allowed the watch, and the watch did not say yet that it has its keys.
    Allowed,
    On,
    /// The owner turned the requests of this watch off on a Mac.
    Paused,
    /// This iPhone turned a watch on that is not the connected one, or that says nothing.
    Away,
    Removing,
    /// The ask ended without an allowance.
    Refused,
    /// A Mac removed the watch.
    Removed,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SwitchView {
    pub state: SwitchState,
    /// Only with `removing`: the Macs that did not confirm it.
    pub waits_for: Vec<String>,
    /// The name of the watch that the state is about.
    pub name: Option<String>,
    /// The relay key, b64u, that an Off ends. `None`: there is nothing to turn off.
    pub key: Option<String>,
}

impl SwitchView {
    fn of(state: SwitchState, name: Option<&str>, key: Option<&[u8]>) -> Self {
        Self {
            state,
            waits_for: Vec::new(),
            name: name.map(str::to_owned),
            key: key.map(encode_b64u),
        }
    }
}

/// The state of the switch of this iPhone. `on` needs a live row with exactly the key of the watch
/// that is connected now, and the word of that watch that it has its keys. The first finished
/// removal is kept.
pub fn watch_switch(
    vault: &mut Vault,
    account: &Account,
    report: Option<&WatchReport>,
    now: u64,
) -> VaultResult<SwitchView> {
    let off = SwitchView::of(SwitchState::Off, None, None);
    let Some(own) = own_iphone(vault)? else {
        return Ok(off);
    };
    let kept = read_switch(vault, &own.uuid)?;
    if let Some(kept) = kept.as_ref().filter(|kept| !kept.on && !kept.done) {
        let sign_key = point(&kept.sign_key).ok_or_else(invalid)?;
        let removal = watch_removal(vault, account, &sign_key, now)?;
        if !removal.done {
            return Ok(SwitchView {
                waits_for: removal.waits_for,
                ..SwitchView::of(SwitchState::Removing, Some(&kept.name), Some(&sign_key))
            });
        }
        let (name, value) = WatchSwitch {
            done: true,
            ..kept.clone()
        }
        .record(&own.uuid)?;
        vault.write_requests_record(&name, &value)?;
    }
    let team = vault.questions_team()?;
    let identity = report.and_then(|report| report.identity.as_deref());
    let connected = report.is_some_and(|report| report.connected);
    let watches: Vec<TrustedDevice> = vault
        .trusted_devices()?
        .into_iter()
        .filter(|device| device.kind == TrustedDeviceKind::Watch)
        .collect();
    let in_team = |device: &TrustedDevice| {
        team.as_ref()
            .is_some_and(|team| device.relay_devices.contains_key(team))
    };
    if let Some(row) = watches
        .iter()
        .find(|row| connected && Some(sha256_hex(&row.sign_key).as_str()) == identity)
        .filter(|row| in_team(row))
    {
        let state = if vault.requests_on(&row.uuid)? {
            SwitchState::On
        } else {
            SwitchState::Paused
        };
        return Ok(SwitchView::of(state, Some(&row.name), Some(&row.sign_key)));
    }
    let Some(kept) = kept.filter(|kept| kept.on) else {
        return Ok(off);
    };
    let sign_key = point(&kept.sign_key).ok_or_else(invalid)?;
    let mine = identity == Some(sha256_hex(&sign_key).as_str());
    let state = if let Some(row) = watches.iter().find(|row| row.sign_key == sign_key) {
        if !vault.requests_on(&row.uuid)? {
            SwitchState::Paused
        } else if mine || !kept.seen {
            SwitchState::Allowed
        } else {
            SwitchState::Away
        }
    } else if vault.trusted_key_removed(&sign_key)? {
        SwitchState::Removed
    } else if open_asks(vault, account, now)?
        .iter()
        .any(|ask| ask.offer.sign_key == sign_key)
    {
        SwitchState::Asking
    } else {
        SwitchState::Refused
    };
    let ended = matches!(state, SwitchState::Removed | SwitchState::Refused);
    Ok(SwitchView::of(
        state,
        Some(&kept.name),
        (!ended).then_some(sign_key.as_slice()),
    ))
}

/// End what this iPhone turned on when its watch is not there any more: no watch is paired with the
/// iPhone (`paired`, from an activated session only), or the paired watch has another identity or
/// none. A watch that a code or a click on a Mac added is never touched. `report` is `None` when
/// the watch says nothing of its identity: that ends nothing. Returns whether it was ended.
pub fn watch_identity(
    vault: &mut Vault,
    paired: bool,
    report: Option<&WatchReport>,
    now: u64,
) -> VaultResult<bool> {
    let Some(own) = own_iphone(vault)? else {
        return Ok(false);
    };
    let Some(kept) = read_switch(vault, &own.uuid)?.filter(|kept| kept.on) else {
        return Ok(false);
    };
    let sign_key = point(&kept.sign_key).ok_or_else(invalid)?;
    let expected = sha256_hex(&sign_key);
    let ends = match (paired, report) {
        (false, _) => true,
        (true, None) => false,
        (true, Some(report)) if report.identity.as_deref() == Some(expected.as_str()) => {
            if !kept.seen {
                let (name, value) = WatchSwitch { seen: true, ..kept }.record(&own.uuid)?;
                vault.write_requests_record(&name, &value)?;
            }
            false
        }
        (true, Some(_)) => kept.seen || now > kept.at.saturating_add(FIRST_REPORT_SECONDS),
    };
    if ends {
        revoke_watch(vault, &sign_key, now)?;
    }
    Ok(ends)
}

/// The numbers of the revoked key `sign_key` in the teams that this iPhone is in: the questions
/// team and the queues of the other Macs. The iPhone tries to take it out of each one at once.
pub fn revoked_numbers(
    vault: &Vault,
    account: &Account,
    sign_key: &[u8],
) -> VaultResult<BTreeMap<String, u64>> {
    let mut out = BTreeMap::new();
    if !vault.key_revoked(sign_key)? {
        return Ok(out);
    }
    let Some(team) = vault.questions_team()? else {
        return Ok(out);
    };
    let row = vault
        .trusted_devices()?
        .into_iter()
        .find(|device| device.sign_key == sign_key);
    if let Some(number) = row.and_then(|row| row.relay_devices.get(&team).copied()) {
        out.insert(team.clone(), number);
    }
    for queue in signed_queues(vault, account, &team)? {
        if let Some(number) = queue.numbers.get(sign_key) {
            out.insert(queue.body.team_id, *number);
        }
    }
    Ok(out)
}
