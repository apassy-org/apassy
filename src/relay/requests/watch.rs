//! The Apple Watch switch of an iPhone (connect-requests-v1 sections 8.1 to 8.4).
//!
//! - A **grant** ([`write_grant`], [`check_grant`]) is the owner's fresh Face ID on the iPhone for
//!   the ask of exactly one watch. The answer key of the iPhone signs it under a tag of its own.
//!   On the Mac that holds the requests it replaces the owner's click for that ask, and nothing
//!   else. Without a valid grant the ask waits for the click as before.
//! - A **revoke** ([`revoke_watch`]) ends exactly the keys of one watch, for good
//!   (`Vault::revoke_watch_keys`). It wins over a grant and over an allowance in every order.
//! - A **removal** ([`publish_removals`], [`confirm_without_queue`]) is the signed word of one Mac
//!   that it has the revoke and trusts the key no more, and for a Mac with a team on its node that
//!   the key is not in that team either. [`watch_removal`] needs it from every Mac that asks.
//! - The **switch** ([`WatchSwitch`]) is what one iPhone turned on or off: the keys of one watch. It
//!   is in the vault, so a restart changes nothing, and a removal goes on without that iPhone.
//!
//! Both sides build the text of a grant from their own vault ([`Parties`]), and compare the whole
//! text. The Mac takes only the iPhone, the attempt, and the time from the record.

use super::*;

/// The grant for an ask: this prefix and the id of the ask.
pub const GRANT_PREFIX: &str = "requests-grant-v1:";
/// The removal of a revoked key by one Mac: this prefix and [`removal_id`].
pub const REMOVED_PREFIX: &str = "requests-removed-v1:";
/// The switch of an iPhone: this prefix and the UUID of its row. The removal of a watch that no
/// switch turned on has the UUID of the row of the watch instead.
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

/// Whether a key of `offer` is of a removed device, or a revoked key of a watch.
pub(super) fn ended_keys(vault: &Vault, offer: &Offer) -> VaultResult<bool> {
    for key in [Some(&offer.sign_key), offer.answer_key.as_ref()]
        .into_iter()
        .flatten()
    {
        if vault.trusted_key_removed(key)?
            || offer.kind == TrustedDeviceKind::Watch && vault.key_revoked(key)?
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The keys of the watch of the ask `id`, when no live row has them. `ask` is the value of its
/// record. A grant for them was written, so they must end with the ask.
#[allow(clippy::type_complexity)]
pub(super) fn refused_keys(
    vault: &Vault,
    id: &str,
    ask: &[u8],
) -> VaultResult<Option<(Vec<u8>, Vec<u8>)>> {
    // The times do not count here: an old ask ends the same way.
    let of_ask = || {
        let signed: Signed = serde_json::from_slice(ask).ok()?;
        let body: AskBody = serde_json::from_str(&signed.body).ok()?;
        let offer: OfferBody = serde_json::from_str(&body.offer.offer).ok()?;
        (offer.kind == TrustedDeviceKind::Watch).then_some((
            point(&offer.sign_key)?,
            point(offer.answer_key.as_deref()?)?,
        ))
    };
    // An ask that ended already, with a grant that did not.
    let of_grant = |value: &[u8]| {
        let record: GrantRecord = serde_json::from_slice(value).ok()?;
        let body: GrantBody = serde_json::from_str(&record.body).ok()?;
        Some((point(&body.sign_key)?, point(&body.answer_key)?))
    };
    let keys = match of_ask() {
        Some(keys) => Some(keys),
        None => vault
            .read_vault_secret(&grant_name(id))?
            .and_then(|value| of_grant(&value)),
    };
    let Some((sign_key, answer_key)) = keys.filter(|(key, _)| ask_id(key) == id) else {
        return Ok(None);
    };
    let live = vault
        .trusted_devices()?
        .iter()
        .any(|device| device.sign_key == sign_key);
    Ok((!live).then_some((sign_key, answer_key)))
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
        || ended_keys(vault, &opened)?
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
/// text or signature. `Expired`: the grant ended. `AlreadyExists`: the keys are not new, an earlier
/// watch of this iPhone is still allowed, or a watch is not removed yet.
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
    if !pending_removal(vault)?.is_empty() {
        return Err(VaultError::new(VaultErrorKind::AlreadyExists));
    }
    let mut records = Vec::new();
    if let Some(before) = read_switch(vault, &parties.iphone.uuid)? {
        let (sign_key, answer_key) = before.keys().ok_or_else(invalid)?;
        let live = vault
            .trusted_devices()?
            .iter()
            .any(|device| device.sign_key == sign_key);
        if live {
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
        && offer.answer_key.is_some()
        && !ended_keys(vault, offer)?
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

/// Turn the watch with the relay key `sign_key` off for good, and keep that the Macs must confirm it.
/// The watch is the one of a switch, or a live watch that a code or a click on a Mac added. This
/// iPhone needs no live row of its own: it only takes authority away. `NotFound`: neither.
/// `InvalidInput`: the key is of a live iPhone or Mac.
pub fn revoke_watch(vault: &mut Vault, sign_key: &[u8], now: u64) -> VaultResult<()> {
    if vault.key_of_another_kind(sign_key)? {
        return Err(invalid());
    }
    let kept = switches(vault)?
        .into_iter()
        .find(|(_, kept)| point(&kept.sign_key).as_deref() == Some(sign_key));
    let row = vault
        .trusted_devices()?
        .into_iter()
        .find(|device| device.kind == TrustedDeviceKind::Watch && device.sign_key == sign_key);
    let (id, switch) = match (kept, row) {
        (Some((id, kept)), _) => (
            id,
            WatchSwitch {
                on: false,
                done: false,
                ..kept
            },
        ),
        // Under the UUID of the watch: the switch of this iPhone can be about another one.
        (None, Some(row)) => (
            row.uuid,
            WatchSwitch {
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
        ),
        (None, None) => return Err(VaultError::new(VaultErrorKind::NotFound)),
    };
    let answer_key = point(&switch.answer_key);
    let mut records = revoke_records(vault, sign_key)?;
    records.push(switch.record(&id)?);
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
    /// The team that this Mac asks through: the one on its node, else the questions team.
    team_id: String,
    /// This Mac read the list of the team on its node, and the key is not in it. `false`: it has no
    /// team there, and only says that it has the revoke and trusts the key no more.
    listed: bool,
    /// The hex SHA-256 of the revoked relay key.
    revoked: String,
    at: u64,
}

fn removal_id(mac_key: &[u8], revoked: &str) -> String {
    let mut text = mac_key.to_vec();
    text.extend_from_slice(revoked.as_bytes());
    sha256_hex(&text)
}

/// Whether the Mac with the relay key `mac_key` said that it trusts the key `revoked` no more: signed
/// by a verified account key and by its relay key, as a queue is. With `node_team` it must also have
/// read that the key is not in that team on its node.
fn removal_holds(
    vault: &Vault,
    account: &Account,
    mac_key: &[u8],
    node_team: Option<&str>,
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
        && node_team.is_none_or(|team| body.listed && body.team_id == team)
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
/// on its node. A key of a live row is not one of them: the row of a watch goes first, and an iPhone or a
/// Mac stays.
pub fn removals_due(
    vault: &Vault,
    account: &Account,
    member: &RelayMembership,
) -> VaultResult<Vec<String>> {
    due(vault, account, &member.public_key, Some(&member.team_id))
}

fn due(
    vault: &Vault,
    account: &Account,
    mac_key: &[u8],
    node_team: Option<&str>,
) -> VaultResult<Vec<String>> {
    let live: BTreeSet<String> = vault
        .trusted_devices()?
        .iter()
        .flat_map(|device| [Some(&device.sign_key), device.answer_key.as_ref()])
        .flatten()
        .map(|key| sha256_hex(key))
        .collect();
    let mut out = Vec::new();
    for id in vault.revoked_relay_keys()? {
        if !live.contains(&id) && !removal_holds(vault, account, mac_key, node_team, &id)? {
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
    let mut due = removals_due(vault, account, member)?;
    due.retain(|id| gone.contains(id));
    write_removals(vault, account, signer, (member, true), &due, now)
}

/// The word of a Mac that asks through the questions team of another Mac and has no queue of its
/// own: it has the revoke, and no row of the key is live here. It has no node to read. The relay can
/// still give it a stored answer of the watch, and from now on this Mac refuses it. Returns whether
/// it said something new.
///
/// Nothing is written on the Mac that the route names, for a Mac that no live row trusts, or
/// without its keys: the switch then goes on waiting for it.
pub fn confirm_without_queue(
    vault: &mut Vault,
    account: &Account,
    signer: &AccountSigner,
    now: u64,
) -> VaultResult<bool> {
    let Some(member) = primary_membership(vault)?.filter(|member| !member.key_pkcs8.is_empty())
    else {
        return Ok(false);
    };
    if vault.questions_team()?.as_deref() != Some(member.team_id.as_str())
        || !account.known.iter().any(|key| key == signer.public_key())
        || vault.live_mac_uuid(&member.public_key)?.is_none()
        || own_queue(vault)?.is_some()
        || read_route(vault, account, now)?.is_some_and(|route| route.mac_key == member.public_key)
    {
        return Ok(false);
    }
    // Any earlier word of this Mac is enough, also one with the list of a queue that it had.
    let due = due(vault, account, &member.public_key, None)?;
    write_removals(vault, account, signer, (&member, false), &due, now)?;
    Ok(!due.is_empty())
}

pub(super) fn write_removals(
    vault: &mut Vault,
    account: &Account,
    signer: &AccountSigner,
    (member, listed): (&RelayMembership, bool),
    keys: &[String],
    now: u64,
) -> VaultResult<()> {
    if keys.is_empty() {
        return Ok(());
    }
    let mac = vault
        .live_mac_uuid(&member.public_key)?
        .ok_or_else(invalid)?;
    let key = DeviceKey::from_pkcs8(member.key_pkcs8.clone()).map_err(|_| invalid())?;
    let mut records = Vec::new();
    for revoked in keys {
        let body = serde_json::to_string(&RemovedBody {
            v: 1,
            vault_id: vault.sync_identity()?.vault_id,
            account_id: account.account_id.clone(),
            origin: account.origin.clone(),
            mac: mac.clone(),
            mac_key: encode_b64u(&member.public_key),
            team_id: member.team_id.clone(),
            listed,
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
    vault.write_requests_records(&records)
}

/// The relay keys of the watches that the owner turned off and that a Mac did not confirm yet,
/// whichever iPhone, or whichever earlier row of this one, turned them off.
pub fn pending_removal(vault: &Vault) -> VaultResult<Vec<Vec<u8>>> {
    Ok(unfinished(vault)?
        .into_iter()
        .map(|pending| pending.sign_key)
        .collect())
}

/// A watch that is turned off and not known as removed.
struct Unfinished {
    /// The id of its switch record. `None`: only its live row is left of it.
    id: Option<String>,
    name: String,
    sign_key: Vec<u8>,
}

fn unfinished(vault: &Vault) -> VaultResult<Vec<Unfinished>> {
    let mut out: Vec<Unfinished> = Vec::new();
    for (id, kept) in switches(vault)? {
        let Some(sign_key) = point(&kept.sign_key).filter(|_| !kept.done) else {
            continue;
        };
        if kept.ended(vault)? && !out.iter().any(|seen| seen.sign_key == sign_key) {
            out.push(Unfinished {
                id: Some(id),
                name: kept.name,
                sign_key,
            });
        }
    }
    for row in vault.trusted_devices()? {
        if vault.watch_revoked(&row)? && !out.iter().any(|seen| seen.sign_key == row.sign_key) {
            out.push(Unfinished {
                id: None,
                name: row.name,
                sign_key: row.sign_key,
            });
        }
    }
    Ok(out)
}

/// Whether every Mac that asks confirmed that a watch is gone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Removal {
    pub done: bool,
    /// The names of the Macs that did not confirm it yet.
    pub waits_for: Vec<String>,
}

/// How far the removal of the watch key `sign_key` is. It is done only when its revoke is here, no
/// row of it is live, and every live trusted Mac of the questions team confirmed it: a relay keeps
/// the stored answers of a removed device, so a Mac without the revoke can still take an old Allow
/// once. Anything that cannot be read is a no.
///
/// - The Mac that holds the requests read the list of the questions team on its node.
/// - A Mac with a queue of its own read the list of its team, and its queue names the key no more.
/// - Any other Mac asks through the questions team and says that it has the revoke. One that cannot
///   say it (no account, an earlier version) keeps the removal open until the owner updates it or
///   removes it.
///
/// The numbers in the removed row do not count here, because a merge with an older live row brings
/// them back for one more round.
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
    let Some(team) = vault.questions_team()? else {
        return Ok(out);
    };
    let route = read_route(vault, account, now)?.filter(|route| route.team_id == team);
    let trusted = vault.trusted_devices()?;
    let gone =
        vault.key_revoked(sign_key)? && !trusted.iter().any(|device| device.sign_key == sign_key);
    let queues = signed_queues(vault, account, &team)?;
    let mut holder = false;
    for mac in trusted.into_iter().filter(|device| {
        device.kind == TrustedDeviceKind::Mac && device.relay_devices.contains_key(&team)
    }) {
        let holds = route
            .as_ref()
            .is_some_and(|route| route.mac_key == mac.sign_key);
        holder |= holds;
        let queue = queues.iter().find(|queue| queue.mac.uuid == mac.uuid);
        let named = queue.is_some_and(|queue| queue.numbers.contains_key(sign_key));
        let node_team = if holds {
            Some(team.as_str())
        } else {
            queue.map(|queue| queue.body.team_id.as_str())
        };
        if !gone
            || !holds && named
            || !removal_holds(vault, account, &mac.sign_key, node_team, &id)?
        {
            out.waits_for.push(mac.name);
        }
    }
    out.done = gone && holder && out.waits_for.is_empty();
    Ok(out)
}

// ---- The switch. ----

/// The record of the switch of one iPhone: the watch of its last attempt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WatchSwitch {
    v: u8,
    /// The owner turned this watch on, and not off again. A revoke of the key wins over it
    /// ([`WatchSwitch::ended`]).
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

    /// The watch is turned off, also when an older copy of this record came back with a sync.
    fn ended(&self, vault: &Vault) -> VaultResult<bool> {
        Ok(!self.on
            || match point(&self.sign_key) {
                Some(key) => vault.key_revoked(&key)?,
                None => true,
            })
    }

    fn record(&self, id: &str) -> VaultResult<(String, Vec<u8>)> {
        Ok((
            switch_name(id),
            serde_json::to_vec(self).map_err(|_| invalid())?,
        ))
    }
}

fn switch_name(iphone: &str) -> String {
    format!("{SWITCH_PREFIX}{}", iphone.to_ascii_lowercase())
}

/// Every switch of the vault, by the id of its record. One that names a key of a live iPhone or Mac
/// is not about a watch, and it is left out.
fn switches(vault: &Vault) -> VaultResult<Vec<(String, WatchSwitch)>> {
    let mut out = Vec::new();
    for (id, value) in vault.requests_records(SWITCH_PREFIX)? {
        let Ok(switch) = serde_json::from_slice::<WatchSwitch>(&value) else {
            continue;
        };
        let Some(key) = point(&switch.sign_key).filter(|_| switch.v == 1) else {
            continue;
        };
        if !vault.key_of_another_kind(&key)? {
            out.push((id, switch));
        }
    }
    Ok(out)
}

fn read_switch(vault: &Vault, iphone: &str) -> VaultResult<Option<WatchSwitch>> {
    let own = iphone.to_ascii_lowercase();
    Ok(switches(vault)?
        .into_iter()
        .find_map(|(id, switch)| (id == own).then_some(switch)))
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
    /// A watch may answer requests, and the connected watch did not confirm that it is that one: it
    /// says nothing (an earlier version, or not started since), or it has no open vault.
    Registered,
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
    /// Every other watch that may answer requests or is not removed yet. The state never speaks for
    /// them, so "off" with one of them here is only about the connected watch.
    pub others: Vec<OtherWatch>,
    /// The name of the watch that the state is about.
    pub name: Option<String>,
    /// The relay key, b64u, that an Off ends. `None`: there is nothing to turn off.
    pub key: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct OtherWatch {
    pub name: String,
    /// `registered`, `paused`, or `removing`.
    pub state: SwitchState,
    /// The relay key, b64u, that an Off ends. `None` with `removing`.
    pub key: Option<String>,
}

impl SwitchView {
    fn of(state: SwitchState, name: Option<&str>, key: Option<&[u8]>) -> Self {
        Self {
            state,
            waits_for: Vec::new(),
            others: Vec::new(),
            name: name.map(str::to_owned),
            key: key.map(encode_b64u),
        }
    }
}

/// The state of the switch of this iPhone. `on` needs a live row with exactly the key of the watch
/// that is connected now, and the word of that watch that it has its keys. `off` never hides a watch
/// that may answer or a removal that is not finished: each one is the state, or it is in `others`,
/// also when this iPhone has no live row or a new one. The first finished removal is kept.
pub fn watch_switch(
    vault: &mut Vault,
    account: &Account,
    report: Option<&WatchReport>,
    now: u64,
) -> VaultResult<SwitchView> {
    let mut pending = Vec::new();
    for ended in unfinished(vault)? {
        let removal = watch_removal(vault, account, &ended.sign_key, now)?;
        if !removal.done {
            pending.push((ended, removal.waits_for));
            continue;
        }
        let Some(id) = &ended.id else {
            continue;
        };
        for (_, kept) in switches(vault)?.into_iter().filter(|(kept, _)| kept == id) {
            let (name, value) = WatchSwitch { done: true, ..kept }.record(id)?;
            vault.write_requests_record(&name, &value)?;
        }
    }
    let mut watches = Vec::new();
    for device in vault.trusted_devices()? {
        if device.kind == TrustedDeviceKind::Watch && !vault.watch_revoked(&device)? {
            watches.push(device);
        }
    }
    let (mut view, about) = state_of(vault, account, report, (&pending, &watches), now)?;
    for (ended, _) in &pending {
        if about.as_ref() != Some(&ended.sign_key) {
            view.others.push(OtherWatch {
                name: ended.name.clone(),
                state: SwitchState::Removing,
                key: None,
            });
        }
    }
    for row in watches {
        if about.as_ref() != Some(&row.sign_key) {
            view.others.push(OtherWatch {
                state: allowed_state(vault, &row, SwitchState::Registered)?,
                key: Some(encode_b64u(&row.sign_key)),
                name: row.name,
            });
        }
    }
    Ok(view)
}

/// `state` for the live watch `row`, or [`SwitchState::Paused`] when its requests are off.
fn allowed_state(
    vault: &Vault,
    row: &TrustedDevice,
    state: SwitchState,
) -> VaultResult<SwitchState> {
    Ok(if vault.requests_on(&row.uuid)? {
        state
    } else {
        SwitchState::Paused
    })
}

/// The state without the other watches, and the relay key of the watch that it is about.
/// `pending`: the removals that are not finished, with the Macs that they wait for; `watches`: the
/// live watches without a revoked key.
#[allow(clippy::type_complexity)]
fn state_of(
    vault: &Vault,
    account: &Account,
    report: Option<&WatchReport>,
    (pending, watches): (&[(Unfinished, Vec<String>)], &[TrustedDevice]),
    now: u64,
) -> VaultResult<(SwitchView, Option<Vec<u8>>)> {
    let about = |state, name: &str, key: &[u8]| {
        let view = SwitchView::of(state, Some(name), Some(key));
        (view, Some(key.to_vec()))
    };
    let removing = |(ended, waits_for): &(Unfinished, Vec<String>)| {
        let (view, key) = about(SwitchState::Removing, &ended.name, &ended.sign_key);
        let waits_for = waits_for.clone();
        (SwitchView { waits_for, ..view }, key)
    };
    let own = own_iphone(vault)?.map(|own| own.uuid);
    let own_id = own.as_ref().map(|uuid| uuid.to_ascii_lowercase());
    if let Some(ended) = pending
        .iter()
        .find(|(ended, _)| ended.id.is_some() && ended.id == own_id)
    {
        return Ok(removing(ended));
    }
    let team = vault.questions_team()?;
    let identity = report.and_then(|report| report.identity.as_deref());
    let connected = report.is_some_and(|report| report.connected);
    let is_connected = |row: &TrustedDevice| Some(sha256_hex(&row.sign_key).as_str()) == identity;
    let mine = watches.iter().find(|row| is_connected(row));
    if let Some(row) = mine.filter(|row| {
        connected
            && team
                .as_ref()
                .is_some_and(|team| row.relay_devices.contains_key(team))
    }) {
        let state = allowed_state(vault, row, SwitchState::On)?;
        return Ok(about(state, &row.name, &row.sign_key));
    }
    // What this iPhone turned on, and did not end.
    let kept = match &own {
        Some(own) => read_switch(vault, own)?.filter(|kept| kept.on),
        None => None,
    };
    let mut ended = None;
    if let Some(kept) = kept {
        let sign_key = point(&kept.sign_key).ok_or_else(invalid)?;
        if let Some(row) = watches.iter().find(|row| row.sign_key == sign_key) {
            let state = if is_connected(row) || !kept.seen {
                SwitchState::Allowed
            } else {
                SwitchState::Away
            };
            let state = allowed_state(vault, row, state)?;
            return Ok(about(state, &kept.name, &sign_key));
        }
        if vault.trusted_key_removed(&sign_key)? {
            ended = Some((SwitchState::Removed, kept.name));
        } else if open_asks(vault, account, now)?
            .iter()
            .any(|ask| ask.offer.sign_key == sign_key)
        {
            return Ok(about(SwitchState::Asking, &kept.name, &sign_key));
        } else {
            ended = Some((SwitchState::Refused, kept.name));
        }
    }
    // A watch that a code, a click on a Mac, or an earlier row of this iPhone added. Silence is no
    // word that it is another watch.
    if let Some(row) = mine.or(if report.is_none() {
        watches.first()
    } else {
        None
    }) {
        let state = allowed_state(vault, row, SwitchState::Registered)?;
        return Ok(about(state, &row.name, &row.sign_key));
    }
    if let Some(first) = pending.first() {
        return Ok(removing(first));
    }
    Ok(match ended {
        Some((state, name)) => (SwitchView::of(state, Some(&name), None), None),
        None => (SwitchView::of(SwitchState::Off, None, None), None),
    })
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
    let Some(kept) = read_switch(vault, &own.uuid)?.filter(|kept| kept.on && !kept.done) else {
        return Ok(false);
    };
    if kept.ended(vault)? {
        return Ok(false);
    }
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
    // Never the number of an iPhone or a Mac, whatever a record names.
    if !vault.key_revoked(sign_key)? || vault.key_of_another_kind(sign_key)? {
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
