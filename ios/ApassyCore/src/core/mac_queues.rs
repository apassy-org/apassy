//! The requests queues of the other Macs (contract connect-requests-v1). A child of questions,
//! as `requests.rs`.
//!
//! The questions team of a vault is on the node of one Mac: the **primary** route. Another Mac
//! that the owner allowed serves its own requests on its own node, so they work while the first
//! Mac is away. Each such queue gets a context of its own beside the primary one, with its own
//! device, questions, push handle, and answers.
//!
//! - **The slot.** A context is found by its slot: the vault ID for the primary route, and
//!   `<vault ID>/<team ID>` for a queue. So two queues with one `qid` never share a record, a
//!   prepared answer, or a guard, and an answer that names no team is refused when two routes of
//!   the vault hold its question.
//! - **Nothing is trusted from before.** On the iPhone `mac_queues` proves each queue again
//!   from the open vault and the account at each refresh, and once more right before an answer
//!   goes out ([`Core::still_holds`]). A queue that does not hold any more loses its context, and
//!   its calls end.
//! - **A queue ends with the account.** The vaults that are not open now cannot prove their
//!   queues again, so those go as soon as the account of this iPhone changed or left.
//! - **The Apple Watch** has no account. Its iPhone proved the queues when it sealed the handoff,
//!   and the watch keeps them in one record of its replica ([`keep_handoff`]), with the devices of
//!   that handoff. The next handoff replaces both: a device that is not in it counts no more. No
//!   row is marked removed, because the watch cannot know that the owner removed it.

use apassy::relay::pairing::Handoff;
use apassy::relay::requests::{Account, MacQueue, mac_queues};

use super::*;

/// The record of a watch replica: the queues and the devices of its last handoff.
const HANDOFF_RECORD: &str = "requests-watch-v1";

/// The longest record that a vault takes (`Vault::write_requests_record`).
const MAX_HANDOFF_RECORD: usize = 8 * 1024;

/// The slot of the queue `team` of `vault_id`.
pub(super) fn slot_of(vault_id: &str, team: &str) -> String {
    format!("{vault_id}/{team}")
}

/// The vault of a slot.
pub(super) fn vault_of(slot: &str) -> &str {
    slot.split_once('/').map_or(slot, |(vault, _)| vault)
}

/// The team of the queue of another Mac; `None` for the primary route.
pub(super) fn queue_team(slot: &str) -> Option<&str> {
    slot.split_once('/').map(|(_, team)| team)
}

/// Whether `slot` has the form of a slot, for the names in a file.
pub(super) fn valid_slot(slot: &str) -> bool {
    super::super::config::valid_id(vault_of(slot))
        && queue_team(slot).is_none_or(|team| {
            team.len() <= 64
                && team.starts_with("t_")
                && team
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        })
}

/// What a context of a queue keeps beside its keys.
pub(super) struct Queue {
    /// The name of the Mac, for the app.
    pub(super) mac_name: String,
    /// The account that proved the queue. `None` on the watch.
    account: Option<Account>,
}

impl Queue {
    /// Whether the account of now is exactly the one that proved this queue.
    fn holds(&self, now: Option<&Account>) -> bool {
        match (&self.account, now) {
            (None, _) => true,
            (Some(_), None) => false,
            (Some(then), Some(now)) => {
                then.origin == now.origin
                    && then.account_id == now.account_id
                    && then.known == now.known
            }
        }
    }
}

/// A queue as the vault has it now.
pub(super) struct QueueRead {
    membership: RelayMembership,
    keys: Keys,
    queue: Queue,
}

impl QueueRead {
    /// `primary`: the keys of the vault, whose question key the queue uses too. Only the Mac and
    /// this device count in the team of the queue.
    fn of(found: MacQueue, primary: &Keys, account: Option<&Account>) -> Option<Self> {
        let MacQueue {
            mac,
            membership,
            devices,
        } = found;
        let own = devices
            .iter()
            .find(|device| device.sign_key == membership.public_key)
            .cloned()?;
        Some(Self {
            keys: Keys {
                vault_identity: primary.vault_identity.clone(),
                team_id: membership.team_id.clone(),
                device_id: membership.device_id,
                key: primary.key.clone(),
                devices,
                own: Some(own),
                removed: false,
                questions_only: true,
                node_origin: Some(membership.relay_url.clone()),
                node_words: membership
                    .pin
                    .as_deref()
                    .and_then(apassy::net::pin::parse)
                    .map(|pin| pin.words()),
            },
            membership,
            queue: Queue {
                mac_name: mac.name,
                account: account.cloned(),
            },
        })
    }
}

impl Core {
    /// The queues of the other Macs in `vault`, open and unlocked, beside its primary route
    /// `primary`. A read error gives none: no route counts without its proof.
    pub(super) fn read_queues(&self, vault: &Vault, primary: &Keys) -> Vec<QueueRead> {
        if primary.is_removed() {
            return Vec::new();
        }
        let account = match self.role {
            Role::App => match self.account_known() {
                Some(account) => Some(account),
                None => return Vec::new(),
            },
            Role::Watch => None,
            Role::Autofill => return Vec::new(),
        };
        let found = match &account {
            Some(account) => mac_queues(vault, account, now()).unwrap_or_default(),
            None => handed_queues(vault, primary).unwrap_or_default(),
        };
        found
            .into_iter()
            .filter(|queue| queue.membership.team_id != primary.team_id)
            .filter_map(|queue| QueueRead::of(queue, primary, account.as_ref()))
            .collect()
    }

    /// Make the contexts of the queues of `vault_id` exactly `queues`: a queue that is not in it
    /// loses its context, its prepared answers, and its push handle. Returns whether
    /// [`PUSH_FILE`] changed.
    pub(super) fn keep_queues(
        &self,
        state: &mut State,
        vault_id: &str,
        queues: Vec<QueueRead>,
        history_migration_key: Option<&(String, Zeroizing<Vec<u8>>)>,
    ) -> bool {
        let wanted: BTreeSet<String> = queues
            .iter()
            .map(|queue| slot_of(vault_id, &queue.membership.team_id))
            .collect();
        let mut changed = false;
        for slot in state.slots_of(vault_id) {
            if queue_team(&slot).is_some() && !wanted.contains(&slot) {
                changed |= state.forget_slot(&slot);
            }
        }
        for read in queues {
            let QueueRead {
                membership,
                keys,
                queue,
            } = read;
            let slot = slot_of(vault_id, &membership.team_id);
            let kept = state.keep(
                &slot,
                keys,
                &membership,
                history_migration_key.cloned(),
                || Ok(self.transport.member(&membership)?),
            );
            match (kept, state.contexts.get_mut(&slot)) {
                (Ok(()), Some(context)) => context.queue = Some(queue),
                _ => changed |= state.forget_slot(&slot),
            }
        }
        changed
    }

    /// End each queue whose account is not the one of now: the account left this iPhone, or its
    /// verified devices changed. The open vault proves its queues again after this.
    pub(super) fn end_queues_of_another_account(&self) {
        let any = |state: &State| {
            state
                .contexts
                .values()
                .any(|context| context.queue.is_some())
        };
        if self.role != Role::App || !any(&guard(&self.questions)) {
            return;
        }
        let account = self.account_known();
        let mut state = guard(&self.questions);
        let gone: Vec<String> = state
            .contexts
            .iter()
            .filter(|(_, context)| {
                context
                    .queue
                    .as_ref()
                    .is_some_and(|queue| !queue.holds(account.as_ref()))
            })
            .map(|(slot, _)| slot.clone())
            .collect();
        let mut changed = false;
        for slot in gone {
            changed |= state.forget_slot(&slot);
        }
        if changed {
            self.save_push(&state);
        }
    }

    /// The account of this iPhone changed or left: the queues that it proved end now, with the
    /// calls that run on them.
    pub(in crate::core) fn questions_account_changed(&self) {
        self.end_queues_of_another_account();
        let _ = self.questions_refresh();
    }

    /// Read the vault again, in the step before an answer goes out: the same device of the same
    /// team at the same address, the same trusted devices, and the same question key. Another
    /// state sends nothing. The caller holds no mutex of the questions.
    pub(super) fn still_holds(&self, using: &Using) -> CoreResult<()> {
        self.questions_refresh()?;
        let state = guard(&self.questions);
        let context = state
            .contexts
            .get(&using.slot)
            .filter(|context| Arc::ptr_eq(&context.member, &using.member))
            .ok_or_else(|| match queue_team(&using.slot) {
                Some(_) => route_gone(),
                None => CoreError::locked(),
            })?;
        let key_id = |keys: &Keys| keys.key.as_ref().map(|(id, _)| id.clone());
        if context.keys.is_removed() {
            return Err(removed());
        }
        if context.keys.devices != using.keys.devices
            || context.keys.device_id != using.keys.device_id
            || key_id(&context.keys) != key_id(&using.keys)
        {
            return Err(route_gone());
        }
        Ok(())
    }
}

/// The Mac of the question takes no answers of this device now, or its trust changed.
pub(super) fn route_gone() -> CoreError {
    CoreError::new(
        "not_routed",
        "The connection to this Mac changed. Refresh the requests, then answer again.",
    )
}

// ---- The Apple Watch. ----

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Handed {
    v: u8,
    /// The team of the primary route of the handoff.
    team: String,
    /// The UUIDs of its devices.
    devices: Vec<String>,
    queues: Vec<HandedQueue>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HandedQueue {
    mac: String,
    mac_number: u64,
    number: u64,
    team_id: String,
    relay_url: String,
    pin: String,
    alt: Vec<String>,
}

/// The record of the replica: `None` when it never had a handoff of an iPhone (a code connected
/// this watch), and `Some(None)` when it cannot be read.
fn handed(vault: &Vault) -> CoreResult<Option<Option<Handed>>> {
    Ok(vault.read_vault_secret(HANDOFF_RECORD)?.map(|value| {
        serde_json::from_slice::<Handed>(&value)
            .ok()
            .filter(|record| record.v == 1)
    }))
}

/// Keep the queues and the devices of `handoff` in the replica of this watch, in place of the
/// ones before. The same handoff writes nothing.
pub(super) fn keep_handoff(
    vault: &mut Vault,
    handoff: &Handoff,
    queues: &[MacQueue],
) -> CoreResult<()> {
    let queues = queues
        .iter()
        .map(|queue| {
            let member = &queue.membership;
            Some(HandedQueue {
                mac: queue.mac.uuid.clone(),
                mac_number: *queue.mac.relay_devices.get(&member.team_id)?,
                number: member.device_id,
                team_id: member.team_id.clone(),
                relay_url: member.relay_url.clone(),
                pin: member.pin.clone()?,
                alt: member.alt.clone(),
            })
        })
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| CoreError::invalid("This message is not for this watch."))?;
    let mut record = Handed {
        v: 1,
        team: handoff.team_id.clone(),
        devices: handoff
            .devices
            .iter()
            .map(|device| device.uuid.clone())
            .collect(),
        queues,
    };
    let text = |record: &Handed| {
        serde_json::to_vec(record)
            .map_err(|_| CoreError::internal("The connection cannot be written."))
    };
    let mut value = text(&record)?;
    // The primary route works also when the vault takes no record of so many Macs.
    while value.len() > MAX_HANDOFF_RECORD && record.queues.pop().is_some() {
        value = text(&record)?;
    }
    Ok(vault.write_requests_record(HANDOFF_RECORD, &value)?)
}

/// Leave only the devices of the last handoff in `devices`. A record that cannot be read leaves
/// none: this watch then waits for its next handoff.
pub(super) fn only_handed(vault: &Vault, devices: &mut Vec<TrustedDevice>) -> CoreResult<()> {
    match handed(vault)? {
        None => {}
        Some(None) => devices.clear(),
        Some(Some(record)) => devices.retain(|device| record.devices.contains(&device.uuid)),
    }
    Ok(())
}

/// The queues of the last handoff, each with a Mac that this watch still knows from it.
fn handed_queues(vault: &Vault, primary: &Keys) -> CoreResult<Vec<MacQueue>> {
    let (Some(Some(record)), Some(me), Some(member)) =
        (handed(vault)?, &primary.own, questions_membership(vault)?)
    else {
        return Ok(Vec::new());
    };
    if record.team != primary.team_id {
        return Ok(Vec::new());
    }
    Ok(record
        .queues
        .into_iter()
        .filter_map(|queue| {
            let mac = primary.devices.iter().find(|device| {
                device.uuid == queue.mac
                    && device.uuid != me.uuid
                    && device.kind == TrustedDeviceKind::Mac
            })?;
            let numbered = |device: &TrustedDevice, number| {
                let mut device = device.clone();
                device.relay_devices.insert(queue.team_id.clone(), number);
                device
            };
            let mac = numbered(mac, queue.mac_number);
            Some(MacQueue {
                devices: vec![mac.clone(), numbered(me, queue.number)],
                mac,
                membership: RelayMembership {
                    team_id: queue.team_id.clone(),
                    relay_url: queue.relay_url,
                    device_id: queue.number,
                    public_key: member.public_key.clone(),
                    key_pkcs8: member.key_pkcs8.clone(),
                    purposes: BTreeSet::from([MembershipPurpose::Questions]),
                    created_at: 0,
                    pin: Some(queue.pin),
                    alt: queue.alt,
                },
            })
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    const VAULT: &str = "d070dc14-a3ac-42c2-95aa-cc85d6d58900";

    #[test]
    fn a_slot_names_its_vault_and_its_team() {
        let slot = slot_of(VAULT, "t_7k2m5q4x3c");
        assert_eq!(vault_of(&slot), VAULT);
        assert_eq!(queue_team(&slot), Some("t_7k2m5q4x3c"));
        assert_eq!((vault_of(VAULT), queue_team(VAULT)), (VAULT, None));
        assert!(valid_slot(VAULT) && valid_slot(&slot));
        for bad in ["", "x", "/t_7k2m5q4x3c"] {
            assert!(!valid_slot(bad), "{bad}");
        }
        for team in ["", "7k2m5q4x3c", "t_a/b", "t_a b"] {
            assert!(!valid_slot(&slot_of(VAULT, team)), "{team}");
        }
    }

    /// A queue of a vault that is not open now lives only as long as exactly its account.
    #[test]
    fn a_queue_ends_with_the_account_that_proved_it() {
        let account = Account {
            origin: "https://connect.example.test".into(),
            account_id: "acc_k7m2q4x3ca".into(),
            known: vec![vec![4; 65], vec![5; 65]],
        };
        let queue = Queue {
            mac_name: "Synthetic MacBook".into(),
            account: Some(account.clone()),
        };
        assert!(queue.holds(Some(&account)));
        assert!(!queue.holds(None), "the account left");
        let mut fewer = account.clone();
        fewer.known.pop();
        assert!(!queue.holds(Some(&fewer)), "a device left the account");
        let mut other = account;
        other.account_id = "acc_m3n5p7q2rb".into();
        assert!(!queue.holds(Some(&other)));
    }
}
