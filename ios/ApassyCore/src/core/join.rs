//! Joining a vault from a Mac (contract section 5.2, relay-sync-v1 section 7.2). The
//! iPhone is a new device of the vault's relay team, as a second Mac is: it sends the
//! device link with its key, both show the same two safety words, the owner confirms
//! on the Mac with Touch ID, the iPhone downloads the copy, and the owner types the
//! passphrase.

use std::fs;
use std::sync::atomic::Ordering;

use serde::{Deserialize, Serialize};

use apassy::sync::{
    DEFAULT_RELAY_URL, JoinedDevice, PendingJoin, RelayConfig, RelayDownload, RelaySync, RelayUrl,
    link_code_team,
};

use super::config::VaultEntry;
use super::errors::{CoreError, CoreResult};
use super::wire::{Empty, Secret, ok, params};
use super::{Core, guard, now};

mod draft;

struct JoinWork<'a>(&'a std::sync::atomic::AtomicU64);
impl<'a> JoinWork<'a> {
    fn new(count: &'a std::sync::atomic::AtomicU64) -> Self {
        count.fetch_add(1, Ordering::SeqCst);
        Self(count)
    }
}
impl Drop for JoinWork<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// A join in progress. Its proposal is retained in device-only protected storage
/// until adoption succeeds, including across response loss, cancellation and lock.
pub struct Joining {
    draft_scope: String,
    draft_identity: String,
    closes: u64,
    pending: Option<PendingJoin>,
    joined: Option<JoinedDevice>,
    download: Option<RelayDownload>,
    /// The relay of the link, with the pin and the alternatives of a node.
    url: RelayUrl,
    /// The display name of a pinned node from its link (node-pairing-v1 section 7): a
    /// label, never an authority.
    node_name: Option<String>,
    team_id: String,
    team: String,
    words: Vec<String>,
    expires_at: u64,
}

/// A join as the app shows it.
#[derive(Debug, Serialize)]
pub struct JoinOut {
    pub state: &'static str,
    pub team: String,
    pub words: Vec<String>,
    pub expires_at: u64,
    /// A pinned node (node-pairing-v1): its origin and its display name, for "via your
    /// Mac". Absent for a hosted relay.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node: Option<JoinNode>,
}

/// The node of a pinned link, as the app shows it.
#[derive(Debug, Serialize)]
pub struct JoinNode {
    /// The origin that the iPhone stores and signs.
    pub origin: String,
    /// The node's display name from the link, when it has one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The six node words of the pin (node-pairing-v1 section 4a), for a visual check
    /// against the words that the Mac shows. Never the trust.
    pub node_words: String,
}

impl Joining {
    pub fn view(&self) -> JoinOut {
        JoinOut {
            state: if self.download.is_some() {
                "ready"
            } else {
                "waiting"
            },
            team: self.team.clone(),
            words: self.words.clone(),
            expires_at: self.expires_at,
            node: self.url.pin().map(|pin| JoinNode {
                origin: self.url.as_str().to_owned(),
                name: self.node_name.clone(),
                node_words: pin.words(),
            }),
        }
    }

    /// Process/lifecycle cleanup cannot revoke a signed membership. Keep the durable
    /// proposal so the same QR can resume with the same keys after unlock/restart.
    pub fn abandon(self) {
        drop(self);
    }

    fn cancel(mut self) -> CoreResult<()> {
        self.download = None;
        if let Some(pending) = self.pending.take() {
            match pending.cancel() {
                Err(apassy::sync::SyncError::StandaloneAuthorityChanged) => {
                    return Err(owner_revocation());
                }
                result => result.map_err(|error| join_error(error.into()))?,
            }
        }
        if let Some(joined) = self.joined.take() {
            if joined.needs_owner_revocation() {
                return Err(owner_revocation());
            }
            joined.cancel();
        }
        // Even a successful cancellation keeps its protected proposal: a delayed
        // owner confirmation must never lead to a replacement writer on retry.
        Ok(())
    }
}

fn owner_revocation() -> CoreError {
    CoreError::new(
        "join_owner_revocation_required",
        "The owner already admitted this iPhone. Remove it on the owner Mac to cancel its access, or scan the same code to resume. Its joining identity is retained on this iPhone.",
    )
}

#[derive(Deserialize)]
struct Start {
    link: Secret,
    #[serde(default)]
    device_name: Option<String>,
    /// The answer key of this iPhone (b64u, X9.63): it goes with the link, so the Mac
    /// that confirms writes the row of this iPhone (relay-questions-v1 section 5.2).
    #[serde(default)]
    answer_key: Option<String>,
}

#[derive(Deserialize)]
struct Finish {
    passphrase: Secret,
}

/// An error of a join, as the iPhone that joins reads it: before the Mac confirms,
/// a refusal of the relay is about the link, not about a device that was removed.
fn join_error(error: CoreError) -> CoreError {
    match error.code {
        "removed" | "not_found" => CoreError::new(
            "link_invalid",
            "This link does not work: it was used, it expired, or it is not valid. Make a new link on the Mac.",
        ),
        _ => error,
    }
}

impl Core {
    pub(super) fn join_call(&self, op: &str, request: &str) -> CoreResult<String> {
        match op {
            "join_start" => {
                let Start {
                    link,
                    device_name,
                    answer_key,
                } = params(request)?;
                let name = device_name
                    .map(|name| name.trim().to_owned())
                    .filter(|name| !name.is_empty())
                    .unwrap_or_else(|| self.device_name.clone());
                let name = match answer_key {
                    Some(key) => super::questions::link_name_with_key(&name, &key)?,
                    None => name,
                };
                Ok(ok(&self.join_start(link.expose(), &name)?))
            }
            "join_poll" => Ok(ok(&self.join_poll()?)),
            "join_cancel" => {
                self.end_join(0)?;
                Ok(ok(&Empty {}))
            }
            "join_finish" => {
                let Finish { passphrase } = params(request)?;
                let entry = self.join_finish(passphrase.expose())?;
                Ok(ok(&super::sync::VaultAnswer { vault: &entry }))
            }
            _ => Err(CoreError::invalid("This call is not known.")),
        }
    }

    /// Give up the join that waits, if any. The relay calls run without the mutex.
    fn end_join(&self, own_work: u64) -> CoreResult<u64> {
        let (joining, generation, uncertain) = {
            let mut slot = guard(&self.join);
            let generation = self.joins.fetch_add(1, Ordering::SeqCst).wrapping_add(1);
            (
                slot.take(),
                generation,
                self.join_working.load(Ordering::SeqCst) > own_work,
            )
        };
        if let Some(joining) = joining {
            joining.cancel()?;
        }
        if uncertain {
            return Err(CoreError::new(
                "join_cancellation_unconfirmed",
                "A joining request is still in flight, so its cancellation could not be confirmed. Retry the same code to resume, or remove this iPhone on the owner Mac. Its protected identity is retained.",
            ));
        }
        Ok(generation)
    }

    /// Lock/suspend has no authority to cancel an owner-admitted writer remotely.
    pub(super) fn suspend_join(&self) {
        let joining = {
            let mut slot = guard(&self.join);
            self.joins.fetch_add(1, Ordering::SeqCst);
            slot.take()
        };
        drop(joining);
    }

    /// Put a join back after a call that ran without the mutex, unless a start or a
    /// cancel came in between: then the join is given up.
    fn put_back(&self, joining: Joining, joins: u64) -> bool {
        let rest = {
            let mut slot = guard(&self.join);
            if self.joins.load(Ordering::SeqCst) == joins
                && self.closes.load(Ordering::SeqCst) == joining.closes
                && slot.is_none()
            {
                *slot = Some(joining);
                None
            } else {
                Some(joining)
            }
        };
        if let Some(joining) = rest {
            joining.abandon();
            return false;
        }
        true
    }

    fn join_start(&self, link: &str, device_name: &str) -> CoreResult<JoinOut> {
        let _starting = self
            .join_starting
            .try_lock()
            .map_err(|_| CoreError::new("busy", "A join is already starting. Try again."))?;
        let _work = JoinWork::new(&self.join_working);
        let closes = self.closes.load(Ordering::SeqCst);
        let initial_generation = self.joins.load(Ordering::SeqCst);
        let paired = PendingJoin::parse_paired(link, DEFAULT_RELAY_URL)?;
        let url = paired.url()?;
        let team_id = link_code_team(&paired.code).unwrap_or_default().to_owned();
        let draft_scope = draft::scope(link, &url, &team_id)?;
        let draft_identity = apassy::sync::sha256_hex(device_name.as_bytes());
        {
            let slot = guard(&self.join);
            if let Some(joining) = slot
                .as_ref()
                .filter(|j| j.draft_scope == draft_scope && j.draft_identity == draft_identity)
            {
                return Ok(joining.view());
            }
        }
        // Persist/load before replacing the current operation or making any request.
        // A locked/missing protected store cannot fall back to a volatile identity.
        let draft = draft::Draft::load(&draft_scope, device_name)?;
        let joins = self.end_join(1)?;
        if joins != initial_generation.wrapping_add(1) {
            return Err(CoreError::new(
                "join_interrupted",
                "The join was interrupted. Scan the same code to resume with its saved identity.",
            ));
        }
        if self.closes.load(Ordering::SeqCst) != closes {
            return Err(CoreError::locked());
        }
        // The join, and the download after it, reach a node through its Connect route
        // when the tailnet does not answer (the transport of this core).
        let pending = PendingJoin::request_standalone_via(
            link,
            DEFAULT_RELAY_URL,
            device_name,
            draft.key,
            draft.writer,
            self.transport.dialer(),
        )
        .map_err(|error| join_error(error.into()))?;
        let joining = Joining {
            draft_scope,
            draft_identity,
            closes,
            url,
            node_name: paired.name.clone(),
            team_id,
            team: pending.team.clone(),
            words: pending
                .safety
                .split_whitespace()
                .map(str::to_owned)
                .collect(),
            expires_at: pending.expires_at,
            pending: Some(pending),
            joined: None,
            download: None,
        };
        let view = joining.view();
        if !self.put_back(joining, joins) {
            return Err(CoreError::new(
                "join_interrupted",
                "The join was interrupted. Scan the same code to resume with its saved identity.",
            ));
        }
        Ok(view)
    }

    fn join_poll(&self) -> CoreResult<JoinOut> {
        let _work = JoinWork::new(&self.join_working);
        // The relay calls run with the join taken out, so `join_cancel` and `info` do
        // not wait for them. A cancel or a new start in between counts in `joins`, and
        // the join of this poll is given up instead of put back.
        let (joining, joins) = {
            let mut slot = guard(&self.join);
            (slot.take(), self.joins.load(Ordering::SeqCst))
        };
        let mut joining = joining
            .ok_or_else(|| CoreError::invalid("No join waits. Scan the code of the Mac again."))?;
        let result = (|| -> CoreResult<()> {
            if joining.download.is_some() {
                return Ok(());
            }
            if joining.joined.is_none() {
                let pending = joining
                    .pending
                    .as_ref()
                    .ok_or_else(|| CoreError::internal("The join has no link."))?;
                match pending.poll().map_err(|error| join_error(error.into()))? {
                    None => return Ok(()),
                    Some(joined) => {
                        joining.pending = None;
                        joining.joined = Some(joined);
                    }
                }
            }
            if let Some(joined) = &joining.joined {
                let work = self.paths.data_dir.join("sync");
                joining.download = Some(joined.download(&work)?);
            }
            Ok(())
        })();
        match result {
            Ok(()) => {
                let view = joining.view();
                if !self.put_back(joining, joins) {
                    return Err(CoreError::new(
                        "join_interrupted",
                        "The join was interrupted. Scan the same code to resume with its saved identity.",
                    ));
                }
                Ok(view)
            }
            // The Mac refused, or the link expired: the join ends.
            Err(error) if error.code == "join_refused" || error.code == "link_invalid" => {
                joining.abandon();
                Err(error)
            }
            Err(error) => {
                self.put_back(joining, joins);
                Err(error)
            }
        }
    }

    fn join_finish(&self, passphrase: &str) -> CoreResult<VaultEntry> {
        let _work = JoinWork::new(&self.join_working);
        // The two key derivations run with the join taken out, as a poll does.
        let (joining, joins) = {
            let mut slot = guard(&self.join);
            (slot.take(), self.joins.load(Ordering::SeqCst))
        };
        let joining = joining.ok_or_else(|| CoreError::invalid("No join waits."))?;
        match self.adopt_joined(&joining, passphrase) {
            Ok(entry) => {
                // The recipient already verified/committed the owner-root handoff;
                // only now are the vault and its selected sync state durable too.
                // A failed cleanup safely retains the same proposal for retry.
                let _ =
                    apassy::sync::standalone_store::platform_pending_delete(&joining.draft_scope);
                self.joins.fetch_add(1, Ordering::SeqCst);
                Ok(entry)
            }
            Err(error) => {
                // A wrong passphrase keeps the download: the owner tries again.
                self.put_back(joining, joins);
                Err(error)
            }
        }
    }

    fn adopt_joined(&self, joining: &Joining, passphrase: &str) -> CoreResult<VaultEntry> {
        let (Some(joined), Some(download)) = (&joining.joined, &joining.download) else {
            return Err(CoreError::invalid(
                "The Mac did not confirm this iPhone yet.",
            ));
        };
        // The vault ID is known after the adoption: adopt into a temporary file, then
        // name it after the vault.
        let token = format!("{}-{}", now(), joining.team_id);
        let temp_file = self.paths.new_vault_file(&token);
        let temp_state = format!("new-{token}");
        let sync_dir = self.paths.data_dir.join("sync");
        let temp_state_file = sync_dir.join(format!("{temp_state}.json"));
        // A node: the pin and the alternatives of the link stay with the sync of the vault.
        let relay = RelaySync::new(
            self.transport.config(
                RelayConfig::in_data_dir(
                    &self.paths.data_dir,
                    &temp_file,
                    joining.url.as_str(),
                    &temp_state,
                )
                .with_url_trust(&joining.url),
            ),
        );
        let (vault, report) = relay.adopt(joined, download, passphrase)?;
        let id = report.identity.vault_id.clone();
        drop(vault);
        let remove_temp = || {
            let _ = fs::remove_file(&temp_file);
            let _ = fs::remove_file(super::sidecar(&temp_file));
            let _ = fs::remove_file(&temp_state_file);
        };
        if !super::config::valid_id(&id) {
            remove_temp();
            return Err(CoreError::new(
                "damaged",
                "The copy has a vault ID that Apassy does not take.",
            ));
        }
        if guard(&self.list).get(&id).is_some() {
            remove_temp();
            return Err(CoreError::invalid("This vault is on this iPhone already."));
        }
        self.close(super::Closing::Switch);
        let file = self.paths.vault_file(&id);
        let renamed = fs::rename(&temp_file, &file)
            .and_then(|()| fs::rename(&temp_state_file, sync_dir.join(format!("{id}.json"))));
        if renamed.is_err() {
            let _ = fs::remove_file(&file);
            remove_temp();
            return Err(CoreError::io());
        }
        let _ = fs::remove_file(super::sidecar(&temp_file));
        // The session of the adoption ends only now. A standalone admission is
        // removed only by an owner-signed revocation, never by dropping this session.
        relay.forget();
        let entry = VaultEntry {
            id,
            name: joining.team.clone(),
            sync_source: None,
            relay_url: Some(report.link.url.clone()),
            team_id: Some(report.link.team_id.clone()),
            device_id: Some(report.link.device_id),
            added_at: now() as i64,
            pin: report.link.pin.clone(),
            alt: report.link.alt.clone(),
            // The name of a pinned link, for "via your Mac": a label, never an authority.
            node_name: report
                .link
                .pin
                .as_ref()
                .and_then(|_| joining.node_name.clone()),
        };
        {
            let mut list = guard(&self.list);
            list.put(entry.clone());
            list.save(&self.paths.data_dir)?;
        }
        self.select_relay()?;
        self.unlock(passphrase, false)?;
        Ok(entry)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordinary_join_rejects_a_legacy_link_before_transport_or_key_creation() {
        let directory = tempfile::tempdir().unwrap();
        let core = Core::new(
            &serde_json::json!({"data_dir": directory.path(), "role": "app"}).to_string(),
        )
        .unwrap();
        let link = format!(
            "https://relay.example.test/link#apassy_lnk_t_7k2m5q4x3c_{}",
            "ab".repeat(32)
        );
        let answer: serde_json::Value = serde_json::from_str(
            &core.call(&serde_json::json!({"op":"join_start", "link":link}).to_string()),
        )
        .unwrap();
        assert_eq!(answer["ok"], false);
        assert_eq!(answer["error"]["code"], "standalone_enrollment_required");
        assert!(guard(&core.join).is_none());
    }

    #[test]
    fn lifecycle_lock_invalidates_inflight_join_without_network_cancellation() {
        let directory = tempfile::tempdir().unwrap();
        let core = Core::new(
            &serde_json::json!({"data_dir": directory.path(), "role": "app"}).to_string(),
        )
        .unwrap();
        let generation = core.joins.load(Ordering::SeqCst);
        core.close(super::super::Closing::Lock);
        assert!(core.joins.load(Ordering::SeqCst) > generation);
        assert!(guard(&core.join).is_none());
        assert_eq!(owner_revocation().code, "join_owner_revocation_required");
    }

    #[test]
    fn explicit_cancel_cannot_claim_success_while_a_join_request_is_inflight() {
        let directory = tempfile::tempdir().unwrap();
        let core = Core::new(
            &serde_json::json!({"data_dir": directory.path(), "role": "app"}).to_string(),
        )
        .unwrap();
        let _work = JoinWork::new(&core.join_working);
        let generation = core.joins.load(Ordering::SeqCst);
        let result: serde_json::Value =
            serde_json::from_str(&core.call(r#"{"op":"join_cancel"}"#)).unwrap();
        assert_eq!(result["ok"], false);
        assert_eq!(result["error"]["code"], "join_cancellation_unconfirmed");
        assert!(core.joins.load(Ordering::SeqCst) > generation);
    }
}
