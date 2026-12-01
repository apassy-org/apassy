//! The Decisions and Agents views of the owner session (ADR 0025 §1, §3f; ADR 0026 §2).
//!
//! The figures of the week, the overview of one agent, the note for the bouncer, the
//! answers to a question that make an agent stricter, the credential requests of agents
//! (ADR 0025 §6), and the suggestions from the use log (ADR 0025 §5). Each method here
//! takes authority away or moves none, so none needs an owner check. Each answer that
//! gives authority (allow once, allow in a project, allow production, a correction toward
//! development, removing an exception) is an `OwnerRequest` and passes the owner check
//! first.
//!
//! - A saved credential request adds a new item, as a paste does: it moves no authority
//!   that an item has, and the bouncer decides each use. No owner check. The item has
//!   the origin of the request (`ask_owner`), so it is not an own item of the agent.
//! - A suggestion that leaves its credential at an environment other than production
//!   makes the bouncer less careful: [`OwnerSession::answer_correction`] refuses it
//!   without a proof. Production, a project, and an ignored suggestion that changes
//!   nothing need none.

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use super::{OwnerSession, OwnerSummary, fail, map_err};
use crate::broker::approvals::{ApprovalQueue, OwnerAction, OwnerProof, StricterAnswer};
use crate::owner::model::ModelResult;
use crate::vault::agent_items::{
    Correction, CorrectionAnswer, CorrectionKind, CorrectionState, CredentialRequest,
    CredentialRequestState, RAISED_FROM_FACT, RequestOutcome,
};
use crate::vault::bouncer_scopes::EvaluationScope;
use crate::vault::detect::Detected;
use crate::vault::exceptions::{AgentException, ExceptionKind, MAX_AGENT_NOTE_BYTES};
pub use crate::vault::overview::{ActionUse, WeekCounts};
use crate::vault::overview::{WEEK, projects_by_use};
use crate::vault::usage::{InteractionKind, ItemUse};
use crate::vault::{AgentSummary, Environment, ItemSummary, Vault, VaultErrorKind};

/// How many uses of one agent the list reads for its count of the week.
const LIST_USES: usize = 500;
/// How many recent uses the agent page shows.
const RECENT_USES: usize = 5;

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// One exception of an agent with its credential, for the agent page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExceptionRow {
    pub exception: AgentException,
    /// `None` when the credential is gone.
    pub item: Option<OwnerSummary>,
}

/// One recent use of an agent, with the name of its credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecentUse {
    pub item_use: ItemUse,
    /// The name of the credential, or "Credential N" when it is gone.
    pub item_name: String,
}

/// What the agent page shows about one agent (ADR 0025 §3f: it shows, it does not
/// configure).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AgentOverview {
    pub uses_this_week: usize,
    /// The kinds of action of its uses this week, the most used first.
    pub actions: Vec<ActionUse>,
    /// The projects of its uses, the most used first.
    pub projects: Vec<String>,
    /// The sentence of the owner for the bouncer. Empty when there is none.
    pub note: String,
    /// The agent sees only the listed credentials ("only these items", ADR 0025 §3f).
    pub restricted: bool,
    /// "Not for this agent", "Always ask for this agent", and the listed items of a
    /// restricted agent, by credential.
    pub exceptions: Vec<ExceptionRow>,
    /// The newest uses, newest first.
    pub recent: Vec<RecentUse>,
}

/// One agent of this Mac with its use, for Decisions: its uses of the week, its
/// projects, and its newest uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentActivity {
    pub agent: AgentSummary,
    pub uses_this_week: usize,
    /// The project labels of its uses, the most used first.
    pub projects: Vec<String>,
    /// The newest uses, newest first.
    pub recent: Vec<RecentUse>,
}

impl OwnerSession {
    /// Each agent of this Mac with its use, for Decisions. It reads at most the newest
    /// [`LIST_USES`] uses of each agent, as the list of Agents does, and keeps the
    /// newest `recent` of them.
    pub fn agents_activity(&self, recent: usize) -> ModelResult<Vec<AgentActivity>> {
        let since = now().saturating_sub(WEEK);
        let rows: Vec<(AgentSummary, Vec<ItemUse>)> = {
            let vault = self.unlocked()?;
            let mut rows = Vec::new();
            for agent in vault.list_agents().map_err(map_err)? {
                let uses = vault.agent_uses(agent.id, LIST_USES).map_err(map_err)?;
                rows.push((agent, uses));
            }
            rows
        };
        if rows.is_empty() {
            return Ok(Vec::new());
        }
        // The vault lock is free again: `search` takes it.
        let items: BTreeMap<u64, String> = self
            .search("")?
            .into_iter()
            .map(|item| (item.id, item.name))
            .collect();
        Ok(rows
            .into_iter()
            .map(|(agent, uses)| AgentActivity {
                uses_this_week: uses.iter().filter(|item_use| item_use.at >= since).count(),
                projects: projects_by_use(
                    uses.iter().map(|item_use| item_use.project_label.as_str()),
                ),
                recent: uses
                    .iter()
                    .take(recent)
                    .map(|item_use| RecentUse {
                        item_name: items.get(&item_use.item_id).map_or_else(
                            || format!("Credential {}", item_use.item_id),
                            Clone::clone,
                        ),
                        item_use: item_use.clone(),
                    })
                    .collect(),
                agent,
            })
            .collect())
    }

    /// Model-evaluation permissions for one credential. These expose no values.
    pub fn evaluation_scopes(&self, item_id: u64) -> ModelResult<Vec<EvaluationScope>> {
        self.unlocked()?.evaluation_scopes(item_id).map_err(map_err)
    }

    /// Revoking permission makes the broker stricter, so no owner check is needed.
    pub fn remove_evaluation_scope(&mut self, id: u64) -> ModelResult<bool> {
        self.unlocked()?
            .remove_evaluation_scope(id)
            .map_err(map_err)
    }

    /// One decision log entry, for "Why" of a past decision in Decisions. Reading it
    /// moves no authority.
    pub fn decision_record(&self, id: u64) -> ModelResult<Option<crate::vault::DecisionRecord>> {
        self.unlocked()?.decision(id).map_err(map_err)
    }

    /// The owner interactions and the automatic decisions of the last 7 days.
    pub fn week_counts(&self) -> ModelResult<WeekCounts> {
        self.unlocked()?.week_counts(now()).map_err(map_err)
    }

    /// The uses, the kinds of action, the projects, the note, and the exceptions of one
    /// agent: the figures of `Vault::agent_facts`, which the feed to the iPhone sends
    /// too (relay-feed-v1).
    pub fn agent_overview(&self, agent_id: u64) -> ModelResult<AgentOverview> {
        let facts = self
            .unlocked()?
            .agent_facts(agent_id, now())
            .map_err(map_err)?;
        // The vault lock is free again: `search` takes it.
        let items: BTreeMap<u64, OwnerSummary> = self
            .search("")?
            .into_iter()
            .map(|item| (item.id, item))
            .collect();
        let recent = facts
            .uses
            .iter()
            .take(RECENT_USES)
            .map(|item_use| RecentUse {
                item_name: items.get(&item_use.item_id).map_or_else(
                    || format!("Credential {}", item_use.item_id),
                    |item| item.name.clone(),
                ),
                item_use: item_use.clone(),
            })
            .collect();
        Ok(AgentOverview {
            uses_this_week: facts.uses_this_week,
            actions: facts.actions,
            projects: facts.projects,
            note: facts.note,
            restricted: facts.restricted,
            recent,
            exceptions: facts
                .exceptions
                .into_iter()
                .map(|exception| ExceptionRow {
                    item: items.get(&exception.item_id).cloned(),
                    exception,
                })
                .collect(),
        })
    }

    /// The uses of one agent in the last 7 days, for the list. It reads at most the
    /// newest [`LIST_USES`].
    pub fn agent_uses_this_week(&self, agent_id: u64) -> ModelResult<usize> {
        let since = now().saturating_sub(WEEK);
        Ok(self
            .unlocked()?
            .agent_uses(agent_id, LIST_USES)
            .map_err(map_err)?
            .iter()
            .filter(|item_use| item_use.at >= since)
            .count())
    }

    /// Save the sentence about an agent (ADR 0025 §3f). It is a hint for the bouncer,
    /// not a limit, so it moves no authority and needs no owner check.
    pub fn set_agent_note(&mut self, agent_id: u64, note: &str) -> ModelResult<()> {
        if note.trim().len() > MAX_AGENT_NOTE_BYTES {
            return Err(fail(
                "invalid_input",
                format!("The note is too long: at most {MAX_AGENT_NOTE_BYTES} bytes."),
            ));
        }
        self.unlocked()?
            .set_agent_note(agent_id, note)
            .map_err(map_err)
    }

    /// Remove a listed credential of a restricted agent ("only these items"). The agent
    /// then no longer sees it: stricter, so no owner check. "Not for this agent" and
    /// "Always ask for this agent" give authority back when they go; they need
    /// `OwnerRequest::RemoveAgentException`.
    pub fn remove_listed_item(&mut self, agent_id: u64, item_id: u64) -> ModelResult<bool> {
        self.unlocked()?
            .remove_agent_exception(agent_id, item_id, ExceptionKind::Only)
            .map_err(map_err)
    }

    /// Deny a waiting question and make its agent stricter (ADR 0025 §3f): "Not for this
    /// agent", "Always ask for this agent", or "Disconnect the agent". No owner check.
    /// `Ok(false)`: the question no longer waits. The vault lock comes first, then the
    /// queue lock, as in the broker.
    pub fn deny_stricter(
        &mut self,
        queue: &ApprovalQueue,
        run_id: u64,
        stricter: StricterAnswer,
    ) -> ModelResult<bool> {
        let mut vault = self.unlocked()?;
        match queue.deny_stricter(run_id, stricter, &mut vault) {
            Ok(done) => Ok(done),
            Err(err) if err.kind() == VaultErrorKind::InvalidInput => Err(fail(
                "invalid_input",
                "Apassy does not know the agent of this question. Nothing changed. Use Deny.",
            )),
            Err(err) => Err(map_err(err)),
        }
    }

    /// Mark a credential as production from a question (ADR 0025 §3): stricter, so no
    /// owner check. The source of the environment becomes the owner, and the answer
    /// counts as a correction.
    pub fn mark_production(&mut self, item_id: u64) -> ModelResult<()> {
        let mut vault = self.unlocked()?;
        vault
            .set_declaration_environment(item_id, Environment::Production)
            .map_err(map_err)?;
        let _ = vault.record_interaction(InteractionKind::Correction, "production", &[item_id]);
        Ok(())
    }

    /// Correct the environment of a credential from a question with `proof` for its
    /// exact question and item (`OwnerAction::QuestionDevelopment`). Toward development the bouncer is
    /// less careful, so the owner check comes first. Acquire vault before queue,
    /// then hold both through exact pending-offer and proof validation and mutation.
    pub fn correct_environment(
        &mut self,
        queue: &ApprovalQueue,
        run: &crate::broker::approvals::PendingRun,
        item_id: u64,
        environment: Environment,
        proof: OwnerProof,
    ) -> ModelResult<()> {
        let no_longer_waiting = || {
            fail(
                "not_waiting",
                "The question no longer offers this correction.",
            )
        };
        let vault = self.unlocked()?;
        if !matches!(
            environment,
            Environment::Development | Environment::Production
        ) {
            return Err(no_longer_waiting());
        }
        queue
            .with_pending_development(run, item_id, || {
                proof
                    .check(
                        &OwnerAction::QuestionDevelopment {
                            run_id: run.id,
                            item_id,
                        },
                        &vault.epoch(),
                    )
                    .map_err(|refusal| fail("owner_check_required", refusal.message()))?;
                Ok::<(), super::super::model::ModelError>(())
            })
            .ok_or_else(no_longer_waiting)??;
        if !queue.classify_and_approve(run, environment, item_id, proof) {
            return Err(no_longer_waiting());
        }
        Ok(())
    }

    // ---- Credential requests (ADR 0025 §6). ----

    /// The open credential requests of agents, oldest first.
    pub fn open_credential_requests(&self) -> ModelResult<Vec<CredentialRequest>> {
        self.unlocked()?.credential_requests(true).map_err(map_err)
    }

    /// Save the credential that the owner pasted for an open request: a new item in
    /// `folder` (a folder UUID; `None`: the top level) with the origin of the request,
    /// then the request is settled with it. The vault stays locked for the app between
    /// both steps, so no other answer comes between them. No owner check: a new item
    /// moves no authority.
    pub fn save_credential_request(
        &mut self,
        request_id: u64,
        detected: &Detected,
        folder: Option<&str>,
    ) -> ModelResult<ItemSummary> {
        let mut vault = self.unlocked()?;
        let request = vault.credential_request(request_id).map_err(map_err)?;
        if request.state != CredentialRequestState::Open {
            return Err(fail(
                "conflict",
                "The request no longer waits. Nothing was saved.",
            ));
        }
        let folder_gone = || fail("not_found", "The folder is gone. Select another folder.");
        if folder.is_none() && request.folder.is_some() {
            // The owner chose the top level, but `save_for_request` takes `None` for the
            // folder of the request: add and settle in two steps under this vault lock.
            let added = vault
                .add_detected(detected, None, Some(&request.origin()))
                .map_err(map_err)?;
            vault
                .settle_credential_request(request_id, RequestOutcome::Saved { item_id: added.id })
                .map_err(map_err)?;
            return Ok(added);
        }
        // Adds and settles in one transaction. The request exists, so `NotFound` is the folder.
        let added = match vault.save_for_request(request_id, std::slice::from_ref(detected), folder)
        {
            Err(err) if err.kind() == VaultErrorKind::NotFound => return Err(folder_gone()),
            other => other.map_err(map_err)?,
        };
        added
            .into_iter()
            .next()
            .ok_or_else(|| fail("storage", "Nothing was saved."))
    }

    /// Save the values that the owner typed for the fields of an open request (ADR 0049):
    /// one item in `folder` (a folder UUID; `None`: the top level) with the origin of the
    /// request and a variable for each field, and the request settled with it, in one
    /// transaction. No owner check: a new item moves no authority.
    pub fn save_credential_request_fields(
        &mut self,
        request_id: u64,
        fields: &[crate::vault::request_fields::RequestField],
        values: &[crate::vault::SecretValue],
        folder: Option<&str>,
    ) -> ModelResult<crate::vault::request_fields::SavedRequest> {
        let mut vault = self.unlocked()?;
        match vault.save_fields_for_request(request_id, fields, values, folder) {
            Err(err) if err.kind() == VaultErrorKind::Conflict => Err(fail(
                "conflict",
                "The request no longer waits. Nothing was saved.",
            )),
            Err(err) if err.kind() == VaultErrorKind::NotFound => Err(fail(
                "not_found",
                "The folder is gone. Select another folder.",
            )),
            Err(err) if err.kind() == VaultErrorKind::InvalidInput => Err(fail(
                "invalid_input",
                "Fill every field. A one-time password link is added in New Credential.",
            )),
            other => other.map_err(map_err),
        }
    }

    /// "Not Now": dismiss an open credential request. The agent gets no credential, so
    /// no owner check.
    pub fn dismiss_credential_request(&mut self, request_id: u64) -> ModelResult<()> {
        match self
            .unlocked()?
            .settle_credential_request(request_id, RequestOutcome::Dismissed)
        {
            Err(err) if err.kind() == VaultErrorKind::Conflict => {
                Err(fail("conflict", "The request no longer waits."))
            }
            other => other.map_err(map_err),
        }
    }

    // ---- Suggestions (ADR 0025 §5). ----

    /// The open corrections with their credential, oldest first. A correction of a
    /// credential that the list does not show (deleted, archived) is left out.
    pub fn open_suggestions(&self) -> ModelResult<Vec<(Correction, OwnerSummary)>> {
        let corrections = self.unlocked()?.corrections(true).map_err(map_err)?;
        if corrections.is_empty() {
            return Ok(Vec::new());
        }
        // The vault lock is free again: `search` takes it.
        let items: BTreeMap<u64, OwnerSummary> = self
            .search("")?
            .into_iter()
            .map(|item| (item.id, item))
            .collect();
        Ok(corrections
            .into_iter()
            .filter_map(|correction| {
                let item = items.get(&correction.item_id)?.clone();
                Some((correction, item))
            })
            .collect())
    }

    /// The environment that `answer` to `correction` gives its credential, if it sets
    /// one: the proposed environment when accepted, and the environment before a raise
    /// ([`RAISED_FROM_FACT`]) when ignored.
    pub fn suggestion_environment(
        correction: &Correction,
        answer: CorrectionAnswer,
    ) -> Option<Environment> {
        match (answer, correction.kind) {
            (CorrectionAnswer::Accepted, CorrectionKind::Environment) => {
                Environment::parse(&correction.proposed).ok()
            }
            (CorrectionAnswer::Accepted, CorrectionKind::Project) => None,
            (CorrectionAnswer::Ignored, _) => correction
                .facts
                .get(RAISED_FROM_FACT)
                .and_then(serde_json::Value::as_str)
                .and_then(|text| Environment::parse(text).ok()),
        }
    }

    /// Whether an answer to correction `correction_id` passes the owner check first.
    /// `chosen`: the owner chose this environment instead of the proposal; it is checked
    /// when it is not production. Otherwise the vault decides
    /// (`Vault::needs_owner_check_for_correction`). With no vault: `true`.
    pub fn answer_needs_check(
        &self,
        correction_id: u64,
        answer: CorrectionAnswer,
        chosen: Option<Environment>,
    ) -> bool {
        self.with_vault(|vault| answer_needs_check(vault, correction_id, answer, chosen))
            .unwrap_or(true)
    }

    /// Answer an open correction of `item_id`. `chosen`: the owner chose this
    /// environment instead of the proposal; the correction is ignored, then the
    /// environment is set as the owner's answer. Returns the environment that the
    /// credential got, if any.
    ///
    /// An answer that leaves the credential at an environment other than production
    /// needs `proof` for its agent settings (`OwnerAction::ChangeItemRules`): without
    /// it the answer is refused and nothing changes.
    pub fn answer_correction(
        &mut self,
        correction_id: u64,
        item_id: u64,
        answer: CorrectionAnswer,
        chosen: Option<Environment>,
        proof: Option<OwnerProof>,
    ) -> ModelResult<Option<Environment>> {
        let checked = proof.is_some();
        let mut vault = match proof {
            Some(proof) => self.unlocked_for(proof, &OwnerAction::ChangeItemRules { item_id })?,
            None => self.unlocked()?,
        };
        let correction = vault
            .item_corrections(item_id)
            .map_err(map_err)?
            .into_iter()
            .find(|correction| {
                correction.id == correction_id && correction.state == CorrectionState::Open
            })
            .ok_or_else(|| {
                fail(
                    "conflict",
                    "The suggestion no longer waits. Nothing changed.",
                )
            })?;
        let result = chosen.or_else(|| Self::suggestion_environment(&correction, answer));
        if !checked && answer_needs_check(&vault, correction_id, answer, chosen) {
            return Err(fail(
                "owner_check_required",
                concat!(
                    "This answer makes the bouncer less careful. It needs ",
                    crate::owner_check!(),
                    "."
                ),
            ));
        }
        vault
            .settle_correction(correction_id, answer)
            .map_err(map_err)?;
        if let Some(environment) = chosen {
            vault
                .set_declaration_environment(item_id, environment)
                .map_err(map_err)?;
        }
        Ok(result)
    }
}

impl OwnerSession {
    /// Save the project answer that the question of a past decision offered (ADR 0046).
    /// `expected` is the [`OwnerAction::RememberAnswer`] that the owner confirmed; the
    /// proof must be for exactly it. The offer is checked again under the proof, and it
    /// must name the same credential, project, action, and codes. Returns the answer's
    /// ID. An answer that exists already is `already_exists`: History never changes it.
    pub fn remember_from_decision(
        &mut self,
        expected: &OwnerAction,
        proof: OwnerProof,
    ) -> ModelResult<u64> {
        let OwnerAction::RememberAnswer {
            decision_id,
            item_id,
            project_key,
            action,
            codes,
            ..
        } = expected
        else {
            return Err(fail("invalid_request", "This is not a remembered answer."));
        };
        let mut vault = self.unlocked_for(proof, expected)?;
        let refused = || {
            fail(
                "conflict",
                "This answer is no longer offered. Answer the next question.",
            )
        };
        let answer = match crate::broker::next_time::later_answer(&vault, *decision_id) {
            Ok(answer) => answer,
            Err(crate::broker::next_time::NotOffered::Covered(_)) => {
                return Err(fail("already_exists", "Already saved."));
            }
            Err(_) => return Err(refused()),
        };
        if answer.item_id != *item_id
            || answer.project.key != *project_key
            || answer.action != *action
            || answer.codes.is_some() != *codes
        {
            return Err(refused());
        }
        crate::broker::next_time::save(&mut vault, &answer, concat!("this ", crate::computer!()))
            .map_err(map_err)
    }
}

/// The owner-check rule of [`OwnerSession::answer_needs_check`] for a vault in hand.
fn answer_needs_check(
    vault: &Vault,
    correction_id: u64,
    answer: CorrectionAnswer,
    chosen: Option<Environment>,
) -> bool {
    match chosen {
        Some(environment) => environment != Environment::Production,
        None => vault.needs_owner_check_for_correction(correction_id, answer),
    }
}
