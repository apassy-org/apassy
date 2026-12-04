//! Apply a next-time action. Only a proof for the current vault and exact action can loosen a rule.

use crate::broker::action_kind::ActionKind;
use crate::broker::approvals::{OwnerAction, OwnerProof};
use crate::owner::model::ModelError;
use crate::vault::{Vault, exceptions::ExceptionKind};

use super::past::NextAct;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Loosen {
    RememberAnswer {
        decision_id: u64,
        item_id: u64,
        name: String,
        project: String,
        project_key: String,
        action: ActionKind,
        codes: bool,
    },
    RemoveAgentException {
        agent_id: u64,
        agent_name: String,
        item_id: u64,
        kind: ExceptionKind,
    },
    AlwaysAskOff {
        item_id: u64,
        name: String,
    },
}

impl Loosen {
    pub(crate) fn action(&self) -> OwnerAction {
        match self {
            Self::RememberAnswer {
                decision_id,
                item_id,
                project,
                project_key,
                action,
                codes,
                ..
            } => OwnerAction::RememberAnswer {
                decision_id: *decision_id,
                item_id: *item_id,
                project_label: project.clone(),
                project_key: project_key.clone(),
                action: *action,
                codes: *codes,
            },
            Self::RemoveAgentException {
                agent_id,
                item_id,
                kind,
                ..
            } => OwnerAction::RemoveAgentException {
                agent_id: *agent_id,
                item_id: *item_id,
                kind: *kind,
            },
            Self::AlwaysAskOff { item_id, .. } => {
                OwnerAction::ChangeItemRules { item_id: *item_id }
            }
        }
    }
}

pub(crate) fn tighten(vault: &mut Vault, act: NextAct) -> Result<String, String> {
    match act {
        NextAct::RemoveAnswer { id, title } => remove_answer(vault, id, &title),
        NextAct::Forget(ids) => forget(vault, &ids),
        NextAct::Except {
            agent_id,
            agent,
            item_id,
            item,
            kind,
        } => except(vault, agent_id, &agent, item_id, &item, kind),
        _ => Err("This action is not available for the decision.".to_owned()),
    }
}

fn remove_answer(vault: &mut Vault, id: u64, title: &str) -> Result<String, String> {
    if vault.is_locked() {
        return Err("The vault is locked.".to_owned());
    }
    vault
        .remove_answer(id)
        .map(|_| format!("“{title}” is removed. The bouncer asks again."))
        .map_err(|err| format!("The rule did not change: {err}."))
}

fn forget(vault: &mut Vault, ids: &[u64]) -> Result<String, String> {
    let active: Vec<u64> = vault
        .patterns()
        .unwrap_or_default()
        .into_iter()
        .filter(|pattern| ids.contains(&pattern.id) && !pattern.blocked)
        .map(|pattern| pattern.id)
        .collect();
    if !active.is_empty()
        && active
            .into_iter()
            .all(|id| vault.remove_pattern(id).is_ok())
    {
        Ok("Forgotten. Matching runs ask you again.".to_owned())
    } else {
        Err("The pattern was not removed.".to_owned())
    }
}

fn except(
    vault: &mut Vault,
    agent_id: u64,
    agent: &str,
    item_id: u64,
    item: &str,
    kind: ExceptionKind,
) -> Result<String, String> {
    if vault.is_locked() {
        return Err("The vault is locked.".to_owned());
    }
    vault
        .add_agent_exception(agent_id, item_id, kind)
        .map_err(|err| format!("The rule did not change: {err}."))?;
    Ok(match kind {
        ExceptionKind::Never => format!("{agent} never gets {item}."),
        _ => format!("Each use of {item} by {agent} now asks you."),
    })
}

pub(crate) fn apply(
    vault: &mut Vault,
    loosen: &Loosen,
    proof: OwnerProof,
) -> Result<String, String> {
    if vault.is_locked() {
        return Err("The vault is locked.".to_owned());
    }
    let action = loosen.action();
    proof
        .check(&action, &vault.epoch())
        .map_err(|refusal| refusal.message().to_owned())?;
    match loosen {
        Loosen::AlwaysAskOff { item_id, name } => {
            vault
                .set_always_ask(*item_id, false)
                .map_err(|err| format!("\"Always ask me\" did not change: {err}."))?;
            Ok(format!(
                "\"Always ask me\" is off for {name}. The bouncer decides each use."
            ))
        }
        Loosen::RememberAnswer { .. } => match vault.save_history_answer(&action) {
            Ok(_) => Ok("Saved. Safety rules can still ask.".to_owned()),
            Err(error) => {
                let error = ModelError::from(error);
                if error.code == "already_exists" {
                    Ok(error.message)
                } else {
                    Err(error.message)
                }
            }
        },
        Loosen::RemoveAgentException {
            agent_id,
            agent_name,
            item_id,
            kind,
        } => {
            vault
                .remove_agent_exception(*agent_id, *item_id, *kind)
                .map_err(|err| format!("The exception did not change: {err}."))?;
            Ok(format!(
                "The exception for {agent_name} is removed. The bouncer decides each use."
            ))
        }
    }
}
