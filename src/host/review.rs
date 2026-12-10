//! Agent settings that require confirmation after a backup restore.

use serde::Serialize;

use super::Host;
use crate::broker::approvals::{OwnerAction, OwnerProof};
use crate::owner::model::{ModelError, ModelResult};
use crate::owner::owner_store::field_label;
use crate::vault::{EnvDelivery, Vault, VaultResult, providers};

#[derive(Serialize)]
pub struct ReviewSettings {
    pub(crate) digest: String,
    declaration: Option<String>,
    /// The name of the environment variable.
    variable: Option<String>,
    /// What the variable gets, for a second line under the name.
    variable_field: Option<String>,
    connector: Option<String>,
}

impl Host {
    pub fn review_items(&self) -> ModelResult<Vec<(u64, String)>> {
        self.session.items_needing_review()
    }

    pub fn review_settings(&self, id: u64) -> ModelResult<Option<ReviewSettings>> {
        self.vault_rule(|vault| settings(vault, id))
    }

    pub(super) fn confirm_shown_review(
        &self,
        id: u64,
        revision: u64,
        digest: &str,
        proof: OwnerProof,
    ) -> ModelResult<()> {
        self.vault_rule(|vault| {
            if vault.details(id)?.summary.revision != revision
                || settings(vault, id)?.is_none_or(|current| current.digest != digest)
            {
                return Ok(Err(review_conflict()));
            }
            if let Err(refusal) = proof.check(
                &OwnerAction::ChangeItemRules { item_id: id },
                &vault.epoch(),
            ) {
                return Ok(Err(ModelError {
                    code: "owner_check_required",
                    message: refusal.message().into(),
                }));
            }
            vault.confirm_review(id).map(Ok)
        })?
    }
}

pub(super) fn review_conflict() -> ModelError {
    ModelError {
        code: "conflict",
        message: "The agent settings changed. Review them again.".into(),
    }
}

fn settings(vault: &Vault, id: u64) -> VaultResult<Option<ReviewSettings>> {
    if !vault.needs_review(id)? {
        return Ok(None);
    }
    let declaration = vault.declaration(id)?;
    let provider = vault.declaration_provider(id)?;
    let binding = vault.env_binding(id)?;
    let destination = vault.destination(id)?;
    let digest = crate::companion::crypto::sha256_hex(
        &serde_json::to_vec(&(
            vault.epoch(),
            id,
            declaration.as_ref().map(|declaration| {
                (
                    &declaration.project,
                    declaration.environment.as_str(),
                    declaration.risk.as_str(),
                    declaration.scope.as_str(),
                    declaration.reversibility.as_str(),
                    &provider,
                )
            }),
            binding.as_ref().map(|binding| {
                let hosts = match &binding.delivery {
                    EnvDelivery::Value => None,
                    EnvDelivery::Placeholder(hosts) => Some(hosts),
                };
                (&binding.env_name, &binding.field, hosts)
            }),
            destination
                .as_ref()
                .map(|destination| (&destination.profile, &destination.base_url)),
        ))
        .expect("review settings are serializable"),
    );
    let declaration = declaration.map(|declaration| {
        let provider = provider
            .as_deref()
            .and_then(providers::find)
            .map_or_else(String::new, |provider| format!(" · {}", provider.label));
        format!(
            "{} · {} risk · {} · {} · {}{provider}",
            declaration.environment.as_str(),
            declaration.risk.as_str(),
            declaration.scope.as_str(),
            declaration.reversibility.as_str(),
            declaration.project
        )
    });
    let (variable, variable_field) = binding
        .map(|binding| {
            let delivery = binding
                .delivery
                .history_text()
                .map_or_else(String::new, |text| format!(" · {text}"));
            let field = field_label(&binding.field);
            (
                binding.env_name,
                format!("Gets the field {field}{delivery}"),
            )
        })
        .unzip();
    let connector = destination.map(|connector| connector.base_url);
    Ok(Some(ReviewSettings {
        digest,
        declaration,
        variable,
        variable_field,
        connector,
    }))
}
