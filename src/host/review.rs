//! Agent settings that require confirmation after a backup restore.

use serde::Serialize;

use super::Host;
use crate::owner::model::ModelResult;

#[derive(PartialEq, Eq, Serialize)]
pub struct ReviewSettings {
    declaration: Option<String>,
    variable: Option<String>,
    connector: Option<String>,
}

impl Host {
    pub fn review_items(&self) -> ModelResult<Vec<u64>> {
        self.vault_rule(|vault| vault.items_needing_review())
    }

    pub fn review_settings(&self, id: u64) -> ModelResult<Option<ReviewSettings>> {
        if !self.session.needs_review(id)? {
            return Ok(None);
        }
        let form = self.session.declaration_form(id)?;
        let declaration = form.stored.then(|| {
            let provider = form
                .provider
                .as_deref()
                .and_then(crate::vault::providers::find)
                .map_or_else(String::new, |provider| format!(" · {}", provider.label));
            format!(
                "{} · {} risk · {} · {} · {}{provider}",
                form.environment.as_str(),
                form.risk.as_str(),
                form.scope.as_str(),
                form.reversibility.as_str(),
                form.project
            )
        });
        let variable = self.session.env_binding(id)?.map(|binding| {
            let delivery = binding
                .delivery
                .history_text()
                .map_or_else(String::new, |text| format!(" · {text}"));
            format!("{} = {}{delivery}", binding.env_name, binding.field)
        });
        let connector = self
            .session
            .connector(id)?
            .map(|connector| connector.base_url);
        Ok(Some(ReviewSettings {
            declaration,
            variable,
            connector,
        }))
    }
}
