//! Save the answer offered by a decision after an owner check.

use crate::broker::{approvals::OwnerAction, next_time};
use crate::vault::{Vault, VaultError};

pub(crate) enum RememberError {
    Invalid,
    AlreadySaved,
    Changed,
    Storage(VaultError),
}

impl Vault {
    /// The caller holds the vault lock and has checked the owner proof for this action.
    pub(crate) fn save_history_answer(
        &mut self,
        expected: &OwnerAction,
    ) -> Result<u64, RememberError> {
        let OwnerAction::RememberAnswer {
            decision_id,
            item_id,
            project_key,
            action,
            codes,
            ..
        } = expected
        else {
            return Err(RememberError::Invalid);
        };
        let answer = match next_time::later_answer(self, *decision_id) {
            Ok(answer) => answer,
            Err(next_time::NotOffered::Covered(_)) => return Err(RememberError::AlreadySaved),
            Err(_) => return Err(RememberError::Changed),
        };
        if answer.item_id != *item_id
            || answer.project.key != *project_key
            || answer.action != *action
            || answer.codes.is_some() != *codes
        {
            return Err(RememberError::Changed);
        }
        next_time::save(self, &answer, concat!("this ", crate::computer!()))
            .map_err(RememberError::Storage)
    }
}
