//! Explicit, freshly authenticated desktop clipboard disclosure. No socket or agent
//! API calls this adapter, and no secret value enters the request or proof.

use zeroize::Zeroizing;

use super::{OwnerSession, fail, map_err};
use crate::broker::approvals::{OwnerAction, OwnerProof};
use crate::owner::model::ModelResult;
use crate::vault::{Vault, is_passkey_field, is_setup_key_field};

/// Whether the owner can see the field, which is the condition of Reveal and of Copy.
/// Validate the approved snapshot again while holding the same vault lock as the read.
fn disclosable(vault: &Vault, id: u64, field: &str, revision: u64) -> ModelResult<bool> {
    // Reserved passkey material never becomes an ordinary field, even if corrupt
    // metadata marks it as a visible or ordinary secret field.
    if is_passkey_field(field) {
        return Ok(false);
    }
    let meta = vault.details(id).map_err(|_| stale())?;
    if meta.summary.revision != revision {
        return Err(stale());
    }
    let Some(summary) = meta.fields.iter().find(|candidate| candidate.name == field) else {
        return Err(stale());
    };
    if !summary.secret {
        return Ok(false);
    }
    // Only the contents of a file can be longer than a field, and then they are Base64, so
    // not a setup key. The list of actions does not read the megabytes to find that out.
    if vault.is_long_file_contents(id, field).map_err(map_err)? {
        return Ok(true);
    }
    // The canonical predicate applies to every candidate, including ordinary token
    // and password fields. A value read failure cannot make a setup key copyable.
    let value = vault.reveal(id, field).map_err(map_err)?;
    Ok(!is_setup_key_field(field, value.expose()))
}

/// As [`disclosable`], without the contents of a file: the owner previews or exports a
/// file, and its Base64 text never goes to the clipboard.
fn copyable(vault: &Vault, id: u64, field: &str, revision: u64) -> ModelResult<bool> {
    Ok(disclosable(vault, id, field, revision)?
        && !vault.is_file_contents(id, field).map_err(map_err)?)
}

fn stale() -> crate::owner::model::ModelError {
    fail(
        "stale_item",
        "The item changed or is gone. Review it and copy again. Nothing was copied.",
    )
}

impl OwnerSession {
    /// Whether an exact displayed field can be shown to the owner. No value reaches the
    /// view. TOTP setup keys retain their existing Copy Code action.
    ///
    /// The reveal of one field uses this check too (`host::item_edit`), so it is also true
    /// for the contents of a file, which [`OwnerSession::copy_field`] refuses. A view that
    /// offers Copy asks [`OwnerSession::offers_copy`].
    pub fn can_copy_field(&self, id: u64, field: &str, revision: u64) -> bool {
        self.unlocked()
            .and_then(|vault| disclosable(&vault, id, field, revision))
            .unwrap_or(false)
    }

    /// Whether [`OwnerSession::copy_field`] accepts the field: as
    /// [`OwnerSession::can_copy_field`], but never the contents of a file.
    pub fn offers_copy(&self, id: u64, field: &str, revision: u64) -> bool {
        self.unlocked()
            .and_then(|vault| copyable(&vault, id, field, revision))
            .unwrap_or(false)
    }

    /// Release one ordinary secret to the trusted desktop clipboard adapter. A reveal,
    /// code, fill, another field, or another revision proof cannot authorize this read.
    /// The proof is consumed on every outcome; no revealed-state cache is populated.
    pub fn copy_field(
        &mut self,
        id: u64,
        field: &str,
        revision: u64,
        proof: OwnerProof,
    ) -> ModelResult<Zeroizing<String>> {
        let action = OwnerAction::CopyField {
            item_id: id,
            field: field.to_owned(),
            revision,
        };
        let mut vault = self.unlocked_for(proof, &action)?;
        if !copyable(&vault, id, field, revision)? {
            return Err(fail(
                "unsupported_field",
                "This field cannot be copied. Nothing was copied.",
            ));
        }
        let value = vault
            .reveal(id, field)
            .map_err(|_| stale())?
            .into_zeroizing();
        vault.record_reveal(id).map_err(map_err)?;
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;
    use crate::contracts::CredentialKind;
    use crate::vault::{Field, ItemDraft, ItemSummary, SecretValue};

    const PASS: &str = "synthetic copy passphrase";
    const CONTENTS: &str = "file_data";

    fn add(session: &OwnerSession, service: &str, contents: &str) -> ItemSummary {
        let field = |name: &str, value: &str, secret| Field {
            name: name.to_owned(),
            value: SecretValue::new(value.to_owned()),
            secret,
        };
        session
            .with_vault(|vault| {
                vault.add(ItemDraft {
                    title: "Synthetic".to_owned(),
                    kind: CredentialKind::Custom,
                    notes: String::new(),
                    tags: Vec::new(),
                    fields: vec![
                        field("service", service, false),
                        field(CONTENTS, contents, true),
                        field("api_secret", "FAKE-other-secret", true),
                    ],
                })
            })
            .unwrap()
            .unwrap()
    }

    fn copy(
        session: &mut OwnerSession,
        item: &ItemSummary,
        field: &str,
    ) -> ModelResult<Zeroizing<String>> {
        let action = OwnerAction::CopyField {
            item_id: item.id,
            field: field.to_owned(),
            revision: item.revision,
        };
        let proof = OwnerProof::issue_for_test(action, session.epoch().unwrap(), Instant::now());
        session.copy_field(item.id, field, item.revision, proof)
    }

    #[test]
    fn the_contents_of_a_file_are_shown_but_never_copied() {
        let dir = tempfile::tempdir().unwrap();
        let mut session = OwnerSession::new();
        session
            .create_file(&dir.path().join("copy.apassy"), PASS)
            .unwrap();
        session.unlock(PASS).unwrap();

        // One group over the limit of an ordinary field.
        let long = "YWFh".repeat(65_536 / 4 + 1);
        for contents in ["c3ludGhldGlj", long.as_str()] {
            let file = add(&session, "File", contents);
            assert!(session.can_copy_field(file.id, CONTENTS, file.revision));
            assert!(!session.can_copy_field(file.id, CONTENTS, file.revision + 1));
            assert!(!session.offers_copy(file.id, CONTENTS, file.revision));
            let refused = copy(&mut session, &file, CONTENTS).unwrap_err();
            assert_eq!(refused.code, "unsupported_field");
            // Another secret of the file is an ordinary one.
            assert!(session.offers_copy(file.id, "api_secret", file.revision));
            assert!(copy(&mut session, &file, "api_secret").is_ok());
        }

        // The marker does not open a setup key.
        let setup = add(
            &session,
            "File",
            "otpauth://totp/Synthetic?secret=JBSWY3DPEHPK3PXP",
        );
        assert!(!session.can_copy_field(setup.id, CONTENTS, setup.revision));

        // The field name alone decides nothing.
        let other = add(&session, "Files", "FAKE-ordinary-secret");
        assert!(session.offers_copy(other.id, CONTENTS, other.revision));
        let value = copy(&mut session, &other, CONTENTS).unwrap();
        assert!(value.as_str() == "FAKE-ordinary-secret");
    }
}
