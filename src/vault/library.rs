//! Owner library search. Identity values are inspected only in the unlocked vault;
//! no plaintext index or query history is stored.

use std::collections::BTreeMap;

use zeroize::Zeroizing;

use super::types::{MAX_SEARCH_RESULTS, VaultErrorKind, VaultResult, err};
use super::{
    ItemSummary, Vault, kind_from_str, search_metadata, to_public_id, to_public_revision, to_sql_id,
};

impl Vault {
    /// Read the two owner list labels for matching items, in one query.
    pub(crate) fn owner_list_labels(
        &self,
        items: &[ItemSummary],
    ) -> VaultResult<BTreeMap<u64, (String, String)>> {
        if items.is_empty() {
            return Ok(BTreeMap::new());
        }
        let mut labels = BTreeMap::<_, (Option<String>, Option<String>)>::new();
        let storage = |_| err(VaultErrorKind::Storage);
        // The number of parameters is bounded by MAX_SEARCH_RESULTS.
        let ids = items
            .iter()
            .map(|item| to_sql_id(item.id))
            .collect::<VaultResult<Vec<_>>>()?;
        let parameters = vec!["?"; ids.len()].join(", ");
        let sql = format!(
            "SELECT item_id, name, value FROM item_field
             WHERE item_id IN ({parameters}) AND name IN ('service', 'project')
             ORDER BY item_id, rowid"
        );
        let mut stmt = self.conn_ref()?.prepare(&sql).map_err(storage)?;
        let mut rows = stmt
            .query(rusqlite::params_from_iter(ids))
            .map_err(storage)?;
        while let Some(row) = rows.next().map_err(storage)? {
            let id = to_public_id(row.get(0).map_err(storage)?)?;
            let name: String = row.get(1).map_err(storage)?;
            let (service, project) = labels.entry(id).or_default();
            let label = if name == "service" { service } else { project };
            if label.is_none() {
                *label = Some(row.get(2).map_err(storage)?);
            }
        }
        Ok(labels
            .into_iter()
            .map(|(id, (service, project))| {
                (
                    id,
                    (service.unwrap_or_default(), project.unwrap_or_default()),
                )
            })
            .collect())
    }

    /// Search metadata and the visible identity fields `username`, `website`, and
    /// `host`, using the same literal Unicode lowercase matching as [`Vault::search`].
    /// Secret fields, custom fields, passkeys and setup keys never participate. Results
    /// contain only item metadata and are ordered by ID. Requires an unlocked vault.
    pub fn search_identities(&self, query: &str) -> VaultResult<Vec<ItemSummary>> {
        let conn = self.conn_ref()?;
        let mut found: BTreeMap<_, _> = search_metadata(conn, query)?
            .into_iter()
            .map(|item| (item.id, item))
            .collect();
        // All metadata already matches an empty query. Do not read any identities.
        if query.is_empty() {
            return Ok(found.into_values().collect());
        }
        let storage = |_| err(VaultErrorKind::Storage);
        let needle = Zeroizing::new(query.to_lowercase());
        let mut stmt = conn
            .prepare(
                "SELECT i.id, i.title, i.kind, i.revision, f.name, f.value
                 FROM item i JOIN item_field f ON f.item_id = i.id
                 WHERE f.secret = 0 AND f.name IN ('username', 'website', 'host')
                 ORDER BY i.id, f.position",
            )
            .map_err(storage)?;
        let mut rows = stmt.query([]).map_err(storage)?;
        while let Some(row) = rows.next().map_err(storage)? {
            let id = to_public_id(row.get(0).map_err(storage)?)?;
            if found.contains_key(&id) {
                continue;
            }
            let name: String = row.get(4).map_err(storage)?;
            let value = Zeroizing::new(row.get::<_, String>(5).map_err(storage)?);
            if super::is_setup_key_field(&name, &value) {
                continue;
            }
            let normalized = Zeroizing::new(value.to_lowercase());
            if !normalized.contains(needle.as_str()) {
                continue;
            }
            if found.len() >= MAX_SEARCH_RESULTS {
                return Err(err(VaultErrorKind::InvalidInput));
            }
            found.insert(
                id,
                ItemSummary {
                    id,
                    title: row.get(1).map_err(storage)?,
                    kind: kind_from_str(&row.get::<_, String>(2).map_err(storage)?)?,
                    revision: to_public_revision(row.get(3).map_err(storage)?)?,
                },
            );
        }
        Ok(found.into_values().collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contracts::CredentialKind;
    use crate::vault::{Field, ItemDraft, SecretValue};

    #[test]
    fn owner_list_labels_keep_the_first_stored_field_even_if_empty() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault =
            Vault::create(&dir.path().join("vault.apassy"), "synthetic passphrase").unwrap();
        vault.unlock("synthetic passphrase").unwrap();
        let item = vault
            .add(ItemDraft {
                title: "Test key".into(),
                kind: CredentialKind::ApiKey,
                notes: String::new(),
                tags: Vec::new(),
                fields: vec![Field {
                    name: "token".into(),
                    value: SecretValue::new("synthetic token".into()),
                    secret: true,
                }],
            })
            .unwrap();
        let id = to_sql_id(item.id).unwrap();
        for (name, first) in [("service", ""), ("project", "First project")] {
            for (position, value) in [(2, first), (1, "Duplicate")] {
                vault
                    .conn_ref()
                    .unwrap()
                    .execute(
                        "INSERT INTO item_field (item_id, name, value, secret, position)
                         VALUES (?1, ?2, ?3, 0, ?4)",
                        (id, name, value, position),
                    )
                    .unwrap();
            }
            assert_eq!(vault.reveal(item.id, name).unwrap().expose(), first);
        }
        let public_id = item.id;
        let labels = vault.owner_list_labels(&[item]).unwrap();
        assert_eq!(labels[&public_id], (String::new(), "First project".into()));
    }
}
