use std::collections::BTreeSet;

use ring::digest;
use rusqlite::{OptionalExtension, TransactionBehavior};

use super::{MAX_CLOUD_AGENT_ITEMS, list_items_in, storage};
use crate::vault::exceptions::view_in;
use crate::vault::sync::hash_value;
use crate::vault::types::{VaultErrorKind, VaultResult, err};
use crate::vault::{Vault, to_public_id, to_sql_id};

#[derive(Debug, serde::Serialize)]
pub struct CloudCredentials {
    pub seen: String,
    pub restricted: bool,
    pub items: Vec<CloudCredential>,
}

#[derive(Debug, serde::Serialize)]
pub struct CloudCredential {
    id: u64,
    name: String,
    kind: String,
    pub(super) chosen: bool,
    pub(super) fixed: bool,
}

pub(crate) struct CloudChanges {
    pub add: Vec<u64>,
    remove: Vec<u64>,
}

impl CloudCredentials {
    pub(crate) fn changes(&self, seen: &str, wanted: &[u64]) -> VaultResult<CloudChanges> {
        if self.seen != seen {
            return Err(err(VaultErrorKind::Conflict));
        }
        if !self.restricted || wanted.len() > MAX_CLOUD_AGENT_ITEMS {
            return Err(err(VaultErrorKind::InvalidInput));
        }
        let mut remaining: BTreeSet<_> = wanted.iter().copied().collect();
        if remaining.len() != wanted.len() {
            return Err(err(VaultErrorKind::InvalidInput));
        }
        let mut add = Vec::new();
        let mut remove = Vec::new();
        for item in &self.items {
            let chosen = remaining.remove(&item.id);
            if chosen == item.chosen {
                continue;
            }
            if item.fixed {
                return Err(err(VaultErrorKind::InvalidInput));
            }
            if chosen {
                add.push(item.id);
            } else {
                remove.push(item.id);
            }
        }
        if !remaining.is_empty() {
            return Err(err(VaultErrorKind::InvalidInput));
        }
        Ok(CloudChanges { add, remove })
    }
}

fn credentials_in(
    conn: &rusqlite::Connection,
    epoch: [u8; 32],
    agent_id: u64,
) -> VaultResult<CloudCredentials> {
    let agent = to_sql_id(agent_id).map_err(|_| err(VaultErrorKind::NotFound))?;
    let identity = conn
        .query_row(
            "SELECT a.name, a.created_at, c.relay_agent_id, c.token_expires_at,
                    c.client_id, c.connected_with, a.see_all
             FROM agent a JOIN cloud_agent c ON c.agent_id = a.id
             WHERE a.id = ?1 AND a.kind = 'cloud' AND a.revoked_at IS NULL",
            [agent],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, Option<String>>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, i64>(6)?,
                ))
            },
        )
        .optional()
        .map_err(storage)?
        .ok_or_else(|| err(VaultErrorKind::NotFound))?;
    let view = view_in(conn, agent)?;
    let mut statement = conn
        .prepare(
            "SELECT item.id, item.title, item.kind,
                    item.id IN (SELECT item_id FROM exec_grant WHERE agent_id = ?1
                                UNION SELECT item_id FROM grant_rule WHERE agent_id = ?1),
                    item.revision, binding.env_name, binding.field, binding.placeholder_hosts,
                    policy.provider, policy.project, policy.environment, policy.risk,
                    policy.scope, policy.reversibility, review.item_id, lease.enabled, cloud.uid
             FROM item
             LEFT JOIN env_binding binding ON binding.item_id = item.id
             LEFT JOIN declaration policy ON policy.item_id = item.id
             LEFT JOIN restore_review review ON review.item_id = item.id
             LEFT JOIN short_lived lease ON lease.item_id = item.id
             LEFT JOIN cloud_item cloud ON cloud.item_id = item.id
             WHERE NOT EXISTS (SELECT 1 FROM item_archive WHERE item_id = item.id)
             ORDER BY item.id",
        )
        .map_err(storage)?;
    let columns = statement.column_count();
    let mut rows = statement.query([agent]).map_err(storage)?;
    let mut items = Vec::new();
    let mut catalog = digest::Context::new(&digest::SHA256);
    while let Some(row) = rows.next().map_err(storage)? {
        let id = to_public_id(row.get(0).map_err(storage)?)?;
        for column in 0..columns {
            hash_value(&mut catalog, row.get_ref(column).map_err(storage)?);
        }
        items.push(CloudCredential {
            id,
            name: row.get(1).map_err(storage)?,
            kind: row.get(2).map_err(storage)?,
            chosen: view.visible(id),
            fixed: !view.restricted || view.never.contains(&id) || row.get(3).map_err(storage)?,
        });
    }
    let snapshot = serde_json::to_vec(&(
        epoch,
        agent,
        identity,
        view.restricted,
        view.listed,
        view.never,
        view.always_ask,
        catalog.finish().as_ref(),
    ))
    .map_err(storage)?;
    Ok(CloudCredentials {
        seen: crate::sync::sha256_hex(&snapshot),
        restricted: view.restricted,
        items,
    })
}

impl Vault {
    pub(crate) fn cloud_credentials(&self, agent_id: u64) -> VaultResult<CloudCredentials> {
        let tx = self.conn_ref()?.unchecked_transaction().map_err(storage)?;
        credentials_in(&tx, self.epoch(), agent_id)
    }

    pub(crate) fn save_cloud_credentials(
        &mut self,
        agent_id: u64,
        seen: &str,
        wanted: &[u64],
    ) -> VaultResult<()> {
        let epoch = self.epoch();
        let tx = self
            .conn_mut()?
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        let current = credentials_in(&tx, epoch, agent_id)?;
        let changes = current.changes(seen, wanted)?;
        let agent = to_sql_id(agent_id)?;
        for item in changes.remove {
            tx.execute(
                "DELETE FROM agent_exception WHERE agent_id = ?1 AND item_id = ?2 AND kind = 'only'",
                (agent, to_sql_id(item)?),
            )
            .map_err(storage)?;
        }
        list_items_in(&tx, agent, &changes.add)?;
        let view = view_in(&tx, agent)?;
        if view.listed.len() > MAX_CLOUD_AGENT_ITEMS
            || current
                .items
                .iter()
                .any(|item| view.visible(item.id) != wanted.contains(&item.id))
        {
            return Err(err(VaultErrorKind::InvalidInput));
        }
        tx.commit().map_err(storage)
    }
}
