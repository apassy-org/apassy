//! The answering Mac's POST budget, stored inside its SQLCipher vault.

use rusqlite::OptionalExtension;
#[cfg(any(feature = "host", test))]
use rusqlite::{TransactionBehavior, params};

use super::{
    Vault, VaultErrorKind, VaultResult,
    agents::{from_sql_time, to_sql_time},
    types::err,
};
use crate::questions::access_request::VerifiedCard;

pub(crate) const MAX_ATTEMPTS: u8 = 3;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AccessPostStatus {
    Ready,
    Sent(u64),
    LocalReview,
}

impl Vault {
    pub(crate) fn access_post_status(
        &self,
        device: &str,
        card: &VerifiedCard,
    ) -> VaultResult<AccessPostStatus> {
        // Even a new card must fit the SQLite INTEGER used for reservations.
        to_sql_time(card.card.expires_at)?;
        let row: Option<(String, i64, u8, String, Option<i64>)> = self
            .conn_ref()?
            .query_row(
                "SELECT digest, expires_at, attempts, state, sent_at
                 FROM scoped_access_answer_guard WHERE device=?1 AND qid=?2",
                (device, &card.card.qid),
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .optional()
            .map_err(|_| err(VaultErrorKind::Storage))?;
        let Some((digest, expires_at, attempts, state, sent_at)) = row else {
            return Ok(AccessPostStatus::Ready);
        };
        let expires_at = from_sql_time(expires_at)?;
        let sent_at = sent_at.map(from_sql_time).transpose()?;
        if digest != card.digest || expires_at != card.card.expires_at {
            return Ok(AccessPostStatus::LocalReview);
        }
        Ok(match (state.as_str(), sent_at) {
            ("ready", None) if attempts < MAX_ATTEMPTS => AccessPostStatus::Ready,
            ("sent", Some(at)) => AccessPostStatus::Sent(at),
            _ => AccessPostStatus::LocalReview,
        })
    }

    /// Reserve one POST atomically. Only the caller retaining the previously signed
    /// answer in memory can advance a sending reservation. After an interrupted POST
    /// the row stays sending, since the relay may already have accepted the answer.
    #[cfg(any(feature = "host", test))]
    pub(crate) fn reserve_access_post(
        &mut self,
        device: &str,
        card: &VerifiedCard,
        previous: Option<u8>,
        now: u64,
        retry_before: u64,
    ) -> VaultResult<u8> {
        if now >= retry_before || now >= card.card.expires_at {
            return Err(err(VaultErrorKind::InvalidInput));
        }
        let expires_at = to_sql_time(card.card.expires_at)?;
        let tx = self
            .conn_mut()?
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| err(VaultErrorKind::Storage))?;
        let attempt = match previous {
            None => tx.query_row(
                "INSERT INTO scoped_access_answer_guard
                     (device, qid, digest, expires_at, attempts, state)
                 VALUES (?1, ?2, ?3, ?4, 1, 'sending')
                 ON CONFLICT(device, qid) DO UPDATE SET attempts=attempts+1, state='sending'
                 WHERE digest=excluded.digest AND expires_at=excluded.expires_at
                   AND state='ready' AND attempts < ?5
                 RETURNING attempts",
                params![
                    device,
                    &card.card.qid,
                    &card.digest,
                    expires_at,
                    MAX_ATTEMPTS
                ],
                |row| row.get(0),
            ),
            Some(previous) => tx.query_row(
                "UPDATE scoped_access_answer_guard SET attempts=attempts+1
                 WHERE device=?1 AND qid=?2 AND digest=?3 AND expires_at=?4
                   AND state='sending' AND attempts=?5 AND attempts < ?6
                 RETURNING attempts",
                params![
                    device,
                    &card.card.qid,
                    &card.digest,
                    expires_at,
                    previous,
                    MAX_ATTEMPTS
                ],
                |row| row.get(0),
            ),
        }
        .map_err(|_| err(VaultErrorKind::Storage))?;
        tx.commit().map_err(|_| err(VaultErrorKind::Storage))?;
        Ok(attempt)
    }

    #[cfg(any(feature = "host", test))]
    pub(crate) fn finish_access_post(
        &mut self,
        device: &str,
        card: &VerifiedCard,
        attempt: u8,
        status: AccessPostStatus,
    ) -> VaultResult<()> {
        let expires_at = to_sql_time(card.card.expires_at)?;
        let (state, sent_at) = match status {
            AccessPostStatus::Ready => ("ready", None),
            AccessPostStatus::Sent(at) => ("sent", Some(at)),
            AccessPostStatus::LocalReview => ("unconfirmed", None),
        };
        let sent_at = sent_at.map(to_sql_time).transpose()?;
        let changed = self
            .conn_mut()?
            .execute(
                "UPDATE scoped_access_answer_guard SET state=?6, sent_at=?7
                 WHERE device=?1 AND qid=?2 AND digest=?3 AND expires_at=?4
                   AND attempts=?5 AND state='sending'",
                params![
                    device,
                    &card.card.qid,
                    &card.digest,
                    expires_at,
                    attempt,
                    state,
                    sent_at
                ],
            )
            .map_err(|_| err(VaultErrorKind::Storage))?;
        if changed != 1 {
            return Err(err(VaultErrorKind::Storage));
        }
        Ok(())
    }
}
