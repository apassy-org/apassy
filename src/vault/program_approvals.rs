//! The programs that the owner allowed for a capture (owner decision D2 of 2026-12-02,
//! table `program_approval` of schema 36, `schema36.rs`).
//!
//! A row is one program path and one known command shape for one agent in one project,
//! with the size and the SHA-256 of the file that the owner allowed with "Allow This
//! Program". The broker reads it before a capture (`broker::agent_items`): the same
//! path, shape, and content needs no question; another content asks again and says that
//! the program changed; another shape asks as a new one.
//! The owner forgets a row on the page of the agent; that takes authority away and needs
//! no owner check. The table is local: a pushed copy has none of its rows.

use rusqlite::OptionalExtension;

use super::agents::{from_sql_time, now_unix, to_sql_time};
use super::types::{VaultErrorKind, VaultResult, err};
use super::{Vault, to_public_id, to_sql_id};

/// The longest program path that a row keeps, in bytes.
pub const MAX_PROGRAM_PATH_BYTES: usize = 4096;
/// The longest command shape that a row keeps, in bytes.
pub const MAX_PROGRAM_SHAPE_BYTES: usize = 512;
/// The most programs that one agent keeps in one project. The oldest goes first.
pub const MAX_PROGRAMS_PER_PROJECT: usize = 32;

/// One program that the owner allowed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramApproval {
    pub id: u64,
    pub agent_id: u64,
    pub project_key: String,
    pub project_label: String,
    /// The absolute path of the program as the agent's `PATH` found it.
    pub path: String,
    /// The known command shape that the owner allowed, such as `gh auth token`.
    pub shape: String,
    pub size: u64,
    pub sha256: [u8; 32],
    pub approved_at: u64,
}

/// The program content that the owner allowed: its size and its SHA-256.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProgramContent {
    pub size: u64,
    pub sha256: [u8; 32],
}

/// The answer of [`Vault::program_check`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProgramCheck {
    /// No row for this agent, project, path, and shape.
    Unknown,
    /// The owner allowed this content.
    Allowed,
    /// The owner allowed another content of this path.
    Changed,
}

type Row = (i64, i64, String, String, String, String, i64, Vec<u8>, i64);

const COLUMNS: &str =
    "id, agent_id, project_key, project_label, path, shape, size, sha256, approved_at";

fn read_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Row> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
        row.get(7)?,
        row.get(8)?,
    ))
}

fn parse(row: Row) -> VaultResult<ProgramApproval> {
    let (id, agent_id, project_key, project_label, path, shape, size, sha256, approved_at) = row;
    let sha256: [u8; 32] = sha256
        .try_into()
        .map_err(|_| err(VaultErrorKind::Storage))?;
    Ok(ProgramApproval {
        id: to_public_id(id)?,
        agent_id: to_public_id(agent_id)?,
        project_key,
        project_label,
        path,
        shape,
        size: u64::try_from(size).map_err(|_| err(VaultErrorKind::Storage))?,
        sha256,
        approved_at: from_sql_time(approved_at)?,
    })
}

fn storage<E>(_: E) -> super::types::VaultError {
    err(VaultErrorKind::Storage)
}

fn checked_path(path: &str) -> VaultResult<&str> {
    if path.is_empty()
        || path.len() > MAX_PROGRAM_PATH_BYTES
        || !path.starts_with('/')
        || path.contains('\0')
    {
        return Err(err(VaultErrorKind::InvalidInput));
    }
    Ok(path)
}

fn checked_shape(shape: &str) -> VaultResult<&str> {
    if shape.is_empty() || shape.len() > MAX_PROGRAM_SHAPE_BYTES || shape.contains('\0') {
        return Err(err(VaultErrorKind::InvalidInput));
    }
    Ok(shape)
}

impl Vault {
    /// Remember that the owner allowed `content` of the program at `path` with the known
    /// command `shape` for the agent in the project. A row of the same path and shape
    /// takes the new content. Past [`MAX_PROGRAMS_PER_PROJECT`] the oldest row of the
    /// agent in the project goes.
    pub fn remember_program(
        &mut self,
        agent_id: u64,
        project_key: &str,
        project_label: &str,
        path: &str,
        shape: &str,
        content: ProgramContent,
    ) -> VaultResult<()> {
        let agent = to_sql_id(agent_id)?;
        let path = checked_path(path)?;
        let shape = checked_shape(shape)?;
        let size = i64::try_from(content.size).map_err(|_| err(VaultErrorKind::InvalidInput))?;
        let at = to_sql_time(now_unix())?;
        let tx = self
            .conn_mut()?
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(storage)?;
        tx.execute(
            "INSERT INTO program_approval
                 (agent_id, project_key, project_label, path, shape, size, sha256, approved_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT (agent_id, project_key, path, shape) DO UPDATE SET
                 project_label = excluded.project_label, size = excluded.size,
                 sha256 = excluded.sha256, approved_at = excluded.approved_at",
            rusqlite::params![
                agent,
                project_key,
                project_label,
                path,
                shape,
                size,
                content.sha256.as_slice(),
                at
            ],
        )
        .map_err(storage)?;
        tx.execute(
            "DELETE FROM program_approval WHERE agent_id = ?1 AND project_key = ?2 AND id NOT IN (
                 SELECT id FROM program_approval WHERE agent_id = ?1 AND project_key = ?2
                 ORDER BY approved_at DESC, id DESC LIMIT ?3)",
            rusqlite::params![agent, project_key, MAX_PROGRAMS_PER_PROJECT as i64],
        )
        .map_err(storage)?;
        tx.commit().map_err(storage)
    }

    /// Whether the owner allowed `content` of the program at `path` with the known command
    /// `shape` for the agent in the project.
    pub fn program_check(
        &self,
        agent_id: u64,
        project_key: &str,
        path: &str,
        shape: &str,
        content: ProgramContent,
    ) -> VaultResult<ProgramCheck> {
        let agent = to_sql_id(agent_id)?;
        let row = self
            .conn_ref()?
            .query_row(
                &format!(
                    "SELECT {COLUMNS} FROM program_approval
                     WHERE agent_id = ?1 AND project_key = ?2 AND path = ?3 AND shape = ?4"
                ),
                rusqlite::params![agent, project_key, path, shape],
                read_row,
            )
            .optional()
            .map_err(storage)?;
        let Some(approval) = row.map(parse).transpose()? else {
            return Ok(ProgramCheck::Unknown);
        };
        Ok(
            if approval.size == content.size && approval.sha256 == content.sha256 {
                ProgramCheck::Allowed
            } else {
                ProgramCheck::Changed
            },
        )
    }

    /// The programs that the owner allowed for the agent, by project, path, and shape.
    pub fn program_approvals(&self, agent_id: u64) -> VaultResult<Vec<ProgramApproval>> {
        let agent = to_sql_id(agent_id)?;
        let conn = self.conn_ref()?;
        let mut stmt = conn
            .prepare(&format!(
                "SELECT {COLUMNS} FROM program_approval WHERE agent_id = ?1
                 ORDER BY project_label, path, shape, id"
            ))
            .map_err(storage)?;
        let rows = stmt.query_map([agent], read_row).map_err(storage)?;
        let mut approvals = Vec::new();
        for row in rows {
            approvals.push(parse(row.map_err(storage)?)?);
        }
        Ok(approvals)
    }

    /// Forget one program of an agent. It takes authority away and needs no owner check.
    /// Returns false when there was none.
    pub fn forget_program(&mut self, agent_id: u64, id: u64) -> VaultResult<bool> {
        let agent = to_sql_id(agent_id)?;
        let id = to_sql_id(id)?;
        let removed = self
            .conn_mut()?
            .execute(
                "DELETE FROM program_approval WHERE id = ?1 AND agent_id = ?2",
                [id, agent],
            )
            .map_err(storage)?;
        Ok(removed > 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASS: &str = "synthetic-programs-pass";
    const GH: &str = "gh auth token [--hostname VALUE]";

    fn content(byte: u8, size: u64) -> ProgramContent {
        ProgramContent {
            size,
            sha256: [byte; 32],
        }
    }

    fn vault(dir: &tempfile::TempDir) -> (Vault, u64, u64) {
        let mut vault = Vault::create(&dir.path().join("v.db"), PASS).unwrap();
        vault.unlock(PASS).unwrap();
        let (one, _) = vault.register_agent("One").unwrap();
        let (two, _) = vault.register_agent("Two").unwrap();
        (vault, one.id, two.id)
    }

    #[test]
    fn a_program_is_allowed_only_with_its_content_agent_and_project() {
        let dir = tempfile::TempDir::new().unwrap();
        let (mut vault, one, two) = vault(&dir);
        let gh = "/opt/homebrew/bin/gh";
        assert_eq!(
            vault
                .program_check(one, "k1", gh, GH, content(1, 10))
                .unwrap(),
            ProgramCheck::Unknown
        );
        vault
            .remember_program(one, "k1", "shop", gh, GH, content(1, 10))
            .unwrap();
        assert_eq!(
            vault
                .program_check(one, "k1", gh, GH, content(1, 10))
                .unwrap(),
            ProgramCheck::Allowed
        );
        // Another content, size, agent, project, path, or shape.
        let op = "/opt/homebrew/bin/op";
        for (agent, key, path, shape, seen, expected) in [
            (one, "k1", gh, GH, content(2, 10), ProgramCheck::Changed),
            (one, "k1", gh, GH, content(1, 11), ProgramCheck::Changed),
            (two, "k1", gh, GH, content(1, 10), ProgramCheck::Unknown),
            (one, "k2", gh, GH, content(1, 10), ProgramCheck::Unknown),
            (one, "k1", op, GH, content(1, 10), ProgramCheck::Unknown),
            (
                one,
                "k1",
                gh,
                "gh api",
                content(1, 10),
                ProgramCheck::Unknown,
            ),
        ] {
            assert_eq!(
                vault.program_check(agent, key, path, shape, seen).unwrap(),
                expected,
                "{agent} {key} {path}"
            );
        }
        // A new approval of the changed program replaces the row.
        vault
            .remember_program(one, "k1", "shop", gh, GH, content(2, 10))
            .unwrap();
        assert_eq!(
            vault
                .program_check(one, "k1", gh, GH, content(2, 10))
                .unwrap(),
            ProgramCheck::Allowed
        );
        assert_eq!(vault.program_approvals(one).unwrap().len(), 1);
        assert!(vault.program_approvals(two).unwrap().is_empty());
    }

    #[test]
    fn forget_removes_only_the_row_of_that_agent() {
        let dir = tempfile::TempDir::new().unwrap();
        let (mut vault, one, two) = vault(&dir);
        vault
            .remember_program(
                one,
                "k1",
                "shop",
                "/opt/homebrew/bin/gh",
                GH,
                content(1, 10),
            )
            .unwrap();
        let id = vault.program_approvals(one).unwrap()[0].id;
        assert!(!vault.forget_program(two, id).unwrap());
        assert!(vault.forget_program(one, id).unwrap());
        assert!(!vault.forget_program(one, id).unwrap());
        assert!(vault.program_approvals(one).unwrap().is_empty());
    }

    #[test]
    fn a_revoked_agent_loses_its_programs() {
        let dir = tempfile::TempDir::new().unwrap();
        let (mut vault, one, two) = vault(&dir);
        for agent in [one, two] {
            vault
                .remember_program(
                    agent,
                    "k1",
                    "shop",
                    "/opt/homebrew/bin/gh",
                    GH,
                    content(1, 10),
                )
                .unwrap();
        }
        vault.revoke_agent(one).unwrap();
        assert!(vault.program_approvals(one).unwrap().is_empty());
        assert_eq!(vault.program_approvals(two).unwrap().len(), 1);
    }

    #[test]
    fn a_relative_or_empty_path_is_refused_and_old_rows_go_past_the_limit() {
        let dir = tempfile::TempDir::new().unwrap();
        let (mut vault, one, _) = vault(&dir);
        assert_eq!(
            vault
                .remember_program(one, "k1", "shop", "/bin/gh", "", content(1, 1))
                .unwrap_err()
                .kind(),
            VaultErrorKind::InvalidInput
        );
        for path in ["", "gh", "bin/gh", "/bin/g\0h"] {
            assert_eq!(
                vault
                    .remember_program(one, "k1", "shop", path, GH, content(1, 1))
                    .unwrap_err()
                    .kind(),
                VaultErrorKind::InvalidInput,
                "{path:?}"
            );
        }
        for n in 0..=MAX_PROGRAMS_PER_PROJECT {
            vault
                .remember_program(one, "k1", "shop", &format!("/bin/p{n}"), GH, content(1, 1))
                .unwrap();
        }
        let paths: Vec<String> = vault
            .program_approvals(one)
            .unwrap()
            .into_iter()
            .map(|approval| approval.path)
            .collect();
        assert_eq!(paths.len(), MAX_PROGRAMS_PER_PROJECT);
        assert!(!paths.contains(&"/bin/p0".to_owned()), "{paths:?}");
    }
}
