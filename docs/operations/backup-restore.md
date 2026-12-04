# Backup and restore

Date: 2026-09-26.
Scope: the encrypted vault file (goal item V4 in [the goal](../goal.md)). Decisions: [ADR 0003](../adr/0003-passphrase-vault.md), [ADR 0004](../adr/0004-agent-path-first.md), [ADR 0010](../adr/0010-closing-open-decisions.md).
Use only synthetic values for tests. The real-secret gate stays BLOCKED.

## Fresh checks for backup, export and tokens (2026-10-31)

[ADR 0030](../adr/0030-owner-check-window.md) requires a fresh local owner
check for an encrypted backup (from Settings or the CLI), CLI decision export,
and registering an agent/issuing its token. A command-line session and the new
owner-check window cannot replace those checks. Restore still verifies the typed
backup passphrase and opens the restored vault locked. This supersedes earlier
wording below that allowed these commands using only an open CLI session.


## 1. What a backup is

- A backup is a closed copy of the encrypted vault file. SQLCipher encrypts it with the passphrase that the vault has at the time of the backup.
- The backup has all items, declarations, environment variables, connectors, agents, grants, rules, and the activity log.
- The backup does not have the lock file (`<vault>.lock`).
- Apassy does not make backups automatically. Apassy does not delete old backups.

## 2. Make a backup

1. Unlock the vault.
2. Open Settings > Vault > Backup, and click "Back up now".
3. In "Backup file", type the full path of a new file. The file must not exist. The name cannot end in `.lock`, `-journal`, `-wal`, or `-shm`.
4. Click "Back up".

Apassy then does these steps:

1. It locks the vault and closes the database connection. Each agent run that waits for you ends with `approval_invalidated`.
2. It refuses the backup if a journal, WAL, or SHM file is next to the vault file.
3. It copies the file to the new path with mode `0600` and syncs the copy.
4. The vault stays locked, also when the copy fails. Unlock it to continue.

Keep backups on a disk that only you can read. The Seatbelt profile for agents (goal item I1) must deny the backup paths.

## 3. Restore a backup

1. Open Settings > Vault > Backup, and click "Restore from a backup". In "Backup file", type the path of the backup file.
2. In "New vault file", type the path of a new file, or leave it empty for the default folder. Apassy does not overwrite a file.
3. In "Passphrase", type the passphrase that the vault had at the time of the backup.
4. Review the notice: phone and Apple Watch approvals will be suspended in the restored vault. Each device needs a fresh owner-confirmed pairing before it can approve remotely. Your saved items and normal offline unlock remain available.
5. Click "Restore".

Apassy then does these steps:

1. It locks the source and the destination with their lock files.
2. It refuses a source with a journal, WAL, or SHM file. Use a closed single-file backup.
3. It checks the passphrase, the cipher settings, the schema version, the columns, and the integrity of the backup. A wrong passphrase or a damaged file does not make the destination file.
4. It copies the backup to the new path.
5. It migrates a backup from an earlier schema version to the current version.
6. In one transaction, it revokes every agent, removes every grant, every rule, and every remembered answer, and marks each item with agent settings for review. Agent settings are a declaration, an environment variable, or a connector.
7. It opens the restored file in the locked state. The restored file is a new vault in the vault list, with the name that you typed, or the name of its file ([several vaults](multiple-vaults.md)). An empty file path puts it in `~/Library/Application Support/Apassy/vaults/`. A vault that was open and unlocked closes after the restore, and its waiting runs end, as at a switch.

## 4. After a restore

Phone and Apple Watch remote approval authority stays suspended, including when restoring a backup made before ML-DSA approval enrollment. Syncing current or delayed device rows does not lift this suspension. Pair each current device again with owner confirmation; only that newly enrolled device becomes authorized. Existing enrollment and revocation records remain in the file, and unrelated membership credentials and item data are preserved.

Standalone relay sync also pauses in a restored file until fresh owner-confirmed writer enrollment completes and the relay's authenticated authority is read back. This applies on the original Mac too: finding the original writer key in protected local storage does not authorize the restored copy. The active original vault, its protected keys, account-backed sync, encrypted contents, and offline unlock are unchanged. A normal sync merge cannot clear the restored file's marker; exporting a migration proposal alone cannot clear it either.

This barrier applies to Apassy's supported **Restore** operation. A raw file clone that bypasses Restore and retains the same protected device state may be indistinguishable from the original; this does not claim raw-clone detection.

The restored vault does not trust the agent authority in the backup. An old or changed backup can have wrong settings. For example, a connector can send the token to another host, or a production item can have a staging declaration.

1. Unlock the restored vault.
2. Find the banner "Review after restore" in All credentials. It has a button for each item that waits for your review.
3. Click the name of an item. Examine the declaration, the environment variable, and the connector in the banner "Review after restore" on its page. Correct them under "Hosts and risk" if necessary.
4. Click "Confirm settings". Do this for each item in the banner.
5. In Agents, connect each agent again with "+" ("Connect an Agent"). Apassy saves the new token in the settings of Claude Code, Codex, and T3 Code. For "Other", put the new token in `APASSY_AGENT_TOKEN` of the MCP configuration of the agent host. The old tokens do not work.
6. There is no access to give again: the bouncer decides each use ([ADR 0025](../adr/0025-low-friction-access.md)). The restore removed your remembered answers and production allowances, so the first uses ask you again. Allow each connector operation again with `apassy grant operation` ([command line](cli.md), section 5).

The restore adds "Restored from a backup" to the history of each credential. An archived credential stays archived.

Until you confirm an item, the broker refuses each run and each connector call with that item. The code is `review_required`. `apassy-mcp` tells the agent to ask you for the review. `apassy_list_access` shows `"owner_review_needed": true` for the item.

## 5. Passphrase and backups

- A backup keeps the passphrase of its time. A change of the passphrase (Settings > Security, "Change passphrase") does not change old backups. To restore an old backup, type the old passphrase.
- If you change the passphrase because it leaked, delete the old backups, or keep them in a place that nobody else can read.
- A lost passphrase makes each backup with that passphrase unrecoverable.

## 6. Tests

Run the tests from the repository root:

```
cargo test --locked --all-features --test it -- owner_vault:: agent_run:: agent_path::
cargo test --locked --features desktop,vault --lib restored_item_shows_the_review_and_confirm_action
```

| Test | What it shows |
| --- | --- |
| `restore_lists_items_for_review_until_the_owner_confirms` (`tests/owner_vault.rs`) | The procedure in the owner session: backup locks the vault, restore opens the new file locked, agents are revoked, the item with settings waits for review, and "Confirm settings" ends the review. |
| `restore_needs_owner_review_before_runs` (`tests/agent_run.rs`) | After the restore, grants and rules are gone and agents are revoked. A run with the restored item gets `review_required`. After the review, the run starts. |
| `restored_connector_waits_for_the_owner_review` (`tests/agent_path.rs`) | A connector call with a restored item gets `review_required` until the review. A second restore marks the item again. A delete removes the mark. |
| `restored_item_shows_the_review_and_confirm_action` (`src/desktop/ui.rs`) | Credentials lists the item. The page of the item shows the settings and "Confirm settings". |
| `delete_item_removes_links_and_restore_revokes_agents` (`tests/agent_path.rs`) | A restore revokes every agent and removes the grants. |
| `backup_restore_passphrase_overwrite_and_source_bytes` (`tests/vault_lifecycle.rs`) | Backup and restore keep all item data, refuse existing targets, and do not change the backup file. |

## 7. Limits

- A completed copy does not prove that the directory entry is safe after a crash.
- Apassy does not encrypt a backup a second time, and it does not check where you store it.
- A backup made while an external SQLite client writes to the vault file is not supported. The advisory lock stops only other Apassy instances.
- The review is a check by you. Apassy cannot know which restored setting is wrong.
