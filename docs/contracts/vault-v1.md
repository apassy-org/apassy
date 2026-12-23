# Experimental passphrase vault API

Date: 2026-09-16.
Status: experimental backend contract. See [local verification](../operations/vault-verification.md) for measured results and limits.
Schema version 2 (2026-09-25) adds agent, grant, destination, and activity tables. See section 9 of the [broker contract](broker-v0.md). The item API in this document did not change. Item delete also removes the grants and the destination of the item. Restore also revokes all agents.
Schema version 6 (2026-09-26) adds agent token expiry and rotation (goal item P1) and the owner review after a restore (goal item V4). See section 9 of the broker contract, the agent API below, and [backup and restore](../operations/backup-restore.md).
Schema version 7 (2026-09-26) adds the decision log, remembered patterns, and calibrations (goal items B3, B5, ADR 0009) and the wait record of a run that waits for the owner (goal item N3). See [learning](../operations/learning.md). A restore removes all remembered patterns. An unlock gives each wait record without a final entry an activity entry.
Schema version 8 (2026-09-26) adds the provider of a declaration and the outcome of each suggested declaration (goal item B4). See [declarations](../operations/declarations.md). An item delete also removes its outcome record.
Schema version 9 (2026-09-26) adds candidate models, shadow answers, and the history of the active model (goal item B9, tables `model_candidate`, `shadow_decision`, `model_activation`). The migration from 8 to 9 is one transaction. See [the fine-tune](../operations/fine-tune.md) section 9.
Schema version 10 (2026-09-27) adds the change history of each item (`item_event`), the archive (`item_archive`), and the other items of a request with several items (`activity_item`). The history names what changed and never keeps a value: an edit names the fields, a variable its name, a connector its address, and a grant its agent. An item that exists at the migration gets one `tracked` event. An item delete removes its history. A restore adds a `restored` event to each item. The broker refuses a request with an archived item with `item_archived`. The migration from 9 to 10 is one transaction. Custom details of the desktop app are item fields named `x_` and the label in hexadecimal; a hidden detail is a secret field.
Schema version 11 (2026-09-27) adds `env_binding.placeholder_hosts` ([ADR 0011](../adr/0011-run-proxy-placeholders.md)). NULL means the process gets the real value. Text means placeholder mode: one host per line, `host` or `host:port`, 1 to 16 hosts. `set_env_binding` stores the real value mode; `set_env_binding_with` stores either mode. The history detail of a placeholder variable names its hosts. The proxy variable names (`HTTPS_PROXY`, `SSL_CERT_FILE`, and the others in the ADR) cannot be bound. The migration from 10 to 11 is one transaction, and an old variable keeps the real value mode.
Schema version 12 (2026-09-27) adds `agent.see_all`, `exec_grant.any_folder`, and the table `access_request` ([ADR 0012](../adr/0012-agent-visibility-and-access-requests.md)). `catalog` lists each item that is not archived with its plain fields, never a secret field or the notes. `set_exec_grants` changes the grants of several items in one transaction, in a folder or in any folder (`GrantPlace`). `request_access`, `access_requests`, `deny_access_request`, and `open_request_target` handle requests; a grant answers the open request for its agent and item. A revoke removes the requests of the agent, an item delete removes the requests for the item, and a restore removes all requests and turns "see all" off. The migration from 11 to 12 is one transaction, and an old grant keeps its folder.
Schema version 13 (2026-09-28) adds the table `sync_meta` for iCloud sync ([ADR 0014](../adr/0014-icloud-sync.md)): one row with a random vault id (UUID version 4, made at create or at the migration), the sync generation, the device and the time of the last push, and the content digest of the last push. `sync_identity` reads it. `write_sync_copy` raises the generation and copies the file while the vault stays unlocked. `inspect_sync_copy` checks a copy with the passphrase, including the content digest. `adopt_sync_copy` makes a new vault from a checked copy. The migration from 12 to 13 is one transaction. A backup and a restore keep the row.
Schema version 14 (2026-09-28) adds record-level sync ([ADR 0014](../adr/0014-icloud-sync.md), [sync](../operations/sync.md)): `item.uuid`, `item.updated_at` (Unix milliseconds), `item.updated_by` (a device ID), `item.clock` (a version vector), `item_event.uuid`, the tables `sync_tombstone` and `sync_peer` (synced), and `sync_stamp` and `sync_device` (local). SQL triggers keep the time and the device on each change of an item or of its tags, fields, archive state, declaration, variable, or connector, and write a tombstone at a delete. The migration from 13 derives the UUIDs of existing rows from the vault ID, the table, and the row ID, so copies of one vault agree. A pushed copy (`write_sync_copy`) has no local data from `LOCAL_TABLES` (the companion setting has only its disabled default row), no local history event, and the default token lifetime. `merge_from` merges a local copy with the key of the open vault; `take_passphrase_of_copy` rekeys the vault to the passphrase of a copy of the same vault. A restore gives the file a new device ID.
Schema version 15 (2026-10-05) adds the iPhone companion ([ADR 0020](../adr/0020-iphone-companion.md), [companion contract](companion-v1.md)): the tables `companion_setting` (off by default, port 48620), `companion_certificate` (the certificate of the listener and its PKCS#8 private key), and `companion_device` (device ID, name, request key, approval key, pairing time, last seen). `add_companion_device` takes an owner proof for `OwnerAction::PairCompanion` and checks it in the vault session; a vault has at most 5 devices, and a device ID is paired once. Turning the setting on, removing one device, and `reset_companion_pairing` (all devices and the certificate) need no proof. A restore removes all devices and the certificate and turns the setting off. Adoption on another Mac removes all devices and the certificate and resets the setting to its disabled default, even for a raw vault file. The migration from 14 to 15 is one transaction.
Schema version 16 (2026-10-06) adds the device key of relay sync ([ADR 0022](../adr/0022-relay-sync.md), [relay sync contract](relay-sync-v1.md), section 14.3): the local table `relay_device`, one row (`id = 1`) with the relay address, the team ID, the device number on the relay, the P-256 public key (65 bytes, X9.63), the PKCS#8 private key, and the time. It is in `LOCAL_TABLES` (now 22 tables), so a pushed copy never carries it. `relay_device` reads it (the key in a `Zeroizing` buffer; Debug is redacted), `set_relay_device` writes or replaces it and refuses a bad shape with `InvalidInput`, and `remove_relay_device` deletes it. A restore keeps the row: a backup is the owner's own file. An adopted copy has no row, even from a raw vault file. The migration from 15 to 16 is one transaction.
Schema version 24 (2026-11-03) adds the device kind `watch` to the synced table `trusted_device` ([ADR 0039](../adr/0039-apple-watch-access-requests.md), [relay questions contract](relay-questions-v1.md), section 5.2). SQLite cannot change a `CHECK` in place, so the migration from 23 rebuilds the table with `CHECK (kind IN ('mac', 'iphone', 'watch'))` in one transaction: every row, tombstone (`deleted_at`) and column stays, and the indexes and triggers of the table are made again. `TrustedDeviceKind::Watch` stores `watch`; any other kind is still refused. No column or table is added. A merge takes a copy of schema 16 to 23 as before: it has only `mac` and `iphone` rows. A device of schema 23 or older refuses a copy of schema 24 (`UnsupportedSchema`) until it updates.
Schema version 25 (2026-11-03) adds passkey formats and optional passkey fields ([ios-core contract](ios-core-v1.md), section 11.1; `src/vault/passkey.rs`, `src/vault/schema25.rs`). `passkey_format` can also be `es384-pkcs8-v1`, `ed25519-pkcs8-v1`, or `rs256-pkcs8-v1`, each with one normalized PKCS #8 form of its key. The optional reserved fields `passkey_prf_uv` and `passkey_prf_no_uv` (secret, 32 bytes each) keep the PRF secrets of Credential Exchange, and `passkey_large_blob` (secret, raw DEFLATE data) with `passkey_large_blob_size` (plain, decimal) keep the large blob. An optional field with a bad value counts as absent; the passkey still signs. The migration from 24 changes no table, column, or row: only the version marks. A merge takes a copy of schema 16 to 24 as before: its passkeys are ES256 without these fields. A device of schema 24 or older refuses a copy of schema 25 (`UnsupportedSchema`) until it updates, so it never sees a format that it cannot sign with.
Schema version 35 (release A of [ADR 0047](../adr/0047-shared-folders-links-and-people.md): it ships in the release that carries schema 35 and the relay link routes; `src/vault/schema35.rs`) makes folders many-to-many and adds public links. The migration from 34 rebuilds `item_folder` in one transaction with the key `(item_id, folder_uuid)` and the columns `added_at`, `updated_at`, `updated_by`, and `removed_at` (times in Unix milliseconds; a row of schema 34 takes the `updated_at` of its item as `added_at` and `updated_at`, and its `updated_by`), an index on `folder_uuid`, and the bouncer scope triggers of the table again (an update ends the scopes only when the membership changes: `removed_at`, the folder, or the credential); every row stays, live. A credential is in any number of folders, or in none. Each row is one membership with a version of its own, `(updated_at, updated_by)`. A change of a row does not change the version of its credential (schema 35 has no sync triggers on `item_folder`; the synced digest counts the rows, so a folder change is still a change to push), so a folder change on one device and an edit of the credential on another make no conflict copy. A membership that ends keeps its row with `removed_at` (a tombstone, kept like the tombstone of a credential), and an add of the same folder later makes the row live again; only rows without `removed_at` count. Between two copies of schema 35 each row merges on its own, after the credentials and for the credentials that the merge keeps: each row is one register: the later version wins with all its values, `added_at` included, and at the same version a removal wins, so every device has the same rows and the same first folder (by `added_at`, then UUID). So the folders are no part of a conflict of the credential, two removals on two devices both hold, a membership of a folder that another device deleted stays gone, and concurrent moves of one credential from "Work" to "Home" on one device and from "Work" to "Bills" on another leave it in "Home" and "Bills". The content hash of a credential counts its live memberships: with none or one it is the hash of schema 34, so a copy of schema 34 merges without a conflict copy; two or more add a part `v35` with the sorted folder UUIDs. In a copy of schema 34 the one folder is part of the credential, as before: when that folder is one of several live folders here, the credential keeps them; when the version of the copy wins and names another folder or none, the memberships here change to it, as writes with the version of that credential that touch a row only where that version is later than the row's own, so every device writes the same rows and no row's version goes down. A conflict copy gets the live memberships of the version that it keeps. A new, ended, or moved membership ends the bouncer scopes of the credential. A membership of a folder that a device does not have yet stays as it is through every change on that device. The catalog keeps `folder` (the first by `added_at`) and adds `more_folders`. The synced table `public_link` keeps each link of [connect-share-v1](connect-share-v1.md), row by row: `uuid` (primary key), `link_id` (32 lowercase hex, `UNIQUE`), `root_kind` (`item` or `folder`), `root_uuid`, `name`, `key` (the 32-byte link key `K`), `origin` (`https://` and a host, with an optional port of 1 to 5 digits, without user info, a path, a query, a fragment, a backslash, or a space; `http://localhost` and `http://127.0.0.1`, with or without such a port, for tests), `account_id` (the Connect account that made the link), `expires_at` (after `created_at`), `one_time`, `access` (`anyone` or `emails`), `addresses` (the normal forms, one a line, 1 to 20 for `emails` with no blank line, empty for `anyone`; for the owner's list only), `created_at`, `updated_at`, `updated_by`, and `deleted_at` (a revoke). A revoke is a row with `deleted_at`, an empty `key`, and empty `addresses`; the table refuses a revoked row that keeps either. A revoke wins over any edit of the row, also a later one; between two live rows or two revoked rows the later `(updated_at, updated_by)` wins. A link id is held by one row: when rows of two UUIDs hold one `link_id`, the merge keeps a revoked row first, then the smallest UUID, deletes the other row here or does not take it from the copy, and reports the collision. A row of a copy that fails a check of the table is not taken and is reported; the rest of the merge goes on. A device writes a revoke only after Connect answered the revoke of the account in `account_id` with a success (`200`, or `404` for a link of that account, section 4.3 of connect-share-v1). A device of another account in a shared vault lists the link but neither revokes it nor writes a revoke. The API adds `add_item_to_folder`, `remove_item_from_folder`, `item_folders`, `move_item(from, to)`, and `folder_index` (the folders of every credential in one read); `set_item_folder` keeps its meaning (it replaces every folder). Deleting a folder ends only its memberships: each moves to the parent folder, or ends for a folder at the top level. A device of schema 34 or older refuses a copy of schema 35 (`UnsupportedSchema`) until it updates.
Schema version 36 (owner decision D2 of 2026-12-02; `src/vault/schema36.rs`, `src/vault/program_approvals.rs`) adds the local table `program_approval`: the programs of the user that the owner allowed for the captures of an agent ([broker contract](broker-v0.md), section 4c). A row has `agent_id`, `project_key`, `project_label`, `path` (absolute, at most 4096 bytes), `shape` (the known command shape that the question showed, at most 512 bytes), `size`, `sha256` (32 bytes), and `approved_at`, with one row for each agent, project, path, and shape (`UNIQUE`). `remember_program` writes a row or gives it the new content and keeps at most 32 rows for each agent in each project, the newest. `program_check` takes the shape too and answers `Unknown`, `Allowed` (the same size and hash), or `Changed`. `program_approvals` lists the rows of an agent, and `forget_program` removes one row of that agent without an owner proof. A revoke or a delete of the agent removes its rows (triggers), and a restore removes all rows. The table is in `LOCAL_TABLES`: a pushed copy has none of its rows. The migration from 35 creates the empty table in one transaction. A device of schema 35 or older refuses a copy of schema 36 (`UnsupportedSchema`) until it updates, so every device of a vault updates together.
Schema version 37 adds `expires_at` and `unlock_id` to `owner_answer` (ADR 0025, 2026-12-04). The migration from schema 36 sets both columns to NULL for existing rows (Always). A 24-hour answer stores its expiry in Unix seconds. An Until Apassy Locks answer stores a 32-byte fingerprint of the current vault session. The table stays local in sync. A device with schema 36 or earlier returns `UnsupportedSchema` for a schema 37 copy.
Schema version 39 ([ADR 0052](../adr/0052-device-keys-in-the-vault.md); `src/vault/schema39.rs`) adds the local table `device_secret`: the account device key of Apassy Connect and the node master key of this Mac (`name`, `value` of at most 512 bytes, `created_at`). A sync copy has neither the rows nor the table and keeps schema 37.

The owner selected SQLCipher with a master passphrase after the synthetic storage probe passed.
This contract does not permit real-secret use or claim complete P2 acceptance.

## Scope and boundary

The `vault` feature provides an encrypted local backend in `apassy::vault`.
These APIs are trusted-process internals. They are not agent endpoints or an authenticated owner transport.
With `desktop` and `vault` both enabled, the owner vault and item views call this API. Rules, agents, and activity stay in-memory fixtures. A desktop build without `vault` stays the in-memory demo.
No CLI secret output, clipboard operation, network call, or Keychain operation is added.

The backend uses one SQLCipher database for items and metadata. It does not add a plaintext search index.
SQLCipher uses its existing KDF and HMAC settings. No custom cipher, password hash, or weakened KDF is permitted.
The master passphrase is also needed to restore an encrypted backup. Lost passphrases have no bypass or reset path in this phase.
No separate recovery key or automatic Keychain unlock is included.

## Frozen Rust API

All types below are in `apassy::vault`. Use `CredentialKind` from `apassy::contracts`.

```rust
pub struct SecretValue; // private String; new(String), expose(&self) -> &str
// SecretValue: Clone, PartialEq, Eq; Debug is redacted; no public Serialize.
pub struct Field {
    pub name: String,
    pub value: SecretValue,
    pub secret: bool,
}
pub struct ItemDraft {
    pub title: String,
    pub kind: CredentialKind,
    pub notes: String,
    pub tags: Vec<String>,
    pub fields: Vec<Field>,
}
// Field and ItemDraft: Clone and redacted Debug, no public Serialize.
pub struct ItemSummary {
    pub id: u64,
    pub title: String,
    pub kind: CredentialKind,
    pub revision: u64,
}
pub struct FieldSummary { pub name: String, pub secret: bool }
pub struct ItemDetails {
    pub summary: ItemSummary,
    pub notes: String,
    pub tags: Vec<String>,
    pub fields: Vec<FieldSummary>,
}
// Summary and detail types: Debug, Clone, PartialEq, Eq. No field values.
// ItemDetails Debug redacts notes. The notes field remains explicit metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultErrorKind {
    Locked, AlreadyExists, NotFound, Conflict, InvalidInput,
    WrongKeyOrCorrupt, UnsupportedSchema, Busy, Io, Storage,
    Expired, // schema 6: the agent token is older than the token lifetime
}
pub struct VaultError; // Debug + Display + std::error::Error; kind(&self) -> VaultErrorKind
pub type VaultResult<T> = Result<T, VaultError>;
pub struct Vault; // private connection and path; redacted Debug; not Clone or Serialize
impl Vault {
    pub fn create(path: &std::path::Path, passphrase: &str) -> VaultResult<Self>;
    pub fn open(path: &std::path::Path) -> VaultResult<Self>;
    pub fn unlock(&mut self, passphrase: &str) -> VaultResult<()>;
    pub fn lock(&mut self) -> VaultResult<()>;
    pub fn is_locked(&self) -> bool;
    pub fn epoch(&self) -> [u8; 32];
    pub fn add(&mut self, draft: ItemDraft) -> VaultResult<ItemSummary>;
    pub fn update(&mut self, id: u64, expected_revision: u64, draft: ItemDraft) -> VaultResult<ItemSummary>;
    pub fn delete(&mut self, id: u64, expected_revision: u64) -> VaultResult<()>;
    pub fn search(&self, query: &str) -> VaultResult<Vec<ItemSummary>>;
    pub fn details(&self, id: u64) -> VaultResult<ItemDetails>;
    pub fn reveal(&self, id: u64, field_name: &str) -> VaultResult<SecretValue>;
    pub fn backup(&mut self, destination: &std::path::Path) -> VaultResult<()>;
    pub fn restore(backup: &std::path::Path, destination: &std::path::Path, passphrase: &str) -> VaultResult<Self>;
}
```

## Agent token API (schema 6)

```rust
impl Vault {
    pub fn authenticate_agent(&self, token: &str) -> VaultResult<AgentSummary>; // Expired after the lifetime
    pub fn identify_agent(&self, token: &str) -> VaultResult<AgentSummary>;     // also an expired token
    pub fn rotate_agent_token(&mut self, agent_id: u64) -> VaultResult<AgentToken>;
    pub fn token_lifetime_days(&self) -> VaultResult<u32>;                     // default 30
    pub fn set_token_lifetime_days(&mut self, days: u32) -> VaultResult<()>;   // 1 to 365
}
// AgentSummary has token_issued_at and token_expires_at (Unix seconds).
```

## Sync API (schema 13 and 14)

```rust
pub struct SyncIdentity { pub vault_id: String, pub generation: u64, pub pushed_by: String, pub pushed_at: Option<u64> }
pub struct SyncCopy { pub identity: SyncIdentity, pub sha256: [u8; 32], pub content: [u8; 32] }
pub struct AdoptedCopy { pub identity: SyncIdentity, pub content: [u8; 32] }
pub struct SyncScope;             // SyncScope::vault(): every credential, the key of the vault
pub struct MergeReport { pub inserted: usize, pub updated: usize, pub deleted: usize,
    pub conflicts: Vec<ConflictCopy>, pub skipped_variables: Vec<String>,
    pub remote: SyncIdentity, pub remote_content: [u8; 32] }
pub struct ConflictCopy { pub title: String, pub copy_title: String, pub device: String }
pub const LOCAL_TABLES: [&str; 22];      // never in a pushed copy
pub const SYNCED_TABLES: [&str; 13];
impl Vault {
    pub fn sync_identity(&self) -> VaultResult<SyncIdentity>;                                  // unlocked
    pub fn sync_content(&self, scope: &SyncScope) -> VaultResult<[u8; 32]>;                   // unlocked
    pub fn sync_device_id(&self) -> VaultResult<String>;                                       // unlocked
    pub fn write_sync_copy(&mut self, destination: &Path, device: &str) -> VaultResult<SyncCopy>;
    pub fn check_sync_copy(&self, path: &Path, scope: &SyncScope) -> VaultResult<SyncIdentity>;
    pub fn merge_from(&mut self, path: &Path, scope: &SyncScope) -> VaultResult<MergeReport>;
    pub fn take_passphrase_of_copy(&mut self, copy: &Path, passphrase: &str) -> VaultResult<()>;
    pub fn inspect_sync_copy(path: &Path, passphrase: &str) -> VaultResult<SyncIdentity>;
    pub fn adopt_sync_copy(source: &Path, destination: &Path, passphrase: &str) -> VaultResult<(Self, AdoptedCopy)>;
}
pub struct RelayDevice { pub relay_url: String, pub team_id: String, pub device_id: u64,
    pub public_key: Vec<u8>, pub key_pkcs8: Zeroizing<Vec<u8>>, pub created_at: u64 } // schema 16
impl Vault {
    pub fn relay_device(&self) -> VaultResult<Option<RelayDevice>>;                            // unlocked
    pub fn set_relay_device(&mut self, device: &RelayDevice) -> VaultResult<()>;             // replaces the row
    pub fn remove_relay_device(&mut self) -> VaultResult<bool>;
}
```

A copy that does not open with the key of the vault is `WrongKeyOrCorrupt`; one that opens but fails a check is `Damaged`; one of another vault is `OtherVault`. The policy (folders, status, when to sync) is in `apassy::sync`. See [sync](../operations/sync.md).

```rust
impl Vault {
    pub fn items_needing_review(&self) -> VaultResult<Vec<u64>>;
    pub fn needs_review(&self, item_id: u64) -> VaultResult<bool>;
    pub fn confirm_review(&mut self, item_id: u64) -> VaultResult<()>; // NotFound for a missing item
}
```

A token works from its issue time for the token lifetime. A registration and a rotation set the issue time.
A rotation of a revoked agent returns `InvalidInput`. The returned token is the only copy outside the vault.

## Data checks

Creation requires a passphrase of 12 to 1024 UTF-8 bytes. Empty or oversized input is refused.
Creation, unlock, and restore refuse NUL bytes and the reserved leading `x'` or `X'` syntax with `InvalidInput`.
SQLCipher can interpret that syntax as a raw key and bypass password derivation. Other quotes and Unicode text remain permitted.
Draft title: 1 to 128 bytes after trim. Notes: at most 8192 bytes.
At most 32 tags, each 1 to 64 bytes. At most 64 uniquely named fields.
Field names: 1 to 64 bytes, ASCII letters, digits, and underscores. Field values: at most 65536 bytes.
A stored payload must not exceed 1048576 bytes. Reject excessive input, do not truncate it.
The contents of a file are the one exception. See "File contents".

Required fields are case-sensitive:

| Kind | Required fields | Fields that must be marked secret |
| --- | --- | --- |
| ApiKey | `token` | `token` |
| Login | `username`, `password` | `password` |
| SshKey | `private_key` | `private_key`, and `passphrase` when present |
| Database | `host`, `database`, `username`, `password` | `password` |
| Custom | At least one named field | Owner-specified flags |

Required values must not be empty. Extra fields are permitted within the same bounds.
Search is a literal search over title, notes, and tags only. It must not match field values.
Case-insensitive comparison uses Rust Unicode lowercase mapping, not locale-aware comparison or full case folding.
Search returns at most 1000 summaries. If the matching result exceeds that limit, return `InvalidInput`, not a silent partial list.
Invalid draft changes leave the previous item intact. Update and delete require the current revision.
An update cannot change the item category. A different category returns `InvalidInput` without a stored change.
IDs are positive and are not reused after deletion. Revisions increase on item edits, not reveals or searches.

## File contents

The apps store a file (design R9) as a Custom item. The vault adds no kind, column, table, or schema version for it.
One value can be longer than 65536 bytes when all of these are true (`src/vault/types/file_item.rs`):

- The kind is Custom, and the item has no passkey fields.
- The field `service` is not secret, and its value is exactly `File`.
- The value is in the field `file_data`, and that field is secret.
- The value is canonical standard Base64 with padding and without line breaks, of at most 2097152 decoded bytes (2796204 characters).

Each other field of the item keeps the limit of 65536 bytes. The item without its contents keeps the limit of 1048576 bytes.
A `file_data` value of at most 65536 bytes is an ordinary value: the vault does not check its Base64.
`add`, `add_in_folder`, `update`, and a transfer between vaults accept long contents. An update that drops the marker while the contents stay long returns `InvalidInput`, and the stored item does not change.
`add_detected`, `add_detected_all`, and the answers to agent requests refuse them, also with the marker. Imports and the values that an agent writes keep their own limits of at most 65536 bytes.
The contents are a secret field: search, details, history, and Debug never have them. The file name is a hidden detail for the same reason.
The contents of a file never go to a process variable, at any length. `set_env_binding` and `set_env_binding_with` return `InvalidInput` for `file_data` of an item with the marker. A stored binding to it, from an older version or a synced copy, gives no variable.

### File budget

The files of one vault have at most 25165824 bytes (24 MiB) of contents together, counted as stored Base64. That is 18 MiB of decoded files, for example 8 files of exactly 2 MiB.
Each Custom item with the marker and a secret `file_data` counts, also a small file, an archived item, and a conflict copy.
`add`, `add_in_folder`, `update`, and the destination of a transfer check the budget in their write transaction (`check_file_budget`). A write that goes over it returns `InvalidInput` and changes nothing.
A transfer checks the budget of the destination before the owner approves it, and again in the commit. Without room it is refused with `files_full` ([transfer values](vault-transfer.md#failure)), and both vaults stay as they are. The check in the write transaction remains as a backstop. A transfer that finishes an earlier one writes no contents, so the budget never stops it. A storage error stays a storage error.
Contents that do not grow always pass, also in a vault over the budget. So the owner can rename, edit, and shrink each file, and can delete it.
The check asks SQLite for the stored sizes and does not read the contents.

Sync sends the whole vault as one encrypted SQLite file, and the relay and the apps refuse a copy over 64 MiB. Then no change of the vault syncs until the owner deletes items.
The copy has the Base64 as it is, without a second encoding. With the page overhead of SQLCipher (4012 of 4096 bytes hold contents), a full budget takes about 24.5 MiB.
Two devices that each fill the budget before they sync merge into about 49 MiB. That leaves about 15 MiB for all other data.

A merge never checks the budget: a refused merge would stop the sync. The budget changes no table, schema version, or copy format, so other versions read and write the same copies.

Limits that remain:

- The budget is not a guarantee of the 64 MiB. Three or more devices that fill it before they sync, conflict copies, versions without the budget, or many large ordinary items can still go over it.
- `add_detected` and answers to agent requests accept at most 65536 bytes per value and do not check the aggregate budget. Merging duplicates checks the budget before replacing the retained item.
- `InvalidInput` covers multiple causes. The file editors mention the aggregate limit as a possible cause.
- A transfer checks the budget at the commit. The preview does not show the refusal.
- A relay can have a smaller `sync_bytes` than 64 MiB. The vault does not know that value.
- A merge holds the values of both copies in memory, and it accepts a copy without a check of the value sizes.
- Versions up to 0.5.28 keep, sync, and show a file with long contents, but they refuse each edit of that item with `InvalidInput`.

## Storage and lifecycle

Create refuses every existing target. Open does not create a missing file. Both start locked.
Unlock verifies an actual encrypted schema read and the supported schema version before any data API is available.
Missing or wrong keys and damaged encrypted schema return a sanitized error and leave the backend locked.
Repeated unlock must not preserve a connection after a failed passphrase attempt.
Every constructor, lock, and unlock attempt requests a fresh 32-byte epoch from `getrandom::fill`.
Unlock closes the previous connection and changes the epoch before it checks the passphrase. A refused or wrong passphrase ends the previous epoch.
If entropy is unavailable, the operation fails with the connection closed. A new epoch cannot be guaranteed on that error.
Epochs are invalidation data, not authentication tokens. The broker binds each run and each owner approval to the epoch of its first check. See section 4a of the [broker contract](broker-v0.md).

Create and backup use exclusive file creation with Unix mode 0600. Refuse symlink targets.
Hold a nonblocking `std::fs::File::try_lock` on a persistent adjacent `<canonical-db-path>.lock` file for the vault lifetime, including locked state.
New lock files use mode 0600. Do not truncate or remove an existing lock file.
Other instances of this backend must return `Busy` for the same file.
Refuse hard-linked database and lock files to prevent alternate names from bypassing this lock.
Use absolute canonical database paths and disable SQLite URI handling. Relative paths and special SQLite names must identify actual filesystem files.
Database and backup names cannot end in `.lock`, `-journal`, `-wal`, or `-shm`, without regard to ASCII case.
These suffixes belong to lock and SQLite companion files. New targets with existing SQLite companions return `AlreadyExists` before any database write.
Restore accepts only a closed single-file source. Existing source journal, WAL, or SHM files cause `InvalidInput`, without changes to those files.
Backup also refuses remaining source companions after it closes the connection. It checks them before it creates a destination sidecar.
Vault and backup parent directories must permit lock-file creation when the sidecar is absent.
The separate lock file replaces a direct database lock. A local probe showed that the direct lock blocks SQLite writes on this host.
This advisory lock does not isolate an unrestricted same-user process or an arbitrary SQLite client.
Do not claim resistance to hostile parent-directory replacement or all filesystem races.

Use parameterized SQL, immediate write transactions, `temp_store=MEMORY`, and DELETE journal mode.
Set `secure_delete=ON` and verify the value for writable sessions. This does not erase old backups, memory, or filesystem snapshots.
Do not enable extension loading or the plaintext SQLite backup API.
Backup requires an unlocked vault, closes its connection before the encrypted copy, and leaves the source locked, even on copy failure.
Keep the source file lock while copying. Refuse an existing destination and sync the new file.
Restore holds the source lock through validation and copy. An in-use source returns `Busy`.
Restore validates the encrypted source with the supplied passphrase before creating a new destination.
It reserves the destination sidecar before key validation and retains that lock without an unlocked gap.
A refused restore can leave an empty persistent destination sidecar, but it does not create the destination database.
It must not overwrite either source or destination. The restored instance starts locked with a fresh epoch.
In one transaction on the destination, restore revokes every agent, removes every grant and rule, and marks each item with agent settings for an owner review.
Unlock and restore check the encrypted schema, supported `user_version`, expected columns, and database integrity before they succeed.

## Passphrase change (goal item V5)

```rust
impl Vault {
    pub fn change_passphrase(&mut self, current: &str, new: &str) -> VaultResult<()>;
}
```

The vault must be unlocked. `current` must open the file, and `new` follows the create rules. The same passphrase returns `InvalidInput`.
Apassy checks `current` on a second read-only connection. A wrong `current` returns `WrongKeyOrCorrupt` and leaves the vault open and unchanged.
Then Apassy locks the vault, which ends the epoch, and opens a new connection with `current`. That connection verifies the SQLCipher 4 settings and uses DELETE journal mode.
Before the rekey, Apassy refuses a journal, WAL, or SHM file and takes the exclusive lock one time. A reader of another SQLite client then gives `Busy` before a page changes.
`PRAGMA rekey` encrypts every page again in one transaction with the same KDF, HMAC, and page settings. SQLCipher answers "ok" also when that transaction rolls back, so Apassy closes the connection and opens the file with `new` again. That check reads every page and checks its HMAC. On success, the vault stays unlocked on this new connection.
If the check fails, the vault stays locked. Apassy opens the file with `current`. A read-write connection also rolls back a journal that a failed rekey left. `Busy` or `Storage` then means that the old passphrase opens the file. `WrongKeyOrCorrupt` means that neither check passed.
The new passphrase is in a temporary SQL string, as the key is at unlock. A backup keeps the passphrase of its time. The old rollback journal can stay in free disk blocks, in snapshots, and in earlier copies.

## Remaining limits

Passphrases and decrypted data exist in process memory. SQLCipher key setup also makes a temporary SQL string.
Redacted Debug is not memory erasure or a defense against memory inspection, swap, or crash dumps.
A completed file copy is not proof of crash-safe directory-entry persistence or a complete recovery product.
Authenticated reveal, product isolation, and native-code review remain separate gates. Unlock migrates files from schema versions 1 to 7 in one transaction (goal item V6).
Tests use temporary synthetic data only. No real credential or passphrase belongs in repository fixtures or logs.
