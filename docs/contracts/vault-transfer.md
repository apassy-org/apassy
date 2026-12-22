# Vault transfer values

The JSON values for moving one credential to another unlocked vault. The engine is
[`src/vault/transfer.rs`](../../src/vault/transfer.rs); its module text has the steps and the
guarantees. The Mac bridge and the iPhone bridge use the same values.

| Rust, `apassy::vault::transfer::wire` | Swift |
| --- | --- |
| `preview(&TransferPlan) -> serde_json::Value` | `VaultTransferPreview` |
| `outcome(&TransferOutcome) -> serde_json::Value` | `VaultTransferOutcome` |
| `failure(&TransferError) -> serde_json::Value` | `VaultTransferFailure` |

The Swift types are in `VaultTransferWire.swift`, in ApassyMacKit and in the iPhone app
(`Sources/Vault`). The two files MUST stay identical. The fixture
[`wire.json`](../../tests/fixtures/vault-transfer/wire.json) is read by the tests of all three.

This contract has no request, no envelope, and no owner check. Each bridge defines its own:

| | Mac | iPhone |
| --- | --- | --- |
| Calls | [`multi_vault_transfer_*`](mac-core-v1/session.md#transfer-to-another-vault): an attempt that the app reads until it ends | [`vault_transfer_*`](ios-core-v1.md#511b-transfer-to-another-vault-r9): each call waits for its result |
| Owner check | The core does it, with a proof for exactly this plan | The app does it before the commit; the core cannot see it |
| Life of a preview | 300 seconds, one use | 300 seconds, one use |
| Failure before the engine starts | `error` of the attempt, or an error envelope | An error answer |
| List of interrupted transfers | `multi_vault_transfer_pending` | None. Prepare the same credential again and read `finishes_earlier`. |
| Sync after the local write | The attempt has a separate [sync record](mac-core-v1/session.md#sync-after-a-move). `multi_vault_transfer_sync` lists moves waiting for sync. | The app pauses background sync and tries the destination before the source. |

Both bridges read the people of the vaults again after the owner check. If they cannot name everyone,
the failure is `audience`. The iPhone does not read the lists of other accounts, so it always refuses
a vault that another account shares with this one. A folder, iCloud Drive or a standalone relay
cannot attest to all readers. Use local vaults or Connect stores with complete membership data.

## Rules

1. No value holds a field value, notes, or debug text. Names of credentials, fields, folders, people,
   devices, agents, links, vaults, and variables are private data too: show them, and do not log them.
2. The bridge keeps the `TransferPlan`. The app sends back only `digest`, and the owner check MUST be
   for exactly that digest.
3. The app MUST show every entry of `access` and `warnings`. An unknown code in a preview is a decoding
   error, so that nobody confirms a transfer that the app cannot describe.
4. If the app cannot read the reply to a commit, the result is not known. Handle it as `unconfirmed`.
   The same applies to an unknown failure code. `VaultTransferFailure.mayHaveChangedVaults` is `true`
   for both codes; an unreadable reply is for the bridge to handle.

IDs and revisions are JSON numbers, except the `id` of a party, which is always a string.

## Preview

| Field | Value |
| --- | --- |
| `digest` | 64 lowercase hexadecimal characters. Valid for this plan only. |
| `item_id`, `revision` | The credential in the source vault. |
| `title` | The name of the credential. |
| `kind` | `api_key`, `login`, `ssh_key`, `database`, or `custom`. |
| `fields` | Every field that moves: `{"name", "secret"}`. Passkey fields are not in it. |
| `has_passkey`, `archived`, `always_ask` | Booleans. These settings move with the credential. |
| `folder` | The ID of the folder in the destination vault, or `null` for no folder. |
| `folder_path` | The folder names from the top level to `folder`. Empty for no folder. |
| `access` | `{"gains", "keeps", "loses"}`, each a list of parties. |
| `warnings` | A list, see below. |
| `finishes_earlier` | The recovery flag. `true`: an interrupted transfer left the copy in the destination vault, and this one only deletes the source. `folder` is then where the copy is now, not the folder of the request. |

A party is `{"kind", "id", "name", "access"}`.

| `kind` | `id` |
| --- | --- |
| `person` | The account ID. |
| `device` | The ID of a device that syncs the vault. `name` can be empty. |
| `approval_device` | The ID of a trusted device that answers requests. |
| `agent` | The number of the agent in its own vault: the destination in `gains`, the source in `loses`. Agents are never in `keeps`. |

`access` is `reads_vault`, `may_join` (reads the vault after it joins), `answers_requests`,
`bouncer_decides`, `always_ask`, or `archived` (no use while the credential is archived). `keeps` has the
access of the destination vault. A party that loses access keeps what it saw or copied before.

| Warning `code` | Other fields | Meaning |
| --- | --- | --- |
| `same_title` | `count` | Credentials of the destination vault with the same name. |
| `folder_link` | `name`, `expires_at` (Unix seconds) | A public link to a folder can show an old copy until it ends. |
| `shares_end` | `vaults` (names) | The shares of the credential with these shared vaults end. |
| `previous_value_lost` | `field` | The replaced value of this field can be put back now. It does not move and is lost. |

## Outcome

`{"state", "item_id", "uuid"}`. The IDs are those of the credential in the destination vault.

| `state` | Meaning |
| --- | --- |
| `moved` | The source is deleted. |
| `source_remains` | The copy is durable, but the source and its old access are still there. This is not a complete move: say so, and offer the transfer again, which only deletes the source. |

## Failure

`{"code", "message"}` and the fields below. `message` is a fixed English text without private data.

| `code` | Other fields | Meaning |
| --- | --- | --- |
| `locked` | `side` | This vault is locked. |
| `same_vault` | | Both are copies of one vault. |
| `folder_gone` | | The folder is not in the destination vault. |
| `audience` | `side` | The list of the people of this vault is not complete. |
| `refused` | `refusals` | The credential cannot move as it is. |
| `changed` | | The preview is out of date. Prepare again and show the new one. |
| `unconfirmed` | | The result is not known. The credential is in at least one vault. Unlock both, then look for an interrupted transfer as in the table of the bridges. |
| `vault` | `vault_error` | Another vault error. |

`side` is `source` or `destination`. Only `unconfirmed` can leave a change behind.

A refusal is `{"code"}` and the field below. One failure can have several.

| Refusal `code` | Other field |
| --- | --- |
| `unsupported_record`, `unreadable_passkey`, `mirror`, `member_key`, `has_member_keys`, `needs_review`, `conflict_copy`, `has_conflict_copies`, `copy_differs`, `files_full` | |
| `public_links` | `names`: the open links that the owner must revoke first |
| `variable_taken` | `name`: the variable name |
| `passkey_taken` | `title`: the credential of the destination vault with the same passkey |

`files_full`: the credential is a file, and the files of the destination vault would go over their
[budget](vault-v1.md#file-budget). The preview already refuses it, before the owner check. A transfer
with `finishes_earlier` never gets it, because its copy is there already.

`vault_error` is `locked`, `already_exists`, `not_found`, `conflict`, `invalid_input`,
`wrong_key_or_corrupt`, `unsupported_schema`, `busy`, `io`, `storage`, `expired`, `damaged`, or
`other_vault`.

## Changes

The Rust mapping matches every variant of the engine, so a new one does not compile without a code here.
Change the mapping, both Swift files, the fixture, and this page together.
