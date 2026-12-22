# Sharing operations

All requests include `op`. The table shows the other fields. Unknown fields fail with
`invalid_input`. All results use the standard mac-core-v1 envelope.

| Operation | Request fields | Result |
| --- | --- | --- |
| `folders` | None | `{"folders":[{"uuid":"f1","parent":null,"name":"Work","position":0,"count":12,"link":true}],"max_depth":4,"max_name_bytes":64}` |
| `folder_create` | `{"parent":null,"name":"Work"}` | `{"uuid":"f1"}` |
| `folder_rename` | `{"uuid":"f1","name":"Ops"}` | `{}` |
| `folder_move` | `{"uuid":"f2","parent":"f1"}` | `{}` |
| `folder_delete` | `{"uuid":"f1"}` | `{"moved":3}` |
| `item_folders` | `{"id":12}` | `{"id":12,"folders":[{"uuid":"f2","path":["Work","Billing"]}]}` |
| `folder_items_change` | `{"changes":[{"id":12,"move":{"from":"f1","to":"f2"}}]}`. Use one of `move`, `add` or `remove` per item. `add` and `remove` take a folder UUID. | `{"changed":1,"undo":3}`. `undo` is null if nothing changed. |
| `folder_undo` | `{"undo":3}` | `{}` |
| `links` | `{"target":{"item":12}}`, `{"target":{"folder":"f1"}}` or `{"target":null}` | See link lists below. |
| `links_refresh` | None | `{"state":"checking"}` |
| `link_create` | `{"target":{"item":12},"expires_in":604800,"one_time":false,"emails":null}` | Link attempt. |
| `link_retry` | `{"attempt":4}` | Link attempt with the same number. |
| `link_cancel` | `{"attempt":4}` | `{}` |
| `link_revoke` | `{"uuid":"l1"}` or `{"link_id":"<32 lowercase hex>"}` | Link attempt. |
| `link_attempt` | `{"attempt":4}` | Link attempt. |
| `link_copy` | `{"uuid":"l1"}` | `{"clear_in":120}` |
| `people` | None | See [People of a vault](#people-of-a-vault). |
| `people_refresh` | None | `{}`. The read runs in the background. |
| `people_share` | `{"account_id":"…"}` | Step |
| `people_stop` | `{"account_id":"…"}` | Step |
| `people_accept` | `{"code":"…"}` | Step |
| `people_join` | `{"team_id":"…","owner":"<account ID>"}` | Step |
| `people_confirm` | `{"attempt":4,"matches":true}` | `{}` |
| `people_cancel` | `{"attempt":4}` | `{}` |
| `people_code_copy` | `{"attempt":4}` | `{"clear_in":120}` |

All operations here use the active vault. For a credential of an additional vault, first call
[`multi_vault_activate`](session.md#change-the-active-vault).

Folders can contain other folders. Counts include credentials in subfolders and archived
credentials, as the native credential list does. Each credential counts once. A null parent means the top level. For a credential move, null `from` replaces
all its folder memberships. Null `to` moves the credential to the top level.
Folder deletion moves credentials to the parent. Undo receipts apply to one vault
session and can be used once. If a later folder change prevents Undo, the operation
returns `conflict`.

## Link lists and attempts

`links` returns `account` (`none`, `opening`, `signed_out`, `removed`, or `open`),
`connect`, `links`, and `unknown`. Before the first refresh, `connect` is null.
After a refresh it has `live`, `limit` (number or null), `mail`, `no_links`, and
`asked_at` (Unix seconds). If the relay has no link routes, `no_links` is true.
A refresh checks this result again after 600 seconds.

A row in `links` contains `uuid`, `root` (`kind` and sync `uuid`), `name`,
`created_at`, `expires_at`, `one_time`, `access` (`anyone` or `emails`),
`addresses` (array), `mine`, `state` (`live`, `opened`, `expired`, or
`not_listed`), `opens`, and nullable `last_opened_at`. An all-target list also
returns `unknown`, the links Connect lists without a vault row. Each unknown link
contains `link_id`, dates, `one_time`, `access`, `addresses` (count), `state`,
`opens` and nullable `last_opened_at`.

Attempts contain `attempt`, `action` (`create` or `revoke`), `state`
(`checking`, `sending`, `done`, or `failed`), nullable `outcome`
(`created` or `revoked`), nullable `link` (vault UUID), `retry`,
nullable `code` and nullable `message`. Cancel stops an owner check or
discards an available retry. A request to cancel a send in progress returns
`busy`.

A create needs a fresh owner check with subject `sharing`. A retry of an approved
create sends the same body in the same vault session. Revoke, copy and folder
changes need no owner check. Rust keeps the link key and copies the link text
directly to the pasteboard. Rust clears the pasteboard after 120 seconds or on a
session change if it still contains that copy. The `items` event contains only
topics. It signals folder changes and link updates.

## People of a vault

A person gets synced access to the whole vault through Apassy Connect
([contract](../connect-account-v1.md), section 16). There is no synced access to one folder or one
credential. A public link is a copy, not synced access.

`people` does no network call. It returns:

| Field | Value |
| --- | --- |
| `account` | As in `links`. |
| `scope` | `none` (the vault does not sync with this account), `own` (this account shares it), or `joined` (another account shares it with this one). |
| `checked_at`, `refreshing`, `error` | The time of the last read (`null` before the first one), whether a read runs, and why the last one failed. After a failed read the earlier rows stay: show `error` with them. |
| `people` | Rows with `account_id`, `name` (from the verified device list, can be empty), `hint` (the name at Connect, not verified), `you`, `role` (`owner` or `member`), `state`, and `can_stop`. |
| `invite` | The other people of the family or team: `account_id`, `name`, and `known` (no code is necessary). `null` means not known, or not a vault of this account. |
| `offers` | Vaults that other accounts offer: `team_id`, `owner`, `owner_name`, and nullable `vault_name`. |
| `step` | The current step, or `null`. |

The `state` of a person is `joined`, `not_joined`, `not_accepted`, `reset` (the account changed its
keys and must be verified again), or `unknown` (no read yet).

A step has `attempt`, `action` (`share`, `stop`, `accept`, or `join`), `person`, `state`, and the
nullable `expires_at`, `words`, `device`, `code` (an error code), and `message`.

| `state` | Meaning |
| --- | --- |
| `working` | The core asks Connect. |
| `code` | `share` only. The other person must enter the share code. No reply has the code: `people_code_copy` copies it. |
| `words` | Both people compare `words`. Answer with `people_confirm`. |
| `checking` | The owner check is open. |
| `sending` | The step is sent. `people_cancel` returns `busy`. |
| `done`, `failed` | The end. `failed` has `code` and `message`. |

`share` with a `known` person, `stop`, and `join` have no code and no words. **Each of the four
actions needs a fresh owner check** with subject `sharing` for its exact action. `matches: true` is
not that check: the check comes after it. `matches: false` ends the step with `words_mismatch`, and
nothing is shared. A `join` gives access only; the owner then opens the copy of the vault from
Connect. The end of the vault session cancels the step. One people step or link attempt runs at a
time. People changes send the `connect` event, not `items`.

## Errors

General errors are `invalid_input`, `no_vault`, `locked`, `not_found`,
`exists`, `conflict`, `busy`, `cancelled`, `clipboard_unavailable` and
`internal`. Public link errors also include `origin`, `empty`, `archived`,
`received`, `too_large`, `address_count`, `bad_address`, `link_limit`,
`create_limit`, `mail_unavailable`, `no_links`, `not_saved`, `not_made`,
`not_maker`, `not_confirmed`, `no_account`, `signed_out`, `offline` and
`connect`. An invalid expiry returns `invalid_input`.

The people operations and the `code` of a step use the same codes, and also:

| Code | Cause |
| --- | --- |
| `not_synced` | The vault does not sync with this account. |
| `not_owner` | Another account shares this vault, so only that account can change its people. |
| `not_found` | The person has no access, or the attempt is not in the necessary state. |
| `expired` | The code or the words expired. Start again. |
| `invalid_code` | The code or the offer cannot be used. |
| `words_mismatch` | The words did not match. |
| `plan_required`, `not_in_group` | Connect refused the share. |
