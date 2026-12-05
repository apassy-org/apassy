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

## Errors

General errors are `invalid_input`, `no_vault`, `locked`, `not_found`,
`exists`, `conflict`, `busy`, `cancelled`, `clipboard_unavailable` and
`internal`. Public link errors also include `origin`, `empty`, `archived`,
`received`, `too_large`, `address_count`, `bad_address`, `link_limit`,
`create_limit`, `mail_unavailable`, `no_links`, `not_saved`, `not_made`,
`not_maker`, `not_confirmed`, `no_account`, `signed_out`, `offline` and
`connect`. An invalid expiry returns `invalid_input`.
