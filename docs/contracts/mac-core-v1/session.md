# Session operations

| Operation | Request fields | Result |
| --- | --- | --- |
| `info` | None | `{"version":"0.5.23","commit":"<short SHA or empty>"}` |
| `vaults` | None | `{"vaults":[{"name":"Personal","path":"/…/Personal.apassy","current":true}],"touch_id":true}` |
| `session` | None | `{"state":"no_vault","vault":null,"touch_id_unlock":false,"unlock_id":null}`. A selected vault has state `locked` or `unlocked` and a `vault` object with `name` and `path`. `unlock_id` is an opaque string while unlocked and `null` otherwise; it changes at each unlock, so a lock and an unlock that one reload reads still differ. Every operation that returns a session has it. |
| `vault_open` | `{"path":"/…"}` | Session |
| `vault_create` | `{"name":"Personal","passphrase":"…","touch_id":false}` | Unlocked session |
| `unlock` | `{"passphrase":"…"}` | Unlocked session, `wrong_passphrase` if the passphrase is incorrect, or `busy` ("Apassy is locking. Try again in a moment.") while a `lock` sends its change |
| `unlock_touch_id` | None | Session, or `cancelled`, `unavailable`, `needs_passphrase`, or `busy` while a `lock` sends its change |
| `lock` | None | Session. For a vault that syncs with a relay, the core first takes the vault out of use (every read answers `locked`, `unlock_id` is `null`), then sends a waiting change for at most 10 seconds without blocking other operations, then locks. A second `lock` meanwhile answers at once with the locked session. A lock by the timer, the sleep of the Mac or the CLI sends nothing: the change goes up after the next unlock. Such a lock during the send locks the vault and ends the send before it returns. |
| `activity` | None | `{}`. Resets the auto-lock idle timer. |
| `window_visibility` | `{"visible":true}` | `{}`. The app sends it when the main window or Settings appears or disappears. While one is visible, the account feed reads shares at most every 5 minutes; otherwise, and when the app never sends it, every 30 minutes. It sends no event. |

`vault_create` requires at least 12 UTF-8 bytes in the passphrase
(`MIN_PASSPHRASE_BYTES`). A passphrase below the minimum returns `invalid_input`.

## Additional vaults

One vault is active. The broker, owner checks, sync, and every operation that changes or
reveals a credential use only the active vault. The one exception is a
[transfer](#transfer-to-another-vault), which has its own owner check. The `multi_vault_*`
operations add vaults that the owner unlocks for reading, for the combined list. No agent can
reach an additional vault, and no reply here has a secret value.

| Operation | Request fields | Result |
| --- | --- | --- |
| `multi_vault_status` | None | Status |
| `multi_vault_unlock` | `{"vault":"<vault ID>","passphrase":"…"}` | Status. The active vault does not change. |
| `multi_vault_activate` | `{"vault":"<vault ID>","unlock_id":"…"}` | Status. See [Change the active vault](#change-the-active-vault). |
| `multi_vault_lock` | `{"vault":"<vault ID>"}` | Status. If this vault is not unlocked, the call is not an error, and the core refuses the result of an unlock that is still running. The active vault returns `invalid_input`; lock it with `lock`. |
| `multi_vault_items` | `query`, optional `kind`, `vault`, `folder`, and `search_generation` | Status, with `items`, `folders`, and `failures` |
| `multi_vault_item` | `{"vault":"<vault ID>","id":12,"unlock_id":"…"}` | The fields of [`item`](items.md), with `vault` and `unlock_id` |

Extra request fields return `invalid_input`. These operations send no event for a change that
they make. Use the status in the reply.

### Status

```json
{"scope":"v1:3f…,v2:9a…","vaults":[
  {"id":"v1","name":"Personal","path":"/…/Personal.apassy","active":true,"state":"unlocked","unlock_id":"3f…"},
  {"id":"v2","name":"Work","path":"/…/Work.apassy","active":false,"state":"unlocked","unlock_id":"9a…"}]}
```

`vaults` has every vault of the vault list, also the locked ones. `id` is the ID in that list;
a rename does not change it. `unlock_id` names one unlock and is `null` while the vault is
locked. For the active vault it is the `unlock_id` of `session`. `scope` is an opaque text that
changes when one of the vaults unlocks or locks. It is empty when all are locked.

### Combined list

Without `vault`, the list has every unlocked vault, and the active vault is one of them.
`folder` includes its subfolders and needs `vault`, because a folder UUID can repeat in another
vault. A higher `search_generation` cancels the searches with a lower one.

```json
{"scope":"…","vaults":[],
 "items":[{"vault":"v1","id":12,"name":"GitHub","kind":"login","service":"github.com","project":"","revision":3,"folders":["f1"]}],
 "folders":[{"vault":"v1","uuid":"f1","parent":null,"name":"Shared","position":0,"path":["Shared"],"count":1}],
 "failures":[{"vault":"v2","code":"internal","message":"Apassy could not read the folders of this vault."}]}
```

The example leaves out the rows of `vaults`. Items are in the order of name, vault, and ID.
**An item ID or a folder UUID alone does not name one record.** Always use it with `vault`.
`folders` of an item has the UUIDs of the folders that hold the item itself; empty means the top
level. The top-level `folders` has all folders of the vaults in the list, also the empty ones.
`count` includes the subfolders and does not depend on the search. `failures` names each unlocked
vault that could not be read. Tell the owner that its credentials are missing.

For `multi_vault_item`, pass the `unlock_id` from the list. The core returns `changed` after that
vault locks, also if it unlocked again. Reveal, copy, edit, a move between folders, and share need
the active vault.

### Change the active vault

`multi_vault_activate` makes an additional vault the active one without its passphrase. Pass the
`unlock_id` that the owner saw. It has no owner check, and the agents of that vault can use it
from then on, so call it only for an explicit choice of the owner. A filter of the list is not one.

For the earlier vault this is a lock: its owner checks, waiting requests, runs, owner window, and
shown values end. The time of auto-lock goes on. The new active vault keeps its `unlock_id`. The
earlier vault stays unlocked as an additional one with a new `unlock_id`. If it cannot, it locks, so
read its state from the reply. The other additional vaults stay unlocked. A running
`multi_vault_unlock` returns `cancelled`. The core sends the `session` event.

After an error the active vault is the same as before, except after `locked`. `vault_open` with the
`path` of a vault also makes it active, but the vault opens locked and all additional vaults lock.

### End of an additional unlock

All additional vaults lock when the active vault session ends for any reason: `lock`, the timer,
sleep, the CLI, a change of the active vault or of its passphrase, or quit. Only
`multi_vault_activate` keeps them. They also lock before
`vault_open`, `open_choose`, and `open_passphrase` run, even if that operation then fails. An
unlock of the active vault does not unlock them again. A vault that leaves the vault list locks too.

### Errors

| Code | Cause |
| --- | --- |
| `no_vault`, `locked` | No active vault is unlocked. `multi_vault_status` and `multi_vault_lock` do not need one. |
| `not_found` | The vault to unlock or activate is not in the list, or the folder or the credential is gone. |
| `changed` | The vault to unlock is already unlocked. For a read or `multi_vault_activate`: the vault is locked, unknown, or has another `unlock_id`. `multi_vault_activate` also returns it for the vault that is active already. Read the list again. |
| `wrong_passphrase` | The passphrase does not open the vault. The vault stays locked. |
| `busy` | Another additional vault is unlocking, or a `lock` sends its change. |
| `synced_copy` | The file is in a folder that sync uses. Open it with [`open_begin`](devices.md). |
| `cancelled` | The active session ended, or a `multi_vault_lock` or `multi_vault_activate` ran during the unlock. A newer search is active. The app quits. |
| `internal` | For `multi_vault_activate`: the vault list could not be saved. |

## Transfer to another vault

These operations move one credential between two unlocked vaults. The active vault can be the
source, the destination, or neither. The values of `preview`, `outcome`, and `failure` are those of
the [transfer contract](../vault-transfer.md). A place is `{"vault":"<vault ID>","unlock_id":"…"}`.

| Operation | Request fields | Result |
| --- | --- | --- |
| `multi_vault_transfer_prepare` | `source` and `destination` (places), `item`, `revision`, and `folder` (a folder UUID of the destination, or `null`) | Attempt |
| `multi_vault_transfer_confirm` | `{"attempt":4,"digest":"…"}` | Attempt |
| `multi_vault_transfer_attempt` | `{"attempt":4}` | Attempt |
| `multi_vault_transfer_cancel` | `{"attempt":4}` | Attempt. `moving` or `done` means that the cancel came too late. |
| `multi_vault_transfer_pending` | `source` and `destination` (places) | `{"pending":[{"item_id":12,"title":"…","revision":3,"copy_id":7}],"failure":null}` |
| `multi_vault_transfer_sync` | None | `{"waiting":[…]}` with one sync record per move still waiting on this Mac |

An attempt has `attempt`, `state`, and the nullable `expires_in` (seconds), `preview`, `outcome`,
`failure`, `sync`, and `error` (`code` and `message`).

| `state` | Meaning |
| --- | --- |
| `preparing` | The core reads the people of both vaults. |
| `ready` | `preview` and `expires_in` are set. The preview is valid for 300 seconds. |
| `checking` | The owner check is open. |
| `verifying` | The owner confirmed. The core reads the people again. |
| `moving` | The commit runs. Nothing stops it. |
| `done` | `outcome` is set. `source_remains` is not a complete move. |
| `failed` | `failure` or `error` is set. |

`prepare` and `confirm` return before their work ends. Read `multi_vault_transfer_attempt` until
the state is `ready`, `done`, or `failed`. The core keeps one attempt. A new `prepare` replaces one
that is `ready` or over, and returns `busy` during the other states. A destination held for an
earlier move can also return `busy`.

**Owner check.** `confirm` always asks for a fresh check with subject `transfer`; the owner window
does not cover it. The check is for the digest, the title, both vault names, and `finishes_earlier`.
Its `attempt` is the number of the attempt, and `item` is `null`. A `confirm` uses the plan up, also
with a wrong digest (`failure` `changed`) and after a check that does not pass. Prepare again then.

**End of an attempt.** Until `moving`, the end of either unlock ends the attempt with the `failure`
`locked` or `changed`. That includes `multi_vault_activate`, which gives the earlier vault a new
`unlock_id`. The core also compares the account, the people, and the sync stores of both vaults
before the commit.

A `failure` can have any code of the transfer contract. An `error` means that a step of the bridge
ended before the commit, so nothing was moved: `cancelled`, `expired` (the preview or the proof is
too old), `locked`, or `internal`. The envelope itself fails with `no_vault`, `locked`,
`not_found` (another attempt number, or a vault that left the list), `busy` (another attempt, another
owner check, or a `lock` that sends its change), `cancelled` (the app quits), or `invalid_input`. If the
reply to `confirm` is lost, read the attempt. If that fails too, handle the result as `unconfirmed`.

`multi_vault_transfer_pending` lists the credentials that an interrupted transfer in this direction
left in both vaults. Prepare the transfer of `item_id` again to finish it. Always check `failure`
first: an empty `pending` with a `failure` does not mean that nothing is left. The core sends the
`items` event after each commit, also after one that failed.

### Sync after a move

The outcome describes the local write. An ended attempt can carry a separate `sync` record.
It is null when both vaults are local. Each record contains the attempt number, the vault IDs,
the state of each side and a nullable message. For example, a locked destination can give

```json
{"attempt":4,"destination":{"vault":"B","state":"waiting"},"source":{"vault":"A","state":"waiting"},"message":"Unlock this vault to sync the move."}
```

`local` means that the vault has no sync. Only `synced` confirms a completed sync. While a side
is `waiting`, keep both vaults open and read `multi_vault_transfer_sync` for updates. The worker
retries failed syncs with a delay of 5 to 60 seconds. If both vaults sync, the source waits for
the destination. This pauses other relay changes to that source too. The hold and the waiting
list live in memory. Quitting the app ends both, so a restart can let a remote device see the
removal before it sees the new copy.
