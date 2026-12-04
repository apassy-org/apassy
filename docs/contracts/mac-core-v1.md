# Mac core C interface

The [C header](../../crates/apassy-mac-core/include/apassy_mac_core.h) defines the four
entry points and two callback types. Swift imports the `ApassyMacCoreFFI` module.

The configuration is `{"data_dir":null,"start_broker":true,"updates":false}`. An absolute `data_dir`
sets the vault registry directory and the directory for the broker, owner, and browser
sockets. A null `data_dir` uses the paths from `HostOptions::default()`.
The optional `updates` field defaults to `false`. With this value, the host skips update
checks and automatic installation at quit.

A call takes `{"op":"…",…}`. It returns `{"ok":true,"result":{…}}` or
`{"ok":false,"error":{"code":"…","message":"…"}}`. The error codes are `invalid_input`,
`no_vault`, `locked`, `wrong_passphrase`, `not_found`, `exists`, `cancelled`, `unavailable`,
and `internal`. Touch ID can also return `needs_passphrase`. See S2 for question errors.
A Rust panic during a call returns `internal`.

## Operations

| Operation | Request fields | Result |
| --- | --- | --- |
| `info` | None | `{"version":"0.5.23","commit":"<short SHA or empty>"}` |
| `vaults` | None | `{"vaults":[{"name":"Personal","path":"/…/Personal.apassy","current":true}],"touch_id":true}` |
| `session` | None | `{"state":"no_vault","vault":null,"touch_id_unlock":false}`. A selected vault has state `locked` or `unlocked` and a `vault` object with `name` and `path`. |
| `vault_open` | `{"path":"/…"}` | Session |
| `vault_create` | `{"name":"Personal","passphrase":"…","touch_id":false}` | Unlocked session |
| `unlock` | `{"passphrase":"…"}` | Unlocked session, or `wrong_passphrase` if the passphrase is incorrect |
| `unlock_touch_id` | None | Session, or `cancelled`, `unavailable`, or `needs_passphrase` |
| `lock` | None | Session |
| `activity` | None | `{}`. Resets the auto-lock idle timer. |
| `items` | `{"query":"","kind":null}`. A non-null kind is `api_key`, `login`, `ssh_key`, `database`, or `custom`. | `{"items":[{"id":12,"name":"Stripe test","kind":"api_key","service":"api.stripe.com","project":"","revision":3}]}` |
| `item` | `{"id":12}` | `{"id":12,"name":"…","kind":"api_key","service":"…","project":"…","notes":"…","username":"","website":"","host":"api.stripe.com","revision":3,"archived":false,"secret_fields":[{"name":"secret","label":"Secret"}],"details":[{"name":"var","label":"Variable","value":"STRIPE_SECRET_KEY","hidden":false,"totp":false}]}`. Secret fields have only a name and a label. Hidden details have `value:null`. |

## Calls and events

Call `apassy_mac_call` off the main thread. The call can block. Use
`apassy_mac_free_string` to erase and free each reply. End all calls before you free
the handle.

The poll thread calls the event callback after it releases the host lock. It passes
JSON such as `{"topics":["session"]}`. `session` covers unlock, lock, and auto-lock.
`items` covers changes such as a sync merge. The other topics are `questions`, `agents`,
`sync`, `updates`, and `settings`. The host checks Touch ID availability and the vault's
Touch ID setting in the background. Read `vaults` again on `settings` and `session` again on
`session`. Copy the event JSON before the callback returns.
Return promptly and schedule calls to the core on another thread. Keep the callback
context valid until `apassy_mac_free` returns.

## Swift transport

`FFITransport` calls the core on a serial dispatch queue. It erases the UTF-8 request buffer after
each call and frees the C reply. Transport failures throw `CoreError.transportFailed`. The core
reports operation errors through the JSON envelope.

The [S1 fixtures](mac-core-v1/fixtures/s1.json) contain synthetic requests and replies. The Swift
tests check the requests and decode the replies. The Rust tests check reply keys and value types
against the fixtures with a real core and a temporary vault.

## S2 request panel

| Operation | Request fields | Result |
| --- | --- | --- |
| `questions` | None | A snapshot with `broker`, `vault`, `questions`, `closed`, and `attempt`. |
| `question_answer` | `id`, `view`, `answer` (`deny`, `once`, or `in_project`), optional `scope` and `auto`. | `{"state":"done","outcome":"denied"}` or `{"state":"checking","attempt":1}`. The call returns before the owner check completes. |
| `question_later` | None | `{}`. Cancels the active panel check. The request keeps its original deadline. |
| `owner_check_finish` | `check_id`, `outcome`, and `passphrase` for the `passphrase` outcome. | `{}` or `not_found` if the check ID or reply method does not match the active check. The call does not acquire the host lock. |

A question snapshot has these fields.

- `broker` is a boolean. `vault` is `unlocked` or `locked`. A core without a selected vault reports `locked`.
- `questions` lists the local broker queue in the order the panel first saw the requests. Within a batch, the shortest time left comes first. `position` starts at 1. `count` is the number of questions in the snapshot.
- Each question has `id`, `view`, `position`, `count`, `agent`, `credentials`, `title`, `project`, `project_text`, `action`, `hosts`, `reason`, `why`, `command`, `production`, `cloud`, `flags`, `answers`, `default_once`, `fresh`, `seconds_left`, and `waiting_for_unlock`. Credential names, hosts, and flags are arrays of strings. `project` is null or an object with a `label`. `reason` is the broker's `ReasonKind` name. The snapshot contains no secret values from the vault.
- `view` is lowercase SHA-256 hex of the compact canonical question entry. It excludes `view`, queue position and count, seconds left, and the current owner-window state. Pass it back unchanged with the question ID.
- `answers.once` is a boolean. `answers.in_project` is null or an object with `action`, `production`, and `scopes`. The scopes are `["until_lock","24h","always"]`. An `in_project` answer can set `scope` to one of these values. Omit `scope` to use `always`. A scope on another answer returns `not_offered`.
- `until_lock` applies only to the current unlocked vault session. `24h` expires 24 hours after the core saves the answer. `always` has no expiry.
- `default_once` enables Return for Allow Once when the question offers it and the run is neither production nor delete. `fresh` tells the panel whether an explicit Allow Once click appears to need a fresh check. Rust makes the final decision when the owner clicks. `seconds_left` rounds up.
- While the vault is locked, `questions` lists the runs that wait for unlock, oldest first, with `waiting_for_unlock:true`. The run wire request carries a token and item IDs. The entries use a generic agent label and empty credentials, project, and command fields. The empty `action` and `reason:"Other"` are placeholders. The panel uses the title and offers only vault unlock. If the run still needs an answer after unlock, the broker adds a normal question with its own ID and `waiting_for_unlock:false`.
- `closed` lists up to 256 recent ends, oldest first. Each has `id`, `agent`, `kind`, `outcome`, and `at` in Unix seconds. `kind` is `answered_here`, `answered_elsewhere`, `expired`, `vault_locked`, or `withdrawn`. Answered entries have outcome `allowed` or `denied`. For other entries, `outcome` equals `kind`. `device` is present when a remote answer names a device. Each snapshot can repeat entries from earlier snapshots. A vault lock or switch clears the list. While locked, this list contains only expired unlock waits. These entries use the generic agent label and set `kind` and `outcome` to `expired`.
- `attempt` is null or the latest attempt with `id`, `question`, `answer`, `state` (`checking`, `success`, or `failed`), and a nullable `message`. A `questions` topic reports queue changes and attempt updates.

Use `auto:true` with `answer:"once"` for the first question. Rust starts at most one automatic check per waiting question. It skips the check if the owner window would cover an explicit Allow Once click, or if the question is a cloud run or offers a credential classification. A passed automatic check allows the exact, unchanged question once if it is still first. If Touch ID fails or the owner cancels it, the attempt reports `failed` and the question stays in the queue. An explicit answer cancels an active automatic check. If the owner selects Use Passphrase, the check becomes explicit. The question must still wait and match the original view, and it can be at any position in the queue. An in-project answer always needs a fresh check. A successful answer can start the owner window after the queue accepts the proof.

The core returns `not_waiting` when a request no longer waits, `changed` when the view changes, `busy` when an owner check prevents a new attempt, and `not_offered` for an unavailable answer, scope, or automatic check. The `busy` code covers question checks. Touch ID vault unlock runs separately. The core can also return `locked`, `unavailable`, `invalid_input`, or `not_found`.

### Owner-check callback

The Rust owner-check thread sends a `check` event with `check_id`, `attempt`, `question`, `method`, `title`, `reason`, `fresh`, `allow_passphrase`, and `error`. The ID is 32 lowercase hex characters. `question` is the numeric ID of the waiting question. `attempt` is the ID from `question_answer`. This callback serves question checks only. The host uses its native helper for other Touch ID checks when the helper is available. `method` is `touch_id` or `passphrase`. `error` is null, `touch_id_failed`, or `wrong_passphrase`. A `cancel` event contains only `type` and `check_id`.

Copy the callback JSON before return. Schedule `owner_check_finish` on a separate Swift queue. Send `passed` only after LocalAuthentication succeeds for the same check ID. Other Touch ID outcomes are `cancelled`, `failed`, `use_passphrase`, `unavailable`, `not_enrolled`, and `locked_out`. A passphrase check accepts `passphrase` or `cancelled`. An automatic Touch ID failure ends the attempt immediately. Rust offers a passphrase if Touch ID is unavailable or if the owner selects Use Passphrase. An explicit check (Allow Once or Allow in Project) offers a passphrase after three Touch ID failures. Rust verifies the passphrase and requests another entry if it is incorrect.

Invalidate the LocalAuthentication context on cancellation or completion. Rust discards late results and cancels checks after 180 seconds or when the question ends. The signed Mac process trusts its registered authenticator. Rust issues each proof and binds it to the action and vault session.

The [S2 fixtures](mac-core-v1/fixtures/s2.json) contain synthetic requests, replies, and callbacks.
