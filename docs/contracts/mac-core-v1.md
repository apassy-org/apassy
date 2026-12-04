# Mac core C interface (S1)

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
and `internal`. Touch ID can also return `needs_passphrase`. A Rust panic during a call
returns `internal`.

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
context valid until `apassy_mac_free` returns. S1 reserves the owner-check callback
for S2.

## Swift transport

`FFITransport` calls the core on a serial dispatch queue. It erases the UTF-8 request buffer after
each call and frees the C reply. Transport failures throw `CoreError.transportFailed`. The core
reports operation errors through the JSON envelope.

The [S1 fixtures](mac-core-v1/fixtures/s1.json) contain synthetic requests and replies. The Swift
tests check the requests and decode the replies. The Rust tests check reply keys and value types
against the fixtures with a real core and a temporary vault.
