# Mac core C interface

The [C header](../../crates/apassy-mac-core/include/apassy_mac_core.h) defines the four
entry points and two callback types. Swift imports the `ApassyMacCoreFFI` module.

The configuration is `{"data_dir":null,"start_broker":true,"updates":false}`. An absolute `data_dir`
sets the vault registry directory and the directory for the broker, owner, and browser
sockets. A null `data_dir` uses the paths from `HostOptions::default()`.
The optional `updates` field defaults to `false`. With this value, the host skips update
checks and automatic installation at quit. An optional absolute `host_home` path sets the home
directory that agents use for host configuration. With no override, agent setup uses a temporary
home directory. `real_host_home` defaults to `false`. A data directory override with
`real_host_home: true` is invalid. The agent service uses this flag in S10-10.
`node` defaults to `false`. When set to `true`, the host can use the embedded relay
backend. The app does not set this flag yet. The core writes the decision log to `Library/Logs/Apassy/bouncer-decisions.log` under
the data directory. When `data_dir` is null, it uses that path under the normal home directory.
The first core to enable the log sets its path for the process. Use a fresh process to test a log
path. Set `log_decisions` to `false` on temporary cores that share a process and do not need a log.

A call takes `{"op":"…",…}`, optionally preceded by the
[active unlock header](mac-core-v1/README.md#additional-vaults-and-scopes).
A stale unlock can return `changed`. The response is `{"ok":true,"result":{…}}` or
`{"ok":false,"error":{"code":"…","message":"…"}}`. An error can also have a `reason`, a word that the contract of its operation names. The error codes are `invalid_input`,
`no_vault`, `locked`, `wrong_passphrase`, `not_found`, `exists`, `cancelled`, `unavailable`,
and `internal`. Touch ID can also return `needs_passphrase`. See [Questions](mac-core-v1/questions.md) for question errors.
Error messages contain no secret values.
A Rust panic during a call returns `internal`. The domain request type receives the complete
input, including `op`. A type that uses `deny_unknown_fields` must declare `op`. Use
`serde::de::IgnoredAny` if the type does not need its value.

## Operations

- [Session](mac-core-v1/session.md)
- [Items](mac-core-v1/items.md)
- [Questions](mac-core-v1/questions.md)
- [History](mac-core-v1/history.md)
- [Agents](mac-core-v1/agents.md)
- [Item editing](mac-core-v1/item_edit.md)
- [Settings](mac-core-v1/settings.md)
- [Devices](mac-core-v1/devices.md)
- [Menu bar](mac-core-v1/menu.md)
- [Sharing](mac-core-v1/sharing.md)
- [S10 service interfaces and file owners](mac-core-v1/README.md)

## Calls and events

Call `apassy_mac_call` off the main thread. The call can block. Use
`apassy_mac_free_string` to erase and free each reply. End all calls before you free
the handle.

The poll thread calls the event callback after it releases the host lock. It passes
JSON such as `{"topics":["session"]}`. `session` covers unlock, lock, and auto-lock.
`items` covers changes such as a sync merge. The other topics are `questions`, `history`,
`agents`, `devices`, `sync`, `updates`, and `settings`. The host checks Touch ID availability and the vault's
Touch ID setting in the background. Read `vaults` again on `settings` and `session` again on
`session`. Copy the event JSON before the callback returns.
Return promptly and schedule calls to the core on another thread. Keep the callback
context valid until `apassy_mac_free` returns.

Owner checks use a separate callback. Its `subject` identifies the domain. The `question` and
`item` fields can be null. See the [owner-check contract](mac-core-v1/questions.md#owner-check-callback).

## Swift transport

`FFITransport` uses separate queues for interactive calls, work and owner-check replies.
It erases the UTF-8 request buffer after each call and frees the C reply.
Before it drains the queues at quit, it uses the owner-check queue to call
`prepare_shutdown`. The call cancels the checks and returns an empty result. Transport failures throw `CoreError.transportFailed`. The core
reports operation errors through the JSON envelope.

The [S1 fixtures](mac-core-v1/fixtures/s1.json) contain synthetic requests and replies. The Swift
tests check the requests and decode the replies. The Rust tests check reply keys and value types
against the fixtures with a real core and a temporary vault.
