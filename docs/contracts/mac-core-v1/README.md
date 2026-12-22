# Native Mac service interfaces

The [Mac core contract](../mac-core-v1.md) defines the C interface and the JSON envelope.
This page defines the shared interfaces for S10-02 through S10-10.

## Socket inboxes

Set `HostOptions.services` to `true` for the native Mac host. The owner CLI,
browser and AutoFill sockets each give their receiver to one consumer at start.
Each `service_tick(&mut Host)` can read only the host receiver in its module.
The egui window uses `services: false` and reads the window receiver.

Keep each tick short. Take the envelope and copy the session data that the operation
needs. Do KDF, helper IPC, network and file I/O, and thread joins outside the Host mutex.
When the result comes back, check the session epoch and the request again before you use it.
Each service keeps its own socket ticket and any secret values in Rust.

## Cards and proof

Post one card after the service checks the caller and the request. Use the deadline from
the socket ticket, including any time margin for its reply. Pass the same `PeerGone`
flag that the socket sets when the peer disconnects. Use `None` if the request has no peer flag.

Use `OwnerRequest::service_action()` for the exact `OwnerAction`. Check
`is_ready()` first. For example, a passkey assertion needs a selected account.
Use `action.touch_id_title()` for the title and `service_reason()` for the facts.
Add any origin, caller, or account facts that the owner must see. Display incoming
text as plain text. Keep passwords, codes, tokens and passkey keys in the service.

```rust
let ticket = host.cards().post(Card {
    source: "browser",
    title: action.touch_id_title().to_owned(),
    facts,
    action,
    fresh,
    deadline,
    peer_gone: Some(gone),
});
```

Retain the ticket with the socket request. Call `try_take()` on each service tick.
`None` means there is no result to take. The ticket gives a terminal result once.

| Result | Meaning |
| --- | --- |
| `Passed(OwnerProof)` | Rust authorized the action for the original vault epoch. Check the epoch, live peer, deadline and current request before you apply the proof. |
| `Denied` | The owner declined or the check did not pass. The scaffold also uses this result when a panel is unavailable. |
| `Expired` | The deadline passed. End the socket request. |
| `PeerGone` | The peer disconnected. Discard the request and its secret data. |
| `Locked` | The vault is locked, its epoch changed, or the desk stopped. Discard the request. |
| `Busy` | The desk already has an active check. Use the service's busy response or wait within the original deadline. |

Keep at most one active owner check. S10-02 uses the shared `OwnerPrompt` with
subject `card`. The app subscribes from launch. A result after peer disconnect,
expiry or lock cannot complete the card. Dropping the ticket cancels its pending result.

For Rust tests, use `CardDesk::fake()` and supply the desk through
`HostOptions.card_desk`. Take a pending card from the returned driver and
finish it with a refusal or a proof from the Rust owner gate. The fake accepts
a proof only if it matches the pending action and epoch.
For a socket test through the Mac core, use the Debug Rust constructor
`ApassyMac::with_test_cards`. Give it a temporary `data_dir`. It returns
a handle for `apassy_mac_call` and `apassy_mac_free`, the fake driver, and the
owner gate for that vault. The normal C constructor uses the default desk.

## Domains and quit

Each domain has an `OPS` list under `crates/apassy-mac-core/src/ops/`. Use the
existing domain state and lifecycle methods. On Swift, use the matching `*Root`
and `Fake*.swift` files. Start any owner-check subscriber in the root's
`start` method. Keep `receive` short and use a cancellable task for reloads.
Use `Topic::ShowMain` for the owner CLI's Show command. It emits `session`
and `show_main`. The app opens its main window on `show_main`.

`FFITransport` uses its owner-check queue to call `prepare_shutdown`.
The core stops the card desk and cancels open owner checks. It also refuses
new owner checks. This call can run while other calls wait for a check.
Then the transport drains both work queues and frees the handle off the main thread.
At free, stop the card domain before the question and service domains.
Keep `cards::State::cancel` free of I/O and joins.

## File owners

Paths under `ops/` refer to `crates/apassy-mac-core/src/ops/`. Native view paths start
at `mac/Apassy/`. Swift model paths start at `mac/ApassyMacKit/Sources/ApassyMacKit/`.

| PR | Files |
| --- | --- |
| S10-02 Cards | `src/host/cards.rs`, `questions.rs`, `questions/`, `notify.rs`, `ops/{cards,questions,menu}.rs`, native `Cards/`, `Questions/`, `RequestPanel*`, `OwnerCheckStrip.swift`, `PullDown.swift`, `MenuBar/`, model `Cards/`, `QuestionsModel.swift`, `Questions.swift`, `TrayMachine.swift`, [cards](cards.md) and [questions](questions.md) contracts. |
| S10-03 Entry point | `src/lib.rs` CLI gate, `src/cli/`, `src/owner_diagnostics.rs`, `crates/apassy-mac-core/src/{command,ffi}.rs`, its C header, `crates/apassy-app/src/`, native `main.swift` and the `@main` line of `ApassyApp.swift`. |
| S10-04 Owner CLI | `src/{host,desktop}/owner_cli.rs` and `ffi_cli.rs`. |
| S10-05 Browser | `src/{host,desktop}/browser.rs`, `src/owner/serve/browser.rs`, `src/broker/browser_fill.rs` and `ffi_browser.rs`. |
| S10-06 AutoFill | `src/{host,desktop}/passkey_socket.rs` and `ffi_platform.rs`. |
| S10-07 Updates | `src/host/update/`, `src/desktop/update.rs`, `ops/updates.rs`, native and model `Updates/` (including `UpdatesMenuRow.swift`), the banner in `MainWindow.swift`, [updates contract](updates.md). |
| S10-08 Remote | `src/{host,desktop}/node.rs`, `ops/remote.rs`, native `Agents/Remote/`, model `Remote/`, [remote contract](remote.md). |
| S10-09 Tools and model | `src/host/tools.rs`, `settings/`, text in `devices.rs`, `src/desktop/ui/{cli_tools,browser_settings,autofill_provider}.rs`, `ops/{tools,settings}.rs`, native `Tools/` and `Settings/` except `SettingsRoot.swift`, model `Tools/` and `Settings/`, [tools](tools.md) and [settings](settings.md) contracts. |
| S10-10 Agents and review | `src/host/{agents,item_edit,review}.rs`, `src/agent_hosts/`, `ops/{agents,item_edit,review}.rs`, native `Agents/*.swift`, `Items/`, `DetailView.swift`, `EmptyVaultView.swift`, the counter in `Sidebar.swift`, model `Agents/`, `ItemEdit/`, `Review/`, [review contract](review.md). |
| S10 Notices | `src/host/notices.rs`, `ops/notices.rs`, native and model `Notices/`, the notice band in `MainWindow.swift`, [notices contract](notices.md). |
| S10-12 Connect | `src/host/{connect_account,sync}.rs`, `src/desktop/ui/{connect,sync}/`, `ops/{connect,devices}.rs`, native and model `Connect/`, `Devices/`, the conflict notice in native `CredentialList.swift`, [connect contract](connect.md). |

Each PR owns its domain's FFI tests, Swift tests and contract fixtures.
The egui `complete_*` and `answer_*_ticket` entry points stay available to the
service PRs. Leave shared routing, event, and lifecycle files with the scaffold.


## Native app integration

Put names for short, read-only operations in `readOperations` in the domain's
`*Domain.swift` file in ApassyMacKit. The transport uses those lists for the
interactive queue. Other new operations use the work queue. `MultiVaultDomain` has
`multi_vault_status`, `multi_vault_items`, `multi_vault_item`, and `multi_vault_lock`.
The lock is there because it must run while an unlock works. `multi_vault_unlock` derives a
key, so it uses the work queue. `multi_vault_activate` changes the session and also uses the work
queue. `VaultTransferDomain` has `multi_vault_transfer_attempt`, `multi_vault_transfer_cancel`
and `multi_vault_transfer_sync`.
`agent_report`, `people`, `people_confirm`, and `people_cancel` are in the base list of
`FFITransport`. Updates, Tools and
Connect also set their Settings availability in those files. S10-07 sets
`UpdatesDomain.startForInstalledApp` when updates are ready. Temporary and
explicit data directories keep updates off.

Replace the refusal in the service's own `service_tick` when its handler is ready.
Until then, it drops the request payload and sends the existing `stopped` error.
The egui window owns a separate reader selected when each service starts.

## Additional vaults and scopes

The host keeps one active vault. Services, cards, and owner checks use only that vault.
`ops/multi_vault.rs` holds the [additional vaults](session.md#additional-vaults) for reading, and
no service can get them. An operation that locks or replaces the active vault must be in its
`LOCK_ALL_BEFORE` list. All other ends of the session reach its `tick`. The one exception is
[`multi_vault_activate`](session.md#change-the-active-vault): the host ends the session of the
earlier vault, and that vault goes on as an additional one.

`ops/multi_vault/transfer.rs` holds the [transfer](session.md#transfer-to-another-vault) between two
of these vaults, and `src/host/transfer.rs` reads the people and does the owner check. The state is
not in the `domains!` list, because its workers need the additional vaults. At shutdown it stops
first, so a commit that runs ends before its vaults lock.

Item, folder, and decision IDs repeat between vaults. A row that can come from more than one vault
needs the vault ID. A row that can open after a change of the vault needs the
[scope](menu.md#vault-scope) of its list.

The Swift work queue can prefix a request with `{"in_vault":"<unlock_id>"}` immediately before
the operation object. This is a separate header in the C string. The value is the opaque hex
ID of the expected active unlock. It cannot grant access or choose another vault. Rust removes
the header before decoding the operation. For the writes and secret actions listed in `FENCED`
in `ops/multi_vault.rs`, the core checks that unlock before starting the action and returns
`changed` on a mismatch. A switch to an unlocked vault waits for those calls to return.
Locking and the separate owner check queue remain available. A transfer supplies its own
pair of unlock IDs. Requests from callers without the header retain the earlier behavior.

`FakeTransport` answers the `multi_vault_*` and `agent_report` operations with synthetic data.
Use `FakeMultiVault.transport(_:)` or `configureMultiVault(_:)` for a second vault with equal item
IDs and folder names. The default vaults of the fake do not change. The fake supports
`multi_vault_activate` and refuses the `multi_vault_transfer_*` operations.

Use ApassyMacKit's `requestQuit()` for any quit that code starts. It calls AppKit
from the main run loop, so the app can process the deferred termination reply
while the core closes.
