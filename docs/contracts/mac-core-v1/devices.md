# Devices operations

The Mac core lists devices that can answer requests for the open vault. A device is
`ready` for 24 hours after the relay last saw its key. A device without a last contact
is `offline`. The current Mac has the ID `this` and state `this_mac`.
An ID of the form `q:<team>:<number>` identifies a relay device. An ID of the form
`local:<uuid>` identifies a trusted device with no relay device number.
`parent` is the ID of the only iPhone in the same team, when there is exactly one.
It is `null` when the parent iPhone is unknown. Linux sync nodes have an ID that
starts with `linux:` and `removable: false`. Disconnect them in the existing Vault
Sync settings in egui. Account-only rows have an ID that starts with `account:`
and `removable: false`. Revoke their account keys in Apassy Connect settings.

| Operation | Request fields | Result |
| --- | --- | --- |
| `devices` | None | `{devices, can_add, add_note}`. Each row has `id`, `name`, `kind`, `answers`, `state`, `last_seen`, `removable`, and `parent`. |
| `device_remove` | `id`, optional `watches` array of Watch IDs in the same team as the iPhone | `{}`. The vault revokes local trust and changes its question key. A row is `removing` until the relay confirms removal. A failed relay removal shows `not_removed`. Call again with the same ID to retry. This operation uses no owner check. |
| `pair_start` | `kind`: `iphone` or `watch` | `{pairing, step: "code", expires_at}`. The iPhone route can turn on a hosted questions team after an owner check. The Watch route needs an active questions team and a handoff channel. |
| `pair_code` | `pairing` | Secret reply `{link}`. Use `callSecret` and keep the link in erasable bytes for QR rendering. |
| `pair_status` | `pairing` | `{step, words, device, expires_at, error}`. The device, when present, has `name` and `kind`. |
| `pair_confirm` | `pairing` | `{}`. The owner confirms the six words for this device. The relay confirms the device, then accepts its encrypted keys. |
| `pair_refuse` | `pairing` | `{}`. Refuse the device that shows the words. |
| `pair_cancel` | `pairing` | `{}`. Close the session and erase the code. |
| `pair_new_code` | `pairing` | The same result as `pair_start`, with a new session ID. |
| `sync` | None | `{vaults}`. Each row has `id`, `name`, `kind`, `place`, `status`, `tag`, `text`, `at`, and `can_sync_now`. |
| `sync_now` | `vault` | `{}`. Sync the unlocked vault through its folder. |
| `sync_passphrase` | `vault`, `passphrase` | `{}`. Use the new passphrase when the unlocked vault reports `needs_passphrase`. |

Pairing steps are `code`, `words`, `confirming`, `sending`, `done`, `expired`,
`refused`, and `failed`. `done` means the relay accepted the encrypted handoff.
The relay can accept a retry of the same handoff after a lost response. The code
expires after at most ten minutes. A vault lock or switch ends the pairing session.
An operation in the relay confirmation or handoff step can return `busy` on cancel
or replacement. The owner checks have subject `devices` and can use the global
Touch ID window. Subscribe to owner checks before you call an operation that needs
one.

Sync kinds are `off`, `folder`, `relay`, and `connect`. Sync statuses are `off`,
`up_to_date`, `syncing`, `waiting`, `needs_passphrase`, `folder_unavailable`,
`damaged`, `problem`, `past_due`, `read_only`, `suspended`, `signed_out`,
`hosted_ended`, and `store_deleted`. Date fields are Unix seconds. The core sends
`devices` and `sync` topics to request new reads. Events contain no link or passphrase.

Common errors include `invalid_input`, `no_vault`, `locked`, `cancelled`,
`owner_check_failed`, `changed`, `expired`, `unavailable`, `busy`,
`wrong_passphrase`, `io`, and `network`.

[Fixtures](fixtures/devices.json)

## Sync options and actions

The additional operations return `unavailable` until their services are installed
in the core. They use the `sync` event topic and the `sync` owner-check subject.
Read operations use the interactive queue. Other calls start work and return
unless specified below.

| Op | Input | Result |
|---|---|---|
| `sync_options` (read) | `vault` | `{places:[{id,kind:icloud\|folder\|connect,name,available,reason:null\|account\|plan\|helper}], current, can_change, shared}`; folder detection is cached by the desk and refreshed on its worker |
| `sync_flow` (read) | none | `{attempt, vault, kind, step: working\|owner_check\|done\|failed, text, error}` or `null` |
| `sync_on` | `vault, place` or `vault, folder` | `{attempt}`; also changes the place |
| `sync_off_check` | `vault` | `{attempt}`; result `{last_device, waiting_change, can_delete}` in the flow |
| `sync_off` | `vault, delete_copy, attempt` of the check | `{attempt}` |
| `sync_choice` (read) | `vault` | `{kind: departed\|refused\|damaged\|deleted\|move, device, at, token, options:[merge\|replace\|again\|finish\|undo]}` or `null` |
| `sync_resolve` | `vault, token, option` | `{attempt}`; `token` = opaque ID of store, version and head that Rust keeps; a different head → `changed` |
| `sync_retry` | `vault` | `{}`; wakes feed and worker |
| `sync_conflicts` (read) | none | `{copies:[{id,name,original:{id,name}\|null}]}` of the open vault; from `OwnerSession::conflict_copies()` |

## Use a vault from another Mac

These operations use the `sync` event topic and the `open` owner-check subject.

| Op | Input | Result |
|---|---|---|
| `open_begin` | `file` or none | `{attempt}`; a `file` goes directly to the download step |
| `open_status` (read) | none | `{attempt, step: listing\|choose\|downloading\|waiting\|confirm\|passphrase\|opening\|done\|failed, places:[{id,name,place,at,state: ready\|here\|waiting}], account: none\|needs_key\|open, text, error}` or `null` |
| `open_account` | `attempt` | opens the start session (macOS asks); never by itself at `open_begin` |
| `open_choose` | `attempt, id` | `{}` |
| `open_confirm` | `attempt` | owner check for departed or without history |
| `open_passphrase` | `attempt`, secret `passphrase` | waits for the KDF on the work queue; `wrong_passphrase` keeps the download |
| `open_cancel` (read) | `attempt` | `{}`; ends the start session, removes a partial download |

Dates are Unix seconds. Show the snapshot's `text` if the app receives a state
it does not know. A completed `sync_off_check` puts its three result fields in
`sync_flow`. The app uses that attempt when it calls `sync_off`.

Additional error codes are `synced_copy`, `synced_folder`, `plan_needed`,
`signed_out`, `removed`, `limit`, and `not_ready`. If `vault_open` returns
`synced_copy`, use `open_begin` with that file. `open_begin` takes a synced copy
that ends in `.apassy`. Another case of that extension is `invalid_input` with a
request to rename the file. Any other file in a synced folder (for
example a plain vault file, `.db`) is `synced_folder`: the owner moves it to a
folder on this Mac first, or chooses the synced copy.
Passphrases use the secret input buffer.
If a locked local vault has no saved sync record, a new copy with the same vault ID can appear beside it.

[Sync and open fixtures](fixtures/sync-open.json)
