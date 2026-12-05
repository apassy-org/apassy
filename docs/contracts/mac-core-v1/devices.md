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
