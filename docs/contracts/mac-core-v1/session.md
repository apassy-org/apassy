# Session operations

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
| `window_visibility` | `{"visible":true}` | `{}`. The app sends it when the main window or Settings appears or disappears. While one is visible, the account feed reads shares every minute (at most once a minute); otherwise, and when the app never sends it, every 30 minutes. |

`vault_create` requires at least 12 UTF-8 bytes in the passphrase
(`MIN_PASSPHRASE_BYTES`). A passphrase below the minimum returns `invalid_input`.
