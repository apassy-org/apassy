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
