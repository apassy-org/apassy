# Tools operations

Tools setup uses the installed app and its home directory. A test can set
`host_home` to an existing temporary directory. If the running test program is
in a test bundle, the browser manifest can name its bundled helper. A temporary
session cannot use the installed app's protected trust settings.

| Operation | Request fields | Result |
| --- | --- | --- |
| `tools` | | CLI link state, browser rows, extension store URL, `can_open_store`, `old_chromium` (the removed manifest of an older Apassy, or `null`), and trusted browser instances |
| `tools_activity` | | Number of open CLI sessions, time since the browser's last request, `browser_problem` (the socket problem of the browser service, or `null`), and the current browser instance that needs trust |
| `tools_autofill` | | Provider state and the URL for AutoFill & Passwords in System Settings |
| `tools_install_links` | | `{}` |
| `tools_end_sessions` | | `{}` |
| `tools_browser_connect` | Browser `id` | `{"store_opened": bool}` |
| `tools_browser_disconnect` | Browser `id` | `{}` |
| `tools_browser_open_store` | Browser `id` | `{}` |
| `tools_trust`, `tools_remove_trust` | The exact `identity` from the snapshot or activity reply | `{}` |

The command links are in `~/.local/bin`. An existing command or a conflicting
manifest produces `conflict` with its path. Browser Connect requires the
executable helper in the current app bundle. Disconnect removes the manifest
only when it names that helper and permits the Apassy extension.

A manifest does not prove that the extension is installed. After Connect, the
installed app in the real home opens the extension page of the Chrome Web Store
in that browser (`store_opened: true`), as egui does. In any other session, and
for `tools_browser_open_store`, Rust opens no browser and returns `unavailable`
with the store URL to open by hand. A row with state `missing` is a browser that
is not on this Mac; the app hides it.

The snapshot removes the Chromium manifest of an older Apassy once per run, as
egui does, and reports it in `old_chromium`.

The browser service supplies the last request time and the exact instance a user
can trust. Trust needs a fresh owner check with subject `settings`. Rust validates
the vault epoch, the deadline, and the instance again before it saves trust.
Remove needs no owner check.

Only `tools_activity` uses the interactive queue. The Tools calls that read the
file system, contact the helper, or run `pluginkit` use the work queue and release
the Host lock first. `pluginkit` has a five-second limit.
