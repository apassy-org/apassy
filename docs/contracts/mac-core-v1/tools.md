# Tools operations

Tools setup uses the installed app and its home directory. A test can set
`host_home` to an existing temporary directory. If the running test program is
in a test bundle, the browser manifest can name its bundled helper. A temporary
session cannot use the installed app's protected trust settings.

| Operation | Request fields | Result |
| --- | --- | --- |
| `tools` | | CLI link state, browser rows, extension store URL, and trusted browser instances |
| `tools_activity` | | Number of open CLI sessions, time since the browser's last request, and the current browser instance that needs trust |
| `tools_autofill` | | Provider state and the URL for AutoFill & Passwords in System Settings |
| `tools_install_links` | | `{}` |
| `tools_end_sessions` | | `{}` |
| `tools_browser_connect`, `tools_browser_disconnect` | Browser `id` | `{}` |
| `tools_trust`, `tools_remove_trust` | The exact `identity` from the snapshot or activity reply | `{}` |

The command links are in `~/.local/bin`. An existing command or a conflicting
manifest produces `conflict` with its path. Browser Connect requires the
executable helper in the current app bundle. Disconnect removes the manifest
only when it names that helper and permits the Apassy extension.

The browser service supplies the last request time and the exact instance a user
can trust. Trust needs a fresh owner check with subject `settings`. Rust validates
the vault epoch, the deadline, and the instance again before it saves trust.
Remove needs no owner check.

Only `tools_activity` uses the interactive queue. The Tools calls that read the
file system, contact the helper, or run `pluginkit` use the work queue and release
the Host lock first. `pluginkit` has a five-second limit.
