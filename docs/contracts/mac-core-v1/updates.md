# Updates

Settings uses the updater in [ADR 0015](../../adr/0015-automatic-updates.md).
See the [shared interfaces](README.md) for the FFI envelope and quit protocol.

| Operation | Input | Result |
| --- | --- | --- |
| `updates` | None | Current build, settings, and update state. |
| `updates_check` | None | Accepts a check on the update worker. |
| `updates_download` | None | Accepts a check with download on the update worker. |
| `updates_set` | `auto_check`, `auto_install` (one or both) | Saves the applicable settings. |
| `updates_open` | None | Opens the checked disk image when the app cannot replace itself. |
| `updates_later` | None | Hides the banner for this build for this run of the app. |
| `updates_busy` | `busy` (Boolean or absent) | Returns `can_restart` for the automatic restart. |
| `updates_restart` | `step` and the fields below | Verifies, commits, or cancels an install. |

`updates` and `updates_busy` use the interactive queue. Other operations use the work
queue. The core emits `updates` when update state changes.

The status contains `enabled`, `version`, `build`, `build_date`, the two settings,
`last_check`, `last_result`, `last_install`, `show_banner`, `can_restart`,
`retry_download`, `error`, `changelog_url`, and `download_url`. Timestamps use Unix
seconds. Absent values have JSON `null`. The states are `disabled`, `idle`,
`checking`, `available`, `downloading`, `verifying`, `ready`, `image`,
`restarting`, and `error`. The applicable states add `offered_version`, `blocked`,
`received`, and `total`. The two byte counts describe download progress. Use
`retry_download` to select the download operation after a download failure.

The Release SwiftUI app enables updates only with the `ApassyMacUI` plist key set
to `swiftui` and the standard data directory. Debug builds and isolated
configurations report `disabled`. The updater does not load their update store.

An automatic restart requires a checked stage, automatic install, a locked
vault, and no active agent, request, or owner work. A busy report applies for
less than two seconds. An absent, unknown, or older report blocks the automatic
restart. Swift samples again after Rust verifies the staged app.

1. Send `step: "prepare"` with `automatic` set to true or false. Rust verifies the
   stage outside the Host mutex and returns a single-use `ticket`.
2. Send `step: "commit"` with that ticket within five seconds. For an automatic
   restart, first send a new `updates_busy` report. A busy report blocks the
   commit. On success, the host stops the node, locks with the quit reason, and
   starts the installer. Swift calls `requestQuit()` on the `restarting` status.
3. Send `step: "cancel"` with a ticket to release a prepared attempt. Expiration
   also releases it.

The installer waits for the app to quit before it replaces files. If launch
fails, or the installer exits while Apassy still runs, Settings and the banner
show a failure. The vault stays locked. The owner can unlock it and continue, or
select **Restart Now** to try again. A simultaneous quit does not start another
installer. An ordinary quit installs only a checked stage with automatic
install enabled and leaves Apassy closed. If quit closes admission after a
manual restart prepares, it uses that request even if automatic install is off.
