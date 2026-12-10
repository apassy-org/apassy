# Settings operations

The Settings domain reports device policy, automatic approvals, notifications, and
backup availability. See [settings.json](fixtures/settings.json) for examples.

## Read the settings

- `settings` returns `security`, `approvals`, `vault`, and `notifications`.
  - `security` is available while the vault is locked. Rust supplies policy
    codes and labels. `storable` says whether the native helper can save a policy.
  - Approval totals cover the local calendar day. They count model decisions,
    requests that asked the owner, and readiness errors or unanswered requests.
    The reasons cover this process's lifetime. Learning counts cover active
    patterns and patterns that need more answers.
  - When the vault is locked, `vault`, `approvals.today`, `approvals.reasons`, and
    `approvals.learning` are null.
- `settings_visibility` takes `visible: bool`. While visible, the host checks the
  model server state every two seconds and emits the Settings topic after a change.

## Change the settings

| Operation | Request fields | Result |
| --- | --- | --- |
| `set_lock_after` | `value` | `{}` |
| `set_ask_touch_id` | `old`, `value` | `{ "value": "…" }` |
| `touch_id_unlock_on` | `passphrase` | `{}` |
| `touch_id_unlock_off` | | `{}` |
| `change_passphrase` | `current`, `new`, `repeat` | `{}` |
| `bouncer_start`, `bouncer_stop` | | `{}` |
| `settings_notify` | `action` of `allow`, `open`, or `refresh` | `{}` |
| `backup` | Absolute destination `path` | `{ "locked": true }` |
| `restore` | Absolute `backup` path, new vault `name`, and backup `passphrase` | `{ "vault": { "id": "…", "name": "…" }, "state": "locked" }` |

A policy value must match a code in the snapshot. Auto-lock needs no owner check.
Changing the Touch ID interval and making a backup use the local owner window.
When the window gives no proof, the host emits a check with subject `settings`.
The shell must finish the check on its owner-check queue. The original command
waits for the check. A stale vault or old policy returns `changed`.

A backup needs an unlocked vault. Backup locks it and ends waiting requests and CLI
sessions. The backup uses the vault's passphrase at the time of the backup.
Restore uses that passphrase as proof. It can start with any vault state and
registers a new locked vault. It revokes backed up agent authority. Changing a
passphrase ends waiting requests and removes the old Touch ID unlock key.

The host releases its lock during helper calls and read-only passphrase checks.
Restore also checks and prepares the backup before it takes the lock to register
and install the new vault. Passphrase change holds the lock for SQLCipher rekey
and the reopen checks that confirm which passphrase works. This keeps the vault
session stable until the change finishes.

Passphrases are accepted only in the listed requests. Rust uses typed, zeroizing
fields. Replies and events contain no passphrases. The `settings` topic tells
the app to read the snapshot again. A vault change also emits `session`.

Error codes include `invalid_input`, `no_vault`, `locked`, `unavailable`,
`changed`, `cancelled`, `owner_check_failed`, `busy`, `wrong_passphrase`,
`not_a_backup`, `exists`, `io`, and `internal`.

## Local model install

`settings.approvals.install` has state `idle`, `installing`, `cancelling`,
`done`, or `failed`. An install can report `step`, `total`, and `label`.
A failure can report `reason`.

- `bouncer_install_info` returns `can_install`, estimated weight
  `download_bytes`, `weights_only` (true when the environment is ready, so an
  install or retry downloads only the weights), the free space that the install
  needs in `needed_bytes`,
  available disk space in `available_bytes`, `space_problem` ("Apassy needs X GB
  of free space. This Mac has Y GB.") when the space is too small, the install
  `log` path if present, optional `detail`, and `installed` (`name` and the size
  of the weights in `bytes`) when the environment is ready. `can_install` is false while
  `space_problem` is set.
- `bouncer_install` starts the work and returns `{}`. Retry uses the same
  operation. It refuses with `unavailable` and the `space_problem` text when the
  disk has too little space. A full disk during the work gives the same text as
  the failure `reason`.
- `bouncer_cancel_install` asks the worker to stop and returns `{}`. It does not
  wait for a backup, a restore, or another Settings change.

`bouncer_install` uses the work queue; `bouncer_cancel_install` uses the
interactive queue. Progress uses the Settings topic. The `label` of a step is
text for the app.

While the package steps run, `laya/.apassy-install-running` exists, and the
environment is not ready, also after a crash. A cancel or a failure before the
packages finish removes the new environment. A cancel during the download of the
weights keeps the finished environment and removes only the unfinished weight
files. Quit waits at most ten seconds for this cleanup.

An isolated data directory scopes the local model environment, cache, and logs.
Its supervisor chooses a separate loopback port and skips the LaunchAgent scan.
In "Managed outside Apassy" with its own `url` in `bouncer.json`, it uses that
address; it never reads `APASSY_BOUNCER_URL` or the default port.

## Open Restore from the CLI

After it validates the local caller, the CLI service calls
`host.request_restore_sheet(path)` with an absolute `PathBuf`. The host publishes
the Tools topic. The native app uses `settings_take_restore` to take the path once
and opens Settings to the Vault pane. The Settings window presents the Restore
sheet itself, so it stays open when the vault locks. It shows the path as plain text, checks it
as a file, and waits for the owner to submit the existing Restore sheet.
