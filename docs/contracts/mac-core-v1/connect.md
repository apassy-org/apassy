# Account operations

The account snapshot uses the `connect` event topic. Owner checks use the
`account` subject.

Read operations use the interactive queue. Other calls start work and return.
Read `account` after a `connect` event to get the current result. An attempt is a
unique unsigned integer. Dates are Unix seconds. Show the snapshot's `text` if
the app receives a state it does not know.

| Op | Input | Result |
|---|---|---|
| `account` (read) | none | `Account` below |
| `account_create` | `name, device` | `{attempt}` |
| `account_join` | secret `code`, `device` | `{attempt}` |
| `account_recover` | `account_id`, secret `code`, `device` | `{attempt}` |
| `account_secret` (read) | `attempt, kind: recovery_code\|link_code` | `Reply::Secret`; recovery code as words separated by one space; once for each attempt |
| `account_recovery_seen` | `attempt` or none (changed elsewhere) | `{}` |
| `account_sign_in`, `account_refresh` | none | `{}` |
| `account_plans` | none | `{attempt}`; list is in the flow |
| `account_checkout` | `plan, interval` | `{attempt}`; `url` is in the flow |
| `account_portal` | none | `{attempt}`; `url` is in the flow |
| `account_link` | none | `{attempt}`; code by `account_secret` |
| `account_link_confirm`, `account_link_refuse` | `attempt, join` | `{}` |
| `account_device_remove` | `device` | `{attempt}`; this Mac → `invalid_input` |
| `account_sign_out`, `account_new_code`, `account_delete`, `account_forget` | none | `{attempt}` |
| `account_cancel` (read) | `attempt` | `{}` |

```text
Account {
  state: none|loading|locked|signed_out|unreachable|other_vault|removed|old|open|unsupported,
  text: string|null, name, account_id, checked_at,
  plan: { id, name, status: none|pending|active|trialing|past_due|read_only|suspended, until, text, can_buy, can_manage }|null,
  devices: [{ id, name, this, added_at, seen_at, removable }],
  recovery: ok|unseen|changed, group: string|null, shared_vaults: n, synced_vaults: n, only_device: bool,
  can_recover: bool,
  flow: null | { attempt, kind: create|join|recover|plans|checkout|portal|link|remove|sign_out|new_code|delete|forget,
    step: working|owner_check|show_code|compare|waiting|open_url|choose|done|failed,
    words: [string]|null, join: { id, device }|null, url: string|null, expires_at,
    plans: [{ id, name, interval, price }]|null, deleted_copies: n|null,
    has_remote_vaults: bool|null, waiting_change_vault: string|null, waiting_change_count: n|null, error: { code, text }|null } }
```

`plan.status` is the status string of Apassy Connect, cleaned of hidden
characters. The values above are the known ones; show `plan.text` for any other.
`flow.expires_at` is `null` unless the step has a time limit (a shown code, a
link code, a join, a checkout).

`other_vault` also comes without an account (`account_id` is `null`): an account
creation or a recovery waits for a key in another vault. `account_forget` drops it
after an owner check.

For a completed join, `has_remote_vaults` is true if Apassy Connect has a vault
that is not on this Mac. In the `owner_check` step of `sign_out`,
`waiting_change_vault` names the first vault whose latest changes are not
confirmed at Connect. `waiting_change_count` gives the number of these vaults.
The core always sends these fields; they are `null` when they do not apply.

`join` in `account_link_confirm` and `account_link_refuse` is the decimal number
of `flow.join.id`, sent as a string (for example `"42"`).

## Errors

Swift decides by `code`, never by text. Show an unknown code with its text.

Errors of the call itself (`{"ok": false}`):

| Code | Meaning |
|---|---|
| `busy` | Another account operation runs. `account_cancel` also returns it while an approved change is sent to Apassy Connect; the attempt then ends by itself. |
| `locked` | No unlocked vault. `account_create` and `account_join` also work on the first run. |
| `not_found` | The attempt is no longer available, or its code was already read. |
| `changed` | The join row changed. Read `account` again. |
| `invalid_input` | Bad input, an unknown plan or interval, or this Mac for `account_device_remove`. |
| `unavailable` | This app has no account key store (`state` is `unsupported`), or the account worker stopped. |
| `cancelled` | The core is shutting down. |
| `internal` | The core failed (for example a poisoned lock, or a secret it cannot send). |

`busy` also comes while a lock click sends the last change of the vault
("Apassy is locking. Try again in a moment."): no account step starts then.

Errors of a flow (`flow.step` is `failed`, `flow.error`):

| Code | Meaning |
|---|---|
| `cancelled` | The owner cancelled the owner check, or the other device refused the join. |
| `expired` | The owner check, the link code, the join, the shown code, or the checkout reached its time limit. |
| `wrong_passphrase` | The owner check ended after a wrong passphrase. |
| `owner_check_failed` | The owner check failed for another reason. |
| `locked` | The vault locked during the step. |
| `changed` | The account, its device list, or the vault changed during the step. Nothing was sent. |
| `network` | Apassy Connect cannot be reached or answered with a server error. Nothing changed on this Mac. |
| `limit` | An account, seat, or rate limit. |
| `removed` | This Mac was removed from the account. |
| `signed_out` | The account key is not open. |
| `plan_needed` | The step needs a plan. |
| `not_ready` | The verified device list is not available yet. Refresh and try again. |
| `not_found` | Apassy Connect does not know the account or the item. |
| `exists` | An account file exists on this Mac already. |
| `invalid_input` | The code, the account ID, or the words are not valid. For `recover` also: Apassy Connect refused the account ID and recovery code (`403`), which it also does while a device of the account is still live. |
| `group_not_empty` | `delete` only: other people block the deletion. A vault of the account is shared, or a vault of another account is shared with it (on any device of the account), or the group has other people. Nothing was sent. The snapshot's `shared_vaults` counts only the vaults on this Mac, so this refusal is the answer when the shared vault is on another device. |
| `io` | The account file cannot be read or written. |
| `unavailable` | Any other Apassy Connect answer. The text never contains the server's text. |

Use `callSecret` for `account_secret`. Its result contains one `code` field.
The account snapshot and events contain no code.

Open a URL only when the step is `open_url`. Use `NSWorkspace` and open
only HTTPS URLs, once for each attempt.

The `id` of an account device is the part of its Devices row ID after
`account:`. Read `removable` from the account snapshot.

## Backups

The backup versions that Apassy Connect keeps for the account
([connect-account-v1](../connect-account-v1.md) section 17), and the restore of one version
as a new local vault. These operations use no owner check. The passphrase of the version
opens the copy on this Mac.

| Op | Input | Result |
|---|---|---|
| `backups` (read) | none | `Backups` below |
| `backup_vaults` | none | `{attempt}`; the list is in `load.vaults` |
| `backup_versions` | `vault_id` | `{attempt}`; the list is in `load.history` |
| `backup_restore` | `vault_id, backup_id` | `{attempt}`; downloads and checks the version, then waits for the passphrase |
| `backup_open` | `attempt`, secret `passphrase` | `{}`; the result is in `restore` |
| `backup_cancel` (read) | `attempt` | `{restored: { id, name }\|null}` |

```text
Backups {
  state: ready|locked|signed_out,
  load: null | { attempt, step: working|done|failed,
    vaults: [{ vault_id, name, versions: n, bytes: n, newest_at }]|null,
    history: { vault_id, versions: [{ backup_id, name, size, pushed_at }], refused: n }|null,
    error: { code, text }|null },
  restore: null | { attempt, vault_id, backup_id,
    step: downloading|passphrase|opening|done|failed,
    restored: { id, name }|null, error: { code, text }|null } }
```

The core sends every field; a field that does not apply is `null`. An input with an unknown
field is `invalid_input`. The attempts of these operations have their own numbers: do not
compare them with an attempt of `account`, and do not send them to `account_cancel`.

- `state` is `signed_out` when the vault is unlocked and the account key is not open. This
  includes a Mac without an account and a Mac that was removed. Read `account` for the reason.
- `load` is the last list only. A new `backup_vaults` or `backup_versions` replaces it, also
  while it works. `vaults` is set after `backup_vaults`, and `history` after `backup_versions`.
- `vaults` includes a vault that is not on this Mac. An empty list is `done`, not an error.
- `history.versions` has the newest version first. `refused` counts the versions that failed a
  check of this Mac and are left out.
- `newest_at` and `pushed_at` are times as Connect gives them. The snapshot names no signer and
  no device: a claim of Connect must not look like a verified device.
- There is one restore at a time. `done` and `failed` end it. The result stays in the snapshot
  until the next `backup_restore`, a `backup_cancel`, or the end of the session.

### Restore

1. `backup_restore` starts in `downloading`. The size and the SHA-256 of the copy must agree
   with its signed head. Then the step is `passphrase`.
2. `backup_open` takes the passphrase that the vault had at the time of the version. The recovery
   code of the account does not open it. The step is `opening`.
3. `done` has the new vault in `restored`: its `id` in the vault list and its name, the name of the
   version with " (restored)", made shorter or numbered if necessary. The vault is locked and has a new vault ID and no sync. The core
   does not open it or replace another vault.

An `error` in the step `passphrase` keeps the downloaded copy: call `backup_open` again with the
same attempt. A `failed` restore keeps no copy: start again with `backup_restore`.

`backup_cancel` ends a list or a restore and removes the downloaded copy. It also works while the
vault is locked, and it accepts an attempt that is gone. `restored` is `null` unless the restore was
done before the cancel. Then the new vault stays: show it as restored.

A lock, a switch of the vault, a sign-out, and a new unlock end the session of these operations.
`load` and `restore` are then `null`, the downloaded copy is removed, and a late result changes
nothing.

### Events

Read `backups` after a `connect` event. An event has only topics and no attempt, so compare the
`attempt` of the snapshot. One event can have several topics.

| Change | Topics |
|---|---|
| A list is `done` or `failed` | `connect` |
| A download ends (`passphrase` or `failed`) | `connect` |
| `backup_open` starts (`opening`) | `connect` |
| `backup_open` ends without a new vault | `connect` |
| The new vault is in the vault list (`done`) | `settings` and `connect`; read `vaults` again |
| `backup_cancel` ended a restore | `connect` |
| The session ended while there was a list or a restore | `connect` |

The start of a list or of a download and the cancel of a list send no event. Read `backups` once
after the reply of the start.

### Errors of the backups

Errors of the call itself:

| Code | Meaning |
|---|---|
| `locked` | No unlocked vault. |
| `signed_out` | The account key is not open. |
| `busy` | `backup_restore`: another restore did not end. `backup_open`: the step is not `passphrase`. Any start: too many earlier steps still run. |
| `not_found` | `backup_open`: the attempt is no longer available. |
| `changed` | The account or the vault changed during the call. |
| `invalid_input` | A missing, unknown, or wrong field. |
| `unavailable` | The step could not start. |
| `cancelled` | The core is shutting down. |

`backups` and `backup_cancel` return none of these except `invalid_input`.

Errors in `load.error` and `restore.error`:

| Code | Meaning |
|---|---|
| `not_supported` | `backup_vaults`: this server keeps no backup versions. |
| `plan_required` | The plan does not allow downloads. The account flows call this `plan_needed`. |
| `gone` | Connect does not keep the vault or the version any more. |
| `busy` | Connect has too many downloads. Try again later. |
| `unreadable` | Connect cannot read its file of this version. |
| `damaged` | The version failed a check of this Mac. |
| `newer_app` | A newer version of Apassy made the version. |
| `wrong_passphrase` | The passphrase does not open the version. The step stays `passphrase`. |
| `local` | This Mac could not write or open the copy. After the download the step stays `passphrase`. |
| `already_exists` | A file is at the path of the new vault. The step stays `passphrase`. |
| `io` | The vault list could not be saved. No vault was added. The step stays `passphrase`. |
| `vaults_full` | The vault list is full. The step stays `passphrase`. |
| `invalid_input` | `vault_id` is not a vault ID. The call itself returns an attempt. |

`network`, `limit`, `removed`, `signed_out`, `changed`, `not_found`, `cancelled` and `unavailable`
have the meaning of the flow errors above. When a call to Connect ends the account session, the next
snapshot can have `state: signed_out` and no attempt instead of the error.

[Fixtures](fixtures/connect.json)
