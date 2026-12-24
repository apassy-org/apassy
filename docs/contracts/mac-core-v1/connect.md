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

[Fixtures](fixtures/connect.json)
