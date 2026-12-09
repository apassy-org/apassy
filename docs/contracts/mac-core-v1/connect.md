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
  state: none|loading|locked|signed_out|unreachable|removed|old|open|unsupported,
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

For a completed join, `has_remote_vaults` is true if Apassy Connect has a vault
that is not on this Mac. In the `owner_check` step of `sign_out`,
`waiting_change_vault` names the first vault whose latest changes are not
confirmed at Connect. `waiting_change_count` gives the number of these vaults.
These fields are optional.

Use `callSecret` for `account_secret`. Its result contains one `code` field.
The account snapshot and events contain no code.

Open a URL only when the step is `open_url`. Use `NSWorkspace` and open
only HTTPS URLs, once for each attempt.

The `id` of an account device is the part of its Devices row ID after
`account:`. Read `removable` from the account snapshot.

[Fixtures](fixtures/connect.json)

