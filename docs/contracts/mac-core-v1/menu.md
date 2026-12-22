# Menu bar operations

See [request and response examples](fixtures/menu.json).

## `menu`

Send `{"op":"menu","since":1764802800}`. Set `since` to local midnight in Unix
seconds. The optional `scope` flag adds the [vault scope](#vault-scope).

The result has `vault`, `credentials`, and `today` fields. The vault has a
`name` and a `state` (`locked` or `unlocked`). If there is no vault, `vault`
is `null`. The count includes active credentials in an unlocked vault.
If the vault is locked or absent, the count is `null` and `today` is empty.

The Today section shows up to five decisions from the most recent History page.
It includes decisions at or after `since`, with the newest first. Each row has the
numeric History `id`, `at` in Unix seconds, `agent`, `credentials`, `outcome`,
`device`, and `production`. The app uses the History outcome labels.

## `quick_search`

Send `{"op":"quick_search","query":"stri","limit":8}`. The limit can be 1 to 20
and defaults to 8. The optional `scope` flag adds the [vault scope](#vault-scope).
An empty query returns the first matching active credentials
in library order. Archived credentials are excluded.

The result includes the vault name, an opaque `session` identifier, and
`results`. Each result has `id`, `name`, `kind`, `revision`, `production`,
`variable`, and `username`. The variable and username can be
`null`. The result includes `copy_label` unless the item is a structured file.
Open a file in the app for preview or export. Only a login with a visible username includes that value. The result
contains no secret values.
If the clipboard helper is unavailable, the result also includes a
`clipboard_note`. The app shows the note and disables secret copy.

For a secret copy, pass the session identifier, the credential ID and
revision, and the primary field to [`item_copy`](item_edit.md). The core
uses the current owner-check policy and reports the clipboard clear time.
The app copies a visible username as ordinary clipboard text after it
checks that the selected result is current.

Quick search returns `locked` or `no_vault` if an unlocked vault is unavailable.
Invalid requests and extra fields return `invalid_input`.

## Vault scope

Send `"scope":true` with `menu` or `quick_search` to get the vault and the unlock that
the rows came from:

```json
{"scope":{"path":"/…/Personal.apassy","unlock_id":"3f…"}}
```

The field is in `result`, beside the other fields. Its `path` and `unlock_id` are those of
[`session`](session.md), read in the same step as the rows. In `menu`, `scope` is `null` while
no vault is unlocked. `quick_search` returns its usual error then. The flag defaults to `false`,
and a reply without it has no `scope` field.

Credential IDs, History IDs, and vault names repeat between vaults. Keep the scope with each row
that can open in the main window. Before the app opens the row, it reads the scope again and
compares both fields. A lock, an unlock, or a change of the vault gives another scope, and the
row must not open. The scope covers the active vault only. For additional vaults, see
[session operations](session.md#additional-vaults).

## `panel_presence`

Send `{"op":"panel_presence","state":"shown"}`. The result is `{}`. Permitted
states are `shown`, `hidden`, `later`, `screen_locked`, and `screen_unlocked`.
Unknown states and extra fields return `invalid_input`.

The native app reports when the panel shows or closes. A local question can
show a banner after the panel stays hidden for more than 120 seconds from
startup or from **Later**. A screen lock permits the banner immediately.
Screen unlock restores the panel's current presence state. Opening the panel
resets the delay. Remote and summary notifications keep their current rules.
