# Menu bar operations

See [request and response examples](fixtures/menu.json).

## `menu`

Send `{"op":"menu","since":1764802800}`. Set `since` to local midnight in Unix
seconds.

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
and defaults to 8. An empty query returns the first matching active credentials
in library order. Archived credentials are excluded.

The result includes the vault name, an opaque `session` identifier, and
`results`. Each result has `id`, `name`, `kind`, `revision`, `production`,
`copy_label`, `variable`, and `username`. The variable and username can be
`null`. Only a login with a visible username includes that value. The result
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

## `panel_presence`

Send `{"op":"panel_presence","state":"shown"}`. The result is `{}`. Permitted
states are `shown`, `hidden`, `later`, `screen_locked`, and `screen_unlocked`.
Unknown states and extra fields return `invalid_input`.

The native app reports when the panel shows or closes. A local question can
show a banner after the panel stays hidden for more than 120 seconds from
startup or from **Later**. A screen lock permits the banner immediately.
Screen unlock restores the panel's current presence state. Opening the panel
resets the delay. Remote and summary notifications keep their current rules.
