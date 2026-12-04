# Menu bar operations

[`fixtures/menu.json`](fixtures/menu.json) contains request and response examples.

## `menu`

Send `{"op":"menu","since":1764802800}`. Set `since` to local midnight in Unix
seconds. The current snapshot uses this field only to validate the request.

The result has `vault` and `credentials` fields. `vault` has a `name` and a
`state` (`locked` or `unlocked`). If there is no vault, `vault` is `null`.
`credentials` counts active credentials in an unlocked vault. Archived
credentials are excluded. If the vault is locked or absent, the count is `null`.

Extra fields and invalid requests return `invalid_input`.

## `panel_presence`

Send `{"op":"panel_presence","state":"shown"}`. The result is `{}`. Permitted
states are `shown`, `hidden`, `later`, `screen_locked`, and `screen_unlocked`.
Unknown states and extra fields return `invalid_input`.

The current core validates these requests. A follow-up update will use them to
set banner timing.

The native app reports when the panel shows or closes. With the banner update, a
local request that still waits can show a banner after **Later** keeps the panel
hidden for 120 seconds. A screen lock permits the banner immediately. Screen
unlock restores the panel's current presence state. Remote and summary notifications
keep their current rules.
