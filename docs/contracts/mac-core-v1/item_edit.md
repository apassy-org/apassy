# Credential forms and actions

These operations use the standard Mac core envelope. A request has an `op`
field. Credential IDs and revisions come from `item`. Each operation checks
the active vault session.

| Operation | Request fields | Result |
| --- | --- | --- |
| `item_actions` | `id` | `id`, `revision`, `production`, `archived`, `copyable`, `codes`, `clipboard`, `clipboard_note` |
| `item_form` | `id` | The draft fields, `id`, `revision`, `secrets` presence flags, and `environment` |
| `item_create` | `draft`, optional `secrets` and `detail_secrets` | `id`, `revision` |
| `item_update` | `id`, `revision`, `draft`, optional `secrets` and `detail_secrets` | `id`, `revision` |
| `item_environment` | `id`, `revision`, `environment` | Attempt |
| `item_reveal` | `id`, `revision` | Owner-check attempt |
| `item_reveal_field` | `id`, `revision`, `field` | Owner-check attempt |
| `item_revealed` | `attempt` | `id`, `seconds`, `values` |
| `item_copy` | `id`, `revision`, `field`, optional `session` | Owner-check attempt |
| `item_code_copy` | `id`, `field` | Owner-check attempt |
| `item_archive` | `id`, `revision` | Empty object |
| `item_unarchive` | `id` | Owner-check attempt |
| `item_delete` | `id`, `revision` | Owner-check attempt |
| `item_attempt` | `attempt` | `attempt`, `id`, `action`, `state`, `outcome`, `clear_in`, `message` |
| `item_cancel` | `attempt` | Empty object |

`copyable` contains field names. Each `codes` entry contains a `field` and
`label`. `clipboard_note` is null when copying is available. The details
view displays the `production` flag as read-only. The Edit form can change
this flag through `item_environment`. Accepted environments are `local`,
`development`, `staging`, and `production`. Turning Production on returns
a completed attempt without an owner check. Turning it off requires an
owner check. A request that leaves Production unchanged returns
`invalid_input`. An unset or unconfirmed
environment displays as Off. The vault applies its conservative policy
until the owner sets an environment.

A draft contains `kind`, `name`, `service`, `project`, `notes`,
`username`, `website`, `host`, `database_name`, `field_name`,
`public_label`, and `details`. Each detail has a `label`, `value`,
`hidden` flag and optional `stored` field name. A hidden detail has an
empty `value`. A `stored` field name identifies a hidden detail of the
same credential.

In a save request, inputs in `secrets` (`token`, `password`,
`private_key`, `key_passphrase`, `custom_value`) and `detail_secrets`
are lowercase hexadecimal UTF-8 bytes. Put each detail secret at the
position of its detail. Use null for a detail with no input. A missing or
empty input keeps the saved value on update. In a form reply, `secrets`
contains booleans. A form reply contains no hidden values.

An attempt starts with `attempt` and `state` (`checking` or `done`).
Rust applies the global owner-check window (ADR 0030). Owner-check callbacks
carry `subject: "item"`, the item ID, and a null `question`. Use the
existing `owner_check_finish` operation to answer a check. After an
`items` event, read `item_attempt` to get its state. The action is
`environment`, `reveal`, `copy`, `code_copy`, `unarchive`, or
`delete`. State is `checking`, `done`, or `failed`. Outcomes are
`saved`, `revealed`, `copied`, `restored`, and `deleted` on success
and null otherwise. A failure includes a `message`. A copy includes the
number of seconds before the scheduled clipboard clear in `clear_in`.

`item_reveal` shows all secret fields of the credential. It accepts no
`field`: a request with one returns `invalid_input`. `item_reveal_field`
shows one secret field. Its `field` is a name from `copyable`. A request
without a `field` or a `revision` returns `invalid_input` and never becomes
a reveal of all fields. An empty or unknown name, a visible field, and a
one-time password setup key return `not_offered` without an owner check. An
old revision returns `conflict`. The attempt keeps the field of its owner
check, reads no other secret, and has the action `reveal`. A later request
cannot change the field. Use this operation when the client needs one value,
such as the text of a note or the contents of a file.

`item_revealed` returns the fields once per successful reveal, for up to
30 seconds. After `item_reveal_field`, `values` has only the requested field. Each entry contains `field`, `label`, and `hex`. Only this
operation can return secret values. Read the reply with `callSecret`.
The core discards the reveal after the take. The client clears its display
when the time expires, the item changes, or the vault session ends.

Quick Access sends the session identifier from [`quick_search`](menu.md)
with the copy request. The core returns `conflict` if the vault session changed.

Copy Secret clears its exact write after 30 seconds. Copy Code clears its
write when the code changes, with a minimum of 10 seconds and a maximum of
30 seconds. Lock, vault switch, and shutdown clear the current write if it
is still on the clipboard. The core sends no one-time code or setup key to
the client. Archived credentials prevent both forms of copy. The owner
can delete an archived credential.

Errors include `invalid_input`, `no_vault`, `locked`, `not_found`,
`conflict`, `busy`, `not_offered`, `clipboard_unavailable`,
`cancelled`, and `internal`. A revision conflict can also occur during
an owner check. A cancelled check makes no change.

See [the wire fixtures](fixtures/item_edit.json).
