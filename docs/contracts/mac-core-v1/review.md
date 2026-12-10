# Credential rules and restore review

`review_items` returns the credentials that need review in the unlocked vault, for example `{"count":1,"items":[{"id":13,"name":"Stripe live"}]}`. The `review`, `items`, `session`, and `sync` topics can change the list. Clear the list immediately when the session changes.

`item_actions` includes the following fields.

| Field | Value |
| --- | --- |
| `answers` | Active answers with `id`, `project`, `duration`, `scope`, and `action`. Duration is `until_lock`, `for_24_hours`, or `always`. |
| `always_ask` | Boolean state of the credential rule. |
| `review` | Null, or the `declaration`, `variable`, `variable_field`, and `connector` to review, with an opaque `digest` for the settings shown. `variable` is the name of the environment variable, for example `STRIPE_SECRET_KEY`. `variable_field` says what it gets, for example `Gets the field Token`. A setting that has no value is null. |

These operations take the credential `id` and `revision`. They use `item_attempt`, `item_cancel`, and owner checks with subject `item`.

| Operation | Additional request fields | Owner check |
| --- | --- | --- |
| `item_answer_remove` | `answer`, the ID of an active answer for this credential | None |
| `item_always_ask` | `always_ask`, the new boolean state | Required to turn off |
| `item_exception_remove` | `agent` and `kind` from the agent detail | Required for `never` and `always_ask`. Removing an `only` entry takes away access. |
| `item_confirm_review` | `review_digest` from the shown `item_actions.review.digest` | Fresh local check |

Each agent exception has `item_id`, `revision`, `credential`, and `rule`. Use the exception's `rule` as `kind`. A successful removal emits `agents`.

The broker returns `review_required` until the owner confirms the restored settings. Rust checks the digest before it asks for the owner check, and checks the vault epoch, credential revision, and digest again before it confirms. Changed settings give `conflict`, either in the operation error or in the failed `item_attempt.code`. Refresh the settings after a conflict. Confirmation emits `review` and `items`.
