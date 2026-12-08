# Credential rules and restore review

`review_items` returns `{"count": 1}` for the open vault. The `review`, `items`, and `session` topics can change this count.

`item_actions` includes the following fields.

| Field | Value |
| --- | --- |
| `answers` | Active answers with `id`, `project`, `duration`, `scope`, and `action`. Duration is `until_lock`, `for_24_hours`, or `always`. |
| `always_ask` | Boolean state of the credential rule. |
| `review` | Null, or the `declaration`, `variable`, and `connector` to review. A setting that has no value is null. |

These operations take the credential `id` and `revision`. They use `item_attempt`, `item_cancel`, and owner checks with subject `item`.

| Operation | Additional request fields | Owner check |
| --- | --- | --- |
| `item_answer_remove` | `answer`, the ID of an active answer for this credential | None |
| `item_always_ask` | `always_ask`, the new boolean state | Required to turn off |
| `item_exception_remove` | `agent` and `kind` from the agent detail | Required for `never` and `always_ask`. Removing an `only` entry takes away access. |
| `item_confirm_review` | None | Fresh local check |

Each agent exception has `item_id`, `revision`, `credential`, and `rule`. Use the exception's `rule` as `kind`. A successful removal emits `agents`.

The broker returns `review_required` until the owner confirms the restored settings. Rust checks the vault epoch, credential revision, and settings again before it confirms. Confirmation emits `review` and `items`.
