# Question operations

| Operation | Request fields | Result |
| --- | --- | --- |
| `questions` | None | A snapshot with `broker`, `vault`, `questions`, `closed`, and `attempt`. |
| `question_answer` | `id`, `view`, `answer` (`deny`, `once`, `in_project`, `save`, or `use_existing`), optional `scope`, `auto`, `values`, and `item`. | `{"state":"done","outcome":"denied"}` or `{"state":"checking","attempt":1}`. The call returns before the answer completes. |
| `question_items` | `id`, `view`, optional `query`. | `{"items":[{"id":12,"name":"Test key","subtitle":"API key · 1 field","env_names":["TEST_KEY"]}]}`. |
| `question_later` | None | `{}`. Cancels the active panel check. The request keeps its original deadline. |
| `owner_check_finish` | `check_id`, `outcome`, and `passphrase` for the `passphrase` outcome. | `{}` or `not_found` if the check ID or reply method does not match the active check. The call does not acquire the host lock. |
| `owner_check_engaged` | `check_id` for the first input in a request panel passphrase field. | `{}` or `not_found` if that check no longer waits for input. This call carries no passphrase and does not finish the check. |

A question snapshot has these fields.

- `broker` is a boolean. `vault` is `unlocked` or `locked`. A core without a selected vault reports `locked`.
- `questions` lists local requests in arrival batches. Within a batch, the shortest time left comes first. The panel adds regular cards after this list and keeps the request on screen while the owner reads it. A priority service card can take the place of a run whose automatic check yields to the card. `position` starts at 1. `count` is the number of questions in the snapshot.
- A question has an opaque numeric `id` unique across kinds. `kind` is `run` or `credential`. The core reserves `access` for later use. A client can show an update control for an unknown kind.
- A run question has `id`, `view`, `position`, `count`, `agent`, `credentials`, `title`, `project`, `project_text`, `folder`, `action`, `effect`, `hosts`, `reason`, `why`, `purpose`, `purpose_is_mixed`, `note`, `variables`, `command`, `production`, `cloud`, `flags`, `answers`, `default_once`, `fresh`, `seconds_left`, and `waiting_for_unlock`. Credential names, hosts, and flags are arrays of strings. `project` is null or an object with a `label`. `reason` is the broker's `ReasonKind` name. `effect` is `action`, `send_mail` for one send of an approved mail task, `fill_login` for a browser fill, or `capture` for a run without a credential, which gives Apassy one to save. `purpose` has only words of the agent and `note` only words of Apassy; both are one line. Apassy writes the purpose of a run with an empty `folder` and of a capture, so it is a `note`. The purpose of a browser fill has words of both: `purpose_is_mixed` is true, and the panel gives it a neutral label. The snapshot contains no secret values from the vault.
- `view` is lowercase SHA-256 hex of the compact canonical question entry. It excludes `view`, queue position and count, seconds left, and the current owner-window state. Pass it back unchanged with the question ID.
- `answers.once` is a boolean. `answers.in_project` is null or an object with `action`, `production`, and `scopes`. The scopes are `["until_lock","24h","always"]`. An `in_project` answer can set `scope` to one of these values. Omit `scope` to use `always`. A scope on another answer returns `not_offered`.
- `until_lock` applies only to the current unlocked vault session. `24h` expires 24 hours after the core saves the answer. `always` has no expiry.
- `default_once` enables Return for Allow Once when the question offers it and the run is neither production nor delete. `fresh` tells the panel whether an explicit Allow Once click appears to need a fresh check. Rust makes the final decision when the owner clicks. `seconds_left` rounds up.
- While the vault is locked, `questions` lists the runs that wait for unlock by deadline, with `waiting_for_unlock:true`. The run wire request carries a token and item IDs. The entries use a generic agent label and empty credentials, project, and command fields. The empty `action` and `reason:"Other"` are placeholders. The panel uses the title and offers only vault unlock. If the run still needs an answer after unlock, the broker adds a normal question with its own ID and `waiting_for_unlock:false`.
- `closed` lists up to 256 recent ends, oldest first. Each has `id`, `agent`, `question_kind`, `kind`, `outcome`, and `at` in Unix seconds. `kind` is `answered_here`, `answered_elsewhere`, `expired`, `vault_locked`, or `withdrawn`. Answered run entries have outcome `allowed` or `denied`. Answered credential entries can have outcome `saved`, `linked`, or `denied`. For other entries, `outcome` equals `kind`. `device` is present when a remote answer names a device. Each snapshot can repeat entries from earlier snapshots. A vault lock or switch clears the list. While locked, this list contains only expired unlock waits. These entries use the generic agent label and set `kind` and `outcome` to `expired`.
- `attempt` is null or the latest attempt with `id`, `question`, `answer`, `state` (`checking`, `success`, or `failed`), and a nullable `message`. A `questions` topic reports queue changes and attempt updates.

Use `auto:true` with `answer:"once"` for the first question. Rust starts at most one automatic check per waiting question. It skips the check if the owner window would cover an explicit Allow Once click, or if the question is a cloud run or offers a credential classification. A passed automatic check allows the exact, unchanged question once if it is still first. If Touch ID fails or the owner cancels it, the attempt reports `failed` and the question stays in the queue. An explicit answer cancels an active automatic check. If the owner selects Use Passphrase, first enters text in the passphrase field, or submits the passphrase, the check becomes explicit. The panel sends `owner_check_engaged` once for the first input in an automatic passphrase check. The question must still wait and match the original view, and it can be at any position in the queue. An in-project answer always needs a fresh check. A successful answer can start the owner window after the queue accepts the proof.

The core returns `not_waiting` when a request no longer waits, `changed` when the view changes, `busy` when an owner check prevents a new attempt, and `not_offered` for an unavailable answer, scope, or automatic check. The `busy` code covers question and card checks. Touch ID vault unlock runs separately. The core can also return `locked`, `unavailable`, `invalid_input`, or `not_found`. A credential answer can fail with `conflict` if the request closes before the core can save it.

### Credential questions

A credential question appears while a local agent waits and the unlocked vault has its
field list. A new wait gets a new ID. The entry shares the queue, timing, agent, title,
and project fields with a run question. It has `name`, `purpose`, `where_to_get`,
`where_domain`, `save_to`, `fields`, `answers`, and `notification_key`. The latter
matches the credential request ID in a notification route. Show the location as plain text.
`save_to` is the vault name followed by the folder path, if present. Each field has a
`label`, an optional `env_name`, `secret`, and `kind` (`text`, `secret`, `url`, or
`username`). The answers object has `save` and `use_existing`. `fresh` applies to
Use Existing. `waiting_for_unlock` is always false.

- `save` takes one value per field in order. Each value is a string of lowercase hex
  UTF-8 bytes. The core trims the text and requires a value in every field and at least
  four bytes per secret field. The core saves the new item and settles the request in
  one transaction. This needs no owner check. The core reports a successful attempt
  and a closed entry with outcome `saved`.
- `question_items` returns up to 50 entries sorted by name from the open vault. It
  excludes archived items and items that the agent's Never rules hide. The result has
  metadata and variable names only.
- `use_existing` takes the selected `item` ID. It needs an owner check. A current
  Touch ID window can cover the check. The core verifies the selection again and
  settles the request with that item. The closed entry has outcome `linked`.
- `deny` dismisses the request immediately. Run-only answers and `auto:true` return
  `not_offered` for a credential question.
- A save or link on a request that ends during the attempt reports a conflict. An
  external save closes as `answered_elsewhere` with `saved`. An external dismissal
  closes as `withdrawn`. A deadline closes as `expired`. Lock cancels a credential
  attempt and clears credential questions and their closed entries.
- No values appear in snapshots, callbacks, errors, or logs.

### Owner-check callback

The Rust owner-check thread sends a `check` event with `check_id`, `attempt`, `subject`, `question`, `item`, `method`, `title`, `reason`, `fresh`, `allow_passphrase`, and `error`. The ID is 32 lowercase hex characters. `subject` identifies the domain. For a question check, it is `question` and `question` is the numeric ID of the request. For Use Existing, `subject` is `credential` and `question` is the credential question ID. For a card check, `subject` is `card` and `question` is the card ID. For subjects outside the request panel, `question` is null. `item` is a numeric credential ID or null. `attempt` is the ID from `question_answer`. `method` is `touch_id` or `passphrase`. `error` is null, `touch_id_failed`, or `wrong_passphrase`. A `cancel` event contains only `type` and `check_id`.

Copy the callback JSON before return. Schedule `owner_check_finish` on a separate Swift queue. Send `passed` only after LocalAuthentication succeeds for the same check ID. Other Touch ID outcomes are `cancelled`, `failed`, `use_passphrase`, `unavailable`, `not_enrolled`, and `locked_out`. A passphrase check accepts `passphrase` or `cancelled`. An automatic Touch ID failure ends the attempt immediately. Rust offers a passphrase if Touch ID is unavailable or if the owner selects Use Passphrase. An explicit check (Allow Once or Allow in Project) offers a passphrase after three Touch ID failures. Rust verifies the passphrase and requests another entry if it is incorrect.

Invalidate the LocalAuthentication context on cancellation or completion. Rust discards late results and cancels checks after 180 seconds or when the question ends. The signed Mac process trusts its registered authenticator. Rust issues each proof and binds it to the action and vault session.

The [run fixtures](fixtures/s2.json) and [credential fixtures](fixtures/questions.json) contain synthetic requests, replies, and callbacks.
