# History operations

History shows decisions, denied credential requests, and request-only refusals from this Mac.
Each request rejects unknown fields. See [the fixtures](fixtures/history.json) for examples.

## List

`history` takes `pages` (1 to 10), `filter` (`all`, `asked_you`, `automatic`, or `denied`),
an optional `agent` name or `agent_id`, and an optional `stamp` string. Each page adds up to 200 decisions and 200 denied
access requests. History also reads the vault's bounded activity log for request-only
refusals. The list sorts all sources by time, most recent first.

A full reply has `stamp`, `unchanged: false`, `entries`, `agents`, `more`, `none_yet`, and
`attempt`. The agent menu and `none_yet` describe the loaded scope before filters.
The three entry kinds are `run`, `mail_task`, and `request`. The source and ID form
a stable row key (`d:`, `r:`, or `a:` followed by the ID). Only a decision row has `detail: true`.
Times are Unix seconds. An access denial can supply `text`. A decision can supply a short
`reason` from the reason table. `device` names the device for `allowed_on` and `denied_on`.

A stamp is a 16-character lowercase hexadecimal value. It includes the vault epoch,
the count and newest ID of each source, the latest denial time, and the action sequence.
The client can reuse it for the same filter, agent, and page count. A match returns
only `stamp`, `unchanged: true`, and `attempt`.

## Detail

`history_entry` takes a decision `id`. It returns facts, the long reason, the original
note when it adds information, the masked command summary, detail rows, and next-time rows.
The `view` is the lowercase SHA-256 digest of the compact canonical entry JSON before
the core adds `view`.

Each next-time button has a stable `id`, a label, a spoken label, a role, and a
`loosens` flag. Open Credential and Open Settings provide a navigation target in
`target.item` or `target.settings`. Other buttons have a null target.

## Actions

`history_act` takes a decision `id`, the current `view`, and a `button` ID. The core
reads the decision again and verifies the view and action before it changes the vault.

| Button ID | Effect |
|---|---|
| `remove_answer` | Remove the remembered answer. |
| `forget` | Remove active patterns for the command. Blocked patterns stay. |
| `always_ask` | Make the agent ask for this credential each time. |
| `never` | Deny the credential to this agent. |
| `allow` | Save the project answer that the question offered. |
| `remove_exception` | Remove an exception for the agent and credential. |
| `turn_off` | Turn off Always ask me for the credential. |
| `open_credential`, `open_settings` | Navigate in the Mac app. |

Tightening replies with `state: "done"` and a status `message`. Loosening replies with
`state: "checking"` and an `attempt` ID. Rust checks the owner proof for the action
and vault session, and checks that the current decision still offers the action.
The shared owner check has `subject: "history"` and `question: null`.
The client replies with `owner_check_finish`.

The list's `attempt` has `id`, `decision`, `button`, `state` (`checking`, `success`,
or `failed`), and a nullable `message`. The `history` topic signals an action or attempt
change. Clients also reload History on `session` (lock, unlock, or vault switch) and on
`questions`. On `items` or `agents`, the app reloads without a stamp because item and
agent names can change. The app polls every 10 seconds while History is visible.

If another owner check starts after `history_act` replies with `state: "checking"`,
the attempt can finish with `state: "failed"` and an owner check message. Retry when
the other owner check ends.

Errors include `changed` for a stale view, `not_offered` for an unavailable or navigation
button, `busy` for a pending owner check, `not_changed` for a failed write, `not_found`
for a missing decision, and `locked`, `no_vault`, and `invalid_input`.

## Mac navigation

`AppRouter.openHistory(nil)` opens the History list with its current filter.
`entry=<entry_id>` opens the detail of a decision, even if its row is outside the current page.
`agent=<agent_id>` filters History by the agent ID. Unknown values leave the current filter in place.

## Outcome labels

| Core outcome | Mac label | Tone |
|---|---|---|
| `allowed_by_bouncer` | Allowed automatically | Success |
| `allowed_by_you` | Allowed by you | Success |
| `allowed_on` | Allowed on {device} | Success |
| `denied_by_you` | Denied by you | Neutral |
| `denied_on` | Denied on {device} | Neutral |
| `denied_by_bouncer`, `denied`, `not_allowed` | Denied automatically | Neutral |
| `token_expired` | Token expired | Neutral |
| `no_answer`, `timed_out` | Expired | Warning |
| `invalidated` | Request invalidated | Warning |
| `another_question_pending` | Another question was pending | Warning |
| `failed` | Request failed | Warning |
| Any new outcome | Unknown outcome | Neutral |
