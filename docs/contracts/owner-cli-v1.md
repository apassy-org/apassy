# Owner wire version 1

Date: 2026-10-01. Decision: [ADR 0017](../adr/0017-owner-command-line.md). Code: `src/owner/wire.rs` (types), `src/owner/client.rs` (client), `src/desktop/owner_socket.rs` (listener), `src/desktop/owner_cli.rs` (commands).

## Fresh checks for backup, export and tokens (2026-10-31)

[ADR 0030](../adr/0030-owner-check-window.md) requires a fresh local owner
check for an encrypted backup (from Settings or the CLI), CLI decision export,
and registering an agent/issuing its token. A command-line session and the new
owner-check window cannot replace those checks. Restore still verifies the typed
backup passphrase and opens the restored vault locked. This supersedes earlier
wording below that allowed these commands using only an open CLI session.

Superseded 2026-11-02 by the global window of ADR 0030: inside an open window
these commands, `agent_rotate` and `agent_connect` complete without a
new check. Exception (review 0.5.16, 2026-11-03): `agent_add_remote` always asks
for a fresh local Touch ID or passphrase check, also inside an open window,
because its bearer token works from the internet and the CLI session proves no
owner at the Mac (`OwnerAction::needs_fresh_local_check`). Exception (hardening of
2026-12-01): `login` (`OwnerAction::OpenCliSession`) also always asks for a fresh
local check, also inside an open window: the session it makes is a bearer token for
up to 12 hours (`needs_fresh_local_check`; the window's `eligible` excludes
`OwnerRequest::OpenCliSession`).


## Headless owner service: `apassy owner serve` (2026-11-10)

ADR [0045](../adr/0045-linux-vault-passkeys.md), Linux. Code: `src/owner/serve/`
(service), `crates/apassy-app/src/owner.rs` (command).

```
apassy owner serve VAULT [--idle-minutes N] [--keyring]
```

- Runs in the foreground. stdin and stdout must be terminals, and prompts use
  `/dev/tty`; a pipe, a file, `/dev/null` or a service manager is refused before the
  vault opens (exit 1). The passphrase is typed without echo; it never comes from an
  argument or an environment variable. `--keyring` unlocks with the Secret Service
  item of the explicit `keyring-enable` opt-in; approvals still ask for the passphrase.
- After the unlock it hosts the window's services with the window's code and modes:
  the agent broker (`broker.sock`, wire v0) and the browser socket (`browser.sock`,
  browser-v1) in the data directory (`0700`, sockets `0600`). Every browser
  request but `status` and `show` passes the same peer check as in the window
  (`browser::caller::peer_identity_seen`, browser-v1 section 1); on Linux each browser
  connection must also be the same user by kernel peer credentials. It does
  not host `owner.sock`: the owner commands of this document need the window.
- One owner process for each data directory: the window and `owner serve` hold an
  exclusive lock on `owner.lock` there. A second one exits with "Another Apassy owner
  process … runs". The browser host and agents find whichever runs.
- Each request that needs the owner shows as a card with the facts of the window's card
  (agent, credentials, command and folder; site, login and username; for passkeys the
  origin, RP ID, account and user verification). Only a typed `approve` (`approve N` to
  choose a passkey account; `grant`, `grant any` for an access request) followed by the
  vault passphrase, or `approve polkit` on Linux, makes the owner proof for that one
  action. `deny` refuses. Three wrong passphrases refuse the request. No answer is
  reused for another request. While a card is open, another browser request gets `busy`.
  A browser card closes at 215 s, or when the browser hangs up (`cancelled`); a run
  closes when the broker stops waiting.
- Supported browser commands: `status`, `show`, `logins`, `suggestions`, `fill`,
  `update`, `save`, `create`, `fill_code`, `passkey_get`, `passkey_create`. Agent fills
  of the browser and browser-debugging permission answer `unsupported`. Access request
  grants use mode `ask`; "approve and remember" and project answers need the window.
- It locks the vault and stops on `lock`, `quit`, the end of the terminal, and the
  inactivity time: `--idle-minutes N` (1 to 1440), else the "Lock after inactivity"
  time of `device-policy.json` (15 minutes, 1 hour, 4 hours), else 15 minutes
  (`owner::serve::lock::lock_settings`). Only a typed line is owner input; the time
  counts on the sleep-inclusive clock, and an active desktop idle hint postpones it.
  With the policy "When the screen locks or the computer sleeps" it also stops at a
  screen lock, sleep, user switch or session end (`owner::serve::lock_observer`: D-Bus
  with the `session-bus` feature, else the clock gap after a sleep). A damaged policy
  file gives the default time and the session rule. SIGTERM, SIGHUP and SIGINT end
  the process at once; the kernel frees the key memory, closes the sockets and frees
  `owner.lock`, and the next start removes the stale socket files.

## 1. Transport

- A Unix socket: `owner.sock` in the data directory ([`paths::data_dir`](../../src/paths.rs)), or `APASSY_OWNER_SOCKET`. The directory has mode `0700`, the socket `0600`. There is no peer-credential check.
- One request per connection: one line of JSON, at most 2 MiB, then one line of JSON back, at most 32 MiB. The client waits up to 240 s, because an owner check waits up to 180 s for Touch ID.
- At most 8 connections at one time. The 9th gets `busy`.
- The agent profile denies the socket (ADR 0017, section 4).

## 2. Request

```json
{ "v": 1, "session": "apassy_cli_…", "command": { "cmd": "item_add", "item": { … } } }
```

| Field | Value |
| --- | --- |
| `v` | `1`. Another value gets `bad_version`. |
| `session` | The token of `login`. Left out when there is none. |
| `command` | An object with `cmd` and the fields of the command (section 4). |

Item and agent references are text: an ID, or the exact name without regard to case. Two items with the name give `ambiguous` with their IDs. A revoked agent loses to an active one with the same name.

## 3. Response

```json
{ "ok": true, "code": "ok", "message": "CLI key is added with ID 7.", "data": { "type": "items", "items": [ … ] } }
```

`message` is text for the owner. It has no secret value. `data.type` is one of `none`, `status`, `code`, `session`, `items`, `item`, `events`, `agents`, `agent`, `token`, `remote_token`, `lifetime`, `requests`, `runs`, `patterns`, `activity`, `export`, `bindings`, `added`.

Only three types hold a token: `session` (after `login`), `token` (after `agent_add` and `agent_rotate`), and `remote_token` (after `agent_add_remote`: `agent`, `token`, and `mcp_url`, the MCP address of this Mac's node). `code` holds a generated current TOTP code after a fresh exact owner check, with `seconds_left` and `copied: false`; `copy: true` omits the code and returns `copied: true`. No type holds a stored secret or OTP seed. `item` names the secret fields and the hidden details, without values. CLI code cannot reuse the Touch ID window because a bearer session does not prove interactive-owner provenance (ADR 0034).

## 4. Commands

S: needs a session. C: asks for the owner check in the window, then answers.

| `cmd` | Fields | S | C | Notes |
| --- | --- | :-: | :-: | --- |
| `status` | | | | Counts of waiting runs, open requests, and reviews only with a valid session. |
| `login` | | | C | `data.session.token`. `vault_locked` when the vault is locked. Always a fresh check: an open owner window never covers it. |
| `logout` | | S | | Ends the session of the request. |
| `lock` | | | | Ends every session. |
| `show` | | | | Brings the window to the front. |
| `code` | `item`, `copy` | S | C | Exactly one OTP setting. Fresh local check for every request, including inside an owner window. Copy uses the app's expiring clipboard and returns no value. |
| `add` | `secret`, `folder`, `create_folder` | S | | ADR 0025 §4. `secret` is the pasted text: a secret, a `KEY=value` line, a `.env` file, a URL with credentials, or an `otpauth://` link. The app detects each credential and adds all of them in one transaction (all or none), each with its variable, declaration, declaration sources, provider, and folder. A title that exists gets ` 2`, ` 3`, …; a variable of another item becomes the automatic name. A known provider gets a placeholder for its hosts when the value allows one. `folder` is a path such as `Work/Acme` (exact names, else without regard to case); a missing folder is `not_found` unless `create_folder` is true. No owner check: a new credential moves no authority. `invalid_input` when the text has no credential. `data.items` (type `added`) has one row for each: `id`, `name`, `kind`, `variable`, `environment`, `folder` (`Work / Acme`, empty at the top level), and `summary` (`Anthropic API key · ANTHROPIC_API_KEY · production`). `apassy add` uses it. |
| `item_list` | `query`, `archived` | S | | |
| `item_show` | `item` | S | | Plain fields, secret field names, details (hidden ones without a value), variable, declaration (stored or suggested), connector, review state, times. |
| `item_add` | `item` | S | | `item.kind` and the main `secret` are required. |
| `item_edit` | `item`, `revision`, `changes` | S | | A field that is not in `changes` keeps its value. `revision` defaults to the current one. |
| `item_delete` | `item`, `revision` | S | | |
| `item_archive` | `item` | S | | |
| `item_unarchive` | `item` | S | C | |
| `item_history` | `item`, `limit` | S | | 1 to 1000, default 50. |
| `item_set_variable` | `item`, `name`, `field`, `hosts` | S | C | No `hosts`: the real value. `hosts`: a placeholder (ADR 0011). `field` is a field name or a detail label; the default is the main secret. |
| `item_bind_variables` | `variables` | S | C | Each entry has `item_id` and `name`. At most 200. The main secret of each item, with the real value. The app refuses an invalid name, a name of another item, an item that has a variable, and an item without a secret value before the check. The check (`BindVariables`) lists the rest. `data.results` (type `bindings`) has one row for each entry: `item_id`, `name`, `bound`, and `reason` when it is not bound. When every entry is refused, the answer comes at once, without a check. `apassy import --bind` uses it. |
| `item_clear_variable` | `item` | S | | Also removes every process grant of the item. |
| `item_set_declaration` | `item`, `declaration` | S | C | A field that is not given keeps the stored value or the suggestion. `provider: ""` is no provider. |
| `item_set_connector` | `item`, `base_url` | S | C | An API key item only. |
| `item_clear_connector` | `item` | S | | Also removes the operation grants. |
| `item_confirm_review` | `item` | S | C | |
| `agent_list` | | S | | |
| `agent_show` | `agent` | S | | Process grants with rules, operations, requests. |
| `agent_add` | `name` | S | | `data.token`, one time. |
| `agent_add_remote` | `name`, `days` | S | C | 2026-11-03, plan "Bouncer section" decision 4, the CLI fallback of the MCP authorization flow. A remote agent of this Mac's node for a client that cannot connect by itself: a vault agent of kind `cloud` with no item (`see_all` 0, `connected_with = token`) and a relay agent with a bearer token of `days` days (1 to 365, default 90). A name that another active agent has gets a number (`Grok Bot 2`). Remote access must run, else `remote_access_off` before the check. The fresh check `AddRemoteAgent` names the name and the days; an open owner-check window never covers it. `data.remote_token`, one time: the token and `mcp_url`. The window does not show the token. Every run of the agent asks the owner. `apassy agent add-remote NAME [--days N]` uses it. |
| `agent_revoke` | `agent` | S | | |
| `agent_rotate` | `agent` | S | C | `data.token`, one time. The window does not show it. |
| `agent_see_all` | `agent`, `on` | S | C when `on` | |
| `token_lifetime` | `days` | S | C when `days` | Without `days`: the lifetime. |
| `grant_set` | `agent`, `items`, `folder`, `mode` | S | C | No `folder`: any folder. `mode`: `ask` or `bouncer`. Each item needs a variable. One item asks for `ChangeGrant`, more for `ChangeGrants`. |
| `grant_remove` | `agent`, `item` | S | | |
| `grant_rule` | `agent`, `item`, `rule` | S | C | Replaces the rule. The agent needs process access first. |
| `operation_allow` | `agent`, `item`, `operation` | S | C | An operation of the connector profile of the item. |
| `operation_remove` | `agent`, `item`, `operation` | S | | |
| `request_list` | `all` | S | | Open requests, or all. |
| `request_grant` | `request`, `folder`, `mode` | S | C | |
| `request_deny` | `request` | S | | |
| `run_list` | | S | | Runs that wait, with the command and the user request. |
| `run_approve` | `run`, `remember` | S | C | The dialog shows the run as it waits. |
| `run_deny` | `run` | S | | |
| `pattern_list` | | S | | |
| `pattern_remove` | `pattern` | S | | |
| `activity` | `limit`, `agent`, `item` | S | | |
| `decision_export` | | S | | JSON Lines of all decisions. |
| `backup` | `path` | S | | An absolute path. The vault locks after it, and every session ends. |
| `change_passphrase` | `current`, `new` | S | | Every session ends. |
| `restore` | `backup` | S | | Opens the restore sheet in the window with the path. |

The folder of a grant is checked before the owner check: it must be an existing absolute directory other than `/`, and the dialog shows its canonical path.

## 5. Error codes

| Code | Meaning |
| --- | --- |
| `bad_request` | The line is not valid JSON of this wire, or it is too long. |
| `bad_version` | `v` is not 1. |
| `session_required` | No session, or the session ended. |
| `no_code` | The selected item has no OTP setting. Multiple or invalid settings are refused. |
| `busy` | Another owner check is open, or too many connections. |
| `cancelled` | The owner closed the owner check, or a check from the window replaced it. Nothing changed. |
| `expired` | The native owner check expired before the action. |
| `owner_check_failed` | Touch ID failed and the owner did not use the passphrase. Nothing changed. |
| `refused` | The owner check passed, and the vault refused the action. The message says why. |
| `timeout` | The app did not answer in 230 s. The command result is unknown. The egui window can still finish an open owner check. |
| `stopped` | The app is stopping. |
| `token_undelivered` | Apassy saved a token change before the command lost its answer. Rotate a local token again. Apassy revokes an undelivered remote registration. |
| `remote_access_off` | `agent_add_remote`: remote access of this Mac (the node) does not run. Nothing changed. |
| `not_found`, `ambiguous`, `invalid_input`, `category_locked`, `conflict`, `vault_locked`, `already_exists`, `broker_stopped` | As the message says. |

## 6. Command-line exit codes

| Code | Meaning |
| --- | --- |
| 0 | Done. |
| 1 | The app refused the command, or a check of `doctor` failed. |
| 2 | A usage error. |
| 3 | No app answers on the socket. |
