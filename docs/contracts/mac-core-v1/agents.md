# Agents

These operations use the open local vault. They exclude cloud agents and revoked agents, except in [`agent_report`](#bouncer-report). Agent identifiers are stable in one vault. Owner shells use the identifiers for selection and requests.

| Operation | Request fields | Result fields |
| --- | --- | --- |
| `agents` | None | `agents`, `hosts` |
| `agent` | `id`, optional `since` | Agent detail |
| `agent_report` | `days`, `until` | `total`, `days` |
| `agent_add` | `host`, optional `name`, optional `replace` | `setup`, `state` |
| `agent_setup` | `setup` | `state`, `agent_id`, `error`, `token`, `mcp_command` |
| `agent_setup_finish` | `setup` | Empty object |
| `agent_remove` | `id` | `removed`, `denied` |

Host values are `claude_code`, `codex`, `t3_code`, and `other`. Each host option has `available` and an optional `reason` if setup is unavailable. T3 Code uses the Claude Code configuration. The installed Mac app can request the owner's home with `real_host_home`. This option cannot be used with `data_dir`. Developer builds use a temporary home. The installed app uses `CLAUDE_CONFIG_DIR` and `CODEX_HOME` when they are set.

Each list entry has `id`, `name`, `host`, `state`, and `last_request_at`. Agent states are `setting_up`, `ready`, `needs_attention`, and `token_expired`. Agent detail adds `added_at`, `token_expires_at`, `config_path`, `checklist`, `first_request`, `prompt`, `projects`, and `exceptions`. All times are Unix seconds. A missing value is null. A host without managed files has a null `config_path`.

Each checklist entry has `step`, `state`, `reason`, and `at`. The available steps are `mcp_server`, `prompt_hook`, `token`, and `first_request`. Their states are `done`, `waiting`, `seen`, and `failed`. Known reasons are `mcp_missing`, `hook_missing`, `hook_untrusted`, and `hooks_disabled`. The earliest allowed run completes `first_request`. A denied or expired run gives `seen` until an allowed run occurs. The `first_request` object has `at`, `credential`, `outcome`, and `log_at`. Its outcome is `allowed`, `denied`, or `expired`. A non-null `log_at` indicates a matching file log record. The Mac app opens History with the `agent=<id>` filter.

Each project has `label`, `requests_today`, and `last_at`. Pass local midnight as Unix seconds in `since` to count requests for the local calendar day. The default is UTC midnight. The count includes requests at `since`. Each exception has `credential` and `rule`. The rule is `never` or `always_ask`.

## Bouncer report

`agent_report` counts the decisions of this Mac about runs in the open vault. A browser fill is not a run. A decision is not a use: a final access check can still refuse a run that was allowed. The reply has figures and agent names only. It has no command, reason, project, or credential.

Send `{"op":"agent_report","days":[1799884800,1799971200],"until":1799971300}`. `days` has the start of each local day in Unix seconds, oldest first. The app calculates the days, because a day can have 23 or 25 hours. Each day ends at the start of the next one, and the last day ends at `until`. The end is not part of a period. Send 1 to 31 days, each before the next one and the last before `until`. Other values return `invalid_input`. Without an unlocked vault, the result is `locked` or `no_vault`. If the vault session changes during the read, the result is `cancelled`.

The result has `total` for the complete range and one entry in `days` for each requested day, in the same order. Each period has these fields:

| Field | Meaning |
| --- | --- |
| `since`, `until` | The period, in Unix seconds |
| `complete` | `false` if the vault has removed old decisions, so the figures can be too low. This is not the same as a period without runs. |
| `runs` | Runs with a decision |
| `asked` | Runs that asked the owner |
| `denied` | Runs denied by the owner, by a rule, or without an answer |
| `allowed_without_asking` | Runs that Bouncer allowed without a question |
| `median_answer_ms` | The median time to an answer of the owner, `null` without such an answer |
| `owner_answers` | The number of owner answers with a known waiting time, which the median uses |
| `agents` | One entry for each agent with a run, most runs first: `id`, `name`, `source`, `runs`, `asked`, `denied`, and `allowed_without_asking` |

`asked` and `denied` can count the same run, so the figures do not add up to `runs`. An agent without a run in the period has no entry. `source` is `local` for an agent of the `agents` list, `remote` for a cloud agent (also a removed one), and `removed` for a local agent that the owner removed. Show an unknown source as unknown. The report has no generation time. The app keeps the time of its request.

For example, one day with one run that the owner allowed gives this entry:

```json
{"since":1799971200,"until":1799971300,"complete":true,"runs":1,"asked":1,"denied":0,"allowed_without_asking":0,"median_answer_ms":8000,"owner_answers":1,"agents":[{"id":7,"name":"Codex","source":"local","runs":1,"asked":1,"denied":0,"allowed_without_asking":0}]}
```

## Setup and removal

`agent_add` returns immediately with a 32-digit hexadecimal setup identifier and state `checking`. The owner check uses `subject: "agent_setup"` with null `question` and `item`. A valid owner proof permits setup to enter `writing`. Terminal states are `done`, `failed`, and `cancelled`. Errors include a setup `reason`, for example `config_conflict`. The `message` names the file with `~` for the home folder and says what to do next. It never refers to the egui setup page.

Read `agent_setup` after the `agents` topic changes. Call `agent_setup_finish` when the sheet closes or reads a terminal state. It cancels a pending check. Only Other returns a token, on the first read of `done`. If setup is cancelled before delivery or if the token is unread after ten minutes, the core erases the token and revokes the agent in the same open vault session. Read setup results with the secret transport and free the FFI reply with `apassy_mac_free_string`. A completed setup also emits `items` for the synthetic test credential. The synthetic test credential stays in Rust. The test command checks the variable `SANDBOX_TEST_TOKEN` without printing its value.

Opening Agents reads settings and connection files. It does not change them. A CLI connection with no `native_host` field uses the legacy readiness checks, regardless of `version`. If a connection file is absent, the listed host is Other. Apassy leaves its scripts in place.

New native connections store the vault ID with the agent ID. A connection for another vault does not match the open vault.

Before the owner check, setup decides who owns the installed wrapper scripts from their tokens. The vault compares each token in constant time; no token is logged or returned.

| Wrapper scripts | Result |
| --- | --- |
| None, or the token of an expired agent of the open vault | Setup continues. |
| The token of a removed agent, and a connection that the open vault wrote for that agent | Setup continues. |
| The token of an active agent of the open vault | `failed` with reason `already_connected` and the agent's name. Remove that agent first. |
| A token that the open vault does not know, or no script that can be read | `failed` with reason `other_vault`, before any owner check. |
| A file that setup did not write, a link or a folder | `failed` with reason `wrapper_foreign`. Setup never replaces it, also not with `replace`. |

When one script can be read and the other cannot, the token that can be read decides. The `other_vault` message says "another vault" only when the connection file names a vault other than the open vault. A connection without a vault ID (from the egui app, the command line or 0.5.23 and earlier) gives `"{name} is connected with a token that this vault does not know. If you replace the connection, {name} stops using that token."` The app shows both texts with Cancel and Replace.

For example, a refusal reads `{"state":"failed","agent_id":null,"error":{"code":"setup_failed","message":"Claude Code is connected to another vault. If you replace the connection, Claude Code stops using that vault.","reason":"other_vault"},"token":null,"mcp_command":null}`, and the request after Replace is `{"op":"agent_add","host":"claude_code","name":null,"replace":true}`.

After `other_vault`, the app asks the owner. If the owner chooses Replace, call `agent_add` again with `"replace": true` and the same host. The setup continues with the normal owner check. It replaces only the exact scripts of the refusal: if they changed in the meantime, the setup fails with `config_changed`, and the next `agent_add` asks again. Without a preceding `other_vault` refusal of the same host and vault session, `replace` gives `invalid_input`. A refusal of a token of a removed agent that the open vault did not write (a connection of 0.5.23 or earlier) also gives `other_vault`, because the vault cannot find revoked agents by token.

The command line and egui do not use these rules. A CLI setup replaces the scripts as before. With the same agent ID and token, it keeps the vault binding of the connection. With another token, it writes a connection without a vault ID.

Setup validates the host files before the owner check. After a successful check, it reads them again and tries up to three times to prepare unchanged snapshots before it registers the agent. Changes after registration can still stop the write. Setup follows symbolic links to existing configuration files and refuses links to directories and dangling links. It preserves file modes, macOS extended attributes, and ACLs on the settings files. The first change saves a private `.before-apassy` copy. Rollback removes copies that it created if it restores the original settings. JSON with duplicate keys or numbers that would change on save is refused.

`agent_remove` revokes the token and denies the agent's waiting requests. It returns the revoked ID and the number of requests denied. The host configuration files stay in place.

See [agents.json](fixtures/agents.json) for example requests and responses.
