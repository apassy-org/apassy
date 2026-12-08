# Agents

These operations use the open local vault. They exclude cloud agents and revoked agents. Agent identifiers are stable in one vault. Owner shells use the identifiers for selection and requests.

| Operation | Request fields | Result fields |
| --- | --- | --- |
| `agents` | None | `agents`, `hosts` |
| `agent` | `id`, optional `since` | Agent detail |
| `agent_add` | `host`, optional `name` | `setup`, `state` |
| `agent_setup` | `setup` | `state`, `agent_id`, `error`, `token`, `mcp_command` |
| `agent_setup_finish` | `setup` | Empty object |
| `agent_remove` | `id` | `removed`, `denied` |

Host values are `claude_code`, `codex`, `t3_code`, and `other`. Each host option has `available` and an optional `reason` if setup is unavailable. T3 Code uses the Claude Code configuration. The installed Mac app can request the owner's home with `real_host_home`. This option cannot be used with `data_dir`. Developer builds use a temporary home. The installed app uses `CLAUDE_CONFIG_DIR` and `CODEX_HOME` when they are set.

Each list entry has `id`, `name`, `host`, `state`, and `last_request_at`. Agent states are `setting_up`, `ready`, `needs_attention`, and `token_expired`. Agent detail adds `added_at`, `token_expires_at`, `config_path`, `checklist`, `first_request`, `prompt`, `projects`, and `exceptions`. All times are Unix seconds. A missing value is null. A host without managed files has a null `config_path`.

Each checklist entry has `step`, `state`, `reason`, and `at`. The available steps are `mcp_server`, `prompt_hook`, `token`, and `first_request`. Their states are `done`, `waiting`, `seen`, and `failed`. Known reasons are `mcp_missing`, `hook_missing`, `hook_untrusted`, and `hooks_disabled`. The earliest allowed run completes `first_request`. A denied or expired run gives `seen` until an allowed run occurs. The `first_request` object has `at`, `credential`, `outcome`, and `log_at`. Its outcome is `allowed`, `denied`, or `expired`. A non-null `log_at` indicates a matching file log record. The Mac app opens History with the `agent=<id>` filter.

Each project has `label`, `requests_today`, and `last_at`. Pass local midnight as Unix seconds in `since` to count requests for the local calendar day. The default is UTC midnight. The count includes requests at `since`. Each exception has `credential` and `rule`. The rule is `never` or `always_ask`.

## Setup and removal

`agent_add` returns immediately with a 32-digit hexadecimal setup identifier and state `checking`. The owner check uses `subject: "agent_setup"` with null `question` and `item`. A valid owner proof permits setup to enter `writing`. Terminal states are `done`, `failed`, and `cancelled`. Errors may include a setup `reason` such as `config_conflict`.

Read `agent_setup` after the `agents` topic changes. Call `agent_setup_finish` when the sheet closes or reads a terminal state. It cancels a pending check. Only Other returns a token, on the first read of `done`. If setup is cancelled before delivery or if the token is unread after ten minutes, the core erases the token and revokes the agent in the same open vault session. Read setup results with the secret transport and free the FFI reply with `apassy_mac_free_string`. A completed setup also emits `items` for the synthetic test credential. The synthetic test credential stays in Rust. The test command checks the variable `SANDBOX_TEST_TOKEN` without printing its value.

Opening Agents reads settings and connection files. It does not change them. A CLI connection with no `native_host` field uses the legacy readiness checks, regardless of `version`. If a connection file is absent, the listed host is Other. Apassy leaves its scripts in place.

New native connections store the vault ID with the agent ID. A connection for another vault does not match the open vault. Setup refuses to replace scripts that belong to another vault or scripts without a vault binding. A CLI repair with the same agent ID and token preserves the binding.

Setup validates the host files before the owner check. After a successful check, it reads them again and tries up to three times to prepare unchanged snapshots before it registers the agent. Changes after registration can still stop the write. Setup follows symbolic links to existing configuration files and refuses links to directories and dangling links. It preserves file modes, macOS extended attributes, and ACLs on the settings files. The first change saves a private `.before-apassy` copy. Rollback removes copies that it created if it restores the original settings. JSON with duplicate keys or numbers that would change on save is refused.

`agent_remove` revokes the token and denies the agent's waiting requests. It returns the revoked ID and the number of requests denied. The host configuration files stay in place.

See [agents.json](fixtures/agents.json) for example requests and responses.
