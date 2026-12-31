# Broker wire contract v0

Date: 2026-09-25.
Status: experimental. This contract supports the thin agent path in [ADR 0004](../adr/0004-agent-path-first.md). It does not satisfy the P2b, P3, P4a, or P4c acceptance checks.

## 1. Parts

| Part | Location | Feature |
| --- | --- | --- |
| Wire types and socket client | `src/agent/wire.rs`, `src/agent/client.rs` | none |
| MCP adapter | `src/agent/mcp.rs`, `src/bin/apassy-mcp.rs` | none |
| Broker checks and execution | `src/broker/decide.rs` | `vault` |
| Socket server | `src/broker/server.rs` | `vault` |
| Connector profile | `src/broker/profile.rs` | `vault` |
| HTTP client with TLS (ADR 0005) | `src/broker/http.rs` | `vault` |
| Agent, grant, destination, and activity records | `src/vault/agents.rs` | `vault` |
| Synthetic reporting service | `src/bin/apassy-dev-reporting.rs` | none |
| Host hook for the user request (goal item B6) | `src/agent/hook.rs`, `src/bin/apassy-hook.rs` | none |
| Store and transcript check of hook requests | `src/broker/prompts.rs` | `vault` |

The adapter does not link the vault into its logic. It does not open the vault file.

## 2. Socket

- Default path: `~/Library/Application Support/Apassy/broker.sock`.
- The `APASSY_BROKER_SOCKET` environment variable changes the path.
- The broker makes the directory with mode `0700` if the directory does not exist. It refuses a directory with group or other permissions.
- The socket has mode `0600`.
- If a socket file exists and no process accepts connections on it, the broker removes it. If a process accepts connections, the broker does not start.
- The desktop app starts the broker with the native window. Tests and `--smoke-test` do not start it.
- There is no peer-credential check in this phase.

## 3. Messages

Each message is one JSON object on one line. A line has a maximum of 65536 bytes.
One connection can send a maximum of 64 requests. The broker accepts a maximum of 16 connections at the same time.

Request:

```json
{"v":0,"token":"apassy_agt_<64 hex>","action":{"kind":"list_access"}}
{"v":0,"token":"apassy_agt_<64 hex>","action":{"kind":"call","item_id":1,"operation":"get_sales_summary","params":{"project_id":"project-a-synthetic","period_start":"2026-09-01","period_end":"2026-09-30"}}}
```

- Unknown fields cause `bad_request`.
- Parameter values must be strings. Objects and arrays cause `bad_request`.
- The request has no URL, header, SQL, or secret field.

```json
{"v":0,"token":"apassy_agt_<64 hex>","action":{"kind":"run","items":[1],"command":["npm","run","migrate"],"cwd":"/Users/me/Dev/odealo","purpose":"Apply the new migration.","path":"/usr/bin:/bin"}}
```

The `run` action is in [ADR 0006](../adr/0006-process-secrets.md). Its check order is in `src/broker/run.rs`. A run response has `exit_code`, `timed_out`, `truncated`, `stdout`, `stderr`, and `secrets_in_environment`. Each output stream keeps a maximum of 64 KiB. A response line has a maximum of 1 MiB. The program name (`command[0]`) cannot start with `-`.

A run with a variable in placeholder mode ([ADR 0011](../adr/0011-run-proxy-placeholders.md)) also has `placeholders` (the variable names) and `network`: `proxy` (true), `only_proxy` (true when a network rule was on), `rule`, and `requests`. `rule` is the network rule of the run: `seatbelt` (macOS: a Seatbelt profile allows only the connection to the proxy), `netns` (Linux: a bubblewrap sandbox whose network namespace leads only to the proxy, see [isolation-linux.md](../operations/isolation-linux.md)), or `none`. A Linux run that cannot get `netns` starts without a rule and also has `reason` (`bwrap_missing`, `bwrap_too_old`, `userns_blocked`, or `sandbox_program_missing`), `detail` (what the check found), and `fix`; it still holds only placeholders. Where seccomp filters do not work (`seccomp_missing`), the run does not start: the code is `start_failed`, and the message names the cause and the fix. A Linux run whose sandbox cannot be built (for example its working directory is `/tmp` itself, or the vault list cannot be read) does not start: the code is `start_failed` and the message names the cause. Each request has `host`, `port`, `method`, `path` (without the query), `status`, `outcome` (`swapped`, `passed`, `tunneled`, `refused`, or `failed`), `secrets` (the variables whose value went in), and `reason`. When the run proxy cannot start, the code is `proxy_failed` and the command does not run. In `list_access`, each `process_access` entry has `env_holds` ("the real value" or "a placeholder") and `real_value_only_for_hosts`.

[ADR 0012](../adr/0012-agent-visibility-and-access-requests.md) adds to `list_access`: `sees_all_credentials`; for each `process_access` entry `any_folder`, with `project_dir` null for any folder; `catalog` (`item_id`, `item_name`, `kind`, `details`, `access`); and `access_requests` (`request_id`, `item_id`, `state`: `open`, `granted`, or `denied`).

[ADR 0025](../adr/0025-low-friction-access.md) changes the catalog:

- `catalog` is always present, for every agent. It lists each credential that is not archived and that no exception hides from the agent (section 4b).
- Each entry has `folder`: the names of the folders of the credential, from the root. The array is empty for a credential in the root.
- `access` is `needs_field` (the credential has no secret field to use in a command) or `can_use`. A process grant is no authority, so each other credential is `can_use`: the bouncer decides each use, and it can ask the owner. `requested` and `can_request` are no longer made.
- `sees_all_credentials` is `false` also for an agent that an exception limits to a list ("only these items").
- `process_access` and `items` do not list a credential that is hidden from the agent. The action `request_access` has `item_id`, `reason`, and an optional `cwd`. It answers at once with `request_id`, `state`, and `new`. Its codes are `not_visible`, `invalid_request`, `already_granted`, and `too_many_requests`. The request is only a note for the owner (`apassy request list`); the app does not show it, and the agent does not need it.
- `approval` of a `process_access` entry follows the standing rules, not the mode of the grant: "the owner approves each run" for "Always ask me" or "Always ask for this agent", a production text for a production credential, and otherwise "the bouncer decides each run; when it is not sure, it asks the owner in Decisions".

```json
{"v":0,"token":"apassy_agt_<64 hex>","action":{"kind":"request_access","item_id":7,"reason":"The user asked me to deploy the staging app.","cwd":"/Users/me/Dev/shop"}}
```

A request can have `host_session`: the session ID of the agent host. `apassy-mcp` sends `CLAUDE_CODE_SESSION_ID` here. `apassy-hook` sends the `session_id` of the hook input. In `submit_user_request`, the value must have 1 to 128 characters: `A-Z`, `a-z`, `0-9`, `-`, `_`, or `.`.

```json
{"v":0,"token":"apassy_agt_<64 hex>","host_session":"1dbe1639-f522-4744-a3dc-7a76626af241","action":{"kind":"submit_user_request","host":"claude-code","cwd":"/Users/me/Dev/odealo","prompt":"Run the unit tests.","transcript_path":"/Users/me/.claude/projects/-Users-me-Dev-odealo/1dbe1639-f522-4744-a3dc-7a76626af241.jsonl"}}
```

The `submit_user_request` action carries the user prompt from a host hook (goal item B6, [host hooks](../operations/host-hooks.md)):

- `host` is a label: `claude-code` or `codex`. `cwd` is the absolute directory of the host session. `transcript_path` is optional. `truncated` is `true` when the hook cut a prompt longer than 32 KiB. `source` is optional: the `source` of the hook input, `user` (the composer) or `sdk` (an Agent SDK turn); any other value gives `invalid_request`. The broker names an `sdk` prompt "Agent SDK turn" for the bouncer and on the question card.
- The broker checks the vault and the token, as for other actions. A field that is not valid gives `invalid_request`, and the activity log records it. The response is `{"ok":true,"result":{"stored":true}}`.
- The broker keeps the newest prompt per agent and host session in memory: a maximum of 256 prompts for 4 hours, in the current vault session only. It does not record the prompt in the activity log at this step.
- A later `run` uses the hook prompt in place of `user_request` and checks it in the host transcript. See [host hooks](../operations/host-hooks.md) sections 3 and 4.

Response:

```json
{"ok":true,"result":{...}}
{"ok":false,"error":{"code":"not_granted","message":"..."}}
```

## 4. Check order

The broker does the checks in this order:

1. The vault is open and unlocked. A socket run can wait for the selected vault to unlock (§4a). Otherwise, the code is `vault_locked`.
2. The token belongs to an active agent of the open vault. If not, the code is `unauthenticated`; the text says that the token is not valid for the vault that is open now, and names no other vault ([ADR 0013](../adr/0013-multiple-vaults.md)). If the token is older than the token lifetime, the code is `token_expired`. The activity log names the agent.
3. The agent has a grant for the item and the operation (a connector call), and no exception hides the item from the agent. If not, the code is `not_granted`. A run does not need a process grant: see section 4b.
3a. If the item came from a restored backup, the owner confirmed its agent settings. If not, the code is `review_required` (goal item V4, [backup and restore](../operations/backup-restore.md)).
3b. The item is not archived. If it is, the code is `item_archived` (schema version 10). A process run makes the same check for each item.
4. The item has a destination. The destination profile is known and has the operation.
5. The parameters match the operation.
6. The destination is `https://HOST[:PORT]`, or `http://` on a loopback address. See [ADR 0005](../adr/0005-connector-tls.md).
7. The item category matches the profile.
7a. The standing rules of ADR 0025 §3: "Always ask me", "Always ask for this agent", and a production declaration make the call wait for the owner as a question of the agent (`question_waiting`, `approval_denied`, `approval_timeout`, `approval_invalidated` as for a run). The broker then checks steps 1 to 7 again; a change gives `authorization_changed`. Each decided use is in the use log.
8. The broker reads the secret field. Then it releases the vault lock and calls the destination.
9. For `https://`, the TLS handshake and the certificate check finish before the broker sends a request byte.

After step 2, the broker records each refusal and each result in the activity log.
A locked vault cannot record. The broker does not record requests with an unknown token when the vault is locked.

### 4b. Access without a process grant, and questions (ADR 0025)

A process grant is no longer the authority for a run. Every connected agent can use every item that is not archived through `run`, unless an exception of the agent for the item says otherwise (table `agent_exception`):

- `never` ("Not for this agent"): the catalog hides the item and a run gets `not_granted`.
- `always_ask` ("Always ask for this agent"): each use waits for the owner.
- `only` ("Only these items"): the agent can use only the items on its list. The row with item 0 is only the marker of the restriction. An agent that does not see all credentials is limited in the same way, and its process grants and connector grants count as items of the list.

An item that does not exist also gives `not_granted`, so the code does not tell which items exist. A connector call (`apassy_use_credential`) still needs a connector grant, and an exception that hides the item wins (`not_granted`).

A process grant is not read for a run: the codes `rule_expired`, `rule_command_not_permitted`, `rule_forbidden_word`, and `rule_rate_limit` are no longer made. The upgrade to schema 18 turned each grant that asked or had a rule into `always_ask`. The order of the bouncer is in [the bouncer](../operations/bouncer.md), section 3.

When the bouncer cannot allow a run, a question waits for the owner:

- The wait is at most 300 seconds (5 minutes). After that the code is `approval_timeout`.
- An agent has at most one waiting question. A second, different request gets `question_waiting`; the agent waits, then calls again with the same request.
- When the host of the agent ends the call earlier, the question stays open; the same request again joins it. Two calls are the same request when the run is the same except for the text of the bouncer and the pattern offer.
- The same request of the same agent, in the same vault session, joins the waiting question. The newest call gets the answer. The older call ends at once with `question_waiting` and the text that a newer call took over the question. A call never joins the question of another agent.
- A call joins only when the credentials of the run are as they were at the first check of the call that asked (each credential's revision, variable, declaration, and hosts, the folder, and the project: what the broker checks again after the answer). When one changed (an edit, or a merge of a sync), the waiting question ends, the older call ends with the same `question_waiting` text, and the new call asks again with a new question and a new time limit. So an answer never starts a run with a credential that changed after its question showed.
- The code `first_use_waiting` and the offer "Allow in FOLDER" (ADR 0024) are no longer made.
- The question names the answers that can take effect (`valid_answers`). If the owner answers "Allow ACTION in PROJECT" or "Allow production for PROJECT: ACTION", the broker saves the answer after its second check, in the same vault session, with the destination hosts of the run and the known hosts of each item. A production item that already has its allowance is skipped, and the failed save of one item does not stop the others. If the project changed, the code is `answer_failed` and the command does not start.
- A success response then has `remembered`: a text that says what the owner allowed.

### 4c. Agents add credentials (ADR 0025 §6)

Six actions add or change credentials. The code is in `src/broker/agent_items.rs`, the vault part in `src/vault/agent_items.rs`.

```json
{"v":0,"token":"apassy_agt_<64 hex>","action":{"kind":"capture_credential","command":["gh","auth","token"],"cwd":"/Users/me/Dev/shop","name":"GitHub token","path":"/usr/bin:/bin"}}
{"v":0,"token":"apassy_agt_<64 hex>","action":{"kind":"capture_credential","command":["aws","sts","get-session-token"],"extract":{"json":"Credentials.SessionToken"}}}
{"v":0,"token":"apassy_agt_<64 hex>","action":{"kind":"capture_credential","file":"/Users/me/Dev/shop/.secrets/key.pem"}}
{"v":0,"token":"apassy_agt_<64 hex>","action":{"kind":"generate_credential","name":"Staging database password","length":32,"alphabet":"alnum","cwd":"/Users/me/Dev/shop"}}
{"v":0,"token":"apassy_agt_<64 hex>","action":{"kind":"save_credential","value":"<secret>","name":"Webhook secret"}}
{"v":0,"token":"apassy_agt_<64 hex>","action":{"kind":"ask_owner_for_credential","name":"Sentry token","purpose":"Upload source maps.","fields":[{"name":"Auth token","env_name":"SENTRY_AUTH_TOKEN","secret":true}],"where_to_get":"https://sentry.io/settings/auth-tokens/"}}
{"v":0,"token":"apassy_agt_<64 hex>","action":{"kind":"ask_owner_for_credential","name":"Google OAuth client","purpose":"Sign in with Google.","fields":[{"name":"Client ID","env_name":"GOOGLE_CLIENT_ID","secret":false},{"name":"Client secret","env_name":"GOOGLE_CLIENT_SECRET","secret":true}]}}
{"v":0,"token":"apassy_agt_<64 hex>","action":{"kind":"update_credential","item_id":12,"generate":{"length":40}}}
{"v":0,"token":"apassy_agt_<64 hex>","action":{"kind":"describe_credential","item_id":12,"env_name":"STAGING_API_KEY","placeholder_hosts":["api.example.com"]}}
```

Each optional field: `name`, `cwd` (absolute; the working directory of a command and the project of the item), `folder` (a folder path as the catalog shows it, `Work / Stripe`; `unknown_folder` when no folder has it), `purpose`, `path` (the `PATH` of a command that the owner allows; a known token command never uses it), `extract` (capture and update with `command` or `file`). `capture_credential` has exactly one of `command` and `file`; `update_credential` exactly one of `command`, `file`, and `generate`.

A success has `item_id`, `name`, `env_name` (null for a one-time-code setup key), `env_holds`, `real_value_only_for_hosts`, `summary` (such as `Stripe live · STRIPE_SECRET_KEY · production`), `created`, and `note`; `update_credential` adds `updated: true`. **No answer, error text, question, activity entry, decision log entry, item history event, use row, request, correction, or Debug output has the value.** A `save_credential` value is erased on drop and redacted in Debug.

Rules:

- The value goes through the paste detection (ADR 0025 §4): provider, variable, hosts, and a declaration with sources; a value without a signal gets the most careful default. A value with more than one credential (a `.env` text, a JSON answer) is refused; `extract` picks one. Without a detected variable, a `name` gives one (`Staging database password` → `STAGING_DATABASE_PASSWORD`).
- A title that exists gets a number. The item history says `Added by AGENT in PROJECT (TOOL).`, and so does the activity entry; the item origin (`item_origin`) names the agent, the project, and the tool.
- An agent's **own** items are those whose value it made: `capture`, `generate`, or `save`. A value that an own item has returns that item with `created: false` and creates nothing. Only own items are compared, so the answer tells nothing about other items.
- An agent adds or changes at most 10 items in one hour: each new item and each `update_credential` counts. Above it, Apassy refuses with `too_many_items`, and the text tells the agent to ask the owner (`ask_owner_for_credential`). The check comes before a capture runs or asks.
- `update_credential` and `describe_credential` work only on own items that are not archived and not waiting for a review. Any other item, also one that does not exist, gives `not_owner`. This version makes no proposal to the owner for another item. An item that the owner saved for `ask_owner_for_credential` is not an own item.
- `update_credential` keeps the replaced value as the item's previous value: never delivered, not in the catalog or the details, local to this Mac. The owner can put it back (`Vault::restore_previous_value(item_id)`, owner only, after the owner check of the app). It is dropped after the next allowed use of the item, or after 7 days (`Vault::previous_value`, `prune_previous_values`). The new value is detected again: each declaration value becomes the stricter of the old and the detected one, and each source the weaker one (`owner` > `signal` > `usage` > `default`), so a value without a signal never keeps "development from a signal". A changed declaration goes to the history.
- `describe_credential`: `name`, `notes`, `env_name`, and `placeholder_hosts`. `env_name` must be valid and not reserved (`invalid_request`; `APASSY_*` is reserved, so an automatic name `APASSY_ITEM_<id>` too), and not the variable of another item: its own name or the variable of its provider (`STRIPE_SECRET_KEY` of a Stripe item; `env_name_taken`). `placeholder_hosts` is only for an API key or a login (`invalid_request` for a custom value, a database, or an SSH key), and only narrows where the value goes: a placeholder for these hosts instead of the real value (the value must be long enough, and the provider must not sign requests), or a subset of the placeholder hosts.
- An agent with "only these items" gets its new item on its list.
- The new item is a normal item: the bouncer decides each use.

Capture runs as the broker, outside the sandbox of the agent host, so it is mediated:

- **A known token command** runs at once. The shape is exact: these words in this order, only these options (`--name VALUE` or `--name=VALUE`), in any order:

  | Command | Options |
  | --- | --- |
  | `gh auth token` | `--hostname`, `-h`, `--user`, `-u` |
  | `op read op://…` | `--account`; flag `--no-newline`, `-n` |
  | `aws configure get NAME` | `--profile` |
  | `aws sts get-session-token` (JSON: use `extract`) | `--profile`, `--region`, `--duration-seconds`, `--output`, `--query` |
  | `aws ecr get-login-password` | `--profile`, `--region` |
  | `gcloud auth print-access-token` | `--account` |
  | `gcloud auth print-identity-token` | `--account`, `--audiences` |
  | `gcloud auth application-default print-access-token` | — |
  | `az account get-access-token` | `--resource`, `--scope`, `--tenant`, `--subscription`, `--query`, `--output`, `-o` |
  | `fly auth token`, `flyctl auth token` | — |
  | `heroku auth:token` | — |
  | `doppler secrets get NAME --plain` | `--project`, `-p`, `--config`, `-c` |
  | `vault kv get -field=FIELD PATH` | `-mount` |
  | `vault print token` | — |

  The program comes only from `/usr/bin`, `/bin`, `/usr/sbin` (`KNOWN_DIRS`, in this order), never from the `PATH` or the `cwd` of the agent; an absolute program must be in one of them. The program, each symbolic link to it, and each folder on the way from `/` must belong to root and must not be writable by group or others (a sticky folder such as `/tmp` excepted); the program must be a regular executable file (`trusted_program`, `ROOT_TRUST`, at most 40 links per walk). It gets the fixed `PATH=/usr/bin:/bin:/usr/sbin:/sbin` (`KNOWN_PATH`) and the base environment of a capture (`HOME`, `USER`, `LOGNAME`, `SHELL`, `TMPDIR`, `LANG`). It may use the network. A CLI of the same shape in any other folder is not a known command: it asks the owner as **any other command** below. That covers Homebrew in `/opt/homebrew/bin`, `~/.local/bin`, and any folder of the user, and also `/usr/local/bin`: it belongs to the user on an Intel Mac with Homebrew, and to root on Apple silicon and Linux, but it holds software that the system does not ship, so it is not one of the known folders. On a usual Mac these CLIs are not in the system folders, so they ask. Not in the list on purpose: `stripe config --list` (it prints a whole configuration), `npm token` (it lists or creates; it does not print a usable token).
- **Any other command** does not run until the owner allows it. The program is found in the `PATH` of the agent (absolute entries only; a name with `/` is a path from `cwd`); not found: `start_failed`. A question waits like a run question (section 4b): "AGENT wants to capture the output of: ARGV in PROJECT", with the absolute program, `item_ids` empty, the kind of action `read`, and "Allow Once" (`valid_answers` = `Once`) or "Deny"; a command whose program can be kept also offers "Allow This Program" (`AllowProgram`, next item). `remember` is none. The same request again joins it only when its program has the same size and hash (they are the baseline of the question): a request whose program changed ends the waiting request with `question_waiting` and asks a new question. Another question of the agent, or a credential request younger than the question time, gives `question_waiting`. When the program fails `trusted_program` with `ROOT_TRUST`, the reason of the question adds "The program is not from the system: any process of this user can change it." Answers: denied `approval_denied`, no answer `approval_timeout`, a lock `approval_invalidated`. Each new question counts as one owner interaction. Before the question the broker hashes the file that the program path names (SHA-256 over one open descriptor of the entry that the walk found, `pin_program`, at most 1 GiB; a program that cannot be read: `capture_refused`) and reads its kind from the same bytes (`ProgramKind`, `src/broker/program_kind.rs`): *native* (a Mach-O file, also universal, or an ELF file, whose libraries, library search paths, and loader are absolute paths in the system folders: `/usr/lib/` and `/System/` on macOS, `/lib/`, `/lib64/`, `/usr/lib/`, and the like on Linux), *native, linked* (such a path outside the system folders, such as the `lib` folder of Homebrew), *native, relative* (`@executable_path`, `@loader_path`, `@rpath`, a path that is not absolute, `LC_DYLD_ENVIRONMENT`, or `$ORIGIN` anywhere in an ELF file), or *other* (a script, any other file, or a file that does not parse in full). A native or native-linked program of the user runs from a private copy (`stage_program`): the broker copies the file through one open descriptor into a new folder under `programs/` next to the broker socket (the data folder, which `apassy-sandbox` denies; `programs/` must be a folder of the user that no other user can open), sets mode `0700` on the folder and the copy whatever the umask, hashes what it writes, and starts the copy only when it has the size and hash of the question; else `capture_refused` ("The program changed before it started, so Apassy did not run it. …"). The folder goes when the run ends, and a broker that starts removes `programs/` once it owns the socket. Without a socket folder such a program does not run. Any other program runs in place by its path: a program that passes `trusted_program` with `ROOT_TRUST`, a script or any other file, and a native-relative program, which a copy would break (a launcher or script that reads files next to itself, an npm or Python CLI, a one-folder PyInstaller build, a Mach-O file with `@rpath`). It is hashed again right before the start; a different size or hash gives the same `capture_refused`, and nothing runs. Between that hash and the start a process of the user can still replace such a program of the user, and then its content runs once (section 9). The program sees its path as its name (`argv[0]`). A run after a question gets the agent's `path`.
- **"Allow This Program"** (owner decision D2 and the decisions of its review of 2026-12-02): the question offers `AllowProgram` only for a command with the shape of a known token command whose program the `PATH` of the agent finds outside the known folders and that fails `trusted_program`, when the program is *native* (above: not linked, relative, or other), is not one of `aws` and `vault` (`ALWAYS_ASK_PROGRAMS`: their commands run another program that the configuration of the user names, AWS `credential_process` and the Vault `token_helper`), and is outside the working folder and the project root of the agent, by its path and by its resolved path. The answer exists on this Mac only: a card for an iPhone, a Watch, or another Mac never names it, and the question digest v2 leaves it out ([relay questions](relay-questions-v1.md), section 8). The queue refuses it for a question that does not offer it (`NothingToRemember`). It approves the run and stores the program path as the question showed it, the known shape (`KnownCommand::describe`, such as `gh auth token [--hostname VALUE] …`), the size, and the SHA-256 for the agent and the project of the question (vault table `program_approval`, schema 36, local, at most 32 rows for each agent in each project, the oldest goes first). "Allow Once" stores nothing. A later capture of the agent in that project with the same shape, the same path, and the same size and hash runs without a question, from a private copy, with `PATH=/usr/bin:/bin:/usr/sbin:/sbin` (`KNOWN_PATH`; the `PATH` of the request is not used), and its activity entry does not say that the owner allowed it. A different size or hash asks again: the reason starts with "This program changed since you approved it." Another agent, project, path, or shape asks. Always asked, each time: a command that is not a known shape (with the "not from the system" sentence), a script or any program that is not native, a native program that names a library outside the system folders or relative to itself, `aws` and `vault`, a program inside the working folder or the project of the agent, and a system program outside the known folders. The owner forgets a program on the page of the agent ("Allowed programs", the path and the command, "Forget"; it takes authority away and needs no owner check); a revoke or a delete of the agent and a restore remove its programs. A locked vault knows no stored program.
- **A file** inside the git repository of the agent is read at once: the root that `project_of(cwd)` finds with `.git` (`own_tree`). A folder without git is its own project, but it is only the `cwd` that the agent sent, so it is no such root; `/`, `/Users`, `/home`, `/tmp`, `/var`, `/private`, `/private/tmp`, `/private/var`, the home folder, and its parents never are, also with `.git`. "Inside" compares the folders that the walk opened with the root by device and inode, so a path with other case (APFS) or through a link to the root counts. Any other file waits for the owner the same way: "AGENT wants to capture the file: PATH in PROJECT". A file with more than one hard link always waits for the owner, also in the project, and the reason of the question says "The file has other names (hard links), maybe in other folders, so Apassy asks before it reads it."; the owner sees only the name that the agent sent. Such a file is refused when a protected folder holds another name of it (the broker looks up to 3 levels below each protected folder, at most 4096 entries; more entries or a folder that cannot be read: `capture_refused`). Before the project rule and before a question, the broker resolves the path one entry at a time from `/` with an open folder per step (`resolve`: no follow of a link without a check, `..` goes back to the folder the walk opened, each folder is compared by device and inode with its entry), at most 40 symbolic links (`MAX_LINKS`), at most 64 open folders, `/` included, and at most an eighth of the open-file limit of the broker, at least 16 (`MAX_FOLDER_DEPTH`, `folder_depth_limit`: 32 with the macOS default of 256; a deeper path, also through links, fails before the next folder opens), and 4096 bytes of path text (`MAX_PATH_BYTES`), and opens the file once (`open_file`, `O_RDONLY|O_NONBLOCK|O_NOFOLLOW|O_CLOEXEC` from its folder). A folder opens with `O_PATH` on Linux; on macOS with `O_RDONLY`, else `O_SEARCH`, so a folder that the user may search but not list works. A refusal names its cause: the file does not exist, a folder or the file without permission, too many links, too many folders, or a change during the walk. The link count is that of the open file (0 links, a file removed after the open, is a change). The project rule, the question, and the read are all of that one open descriptor, kept open while the owner answers, so the identity that was checked is the one that is read; the read uses only that descriptor (`read_opened`). A folder or a link that changes after the open changes nothing. The content is not pinned: a write to the same file before the read is read.
- **Never, also not after an answer** (`capture_refused`, no question): the Keychain tool `security`, by the typed name in any case (`SECURITY`), by the file that the program path resolves to (a link to it, a hard link, or a copy with the same content), as a word of the text of a shell with `-c` (`sh`, `bash`, `zsh`, and others, also by the resolved name of the program) or of an argument of a wrapper (`env`, `xcrun`, `nice`, `sudo`, and others), also as a pattern that could expand to it (`sec*ty`). The word check removes quotes and backslashes; it is no shell parser, so a name that the shell builds at run time (a variable) or that a script starts is not seen. A path of Apassy as the file or in an argument (also `file://…`): the data folder, the open vault file and each vault of the vault list with `.backup` and their synced files (each covers the paths that start with it: `-wal`, `-shm`, `.lock`, `.push.nosync`), the Apassy folder in iCloud Drive, and the Keychain folders — the deny list of `apassy-sandbox` (`docs/operations/isolation.md`, section 1). The walk refuses such a path on the way, also through a link; a protected folder reached by another path, and the open vault file or a vault-list file, its backup, its synced file, or their sidecars (`-wal`, `-shm`, `-journal`, `.lock`, `.push.nosync`) reached by another name (a hard link), are refused by device and inode (`Protected::marks`). A protected path that exists but cannot be checked (not a missing path) refuses the capture. A hard link to a file inside a protected folder is refused by the look-up of other names above. `op://…` and other URLs are no paths.
- The output: the standard output, trimmed: UTF-8, at most 64 KiB, not empty, exit code 0, within the run time limit. The standard error is erased. A file: a regular file of at most 64 KiB (a folder, a FIFO, a device, or a socket is refused before a question: `The path is not a regular file: …`), the open descriptor of the walk (above), and the same object as the entry that the walk found (else `The file changed while Apassy read it.`). The size is checked at the open and again after the read.
- `extract` picks the credential in the broker, before the detection: `{"json":"a.b.0.c"}` (a dot path; numbers index arrays; the end is text or a number), `{"line":N}` (from 1), or `{"after":"Token:"}` (the rest of the first line with this label; the label ends with `:` or `=` and has only letters, digits, spaces, `_ - . /` before it, so it cannot test a part of the value). An error names the rule or the path, never the output.

`ask_owner_for_credential` stores a credential request (`credential_request`, state `open`) and waits like a question (section 4b), at most the question time:

- `fields` is required ([ADR 0049](../adr/0049-credential-requests-everywhere.md)): 1 to 8 entries, each `name` (the label the owner sees, 1 to 31 bytes, unique without regard to case, not a one-time-password label), `env_name` (optional; valid and not reserved, as for `describe_credential`; unique in the request), `secret` (boolean; at least one field is secret), and `kind` (optional: `text`, `secret`, `url`, or `username`; default `secret` for a secret field, else `text`; `secret` needs `secret: true`). A call without `fields`, or with a list that breaks a rule, gets `invalid_request` with one line that says what to send, and stores nothing. The field list of an open request stays in the memory of the broker's vault session; the first list stays while the request is open.
- The owner's form shows exactly these fields and needs a value in each, on this Mac (Decisions › Requests) or on another device of the vault ([relay-credential-request-v1](relay-credential-request-v1.md)). One secret field: the value goes through the paste detection, as a pasted key. Several fields: one Custom item with a custom detail for each field (`x_` and the label in hex), the first secret field bound as the item's variable, and the variables of the other fields in the synced `vault_secret` row `field-env-v1:<item uuid>`. A secret field whose value the detection knows gets a placeholder for its provider's hosts, as a single value does.
- Each field gets its variable: the agent's `env_name` when no other credential uses it (its binding, its provider's variable, `APASSY_ITEM_<id>`, or a variable of a field of another item), else one made from the item name and the label (`GOOGLE_OAUTH_CLIENT_CLIENT_SECRET`), with `_2`, `_3`… when that is taken too. With one field the default is the detected provider variable, then one made from the item name.
- The success answer adds `fields`: `[{"name","env_name","secret"}]`, the bound field first; never a value. `list_access` adds the same `fields` to the catalog entry of an item with several fields. `run` with the item gives the command every field under its variable (`Vault::run_extra_bindings`); a field that the owner removed or emptied refuses the run with `needs_field`, and the text says that the owner must fill it (asking again for the same name returns the same item). The question card of a run lists every variable, and `placeholders` lists each variable in placeholder mode, also an extra one.
- A secret value has at least 4 bytes: the owner's form refuses a shorter one, because a run masks each secret in its output and refuses a shorter secret. The agent sets `secret`, so the flag protects nothing by itself: a value that the detection knows as a credential (a provider, or a kind such as a key or a database URL) is stored secret whatever the flag, and a run masks every field value of 4 bytes or more in its output whatever the flag. Only a shorter value of a field that is not secret (a port) has no length floor and shows as it is.
- An access request for such an item ([relay-access-request-v1](relay-access-request-v1.md)) names every variable in `binding_name` and says `real_value` when any of them gets the value.

- The same request is the agent, the project, and the name (without regard to case and spaces): a retry with other words for the purpose or the place to get it joins it. The owner saves the credential: the answer is the item. The owner dismisses it: `dismissed`. No answer in time: `waiting`, with the request ID; the request stays open, and the same request again waits again. The same request after a save returns the item; after a dismissal within one hour, `dismissed`.
- A different request while a request of the agent younger than the question time is open, or while a run or capture question of the agent waits, gives `question_waiting`; the text names the waiting request (`Credential request N ("NAME")`). An agent has at most 5 requests that are open or that it made in the last hour (`too_many_requests`).
- `where_to_get` is plain text (control characters removed); `CredentialRequest::where_domain` is its registrable domain (`resend.com`) for the UI, from the public suffix list.
- A locked vault ends the wait with `waiting`.

Vault API for the app: `Vault::credential_requests(open_only)`, `credential_request(id)`, `request_fields(id)` (the field list of an open request in this session), `save_fields_for_request(request_id, fields, values, folder)` (one item with the fields, the origin of the request, the variables, and the request settled as saved, in one transaction; `folder` is the exact destination, `None` the top level; one owner interaction), `field_envs(item_id)` (each field's label and variable), `save_for_request(request_id, detected, folder)` (the detected items with the origin of the request, each listed for an agent with "only these items", and the request settled as saved with the first item, in one transaction; one owner interaction), `CredentialRequest::origin()` (pass it to `add_detected`), `settle_credential_request(id, RequestOutcome::Saved { item_id } | Dismissed)` (one owner interaction; a saved item is listed for an agent with "only these items"), `previous_value(item_id)`, `restore_previous_value(item_id)`, `prune_previous_values()`.

Corrections (ADR 0025 §5, `src/broker/corrections.rs`): after each allowed run, the broker proposes `correction` rows: `environment` `development` (production only by default, at least 3 uses, each to a development or test host such as `*.sandbox.*`, `dev.*`, `*.test`; `localhost` counts for nothing), `environment` `production` (a declaration that is not production and a value with a production prefix of its provider; the environment becomes production at once with the source `usage`, and an ignore gives the old environment back), and `project` (no project in the declaration, at least 5 uses, all in one project). Each `(item, kind, proposed)` exists once, so an ignored correction never comes again. API: `propose_correction`, `corrections(open_only)`, `item_corrections`, `settle_correction(id, Accepted | Ignored)` (accepting sets the environment as the owner's answer, or the project; one owner interaction; the caller does the owner check). `needs_owner_check_for_correction(id, answer)` says when that check is needed: accepting an environment looser than the declaration now (no declaration counts as production), or ignoring a correction whose `raised_from` environment is looser than now; a correction that does not exist or does not read gives true.

### 4d. An agent asks for a declaration (ADR 0053)

`request_declaration` (`apassy_request_declaration`) asks the owner for one exact declaration of a credential. The owner approves it on an iPhone of the vault with Face ID.

- Fields: `item_id`, `environment` (`local`, `development`, `staging`, `production`), `risk` (`low`, `medium`, `high`), `scope` (`read-only`, `read-write`, `admin`), `reversibility` (`reversible`, `partial`, `irreversible`), `reason` (1 to 500 bytes), and optionally `project` (1 to 64 bytes) and `cwd`. All four values are required. Without `project`, the declared project stays, or the project of the agent counts. A provider cannot be named.
- The agent MUST see the credential. An unknown and a hidden credential both give `not_found`.
- The call waits up to 5 minutes. Success is `{"item_id", "status": "saved" | "already_set", "note"}`. The action never writes the declaration itself: only a verified answer of an iPhone does ([relay-declaration-request-v1](relay-declaration-request-v1.md), section 4).
- The answer gives no permission. Each use of the credential still goes to the bouncer.
- Refusals: `no_approver` (no iPhone of the vault has an answer key), `declaration_refused` (less strict than a value that the owner confirmed or than a strong signal in the credential, or another project than the declared one), `declaration_changed` (the credential, its declaration, or the access of the agent changed; nothing was saved), `declaration_denied` (the owner denied it; the same values for the credential, with any project, are not asked again for one hour), `declaration_waiting` (no answer in time; the request ended), `question_waiting` (another question of the agent waits), and `too_many_requests` (5 in one hour).
- The request is in memory and belongs to the vault session. A lock, a restart, a cancelled call, or the end of the wait ends it. An agent has one open request; an identical call joins it. The limits count in this session, so a lock clears them.

### 4a. Vault sessions and owner approvals (goal item V3)

- The desktop app starts with no open vault. Until the owner selects a vault, requests receive `vault_locked`. With a selected vault locked, up to eight local socket `run` requests can wait for unlock, with at most three per presented token. Status and cancellation calls for a waiting run must send its operation ID and token. Status reports `waiting_for_owner` and “Waiting for the owner to unlock Apassy.” Cancellation removes the wait, returns a completed receipt with `may_have_run:false`, and ends the run with `cancelled`. These receipts have no retention before authentication. Other actions receive `vault_locked`.
- A run that arrives while locked uses the normal question timeout from admission, including any question after unlock. A full queue or a fourth wait for the same token returns `busy`. A timeout before unlock returns `approval_timeout` and “The owner did not unlock Apassy in N seconds.” A disconnect withdraws the wait. An explicit lock, a change of vault, or a broker stop returns `approval_invalidated`. After unlock, the broker checks the token and applies the usual limits for authenticated operations before it routes the run.
- Each lock and each unlock gives the vault a new random epoch. A run records the epoch at its first check.
- A run that waits for the owner ends with `approval_invalidated` when the vault is locked, backed up, restored, or replaced, or when the broker stops. The waiting thread checks the vault about every 100 ms. The desktop app also ends the waiting runs at once after these actions.
- After a decision, the broker checks the epoch again. If the epoch changed, the run does not start. An approval from before a lock is not valid after the unlock. The code is `approval_invalidated`. A run without an approval gets `vault_locked`.
- A stopped broker takes no new waits and closes each connection after the current request. A new broker has a new queue. Its run IDs start at a random value, so an ID from an earlier queue matches no run.

## 5. Output rules

- The broker returns only the output fields of the operation. It drops all other fields.
- String values have a maximum of 256 bytes. The broker removes control characters.
- The broker drops arrays and objects in output fields.
- If the output contains the stored secret, the broker returns `output_blocked` and no output.
- A TLS failure gives `tls_failed`. A `3xx` status gives `destination_error`. The broker does not follow redirects.
- Destination status `401` or `403` gives `destination_refused`. Status `404` gives `destination_not_found`. Other errors give `destination_error`. The broker never forwards the destination body.

## 6. Error codes

`rule_expired`, `rule_command_not_permitted`, `rule_forbidden_word`, `rule_rate_limit`, `invalid_request`, `outside_project`, `no_env_binding`, `approval_denied`, `approval_timeout`, `approval_invalidated`, `start_failed`, `bad_request`, `unsupported_version`, `busy`, `vault_locked`, `unauthenticated`, `not_granted`, `no_destination`, `unknown_profile`, `unknown_operation`, `invalid_params`, `destination_not_permitted`, `wrong_credential_kind`, `missing_secret`, `destination_unreachable`, `tls_failed`, `destination_refused`, `destination_not_found`, `destination_error`, `bad_output`, `output_blocked`, `broker_error`, `token_expired`, `review_required`, `item_archived`, `proxy_failed`, `not_visible`, `already_granted`, `too_many_requests`, `question_waiting`, `answer_failed`, `not_owner`, `too_many_items`, `capture_refused`, `waiting`, `dismissed`, `unknown_folder`, `env_name_taken`.

- `no_approver`, `declaration_refused`, `declaration_changed`, `declaration_denied`, `declaration_waiting`: section 4d.
- `not_owner`, `too_many_items`, `too_many_requests`, `capture_refused`, `waiting`, `dismissed`, `unknown_folder`, `env_name_taken`: the agent tools of section 4c. A capture question also gives `question_waiting`, `approval_denied`, `approval_timeout`, and `approval_invalidated`.

- `not_granted`: the agent may not use the item. A connector call has no grant for the operation, or an exception hides the item (`never`, or the item is not on the list of an agent with "only these items"), or the item does not exist. The text is the same in each case.
- `question_waiting`: another question of the agent waits for the owner, or a newer identical call took over the waiting question (section 4b).
- `answer_failed`: the owner answered "Allow ACTION in PROJECT" or "Allow production", and Apassy could not save the answer. The command did not run.
- `outside_project`: older code. The broker does not make it for a grant outside its folder any more: such a grant gives nothing, and the bouncer decides (section 4b). The code stays in the list for older clients.

## 7. Connector profile `reporting-api-v0`

This profile follows candidate A in [P0 candidates](p0-candidates.md). It is synthetic.

| Operation | Parameters | Request | Output fields |
| --- | --- | --- | --- |
| `get_sales_summary` | `project_id` (slug), `period_start` (date), `period_end` (date) | `GET /v1/projects/{project_id}/sales-summary?period_start=..&period_end=..` | `project_id`, `period_start`, `period_end`, `currency`, `total_amount`, `order_count` |
| `get_report_job_status` | `job_id` (slug) | `GET /v1/report-jobs/{job_id}` | `job_id`, `state`, `completed_at` |

A slug has 1 to 64 characters: `a-z`, `0-9`, `-`, or `_`. A date has the form `YYYY-MM-DD` and must be a real calendar date. `period_end` cannot be before `period_start`.
The broker sends `Authorization: Bearer <token field>`. The agent cannot set a header.

## 8. MCP adapter

- Program: `apassy-mcp`. It takes no arguments.
- `APASSY_AGENT_TOKEN` holds the agent token. The adapter does not accept the token as an argument, because other local processes can read process arguments.
- Protocol versions: `2025-06-18`, `2025-03-26`, `2024-11-05`.
- Methods: `initialize`, `ping`, `tools/list`, `tools/call`. Other methods give JSON-RPC error `-32601`.
- Tools: `apassy_list_access`, `apassy_use_credential`, `apassy_run_with_secrets`, `apassy_request_access`, and the tools that add credentials (section 4c): `apassy_capture_credential`, `apassy_generate_credential`, `apassy_save_credential`, `apassy_ask_owner_for_credential`, `apassy_update_credential`, and `apassy_describe_credential`; and `apassy_request_declaration` (section 4d). Without `cwd`, the adapter sends its own working directory (the agent host starts it in the project). A call that can wait (a run, a capture, an update, a request to the owner) reads the answer for up to 10 minutes.
- A broker refusal is a tool result with `isError: true`. The text starts with the error code.
- For `token_expired`, the text also tells the user the next step: rotate the token in the Apassy app, put the new token in `APASSY_AGENT_TOKEN`, and restart the MCP server.
- For `review_required`, the text tells the user to confirm the agent settings of the restored item in the app.
- For `item_archived`, the text tells the user that only the user can bring the credential back from the archive in the app.
- `apassy_list_access` shows `owner_review_needed` for each item. It does not list an archived item.
- If `CLAUDE_CODE_SESSION_ID` is set, the adapter sends it as `host_session` with each request (goal item B6).

The hook program `apassy-hook` takes no arguments. It reads the host hook JSON on stdin and sends `submit_user_request` with the token in `APASSY_AGENT_TOKEN`. It waits a maximum of 2 seconds, never writes to stdout, and always exits with code 0.

## 9. Vault schema versions 2 and 3

Schema version 2 adds the tables `agent`, `destination`, `grant_rule`, and `activity`.
Unlock migrates a version 1 file in one immediate transaction. Create writes version 2.

- An agent token is 32 random bytes from `getrandom`. The vault stores the bytes. The owner sees `apassy_agt_` and 64 lowercase hex digits one time.
- Token comparison uses constant time over all active agents.
- Revoke sets `revoked_at` and removes the grants of the agent.
- Item delete removes the grants and the destination of the item in the same transaction.
- Restore revokes all agents and removes all grants and rules. It also removes every remembered answer of the owner (`owner_answer`), production allowances included. The use history of agents that restore revoked does not count. The owner must register the agents again. Restore also marks each item with a declaration, an environment variable, or a connector for review (table `restore_review`, schema version 6). The broker refuses a run or a call with a marked item with `review_required` until the owner clicks "Confirm settings".
- The activity log keeps the newest 500 entries.
- Schema version 4 adds the `rule` column to `exec_grant` and the `run_log` table (ADR 0007). A version 3 grant in "allow" mode becomes "bouncer" mode.
- Schema version 3 adds `env_binding` and `exec_grant`. Unlock migrates version 1 and 2 files. Item delete, agent revoke, and restore also remove the process grants.
- Schema version 5 adds the `declaration` table (ADR 0008).
- Schema version 6 adds `agent.token_issued_at` and `vault_meta.token_lifetime_days` (goal item P1). A token works from its issue time for the token lifetime: 30 days by default, 1 to 365 days. A change of the lifetime applies to every token from its issue time. A rotation replaces the token bytes and sets a new issue time. The old token stops working at once. The migration uses the registration time as the issue time, so a token older than 30 days is expired after the migration. Unlock migrates files of versions 1 to 5 in one transaction.

Schema version 18 (ADR 0025) adds the tables `agent_exception`, `owner_answer`, `item_use`, and `owner_interaction`, with folders and the item policy. `item_use` has one row for each decided use of each item: the outcome (`allowed`, `denied`, `refused`, or `timed_out`), who decided (`bouncer`, `pattern`, `answer`, `owner`, or `rule`), a short summary of the command, and the hosts of its URLs. It has no secret value. `owner_interaction` counts each owner check (`owner_check`) and each new question (`question`).

## 10. Limits

- A same-user process without a sandbox can read the vault file and connect to the socket. The token is the only control on the socket.
- The fixture sandbox test shows one profile. It is not the product isolation profile. The real-secret gate stays BLOCKED.
- The broker holds the secret in process memory during a call. There is no memory erasure proof.
- A token works until it expires, or until the owner rotates or revokes it, or restores a backup. The broker does not check the peer process (ADR 0010).
- Capture (section 4c) runs a known token command outside the sandbox of the agent host, with the network, without asking: the CLI reaches its own service, and the token goes into the vault. A known command runs only from root-owned system folders that no other user can write, so a process of the same user cannot replace its program. A command that the owner allowed (any command that is not known, Homebrew CLIs included) runs the content of the question: a native program of the user from a private copy of that content in the data folder, and any other program by its path after one more hash right before the start. A system program cannot change in between: root owns it. A script, any other file, and a native program that loads files relative to itself can: a process of the user that replaces such a program between the last hash and the start runs its own content once. A copy would break those programs (they find files next to themselves), and a start by descriptor (`fexecve`) does not exist on macOS and breaks scripts. The hash covers the program file only, not an interpreter, a library, a file or program that the program reads or starts, or its configuration; a run after a question gets the agent's `PATH`. So only a native program that loads only system libraries, outside the folders of the agent, and not `aws` or `vault`, can be kept with "Allow This Program" (owner decision D2); a kept program runs again without a question from a copy, with the system `PATH`. A kept native program still reads its own configuration in the home folder and does what it does when it runs (`dlopen`); for an ELF file the classifier reads the loader and `$ORIGIN`, not `RUNPATH`. A file is read through the descriptor opened before the question, so a swap of the file, a folder, or a link after the check is not read; a write into that same file before the read is. The owner sees the argument list, not what the program does. The `PATH` that the agent sends is used only for a command that the owner allowed.
- A backup that the owner saved outside the known paths is not on the deny list of capture. It is an encrypted SQLite file: not text and larger than 64 KiB, so capture refuses it as output.
- The previous value of an updated item lives in `item_origin`, in columns that the vault adds when it first needs them; no schema version names them yet.
- There is no rate limit per agent.
- The owner selects each destination. There is no certificate pinning and no list of known providers.
