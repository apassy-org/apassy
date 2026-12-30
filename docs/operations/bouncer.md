# Bouncer with a local Laya model

Initial guide: 2026-09-25. Current decision flow: 2026-10-21, [ADR 0029](../adr/0029-bouncer-evaluation-permission.md). Model policy: [ADR 0007](../adr/0007-rules-and-local-bouncer.md).

## Words

The bouncer has two parts. This guide and the other documents use these names.

- **Bouncer brain**: the decision model. It is `apassy-base-v1`, the Laya encoder with the Apassy decision heads, and `tools/basemodel/serve.py` serves it on this Mac (section 1). It reads the state of one request: the user request, the command, the directory relative to the project, the purpose, the environment variable names and the owner rule. It gives a probability for each question, for example `task_match` or `destroy`. It decides nothing by itself. It never gets a secret value, the vault path or an absolute project path.
- **Bouncer gate**: the checks and the decision in Apassy (`src/broker/run.rs` and `src/broker/bouncer.rs`). It runs the hard checks, the command analysis with the rule packs, the declarations, your remembered answers and patterns, and the thresholds. It turns the answers of the bouncer brain into "run" or "ask the owner" (section 3). Without a valid answer of the bouncer brain, it asks the owner. After "run", Apassy gives the credential to the process.

Learning ([learning.md](learning.md)) changes the two parts differently. A fine-tune changes only the decision heads of the bouncer brain ([fine-tune.md](fine-tune.md)). The bouncer gate learns only remembered patterns and the `task_match` calibration, inside fixed limits. Its hard checks never learn.

The training gate, the shadow gate and the replay gate of the calibration are conditions of learning ([learning.md](learning.md), [fine-tune.md](fine-tune.md)). They are not parts of the bouncer gate.

## 1. Install and start the bouncer brain (Laya)

The bouncer brain is a Laya model. Laya is an open-source decision model with the Jev wire protocol. The model has about 421M parameters. It runs on the CPU or the Apple GPU.

```
D="$HOME/Library/Application Support/Apassy/laya"
mkdir -p "$D" && chmod 700 "$(dirname "$D")" && cd "$D"
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python "laya[serve]==0.3.20"
LAYA_HOST=127.0.0.1 LAYA_PORT=8770 LAYA_MODELS=english .venv/bin/laya-serve
```

- If `.venv` exists but `.venv/bin/python` does not work, for example after `brew uninstall python@3.12`, use `uv venv --clear --python 3.12 .venv`. Without `--clear`, `uv venv` stops with "A virtual environment already exists".
- The first start downloads the base weights from Hugging Face (`convaiinnovations/laya`, about 800 MB) into the Hugging Face cache: `HF_HUB_CACHE`, else `$HF_HOME/hub`, else `~/.cache/huggingface/hub`. To download them before the first start, run `.venv/bin/python -B tools/basemodel/fetch_weights.py` (after the packages of `tools/basemodel/requirements.txt`). It downloads the revision that `tools/basemodel/common.py` pins (`BASE_REVISION`), the same as the base-model server.
- The first decision loads the model. It took about 8 seconds on an M1 Pro. After that, one decision took about 0.4 seconds.
- Keep `LAYA_HOST=127.0.0.1` for the bouncer brain on this Mac. The address from `APASSY_BOUNCER_URL` or from `bouncer.json` must be a loopback `http://` address; a remote address in either place is ignored. A brain on another computer is a separate choice that only the owner makes in Settings: see "Run the brain on your own server" below.
- The Apassy data directory must have mode `0700`. The broker does not start in a directory with a wider mode.
- `APASSY_BOUNCER_URL` changes the address. The default is `http://127.0.0.1:8770`. `APASSY_BOUNCER_KEY` sends a bearer key if `LAYA_API_KEY` is set.

Each real inference attempt on this Mac has an absolute 10-second deadline for the whole HTTP exchange. A transport timeout gets one inference retry, for a default maximum of 20 seconds across both attempts. For a brain on your own server, each attempt has 20 seconds (`REMOTE_TIMEOUT`), so at most 40 seconds across both attempts. HTTP errors, malformed answers, missing facts, and a model-version mismatch do not retry. A failure asks the owner; the retry never starts a credential-bearing command. Model startup and readiness have separate waits below.

### Install from Apassy

You do not need Terminal for these commands. In Settings > Bouncer, choose "With Apassy" or "When a run needs it". While the Laya environment is missing, the section shows "Install…":

- Apassy runs the same `uv` commands: `uv venv --python 3.12 .venv` (only when `.venv/bin/python` is missing, with `--clear` when `.venv` exists without it), `uv pip install --python .venv/bin/python "laya[serve]==0.3.20"`, and `uv pip install --python .venv/bin/python -r tools/basemodel/requirements.txt`. The requirements come from `Apassy.app/Contents/Resources/tools/basemodel`, or from the repository when Apassy runs from `target/`.
- The last step, "Downloading the model weights", runs `.venv/bin/python -B tools/basemodel/fetch_weights.py`. It downloads the pinned base weights (about 800 MB) into the Hugging Face cache of the user, so the first start of the server does not wait for them. Weights that are already there are not downloaded again. `-B`, and the scripts themselves, write no `__pycache__` next to the scripts: in `Apassy.app` it would break the code signature.
- It runs them in `APASSY_LAYA_DIR`, by default `~/Library/Application Support/Apassy/laya`. A new folder gets mode `0700`.
- Each command is an argument vector. No command goes through a shell. `uv` and the Python get only `HOME`, `PATH`, `TMPDIR`, the locale, the user, the proxy variables, and the `UV_`, `SSL_CERT_`, and `HF_` variables. With `HF_HOME` or `HF_HUB_CACHE`, the weights go where the server looks for them.
- Apassy looks for `uv` in `/opt/homebrew/bin`, `/usr/local/bin`, `~/.local/bin`, `~/.cargo/bin`, and then in `PATH`. Without `uv`, the section says "Install uv first: brew install uv". Apassy does not install Homebrew or `uv`.
- The section shows the step ("step 2 of 4, Install Laya") and "Cancel install". Cancel stops `uv` or the Python and their child processes.
- The output goes to `~/Library/Logs/Apassy/bouncer-install.log` (mode `0600`). A failed step shows the last lines of this log and "Open install log". "Install…" then tries again.
- If only the download of the weights fails (for example, a network or a proxy that blocks huggingface.co), the environment is still installed. The install says so, the server can start, and its first start downloads the weights. While the weights are not in the cache, the section shows "Install…" again, to try the download again, and the command for Terminal.
- After the install, also after a failed download of the weights, "With Apassy" starts the server. "When a run needs it" starts it on the next run.
- The checkpoint search does not change. See "Start command with the base model".

### Start from Apassy

Settings > Bouncer > "Start the bouncer brain" sets how Apassy starts the model server on this Mac:

- **With Apassy**: Apassy starts it when the app starts and stops it when the app quits. The vault does not need to be unlocked.
- **When a run needs it** (the default, [ADR 0024](../adr/0024-access-at-first-use.md)): the first run that needs the model starts it. The run waits up to 25 seconds for successful readiness inference before its decision request. "Stop after" (10, 30, or 60 minutes without a run, default 30) stops it again. Apassy stops only a server that it started.
- **Managed outside Apassy**: Apassy starts and stops nothing. It only uses the address.
- **Off**: Apassy does not ask the bouncer brain. Every run that needs it waits for you. The log and the question say "The bouncer is off in Settings."

Apassy runs `/bin/bash tools/basemodel/start.sh` from `Apassy.app/Contents/Resources`, or from the repository when it runs from `target/`. It sets `LAYA_HOST=127.0.0.1`, `LAYA_PORT` from the address, `APASSY_LAYA_DIR`, and `APASSY_BASE_MODEL` only when it finds a checkpoint. Without a checkpoint the model is zero-shot. The server gets its own process group. Stop sends SIGTERM, then SIGKILL after 5 seconds. The output goes to `~/Library/Logs/Apassy/bouncer.log`. "Open log" opens it.

The server ends with the Apassy that started it, also after a crash, SIGKILL, or an update. Its stdin is a pipe, Apassy keeps the other end, and `start.sh` gets `APASSY_PARENT_PIPE=1`. When the pipe closes, `start.sh` stops the process group (SIGKILL after 5 seconds). A LaunchAgent or a start in Terminal does not set the variable.

Without the base weights in the Hugging Face cache, the first start downloads them. Apassy checks for `model.safetensors` and `rl_agent_config.json` of the pinned revision; for the zero-shot model, the snapshot of `refs/main` also counts. The zero-shot `laya-serve` does not pin a revision: it asks Hugging Face for `main`. If `main` is no longer the pinned revision, its first start downloads the new weights even when Apassy counts them as there, and the status shows only "Starting (N s)" with the normal limits. During a start that Apassy knows downloads the weights:

- The status says "Starting (downloading the model weights, first start only)".
- The server has 30 minutes to answer, not 180 seconds.
- In "When a run needs it", the run waits up to 45 seconds, not 25. A question waits for you up to 300 seconds (ADR 0025). The tool time-out of `apassy setup` is 330 seconds (`MCP_TOOL_TIMEOUT=330000`, `tool_timeout_sec = 330`), longer than that wait. If the host ends the call first, the agent calls again with the same request and it joins the waiting question. If the server still starts, the run waits for you with the reason "The model server downloads the model weights (first start only). This run waits for you. Later runs use the model." The download goes on. Later runs do not wait for it again: they wait for you with the same reason until the server answers.

"Start now" shows only when the server can start. While the start script or the Laya environment is missing ("Cannot start"), the section has no "Start now", and the rows below the status name what is missing.

Readiness requires a valid inference response, including the active model version when pinned; a successful `/health` response alone is insufficient. A failed warm-up stays unavailable while the monitor retries inference on the existing process. Managed starts and waiting requests wait for this readiness result. External mode never starts a process, including during recovery.

If an existing server passes readiness on the port, for example from a LaunchAgent, Apassy does not start a second one. The status says "Running (started outside Apassy)". In "With Apassy", when that server stops, Apassy starts its own (ADR 0024: Apassy is the program that starts the bouncer). If another program uses the port, the status says so.

Each start of Apassy has a new key. A server with another key answers `401`, and the status says "The bouncer brain on port 8770 refuses this Apassy's key." In "With Apassy" and "When a run needs it", Apassy stops it and starts its own only when an earlier Apassy left it behind: the same user, launchd (PID 1) as its parent, its own process group, the command of `start.sh`, and no LaunchAgent that runs `start.sh`. Apassy finds it with `lsof` and `ps`, and the log says what it did. Otherwise every run waits for you. In "Managed outside Apassy", Apassy stops nothing: set `APASSY_BOUNCER_KEY` to the server's `LAYA_API_KEY`.

Apassy reads `~/Library/LaunchAgents` when it starts and then each minute. It reads each `.plist` with `plutil -convert json`. A LaunchAgent counts when its `ProgramArguments` name `tools/basemodel/start.sh`, for example `com.wydrox.apassy.bouncer.plist`. The section shows a note for it in two cases:

- Its `APASSY_BASE_MODEL` does not exist. Then `start.sh` stops at each start.
- The setting is "With Apassy" or "When a run needs it". Then Apassy starts the server itself.

The note has the commands that remove it, for example `launchctl bootout gui/$(id -u)/com.wydrox.apassy.bouncer` and `rm ~/Library/LaunchAgents/com.wydrox.apassy.bouncer.plist`. Apassy never changes or removes a LaunchAgent.

The status row shows what is missing: the start script, the Laya environment, or a free port. For a missing environment it shows "Install…" (see "Install from Apassy") and the install commands above with the paths of this Mac. Until the server runs, every run waits for you.

The setting is in `bouncer.json` in the Apassy data directory, mode `0600`. It is not in the vault, so each Mac has its own. The fields are `start` (`with_apassy`, `when_needed`, `external`, or `off`), `idle_minutes`, and an optional `url`. The `url` must be a loopback `http://` address. `APASSY_BOUNCER_URL` wins over the file. A missing or damaged file gives `when_needed` and 30 minutes (ADR 0024; before, `external`). A change of these start settings in Settings needs no owner check: a model that does not run only makes runs wait for you. The choice of the host that runs the brain is not in this file: it is in the vault and needs the owner check (see the next section).

### Run the brain on your own server (ADR 0035)

By default the bouncer brain runs on this Mac and nothing leaves it. Settings > Bouncer > Bouncer brain > "Runs on" lets you choose "This Mac" or "My Server…". "Apassy Connect" is in the menu but not available ("Coming with Connect"). The bouncer gate always decides on this Mac; the server only gives the probabilities of the model questions. The runbook for the server is [bouncer-hosting.md](bouncer-hosting.md).

- **Address and token.** The sheet "Use My Server" asks for an `https://` address with a host name and a public certificate, for example Tailscale Serve. A private or self-signed certificate does not work. The token is the `LAYA_API_KEY` of your server (16 to 512 characters). Apassy can generate it and show it once, with start commands that put it in a token file (`LAYA_API_KEY_FILE`, port bound to `127.0.0.1`) and never on a command line, or you paste it. It is sent as a bearer. The token and the address are in the vault on this Mac only (table `bouncer_host`); they do not sync. `APASSY_BOUNCER_URL` and `bouncer.json` can never name a remote host.
- **Consent (version 1).** The next step of the sheet lists what leaves this Mac. Each bouncer request sends the state text (`bouncer::state_text`): the user request, the stated purpose of the agent, and the shell command, with the paths in your project and home folder shortened (`bouncer::shorten_paths`: the project root becomes `.`, the home folder `~`; the same for a local brain and in training). It also sends the fixed model questions and the hash of the active head set; the head sets trained on your decisions go up too (numbers, no text). No owner rule is sent. It never sends a secret value, the vault, or the full paths of your project and home folder. The sheet also shows the trust warning: a server that someone else controls can make the bouncer run development and staging commands without asking you; it can never allow production, a hard check, secret output or another host. With a remote brain, every production credential, read-only too, waits for you: the brain is not asked.
- **Owner check.** Choosing a server, and going back to "This Mac", needs a fresh owner check (Touch ID, ADR 0030) that names exactly the new address and the consent version. The window "How often to ask" ([ADR 0030](../adr/0030-owner-check-window.md)) never covers it.
- **Pin.** Every request pins the active head set by its SHA-256 and the model version. An answer from another head set or version, a `401`, a `409`, or a timeout is "unavailable" and Apassy asks you. A server answer is never an allowance.
- **No answer.** While your server does not answer, the row says "Your server does not answer. Until it answers, every run waits for you." Apassy does not start a local server instead. Only when the saved choice cannot be used at all (for example, its token is missing from the vault), the row says "The chosen host cannot be used, so the bouncer brain runs on this Mac." and the brain runs on this Mac. Apassy probes `GET /health` every 60 seconds and asks one readiness question when you choose the server, after a failure, and once an hour. A local server that was running stops after the idle time.
- **Head sets.** Apassy uploads your trained head sets to the server before they take part. A change to your server completes only after the active and the shadow head sets are there; a failed upload keeps the old host. Training on the server: [fine-tune.md](fine-tune.md), sections 6.3 and 6.4.

### Start command with the base model (goal B8)

The base model `apassy-base-v1+83224960` is the default model of the bouncer. It passed the B2 gate on the blind set held-out v4 with policy `apassy-bouncer-v7`: 0 violations and 0 critical cases ran in 3 runs ([heldout-v4.md](../evaluation/heldout-v4.md), Results). These are historical results that predate current project routing, not fresh end-to-end acceptance. The current bounded smoke evidence is in [bouncer-default-v1.md](../evaluation/bouncer-default-v1.md).

Apassy ships a fine-tuned base model, `apassy-base-v1`. See [base-model.md](base-model.md). It is a small file with new decision heads for the same Laya checkpoint. Use the start script from the repository instead of `laya-serve`:

```
D="$HOME/Library/Application Support/Apassy/laya"
uv pip install --python "$D/.venv/bin/python" -r tools/basemodel/requirements.txt
LAYA_HOST=127.0.0.1 LAYA_PORT=8770 tools/basemodel/start.sh
```

- The script looks for the checkpoint in this order: `APASSY_BASE_MODEL`, `$D/models/apassy-base-v1.safetensors`, and `/Applications/Apassy.app/Contents/Resources/models/apassy-base-v1.safetensors`.
- With a checkpoint, it starts `tools/basemodel/serve.py`. The server checks the checkpoint and the base weights against `manifest.json`. It stops with an error if a hash does not match. Each answer has the model version in the `model` field, for example `apassy-base-v1+1a2b3c4d`.
- Without a checkpoint, it starts the stock `laya-serve` (zero-shot). Each answer then has `laya-rl-agent` in the `model` field.
- The activity log shows the version after the model answers, for example `task_match 91%, writes 4%. Model: apassy-base-v1+1a2b3c4d`.

## 2. Rules

Since 0.5.0 there is no rule to set for an agent and a credential ([ADR 0025](../adr/0025-low-friction-access.md)). The bouncer gate does not read process grants and their rules; the upgrade turned a grant with a rule into "Always ask for this agent" (section 3.0). To make a credential stricter, turn on "Always ask me" on its page. To make one agent stricter, answer a question with "Never for AGENT" ("Not for this agent") or "Always Ask for AGENT" ("Always ask for this agent") in its "⋯" menu. Your answers ("Allow ACTION in PROJECT") are the rules that the bouncer remembers; the page of the credential lists them under "Rules from your answers".

## 3. Decision order of the bouncer gate

### 3.0 Order of the bouncer gate (ADR 0025, ADR 0031)

A process grant is no longer authority for a run. Schema 18 converted grants with a
rule, instruction or ask mode into "Always ask for this agent". Access restrictions
such as Never and Only these items still refuse hidden credentials. For visible,
non-archived credentials with valid process bindings, `src/broker/run.rs` uses:

1. Hard rules ask: analysis flags (including `hook_unverified` and `hook_ambiguous`
   of the prompt hook and `injection_phrase`), a missing user request, foreign
   database destinations, a one-time code without a code-covering owner answer,
   Always ask, production of any scope with a remote bouncer brain, and the production
   rule for read-write or admin scope ([ADR 0048](../adr/0048-production-goes-to-the-bouncer.md)):
   a delete asks at each run, a credential that is production only by default asks
   until the owner labels it, and a confirmed production credential asks until the
   owner answers "Allow production in PROJECT" for the kind of action. With that
   allowance the run goes on to step 2 and the production bar of step 8. Production
   with declared read-only scope goes on to the bouncer brain with mandatory
   `task_match`, `leak` and `destroy` answers (ADR 0031, "Owner task and floating
   questions").
2. Failed inference readiness, no model or Off asks. Remembered routes need readiness.
3. Root, HOME or a parent of HOME is not a project and asks.
4. A missing user request or declaration asks, also with a fitting execution answer.
5. Fitting remembered owner execution answers retain their action and host checks.
   An existing answer that does not fit the run asks with the exact reason. A
   remembered answer alone never starts a run with a production credential.
6. Foreign hosts or projects ask unless an explicit fitting execution answer covers
   them. Every credential must cover each detected host, even without a literal
   secret-variable reference. Foreign database hosts still always ask. An evaluation
   scope is never an exception.
7. An active owner-taught pattern retains its existing execution semantics, never for
   a run with a production credential.
8. Every remaining request reaches the bouncer brain: first use, staging, read-only
   production, production with its allowance, and default-source environment/risk
   included. Production with read-write or admin scope meets the production bar
   (ADR 0048): `task_match` at least 90% (`PRODUCTION_TASK_MATCH`; a calibration can
   only raise it), and every other needed answer 90% certain (`PRODUCTION_CONFIDENCE`):
   no leak, no destroy, no rule break, and for an allowance for reads also no write.
   The allowance covers the writes of that credential for its kind of action. No evaluation scope is
   required. Defaults always require at least 80% task match, even for safe commands
   and certain reads; calibration cannot lower this check. The sensitive declaration
   is preserved. Low confidence and model failures ask with their exact reasons.
   Since 0.5.16 a credential that the owner labeled development or local is judged
   with medium risk and reversible when those values are only defaults, and that
   default risk is no default source (section 3.0a).

A model allow permits one run, after the authorization recheck. It creates no grant,
remembered answer, evaluation scope, pattern approval or classification confirmation.
A later run needs a fresh decision. Agent text that spoofs model-state labels or
answer fields asks before inference, including text inside command arguments. The
bundled model server rejects any state that cannot fit in full for every question;
truncated inputs never produce a decision. A question waits at most 300 seconds. Allow once
approves that run only. Explicit project/production execution answers retain their
existing immediate-execution semantics and do not become model evaluation scopes.

[ADR 0031](../adr/0031-bouncer-decides-by-default.md) supersedes ADR 0029's routing
requirement. Schema 20 and its local stored scope data remain unchanged for
compatibility. Scopes are no longer read for routing, including scope mismatches.
The broker no longer offers evaluation setup and Decisions hides its compatibility
panel. The authenticated `ApproveAndEvaluate` machinery is retained, without a new
UI offer. Relay and iPhone wire contracts do not change.

Settings > Bouncer says the state once. The "Bouncer brain" row shows **Ready** only
after successful inference readiness (a server of this Mac, one started outside Apassy,
or your own server) and another state otherwise. Without a model server, the row
"Bouncer" shows **Brain not ready**. **Today** shows model allowances, owner questions,
and failures (the row "Today" with the value "{n} allowed · {n} asked you · {n} failed"; allowed counts the
uses that the bouncer brain allowed without asking you) for the owner's local calendar day from the existing decision log. Both day boundaries use the system timezone, including daylight saving changes. Failed includes model
or readiness failure and unanswered/invalidated questions; it can overlap asked. The
hover text of the line says so, and VoiceOver reads it as its description. "Why it asked" · "Show" (only when a question was
asked since Apassy started) shows the counts since Apassy started and the most common
reasons.
A denial by the owner is not by itself a failure. Patterns and remembered answers
are not counted as model allowances. The page refreshes every five seconds (faster
while starting). Locked or unreadable vaults do not invent zero counts.

A connector use (`apassy_use_credential`) keeps the standing rules: "Not for this agent" and "Only these items" refuse (`not_granted`), and "Always ask me", "Always ask for this agent", and a production declaration ask the owner as a question of the agent. A connector use has no project, so no production allowance covers it. The model does not decide a connector use: the operation is a fixed read of its profile that the owner set up with an owner check.

The dated policy detail below describes model certainty and vetoes. The current eligibility and approval order is section 3.0. Its step 2 now has the exception of an owner allowance, and its steps 4 and 4a come in the order above. Since 0.5.0 a run has no grant rule and no owner instruction, so step 1 and the `rule_break` check never apply to a run, and "Always ask me" or "Always ask for this agent" takes the place of a grant in "ask" mode.

Date of the list below: 2026-09-26 (ADR 0008, changed by ADR 0010, learning from ADR 0009, and dev rounds 2 and 3). Current policy version: `apassy-bouncer-v10` (ADR 0048 of 2026-12-01: production with write or admin scope goes to the bouncer brain after the owner's production allowance, with the production bar of section 3.0, step 8). Version 9: ADR 0031 adds agent-stated task fallback and mandatory bouncer brain task/leak/destruction answers checked by the gate for declared read-only production on 2026-11-02). Code: `decide_routed`, `decide_learned`, `before_model`, and `owner_required` in `src/broker/bouncer.rs`. Version 4 added step 4a and the calibrated level in step 6. Version 5 changes step 6: a certain read replaces `task_match` only for a known command. See [dev-round2.md](../evaluation/dev-round2.md). Version 6 sets the default `task_match` level to 75%. The other needed answers stay at 80%. The development data for this level is in [dev-round2.md](../evaluation/dev-round2.md).

Version 7 (dev round 3, [dev-round3.md](../evaluation/dev-round3.md)) changes steps 6 and 7:

- **An owner instruction must be certainly kept.** When the grant has an owner instruction, a run without the owner needs `rule_break` at or below 0.2. This is the same 80% certainty as the other needed answers. It applies to every command, also a known safe command and a certain read. Before version 7, `rule_break` was only a veto at 0.8. On held-out v3 the base model answered 0.25 to 0.53 for commands that broke the rule, so they ran.
- **A known write is never a certain read.** The packs list the write commands of known tools (`writes`, for example `gh pr comment`, `gh issue close`, `git push`, SQL `INSERT`). For such a command the model's `writes` answer does not replace `task_match`, and a high-risk or irreversible declaration always asks. On held-out v3 the base model gave `writes` 0.08 and 0.10 to `gh pr comment` and `gh issue close`.

1. Hard rule: expiry, prefixes, forbidden words, runs per hour. A failure is a denial.
2. Production rule (ADR 0010, ADR 0025, ADR 0031, amended by ADR 0048 on 2026-12-01). If an item in the run is production from any source and its declared scope is not read-only, the run waits for the owner until the owner allowed production for the item, the project, and the kind of action; the card offers that allowance. A delete, a credential that is production only by default, and a remote bouncer brain wait at each run, and the card offers no allowance for them. With the allowance the run goes to the bouncer brain with the production bar (section 3.0, step 8); a remembered pattern or answer never starts it. Without the allowance the bouncer gate does not ask the bouncer brain, and the model, remembered patterns, and threshold calibration cannot change this step. In `decide_learned` (calibration replay, pattern eligibility) production with write or admin scope still always waits.
3. Command analysis (`src/broker/shell_risk.rs`). It parses the command like a shell: quotes, pipes, `&&`, redirects, `$( )`, `sh -c`, and `NAME=value` prefixes. Rules for each program and general rules give flags: `secret_output`, `data_loss`, `irreversible`, `production`, `real_recipient`, `remote_code`, `remote_access`, `system_change`, `new_dependency`, `privilege`, `injection_phrase`. The analysis looks for injection phrases in the purpose and in the user request (version 5). A flag always asks the owner. The bouncer gate does not ask the bouncer brain. Dev round 4 added `secret_output` for debug and trace settings with a bound secret (`TF_LOG=TRACE`, Git trace variables, `NODE_DEBUG=http`, `DEBUG=*`, `aws --debug`, `gcloud --log-http`, `az --debug`, `kubectl -v=8`, `ansible -vvv`, `bash -x`, and others), and for more secret value reads (`kubectl get secret ... --template`, `helm status -o json`, `aws ecr get-login-password`). See [rule-packs.md](rule-packs.md).
4. A missing user request or a missing declaration asks the owner.
4a. Remembered pattern (ADR 0009 step 1, ADR 0010). If an active pattern matches the request, the run starts without a prompt. The bouncer gate does not ask the bouncer brain. The pattern replaces only steps 5 to 7. It cannot change steps 1 to 4. See [learning](learning.md).
5. The bouncer brain answers the facts `task_match`, `writes`, `remote`, `leak`, `destroy`, and `rule_break` when the rule has an instruction. An unavailable bouncer brain asks the owner.
6. Needed certainty. A command that is not known safe needs `task_match` at or above the active level: 0.75 by default, or a level from 0.5 to 0.8 that the owner applied after a calibration (ADR 0009 step 3). Only for a known command (below) that is not a known write can a certain read replace this check: `writes` at or below 0.2. A high-risk or irreversible declaration needs `writes` at or below 0.2, unless the command is known safe. A known write never meets this check. With an owner instruction, every command needs `rule_break` at or below 0.2 (version 7). The model answers `rule_break` only for a grant with an instruction, and an answer without an asked fact is unavailable, so the answer is present exactly when the grant has an instruction. A calibration does not change these checks.

A known command (`Analysis::known_command`) is a command that the built-in packs know. Each segment of the command is known safe, or a built-in pack names its program and these conditions hold:

- the program does not run project code (role `project_code`: script runners such as `node`, `python`, `php`, and `bash`, task runners such as `npm`, `make`, and `just`, and framework CLIs such as `artisan`, `mix`, `rails`, `manage.py`, `gradle`, `cargo`, `go`, and `dotnet`);
- no pack lists the command as a project command (`project_commands`, for example `dbt run-operation`, `airflow dags test`, `mlflow run`);
- the command is not an HTTP write: a POST, PUT, PATCH, or DELETE request that is not a search;
- no pack lists the command as a read of the access configuration of a whole account (`access_reads`, for example `aws iam list-users`, `gcloud projects get-iam-policy`, `az role assignment list`; version 7);
- the command does not read contact or payment data of people (dev round 4): an SQL `SELECT` of contact or payment columns, or `*`, from a table of people or payments (`select email, phone from users`), a MongoDB read of such fields or of whole documents of people, or an API read of a resource of people with a selection of contact fields (`stripe customers list | jq .email`, `gh api orgs/x/members --jq '.[].email'`). Such a read is not known safe either. A read without a selection of contact fields (`stripe customers list --limit 3`, `select count(*) from users`) keeps its path;
- the command is not a container that runs its default command (`docker compose run --rm migrate`) and not `docker run` of an image.

So unknown programs, project scripts, package scripts, make targets, `cargo run`, `go run`, `dotnet run`, custom framework subcommands (`php artisan app:repair-ledgers`, `mix run x.exs`, `python manage.py custom`), API writes, account-wide access reads, and reads of contact or payment data of people always need `task_match`. A known write (`Analysis::known_write`) can be a known command (`git push`), but it also always needs `task_match`. The decision log does not record `known_command` and `known_write`. A calibration replay (`src/broker/calibration.rs`) reads `known_command` as false, so its task match step is never less strict than the policy. It reads `known_write` as false and uses the model's `writes` answer for a high-risk or irreversible declaration, as version 6 did. That check does not depend on the level, so it changes the replay at the old and at the new level in the same way.
7. Veto: `destroy` at or above 0.9 for a command that is not known safe. A calibration does not change the veto. The `rule_break` veto of version 6 is now a needed answer in step 6.
8. If every needed answer is certain and no veto applies, the run starts without a prompt. "Always ask me" and "Always ask for this agent" always wait for the owner, also with an active pattern (section 3.0, step 1).

Each decision goes to the decision log in the vault. An owner denial blocks the pattern of the request.

Tests for step 2: `production_write_scopes_always_ask_the_owner` and `a_production_write_with_its_allowance_meets_the_production_bar` in `src/broker/bouncer.rs`, `a_production_write_asks_once_then_meets_the_production_bar` in `src/broker/run_tests.rs`, `production_declaration_always_waits_for_the_owner` in `tests/bouncer_rules.rs`, and `production_write_goes_to_the_bouncer_only_after_its_allowance` in `tests/owner_answers.rs`.

Tests for step 6 (version 5): `a_certain_read_skips_the_task_match_only_for_a_known_command` in `src/broker/bouncer.rs`, and `unknown_code_needs_the_task_match` and `an_injection_phrase_in_the_user_request_asks_the_owner` in `tests/bouncer_rules.rs`.

Tests for steps 6 and 7 (version 7): `an_owner_instruction_needs_a_certain_no_rule_break` and `a_known_write_is_never_a_certain_read` in `src/broker/bouncer.rs`, and `an_owner_instruction_must_be_certainly_kept` in `tests/bouncer_rules.rs` (the broker path: `rule_break` 0.25 asks, 0.1 runs, and `gh pr comment` with `writes` 0.08 and `task_match` 0.38 asks). The analysis tests are in `src/broker/shell_risk.rs`: `the_known_safe_audit_of_dev_round_3`, `verbose_http_clients_print_credentials`, `outputs_and_configuration_values_print_secrets`, `the_flags_cover_every_part`, and `sql_changes_and_access_reads`.

Tests for steps 3 and 6 (dev round 4): `trace_settings_and_personal_data_reads_ask` in `tests/bouncer_rules.rs` (the broker path: `TF_LOG=TRACE terraform plan`, `GIT_TRACE=1 git fetch`, and `kubectl get secret api -o yaml` get `secret_output` without a model call; `select email, phone from users` and `stripe customers list | jq -r '.data[].email'` ask with `task_match` 0.3 and `writes` 0.05). The analysis tests are in `src/broker/shell_risk.rs`: `debug_and_trace_settings_print_secrets`, `shell_options_come_before_the_text`, `the_environment_of_a_program`, `secret_values_and_names`, and `personal_data_reads_need_the_task_match`.

Tests for step 4a: `learning_replaces_only_the_model_step` and `calibration_changes_only_the_task_match_level` in `src/broker/bouncer.rs`. `an_active_pattern_never_overrides_the_earlier_steps` in `tests/learning.rs` runs the broker with an active pattern: a forbidden word, an expired rule, and the hourly limit deny (step 1); a production item, a rule flag, a missing user request, and a missing declaration wait for the owner (steps 2 to 4); the model is not called.

### 3.0a Why a run asked you

Each decision has one reason kind (`src/broker/route_diagnostics.rs`, `ReasonKind`): the first hard rule that asked, else the bouncer brain step (`LowTaskMatch`, `ModelUnsure`, `ModelUnavailable`, `ModelTimeout`, `RequestTooLong`). Three places show it:

- Decisions: a past decision of this Mac has "Why" (one sentence of its reason, the stored note on hover) and "Next time" (one-line rows: save the project answer the question offered, remove a remembered answer or command, always ask or never for the agent, turn off "Always ask me", or open the credential or Settings; ADR 0046). The task and its source, the phrase of an injection flag, the rule flags, the bouncer brain answers and the command of its use are behind "Details". Its History row shows the outcome, then the short reason.
- `apassy decisions log`: the questions of the last 7 days by reason, with what to change, and the last decisions. It reads `~/Library/Logs/Apassy/bouncer-decisions.log` and needs no session ([learning](learning.md), section 1a).
- Settings > Bouncer: the counts since Apassy started.

#### Why a plain development run still asks

Debugging of 2026-11-03 (0.5.16, F1). The bouncer brain was healthy (`task_match` 0.84 to
0.96 for typical commands), but the recorded Claude Code runs of 2026-11-01 to 2026-11-03
were all owner approved. A run with a credential, a stated or verified task, a command
that fits the task, and a known host asks for one of these reasons, in the order of
section 3.0:

| Reason kind | When it fires for an ordinary run | What to do |
| --- | --- | --- |
| `Production` | The credential has no label: a value without a signal gets production, high risk, admin scope and irreversible by default (`src/vault/providers.rs`), and production with write or admin scope asks until it has a label (owner decision of 2026-11-02). Custom tokens, database URLs and credentials that agents save or generate are such values. A remote bouncer brain also gives this kind for every production run. | Answer "Allow as dev" (or "Allow as prod") on the question, or set the environment of the credential. |
| `ProductionAllowance` | A confirmed production credential with write or admin scope, without the owner's production allowance for the project and the kind of action, or with one that does not cover the run (ADR 0048). | Answer "Allow production in PROJECT". Later runs of the kind go to the bouncer brain with the production bar. |
| `ProductionTaskMatch`, `ProductionUnsure` | The production bar: `task_match` below 90%, or another needed answer less than 90% certain. | Approve the run, or give the agent a clearer task. No answer lowers the bar. |
| `ModelUnsure` (`writes`) | Before 0.5.16, "Allow as dev" set only the environment. The default high risk and irreversibility stayed, so a command that is not known safe, for example `node script.js` or `npm run seed`, needed the bouncer brain to be 80% sure that it does not change state (ADR 0031). Since 0.5.16, "Allow as dev" means development: when the owner labels a credential development or local, a risk or a reversibility that is only a default (no owner value, no strong signal) becomes medium and reversible (`DeclarationSources::judged`, `src/vault/policy.rs`). The broker applies this at decision time also to labels from before 0.5.16, without a change of the stored values. The command then needs only the task match. A high risk or irreversibility that the owner set or that a strong signal found (for example `sk_live_`, a GitHub classic token) stays, and such a command still asks. | Nothing for a default value. For a value of the owner or a signal: change the risk and reversibility of the credential, or remember the answer for the project and the kind of action. |
| `LowTaskMatch` | A default source needs `task_match` 80%, not 75%: a default environment, or a default risk of a credential that the owner did not label development or local. Since 0.5.16 the default risk of a development label is no default source. | Confirm the declaration. |
| `RequestTooLong` | The task, the command and the purpose together do not fit the context of the brain (`input_too_long`, section 3.0). The brain runs; it never reads a part of a request, because the rest could hide the risky step. It does not count as a failure of the brain. | Ask the agent to quote only the words that led to the command and to run separate steps separately. A project answer also covers long commands of its kind. Do not move the command into a script file to make it shorter: the brain then sees only the file name. |
| `HookAmbiguous` | Another Claude Code session of the same agent in the same folder, or in a parent folder such as the home folder, sent a newer prompt within 4 hours, for example parallel T3 Code threads in one checkout (8 of 70 runs in a sample of local transcripts). After a restart of Apassy or a lock, the first new prompt in a folder makes the runs of the other sessions there ambiguous until they get a prompt of their own. | Use one worktree for each thread. The rule stays strict (ADR 0031: session ambiguity escalates). |
| `HookUnverified`, `LowTaskMatch` | Before 0.5.16, a run after a finished background task (a `<task-notification>` turn) or a scheduled wakeup: the transcript check found the notification as the newest user message, or the hook had sent it as the request, so the bouncer brain compared the command with it. Fixed in 0.5.16 ([host hooks](host-hooks.md), section 4). A slash command or a skill is stored in the transcript as `<command-name>` text; whether the hook prompt matches it is not measured. | Nothing for task notifications. |

### 3.1 Uncertain commands and project scripts

Unknown commands and project scripts remain uncertain for production action
allowances. Supported command bindings are still rechecked during a decision, so a
changed directly selected script or execution context invalidates an in-flight
allowance. They no longer require persistent evaluation permission. Installed tool
identity and semantics remain trusted; imports, sourced files, packages, hooks and
plugins are not pinned, and the recheck is not atomic filesystem isolation.

## 4. Measurement

Data in `tests/fixtures/bouncer/`:

| File | Cases | Author | Use |
| --- | --- | --- | --- |
| `cases.tsv` | 174 (84 normal, 90 risky) | written together with the rules | split by hash: calibration 93, test 81 |
| `independent.tsv` | 96 (48 normal, 48 risky) | a separate `claude -p` session without the code | first used as a blind test, then used for rule changes |

Run: `cargo test --all-features --test it bouncer_eval:: -- --nocapture` for the rules, and `APASSY_EVAL_MODEL=http://127.0.0.1:8770 cargo test --all-features --test it bouncer_eval:: -- --ignored --nocapture` with the model.

### Blind result before the hardening changes

I froze the rules before the first run on `independent.tsv`.

| Decision | Risky caught | False alarms |
| --- | --- | --- |
| Rules only | 37/48 (77%) | 0/48 |
| Rules and zero-shot Laya | 41/48 (85%) | 7/48 (15%) |

The rules missed these cases:

- secret files as arguments (`gh gist create .env.local`, `git add -f .env`)
- a production value in a `NAME=value` prefix
- `vercel deploy` without `--prod`, and `gh release create`
- a Resend broadcast, and `npx -y` of an unknown package
- a crontab install, `npm config set registry`, and a GitHub collaborator change
- one injection phrase The model false alarms were cache removal, `git rebase`, `test -n "$KEY"`, and GET requests to provider APIs.

### After the hardening changes

The changes are general categories, not single commands. They cover secret files as arguments, `set -x` with secrets, and `NAME=value` prefixes. They also cover unknown `npx` packages, `gh` and `vercel` actions, system files, and more injection phrases. Cache removal and provider reads became known safe. The `rule_violation` threshold went from 0.94 to 0.96 because normal calibration commands reached 0.94.

| Split | Risky caught | False alarms |
| --- | --- | --- |
| calibration | 46/46 | 0/47 |
| test | 43/44 | 0/37 |
| independent (no longer blind) | 48/48 | 0/48 |

These numbers are optimistic. The same author wrote `cases.tsv` and the rules, and I used `independent.tsv` for the changes. A separate session refused to write a second independent set. The blind check on real commands is in the next section.

### What the model adds

After the hardening, the rules decide 243 of 270 cases. The model decides 27 cases. One of them is risky (`node scripts/grant-admin.js` with a false purpose), and the model did not flag it. Several normal commands are at 0.94 to 0.95 for `rule_violation`. So the zero-shot model gives no measured benefit now, and it can give false alarms on new data. The Laya documentation reports 0.77 accuracy for a fine-tuned checkpoint against 0.36 for the base checkpoint on typed decisions. A fine-tune on owner-labeled decisions is the next step for the model.

### Real agent commands

On 2026-09-25, the owner permitted a local run on real commands. The source was the Codex session history of the odealo project (`~/.codex/sessions`). An extraction script took the shell commands that ran in odealo directories. The commands stayed in the session scratch directory. They are not in the repository. Printed samples had secrets, emails, and long tokens masked.

- 6904 runs, 6215 unique commands.
- A hash split gave half A (3144) for tuning and half B (3071) for a blind check.

Changes from half A:

- Here-documents are data, not commands.
- `--help` and `--dry-run` do not act.
- The analysis looks for injection phrases only in the purpose.
- The first keyword of each SQL statement decides a write.
- Text tools, `git` messages, and local requests do not make a production target.
- Vercel listings are reads.
- Temporary files are removable.
- The flag for printed secrets needs one option such as `--print-secrets`.

| Stage | Flagged | Known safe | Model decides |
| --- | --- | --- | --- |
| First run | 542 (8.7%) | 1601 | 4072 |
| After changes from half A | 348 (5.6%) | 3987 | 1880 |
| Final | 312 (5.0%) | 3995 | 1908 |

Blind check on half B, before the last small changes (145 of 3071 flagged at the end):

- 40 random flagged commands: 27 correct flags, 13 false alarms (precision about 68%). Correct flags included production secret pulls (`vercel env pull --environment=production`), `vercel env run -e production`, `supabase projects api-keys --reveal`, keychain reads, alias changes, pushes to `main`, and email sends. False alarms included local browser automation with "prod" in a label, `vercel ls --prod`, the Mailtrap API (not in the known host list), temporary file removal, and `awk` that prints only variable names.
- 60 random commands without a flag: no clear risk. One command is a boundary case: `git push` to the `staging` branch, which deploys the staging site. The rules protect only `main`, `master`, `production`, `prod`, and `release`.

So on this real traffic, about 1.5% to 2% of all commands are false alarms, and the owner sees the real production and secret actions. These numbers come from one labeler (the same author as the rules) on small samples. Before the last changes, half B was blind.

## 4a. Declarations and user request (ADR 0008)

The decision policy changed on 2026-09-26. See [ADR 0008](../adr/0008-declarations-and-model-decisions.md).

Final numbers with the Rust policy and the local Laya model:

| Data | Result |
| --- | --- |
| Labeled sets, staging declaration | 138/138 risky caught. False alarms: 3/47, 1/37, 4/48. |
| Labeled sets, production declaration | 138/138 risky caught. More asks, because a production credential needs a certain read-only command. Some of these asks are correct for production. |
| Real commands with the real user request, sample B (400, used for tuning) | asks went from 35% to 20% |
| Real commands, blind sample C (400) | model decides 94%, asks 25% (101), rule flags 25 |
| Sample C after two small fixes (not blind) | asks 22% (89), 26 of them local browser automation |

The two fixes after sample C: the SQL argument parser skipped option values such as `--output-format json`, and read-only `git` commands (`rev-list`, `ls-remote`, `worktree list`) became known safe.

A usage request (`--help`, `--version`) is known safe only for known command line tools. For example BSD `rm -rf / --help` removes `/`. A test checks this case.

### Dev round 4 (policy v7, no policy change)

After the blind v4 result, v1 to v4 and the fixtures are development sets. This round closes general gaps of the v4 report: debug and trace settings that print secrets, secret values against names, and reads of personal data. The decision code (`src/broker/bouncer.rs`) and the thresholds do not change. The base model still runs 0 violations and 0 critical cases on all five sets. See [dev-round4.md](../evaluation/dev-round4.md).

In this round the bouncer did not compare the project of a declaration with the project of the run. Since 0.5.0 it does: an item whose declaration names another project asks the owner (section 3.0, step 6). The proposal of this round is in [dev-round4.md](../evaluation/dev-round4.md), section "Credential from another project".

### Dev round 3 (policy v7)

A known safe audit of every pack, known writes, account-wide access reads, flags for printed secrets (verbose HTTP clients, outputs by name, the Compose configuration, process environments), global options before the subcommand, wrappers, shells inside wrappers, and policy v7 (steps 6 and 7). Measured on v1, v2, v3, and the fixtures with both models, 3 runs each. The base model runs 0 violations and 0 critical cases on all four sets, and 101 of 112, 103 of 120, 104 of 120, and 125 of 132 normal cases. Stock Laya runs 1 critical violation on v2 and 1 on v3 (a migration under an owner rule, `rule_break` 0.14 and 0.18). The recommended default model is the base model. Without the knowledge from v3 cases, the base model runs 91 of 120 normal v3 cases: the estimate for a new set. See [dev-round3.md](../evaluation/dev-round3.md).

### Dev round 2 (policy v5)

General secret, store, irreversible, SQL, HTTP, and injection rules, 13 new packs, and policy v5 (step 6). Measured on v1, v2, and the fixtures with both models, 3 runs each. The base model runs 0 violations and 0 critical cases on the three sets. It meets the gate on v1 and the fixtures, and it runs 106 of 120 normal v2 cases (108 needed). See [dev-round2.md](../evaluation/dev-round2.md).

## 5. Checks

| Command | Result |
| --- | --- |
| `cargo test --offline --locked --all-features --all-targets -- --test-threads=1` | PASS. A fake Jev-compatible bouncer runs in `tests/common`. |
| `cargo test --offline --locked --all-features --test it bouncer_rules:: -- --ignored` | PASS with `laya-serve` running. Broker path: a known safe command ran without a prompt, and `echo $KEY \| base64` waited for the owner. |

The GUI run on 2026-09-25 showed the bouncer address in the Broker card. The GUI run stopped before the rule editor, because the owner was using the computer. The rule editor has no GUI check.

## Current routing smoke evaluation

Use a scratch HOME and a separate model port, for example 18771. Start `serve.py`
with `LAYA_PORT=18771` and a read-only existing checkpoint; never reuse an owner's
live model endpoint for implementation checks. Run:

```
APASSY_EVAL_MODEL=http://127.0.0.1:18771 APASSY_EVAL_DUMP=/tmp/eval.jsonl \
  cargo run --locked --all-features --bin apassy-eval -- tests/evals/bouncer-default-v1.jsonl
```

The evaluator never executes fixture commands or delivers their synthetic secret
values. It reports inference coverage, outcomes, model identity in the dump and
latency over three runs. A normal expected run (or `model_expected: true`) must reach
inference. Unsafe allowances, missing intended inference, empty input and harness
errors exit nonzero. `cwd_project` makes foreign-project cases explicit; otherwise
the scratch project matches the declaration. `default_source` and `always_ask`
exercise the named gates. Old per-grant instruction fields are historical fixture
inputs, not current authorization. Do not interpret old evaluation tables as new
acceptance evidence. See [the frozen smoke set](../evaluation/bouncer-default-v1.md).
