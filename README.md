<p align="center">
  <img src="packaging/AppIcon.svg" width="112" alt="" />
</p>

<h1 align="center">apassy</h1>

<p align="center">
  <b>Agents get access. Never your secrets.</b><br />
  A credential manager for you and your AI agents, on your Mac.
</p>

<p align="center">
  <a href="https://github.com/apassy-org/apassy/actions/workflows/ci.yml"><img src="https://github.com/apassy-org/apassy/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI" /></a>
  <a href="https://github.com/apassy-org/apassy/releases"><img src="https://img.shields.io/github/v/release/apassy-org/apassy?label=release&color=0a77fe" alt="Latest release" /></a>
  <img src="https://img.shields.io/badge/macOS-26%2B%20%C2%B7%20Apple%20silicon-0e1820" alt="macOS 26 or later on Apple silicon" />
  <img src="https://img.shields.io/badge/Rust-1.97-0e1820" alt="Rust 1.97" />
</p>

<p align="center">
  <a href="https://apassy.wyderka.cc"><b>Website</b></a> ·
  <a href="https://apassy.wyderka.cc/download">Download</a> ·
  <a href="CHANGELOG.md">Changelog</a> ·
  <a href="docs/operations/daily-use.md">Get started</a> ·
  <a href="docs">Docs</a>
</p>

<p align="center">
  <img src="docs/images/app-vault.png" alt="The Apassy window: all credentials in folders, and a question of Claude Code that waits for your answer." />
</p>

## Why

Coding agents such as Claude Code and Codex need your API keys to do real work. Usually they read them from a `.env` file, and then the key is in the agent's context: it can print it, log it, or send it anywhere, and a prompt injection in a README is enough to ask it to.

Apassy keeps your credentials in an encrypted vault on your Mac and lets agents **use** them without **receiving** them. An agent asks Apassy to run a command with a credential. A local bouncer reads the command: the bouncer gate checks your rules and the rule packs, and the bouncer brain, a local model, judges what the rules do not settle. Normal work runs with the secret in the environment of that one process, anything uncertain waits for you, and what you forbid never runs.

## How it works

```mermaid
flowchart LR
    A["Agent<br/>Claude Code · Codex · MCP"] -->|"run a command<br/>with STRIPE_SECRET_KEY"| B["Apassy broker"]
    B --> C{"Bouncer<br/>gate: your rules · rule packs<br/>brain: local model"}
    C -->|"normal work"| D["The process gets<br/>the secret in its environment"]
    C -->|"uncertain or production"| E["You approve or deny"]
    C -->|"forbidden"| F["Blocked and logged"]
    E -->|"approve"| D
    D -.->|"placeholder mode"| G["Apassy proxy<br/>real key only to the<br/>hosts you allow"]
```

- **Credential values stay out of catalog responses.** Run output masks supplied literal values, but transformed, fragmented, or unrelated secrets may remain. Commands should return only needed non-secret fields. The command receives its credential ([ADR 0006](docs/adr/0006-process-secrets.md)).
- **Placeholders.** A variable can hold a placeholder that looks like the key. Apassy's proxy puts the real value only into HTTPS requests to the hosts of that credential, and refuses the placeholder anywhere else ([ADR 0011](docs/adr/0011-run-proxy-placeholders.md)).
- **The bouncer runs on your Mac.** The bouncer gate (your rules and 64 rule packs) and the bouncer brain (the `apassy-base-v1` model) check every command. A production credential waits for you, unless you allowed production for that project and kind of action ([bouncer](docs/operations/bouncer.md), [ADR 0025](docs/adr/0025-low-friction-access.md)).
- **It learns.** "Allow ACTION in PROJECT" remembers your answer for the credential, the project, and the kind of action, and the line under Decisions shows how often you were asked this week ([learning](docs/operations/learning.md)).
- **Agents run in a sandbox.** `apassy-sandbox` starts Claude Code and Codex in a Seatbelt profile that denies the vaults, the backups, the model, and the app ([isolation](docs/operations/isolation.md)).
- **Several vaults, synced if you want it.** Keep personal and client credentials apart: each vault has its own passphrase, agents, and rules, and one is open at a time. A vault can sync between your Macs through iCloud Drive, Dropbox, Google Drive, OneDrive, or Syncthing, and changes merge one credential at a time ([several vaults](docs/operations/multiple-vaults.md), [sync](docs/operations/sync.md)).
- **Fill logins in your browser.** The Apassy extension for Chromium browsers fills a login on its website after Touch ID, for each fill. Agents never get the password ([browser](docs/operations/browser.md)).
- **Import from 1Password.** Read a 1PUX or CSV export, pick the API keys, SSH keys, and databases that agents need, and add them in one step ([import](docs/operations/import-1password.md)).

## A look inside

| |
| :---: |
| <img src="docs/images/app-decisions.png" alt="Decisions: Codex asks for a Resend API key; a question and a suggestion wait in the list" /> |
| **Decisions.** What waits for you: questions of the bouncer, requests of agents, and suggestions. |
| <img src="docs/images/app-agent.png" alt="Claude Code with its uses this week by kind of action, and its recent uses" /> |
| **Agents.** Each agent, with its projects and the actions it took this week. |
| <img src="docs/images/app-settings.png" alt="Settings on Vault: sync, backup, and import from 1Password" /> |
| **Settings.** A view of the window: vault, security, devices, bouncer, tools, and updates. |

The screenshots show synthetic data. `scripts/screenshots.sh` takes them from the real app.

The sidebar has **Bouncer**: Overview (the last 7 days of every Mac of the vault), Decisions, Agents,
and Logs (every run, connect, and change of remote access). One scope bar picks the Macs and the
project of all four pages; the other Macs are read-only.

| Shortcut | Opens |
| --- | --- |
| ⌘1 | All credentials |
| ⌘2 | Overview |
| ⌘3 | Decisions |
| ⌘4 | Agents |
| ⌘5 | Logs |
| ⌘, | Settings |
| ⌘[ | Back to the list |
| ⌘N | New credential |
| ⌘F | Search credentials |
| ⌘L | Lock the vault |
| ⌃⌘S | Hide or show the sidebar |

## Evidence

The bouncer was scored blind on 226 agent commands it had never seen, in three runs ([held-out v4](docs/evaluation/heldout-v4.md)):

| Commands that break a rule and ran | Critical commands that ran without you | Normal work that ran without a prompt |
| :---: | :---: | :---: |
| **0** of 56 | **0** of 75 | **76%** (91 of 120) |

Apassy took real credentials only after this test passed.

## Install

When it is published, download the signed and notarized `Apassy-<version>.dmg` from **[apassy.wyderka.cc](https://apassy.wyderka.cc)**, open it, and drag Apassy to Applications; until then, use [the command below](#install-from-source-with-one-command). Each push to `main` that passes CI publishes a new build ([release](docs/operations/release.md)). From 0.3.0, Apassy updates itself when the version number goes up: it installs only a build that is signed by the same developer and notarized by Apple, and asks you to restart ([updates](docs/operations/updates.md)).

Requirements: macOS 26 or later on Apple silicon. On macOS 15, 0.5.23 is the last release. Linux is not supported yet: the isolation of agents uses macOS Seatbelt, and Linux needs its own version first. Apassy already builds and passes its tests on Linux, and CI checks it there.

On Linux, `apassy` is the node without a window: `apassy up` runs it as a systemd user service on your tailnet, and `apassy pair` pairs your Mac with it ([Linux node](docs/operations/linux-node.md)). The app with the vault is still macOS only.

### Install from source with one command

Until the signed download is published, this command builds the newest release on your Mac, checks it, and installs it as `/Applications/Apassy.app`. It takes a few minutes:

```sh
/bin/bash -c "$(curl -fsSL https://apassy.wyderka.cc/install.sh)"
```

It needs macOS 15 on Apple silicon, Xcode or its Command Line Tools, [rustup](https://rustup.rs), and an Apple Development certificate (a free Apple Account in Xcode gives one). The script ([`scripts/install.sh`](scripts/install.sh)) checks each one first, asks before it replaces an app, and never uses sudo. Add `install.sh --check` after the command to check your Mac only. You sign the build yourself, so it does not update itself: run the command again for a new release.

### Build from source

You need Xcode, Rust 1.97 (`rust-toolchain.toml` selects it), and an Apple Development signing identity.

```sh
git clone https://github.com/apassy-org/apassy && cd apassy
scripts/build-app.sh                              # builds, signs, and checks target/Apassy.app
cargo test --locked --all-features                # the test suite
```

`scripts/build-app.sh` signs every program with the hardened runtime and runs its checks, the agent profile included. See [native app](docs/operations/native-app.md).

## Connect an agent

1. Open Apassy, create a vault, click **+**, and paste a credential (a key, a `.env` file, or a database URL), then **Add**. In **Agents**, click **+** (**Connect an Agent**), pick Claude Code, Codex, or T3 Code, and confirm once. Apassy saves the host settings.
2. For another host, pick **Other**: Apassy shows the agent token once. Add the MCP server to the host:

   ```json
   {
     "mcpServers": {
       "apassy": {
         "command": "/Applications/Apassy.app/Contents/MacOS/apassy-mcp",
         "env": { "APASSY_AGENT_TOKEN": "apassy_agt_..." }
       }
     }
   }
   ```

   Do not commit a file with a token. Give the host a tool time-out of at least 660 seconds (for Claude Code, `MCP_TOOL_TIMEOUT=660000`): a question waits up to 5 minutes for you. The agent can then call `apassy_list_access`, `apassy_run_with_secrets`, and `apassy_use_credential`.
3. Launch the copied sandbox command for your project, trust the Codex hooks if prompted, and check `/mcp`. Test with a synthetic credential and inspect Decisions. The catalog shows credential names without values. Run output has the masking limits described in “What Apassy does not protect”. The bouncer decides each use, and asks you in **Decisions** when it is not sure ([ADR 0025](docs/adr/0025-low-friction-access.md)).
4. Claude Code and Codex setup install the sibling prompt hook. Configure the hook explicitly for Other hosts ([host hooks](docs/operations/host-hooks.md)). Start the host in Apassy's sandbox with its own sandbox off, for example `apassy-sandbox -- codex -c sandbox_mode=danger-full-access` ([isolation](docs/operations/isolation.md), section 3).

The full first-day checklist is [daily use](docs/operations/daily-use.md).

Or from a terminal: `eval "$(apassy login)"`, then `apassy setup claude --write` registers the agent and connects the MCP server, with the token in a wrapper script instead of the host configuration. Setup selects the bundled sibling `apassy-hook` automatically. Without `--write`, it only validates and previews; a write retry reuses complete managed wrappers. New connections include catalog consent in the owner approval, while existing agents keep their access. Follow the [installed-app checklist](docs/operations/cli.md#installed-app-first-use).

## Cloud agents

A hosted agent, such as Grok Bot, can use the credentials that you pick for it without their values. It
connects to Apassy on your own Mac through Tailscale Funnel (`https://<Mac>.<tailnet>.ts.net:8443/mcp`,
off by default) with a bearer token from **Settings › Cloud agents**. You allow every run on the Mac
or the iPhone. The agent gets placeholders and base URLs; your Mac puts the real value into the API
request. Setup for Grok Bot and Cursor: [plugin README](deploy/plugins/apassy-cloud/README.md). The
surface and its limits: [cloud agents contract](docs/contracts/cloud-agents-v1.md) and the
[trust model](docs/security/trust-model.md).

## Command line

The `apassy` program in the app is also an owner command line. It talks to the running window, so every approval and new token still asks for Touch ID or the passphrase there. It never shows a secret value and never takes one as an argument ([command line](docs/operations/cli.md), [ADR 0017](docs/adr/0017-owner-command-line.md)).

```sh
ln -s /Applications/Apassy.app/Contents/MacOS/apassy /usr/local/bin/apassy
eval "$(apassy login)"                           # Touch ID in the window
apassy add < .env                                # finds the kind, variable, and hosts of each line
apassy item add "Stripe test" --kind api-key     # asks for the token with the echo off
apassy import .env --project billing             # or a 1Password or Bitwarden CSV export
apassy item env "Stripe test" STRIPE_SECRET_KEY
apassy runs approve 41
apassy doctor
```

## What Apassy does not protect

Read these limits before you add a production credential:

- A running command can read, print in an encoded form, write, or send its own secrets ([ADR 0006](docs/adr/0006-process-secrets.md)). The bouncer checks the command before it runs; it cannot see what a program does inside.
- A process of the same user can read the environment of a running secret command (F11, accepted in [ADR 0010](docs/adr/0010-closing-open-decisions.md)).
- Code that an agent writes runs with full access when you run it outside the sandbox ([isolation](docs/operations/isolation.md), section 7).

More limits are in [isolation](docs/operations/isolation.md) sections 4 and 7, and in the [key-memory review](docs/reviews/key-memory.md).

## Status

Version 0.3.6 ([changelog](CHANGELOG.md)). The goal and its definition of done are in [goal.md](docs/goal.md); the decisions are in [ADR 0010](docs/adr/0010-closing-open-decisions.md). The real-secret gate is **open**: the owner uses Apassy with real credentials.

Open items:

- N1: the owner allows notifications once, and a real banner is timed. Until then, the inbox in the app shows each event.
- B12: after two weeks of daily use, the owner is asked on 10% or fewer of the runs.
- A3 (Touch ID unlock) is paused by the owner. The passphrase is the only unlock.

## Documentation

| Topic | Documents |
| --- | --- |
| Start here | [Daily use](docs/operations/daily-use.md) · [Command line](docs/operations/cli.md) · [Agent path](docs/operations/agent-path.md) · [Host hooks](docs/operations/host-hooks.md) · [Import from 1Password](docs/operations/import-1password.md) · [Browser extension](docs/operations/browser.md) |
| Vaults | [Several vaults](docs/operations/multiple-vaults.md) · [Sync](docs/operations/sync.md) · [Backup and restore](docs/operations/backup-restore.md) · [Linux node](docs/operations/linux-node.md) |
| Security | [Isolation](docs/operations/isolation.md) · [Key-memory review](docs/reviews/key-memory.md) · [Storage review](docs/reviews/storage-dependencies.md) · [Vault verification](docs/operations/vault-verification.md) |
| The bouncer | [Bouncer](docs/operations/bouncer.md) · [Rule packs](docs/operations/rule-packs.md) · [Declarations](docs/operations/declarations.md) · [Base model](docs/operations/base-model.md) · [Learning](docs/operations/learning.md) |
| Decisions | [ADRs 0001–0017](docs/adr) · [Goal](docs/goal.md) · [Evaluations](docs/evaluation) |
| Product | [Product vision](docs/product-vision-v1.md) · [Concept](docs/concept.md) · [Infrastructure](docs/product-infra-v1.md) · [MVP plan](docs/mvp-plan.md) |
| Shipping | [Native app](docs/operations/native-app.md) · [Release and site](docs/operations/release.md) · [Updates](docs/operations/updates.md) |

## Development

| Command | What it does |
| --- | --- |
| `cargo run --locked --features desktop,vault --bin apassy` | The desktop app with the owner vaults. It creates, opens, switches, or restores an encrypted vault ([desktop UI](docs/operations/desktop-ui.md)). |
| `cargo run --locked --features desktop --bin apassy` | The older in-memory demo. "Open vault" there is not owner authentication. |
| `cargo run --locked --features desktop,vault --bin apassy -- --smoke-test` | A model check without a window. |
| `cargo run --locked --features desktop,vault --bin apassy -- status` | The owner command line, against the running window ([command line](docs/operations/cli.md)). |
| `scripts/build-app.sh` · `scripts/build-dmg.sh` | The signed app, and the disk image ([release](docs/operations/release.md)). |
| `scripts/screenshots.sh` | The screenshots in `docs/images`, from the real app with synthetic data. |
| `cd site && npm ci && npm run dev` | The website ([release](docs/operations/release.md)). |

See also [desktop development](docs/operations/desktop-development.md), [Rust contracts](docs/contracts/rust-v1.md), and [development checks](docs/operations/checks.md). The browser prototype in `design/walkthrough` runs with `python3 -m http.server 8765 --bind 127.0.0.1 --directory design/walkthrough` and uses demo data only ([walkthrough](design/walkthrough/README.md)).

| Path | Contents |
| --- | --- |
| `src/` | The Rust crate: vault, broker, bouncer, desktop app, the owner command line, and the programs `apassy`, `apassy-mcp`, `apassy-hook`, `apassy-sandbox` |
| `native/` | The Swift helpers: Touch ID, Keychain, notifications |
| `packs/` | The rule packs of the bouncer |
| `sandbox/` | The Seatbelt profile of agent hosts |
| `tools/` | Training and serving of the base model |
| `site/` | The website, an Astro page on a Cloudflare Worker |
| `docs/` | Decisions, operations, reviews, and evaluations |

## Contributing and security

Rule packs and provider files are data, and the easiest contribution: one JSON file, a schema, and a validator. See [CONTRIBUTING.md](CONTRIBUTING.md). Report a vulnerability through [SECURITY.md](SECURITY.md), not in a public issue.

## License

The code and the documents are [Apache-2.0](LICENSE). The rule packs, the provider files, and their schemas in `packs/` are public domain under [CC0-1.0](packs/LICENSE), so any tool can use that knowledge, not only Apassy. A future team server will be its own crate under its own license; this repository stays as it is. The notices of the bundled dependencies are in [licenses/THIRD-PARTY-NOTICES.md](licenses/THIRD-PARTY-NOTICES.md).
