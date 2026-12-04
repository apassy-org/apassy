//! `apassy setup claude|codex`: register an agent and write its host configuration.
//!
//! The token goes into two wrapper scripts with mode 0700 in `~/.config/apassy`: one
//! for `apassy-mcp` and one for `apassy-hook`. The host configuration names the
//! wrappers, so no host file holds the token, and a rotation changes only the wrappers.
//! The wrapper names keep `apassy-hook` and `apassy-mcp`, so the `hook_channel` check
//! of the bouncer still sees them (`docs/operations/host-hooks.md`, section 7).

use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
#[cfg(all(test, feature = "vault"))]
use std::path::PathBuf;

use super::args::{Args, usage};
use super::terminal;
use super::{Cli, Failure, Outcome};
pub use crate::agent_hosts::sibling;
#[cfg(feature = "vault")]
use crate::agent_hosts::write::stage_connection;
#[cfg(all(test, feature = "vault"))]
use crate::agent_hosts::write::{apply_files_checked, codex_append_is_valid, write_wrapper};
use crate::agent_hosts::write::{
    claude_server_present, claude_timeout, codex_section, codex_section_present, hook_entry,
    managed_token, merge_hook, merge_hook_checked, migrate_codex_timeout, quote,
    read_optional_config, writable_destination,
};
use crate::agent_hosts::{SetupError, SetupHost as Host, SetupPaths};
use crate::owner::wire::{Command, Data, SecretText};

impl From<SetupError> for Failure {
    fn from(error: SetupError) -> Self {
        match error.code {
            Some(code) => Self::App {
                code: code.to_owned(),
                message: error.message,
            },
            None => Self::Other(error.message),
        }
    }
}

pub const HELP: &str = concat!("\
apassy setup claude|codex [--name NAME] [--token-stdin] [--hook PATH] [--write] [--repair] [--agent-id ID]

Prepare an agent host for Apassy:
  Without --write, validate and preview only; no agent or files are changed.
  With --write:
  1. Connect an agent named NAME (default: Claude Code or Codex) and take its token.
     --token-stdin uses a token that you already have, from stdin.
  2. Write two scripts with mode 0700 that hold the token:
       ~/.config/apassy/apassy-mcp-HOST.sh    starts apassy-mcp
       ~/.config/apassy/apassy-hook-HOST.sh   starts apassy-hook (the prompt hook)
  3. Print the host configuration. With --write, also add it:
       claude   the MCP server through `claude mcp add --scope user`, and the hook in
                ~/.claude/settings.json (a copy of the old file stays next to it)
       codex    [mcp_servers.apassy] in ~/.codex/config.toml, and the hook in
                ~/.codex/hooks.json. Then trust the hook in Codex with /hooks.

", crate::app_includes!(), "
Use --hook PATH only to select a different prompt hook.
Agents, tokens, exceptions, and your answers stay on this ", crate::computer!(), ". A synced vault does not
copy them.
--repair --write restores missing managed files using the saved token; it never registers
an agent or changes catalog access. --agent-id ID records an explicit agent identity.
For an orphan with no wrappers, use --token-stdin --agent-id ID after an owner reconnect.
File apply failures restore prior bytes and modes. Process crashes during commit still
require a repair; this is not a crash-recovery journal.
This command writes configuration. It does not check the host connection or a first request.

Then there is nothing to give: the agent lists your credentials without values and uses
them, and the bouncer decides each use. When it asks you, the question is in Decisions.
", crate::setup_start_help!(), "Host approval prompts stay active.
");

/// Fixed status codes let the desktop explain errors without reading child output.
/// The private status file is created by the desktop, never by this command.
pub fn run(cli: &Cli, mut args: Args) -> Outcome {
    let status_path = args.value(&["--desktop-status"])?;
    let mut status = status_path
        .map(|path| open_desktop_status(Path::new(&path)))
        .transpose()?;
    let mut stages = Vec::new();
    let result = run_host(cli, args, &mut stages);
    if let Err(failure) = &result {
        let message = match failure {
            Failure::App { message, .. }
            | Failure::Other(message)
            | Failure::NotRunning(message) => message.as_str(),
            Failure::Usage(usage) => usage.0.as_str(),
            Failure::Printed | Failure::PrintedExit(_) => "Setup failed.",
        };
        eprintln!("apassy setup: {}", super::print::clean(message));
    }
    let setup_json = cli.json && stages.first() != Some(&"browser_delegated");
    if setup_json {
        println!("{}", setup_report(&result, &stages));
    }
    if let Some(status) = status.as_mut() {
        status.write_all(status_code(&result).as_bytes())?;
    }
    // Keep the existing public CLI error format and exit behavior.
    let code = status_code(&result);
    result.map_err(|failure| {
        if setup_json {
            let exit = match failure {
                Failure::Usage(_) => super::EXIT_USAGE,
                Failure::NotRunning(_) => super::EXIT_NOT_RUNNING,
                _ => super::EXIT_FAILED,
            };
            Failure::PrintedExit(exit)
        } else {
            match failure {
                Failure::App { message, .. } if code != "failed" => Failure::Other(message),
                failure => failure,
            }
        }
    })
}

/// Accept only an existing empty private file. Do not create or truncate a path
/// supplied as an argument, and reject symlinks before any write.
fn open_desktop_status(path: &Path) -> std::io::Result<fs::File> {
    use std::os::unix::fs::MetadataExt;
    let before = fs::symlink_metadata(path)?;
    if !before.is_file() || before.len() != 0 || before.permissions().mode() & 0o777 != 0o600 {
        return Err(std::io::Error::other(
            "The desktop status file is not an empty private file.",
        ));
    }
    let file = fs::OpenOptions::new().write(true).open(path)?;
    let after = file.metadata()?;
    if before.dev() != after.dev() || before.ino() != after.ino() || after.len() != 0 {
        return Err(std::io::Error::other("The desktop status file changed."));
    }
    Ok(file)
}

fn status_code(result: &Outcome) -> &'static str {
    match result {
        Ok(()) => "ok",
        Err(Failure::App { code, .. }) => match code.as_str() {
            "missing_mcp" => "missing_mcp",
            "missing_hook" => "missing_hook",
            "home_missing" => "home_missing",
            "config_read" => "config_read",
            "config_invalid" => "config_invalid",
            "config_conflict" => "config_conflict",
            "config_write" => "config_write",
            "wrapper_write" => "wrapper_write",
            "hooks_read" => "hooks_read",
            "hooks_invalid" => "hooks_invalid",
            "hooks_disabled" => "hooks_disabled",
            "hooks_write" => "hooks_write",
            "host_start" => "host_start",
            "host_failed" => "host_failed",
            "host_verify" => "host_verify",
            "token_read" => "token_read",
            "token_invalid" => "token_invalid",
            _ => "failed",
        },
        Err(Failure::Usage(usage))
            if usage.0 == "The token on stdin does not start with apassy_agt_." =>
        {
            "token_invalid"
        }
        Err(_) => "failed",
    }
}

/// Add an allowlisted stage to an existing failure while keeping CLI messages.
fn at_stage(failure: Failure, code: &str) -> Failure {
    match failure {
        Failure::Other(message) => Failure::App {
            code: code.to_owned(),
            message,
        },
        failure => failure,
    }
}

fn run_host(cli: &Cli, mut args: Args, stages: &mut Vec<&'static str>) -> Outcome {
    let host = match args.required("host: claude, codex, or browser")?.as_str() {
        "claude" | "claude-code" => Host::Claude,
        "codex" => Host::Codex,
        // ADR 0021: the browser extension. It registers no agent.
        "browser" => {
            stages.push("browser_delegated");
            return super::browser::run(args);
        }
        other => {
            return Err(Failure::Usage(usage(format!(
                "Unknown host \"{other}\". Use claude, codex, or browser."
            ))));
        }
    };
    let name = args
        .value(&["--name"])?
        .unwrap_or_else(|| host.default_name().to_owned());
    let token_stdin = args.flag(&["--token-stdin"]);
    let repair = args.flag(&["--repair"]);
    let agent_id = args.value(&["--agent-id"])?;
    let write = args.flag(&["--write"]);
    let hook_path = args.value(&["--hook"])?;
    args.finish()?;

    let mcp = sibling("apassy-mcp")
        .ok_or_else(|| {
            Failure::Other(
                concat!(
                    "apassy-mcp is not next to this program. Use ",
                    crate::app_cli!(),
                    "."
                )
                .to_owned(),
            )
        })
        .map_err(|failure| at_stage(failure, "missing_mcp"))?;
    // The release app and source build keep the hook next to apassy.
    let hook = match hook_path {
        Some(path) => {
            let path = fs::canonicalize(&path)
                .map_err(|err| Failure::Other(format!("Cannot find {path}: {err}")))?;
            if !path.is_file() {
                return Err(Failure::Usage(usage(
                    "--hook needs the path of apassy-hook.",
                )));
            }
            Some(path)
        }
        None => sibling("apassy-hook"),
    };
    if write && hook.is_none() {
        return Err(at_stage(
            Failure::Other(
                concat!(
                    "The prompt hook is missing. Reinstall the complete ",
                    crate::app_package!(),
                    " package, then try setup again."
                )
                .to_owned(),
            ),
            "missing_hook",
        ));
    }
    let paths = SetupPaths::from_env()?;
    let dir = &paths.wrapper_dir;
    let mcp_wrapper = dir.join(format!("apassy-mcp-{}.sh", host.id()));
    if write && host == Host::Codex {
        // Detect an incompatible server before replacing a saved token.
        let config = paths.codex_home.join("config.toml");
        codex_section_present(
            &read_optional_config(&config)?,
            &codex_section(&mcp_wrapper),
        )?;
    } else if write && host == Host::Claude {
        let (config, _) = paths.config_files(Host::Claude);
        claude_server_present(&config, &mcp_wrapper)?;
    }

    let hook_wrapper_path = dir.join(format!("apassy-hook-{}.sh", host.id()));
    for program in std::iter::once(&mcp).chain(hook.iter()) {
        if fs::metadata(program)?.permissions().mode() & 0o111 == 0 {
            return Err(Failure::Other(
                "A required helper is not executable.".into(),
            ));
        }
    }
    let (config, hooks) = match host {
        Host::Claude => paths.config_files(Host::Claude),
        Host::Codex => (
            paths.codex_home.join("config.toml"),
            paths.codex_home.join("hooks.json"),
        ),
    };
    if host == Host::Codex {
        codex_section_present(
            &read_optional_config(&config)?,
            &codex_section(&mcp_wrapper),
        )?;
    } else if !claude_server_present(&config, &mcp_wrapper)? && !executable_on_path("claude") {
        return Err(at_stage(Failure::Other("Cannot find an executable Claude Code command in PATH. Install Claude Code before connecting an agent.".into()), "host_start"));
    }
    merge_hook_checked(&hooks, &hook_wrapper_path, false)?;
    if host == Host::Claude {
        claude_timeout(&hooks, false)?;
    }
    for path in [&mcp_wrapper, &hook_wrapper_path, &config, &hooks] {
        writable_destination(path)?;
    }
    let mut existing = managed_token(&mcp_wrapper, &mcp)?;
    if let Some(hook) = &hook {
        let other = managed_token(&hook_wrapper_path, hook)?;
        if existing.is_some()
            && other.is_some()
            && existing.as_ref().map(SecretText::expose) != other.as_ref().map(SecretText::expose)
        {
            return Err(Failure::Other(
                "Managed wrappers refer to different agents. Review the connection before repair."
                    .into(),
            ));
        }
        if repair && existing.is_none() {
            existing = other;
        } else if !repair
            && !token_stdin
            && existing.as_ref().map(SecretText::expose) != other.as_ref().map(SecretText::expose)
        {
            return Err(Failure::Other("Managed wrappers are incomplete. Repair with the existing token using --token-stdin; do not register another agent.".into()));
        }
    }
    stages.push("preflight");
    if !write {
        stages.push("preview");
        eprintln!("Preflight passed. Run with --write to connect and save settings.");
        return match host {
            Host::Claude => claude(
                &paths,
                &mcp_wrapper,
                hook.as_ref().map(|_| hook_wrapper_path.as_path()),
                false,
                stages,
            ),
            Host::Codex => codex(
                &paths,
                &mcp_wrapper,
                hook.as_ref().map(|_| hook_wrapper_path.as_path()),
                false,
                stages,
            ),
        };
    }
    let identity_path = dir.join(format!("connection-{}.json", host.id()));
    let saved_identity: Option<serde_json::Value> = if identity_path.exists() {
        Some(
            serde_json::from_str(&read_optional_config(&identity_path)?).map_err(|_| {
                Failure::Other("Invalid connection identity. Review before reconnecting.".into())
            })?,
        )
    } else {
        None
    };
    if let (Some(explicit), Some(saved)) = (
        &agent_id,
        saved_identity.as_ref().and_then(|v| v["agent_id"].as_str()),
    ) && explicit != saved
    {
        return Err(Failure::Other(
            "Agent identity differs from the saved connection. No files changed.".into(),
        ));
    }
    let mut identity = agent_id.or_else(|| {
        saved_identity
            .as_ref()
            .and_then(|v| v["agent_id"].as_str().map(str::to_owned))
    });
    if let Some(id) = &identity
        && !token_stdin
    {
        let response = cli.call(Command::AgentShow { agent: id.clone() })?;
        if !matches!(response.data, Data::Agent(ref view) if !view.agent.revoked && !view.agent.token_expired)
        {
            return Err(Failure::Other("Connection points to a missing, revoked, or expired agent. Reconnect explicitly in Agents; catalog access is preserved.".into()));
        }
    }
    if repair && existing.is_none() && !token_stdin {
        return Err(Failure::Other("Orphaned connection: supply the existing agent token with --token-stdin and --agent-id ID, or reconnect in Agents. Repair never creates an agent.".into()));
    }
    let mut created = None;
    let token = if token_stdin {
        let token =
            terminal::read_stdin_secret().map_err(|error| at_stage(error.into(), "token_read"))?;
        if !token
            .expose()
            .starts_with(crate::owner::wire::AGENT_TOKEN_PREFIX)
        {
            return Err(Failure::Usage(usage(
                "The token on stdin does not start with apassy_agt_.",
            )));
        }
        token
    } else if let Some(token) = existing {
        stages.push("connection_reused");
        token
    } else {
        stages.push("connection_requested");
        let response = cli.call(Command::AgentConnect { name: name.clone() })?;
        match response.data {
            Data::Token { token, agent } => {
                identity = Some(agent.id.to_string());
                created = Some(agent.id);
                eprintln!("Connected {} (ID {}).", agent.name, agent.id);
                stages.push("agent_connected");
                token
            }
            _ => return Err(Failure::Other("Apassy sent no token.".to_owned())),
        }
    };

    #[cfg(feature = "vault")]
    let result: Outcome = stage_connection(
        &paths,
        host,
        &mcp,
        hook.as_deref()
            .ok_or_else(|| Failure::Other("Missing hook.".into()))?,
        &token,
        identity.as_deref(),
    )
    .map_err(Into::into);
    #[cfg(not(feature = "vault"))]
    let result: Outcome = Err(Failure::Other(
        "Connection setup requires a vault-enabled build.".into(),
    ));
    drop(token);
    if let Err(failure) = result {
        stages.push("files_rolled_back");
        if let Some(id) = created {
            if cli
                .call(Command::AgentRevoke {
                    agent: id.to_string(),
                })
                .is_ok()
            {
                stages.push("agent_revoked");
            } else {
                stages.push("orphan_requires_revocation");
            }
        }
        return Err(failure);
    }
    stages.push("host_config_written");
    eprintln!(
        "{}. The host connection and first request are not checked.",
        if write {
            "Host settings were written"
        } else {
            "Host configuration is shown above"
        }
    );
    eprintln!(concat!(
        "Keep ",
        crate::app_package!(),
        " open and the vault unlocked. Restart the host. Check Apassy with /mcp."
    ));
    if host == Host::Codex {
        eprintln!("Use /hooks to trust the Apassy hook before the first request.");
    }
    eprintln!(
        "Next: nothing to give. The connected agent lists the credentials available to it without values and uses them; the bouncer decides each use."
    );
    eprintln!("When the bouncer asks you, answer in Decisions in the Apassy window.");
    // Linux has no Apassy sandbox launcher (Seatbelt is macOS only).
    if cfg!(target_os = "linux") {
        eprintln!(
            "From the project folder, start the host. On Linux it runs as your user: the Apassy sandbox is macOS only."
        );
        match host {
            Host::Claude => eprintln!("MCP_TOOL_TIMEOUT=660000 claude"),
            Host::Codex => eprintln!("codex"),
        }
        eprintln!("Host approval prompts stay active.");
    } else {
        eprintln!("From the project folder, start the host in the Apassy sandbox:");
        match host {
            Host::Claude => eprintln!(
                "MCP_TOOL_TIMEOUT=660000 apassy-sandbox -- claude --settings '{{\"sandbox\":{{\"enabled\":false}}}}'"
            ),
            Host::Codex => eprintln!("apassy-sandbox -- codex -c sandbox_mode=danger-full-access"),
        }
        eprintln!(
            "The Apassy sandbox replaces the host's inner sandbox. Host approval prompts stay active."
        );
    }
    eprintln!(
        "Use a test credential for the first request. Check its result and its entry in Decisions."
    );
    Ok(())
}

fn setup_report(result: &Outcome, stages: &[&str]) -> serde_json::Value {
    let code = match result {
        Err(Failure::App { code, .. }) => code.as_str(),
        Err(Failure::Usage(_)) => "usage",
        Err(Failure::NotRunning(_)) => "not_running",
        _ => status_code(result),
    };
    serde_json::json!({
        "ok": result.is_ok(), "code": code,
        "message": if result.is_ok() { "Setup completed; connection and first use remain unverified." } else { "Setup failed. Check stderr and completed stages before retrying." },
        "stage": stages.last().copied().unwrap_or("preflight"),
        "partial_state": { "stages": stages,
            "partial": result.is_err() && stages.iter().any(|stage| stage.ends_with("_written") || *stage == "agent_connected"),
            "changes_unknown": matches!(result, Err(Failure::Other(_))) && stages.contains(&"connection_requested") && !stages.contains(&"agent_connected") },
        "data": { "type": "setup", "connection_verified": false }
    })
}

fn executable_on_path(name: &str) -> bool {
    std::env::var_os("PATH").is_some_and(|paths| {
        std::env::split_paths(&paths).any(|dir| {
            fs::metadata(dir.join(name))
                .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
        })
    })
}

fn claude(
    paths: &SetupPaths,
    mcp_wrapper: &Path,
    hook_wrapper: Option<&Path>,
    write: bool,
    stages: &mut Vec<&'static str>,
) -> Outcome {
    let (config, settings) = paths.config_files(Host::Claude);
    let mcp_json = serde_json::json!({ "mcpServers": { "apassy": { "command": mcp_wrapper.display().to_string() } } });
    if !write {
        eprintln!(
            "\nAdd the MCP server (user scope):\n  claude mcp add --scope user apassy -- {}",
            quote(&mcp_wrapper.display().to_string())
        );
        eprintln!(
            "or put this in .mcp.json:\n{}",
            serde_json::to_string_pretty(&mcp_json).unwrap_or_default()
        );
        if let Some(hook_wrapper) = hook_wrapper {
            eprintln!(
                "\nAdd the prompt hook to {}:\n{}",
                settings.display(),
                serde_json::to_string_pretty(&serde_json::json!({
                    "hooks": { "UserPromptSubmit": [hook_entry(hook_wrapper)] }
                }))
                .unwrap_or_default()
            );
        }
        eprintln!("\nOr run this command again with --write.");
    } else {
        if claude_server_present(&config, mcp_wrapper)? {
            eprintln!("Claude Code has the Apassy settings already (user scope).");
        } else {
            if config.exists() {
                fs::copy(&config, config.with_extension("json.before-apassy"))?;
            }
            let added = std::process::Command::new("claude")
                .args(["mcp", "add", "--scope", "user", "apassy", "--"])
                .arg(mcp_wrapper)
                .output();
            match added {
                Ok(output) if output.status.success() => {
                    eprintln!("Added the MCP server apassy to Claude Code (user scope).")
                }
                Ok(output) => {
                    let status = output.status;
                    return Err(at_stage(
                        Failure::Other(format!(
                            "Claude Code setup failed ({status}). Check `claude mcp list`. If an old apassy server exists, remove it with `claude mcp remove apassy --scope user`, then run setup again."
                        )),
                        "host_failed",
                    ));
                }
                Err(error) => {
                    return Err(at_stage(
                        Failure::Other(format!(
                            "Cannot start Claude Code: {error}. Make sure `claude --version` works in this terminal, then run setup again."
                        )),
                        "host_start",
                    ));
                }
            }
            if !claude_server_present(&config, mcp_wrapper)? {
                return Err(at_stage(Failure::Other(
                    "Claude Code did not save the expected Apassy server. Check Advanced setup."
                        .to_owned(),
                ), "host_verify"));
            }
        }
        stages.push("mcp_config_written");
        if let Some(hook_wrapper) = hook_wrapper {
            if merge_hook(&settings, hook_wrapper)? {
                eprintln!("Added the prompt hook to {}.", settings.display());
            } else {
                eprintln!("{} has the prompt hook already.", settings.display());
            }
        }
    }
    if write {
        stages.push("hook_config_written");
        claude_timeout(&settings, true)?;
        stages.push("timeout_written");
    }
    eprintln!(
        "Set MCP_TOOL_TIMEOUT to at least 660000 for Claude Code: a question can wait 5 minutes for you. In the Apassy sandbox, also set \"sandbox\": {{\"enabled\": false}} in the Claude Code settings."
    );
    Ok(())
}

fn codex(
    paths: &SetupPaths,
    mcp_wrapper: &Path,
    hook_wrapper: Option<&Path>,
    write: bool,
    stages: &mut Vec<&'static str>,
) -> Outcome {
    let codex_home = &paths.codex_home;
    let config = codex_home.join("config.toml");
    let hooks = codex_home.join("hooks.json");
    let section = codex_section(mcp_wrapper);
    if !write {
        eprintln!("\nAdd to {}:\n\n{section}", config.display());
        if let Some(hook_wrapper) = hook_wrapper {
            eprintln!(
                "Add the prompt hook to {}:\n{}",
                hooks.display(),
                serde_json::to_string_pretty(&serde_json::json!({
                    "hooks": { "UserPromptSubmit": [hook_entry(hook_wrapper)] }
                }))
                .unwrap_or_default()
            );
        }
        eprintln!("\nOr run this command again with --write.");
    } else {
        let current = read_optional_config(&config)?;
        if codex_section_present(&current, &section)? {
            let migrated = migrate_codex_timeout(&current);
            if migrated != current {
                fs::copy(&config, config.with_extension("toml.before-apassy"))?;
                fs::write(&config, migrated)?;
            }
            eprintln!("{} has the Apassy settings already.", config.display());
        } else {
            if config.exists() {
                let backup = config.with_extension("toml.before-apassy");
                fs::copy(&config, &backup)?;
                eprintln!(
                    "Saved a copy of {} as {}.",
                    config.display(),
                    backup.display()
                );
            } else {
                fs::create_dir_all(codex_home)?;
            }
            let mut file = fs::OpenOptions::new()
                .append(true)
                .create(true)
                .open(&config)?;
            let separator = if current.is_empty() || current.ends_with("\n\n") {
                ""
            } else if current.ends_with('\n') {
                "\n"
            } else {
                "\n\n"
            };
            write!(file, "{separator}{section}")?;
            eprintln!("Added [mcp_servers.apassy] to {}.", config.display());
        }
        stages.push("mcp_config_written");
        if let Some(hook_wrapper) = hook_wrapper {
            if merge_hook(&hooks, hook_wrapper)? {
                eprintln!("Added the prompt hook to {}.", hooks.display());
            } else {
                eprintln!("{} has the prompt hook already.", hooks.display());
            }
        }
    }
    if write {
        stages.push("hook_config_written");
    }
    if hook_wrapper.is_some() {
        eprintln!(
            "Start Codex, open /hooks, and trust the hook. Codex does not run it before that."
        );
    }
    Ok(())
}

#[cfg(all(test, feature = "vault"))]
mod tests {
    use super::*;

    #[test]
    fn preflight_leaves_invalid_hooks_unchanged_and_recovers() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("hooks.json");
        fs::write(&file, r#"{"disableAllHooks":true}"#).unwrap();
        assert!(merge_hook_checked(&file, Path::new("/tmp/hook"), false).is_err());
        assert_eq!(
            fs::read_to_string(&file).unwrap(),
            r#"{"disableAllHooks":true}"#
        );
        fs::write(&file, "{}").unwrap();
        assert!(merge_hook_checked(&file, Path::new("/tmp/hook"), false).unwrap());
        assert_eq!(fs::read_to_string(&file).unwrap(), "{}");
        assert!(merge_hook(&file, Path::new("/tmp/hook")).unwrap());
        assert!(!merge_hook(&file, Path::new("/tmp/hook")).unwrap());
    }

    #[test]
    fn managed_wrapper_repair_reuses_token_and_rejects_user_commands() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("wrapper.sh");
        let program = Path::new("/tmp/App space/mcp");
        assert!(managed_token(&file, program).unwrap().is_none());
        let token = SecretText::new("apassy_agt_synthetic'quote".into());
        write_wrapper(&file, program, &token, None, None).unwrap();
        assert_eq!(
            managed_token(&file, program).unwrap().unwrap().expose(),
            token.expose()
        );
        fs::write(&file, "#!/bin/sh\necho custom\n").unwrap();
        assert!(managed_token(&file, program).is_err());
        assert_eq!(
            fs::read_to_string(&file).unwrap(),
            "#!/bin/sh\necho custom\n"
        );
    }

    #[test]
    fn timeouts_migrate_legacy_values_and_preserve_custom_values() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("settings.json");
        for (old, expected) in [("330000", "660000"), ("900000", "900000")] {
            let text =
                serde_json::json!({"env":{"MCP_TOOL_TIMEOUT":old,"OTHER":"keep"}}).to_string();
            fs::write(&file, &text).unwrap();
            claude_timeout(&file, false).unwrap();
            assert_eq!(fs::read_to_string(&file).unwrap(), text);
            claude_timeout(&file, true).unwrap();
            let value: serde_json::Value =
                serde_json::from_str(&fs::read_to_string(&file).unwrap()).unwrap();
            assert_eq!(value["env"]["MCP_TOOL_TIMEOUT"], expected);
            assert_eq!(value["env"]["OTHER"], "keep");
            let migrated = fs::read(&file).unwrap();
            claude_timeout(&file, true).unwrap();
            assert_eq!(fs::read(&file).unwrap(), migrated);
        }
        let expected = codex_section(Path::new("/tmp/mcp"));
        for timeout in [330, 660, 900] {
            assert!(
                codex_section_present(&expected.replace("660", &timeout.to_string()), &expected)
                    .unwrap()
            );
        }
    }

    #[test]
    fn codex_migration_changes_only_the_legacy_managed_timeout() {
        let current = "# tool_timeout_sec = 330\n[mcp_servers.other]\ntool_timeout_sec = 330\n[mcp_servers.apassy]\ncommand = \"/tmp/mcp\"\ntool_timeout_sec = 330\n";
        let migrated = migrate_codex_timeout(current);
        assert!(
            migrated.starts_with(
                "# tool_timeout_sec = 330\n[mcp_servers.other]\ntool_timeout_sec = 330"
            )
        );
        assert!(migrated.ends_with("tool_timeout_sec = 660\n"));
        assert_eq!(migrate_codex_timeout(&migrated), migrated);
        assert_eq!(
            migrate_codex_timeout(&current.replace("= 330", "= 900")),
            current.replace("= 330", "= 900")
        );
    }

    #[test]
    fn setup_json_is_one_document_with_completed_stages_and_partial_state() {
        for (result, stages, partial) in [
            (Ok(()), vec!["preflight"], false),
            (
                Err(Failure::Other("synthetic failure".into())),
                vec![],
                false,
            ),
            (
                Err(Failure::Other("synthetic failure".into())),
                vec!["preflight", "mcp_wrapper_written"],
                true,
            ),
        ] {
            let text = setup_report(&result, &stages).to_string();
            let value: serde_json::Value = serde_json::from_str(&text).unwrap();
            assert_eq!(value["ok"], result.is_ok());
            assert_eq!(value["partial_state"]["partial"], partial);
            assert_eq!(value["partial_state"]["stages"], serde_json::json!(stages));
            assert_eq!(
                value["stage"],
                stages.last().copied().unwrap_or("preflight")
            );
        }
    }

    #[test]
    fn claude_setup_reuses_only_its_managed_user_server() {
        let dir = tempfile::TempDir::new().unwrap();
        let config = dir.path().join(".claude.json");
        let wrapper = dir.path().join("apassy-mcp-claude.sh");
        assert!(!claude_server_present(&config, &wrapper).unwrap());
        let expected = serde_json::json!({
            "type": "stdio", "command": wrapper.display().to_string(), "args": [], "env": {}
        });
        let root = serde_json::json!({
            "mcpServers": { "apassy": expected }, "projects": { "/example": { "trusted": true } }
        });
        fs::write(&config, root.to_string()).unwrap();
        assert!(claude_server_present(&config, &wrapper).unwrap());
        for field in ["command", "args", "env", "type", "enabled"] {
            let mut custom = root.clone();
            custom["mcpServers"]["apassy"][field] = serde_json::json!("custom");
            let text = custom.to_string();
            fs::write(&config, &text).unwrap();
            assert!(claude_server_present(&config, &wrapper).is_err(), "{field}");
            assert_eq!(fs::read_to_string(&config).unwrap(), text);
        }
        fs::write(&config, "not JSON").unwrap();
        assert!(claude_server_present(&config, &wrapper).is_err());
    }

    #[test]
    fn claude_paths_use_the_cli_configuration_directory() {
        let home = Path::new("/fixture/home");
        let mut paths = SetupPaths::in_home(home, "/fixture/bin");
        assert_eq!(
            paths.config_files(Host::Claude),
            (
                home.join(".claude.json"),
                home.join(".claude/settings.json")
            )
        );
        paths.claude_dir = Some("/fixture/custom".into());
        assert_eq!(
            paths.config_files(Host::Claude),
            (
                PathBuf::from("/fixture/custom/.claude.json"),
                PathBuf::from("/fixture/custom/settings.json")
            )
        );
    }

    #[test]
    fn the_hook_merge_requires_a_prompt_command_hook() {
        let dir = tempfile::TempDir::new().unwrap();
        let settings = dir.path().join("settings.json");
        let wrapper = Path::new("/fixture/apassy-hook-claude.sh");
        let root = serde_json::json!({
            "note": wrapper.display().to_string(),
            "hooks": {
                "Stop": [hook_entry(wrapper)],
                "UserPromptSubmit": [{"hooks": [{"type": "prompt", "command": wrapper.display().to_string()}]}]
            }
        });
        fs::write(&settings, root.to_string()).unwrap();
        assert!(merge_hook(&settings, wrapper).unwrap());
        assert!(!merge_hook(&settings, wrapper).unwrap());
        let value: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&settings).unwrap()).unwrap();
        assert_eq!(value["hooks"]["Stop"], root["hooks"]["Stop"]);
        assert_eq!(
            value["hooks"]["UserPromptSubmit"].as_array().unwrap().len(),
            2
        );

        let disabled = serde_json::json!({ "disableAllHooks": true, "hooks": { "UserPromptSubmit": [hook_entry(wrapper)] } }).to_string();
        fs::write(&settings, &disabled).unwrap();
        assert!(merge_hook(&settings, wrapper).is_err());
        assert_eq!(fs::read_to_string(&settings).unwrap(), disabled);
    }

    #[test]
    fn codex_setup_accepts_only_its_existing_configuration() {
        let expected = "[mcp_servers.apassy]\ncommand = \"/tmp/apassy-mcp-codex.sh\"\ntool_timeout_sec = 660\n";
        assert!(!codex_section_present("model = \"test\"\n", expected).unwrap());
        let current = format!(
            "model = \"test\"\n{expected}\n# user note\n[mcp_servers.other]\ncommand = \"other\"\n"
        );
        assert!(codex_section_present(&current, expected).unwrap());
        for different in [
            expected.replace("/tmp/", "/old/"),
            format!("{expected}enabled = false\n"),
            format!("{expected}[mcp_servers.apassy.env]\nOTHER = \"value\"\n"),
            format!("{expected}{expected}"),
            expected.replace("mcp_servers.apassy", "mcp_servers.\"apassy\""),
        ] {
            assert!(codex_section_present(&different, expected).is_err());
        }
    }

    #[test]
    fn codex_setup_allows_unrelated_apassy_references() {
        let expected = codex_section(Path::new("/fixture/apassy-mcp-codex.sh"));
        for unrelated in [
            "# apassy server is not installed\nmodel = \"test\"\n",
            "[projects.\"/Users/fixture/Dev/apassy\"]\ntrust_level = \"trusted\"\n",
            "[mcp_servers.other]\ncommand = \"/fixture/apassy-helper\"\n",
        ] {
            assert!(!codex_section_present(unrelated, &expected).unwrap());
            let current = format!("{unrelated}\n{expected}");
            assert!(codex_section_present(&current, &expected).unwrap());
            if unrelated.starts_with('[') {
                let current = format!("{expected}\n{unrelated}");
                assert!(codex_section_present(&current, &expected).unwrap());
            }
        }
    }

    #[test]
    fn codex_setup_rejects_noncanonical_servers_and_invalid_toml() {
        let expected = codex_section(Path::new("/fixture/apassy-mcp-codex.sh"));
        for custom in [
            "[mcp_servers.\"apassy\"]\ncommand = \"other\"\n",
            "mcp_servers.apassy.command = \"other\"\n",
            "mcp_servers = { apassy = { command = \"other\" } }\n",
            "[mcp_servers.apassy.env]\nSECRET = \"canary-secret\"\n",
            "[mcp_servers.apassy]\ncommand = \"unterminated\n",
            "mcp_servers = 7\n",
        ] {
            assert!(codex_section_present(custom, &expected).is_err());
        }
    }

    #[test]
    fn codex_setup_rejects_inline_parent_tables_before_an_invalid_append() {
        let expected = codex_section(Path::new("/fixture/apassy-mcp-codex.sh"));
        for original in [
            "mcp_servers = {}\n",
            "mcp_servers = { other = { command = \"/fixture/apassy-helper\" } }\n",
        ] {
            assert!(original.parse::<toml_edit::DocumentMut>().is_ok());
            let failure = codex_section_present(original, &expected).unwrap_err();
            assert_eq!(status_code(&Err(failure.into())), "config_conflict");
        }
    }

    #[test]
    fn codex_setup_allows_appendable_dotted_and_normal_parent_tables() {
        let expected = codex_section(Path::new("/fixture/apassy-mcp-codex.sh"));
        for original in [
            "mcp_servers.other.command = \"/fixture/other\"\n",
            "mcp_servers.other = { command = \"/fixture/other\" }\n",
            "[mcp_servers]\n[mcp_servers.other]\ncommand = \"/fixture/other\"\n",
        ] {
            assert!(!codex_section_present(original, &expected).unwrap());
            let appended = format!("{original}\n\n{expected}");
            let document = appended.parse::<toml_edit::DocumentMut>().unwrap();
            assert_eq!(
                document["mcp_servers"]["other"]["command"].as_str(),
                Some("/fixture/other")
            );
            assert_eq!(
                document["mcp_servers"]["apassy"]["command"].as_str(),
                Some("/fixture/apassy-mcp-codex.sh")
            );
        }
    }

    #[test]
    fn desktop_status_refuses_to_replace_existing_data_or_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let status = dir.path().join("status");
        fs::write(&status, "apassy_agt_canary-secret").unwrap();
        fs::set_permissions(&status, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(open_desktop_status(&status).is_err());
        assert_eq!(
            fs::read_to_string(&status).unwrap(),
            "apassy_agt_canary-secret"
        );
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&status, &link).unwrap();
        assert!(open_desktop_status(&link).is_err());
        fs::write(&status, "").unwrap();
        open_desktop_status(&status)
            .unwrap()
            .write_all(b"config_conflict")
            .unwrap();
        assert_eq!(fs::read_to_string(&status).unwrap(), "config_conflict");
        assert!(open_desktop_status(&dir.path().join("missing")).is_err());
    }

    #[test]
    fn cli_writes_only_a_fixed_status_for_a_private_error() {
        let dir = tempfile::tempdir().unwrap();
        let status = dir.path().join("status");
        fs::write(&status, "").unwrap();
        fs::set_permissions(&status, fs::Permissions::from_mode(0o600)).unwrap();
        let cli = Cli {
            socket: dir.path().join("owner.sock"),
            json: false,
            session: None,
        };
        let result = run(
            &cli,
            Args::new([
                "apassy_agt_canary-secret".to_owned(),
                "--desktop-status".to_owned(),
                status.to_str().unwrap().to_owned(),
            ]),
        );
        assert!(matches!(result, Err(Failure::Usage(_))));
        assert_eq!(fs::read_to_string(&status).unwrap(), "failed");
    }

    #[test]
    fn status_codes_discard_error_details_and_unknown_codes() {
        assert_eq!(status_code(&Ok(())), "ok");
        let failure = at_stage(
            Failure::Other("apassy_agt_canary-secret".to_owned()),
            "config_write",
        );
        assert_eq!(status_code(&Err(failure.into())), "config_write");
        assert_eq!(
            status_code(&Err(Failure::App {
                code: "apassy_agt_canary-secret".to_owned(),
                message: "private configuration".to_owned(),
            })),
            "failed"
        );
        assert_eq!(
            status_code(&Err(Failure::Other("private configuration".to_owned()))),
            "failed"
        );
    }

    #[test]
    fn hook_failures_have_fixed_status_codes_and_preserve_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let hooks = dir.path().join("hooks.json");
        let wrapper = Path::new("/fixture/apassy-hook.sh");
        for (original, code) in [
            ("not JSON apassy_agt_canary-secret", "hooks_invalid"),
            ("[]", "hooks_invalid"),
            (r#"{"hooks": []}"#, "hooks_invalid"),
            (r#"{"hooks": {"UserPromptSubmit": {}}}"#, "hooks_invalid"),
            (r#"{"disableAllHooks": true}"#, "hooks_disabled"),
        ] {
            fs::write(&hooks, original).unwrap();
            let failure = merge_hook(&hooks, wrapper).unwrap_err();
            assert_eq!(status_code(&Err(failure.into())), code);
            assert_eq!(fs::read_to_string(&hooks).unwrap(), original);
        }
        assert_eq!(
            status_code(&Err(merge_hook(dir.path(), wrapper).unwrap_err().into())),
            "hooks_read"
        );
        assert_eq!(
            status_code(&Err(read_optional_config(dir.path()).unwrap_err().into())),
            "config_read"
        );
    }

    #[test]
    fn wrappers_quote_the_token_and_have_mode_0700() {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let wrapper = dir.path().join("cfg").join("apassy-mcp-claude.sh");
        let token = SecretText::new("apassy_agt_it's-a-canary".to_owned());
        write_wrapper(
            &wrapper,
            Path::new("/Applications/Apassy.app/Contents/MacOS/apassy-mcp"),
            &token,
            None,
            None,
        )
        .expect("write");
        let text = fs::read_to_string(&wrapper).expect("read");
        assert!(
            text.contains("APASSY_AGENT_TOKEN='apassy_agt_it'\\''s-a-canary' exec"),
            "{text}"
            None,
            None,
        );
        let mode = fs::metadata(&wrapper).expect("meta").permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
        let dir_mode = fs::metadata(wrapper.parent().unwrap())
            .expect("meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
    }

    #[test]
    fn the_hook_merge_keeps_other_settings_and_runs_once() {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let settings = dir.path().join("settings.json");
        fs::write(
            &settings,
            r#"{"model":"opus","hooks":{"Stop":[{"hooks":[]}]}}"#,
            None,
            None,
        )
        .expect("write");
        let wrapper = Path::new("/Users/me/.config/apassy/apassy-hook-claude.sh");
        assert!(merge_hook(&settings, wrapper).expect("merge"));
        assert!(!merge_hook(&settings, wrapper).expect("merge again"));
        let value: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&settings).unwrap()).unwrap();
        assert_eq!(value["model"], "opus");
        assert!(value["hooks"]["Stop"].is_array());
        assert_eq!(
            value["hooks"]["UserPromptSubmit"][0]["hooks"][0]["command"],
            quote(&wrapper.display().to_string())
            None,
            None,
        );
        assert!(dir.path().join("settings.json.before-apassy").is_file());
    }
}

#[cfg(all(test, feature = "vault"))]
mod transaction_tests {
    use super::*;
    #[test]
    fn rollback_restores_bytes_modes_and_removes_partial_new_files() {
        let dir = tempfile::tempdir().unwrap();
        let first = dir.path().join("original");
        let second = dir.path().join("new");
        fs::write(&first, "original").unwrap();
        fs::set_permissions(&first, fs::Permissions::from_mode(0o640)).unwrap();
        let files = vec![
            (first.clone(), b"replacement".to_vec(), 0o700),
            (second.clone(), b"new".to_vec(), 0o600),
            (dir.path().join("config"), vec![], 0o600),
            (dir.path().join("hooks"), vec![], 0o600),
            (dir.path().join("identity"), vec![], 0o600),
            (dir.path().join("health"), vec![], 0o600),
        ];
        for failure in 0..files.len() {
            assert!(
                    apply_files_checked(&files, |n| if n == failure {
                        Err(std::io::Error::other("synthetic apply failure"))
                    } else {
                        Ok(())
                    })
                    .is_err()
                    None,
                None,
            );
            assert_eq!(fs::read(&first).unwrap(), b"original");
            assert_eq!(
                    fs::metadata(&first).unwrap().permissions().mode() & 0o777,
                    0o640
                    None,
                None,
            );
            for (path, _, _) in &files[1..] {
                assert!(
                            !path.exists(),
                            "{} remained after failure {failure}",
                            path.display()
                            None,
                    None,
                );
            }
        }
    }
    #[test]
    fn rollback_attempts_other_files_after_one_restore_fails() {
        let dir = tempfile::tempdir().unwrap();
        let first = dir.path().join("first");
        let sub = dir.path().join("sub");
        fs::create_dir(&sub).unwrap();
        let second = sub.join("second");
        fs::write(&first, "old-first").unwrap();
        fs::write(&second, "old-second").unwrap();
        let files = vec![
            (first.clone(), b"new-first".to_vec(), 0o600),
            (second, b"new-second".to_vec(), 0o600),
            (dir.path().join("last"), vec![], 0o600),
        ];
        let result = apply_files_checked(&files, |index| {
            if index == 2 {
                fs::remove_dir_all(&sub)?;
                Err(std::io::Error::other("synthetic failure"))
            } else {
                Ok(())
            }
        });
        assert!(result.is_err());
        assert_eq!(fs::read(&first).unwrap(), b"old-first");
    }

    #[test]
    fn repair_recreates_missing_hook_without_touching_catalog() {
        let dir = tempfile::tempdir().unwrap();
        let paths = SetupPaths::in_home(dir.path(), dir.path());
        let mcp = paths.wrapper(Host::Codex, "mcp");
        let hook = paths.wrapper(Host::Codex, "hook");
        stage_connection(
            &paths,
            Host::Codex,
            Path::new("/bin/true"),
            Path::new("/bin/true"),
            &SecretText::new("apassy_agt_synthetic".into()),
            Some("42"),
            None,
            None,
        )
        .unwrap();
        fs::remove_file(&hook).unwrap();
        stage_connection(
            &paths,
            Host::Codex,
            Path::new("/bin/true"),
            Path::new("/bin/true"),
            &SecretText::new("apassy_agt_synthetic".into()),
            Some("42"),
        )
        .unwrap();
        assert!(hook.exists());
        assert_eq!(
            managed_token(&mcp, Path::new("/bin/true"))
                .unwrap()
                .unwrap()
                .expose(),
            "apassy_agt_synthetic"
        );
    }
}
