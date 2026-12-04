use super::{SetupHost as Host, SetupPaths};

/// Where the host health looks: the home folder and the config folders of the hosts
/// (`CLAUDE_CONFIG_DIR`, `CODEX_HOME`). Settings › Tools reads them from the
/// environment; a test gives its own folders.
#[derive(Clone, Debug, Default)]
pub struct HostDirs {
    pub home: std::path::PathBuf,
    pub claude_config: Option<std::path::PathBuf>,
    pub codex_home: Option<std::path::PathBuf>,
}

impl HostDirs {
    /// The folders of this process: `HOME`, `CLAUDE_CONFIG_DIR`, and `CODEX_HOME`.
    pub fn from_env() -> Self {
        let directory = |name| {
            std::env::var_os(name)
                .filter(|value| !value.is_empty())
                .map(std::path::PathBuf::from)
        };
        Self {
            home: directory("HOME").unwrap_or_default(),
            claude_config: directory("CLAUDE_CONFIG_DIR"),
            codex_home: directory("CODEX_HOME"),
        }
    }
}

impl From<&SetupPaths> for HostDirs {
    fn from(paths: &SetupPaths) -> Self {
        Self {
            home: paths.home.clone(),
            claude_config: paths.claude_dir.clone(),
            codex_home: Some(paths.codex_home.clone()),
        }
    }
}

#[derive(Debug, Default)]
pub struct HostHealth {
    pub mcp: bool,
    pub hook: bool,
    pub mcp_executable: bool,
    pub hook_executable: bool,
    pub hooks_disabled: bool,
    pub broker_ack_at: Option<u64>,
    pub version: Option<String>,
    pub configured: bool,
}

pub fn host_health(dirs: &HostDirs, host: Host) -> HostHealth {
    use std::os::unix::fs::PermissionsExt;
    let home = dirs.home.as_path();
    if home.as_os_str().is_empty() {
        return HostHealth::default();
    }
    let dir = home.join(".config/apassy");
    let executable = |name: &str| {
        std::fs::metadata(dir.join(format!("apassy-{name}-{}.sh", host.id())))
            .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    };
    let (config, hooks) = if host == Host::Claude {
        let custom = dirs.claude_config.clone();
        (
            custom
                .as_ref()
                .map_or_else(|| home.join(".claude.json"), |p| p.join(".claude.json")),
            custom
                .unwrap_or_else(|| home.join(".claude"))
                .join("settings.json"),
        )
    } else {
        let base = dirs
            .codex_home
            .clone()
            .unwrap_or_else(|| home.join(".codex"));
        (base.join("config.toml"), base.join("hooks.json"))
    };
    let mcp = std::fs::read_to_string(&config).ok().is_some_and(|s| {
        if host == Host::Claude {
            serde_json::from_str::<serde_json::Value>(&s)
                .ok()
                .is_some_and(|v| {
                    v.pointer("/mcpServers/apassy/enabled") != Some(&serde_json::json!(false))
                        && v.pointer("/mcpServers/apassy/disabled")
                            != Some(&serde_json::json!(true))
                        && v.pointer("/mcpServers/apassy/command")
                            .and_then(|v| v.as_str())
                            == dir.join(format!("apassy-mcp-{}.sh", host.id())).to_str()
                })
        } else {
            s.parse::<toml_edit::DocumentMut>().ok().is_some_and(|v| {
                v.get("mcp_servers")
                    .and_then(|v| v.get("apassy"))
                    .and_then(|v| v.get("enabled"))
                    .and_then(|v| v.as_bool())
                    != Some(false)
                    && v.get("mcp_servers")
                        .and_then(|v| v.get("apassy"))
                        .and_then(|v| v.get("command"))
                        .and_then(|v| v.as_str())
                        == dir.join("apassy-mcp-codex.sh").to_str()
            })
        }
    });
    let hook_config = std::fs::read(&hooks)
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok());
    let hooks_disabled = hook_config
        .as_ref()
        .is_some_and(|v| v["disableAllHooks"] == true);
    let hook = hook_config.is_some_and(|v| {
        !hooks_disabled
            && v.pointer("/hooks/UserPromptSubmit")
                .and_then(|v| v.as_array())
                .is_some_and(|a| {
                    a.iter().any(|entry| {
                        entry["hooks"].as_array().is_some_and(|hooks| {
                            hooks.iter().any(|h| {
                                h["command"].as_str().is_some_and(|s| {
                                    s == format!(
                                        "'{}'",
                                        dir.join(format!("apassy-hook-{}.sh", host.id())).display()
                                    )
                                })
                            })
                        })
                    })
                })
    });
    let version = std::fs::read(dir.join(format!("connection-{}.json", host.id())))
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        .and_then(|v| {
            v["version"]
                .as_str()
                .filter(|s| s.len() <= 24 && s.bytes().all(|b| b.is_ascii_digit() || b == b'.'))
                .map(str::to_owned)
        });
    let receipt = dir.join(format!(
        "hook-health-{}.json",
        if host == Host::Claude {
            "claude-code"
        } else {
            "codex"
        }
    ));
    let broker_ack_at = std::fs::read(receipt)
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        .and_then(|v| v["broker_ack_at"].as_u64());
    let configured = std::fs::read_to_string(&config).is_ok_and(|s| s.contains("apassy"))
        || std::fs::read_to_string(&hooks).is_ok_and(|s| s.contains("apassy"))
        || dir.join(format!("connection-{}.json", host.id())).exists()
        || dir.join(format!("apassy-mcp-{}.sh", host.id())).exists();
    HostHealth {
        mcp,
        hook,
        mcp_executable: executable("mcp"),
        hook_executable: executable("hook"),
        hooks_disabled,
        broker_ack_at,
        version,
        configured,
    }
}
