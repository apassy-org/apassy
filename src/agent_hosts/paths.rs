use std::fs;
use std::path::{Path, PathBuf};

use super::{SetupError, SetupHost};

#[derive(Clone, Debug)]
pub struct SetupPaths {
    pub home: PathBuf,
    pub claude_dir: Option<PathBuf>,
    pub codex_home: PathBuf,
    pub wrapper_dir: PathBuf,
    pub program_dir: PathBuf,
}

impl SetupPaths {
    pub fn from_env() -> Result<Self, SetupError> {
        let home = home()?;
        Ok(Self::in_home(home, program_dir().unwrap_or_default()).with_host_overrides())
    }

    pub(crate) fn with_host_overrides(mut self) -> Self {
        self.claude_dir = std::env::var_os("CLAUDE_CONFIG_DIR")
            .filter(|dir| !dir.is_empty())
            .map(PathBuf::from);
        if let Some(dir) = std::env::var_os("CODEX_HOME").filter(|dir| !dir.is_empty()) {
            self.codex_home = dir.into();
        }
        self
    }

    pub fn in_home(home: impl Into<PathBuf>, program_dir: impl Into<PathBuf>) -> Self {
        let home = home.into();
        Self {
            claude_dir: None,
            codex_home: home.join(".codex"),
            wrapper_dir: home.join(".config/apassy"),
            home,
            program_dir: program_dir.into(),
        }
    }

    pub fn config_files(&self, host: SetupHost) -> (PathBuf, PathBuf) {
        match host {
            SetupHost::Claude => match &self.claude_dir {
                Some(dir) => (dir.join(".claude.json"), dir.join("settings.json")),
                None => (
                    self.home.join(".claude.json"),
                    self.home.join(".claude/settings.json"),
                ),
            },
            SetupHost::Codex => (
                self.codex_home.join("config.toml"),
                self.codex_home.join("hooks.json"),
            ),
        }
    }

    pub fn wrapper(&self, host: SetupHost, tool: &str) -> PathBuf {
        self.wrapper_dir
            .join(format!("apassy-{tool}-{}.sh", host.id()))
    }

    pub fn connection(&self, host: SetupHost) -> PathBuf {
        self.wrapper_dir
            .join(format!("connection-{}.json", host.id()))
    }

    pub fn hook_receipt(&self, host: SetupHost) -> PathBuf {
        let suffix = match host {
            SetupHost::Claude => "claude-code",
            SetupHost::Codex => "codex",
        };
        self.wrapper_dir.join(format!("hook-health-{suffix}.json"))
    }
}

fn home() -> Result<PathBuf, SetupError> {
    std::env::var_os("HOME")
        .filter(|home| !home.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| SetupError::new("HOME is not set.").at_stage("home_missing"))
}

/// The directory of this program. `apassy-mcp` and `apassy-hook` are next to it in
/// the app bundle and in a cargo build.
pub fn program_dir() -> Option<PathBuf> {
    std::env::current_exe()
        .ok()
        .and_then(|exe| fs::canonicalize(exe).ok())
        .and_then(|exe| exe.parent().map(Path::to_path_buf))
}

/// The path of a sibling program, if it exists.
pub fn sibling(name: &str) -> Option<PathBuf> {
    program_dir()
        .map(|dir| dir.join(name))
        .filter(|path| path.is_file())
}

#[cfg(all(test, feature = "vault"))]
mod tests {
    use super::*;

    #[test]
    fn injected_home_supplies_every_host_path() {
        let home = tempfile::tempdir().unwrap();
        let program = tempfile::tempdir().unwrap();
        let paths = SetupPaths::in_home(home.path(), program.path());
        assert_eq!(paths.program_dir, program.path());
        assert_eq!(
            paths.config_files(SetupHost::Claude),
            (
                home.path().join(".claude.json"),
                home.path().join(".claude/settings.json"),
            )
        );
        assert_eq!(
            paths.config_files(SetupHost::Codex),
            (
                home.path().join(".codex/config.toml"),
                home.path().join(".codex/hooks.json"),
            )
        );
        assert!(
            paths
                .wrapper(SetupHost::Codex, "mcp")
                .starts_with(home.path())
        );
    }
}
