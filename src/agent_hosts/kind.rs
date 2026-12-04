#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetupHost {
    Claude,
    Codex,
}

impl SetupHost {
    pub fn id(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
        }
    }

    pub fn default_name(self) -> &'static str {
        match self {
            Self::Claude => "Claude Code",
            Self::Codex => "Codex",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[derive(serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentHost {
    #[default]
    ClaudeCode,
    Codex,
    /// T3 Code runs its agents through Claude Code or Codex.
    T3Code,
    /// Any other host: the token and the command line, also on another computer.
    Other,
}

impl AgentHost {
    #[cfg(feature = "desktop")]
    #[allow(non_upper_case_globals)]
    pub const Claude: Self = Self::ClaudeCode;
    #[cfg(feature = "desktop")]
    pub const T3: Self = Self::T3Code;
    pub const ALL: [Self; 4] = [Self::ClaudeCode, Self::Codex, Self::T3Code, Self::Other];

    pub fn name(self) -> &'static str {
        match self {
            Self::ClaudeCode => "Claude Code",
            Self::Codex => "Codex",
            Self::T3Code => "T3 Code",
            Self::Other => "Other",
        }
    }

    /// The name of a new agent for this host.
    pub fn agent_name(self) -> &'static str {
        match self {
            Self::Other => "Other agent",
            other => other.name(),
        }
    }

    /// The host whose settings `apassy setup` writes. Other has none.
    pub fn setup(self) -> Option<SetupHost> {
        match self {
            Self::ClaudeCode | Self::T3Code => Some(SetupHost::Claude),
            Self::Codex => Some(SetupHost::Codex),
            Self::Other => None,
        }
    }

    /// The host of an agent from its name, for a reconnect.
    pub fn guess(name: &str) -> Self {
        let name = name.to_ascii_lowercase();
        if name.contains("codex") {
            Self::Codex
        } else if name.contains("t3") {
            Self::T3Code
        } else if name.contains("claude") {
            Self::ClaudeCode
        } else {
            Self::Other
        }
    }
}

