#[derive(Debug)]
pub struct SetupError {
    pub code: Option<&'static str>,
    pub message: String,
}

impl SetupError {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self {
            code: None,
            message: message.into(),
        }
    }

    pub(crate) fn at_stage(mut self, code: &'static str) -> Self {
        if self.code.is_none() {
            self.code = Some(code);
        }
        self
    }
}

impl From<std::io::Error> for SetupError {
    fn from(error: std::io::Error) -> Self {
        Self::new(error.to_string())
    }
}

pub fn failure_message(code: &[u8]) -> &'static str {
    match code {
        b"missing_mcp" => {
            concat!(
                "The app package needs apassy-mcp. Reinstall the complete ",
                crate::app_package!(),
                " package."
            )
        }
        b"missing_hook" => {
            concat!(
                "The app package needs apassy-hook. Reinstall the complete ",
                crate::app_package!(),
                " package."
            )
        }
        b"home_missing" => "Cannot find your home folder. Use Advanced setup.",
        b"config_read" => {
            "Cannot read the host configuration. Check file permissions in Advanced setup."
        }
        b"config_invalid" => {
            "The host configuration is not valid. Correct it in Advanced setup, then try again."
        }
        b"config_changed" => "The host file changed during setup. Try again.",
        b"config_conflict" => {
            "The host has different Apassy settings. Check the existing server in Advanced setup before you try again."
        }
        b"config_write" => {
            "Cannot save the host configuration. Some settings can be saved. Check file permissions in Advanced setup."
        }
        b"wrapper_write" => {
            "Cannot save the Apassy scripts. Check file permissions for ~/.config/apassy, then try again."
        }
        b"hooks_read" => {
            "Cannot read the host hook settings. Some settings can be saved. Check file permissions in Advanced setup."
        }
        b"hooks_invalid" => {
            "The host hook settings are not valid JSON. Some settings can be saved. Correct the hook settings in Advanced setup."
        }
        b"hooks_disabled" => {
            "The host settings disable all hooks. Enable hooks in the host settings, then try again."
        }
        b"hooks_write" => {
            "Cannot save the host hook settings. Some settings can be saved. Check file permissions in Advanced setup."
        }
        b"host_start" => {
            "Cannot start Claude Code. Check the installation with claude --version, then try again."
        }
        b"host_failed" => {
            "Claude Code did not add the Apassy server. Check claude mcp list and the existing server in Advanced setup."
        }
        b"host_verify" => {
            "Claude Code did not save the expected Apassy server. Check the existing server in Advanced setup."
        }
        b"rollback_failed" => {
            "Setup failed and rollback is incomplete. Review the host files before retrying."
        }
        b"token_read" => "Cannot read the agent token. Try again or use Advanced setup.",
        b"token_invalid" => "The agent token is not valid. Create a new token, then try again.",
        _ => {
            "Setup failed. Some settings can be saved. Check the host installation, then try again or use Advanced setup."
        }
    }
}
