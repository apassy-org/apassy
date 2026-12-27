//! What a waiting run does, for the headline of its request card, and which of its texts
//! the agent wrote. The Mac panel and the iPhone core take the same rules from here, so a
//! request reads the same on both.

use crate::broker::shell_risk::command_hosts;
use crate::vault::answers::normal_host;

/// The effect of a run that sends one mail of an approved mail task.
pub const SEND_MAIL: &str = "send_mail";
/// The effect of a run that fills a login in the connected browser.
pub const FILL_LOGIN: &str = "fill_login";
/// The effect of a command or a file read that gives Apassy a credential to save.
pub const CAPTURE: &str = "capture";

/// The first word of the command that the mail policy writes for one send.
const MAIL_COMMAND: &str = "apassy_send_task_mail";
/// The first word of the command that a browser fill writes.
const FILL_COMMAND: &str = "apassy-browser-fill";

/// Whose words the purpose of a run has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Author {
    Agent,
    Apassy,
    /// A sentence of Apassy with the words of the agent in it.
    Both,
}

impl Author {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Agent => "agent",
            Self::Apassy => "apassy",
            Self::Both => "both",
        }
    }

    /// The purpose for the name of the agent (or for a neutral label, with [`Author::Both`]),
    /// and the note of Apassy.
    #[must_use]
    pub fn split<'a>(self, purpose: &'a str, agent_request: &'a str) -> (&'a str, &'a str) {
        match self {
            Self::Apassy => (agent_request, purpose),
            Self::Agent | Self::Both if purpose.trim().is_empty() => (agent_request, ""),
            Self::Agent | Self::Both => (purpose, ""),
        }
    }
}

/// Who wrote the purpose of a run. A card must not show words of Apassy as those of the
/// agent, and must not show words of the agent as those of Apassy.
///
/// Two facts prove that Apassy wrote it, because an agent cannot make them: a run of an
/// agent has a folder (a connector operation and a mail send have none), and it uses at
/// least one credential (a capture uses none). The name of a command proves nothing, so a
/// fill by its name gets the label that claims the least.
#[must_use]
pub fn author(command: &[String], cwd: &str, uses_credentials: bool) -> Author {
    if cwd.is_empty() || !uses_credentials {
        Author::Apassy
    } else if command.first().is_some_and(|word| word == FILL_COMMAND) {
        Author::Both
    } else {
        Author::Agent
    }
}

/// The effect of a run: its kind of action, [`SEND_MAIL`] or [`CAPTURE`]. An agent chooses
/// its command, so the name of a command alone proves nothing.
#[must_use]
pub fn of_run<'a>(
    command: &[String],
    cwd: &str,
    uses_credentials: bool,
    action: &'a str,
) -> &'a str {
    if !uses_credentials {
        CAPTURE
    } else if cwd.is_empty() && command.first().is_some_and(|word| word == MAIL_COMMAND) {
        SEND_MAIL
    } else {
        action
    }
}

/// The hosts that a command names, for a card: in normal form, sorted, without doubles.
/// Nothing limits a run to them.
#[must_use]
pub fn destinations(command: &[String]) -> Vec<String> {
    let mut hosts: Vec<String> = command_hosts(command)
        .iter()
        .filter_map(|host| normal_host(host))
        .collect();
    hosts.sort();
    hosts.dedup();
    hosts
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(line: &[&str]) -> Vec<String> {
        line.iter().map(|word| (*word).to_owned()).collect()
    }

    #[test]
    fn a_command_name_alone_proves_no_effect() {
        let mail = words(&[MAIL_COMMAND, "task=1"]);
        assert_eq!(of_run(&mail, "", true, "change"), SEND_MAIL);
        // An agent can name its own program the same. Its folder gives it away.
        assert_eq!(of_run(&mail, "/tmp/project", true, "delete"), "delete");
        let fill = words(&[FILL_COMMAND, "https://example.test", "password"]);
        assert_eq!(of_run(&fill, "/tmp/project", true, "delete"), "delete");
        assert_eq!(
            of_run(&words(&["apassy_use_credential"]), "", true, "read"),
            "read"
        );
        assert_eq!(
            of_run(&words(&["read", "/tmp/key"]), "/tmp", false, "read"),
            CAPTURE
        );
    }

    #[test]
    fn a_purpose_has_the_name_of_its_author() {
        let command = words(&["example"]);
        let split =
            |cwd, uses, purpose, request| author(&command, cwd, uses).split(purpose, request);
        assert_eq!(split("/tmp", true, "Mine.", "Task."), ("Mine.", ""));
        assert_eq!(split("/tmp", true, " ", "Task."), ("Task.", ""));
        // A capture has the folder of the agent, and a sentence of Apassy.
        assert_eq!(
            split("/tmp", false, "A sentence.", "Mine."),
            ("Mine.", "A sentence.")
        );
        assert_eq!(split("", true, "A sentence.", ""), ("", "A sentence."));
        let fill = words(&[FILL_COMMAND]);
        assert_eq!(author(&fill, "/tmp", true), Author::Both);
    }

    #[test]
    fn destinations_are_in_normal_form_and_have_no_doubles() {
        let command = words(&[
            "curl",
            "https://API.example.test/a",
            "https://api.example.test:8443/b",
            "https://a.example.test",
        ]);
        assert_eq!(
            destinations(&command),
            ["a.example.test", "api.example.test"]
        );
        assert!(destinations(&words(&["pnpm", "test"])).is_empty());
    }
}
