//! What a waiting run does, for the headline of its request card, and which of its texts
//! the agent wrote. The Mac panel and the iPhone core take the same rules from here, so a
//! request reads the same on both.

use crate::broker::shell_risk::command_hosts;
use crate::vault::answers::normal_host;

/// The effect of a run that sends one mail of an approved mail task.
pub const SEND_MAIL: &str = "send_mail";
/// The effect of a run that fills a login in the connected browser.
pub const FILL_LOGIN: &str = "fill_login";

/// The first word of the command that the mail policy writes for one send.
const MAIL_COMMAND: &str = "apassy_send_task_mail";

/// The effect of a run: its kind of action, or [`SEND_MAIL`].
///
/// An agent chooses its command, so a command name alone proves nothing. Only a run that
/// Apassy itself made has no folder.
#[must_use]
pub fn of_run<'a>(command: &[String], cwd: &str, action: &'a str) -> &'a str {
    let mail = command.first().is_some_and(|word| word == MAIL_COMMAND);
    if made_by_apassy(cwd) && mail {
        SEND_MAIL
    } else {
        action
    }
}

/// Whether Apassy wrote the purpose of a run. An agent always gives a folder; a connector
/// operation and a mail send have none, and their purpose is a sentence of Apassy. A card
/// must not show it as the words of the agent, and must not show the words of an agent as
/// its own.
#[must_use]
pub fn made_by_apassy(cwd: &str) -> bool {
    cwd.is_empty()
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
    fn only_a_send_of_apassy_reads_as_mail() {
        let mail = words(&[MAIL_COMMAND, "task=1"]);
        assert_eq!(of_run(&mail, "", "change"), SEND_MAIL);
        // An agent can name its own program the same. Its folder gives it away.
        assert_eq!(of_run(&mail, "/tmp/project", "delete"), "delete");
        assert_eq!(
            of_run(&words(&["apassy_use_credential"]), "", "read"),
            "read"
        );
        assert_eq!(of_run(&[], "", "read"), "read");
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
