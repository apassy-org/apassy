//! The stored facts of a decision.

use crate::broker::approvals::shown_path;

const SHOWN_TASK: usize = 400;

/// Why a past decision of this Mac went as it did: its decision log entry, which the
/// question showed you as the reason.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct PastWhy {
    /// The run waited for you.
    pub(crate) asked: bool,
    /// The reason of the question, or the note of the bouncer.
    pub(crate) note: String,
    /// The task that the bouncer compared the command with, and where it came from.
    pub(crate) task: String,
    pub(crate) flags: Vec<String>,
    /// The answers of the bouncer brain, from 0 to 1.
    pub(crate) brain: Vec<(String, f64)>,
}

impl PastWhy {
    pub(crate) fn of(entry: &crate::vault::DecisionEntry) -> Self {
        use crate::vault::RequestSource;
        let request = entry.user_request.trim();
        let task = match entry.user_request_source {
            _ if request.is_empty() => "The agent sent no task.".to_owned(),
            RequestSource::Host => format!(
                "From the prompt hook: \u{201c}{}\u{201d}",
                shown_path(request, SHOWN_TASK)
            ),
            RequestSource::Agent | RequestSource::None => format!(
                "Sent by the agent: \u{201c}{}\u{201d}",
                shown_path(request, SHOWN_TASK)
            ),
        };
        Self {
            asked: entry.asked,
            note: entry.note.trim().to_owned(),
            task,
            flags: entry.rule_flags.clone(),
            brain: entry.model_facts.clone(),
        }
    }

    /// "fits the task 69% · changes state 6%". Empty: the brain did not answer.
    pub(crate) fn brain_line(&self) -> String {
        self.brain
            .iter()
            .map(|(name, p)| {
                let label = match name.as_str() {
                    "task_match" => "fits the task",
                    "writes" => "changes state",
                    "remote" => "remote",
                    "leak" => "shows a secret",
                    "destroy" => "destroys data",
                    "rule_break" => "breaks your rule",
                    other => other,
                };
                format!("{label} {:.0}%", p * 100.0)
            })
            .collect::<Vec<_>>()
            .join(" \u{b7} ")
    }
}
