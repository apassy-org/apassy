//! Shared log rows and filters for the owner shells.

/// The rows of Logs per page of this Mac (the "Load More" step).
pub(crate) const LOG_PAGE: usize = 200;
/// The longest name of a Mac, an agent, or a credential in a row.
const SHOWN_NAME: usize = 40;
/// A name cut to [`SHOWN_NAME`] characters, with control characters as `?`.
pub(crate) fn clip(name: &str) -> String {
    let clean: String = name
        .trim()
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect();
    if clean.chars().count() <= SHOWN_NAME {
        clean
    } else {
        let mut cut: String = clean.chars().take(SHOWN_NAME - 1).collect();
        cut.push('…');
        cut
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum LogKind {
    Run,
    /// An agent request refused before it had a decision-log entry.
    Request,
    MailTask,
    Connect,
    Disconnect,
    RemoteAccessOn,
    RemoteAccessOff,
}

impl LogKind {
    #[cfg(feature = "vault")]
    pub(crate) fn code(&self) -> &'static str {
        match self {
            Self::Run => "run",
            Self::Request => "request",
            Self::MailTask => "mail_task",
            Self::Connect => "connect",
            Self::Disconnect => "disconnect",
            Self::RemoteAccessOn => "remote_access_on",
            Self::RemoteAccessOff => "remote_access_off",
        }
    }

    #[cfg(feature = "desktop")]
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Run => "Run",
            Self::Request => "Request",
            Self::MailTask => "Mail task",
            Self::Connect => "Connect",
            Self::Disconnect => "Disconnect",
            Self::RemoteAccessOn => "Remote access on",
            Self::RemoteAccessOff => "Remote access off",
        }
    }

    #[cfg(feature = "desktop")]
    pub(crate) fn is_connection(self) -> bool {
        matches!(
            self,
            Self::Connect | Self::Disconnect | Self::RemoteAccessOn | Self::RemoteAccessOff
        )
    }

    /// The kind of an activity line of the node (U2b writes them), or `None` for any
    /// other line.
    pub(crate) fn of_operation(operation: &str) -> Option<Self> {
        match operation.trim() {
            "remote agent connected" => Some(Self::Connect),
            "agent disconnected" => Some(Self::Disconnect),
            "remote access on" => Some(Self::RemoteAccessOn),
            "remote access off" => Some(Self::RemoteAccessOff),
            _ => None,
        }
    }
}

/// How a row of Logs ended, in the words of the mockup.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum LogOutcome {
    AllowedByBouncer,
    AllowedByYou,
    /// Allowed on another device: "Allowed on iPhone".
    AllowedOn(String),
    DeniedByYou,
    DeniedOn(String),
    /// An old access request has a denial but no reliable actor.
    Denied,
    DeniedByBouncer,
    /// The broker refused the agent token: it expired. "Reconnect…" gives a new one.
    TokenExpired,
    NoAnswer,
    TimedOut,
    Invalidated,
    AnotherQuestionPending,
    /// An activity row has no structured reason or actor for its failure.
    NotAllowed,
    Failed,
    #[cfg(feature = "desktop")]
    WaitsForYou,
    /// A change that you made: remote access, a disconnect.
    ByYou,
}

impl LogOutcome {
    #[cfg(feature = "vault")]
    pub(crate) fn code(&self) -> &'static str {
        match self {
            Self::AllowedByBouncer => "allowed_by_bouncer",
            Self::AllowedByYou => "allowed_by_you",
            Self::AllowedOn(_) => "allowed_on",
            Self::DeniedByYou => "denied_by_you",
            Self::DeniedOn(_) => "denied_on",
            Self::Denied => "denied",
            Self::DeniedByBouncer => "denied_by_bouncer",
            Self::TokenExpired => "token_expired",
            Self::NoAnswer => "no_answer",
            Self::TimedOut => "timed_out",
            Self::Invalidated => "invalidated",
            Self::AnotherQuestionPending => "another_question_pending",
            Self::NotAllowed => "not_allowed",
            Self::Failed => "failed",
            #[cfg(feature = "desktop")]
            Self::WaitsForYou => "waits_for_you",
            Self::ByYou => "by_you",
        }
    }

    #[cfg(feature = "vault")]
    pub(crate) fn device(&self) -> Option<&str> {
        match self {
            Self::AllowedOn(name) | Self::DeniedOn(name) => Some(name),
            _ => None,
        }
    }

    #[cfg(feature = "desktop")]
    pub(crate) fn text(&self) -> String {
        match self {
            Self::AllowedByBouncer => "Allowed by bouncer".to_owned(),
            Self::AllowedByYou => "Allowed by you".to_owned(),
            Self::AllowedOn(device) => format!("Allowed on {device}"),
            Self::DeniedByYou => "Denied by you".to_owned(),
            Self::DeniedOn(device) => format!("Denied on {device}"),
            Self::Denied => "Denied".to_owned(),
            Self::DeniedByBouncer => "Refused by policy".to_owned(),
            Self::TokenExpired => "Token expired".to_owned(),
            Self::NoAnswer => "No answer".to_owned(),
            Self::TimedOut => "Timed out".to_owned(),
            Self::Invalidated => "Request invalidated".to_owned(),
            Self::AnotherQuestionPending => "Another question was pending".to_owned(),
            Self::NotAllowed => "Not allowed".to_owned(),
            Self::Failed => "Request failed".to_owned(),
            #[cfg(feature = "desktop")]
            Self::WaitsForYou => "Waits for you".to_owned(),
            Self::ByYou => "By you".to_owned(),
        }
    }

    pub(crate) fn denied(&self) -> bool {
        matches!(
            self,
            Self::DeniedByYou
                | Self::DeniedOn(_)
                | Self::DeniedByBouncer
                | Self::Denied
                | Self::TokenExpired
        )
    }

    /// The outcome of a decision: `allowed`, whether it asked you, who decided
    /// (`rule`, `model`, `pattern`, `answer`, `bouncer`, `owner`, `no_answer`), and the
    /// device that answered ("" or this Mac: you, on this Mac).
    pub(crate) fn of_decision(allowed: bool, decided_by: &str, answered_on: &str) -> Self {
        let outcome = if decided_by == "timed_out" {
            crate::decision_log::DecisionOutcome::TimedOut
        } else {
            crate::decision_log::DecisionOutcome::of_decision(allowed, decided_by, "")
        };
        Self::of_outcome(outcome, decided_by, answered_on)
    }

    /// Keep stored and feed outcomes distinct from who answered. Older no-answer
    /// records remain neutral because they do not identify a timeout or cancellation.
    pub(crate) fn of_outcome(
        outcome: crate::decision_log::DecisionOutcome,
        decided_by: &str,
        answered_on: &str,
    ) -> Self {
        use crate::decision_log::DecisionOutcome;
        let device = answered_on.trim();
        let elsewhere = (!device.is_empty()).then(|| clip(device));
        match outcome {
            DecisionOutcome::TimedOut => Self::TimedOut,
            DecisionOutcome::Invalidated => Self::Invalidated,
            DecisionOutcome::Unanswered | DecisionOutcome::Unknown => Self::NoAnswer,
            DecisionOutcome::QuestionWaiting => Self::AnotherQuestionPending,
            DecisionOutcome::Denied if decided_by == "owner" => {
                elsewhere.map_or(Self::DeniedByYou, Self::DeniedOn)
            }
            DecisionOutcome::Denied => Self::DeniedByBouncer,
            DecisionOutcome::Refused => Self::DeniedByBouncer,
            DecisionOutcome::Allowed if decided_by == "owner" => {
                elsewhere.map_or(Self::AllowedByYou, Self::AllowedOn)
            }
            DecisionOutcome::Allowed => Self::AllowedByBouncer,
        }
    }
}

/// The segmented choice of History.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "vault", derive(serde::Deserialize))]
#[cfg_attr(feature = "vault", serde(rename_all = "snake_case"))]
pub enum HistoryFilter {
    #[default]
    All,
    AskedYou,
    Automatic,
    Denied,
}

impl HistoryFilter {
    #[cfg(feature = "desktop")]
    pub(crate) const ALL: [Self; 4] = [Self::All, Self::AskedYou, Self::Automatic, Self::Denied];

    #[cfg(feature = "desktop")]
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::AskedYou => "Asked You",
            Self::Automatic => "Automatic",
            Self::Denied => "Denied",
        }
    }

    pub(crate) fn matches(self, outcome: &LogOutcome) -> bool {
        match self {
            Self::All => true,
            Self::AskedYou => asked_you(outcome),
            Self::Automatic => matches!(
                outcome,
                LogOutcome::AllowedByBouncer | LogOutcome::DeniedByBouncer
            ),
            Self::Denied => outcome.denied(),
        }
    }
}

/// The run asked you (you answered, or it waited and no answer came).
pub(crate) fn asked_you(outcome: &LogOutcome) -> bool {
    matches!(
        outcome,
        LogOutcome::AllowedByYou
            | LogOutcome::AllowedOn(_)
            | LogOutcome::DeniedByYou
            | LogOutcome::DeniedOn(_)
            | LogOutcome::NoAnswer
            | LogOutcome::TimedOut
            | LogOutcome::Invalidated
    )
}

#[cfg(feature = "vault")]
pub(crate) use local::*;

#[cfg(feature = "vault")]
mod local {
    use super::*;

    use std::collections::{BTreeMap, BTreeSet};

    use crate::broker::reasons;
    use crate::owner::owner_store::AgentActivityRow;
    use crate::vault::{ActivityDecision, LogRow, Vault};

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum LocalSource {
        Decision(u64),
        AccessRequest(u64),
        Activity(u64),
    }

    /// One local event before an owner shell adds its device label.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) struct LocalEvent {
        pub(crate) source: LocalSource,
        pub(crate) at: u64,
        /// `None`: no agent (remote access on and off).
        pub(crate) agent: Option<String>,
        pub(crate) agent_id: Option<u64>,
        pub(crate) remote_agent: bool,
        pub(crate) kind: LogKind,
        pub(crate) credential: Option<String>,
        pub(crate) production: bool,
        /// Empty: no project.
        pub(crate) project: String,
        pub(crate) outcome: LogOutcome,
        /// The run of the node of a cloud run of this Mac: its expansion shows the proxied
        /// requests from the relay audit.
        pub(crate) relay_run: Option<u64>,
        /// The command summary, or operation and reason for an activity-only request.
        pub(crate) command: String,
    }

    pub(crate) fn decision_rows(
        vault: &Vault,
        pages: usize,
        project: Option<&str>,
    ) -> (Vec<LogRow>, bool) {
        let mut before = None;
        let mut rows = Vec::new();
        let mut more = false;
        for _ in 0..pages {
            let page = vault
                .bouncer_log(before, LOG_PAGE, project)
                .unwrap_or_default();
            more = page.len() >= LOG_PAGE;
            before = page.last().map(|row| row.decision_log_id);
            rows.extend(page);
            if !more {
                break;
            }
        }
        (rows, more)
    }

    pub(crate) fn decision_events(
        rows: &[LogRow],
        cloud: &BTreeSet<u64>,
    ) -> (Vec<LocalEvent>, BTreeMap<u64, String>) {
        let mut events = Vec::with_capacity(rows.len());
        let mut reasons = BTreeMap::new();
        for row in rows {
            let kind = reasons::kind_of(&row.why, &row.decided_by, &row.flags);
            let short = reasons::words(kind, &row.flags, &row.why.code).short;
            if !short.is_empty() {
                reasons.insert(row.decision_log_id, short.to_owned());
            }
            events.push(LocalEvent {
                source: LocalSource::Decision(row.decision_log_id),
                at: row.at,
                agent: Some(clip(&row.agent_name)),
                agent_id: Some(row.agent_id),
                remote_agent: cloud.contains(&row.agent_id),
                kind: if row.why.reason == "MailTask" {
                    LogKind::MailTask
                } else {
                    LogKind::Run
                },
                credential: Some(clip(&row.item_name)),
                production: row.production,
                project: row.project.clone(),
                outcome: LogOutcome::of_outcome(
                    row.outcome_kind(),
                    &row.decided_by,
                    &row.answered_on,
                ),
                relay_run: row.relay_run,
                command: String::new(),
            });
        }
        (events, reasons)
    }

    pub(crate) fn access_request_events(
        vault: &Vault,
        pages: usize,
        cloud: &BTreeSet<u64>,
    ) -> (Vec<LocalEvent>, bool) {
        let mut events = Vec::new();
        let mut before = None;
        let mut more_requests = false;
        for _ in 0..pages {
            let rows = vault
                .denied_access_requests(before, LOG_PAGE)
                .unwrap_or_default();
            let more = rows.len() >= LOG_PAGE;
            more_requests = more;
            before = rows.last().map(|row| (row.at, row.id));
            for row in rows {
                events.push(LocalEvent {
                    source: LocalSource::AccessRequest(row.id),
                    at: row.at,
                    agent: Some(clip(&row.agent_name)),
                    agent_id: Some(row.agent_id),
                    remote_agent: cloud.contains(&row.agent_id),
                    kind: LogKind::Request,
                    credential: Some(clip(&row.item_name)),
                    production: false,
                    project: clip(&row.project),
                    outcome: if row.owner_answered {
                        LogOutcome::of_decision(false, "owner", &row.answered_on)
                    } else {
                        LogOutcome::Denied
                    },
                    relay_run: None,
                    command: "Request for credential access".to_owned(),
                });
            }
            if !more {
                break;
            }
        }
        (events, more_requests)
    }

    pub(crate) fn activity_events(rows: &[AgentActivityRow], keep: Option<u64>) -> Vec<LocalEvent> {
        let mut events = Vec::new();
        for row in rows {
            let kind = LogKind::of_operation(&row.operation);
            // Most run activity repeats a decision. These specific request failures never
            // create one, so retain them without matching unrelated rows by time or name.
            let request_only = activity_only_refusal(row);
            if kind.is_none() && !request_only && keep != Some(row.id) {
                continue;
            }
            let kind = kind.unwrap_or(if request_only {
                LogKind::Request
            } else {
                LogKind::Run
            });
            let agent = (!row.agent.trim().is_empty()
                && !matches!(kind, LogKind::RemoteAccessOn | LogKind::RemoteAccessOff))
            .then(|| clip(&row.agent));
            events.push(LocalEvent {
                source: LocalSource::Activity(row.id),
                at: row.at,
                agent,
                agent_id: None,
                remote_agent: matches!(kind, LogKind::Connect | LogKind::Disconnect),
                kind,
                credential: matches!(kind, LogKind::Run | LogKind::Request)
                    .then(|| clip(&row.item)),
                production: false,
                project: String::new(),
                outcome: match (kind, row.decision) {
                    (LogKind::Run, ActivityDecision::Allow) => LogOutcome::AllowedByBouncer,
                    (LogKind::Run, ActivityDecision::Deny) => LogOutcome::NotAllowed,
                    (LogKind::Run, _) => LogOutcome::Failed,
                    (LogKind::Request, _) if token_expired(&row.reason) => LogOutcome::TokenExpired,
                    (LogKind::Request, _) => LogOutcome::DeniedByBouncer,
                    (LogKind::Connect, _) => LogOutcome::AllowedByYou,
                    _ => LogOutcome::ByYou,
                },
                relay_run: None,
                command: if request_only {
                    format!("{}\n{}", row.operation, row.reason)
                } else {
                    String::new()
                },
            });
        }
        events
    }

    /// Only failures whose writers do not also write a decision. Activity has no decision
    /// foreign key: broad denial matching would duplicate real owner answers and could
    /// attribute a timeout to a refusal. Keep the broker's authentication messages exact.
    fn activity_only_refusal(row: &AgentActivityRow) -> bool {
        if row.decision != ActivityDecision::Deny {
            return false;
        }
        matches!(
            row.operation.as_str(),
            "request access" | "request scoped access" | "mail task access"
        ) || matches!(
            row.reason.as_str(),
            "The token is not valid or the agent is revoked."
                | "The cloud agent is revoked or not in this vault."
        ) || token_expired(&row.reason)
    }

    /// The broker refused an expired token (`src/broker/decide.rs`, `src/broker/run.rs`):
    /// of an agent of this Mac, or of a remote agent. Keep the messages exact.
    fn token_expired(reason: &str) -> bool {
        reason
            == "The token of the remote agent expired. Connect the agent again: give it the MCP address of Bouncer > Agents."
            || (reason.starts_with("The agent token expired on ")
                && reason.ends_with(". Rotate the token in Agents."))
    }
}
