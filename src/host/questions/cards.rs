use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use super::{
    Card, CardChoice, CardContent, CardRow, Host, OwnerAction, OwnerProof, RequestView, RowKind,
    escaped_command, fits_display,
};
use crate::broker::approvals::ApprovalQueue;
use crate::broker::decide::record_mail_task_review;
use crate::broker::mail_tasks::{MailTaskSnapshot, MailTaskState};
use crate::broker::{SharedVault, access_once};
use crate::node::{Node, backend::PendingConnect, connect_name};
use crate::questions::access_request::{Action, Choice, Delivery, Environment, HostSource};
use crate::questions::{
    Choice as RunChoice, CredentialAnswering, OpenedQuestion, RemoteCredential, RemoteQuestion,
    effect, remote_owner_action,
};
use crate::questions::{
    envelope::connect_returns_to,
    worker::{AnswerSource, QuestionsView, RemoteAccess, RemoteAccessAnswerState},
};
use crate::vault::SecretValue;
use crate::vault::{Vault, access_once::AccessRecord};

const CHANGED: &str = "The request changed or ended.";
const LOCKED: &str = "The vault session changed.";

type LocalCard = (Card, Target, CardContent);

pub(super) struct Inputs {
    vault: SharedVault,
    approvals: Option<Arc<ApprovalQueue>>,
    node: Option<Arc<Node>>,
    remote: Option<(QuestionsView, AnswerSource)>,
}

pub(super) enum Target {
    Access {
        vault: SharedVault,
        id: u64,
        digest: String,
        choices: Vec<Choice>,
    },
    Mail {
        vault: SharedVault,
        queue: Arc<ApprovalQueue>,
        task: Box<MailTaskSnapshot>,
    },
    Connect {
        vault: SharedVault,
        node: Arc<Node>,
        request: Box<PendingConnect>,
    },
    Remote {
        source: AnswerSource,
        id: u64,
        qid: String,
        digest: String,
        device: String,
        kind: RemoteKind,
        /// The owner check of Allow once starts by itself when the panel shows the card
        /// ([`run_starts_automatically`]). Only a run card can have it.
        automatic: bool,
    },
}

pub(super) enum RemoteKind {
    /// The approving answers that the card offers, the one-time answer first. Empty: neither
    /// `approve_once` nor `approve` is valid for the question, so the card has no Allow.
    Run(Vec<RunAnswer>),
    Credential(Vec<crate::questions::credential_request::CardField>),
    Access(Vec<Choice>, RemoteAccessAnswerState),
}

/// An approving answer to a run of another computer: what the owner sees, and the choice that
/// this Mac signs for it.
pub(super) struct RunAnswer {
    pub(super) choice: RunChoice,
    pub(super) card: CardChoice,
}

impl Inputs {
    pub(super) fn new(host: &Host) -> Self {
        Self {
            vault: host.session.shared_vault(),
            approvals: host.approvals(),
            node: host.node.node.clone(),
            remote: host
                .questions
                .as_ref()
                .map(|worker| (worker.view(), worker.answer_source())),
        }
    }

    pub(super) fn collect(self, epoch: [u8; 32]) -> Vec<LocalCard> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let mut cards = Vec::new();
        let (records, agent_names) = {
            let vault = self
                .vault
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(vault) = vault
                .as_ref()
                .filter(|v| !v.is_locked() && v.epoch() == epoch)
            else {
                return cards;
            };
            let records = vault.open_access_requests_for_panel().unwrap_or_default();
            let agent_names = if self.approvals.is_some() {
                vault
                    .list_agents()
                    .unwrap_or_default()
                    .into_iter()
                    .map(|agent| (agent.id, agent.name))
                    .collect()
            } else {
                BTreeMap::new()
            };
            (records, agent_names)
        };
        for record in records {
            let left = record.card.card.expires_at.saturating_sub(now);
            if left > 0 && Vault::access_record_path_live(&record) {
                cards.push(access_card(&self.vault, record, left));
            }
        }
        if let Some(queue) = self.approvals {
            for task in queue
                .mail_tasks()
                .list_for_owner(&epoch)
                .unwrap_or_default()
            {
                if task.state == MailTaskState::Pending && task.remaining_seconds > 0 {
                    let name = agent_names.get(&task.binding.agent_id).map(String::as_str);
                    cards.push(mail_card(&self.vault, &queue, task, name));
                }
            }
        }
        if let Some(node) = self.node {
            for request in node.pending_connects() {
                if request.expires_at > now {
                    cards.push(connect_card(&self.vault, &node, request, now));
                }
            }
        }
        if let Some((remote, source)) = self.remote {
            for question in remote.remote {
                let left = question.expires_at().saturating_sub(now);
                if left == 0 || question.sent.is_some() {
                    continue;
                }
                cards.push(remote_run_card(source.clone(), question, left));
            }
            for question in remote.remote_credentials {
                let left = question.expires_at().saturating_sub(now);
                if left == 0 || question.sent.is_some() {
                    continue;
                }
                cards.push(remote_credential_card(source.clone(), question, left));
            }
            for request in remote.remote_access {
                let left = request.card.card.expires_at.saturating_sub(now);
                if left > 0 && request.card.card.supports_mac_answers() {
                    cards.push(remote_access_card(
                        &self.vault,
                        source.clone(),
                        request,
                        left,
                    ));
                }
            }
        }
        cards
    }
}

impl Target {
    pub(super) fn same(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::Access { id, digest, .. },
                Self::Access {
                    id: other_id,
                    digest: other_digest,
                    ..
                },
            ) => id == other_id && digest == other_digest,
            (Self::Mail { task, .. }, Self::Mail { task: other, .. }) => {
                task.id == other.id && task.digest == other.digest
            }
            (
                Self::Connect { node, request, .. },
                Self::Connect {
                    node: other_node,
                    request: other,
                    ..
                },
            ) => Arc::ptr_eq(node, other_node) && request == other,
            (
                Self::Remote {
                    id,
                    qid,
                    digest,
                    kind,
                    ..
                },
                Self::Remote {
                    id: other_id,
                    qid: other_qid,
                    digest: other_digest,
                    kind: other_kind,
                    ..
                },
            ) => {
                id == other_id
                    && qid == other_qid
                    && digest == other_digest
                    && match (kind, other_kind) {
                        (RemoteKind::Access(_, a), RemoteKind::Access(_, b)) => a == b,
                        _ => true,
                    }
            }
            _ => false,
        }
    }

    pub(super) fn device(&self) -> Option<&str> {
        match self {
            Self::Remote { device, .. } => Some(if device.is_empty() {
                "Other Mac"
            } else {
                device
            }),
            _ => None,
        }
    }

    pub(super) fn notification_key(&self) -> Option<u64> {
        match self {
            Self::Remote { qid, .. } => Some(crate::host::question_alerts::remote_key(qid)),
            _ => None,
        }
    }

    pub(super) fn can_allow(&self) -> bool {
        match self {
            Self::Access { choices, .. }
            | Self::Remote {
                kind: RemoteKind::Access(choices, _),
                ..
            } => !choices.is_empty(),
            Self::Remote {
                kind: RemoteKind::Run(answers),
                ..
            } => !answers.is_empty(),
            _ => true,
        }
    }

    /// The asking computer and the run digest of a card that starts by itself. The check
    /// starts once for each of them, also when the asker posts the same run again under a
    /// new relay `qid` (ADR 0030, amendment of 2026-12-02).
    pub(super) fn automatic_run(&self) -> Option<(&str, &str)> {
        match self {
            Self::Remote {
                device,
                digest,
                kind: RemoteKind::Run(answers),
                automatic: true,
                ..
            } if !answers.is_empty() => Some((device.as_str(), digest.as_str())),
            _ => None,
        }
    }

    /// Whether the owner check of Allow once starts by itself when the panel shows the card:
    /// a run of another computer that is not a cloud run, or an access request that offers
    /// it. A cloud agent cannot post an access request: it needs a folder of the asker.
    pub(super) fn starts_automatically(&self) -> bool {
        match self {
            Self::Access { choices, .. } => choices.contains(&Choice::AllowOnce),
            Self::Remote {
                kind: RemoteKind::Access(choices, RemoteAccessAnswerState::Open),
                ..
            } => choices.contains(&Choice::AllowOnce),
            Self::Remote {
                kind: RemoteKind::Run(answers),
                automatic,
                ..
            } => *automatic && !answers.is_empty(),
            _ => false,
        }
    }

    pub(super) fn read_only(&self) -> bool {
        matches!(
            self,
            Self::Remote {
                kind: RemoteKind::Access(
                    _,
                    RemoteAccessAnswerState::Sent | RemoteAccessAnswerState::LocalReview
                ),
                ..
            }
        )
    }

    pub(super) fn choices(&self) -> Vec<CardChoice> {
        match self {
            Self::Access {
                id,
                digest,
                choices,
                ..
            } => access_card_choices(choices, |choice| {
                access_once::owner_action(*id, digest.clone(), choice)
            }),
            Self::Remote {
                kind: RemoteKind::Access(choices, _),
                qid,
                digest,
                device,
                ..
            } => access_card_choices(choices, |choice| OwnerAction::AnswerRemoteAccess {
                qid: qid.clone(),
                digest: digest.clone(),
                asker: device.clone(),
                choice,
            }),
            // One answer keeps the ordinary Allow Once button.
            Self::Remote {
                kind: RemoteKind::Run(answers),
                ..
            } if answers.len() > 1 => answers.iter().map(|answer| answer.card.clone()).collect(),
            _ => Vec::new(),
        }
    }

    pub(super) fn accepts_values(&self, values: &[SecretValue], allow: bool) -> bool {
        if let Self::Remote {
            kind: RemoteKind::Credential(fields),
            ..
        } = self
            && allow
        {
            return values.len() == fields.len()
                && values.iter().zip(fields).all(|(value, field)| {
                    let text = value.expose().trim();
                    !text.is_empty()
                        && (!field.secret
                            || text.len() >= crate::vault::request_fields::MIN_SECRET_BYTES)
                });
        }
        values.is_empty()
    }

    #[cfg(test)]
    pub(super) fn apply(
        &self,
        action: &OwnerAction,
        epoch: [u8; 32],
        proof: Option<OwnerProof>,
    ) -> Result<(), &'static str> {
        self.apply_answer(action, epoch, proof, Vec::new())
    }

    pub(super) fn apply_answer(
        &self,
        action: &OwnerAction,
        epoch: [u8; 32],
        proof: Option<OwnerProof>,
        values: Vec<SecretValue>,
    ) -> Result<(), &'static str> {
        if let Some(proof) = &proof {
            proof
                .check(action, &epoch)
                .map_err(|error| error.message())?;
        }
        if let Self::Remote {
            source,
            id,
            digest,
            kind,
            ..
        } = self
        {
            let allowed = proof.is_some();
            let result = match kind {
                RemoteKind::Run(answers) => {
                    let answer = source.run(*id).map_err(|_| CHANGED)?;
                    if answer.question().card.digest != *digest {
                        return Err(CHANGED);
                    }
                    let choice = if allowed {
                        signed_choice(answers, action)?
                    } else {
                        RunChoice::Deny
                    };
                    answer.send(choice, proof)
                }
                RemoteKind::Credential(fields) => {
                    use crate::questions::credential_request::{AnswerValue, Choice, SecretText};
                    let answer: CredentialAnswering =
                        source.credential(*id).map_err(|_| CHANGED)?;
                    if answer.request().card.digest != *digest
                        || !self.accepts_values(&values, allowed)
                    {
                        return Err(CHANGED);
                    }
                    let values = fields
                        .iter()
                        .zip(values)
                        .map(|(field, value)| AnswerValue {
                            name: field.name.clone(),
                            value: SecretText::new(value.expose().trim().to_owned()),
                        })
                        .collect();
                    answer.send(
                        if allowed {
                            Choice::Save
                        } else {
                            Choice::Dismiss
                        },
                        values,
                        proof,
                    )
                }
                RemoteKind::Access(..) => {
                    source.access(*id, access_choice(action, allowed)?, proof, epoch)
                }
            };
            return result.map(drop).map_err(|error| match error {
                crate::questions::AnswerError::Expired => "The request expired.",
                crate::questions::AnswerError::AlreadyAnswered => {
                    "The request was already answered."
                }
                crate::questions::AnswerError::Gone | crate::questions::AnswerError::NotOffered => {
                    CHANGED
                }
                crate::questions::AnswerError::AccessLocalReview => {
                    "Not confirmed. Check on the requesting Mac."
                }
                _ => "Apassy could not confirm submission to the requesting Mac.",
            });
        }
        let vault = match self {
            Self::Access { vault, .. } | Self::Mail { vault, .. } | Self::Connect { vault, .. } => {
                vault
            }
            Self::Remote { .. } => return Err(CHANGED),
        };
        let mut guard = vault
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let live = guard
            .as_mut()
            .filter(|v| !v.is_locked() && v.epoch() == epoch)
            .ok_or(LOCKED)?;
        match self {
            Self::Access { id, digest, .. } => {
                let record = live.scoped_access_request(*id).map_err(|_| CHANGED)?;
                if record.state != "open"
                    || &record.card.digest != digest
                    || !live.access_record_live(&record)
                {
                    return Err(CHANGED);
                }
                let choice = access_choice(action, proof.is_some())?;
                if !record.card.card.offers(choice) {
                    return Err(CHANGED);
                }
                access_once::local_answer(live, *id, choice, proof).map_err(|_| CHANGED)
            }
            Self::Mail { queue, task, .. } => apply_mail(live, queue, task, proof),
            Self::Connect { node, request, .. } => {
                drop(guard);
                if !node.pending_connects().contains(request.as_ref()) {
                    return Err(CHANGED);
                }
                if proof.is_some() {
                    node.allow_connect(vault, &request.id).map(drop)
                } else {
                    node.deny_connect(&request.id)
                }
                .map_err(|_| "Apassy could not complete the connection request.")
            }
            Self::Remote { .. } => Err(CHANGED),
        }
    }
}

fn access_card_choices(
    choices: &[Choice],
    action: impl Fn(Choice) -> OwnerAction,
) -> Vec<CardChoice> {
    // One offered duration continues to use the ordinary Allow Once button.
    if choices.len() <= 1 {
        return Vec::new();
    }
    choices
        .iter()
        .map(|&choice| CardChoice {
            label: choice.label().into(),
            detail: if choice == Choice::Today {
                "Until midnight on the requesting Mac".into()
            } else {
                String::new()
            },
            action: action(choice),
        })
        .collect()
}

/// Whether an answer to an access request, or to a run of another computer, allows one use only.
pub(super) fn allows_once(action: &OwnerAction) -> bool {
    if let OwnerAction::AnswerRemoteQuestion { answer, .. } = action {
        return matches!(**answer, OwnerAction::ApproveRun(_));
    }
    matches!(
        action,
        OwnerAction::AllowAccessOnce { .. }
            | OwnerAction::GrantScopedAccess { .. }
            | OwnerAction::AnswerRemoteAccess { .. }
    ) && access_choice(action, true) == Ok(Choice::AllowOnce)
}

fn access_choice(action: &OwnerAction, allowed: bool) -> Result<Choice, &'static str> {
    if !allowed {
        return Ok(Choice::Deny);
    }
    match action {
        OwnerAction::AllowAccessOnce { .. } => Ok(Choice::AllowOnce),
        OwnerAction::GrantScopedAccess { choice, .. }
        | OwnerAction::AnswerRemoteAccess { choice, .. } => Ok(*choice),
        _ => Err(CHANGED),
    }
}

fn access_choices(card: &crate::questions::access_request::Card) -> Vec<Choice> {
    std::iter::once(Choice::AllowOnce)
        .chain(Choice::DURATIONS)
        .filter(|&choice| card.offers(choice))
        .collect()
}

fn access_card(vault: &SharedVault, record: AccessRecord, left: u64) -> LocalCard {
    use RowKind::{Detail, Target as TargetRow};

    let c = record.card.card;
    let choices = access_choices(&c);
    let title = format!("{} asks for {}", c.agent.name, c.item.name);
    let agent_host = match c.agent.host_source {
        HostSource::AgentClaimed => "Host reported by the agent",
        HostSource::MacConnectionLabel => "Connection label",
        HostSource::Unknown => "Host",
    };
    let limited_to_hosts = c.item.delivery == Delivery::Placeholder;
    let request = RequestView {
        agent: c.agent.name.clone(),
        credentials: vec![c.item.name],
        project: c.project.as_ref().map(|project| project.label.clone()),
        folder: c.cwd.clone(),
        effect: c.action.map_or_else(String::new, |action| {
            match action {
                Action::Read => "read",
                Action::Change => "change",
                Action::Deploy => "deploy",
                Action::Delete => "delete",
            }
            .into()
        }),
        production: c.item.environment == Environment::Production,
        environment: match c.item.environment {
            Environment::Development => "Development",
            Environment::Staging => "Staging",
            Environment::Production => "Production",
            Environment::Unconfirmed => "Unconfirmed",
        },
        hosts: c.hosts,
        limited_to_hosts: Some(limited_to_hosts),
        purpose: c.reason,
        ..RequestView::default()
    };
    // The core keeps a request only while its folder gives its project, so the project on the
    // card stands for the folder. The folder and the variable are one click away.
    let mut rows = vec![
        CardRow::new("Folder", c.cwd, TargetRow),
        CardRow::new("Variable", c.item.binding_name, TargetRow),
        CardRow::new("Vault", c.vault_name, Detail),
        CardRow::new("Mac", c.asker.name, Detail),
        CardRow::new("Agent number", c.agent.id, Detail),
        CardRow::new("Item ID", c.item.local_id, Detail),
        CardRow::new("UUID", c.item.uuid, Detail),
        CardRow::new("Revision", c.item.revision, Detail),
        CardRow::new(
            agent_host,
            c.agent.host.as_deref().unwrap_or("Unknown"),
            Detail,
        ),
    ];
    if let Some(project) = c.project {
        rows.push(CardRow::new("Project identity", project.key, TargetRow));
    }
    let facts = vec![
        if limited_to_hosts {
            "Apassy supplies the credential only to the listed hosts and ports while access is active."
        } else {
            "The process gets the real value. The listed destinations do not limit its network access."
        }
        .into(),
        "Apassy checks each command and can ask you again.".into(),
    ];
    let digest = record.card.digest;
    let action = OwnerAction::AllowAccessOnce {
        request_id: record.id,
        digest: digest.clone(),
    };
    let target = Target::Access {
        vault: Arc::clone(vault),
        id: record.id,
        digest,
        choices,
    };
    (
        card("access", title, facts, action, left),
        target,
        CardContent {
            request: Some(request),
            rows,
            // Why the owner cannot allow it here.
            warnings: c.local_review_reason.into_iter().collect(),
            ..CardContent::default()
        },
    )
}

fn mail_card(
    vault: &SharedVault,
    queue: &Arc<ApprovalQueue>,
    task: MailTaskSnapshot,
    agent_name: Option<&str>,
) -> LocalCard {
    use RowKind::{Detail, Recipient, Value};

    let mut rows = vec![CardRow::new("From", &task.account.sender, RowKind::Target)];
    rows.extend(
        task.draft
            .recipients
            .iter()
            .enumerate()
            .map(|(index, recipient)| {
                CardRow::new(if index == 0 { "To" } else { "" }, recipient, Recipient)
            }),
    );
    rows.extend([
        CardRow::new("Subject", &task.draft.subject, Value),
        CardRow::new("Purpose", &task.draft.purpose, Value),
        CardRow::new("Task ID", &task.id, Detail),
        CardRow::new("Agent number", task.binding.agent_id.to_string(), Detail),
        CardRow::new("Project identity", &task.binding.project_key, Detail),
        CardRow::new("Item ID", task.draft.item_id.to_string(), Detail),
        CardRow::new("Revision", task.binding.item_revision.to_string(), Detail),
        CardRow::new("Task context", &task.binding.context_id, Detail),
        CardRow::new(
            "SMTP endpoint",
            format!("{}:{}", task.account.host, task.account.port),
            Detail,
        ),
        CardRow::new("Account", &task.account.user, Detail),
    ]);
    let facts = vec![
        format!("Lifetime: {} minutes from proposal. The task ends when the vault locks.", task.draft.ttl_minutes),
        "One send attempt per recipient. Apassy does not retry an unknown result. Attachments are not permitted.".into(),
        "Allow lets Apassy decide each send. This action does not send mail.".into(),
    ];
    let content = CardContent {
        rows,
        mail_body: Some(task.draft.body.clone()),
        ..CardContent::default()
    };
    (
        card(
            "mail",
            format!("{} asks to send mail", agent_name.unwrap_or("An agent")),
            facts,
            task.owner_action(),
            task.remaining_seconds,
        ),
        Target::Mail {
            vault: Arc::clone(vault),
            queue: Arc::clone(queue),
            task: Box::new(task),
        },
        content,
    )
}

fn apply_mail(
    vault: &mut Vault,
    queue: &ApprovalQueue,
    task: &MailTaskSnapshot,
    proof: Option<OwnerProof>,
) -> Result<(), &'static str> {
    let registry = queue.mail_tasks();
    let current = registry
        .snapshot(&task.id, &task.binding)
        .map_err(|_| CHANGED)?;
    if current.state != MailTaskState::Pending
        || current.digest != task.digest
        || current.remaining_seconds == 0
    {
        return Err(CHANGED);
    }
    let epoch = vault.epoch();
    if let Some(proof) = proof {
        if !vault
            .details(task.draft.item_id)
            .is_ok_and(|details| details.summary.revision == task.binding.item_revision)
        {
            return Err("The mail task credential changed. Review a new task.");
        }
        registry
            .activate(&task.id, &epoch, proof)
            .map_err(|_| CHANGED)?;
        if record_mail_task_review(vault, task, true).is_err() {
            if registry.revoke(&task.id, &epoch).is_err() {
                return Err("Apassy could not record the mail task decision or revoke the task.");
            }
            return Err("Apassy revoked the mail task because it could not record the decision.");
        }
    } else {
        registry.deny(&task.id, &epoch).map_err(|_| CHANGED)?;
        record_mail_task_review(vault, task, false)
            .map_err(|_| "Apassy denied the mail task but could not record the decision.")?;
    }
    Ok(())
}

fn connect_card(
    vault: &SharedVault,
    node: &Arc<Node>,
    request: PendingConnect,
    now: u64,
) -> LocalCard {
    let client_name = connect_name(&request);
    let rows = vec![
        CardRow::new("Match code", &request.code, RowKind::Target),
        CardRow::new("Mac", crate::sync::device_name(), RowKind::Value),
    ];
    let facts = vec![
        "Check that the code matches the code on the browser page.".into(),
        connect_returns_to(&request.redirect_host),
    ];
    let action = OwnerAction::AllowConnect {
        id: request.id.clone(),
        client_name: client_name.clone(),
        code: request.code.clone(),
        redirect_host: request.redirect_host.clone(),
    };
    (
        card(
            "connect",
            format!("Connect {client_name}"),
            facts,
            action,
            request.expires_at - now,
        ),
        Target::Connect {
            vault: Arc::clone(vault),
            node: Arc::clone(node),
            request: Box::new(request),
        },
        CardContent {
            rows,
            ..CardContent::default()
        },
    )
}

fn remote_run_card(source: AnswerSource, remote: RemoteQuestion, left: u64) -> LocalCard {
    let answers = run_answers(&remote.question);
    let action = answers
        .first()
        .map_or(OwnerAction::OpenCliSession, |answer| {
            answer.card.action.clone()
        });
    let device = remote.asker().to_owned();
    let automatic = run_starts_automatically(
        !answers.is_empty(),
        &remote.question.card,
        &remote.question.run.question,
    );
    let card = remote.question.card;
    let target = Target::Remote {
        source,
        id: remote.id,
        qid: card.qid.clone(),
        digest: card.digest.clone(),
        device,
        kind: RemoteKind::Run(answers),
        automatic,
    };
    let request = remote_run_request(&card, &remote.question.run.question);
    let rows = remote_run_rows(&card);
    (
        self::card(
            "remote",
            format!("{} requests execution", card.run.agent),
            vec!["The requesting Mac checks this answer before the command can run.".into()],
            action,
            left,
        ),
        target,
        CardContent {
            request: Some(request),
            rows,
            ..CardContent::default()
        },
    )
}

/// The choice that this Mac signs after the owner check of `action`: the answer of exactly
/// that action, and no other.
fn signed_choice(answers: &[RunAnswer], action: &OwnerAction) -> Result<RunChoice, &'static str> {
    answers
        .iter()
        .find(|answer| answer.card.action == *action)
        .map(|answer| answer.choice.clone())
        .ok_or(CHANGED)
}

/// The approving answers to a run of another computer that its question offers: the one-time
/// answer first, then the label of the credential without a confirmed environment, or the
/// remembered answer for the project (ADR 0025, ADR 0048). The asking computer checks each
/// signed answer against its own question again. A cloud run has only the one-time answer, and
/// a delete is never remembered. A credential without a confirmed environment asks again
/// whatever the project answer is, so its run has the labels only.
fn run_answers(question: &OpenedQuestion) -> Vec<RunAnswer> {
    use crate::broker::action_kind::ActionKind;

    let info = &question.run.question;
    let answer = |choice: RunChoice, label: String, detail: String| {
        let action = choice
            .valid_for(info)
            .then(|| remote_owner_action(question, &choice))
            .flatten()?;
        Some(RunAnswer {
            choice,
            card: CardChoice {
                label,
                detail,
                action,
            },
        })
    };
    let Some(once) = [RunChoice::ApproveOnce, RunChoice::Approve]
        .into_iter()
        .find_map(|choice| answer(choice, "Allow Once".into(), String::new()))
    else {
        return Vec::new();
    };
    let mut answers = vec![once];
    if is_cloud_run(&question.card, info) {
        return answers;
    }
    // The answer labels the first unconfirmed credential only, so the text names it.
    if let Some(item) = info.classifiable_item() {
        for (choice, environment) in [
            (RunChoice::ApproveAsDevelopment, "Development"),
            (RunChoice::ApproveAsProduction, "Production"),
        ] {
            answers.extend(answer(
                choice,
                format!("As {environment}"),
                format!(
                    "Marks “{}” as a {} credential.",
                    item.name,
                    environment.to_lowercase()
                ),
            ));
        }
    }
    if let Some(project) = info
        .project
        .as_ref()
        .filter(|_| info.action != ActionKind::Delete && info.classifiable_item().is_none())
    {
        let place = &project.label;
        // The words of the headline of the card.
        let (what, live) = match info.action {
            ActionKind::Read => ("read data", "read live data"),
            ActionKind::Change => ("change data", "change live data"),
            ActionKind::Deploy => ("deploy", "deploy to production"),
            ActionKind::Delete => ("delete data", "delete live data"),
        };
        // `save_answer` of the asking computer: a project answer skips each production
        // credential, and a production allowance is a project answer for every other one.
        let names = |production: bool| {
            quoted_names(
                info.items
                    .iter()
                    .filter(|item| item.production == production)
                    .map(|item| item.name.as_str()),
            )
        };
        let project_key = project.key.clone();
        // The panel shows the text again beside the owner check, so it names the whole reach:
        // the agents, the project, the kind of action and each credential. The answer also
        // covers later commands without a visible host, so the text promises no more than the
        // asking computer checks.
        let unasked = names(false).map(|names| {
            format!("{what} with {names} without asking. A new host in the command still asks.")
        });
        let checked = names(true).map(|names| {
            let also = unasked
                .as_ref()
                .map(|unasked| format!(" They can also {unasked}"))
                .unwrap_or_default();
            format!("Every agent in {place} can {live} with {names}. Apassy still checks each run.{also}")
        });
        let project_answer = RunChoice::ApproveInProject {
            action: info.action,
            project_key: project_key.clone(),
        };
        let allowance = RunChoice::AllowProduction {
            action: info.action,
            project_key,
        };
        for (choice, reach) in [
            (
                project_answer,
                unasked.map(|unasked| format!("Every agent in {place} can {unasked}")),
            ),
            (allowance, checked),
        ] {
            // The owner must be able to read all of it. A text over the limit would also take
            // Allow Once from the card.
            if let Some(reach) = reach.filter(|reach| fits_display(reach)) {
                answers.extend(answer(choice, "Always".into(), reach));
            }
        }
    }
    answers
}

/// `“A”`, `“A” and “B”`, or `“A”, “B” and “C”`. `None` without a name.
fn quoted_names<'a>(names: impl Iterator<Item = &'a str>) -> Option<String> {
    let mut names: Vec<_> = names.map(|name| format!("“{name}”")).collect();
    let last = names.pop()?;
    Some(if names.is_empty() {
        last
    } else {
        format!("{} and {last}", names.join(", "))
    })
}

/// Whether the card of a run from another computer starts its owner check by itself: when
/// the card offers Allow and the run is no cloud run (owner decision 2026-12-18, "zostaw
/// kliknięcie tylko dla agentów z chmury"; ADR 0030). The check answers as a click on Allow
/// would. A run with a credential without a confirmed environment waits for a click (owner
/// decision 2026-12-30): a touch would allow once and label nothing, so the same question
/// would come back. The panel of a local run has the same rule.
fn run_starts_automatically(
    can_allow: bool,
    card: &crate::questions::envelope::Card,
    run: &crate::broker::approvals::QuestionInfo,
) -> bool {
    can_allow && !is_cloud_run(card, run) && run.classifiable_item().is_none()
}

/// A run of a cloud agent, as far as this computer can tell. A card v2 names the kind of
/// reason; a card v1, which every Mac publishes now, does not. A cloud run has no folder of
/// the asking computer: its card shows a fixed label there (`CloudContext::card_cwd`,
/// which starts with `CLOUD_CARD_CWD_START`), and an older one showed the root. The folder
/// of a local run is an absolute path, or empty for a connector operation of a local agent
/// (`apassy_use_credential`, a mail task); both start by themselves.
fn is_cloud_run(
    card: &crate::questions::envelope::Card,
    run: &crate::broker::approvals::QuestionInfo,
) -> bool {
    use crate::broker::CLOUD_CARD_CWD_START;
    use crate::broker::route_diagnostics::ReasonKind;
    run.reason == ReasonKind::CloudAgent
        || card.reason_kind() == Some(ReasonKind::CloudAgent)
        || card.run.cwd.starts_with(CLOUD_CARD_CWD_START)
        || card.run.cwd == "/"
}

fn remote_run_request(
    card: &crate::questions::envelope::Card,
    run: &crate::broker::approvals::QuestionInfo,
) -> RequestView {
    let uses_credentials = !card.question.item_ids.is_empty();
    let author = effect::author(&card.run.command, &card.run.cwd, uses_credentials);
    let (purpose, note) = author.split(&card.run.purpose, &card.run.agent_request);
    RequestView {
        agent: card.run.agent.clone(),
        cloud: is_cloud_run(card, run),
        credentials: card
            .question
            .items
            .iter()
            .map(|item| item.name.clone())
            .collect(),
        project: card
            .question
            .project
            .as_ref()
            .map(|project| project.label.clone()),
        folder: card.run.cwd.clone(),
        effect: effect::of_run(
            &card.run.command,
            &card.run.cwd,
            uses_credentials,
            &card.question.action,
        )
        .into(),
        production: card.question.production
            || card.question.items.iter().any(|item| item.production),
        hosts: effect::destinations(&card.run.command),
        why: card.question.why.clone(),
        purpose: purpose.into(),
        purpose_is_mixed: author == effect::Author::Both,
        note: note.into(),
        command: Some(escaped_command(&card.run.command)),
        ..RequestView::default()
    }
}

/// The rows of a run of another computer that its request does not show.
fn remote_run_rows(card: &crate::questions::envelope::Card) -> Vec<CardRow> {
    let mut rows = vec![CardRow::new("Folder", &card.run.cwd, RowKind::Value)];
    if !card.run.env_names.is_empty() {
        rows.push(CardRow::new(
            "Variables",
            card.run.env_names.join(", "),
            RowKind::Value,
        ));
    }
    if !card.run.agent_request.is_empty() && !card.run.purpose.trim().is_empty() {
        rows.push(CardRow::new(
            "Reason from the agent",
            &card.run.agent_request,
            RowKind::Value,
        ));
    }
    if let Some(project) = &card.question.project {
        rows.push(CardRow::new(
            "Project identity",
            &project.key,
            RowKind::Detail,
        ));
    }
    rows
}

fn remote_credential_card(source: AnswerSource, remote: RemoteCredential, left: u64) -> LocalCard {
    let action = remote.owner_action();
    let device = remote.asker().to_owned();
    let c = remote.card.card;
    use RowKind::{Origin, Target as TargetRow, Value};
    let title = format!("{} requests {}", c.agent.name, c.name);
    let mut rows = vec![
        CardRow::new("Credential", &c.name, TargetRow),
        CardRow::new("Project", c.project, Value),
        CardRow::new("Purpose from the agent", c.purpose, Value),
        CardRow::new("Source from the agent", c.where_to_get, Value),
    ];
    if let Some(domain) = c.where_domain {
        rows.push(CardRow::new("Domain", domain, Origin));
    }
    (
        card("remote", title, Vec::new(), action, left),
        Target::Remote {
            source,
            id: remote.id,
            qid: c.qid,
            digest: remote.card.digest,
            device,
            kind: RemoteKind::Credential(c.fields.clone()),
            automatic: false,
        },
        CardContent {
            rows,
            credential_fields: c.fields,
            ..CardContent::default()
        },
    )
}

fn remote_access_card(
    vault: &SharedVault,
    source: AnswerSource,
    remote: RemoteAccess,
    left: u64,
) -> LocalCard {
    let state = match remote.answer_state {
        RemoteAccessAnswerState::Submitting => RemoteAccessAnswerState::Open,
        state => state,
    };
    let choices = if state == RemoteAccessAnswerState::Open {
        access_choices(&remote.card.card)
    } else {
        Vec::new()
    };
    let action = remote.owner_action(Choice::AllowOnce);
    let target = Target::Remote {
        source,
        id: remote.id,
        qid: remote.card.card.qid.clone(),
        digest: remote.card.digest.clone(),
        device: remote.card.card.asker.name.clone(),
        kind: RemoteKind::Access(choices, state),
        automatic: false,
    };
    let status = match state {
        RemoteAccessAnswerState::Open | RemoteAccessAnswerState::Submitting => {
            "The requesting Mac checks and applies this answer."
        }
        RemoteAccessAnswerState::Sent => "Sent. Waiting for the requesting Mac to confirm.",
        RemoteAccessAnswerState::LocalReview => "Not confirmed. Check on the requesting Mac.",
    };
    let (mut card, _, mut content) = access_card(
        vault,
        AccessRecord {
            id: remote.id,
            epoch: [0; 32],
            card: remote.card,
            state: "open".into(),
            cancelled: false,
            receipt: None,
            envelope: None,
        },
        left,
    );
    card.action = action;
    card.fresh = true;
    // Only a state that needs the owner stands out. The rule of an open request is a detail.
    if state == RemoteAccessAnswerState::Open {
        card.facts.push(status.into());
    } else {
        content.warnings.push(status.into());
    }
    (card, target, content)
}

fn card(
    source: &'static str,
    title: String,
    facts: Vec<String>,
    action: OwnerAction,
    left: u64,
) -> Card {
    Card {
        source,
        title,
        facts,
        fresh: action.needs_fresh_local_check(),
        action,
        deadline: Instant::now() + Duration::from_secs(left),
        peer_gone: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::broker::mail_tasks::{MailTaskAccount, MailTaskBinding, MailTaskDraft};
    use crate::contracts::CredentialKind;
    use crate::questions::access_request::{Action, Scope};
    use crate::vault::{Field, ItemDraft, SecretValue};
    use std::sync::Mutex;

    #[test]
    fn a_remote_run_starts_by_itself_unless_it_is_a_cloud_run() {
        use crate::broker::route_diagnostics::ReasonKind;
        use crate::questions::envelope::Card;
        let card = |cwd: &str, project: &str| {
            let json = format!(
                r#"{{"v":1,"qid":"q","asker":{{"device":"d","name":"n"}},"created_at":1,"run":{{"id":"1","agent":"a","command":["ls"],"cwd":{cwd},"env_names":[],"purpose":"","risk":"","user_request":"","request_source":"","agent_request":"","remember":null}},"question":{{"id":"1","item_ids":[],"items":[],"project":{project},"action":"read","production":false,"why":"","valid_answers":["once"]}},"digest":"x"}}"#,
                cwd = serde_json::to_string(cwd).unwrap(),
            );
            Card::parse(json.as_bytes()).unwrap()
        };
        let project = r#"{"key":"k","label":"apassy"}"#;
        let local = card("/Users/owner/Dev/apassy", project);
        let local_run = local.to_run().unwrap();
        let cloud_label = card("(the cloud agent, not on this Mac)", "null");
        let linux_cloud_label = card("(the cloud agent, not on this computer)", "null");
        // A connector operation of a local agent has no folder.
        let no_folder = card("", "null");
        let root = card("/", "null");
        // Every Mac publishes card v1. A card v2 names the kind of reason.
        let mut cloud_reason = local_run.clone();
        cloud_reason.question.reason = ReasonKind::CloudAgent;
        let v2_cloud = Card::from_run_with_version("q", "d", "n", 1, &cloud_reason, 2);
        let mut hook_reason = local_run.clone();
        hook_reason.question.reason = ReasonKind::HookFlags;
        let v2_local = Card::from_run_with_version("q", "d", "n", 1, &hook_reason, 2);
        for (case, can_allow, card, expected) in [
            ("a local run of card v1", true, &local, true),
            ("a local run of card v2", true, &v2_local, true),
            ("a local connector operation", true, &no_folder, true),
            ("no Allow", false, &local, false),
            (
                "the fixed folder label of a cloud run",
                true,
                &cloud_label,
                false,
            ),
            (
                "the label of a cloud run on Linux",
                true,
                &linux_cloud_label,
                false,
            ),
            ("the root folder", true, &root, false),
            ("a card v2 that names a cloud run", true, &v2_cloud, false),
        ] {
            let run = card.to_run().unwrap();
            assert_eq!(
                run_starts_automatically(can_allow, card, &run.question),
                expected,
                "{case}"
            );
        }
        // The run itself can say that it is a cloud run.
        let mut run = local_run;
        run.question.reason = ReasonKind::CloudAgent;
        assert!(!run_starts_automatically(true, &local, &run.question));
        // A credential without a confirmed environment needs an answer with a label.
        let unlabeled = remote_question(
            &[("Token", false, false), ("New token", true, true)],
            crate::broker::action_kind::ActionKind::Change,
            "/tmp/shop",
            &[crate::broker::approvals::AnswerKind::Once],
        );
        assert!(!run_starts_automatically(
            true,
            &unlabeled.card,
            &unlabeled.run.question
        ));
    }

    /// A question of another computer: `items` are (name, production, unconfirmed).
    fn remote_question(
        items: &[(&str, bool, bool)],
        action: crate::broker::action_kind::ActionKind,
        cwd: &str,
        offered: &[crate::broker::approvals::AnswerKind],
    ) -> OpenedQuestion {
        use crate::broker::approvals::{PendingRun, QuestionInfo, QuestionItem};
        let items: Vec<_> = items
            .iter()
            .zip(1..)
            .map(|(&(name, production, unconfirmed), item_id)| QuestionItem {
                item_id,
                name: name.into(),
                production,
                unconfirmed,
                always_ask: false,
            })
            .collect();
        let run = PendingRun {
            id: 7,
            agent: "Synthetic agent".into(),
            command: vec!["npm".into(), "run".into(), "report".into()],
            cwd: cwd.into(),
            env_names: vec!["API_TOKEN".into()],
            purpose: "Read the report.".into(),
            risk: String::new(),
            user_request: "Read the report.".into(),
            request_source: "from the agent".into(),
            agent_request: String::new(),
            remember: None,
            question: QuestionInfo {
                id: 7,
                item_ids: items.iter().map(|item| item.item_id).collect(),
                project: Some(crate::broker::project::Project {
                    key: "/tmp/shop/.git".into(),
                    label: "shop".into(),
                    root: "/tmp/shop".into(),
                }),
                action,
                production: items.iter().any(|item| item.production),
                items,
                valid_answers: offered.to_vec(),
                ..QuestionInfo::default()
            },
        };
        let card = crate::questions::envelope::Card::from_run("q", "mini", "Mac mini", 1, &run);
        OpenedQuestion {
            team_id: "team".into(),
            record: crate::questions::client::QuestionRecord {
                qid: "q".into(),
                seq: 1,
                to: "member".into(),
                from_device_id: 1,
                from_device_name: "Mac mini".into(),
                key_id: "key".into(),
                nonce: String::new(),
                ciphertext: String::new(),
                created_at: 1,
                expires_at: 301,
                state: "open".into(),
                settled_at: None,
                settle: None,
            },
            run: card.to_run().unwrap(),
            card,
            asker: crate::vault::TrustedDevice {
                uuid: "mini".into(),
                name: "Mac mini".into(),
                kind: crate::vault::TrustedDeviceKind::Mac,
                relay_devices: BTreeMap::new(),
                sign_key: Vec::new(),
                answer_key: None,
                created_at: 1,
                updated_at: 1,
                updated_by: String::new(),
            },
        }
    }

    /// The card has each approving answer that the question of the other computer offers, the
    /// one-time answer first, and nothing that it does not offer.
    #[test]
    fn a_remote_run_card_has_the_answers_that_its_question_offers() {
        use crate::broker::action_kind::ActionKind::{self, Change, Delete, Deploy, Read};
        use crate::broker::approvals::AnswerKind::{self, InProject, Once, Production};
        let shop = "/tmp/shop";
        let cloud = "(the cloud agent, not on this Mac)";
        let known = ("Token", false, false);
        let live = ("Live key", true, false);
        let unknown = ("New token", false, true);
        type Case<'a> = (
            &'a str,
            &'a [(&'a str, bool, bool)],
            ActionKind,
            &'a str,
            &'a [AnswerKind],
            &'a [&'a str],
        );
        let cases: &[Case] = &[
            (
                "only once",
                &[known],
                Change,
                shop,
                &[Once],
                &["approve_once"],
            ),
            (
                "a project answer",
                &[known],
                Change,
                shop,
                &[Once, InProject(Change)],
                &["approve_once", "approve_in_project"],
            ),
            (
                "an allowance for production",
                &[live],
                Deploy,
                shop,
                &[Once, Production(Deploy)],
                &["approve_once", "allow_production"],
            ),
            (
                "a credential without a confirmed environment",
                &[known, unknown],
                Change,
                shop,
                &[Once],
                &[
                    "approve_once",
                    "approve_as_development",
                    "approve_as_production",
                ],
            ),
            (
                "a project answer that would ask again for the unlabeled credential",
                &[known, unknown],
                Change,
                shop,
                &[Once, InProject(Change)],
                &[
                    "approve_once",
                    "approve_as_development",
                    "approve_as_production",
                ],
            ),
            (
                "an answer for another kind of action",
                &[known],
                Change,
                shop,
                &[Once, InProject(Read)],
                &["approve_once"],
            ),
            (
                "a delete",
                &[known],
                Delete,
                shop,
                &[Once, InProject(Delete)],
                &["approve_once"],
            ),
            (
                "a cloud agent",
                &[unknown],
                Change,
                cloud,
                &[Once, InProject(Change)],
                &["approve_once"],
            ),
            (
                "no one-time answer",
                &[unknown],
                Change,
                shop,
                &[InProject(Change)],
                &[],
            ),
        ];
        for (case, items, action, cwd, offered, expected) in cases {
            let question = remote_question(items, *action, cwd, offered);
            let answers = run_answers(&question);
            let kinds: Vec<_> = answers.iter().map(|answer| answer.choice.kind()).collect();
            assert_eq!(&kinds, expected, "{case}");
            for (index, answer) in answers.iter().enumerate() {
                assert!(answer.choice.valid_for(&question.run.question), "{case}");
                assert_eq!(
                    Some(&answer.card.action),
                    remote_owner_action(&question, &answer.choice).as_ref(),
                    "{case}"
                );
                // Only the one-time answer can start by itself, and every answer needs its
                // own fresh owner check.
                assert_eq!(allows_once(&answer.card.action), index == 0, "{case}");
                assert!(answer.card.action.needs_fresh_local_check(), "{case}");
            }
        }
        // A label names the one credential that it changes, and a lasting answer its reach.
        let label = run_answers(&remote_question(&[known, unknown], Change, shop, &[Once]));
        assert_eq!(label[1].card.label, "As Development");
        assert_eq!(
            label[1].card.detail,
            "Marks “New token” as a development credential."
        );
        let production = run_answers(&remote_question(
            &[live],
            Deploy,
            shop,
            &[Once, Production(Deploy)],
        ));
        assert_eq!(
            production[1].card.detail,
            "Every agent in shop can deploy to production with “Live key”. Apassy still checks each run."
        );
        let project = run_answers(&remote_question(
            &[known],
            Change,
            shop,
            &[Once, InProject(Change)],
        ));
        assert_eq!(project[1].card.label, "Always");
        assert_eq!(
            project[1].card.detail,
            "Every agent in shop can change data with “Token” without asking. A new host in the command still asks."
        );
        // A lasting answer names every credential that it covers.
        let several = run_answers(&remote_question(
            &[known, ("Second", false, false), ("Third", false, false)],
            Read,
            shop,
            &[Once, InProject(Read)],
        ));
        assert_eq!(
            several[1].card.detail,
            "Every agent in shop can read data with “Token”, “Second” and “Third” without asking. A new host in the command still asks."
        );
        // A project answer saves nothing for a production credential, and an allowance is a
        // project answer for each other credential.
        let skipped = run_answers(&remote_question(
            &[known, live],
            Change,
            shop,
            &[Once, InProject(Change)],
        ));
        assert_eq!(
            skipped[1].card.detail,
            "Every agent in shop can change data with “Token” without asking. A new host in the command still asks."
        );
        let mixed = run_answers(&remote_question(
            &[known, live],
            Change,
            shop,
            &[Once, Production(Change)],
        ));
        assert_eq!(
            mixed[1].card.detail,
            "Every agent in shop can change live data with “Live key”. Apassy still checks each run. They can also change data with “Token” without asking. A new host in the command still asks."
        );
        // A reach that the panel cannot show in full is not offered, and once stays.
        let name = "n".repeat(128);
        let many = run_answers(&remote_question(
            &[(name.as_str(), false, false); 16],
            Change,
            shop,
            &[Once, InProject(Change)],
        ));
        assert_eq!(many.len(), 1);
        assert!(allows_once(&many[0].card.action));
    }

    /// Allow and the automatic check mean once. A label or a lasting answer needs a click, and
    /// this Mac signs exactly the answer of the owner check.
    #[test]
    fn a_remote_run_card_allows_once_unless_the_owner_picks_another_answer() {
        use crate::broker::action_kind::ActionKind::Change;
        use crate::broker::approvals::AnswerKind::{InProject, Once};
        for (items, offered, count) in [
            (("Token", false, false), &[Once][..], 0),
            (("Token", false, false), &[Once, InProject(Change)][..], 2),
            (("New token", true, true), &[Once][..], 3),
        ] {
            let question = remote_question(&[items], Change, "/tmp/shop", offered);
            let (card, target, _) = remote_run_card(
                AnswerSource::gone(),
                RemoteQuestion {
                    id: 7,
                    question,
                    sent: None,
                },
                60,
            );
            assert!(card.fresh && target.can_allow());
            // A touch must not skip the label of a new credential.
            assert_eq!(target.starts_automatically(), !items.2);
            assert!(allows_once(&card.action));
            let choices = target.choices();
            assert_eq!(choices.len(), count);
            let once: Vec<_> = choices.iter().map(|c| allows_once(&c.action)).collect();
            assert_eq!(once.iter().filter(|once| **once).count(), count.min(1));
            assert!(once.first().is_none_or(|once| *once));
            let Target::Remote {
                kind: RemoteKind::Run(answers),
                ..
            } = &target
            else {
                panic!("a run card");
            };
            for answer in answers {
                assert_eq!(
                    signed_choice(answers, &answer.card.action),
                    Ok(answer.choice.clone())
                );
            }
            assert_eq!(
                signed_choice(answers, &OwnerAction::OpenCliSession),
                Err(CHANGED)
            );
        }
    }

    fn draft(title: &str) -> ItemDraft {
        ItemDraft {
            title: title.into(),
            kind: CredentialKind::ApiKey,
            notes: String::new(),
            tags: vec![],
            fields: vec![Field {
                name: "token".into(),
                value: SecretValue::new("synthetic-cards-test-token".into()),
                secret: true,
            }],
        }
    }

    fn vault(dir: &std::path::Path) -> Vault {
        let passphrase = "Synthetic local card passphrase";
        let mut vault = Vault::create(&dir.join("cards.apassy"), passphrase).unwrap();
        vault.unlock(passphrase).unwrap();
        vault
    }

    #[test]
    fn access_answer_rechecks_a_cancelled_request() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = vault(dir.path());
        let item = vault.add(draft("Test credential")).unwrap().id;
        vault.set_env_binding(item, "API_TOKEN", "token").unwrap();
        let (agent, _) = vault.register_agent("Test agent").unwrap();
        vault.set_agent_sees_all(agent.id, true).unwrap();
        let response = access_once::create(
            &mut vault,
            &agent,
            item,
            "Review test access",
            dir.path().to_str(),
            &Scope {
                action: Action::Delete,
                hosts: vec!["api.example.test".into()],
            },
        );
        assert!(response.ok, "{response:?}");
        let id = response.result.unwrap()["request_id"].as_u64().unwrap();
        let record = vault
            .open_access_requests_for_panel()
            .unwrap()
            .pop()
            .unwrap();
        assert!(Vault::access_record_path_live(&record));
        let epoch = vault.epoch();
        let vault = Arc::new(Mutex::new(Some(vault)));
        let (card, target, content) = access_card(&vault, record, 60);
        assert!(card.fresh);
        assert!(target.starts_automatically());
        let request = content.request.as_ref().unwrap();
        assert_eq!(request.effect, "delete");
        assert_eq!(request.environment, "Unconfirmed");
        assert!(!request.production);
        assert!(!request.hosts.is_empty());
        // The folder and the variable are details; the panel still shows them in full.
        assert_eq!(content.rows[0].label, "Folder");
        assert_eq!(content.rows[1].label, "Variable");
        assert!(content.warnings.is_empty());
        let proof = OwnerProof::issue_for_test(card.action.clone(), epoch, Instant::now());
        vault
            .lock()
            .unwrap()
            .as_mut()
            .unwrap()
            .cancel_scoped_access_request(agent.id, id)
            .unwrap();
        assert_eq!(target.apply(&card.action, epoch, Some(proof)), Err(CHANGED));
        let guard = vault.lock().unwrap();
        let status = guard.as_ref().unwrap().access_status(agent.id, id).unwrap();
        assert_eq!(status.state, "invalidated");
        assert_eq!(status.permit, "unavailable");
    }

    #[test]
    fn ten_long_destinations_and_review_cards_keep_the_exact_rust_json() {
        use super::super::{CardDesk, Pending, Status};
        use std::sync::atomic::AtomicBool;

        let dir = tempfile::tempdir().unwrap();
        let mut vault = vault(dir.path());
        let item = vault.add(draft("Warehouse credential")).unwrap().id;
        vault.set_env_binding(item, "API_TOKEN", "token").unwrap();
        let (agent, _) = vault.register_agent("Inventory agent").unwrap();
        vault.set_agent_sees_all(agent.id, true).unwrap();
        let label = "w".repeat(57);
        let mut hosts: Vec<_> = (0..9)
            .map(|index| format!("edge-{index}.{label}.{label}.{label}.{label}.test:8443"))
            .collect();
        hosts.push("zz-real.example.test:8443".into());
        assert!(hosts.join(", ").len() > 2_000);
        let response = access_once::create(
            &mut vault,
            &agent,
            item,
            "Remove the previous import.\nAction: Read",
            dir.path().to_str(),
            &Scope {
                action: Action::Delete,
                hosts: hosts.clone(),
            },
        );
        assert!(response.ok, "{response:?}");
        let mut record = vault
            .open_access_requests_for_panel()
            .unwrap()
            .pop()
            .unwrap();
        // Keep only synthetic display data in the optional render artifact.
        record.card.card.cwd = "/example/work/demo\nAction: Read".into();
        let epoch = vault.epoch();
        let vault = Arc::new(Mutex::new(Some(vault)));
        let (desk, _) = CardDesk::fake();
        desk.set_epoch(Some(epoch));
        let local_json = |(card, target, content): LocalCard| {
            let pending = desk.state().insert(Pending {
                card,
                choices: Vec::new(),
                local: Some(target),
                content,
                auto_started: AtomicBool::new(false),
                epoch,
                status: Mutex::new(Status::Waiting),
            });
            let snapshot = serde_json::to_value(desk.snapshot()).unwrap();
            assert_eq!(snapshot["questions"].as_array().unwrap().len(), 1);
            pending.finish(super::super::CardEnd::Denied, None);
            snapshot["questions"][0].clone()
        };
        let access = local_json(access_card(&vault, record, 60));
        let request = &access["request"];
        assert_eq!(request["hosts"], serde_json::json!(hosts));
        assert_eq!(request["effect"], "delete");
        assert_eq!(request["agent"], "Inventory agent");
        assert_eq!(request["credentials"][0], "Warehouse credential");
        assert_eq!(request["limited_to_hosts"], false);
        // The agent cannot put a line of its own on the card.
        let purpose = request["purpose"].as_str().unwrap();
        assert!(purpose.starts_with("Remove the previous import.") && !purpose.contains('\n'));
        assert!(
            access["rows"][0]["value"]
                .as_str()
                .unwrap()
                .contains(r"\u{a}Action: Read")
        );
        assert_eq!(access["can_allow"], true);
        // The panel folds ten destinations, so the owner opens them before Allow.
        assert_eq!(access["auto_start"], false);

        let batch = card(
            "cli",
            "Approve a batch of credentials".into(),
            (1..=40)
                .map(|i| format!("Credential {i:02} · staging.example.test"))
                .collect(),
            OwnerAction::OpenCliSession,
            60,
        );
        let batch_ticket = desk.post(batch);
        let batch = serde_json::to_value(desk.snapshot()).unwrap()["questions"][0].clone();
        assert_eq!(batch["facts"].as_array().unwrap().len(), 40);
        assert_eq!(batch["auto_start"], false);
        drop(batch_ticket);

        let remote_envelope: crate::questions::envelope::Card = serde_json::from_value(serde_json::json!({
            "v": 2, "qid": "example-request", "created_at": 1, "digest": "",
            "asker": {"device": "example-device", "name": "Office Mac"},
            "run": {
                "id":"42", "agent":"Inventory agent",
                "command":["example", "publish now", "", "a\tb\nc", "slash\\n", "\"quoted\"", "a\u{202e}b"],
                "cwd":"/example/imports", "env_names":[], "purpose":"Publish the inventory update.",
                "risk":"high", "user_request":"", "request_source":"agent", "remember":null,
                "agent_request":"Publish warehouse data.\nAction: Read"
            },
            "question":{
                "id":"42", "item_ids":["12"], "items":[{
                    "item_id":"12", "name":"Warehouse credential", "production":true,
                    "unconfirmed":false, "always_ask":false
                }],
                "project":{"key":"synthetic-project-key", "label":"Warehouse"},
                "action":"Write", "production":true, "why":"This uses a production credential.",
                "valid_answers":["approve","deny"]
            }
        }))
        .unwrap();
        let run = remote_envelope.to_run();
        let question = run.map(|run| run.question).unwrap_or_default();
        let mut request = remote_run_request(&remote_envelope, &question);
        request.render();
        let mut rows = remote_run_rows(&remote_envelope);
        rows.iter_mut().for_each(CardRow::render);
        let remote = serde_json::json!({"request": request, "rows": rows});
        assert_eq!(
            remote["request"]["command"],
            r#"example "publish now" "" "a\tb\nc" "slash\\n" "\"quoted\"" "a\u{202e}b""#
        );
        assert_eq!(remote["request"]["production"], true);
        assert_eq!(remote["request"]["cloud"], false);
        assert_eq!(
            remote["request"]["purpose"],
            "Publish the inventory update."
        );
        assert_eq!(remote["request"]["note"], "");
        assert!(remote["request"]["limited_to_hosts"].is_null());
        assert!(rows.iter().any(|row| {
            row.label == "Reason from the agent" && row.value.contains(r"\u{a}Action: Read")
        }));

        if let Some(path) = std::env::var_os("APASSY_CARD_REVIEW_FIXTURES") {
            std::fs::write(
                path,
                serde_json::to_vec_pretty(&serde_json::json!({
                    "access": access, "batch": batch, "remote": remote,
                }))
                .unwrap(),
            )
            .unwrap();
        }
    }

    #[test]
    fn a_send_of_apassy_is_not_shown_as_the_words_of_the_agent() {
        let card = |cwd: &str| -> crate::questions::envelope::Card {
            serde_json::from_value(serde_json::json!({
                "v": 1, "qid": "q", "created_at": 1, "digest": "x",
                "asker": {"device": "d", "name": "n"},
                "run": {
                    "id": "1", "agent": "Mail agent",
                    "command": ["apassy_send_task_mail", "task=1", "https://example.test/"],
                    "cwd": cwd, "env_names": [], "purpose": "Send one message.", "risk": "",
                    "user_request": "", "request_source": "", "agent_request": "Say hello.",
                    "remember": null
                },
                "question": {
                    "id": "1", "item_ids": ["12"], "items": [], "project": null, "action": "change",
                    "production": false, "why": "", "valid_answers": ["once"]
                }
            }))
            .unwrap()
        };
        let question = crate::broker::approvals::QuestionInfo::default();
        let sent = remote_run_request(&card(""), &question);
        assert_eq!(sent.effect, "send_mail");
        assert_eq!(sent.note, "Send one message.");
        assert_eq!(sent.purpose, "Say hello.");
        // The same command from an agent has a folder, and reads as what it is.
        let own = remote_run_request(&card("/tmp/project"), &question);
        assert_eq!(own.effect, "change");
        assert_eq!(own.note, "");
        assert_eq!(own.purpose, "Send one message.");
        assert_eq!(own.hosts, ["example.test"]);
    }

    #[test]
    fn renders_the_entire_remote_command_for_review() {
        let arg = "x".repeat(4_000);
        let words = [
            arg.clone(),
            "two words".into(),
            "a\u{202e}b\n".into(),
            "say \"hi\"".into(),
            String::new(),
        ];
        assert_eq!(
            escaped_command(&words),
            format!(r#"{arg} "two words" "a\u{{202e}}b\n" "say \"hi\"" """#)
        );
    }

    fn propose_mail(
        queue: &ApprovalQueue,
        epoch: [u8; 32],
        item_id: u64,
        agent_id: u64,
    ) -> MailTaskSnapshot {
        queue
            .mail_tasks()
            .propose(
                MailTaskDraft {
                    item_id,
                    recipients: vec!["first@example.test".into(), "second@example.test".into()],
                    subject: "Test notes".into(),
                    body: "First line\nAction: this stays in the body".into(),
                    ttl_minutes: 5,
                    purpose: "Send the test notes".into(),
                },
                MailTaskBinding {
                    agent_id,
                    project_key: "/synthetic".into(),
                    vault_epoch: epoch,
                    item_revision: 1,
                    context_id: "synthetic-context".into(),
                    policy_digest: "synthetic-policy".into(),
                },
                MailTaskAccount {
                    host: "smtp.example.test".into(),
                    port: 465,
                    user: "sender@example.test".into(),
                    sender: "sender@example.test".into(),
                },
            )
            .unwrap()
    }

    #[test]
    fn mail_answer_rechecks_credential_revision_and_revokes_after_audit_failure() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = vault(dir.path());
        let item = vault.add(draft("First credential")).unwrap().id;
        let second_item = vault.add(draft("Second credential")).unwrap().id;
        let (agent, _) = vault.register_agent("Test mail agent").unwrap();
        let epoch = vault.epoch();
        let vault = Arc::new(Mutex::new(Some(vault)));
        let queue = Arc::new(ApprovalQueue::new());
        let task = propose_mail(&queue, epoch, item, agent.id);
        let (card, target, content) = mail_card(&vault, &queue, task.clone(), Some(&agent.name));
        assert!(card.fresh);
        assert_eq!(content.rows[0].label, "From");
        assert_eq!(content.rows[1].value, "first@example.test");
        assert_eq!(content.rows[2].value, "second@example.test");
        assert_eq!(content.mail_body.as_deref(), Some(task.draft.body.as_str()));
        vault
            .lock()
            .unwrap()
            .as_mut()
            .unwrap()
            .update(item, 1, draft("Changed credential"))
            .unwrap();
        let proof = OwnerProof::issue_for_test(card.action.clone(), epoch, Instant::now());
        assert_eq!(
            target.apply(&card.action, epoch, Some(proof)),
            Err("The mail task credential changed. Review a new task.")
        );
        assert_eq!(
            queue
                .mail_tasks()
                .snapshot(&task.id, &task.binding)
                .unwrap()
                .state,
            MailTaskState::Pending
        );
        // This synthetic agent number fits the registry but cannot be stored in the signed SQL column.
        let task = propose_mail(&queue, epoch, second_item, u64::MAX);
        let (card, target, _) = mail_card(&vault, &queue, task.clone(), None);
        let proof = OwnerProof::issue_for_test(card.action.clone(), epoch, Instant::now());
        assert_eq!(
            target.apply(&card.action, epoch, Some(proof)),
            Err("Apassy revoked the mail task because it could not record the decision.")
        );
        assert_eq!(
            queue
                .mail_tasks()
                .snapshot(&task.id, &task.binding)
                .unwrap()
                .state,
            MailTaskState::Revoked
        );
    }

    #[test]
    fn connect_answer_refuses_a_request_that_ended_after_display() {
        use crate::node::{
            NodeOptions, funnel::SystemTailscale, master_key::NoKeychain, tests::FakeBackend,
        };

        let dir = tempfile::tempdir().unwrap();
        let vault = vault(dir.path());
        let epoch = vault.epoch();
        let vault = Arc::new(Mutex::new(Some(vault)));
        let node = Arc::new(Node::new(NodeOptions {
            backend: Arc::new(FakeBackend::default()),
            keys: Arc::new(NoKeychain),
            cli: Arc::new(SystemTailscale),
            data_dir: dir.path().join("node"),
        }));
        let (card, target, _) = connect_card(
            &vault,
            &node,
            PendingConnect {
                id: "test-connect".into(),
                client_id: "test-client".into(),
                client_name: Some("Test client".into()),
                code: "TST-123".into(),
                created_at: 20,
                expires_at: 60,
                redirect_host: "example.test".into(),
            },
            20,
        );
        assert!(!card.fresh);
        let proof = OwnerProof::issue_for_test(card.action.clone(), epoch, Instant::now());
        assert_eq!(target.apply(&card.action, epoch, Some(proof)), Err(CHANGED));
    }
}

#[cfg(test)]
#[path = "mac_requests_tests.rs"]
mod mac_requests_tests;
