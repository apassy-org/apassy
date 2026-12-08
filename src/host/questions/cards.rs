use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use super::{Card, Host, OwnerAction, OwnerProof};
use crate::broker::approvals::ApprovalQueue;
use crate::broker::mail_tasks::{MailTaskSnapshot, MailTaskState};
use crate::broker::{SharedVault, access_once};
use crate::node::{Node, backend::PendingConnect, connect_name};
use crate::questions::access_request::{Choice, Delivery, HostSource};
use crate::questions::{envelope::connect_returns_to, worker::QuestionsView};
use crate::vault::{Vault, access_once::AccessRecord};

const CHANGED: &str = "The request changed or ended.";
const LOCKED: &str = "The vault session changed.";

pub(super) struct Inputs {
    vault: SharedVault,
    approvals: Option<Arc<ApprovalQueue>>,
    node: Option<Arc<Node>>,
    remote: Option<QuestionsView>,
}

pub(super) enum Target {
    Access {
        vault: SharedVault,
        id: u64,
        digest: String,
        can_allow: bool,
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
        qid: String,
        device: String,
    },
}

impl Inputs {
    pub(super) fn new(host: &Host) -> Self {
        Self {
            vault: host.session.shared_vault(),
            approvals: host.approvals(),
            node: host.node.node.clone(),
            remote: host.questions.as_ref().map(|worker| worker.view()),
        }
    }

    pub(super) fn collect(self, epoch: [u8; 32]) -> Vec<(Card, Target)> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let mut cards = Vec::new();
        {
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
            for record in vault.scoped_access_requests().unwrap_or_default() {
                if record.state == "open" && vault.access_record_live(&record) {
                    let until = record.card.card.expires_at;
                    if until > now {
                        cards.push(access_card(&self.vault, record, until - now));
                    }
                }
            }
        }
        if let Some(queue) = self.approvals {
            for task in queue
                .mail_tasks()
                .list_for_owner(&epoch)
                .unwrap_or_default()
            {
                if task.state == MailTaskState::Pending && task.remaining_seconds > 0 {
                    cards.push(mail_card(&self.vault, &queue, task));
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
        if let Some(remote) = self.remote {
            for question in remote.remote {
                let left = question.expires_at().saturating_sub(now);
                if left == 0 || question.sent.is_some() {
                    continue;
                }
                let device = question.asker().to_owned();
                let card = question.question.card;
                let title = format!("{} requests access", card.run.agent);
                let mut facts = vec![
                    card.question.action,
                    card.question.why,
                    card.run.purpose,
                    card.run.agent_request,
                    card.run.command.join(" "),
                ];
                facts.extend(card.question.items.into_iter().map(|item| item.name));
                if let Some(project) = card.question.project {
                    facts.push(project.label);
                }
                cards.push(remote_card(title, facts, left, card.qid, device));
            }
            for question in remote.remote_credentials {
                let left = question.expires_at().saturating_sub(now);
                if left == 0 || question.sent.is_some() {
                    continue;
                }
                let device = question.asker().to_owned();
                let card = question.card.card;
                let title = format!("{} requests {}", card.agent.name, card.name);
                let mut facts = vec![card.project, card.purpose, card.where_to_get];
                facts.extend(card.where_domain);
                facts.extend(card.fields.into_iter().map(|field| field.name));
                cards.push(remote_card(title, facts, left, card.qid, device));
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
                Self::Remote { qid, device },
                Self::Remote {
                    qid: other_qid,
                    device: other_device,
                },
            ) => qid == other_qid && device == other_device,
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
            Self::Access { can_allow, .. } => *can_allow,
            Self::Remote { .. } => false,
            _ => true,
        }
    }

    pub(super) fn apply(
        &self,
        action: &OwnerAction,
        epoch: [u8; 32],
        proof: Option<OwnerProof>,
    ) -> Result<(), &'static str> {
        if let Some(proof) = &proof {
            proof
                .check(action, &epoch)
                .map_err(|error| error.message())?;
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
                let choice = if proof.is_some() {
                    Choice::AllowOnce
                } else {
                    Choice::Deny
                };
                if !record.card.card.valid_answers.contains(&choice) {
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

fn access_card(vault: &SharedVault, record: AccessRecord, left: u64) -> (Card, Target) {
    let c = record.card.card;
    let title = format!("{} asks for {}", c.agent.name, c.item.name);
    let agent_host = match c.agent.host_source {
        HostSource::AgentClaimed => "Host reported by the agent",
        HostSource::MacConnectionLabel => "Connection label",
        HostSource::Unknown => "Host",
    };
    let mut facts = vec![
        format!("Vault: {}. Mac: {}", c.vault_name, c.asker.name),
        format!(
            "Agent {}. Item {} / {}. Revision {}",
            c.agent.id, c.item.local_id, c.item.uuid, c.item.revision
        ),
        format!(
            "{agent_host}: {}",
            c.agent.host.as_deref().unwrap_or("Unknown")
        ),
        format!(
            "Environment: {:?}. Variables: {}",
            c.item.environment, c.item.binding_name
        ),
        if c.item.delivery == Delivery::RealValue {
            "The process gets the real value. The listed destinations do not limit its network access.".into()
        } else {
            "The placeholder works only for the listed hosts and ports before the request expires."
                .into()
        },
        format!(
            "Project: {}",
            c.project
                .as_ref()
                .map_or("Incomplete", |p| p.label.as_str())
        ),
        format!("Folder: {}", c.cwd),
        format!(
            "Action: {}",
            c.action
                .map_or("Incomplete".to_owned(), |action| format!("{action:?}"))
        ),
    ];
    if let Some(project) = &c.project {
        facts.push(format!("Project identity: {}", project.key));
    }
    facts.extend(c.hosts);
    facts.push("Allows one use attempt. Bouncer checks the command and can ask you again.".into());
    facts.push(format!("The agent says: {}", c.reason));
    facts.extend(c.local_review_reason);
    let digest = record.card.digest;
    let action = OwnerAction::AllowAccessOnce {
        request_id: record.id,
        digest: digest.clone(),
    };
    let target = Target::Access {
        vault: Arc::clone(vault),
        id: record.id,
        digest,
        can_allow: c.valid_answers.contains(&Choice::AllowOnce),
    };
    (card("access", title, facts, action, left), target)
}

fn mail_card(
    vault: &SharedVault,
    queue: &Arc<ApprovalQueue>,
    task: MailTaskSnapshot,
) -> (Card, Target) {
    let facts = vec![
        format!("Task: {}. Agent: {}", task.id, task.binding.agent_id),
        format!("Project: {}", task.binding.project_key),
        format!("Credential: item {}. Revision: {}", task.draft.item_id, task.binding.item_revision),
        format!("Task context: {}", task.binding.context_id),
        format!("SMTP endpoint: {}:{}", task.account.host, task.account.port),
        format!("Account: {}\nSender: {}", task.account.user, task.account.sender),
        format!("All recipients\n{}", task.draft.recipients.join("\n")),
        format!("Subject\n{}", task.draft.subject),
        format!("Body\n{}", task.draft.body),
        format!("Purpose\n{}", task.draft.purpose),
        format!("Lifetime: {} minutes from proposal. The task ends when the vault locks.", task.draft.ttl_minutes),
        "One send attempt per recipient. Apassy does not retry an unknown result. Attachments are not permitted.".into(),
        "Allow lets Bouncer decide each send. This action does not send mail.".into(),
    ];
    (
        card(
            "mail",
            "Review a mail task".into(),
            facts,
            task.owner_action(),
            task.remaining_seconds,
        ),
        Target::Mail {
            vault: Arc::clone(vault),
            queue: Arc::clone(queue),
            task: Box::new(task),
        },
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
) -> (Card, Target) {
    let client_name = connect_name(&request);
    let facts = vec![
        format!("Mac: {}", crate::sync::device_name()),
        format!("Match code: {}", request.code),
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
    )
}

fn remote_card(
    title: String,
    facts: Vec<String>,
    left: u64,
    qid: String,
    device: String,
) -> (Card, Target) {
    (
        card("remote", title, facts, OwnerAction::OpenCliSession, left),
        Target::Remote { qid, device },
    )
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
        action,
        fresh: true,
        deadline: Instant::now() + Duration::from_secs(left),
        peer_gone: None,
    }
}

// Keep the durable review and interaction used by the desktop mail review.
fn record_mail_task_review(
    vault: &mut Vault,
    task: &MailTaskSnapshot,
    allowed: bool,
) -> crate::vault::VaultResult<()> {
    use crate::vault::usage::InteractionKind;
    use crate::vault::{
        DecidedBy, DecisionMeta, DecisionWhy, LoggedDecision, RequestKind, VaultErrorKind,
    };
    if vault.is_locked() || vault.epoch() != task.binding.vault_epoch {
        return Err(crate::vault::VaultError::new(VaultErrorKind::Locked));
    }
    let agent_name = vault
        .list_agents()?
        .into_iter()
        .find(|agent| agent.id == task.binding.agent_id)
        .map_or_else(
            || format!("Agent #{}", task.binding.agent_id),
            |agent| agent.name,
        );
    let label = format!("mail task review {}", task.id);
    let command = [label.clone()];
    let items = [task.draft.item_id];
    let mut entry = crate::broker::learning::RuleDenial {
        at: crate::broker::learning::now(),
        agent_id: task.binding.agent_id,
        agent_name: &agent_name,
        items: &items,
        user_request: "",
        user_request_source: crate::vault::RequestSource::None,
        command: &command,
        purpose: "Review the proposed mail task scope.",
        reason: if allowed {
            "The owner activated the mail task scope. Each send still needs a separate decision."
        } else {
            "The owner denied the proposed mail task. No send was authorized."
        },
    }
    .entry()
    .with_why(&DecisionWhy {
        reason: "MailTask".to_owned(),
        code: if allowed { "" } else { "approval_denied" }.to_owned(),
        ..DecisionWhy::default()
    });
    entry.asked = true;
    entry.decision = if allowed {
        LoggedDecision::Allow
    } else {
        LoggedDecision::Deny
    };
    entry.decided_by = DecidedBy::Owner;
    entry.project_dir.clone_from(&task.binding.project_key);
    vault.record_decision_with(
        &entry,
        &DecisionMeta {
            request: RequestKind::Connector,
            wait_ms: None,
        },
    )?;
    // The durable review above is authoritative. A failed aggregate update must
    // not revoke an activation after its successful review has been recorded.
    let _ = vault.record_interaction(InteractionKind::Question, &label, &items);
    crate::decision_log::append(&crate::decision_log::Line {
        at: crate::broker::learning::now(),
        request: "mail_task_review".into(),
        agent: agent_name,
        agent_id: task.binding.agent_id,
        items: vec![crate::decision_log::Item {
            id: task.draft.item_id,
            name: String::new(),
        }],
        route: "Owner".into(),
        outcome: if allowed { "allowed" } else { "denied" }.into(),
        reason: "MailTask".into(),
        code: if allowed { "" } else { "approval_denied" }.into(),
        answered_on: concat!("this ", crate::computer!()).into(),
        ..crate::decision_log::Line::default()
    });
    Ok(())
}
