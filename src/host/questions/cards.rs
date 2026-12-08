use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use super::{Card, CardContent, CardRow, Host, OwnerAction, OwnerProof, RowKind};
use crate::broker::approvals::ApprovalQueue;
use crate::broker::decide::record_mail_task_review;
use crate::broker::mail_tasks::{MailTaskSnapshot, MailTaskState};
use crate::broker::{SharedVault, access_once};
use crate::node::{Node, backend::PendingConnect, connect_name};
use crate::questions::access_request::{Choice, Delivery, HostSource};
use crate::questions::{envelope::connect_returns_to, worker::QuestionsView};
use crate::vault::{Vault, access_once::AccessRecord};

const CHANGED: &str = "The request changed or ended.";
const LOCKED: &str = "The vault session changed.";

type LocalCard = (Card, Target, CardContent);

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

fn access_card(vault: &SharedVault, record: AccessRecord, left: u64) -> LocalCard {
    use RowKind::{Delete, Detail, Production, Value};

    let c = record.card.card;
    let title = format!("{} asks for {}", c.agent.name, c.item.name);
    let agent_host = match c.agent.host_source {
        HostSource::AgentClaimed => "Host reported by the agent",
        HostSource::MacConnectionLabel => "Connection label",
        HostSource::Unknown => "Host",
    };
    let action_name = c
        .action
        .map_or("Incomplete".to_owned(), |action| format!("{action:?}"));
    let environment = format!("{:?}", c.item.environment);
    let project = c.project.as_ref();
    let mut rows = vec![
        CardRow::new(
            "Action",
            &action_name,
            if action_name == "Delete" {
                Delete
            } else {
                Value
            },
        ),
        CardRow::new(
            "Environment",
            &environment,
            if environment == "Production" {
                Production
            } else {
                Value
            },
        ),
        CardRow::new(
            "Destinations",
            if c.hosts.is_empty() {
                "None listed".into()
            } else {
                c.hosts.join(", ")
            },
            RowKind::Destinations,
        ),
        CardRow::new("Credential", c.item.name, Value),
        CardRow::new(
            "Project",
            project.map_or("Incomplete", |p| p.label.as_str()),
            Value,
        ),
        CardRow::new("Folder", c.cwd, Value),
        CardRow::new("Reason from the agent", c.reason, Value),
        CardRow::new("Variable", c.item.binding_name, Value),
        CardRow::new("Vault", c.vault_name, Detail),
        CardRow::new("Mac", c.asker.name, Detail),
        CardRow::new("Agent number", c.agent.id, Detail),
        CardRow::new("Item ID", c.item.local_id, Detail),
        CardRow::new("UUID", c.item.uuid, Detail),
        CardRow::new("Revision", c.item.revision.to_string(), Detail),
        CardRow::new(
            agent_host,
            c.agent.host.as_deref().unwrap_or("Unknown"),
            Detail,
        ),
    ];
    if let Some(project) = project {
        rows.push(CardRow::new("Project identity", &project.key, Detail));
    }
    let mut facts = vec![
        if c.item.delivery == Delivery::RealValue {
            "The process gets the real value. The listed destinations do not limit its network access.".into()
        } else {
            "The placeholder works only for the listed hosts and ports before the request expires."
                .into()
        },
        "Allows one use attempt. Bouncer checks the command and can ask you again.".into(),
    ];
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
    (
        card("access", title, facts, action, left),
        target,
        CardContent {
            rows,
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

    let mut rows = vec![CardRow::new("From", &task.account.sender, Value)];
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
        "Allow lets Bouncer decide each send. This action does not send mail.".into(),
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
        CardRow::new("Match code", &request.code, RowKind::Value),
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

fn remote_card(
    title: String,
    facts: Vec<String>,
    left: u64,
    qid: String,
    device: String,
) -> LocalCard {
    (
        card("remote", title, facts, OwnerAction::OpenCliSession, left),
        Target::Remote { qid, device },
        CardContent::default(),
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
        assert!(!card.fresh);
        assert_eq!(content.rows[0].label, "Action");
        assert_eq!(content.rows[0].value, "Delete");
        assert_eq!(content.rows[1].label, "Environment");
        assert_eq!(content.rows[2].label, "Destinations");
        vault
            .lock()
            .unwrap()
            .as_mut()
            .unwrap()
            .cancel_scoped_access_request(agent.id, id)
            .unwrap();
        let proof = OwnerProof::issue_for_test(card.action.clone(), epoch, Instant::now());
        assert_eq!(target.apply(&card.action, epoch, Some(proof)), Err(CHANGED));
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
