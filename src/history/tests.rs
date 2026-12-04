//! Tests and synthetic decisions shared with the desktop History tests.

use super::act;
use super::past::{self, ButtonId, NextAct};
use crate::broker::action_kind::ActionKind;
use crate::contracts::CredentialKind;
use crate::vault::usage::{NewItemUse, UseDecidedBy, UseOutcome};
use crate::vault::{
    DecidedBy, DecisionEntry, DecisionWhy, Declaration, Environment, Field, ItemDraft,
    LoggedDecision, PatternKey, RequestSource, Reversibility, RiskLevel, Scope, SecretValue, Vault,
};

pub(crate) const KEY: &str = "/synthetic/apassy/.git";

/// One decision and the uses of its credentials, as the broker writes them.
pub(crate) struct Decision<'a> {
    pub(crate) items: Vec<u64>,
    pub(crate) asked: bool,
    pub(crate) decided_by: DecidedBy,
    pub(crate) decision: LoggedDecision,
    pub(crate) why: DecisionWhy,
    pub(crate) flags: &'a [&'a str],
    pub(crate) note: &'a str,
    /// The generalized command of a run that a remembered pattern allowed.
    pub(crate) pattern: &'a str,
    /// The variables of the run.
    pub(crate) env_names: Vec<String>,
}

impl Decision<'_> {
    /// A question about the credential that nobody answered, and that offered "Allow
    /// changes in apassy".
    pub(crate) fn unanswered(item: u64) -> Self {
        Self {
            items: vec![item],
            asked: true,
            decided_by: DecidedBy::NoAnswer,
            decision: LoggedDecision::Deny,
            why: DecisionWhy {
                reason: "ForeignProject".to_owned(),
                offered: "in_project:change".to_owned(),
                ..DecisionWhy::default()
            },
            flags: &[],
            note: "\"Guarded key\" is declared for the project \"platform\", not for \"apassy\".",
            pattern: "",
            env_names: vec!["SYNTH_SENTRY_KEY".to_owned()],
        }
    }
}

pub(crate) fn record(vault: &mut Vault, agent: u64, decision: Decision<'_>) -> u64 {
    let outcome = match (decision.decision, decision.decided_by) {
        (LoggedDecision::Allow, _) => UseOutcome::Allowed,
        (_, DecidedBy::Owner) => UseOutcome::Denied,
        (_, DecidedBy::NoAnswer) if decision.why.code == "approval_invalidated" => {
            UseOutcome::Refused
        }
        (_, DecidedBy::NoAnswer) => UseOutcome::TimedOut,
        _ => UseOutcome::Refused,
    };
    let by = if outcome == UseOutcome::Refused {
        UseDecidedBy::Rule
    } else {
        match decision.decided_by {
            DecidedBy::Owner | DecidedBy::NoAnswer => UseDecidedBy::Owner,
            DecidedBy::Answer => UseDecidedBy::Answer,
            DecidedBy::Pattern => UseDecidedBy::Pattern,
            DecidedBy::Rule => UseDecidedBy::Rule,
            DecidedBy::Model => UseDecidedBy::Bouncer,
        }
    };
    record_with_use(vault, agent, decision, Some((outcome, by)))
}

pub(crate) fn record_with_use(
    vault: &mut Vault,
    agent: u64,
    decision: Decision<'_>,
    use_result: Option<(UseOutcome, UseDecidedBy)>,
) -> u64 {
    let entry = DecisionEntry {
        at: crate::broker::learning::now(),
        agent_id: agent,
        agent_name: "Claude Code".to_owned(),
        project_dir: "/synthetic/apassy".to_owned(),
        cwd_rel: ".".to_owned(),
        items: decision.items.clone(),
        user_request: "Check the Sentry releases.".to_owned(),
        user_request_source: RequestSource::Host,
        command: vec!["sentry-cli".to_owned(), "releases".to_owned()],
        purpose: "Check the releases.".to_owned(),
        env_names: decision.env_names.clone(),
        declarations: Vec::new(),
        rule_flags: decision.flags.iter().map(|f| (*f).to_owned()).collect(),
        known_safe: false,
        model_facts: Vec::new(),
        pattern: decision.pattern.to_owned(),
        grant_asks: false,
        asked: decision.asked,
        decision: decision.decision,
        decided_by: decision.decided_by,
        remembered: false,
        policy: "apassy-bouncer-v9".to_owned(),
        note: decision.note.to_owned(),
        instruction: String::new(),
    }
    .with_why(&decision.why);
    let id = vault.record_decision(&entry).expect("decision");
    if let Some((outcome, decided_by)) = use_result {
        for item in &decision.items {
            vault
                .record_item_use(&NewItemUse {
                    item_id: *item,
                    agent_id: Some(agent),
                    agent_name: "Claude Code".to_owned(),
                    project_key: KEY.to_owned(),
                    project_label: "apassy".to_owned(),
                    action: ActionKind::Change,
                    command_summary: "run sentry-cli releases".to_owned(),
                    hosts: vec!["sentry.io".to_owned()],
                    outcome,
                    decided_by,
                    answered_on: String::new(),
                    decision_log_id: Some(id),
                })
                .expect("use");
        }
    }
    id
}

pub(crate) fn fixture() -> (tempfile::TempDir, Vault, u64, u64) {
    let dir = tempfile::tempdir().expect("temp directory");
    let mut vault = Vault::create(&dir.path().join("vault.apassy"), "Test History only").unwrap();
    vault.unlock("Test History only").unwrap();
    let item = vault
        .add(ItemDraft {
            title: "Test key".to_owned(),
            kind: CredentialKind::ApiKey,
            notes: String::new(),
            tags: Vec::new(),
            fields: vec![Field {
                name: "token".to_owned(),
                value: SecretValue::new("synthetic-history-only".to_owned()),
                secret: true,
            }],
        })
        .unwrap()
        .id;
    vault
        .set_env_binding(item, "SYNTH_SENTRY_KEY", "token")
        .unwrap();
    vault
        .set_declaration(
            item,
            &Declaration {
                project: "apassy".to_owned(),
                environment: Environment::Development,
                risk: RiskLevel::Low,
                scope: Scope::ReadWrite,
                reversibility: Reversibility::Reversible,
            },
        )
        .unwrap();
    let agent = vault.register_agent("Claude Code").unwrap().0.id;
    vault.set_agent_sees_all(agent, true).unwrap();
    (dir, vault, item, agent)
}

#[test]
fn refused_decisions_have_unique_actions_and_cannot_loosen() {
    let (_dir, mut vault, item, agent) = fixture();
    let denied = record(
        &mut vault,
        agent,
        Decision {
            decided_by: DecidedBy::Owner,
            decision: LoggedDecision::Deny,
            ..Decision::unanswered(item)
        },
    );
    let past = past::read(&vault, denied).expect("decision detail");
    let buttons: Vec<_> = past
        .next
        .iter()
        .flat_map(|row| row.buttons.iter())
        .collect();
    assert_eq!(
        buttons.iter().map(|button| button.id).collect::<Vec<_>>(),
        [ButtonId::AlwaysAsk, ButtonId::Never],
    );
    let never = buttons
        .iter()
        .find(|button| button.id == ButtonId::Never)
        .unwrap();
    assert_eq!(
        act::tighten(&mut vault, never.act.clone()).unwrap(),
        "Claude Code never gets Test key.",
    );
    let past = past::read(&vault, denied).expect("decision detail");
    let button = &past
        .next
        .iter()
        .find(|row| row.text.starts_with("Never"))
        .unwrap()
        .buttons[0];
    assert_eq!(button.id, ButtonId::OpenCredential);
}

#[test]
fn forget_rechecks_patterns_and_keeps_a_blocked_pattern() {
    let (_dir, mut vault, item, agent) = fixture();
    let key = PatternKey {
        agent_id: agent,
        project_dir: KEY.to_owned(),
        items: vec![item],
        policy: String::new(),
        cwd_rel: ".".to_owned(),
        template: "sentry-cli releases".to_owned(),
    };
    let other = PatternKey {
        template: "other".to_owned(),
        ..key.clone()
    };
    let display = "sentry-cli releases";
    let now = crate::broker::learning::now();
    for key in [&key, &other] {
        for at in now..now + 3 {
            vault.remember_approval(key, display, at).unwrap();
        }
    }
    let ids = [&key, &other].map(|key| vault.pattern(key).unwrap().unwrap().id);
    vault.block_pattern(&other, display, now + 3).unwrap();
    assert_eq!(
        act::tighten(&mut vault, NextAct::Forget(ids.to_vec())).unwrap(),
        "Forgotten. Matching runs ask you again.",
    );
    assert!(vault.pattern(&key).unwrap().is_none());
    assert!(vault.pattern(&other).unwrap().unwrap().blocked);
}
