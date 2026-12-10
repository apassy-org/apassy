//! Native remote answers use the same enrolled writer and exact consent as desktop.
use super::*;
use crate::questions::{
    Choice, CredentialAnswering, RemoteAnswering, RemoteCredential, RemoteQuestion,
    credential_request::{AnswerValue, Choice as CredentialChoice, SecretText},
};

// Disjoint from broker run IDs and locally persisted credential request IDs.
pub(super) const BASE: u64 = 1 << 54;
const CREDENTIAL_BASE: u64 = 1 << 55;

fn run_id(id: u64) -> Option<u64> {
    (id < BASE).then(|| BASE + id)
}
fn credential_id(id: u64) -> Option<u64> {
    (id < BASE).then(|| CREDENTIAL_BASE + id)
}

fn run_choice(
    run: &PendingRun,
    answer: QuestionAnswer,
    scope: Option<&str>,
) -> Result<Choice, QuestionError> {
    let choice = match (answer, scope) {
        (QuestionAnswer::Deny, None) => Choice::Deny,
        (QuestionAnswer::Once, None) => Choice::ApproveOnce,
        (QuestionAnswer::InProject, None | Some("always")) => {
            let project = run
                .question
                .project
                .as_ref()
                .ok_or(QuestionError::NotOffered)?;
            let (action, production) =
                project_answer(&run.question).ok_or(QuestionError::NotOffered)?;
            if production {
                Choice::AllowProduction {
                    action,
                    project_key: project.key.clone(),
                }
            } else {
                Choice::ApproveInProject {
                    action,
                    project_key: project.key.clone(),
                }
            }
        }
        _ => return Err(QuestionError::NotOffered),
    };
    choice
        .valid_for(&run.question)
        .then_some(choice)
        .ok_or(QuestionError::NotOffered)
}

fn run_entry(vault: &Vault, remote: &RemoteQuestion) -> Option<Value> {
    let mut entry = entry(&remote.question.run);
    entry["id"] = json!(run_id(remote.id)?);
    entry["remote_device"] = json!(remote.asker());
    entry["notification_key"] = json!(crate::host::question_alerts::remote_key(
        &remote.question.record.qid
    ));
    // Bind routing identity, card digest and expiry into the native view token.
    entry["remote_binding"] = json!([
        remote.question.team_id,
        remote.question.record.qid,
        remote.question.card.digest,
        crate::sync::encode_b64u(&remote.question.asker.sign_key),
        remote.expires_at().to_string(),
    ]);
    let allowed = |answer| {
        run_choice(&remote.question.run, answer, None).is_ok_and(|choice| {
            crate::questions::mac_run_proof::can_approve(vault, &remote.question, &choice).is_ok()
        })
    };
    entry["answers"]["once"] = json!(allowed(QuestionAnswer::Once));
    if allowed(QuestionAnswer::InProject) {
        entry["answers"]["in_project"]["scopes"] = json!(["always"]);
    } else {
        entry["answers"]["in_project"] = Value::Null;
    }
    entry["default_once"] = json!(false);
    Some(entry)
}

fn credential_entry(vault: &Vault, remote: &RemoteCredential) -> Option<Value> {
    let card = &remote.card.card;
    // This is a capability probe only. No supplied or placeholder value is signed.
    let values = card
        .fields
        .iter()
        .map(|field| AnswerValue {
            name: field.name.clone(),
            value: SecretText::new("native-eligibility-probe".into()),
        })
        .collect();
    let can_save = crate::relay::membership::questions_membership(vault)
        .ok()
        .flatten()
        .and_then(|member| {
            crate::relay::membership::this_device(vault, &member)
                .ok()
                .flatten()
        })
        .is_some_and(|me| {
            crate::questions::mac_credential_proof::can_save(
                vault,
                &remote.card,
                &me.uuid,
                values,
                credential::now(),
            )
            .is_ok()
        });
    Some(json!({
        "id": credential_id(remote.id)?, "kind": "credential",
        "remote_device": remote.asker(),
        "notification_key": crate::host::question_alerts::remote_key(&card.qid),
        "remote_binding": [remote.team_id.clone(), card.qid.clone(), remote.card.digest.clone(), card.expires_at.to_string()],
        "agent": card.agent.name, "title": format!("{} asks for {}", card.agent.name, card.name),
        "name": card.name, "purpose": card.purpose, "where_to_get": card.where_to_get,
        "where_domain": card.where_domain,
        "project": (!card.project.is_empty()).then(|| json!({"label": card.project})),
        "project_text": if card.project.is_empty() { "No project" } else { &card.project },
        "save_to": remote.asker(),
        "fields": card.fields.iter().map(|field| json!({
            "label": field.name, "env_name": field.env_name, "secret": field.secret, "kind": field.kind,
        })).collect::<Vec<_>>(),
        "answers": {"save": can_save, "use_existing": false},
        "default_once": false, "waiting_for_unlock": false,
    }))
}

type QuestionEntry = ((u64, Duration, u64), Value, Option<OwnerAction>);

pub(super) fn entries(host: &Host, vault: &Vault) -> Vec<QuestionEntry> {
    let Some(worker) = &host.questions else {
        return Vec::new();
    };
    let snapshot = worker.view();
    let mut entries = Vec::new();
    let now = credential::now();
    for remote in snapshot
        .remote
        .iter()
        .filter(|remote| remote.sent.is_none() && remote.expires_at() > now)
    {
        if let Some(entry) = run_entry(vault, remote) {
            let id = entry["id"].as_u64().unwrap();
            entries.push((
                (u64::MAX, Duration::from_secs(remote.expires_at() - now), id),
                entry,
                None,
            ));
        }
    }
    for remote in snapshot
        .remote_credentials
        .iter()
        .filter(|remote| remote.sent.is_none() && remote.expires_at() > now)
    {
        if let Some(entry) = credential_entry(vault, remote) {
            let id = entry["id"].as_u64().unwrap();
            entries.push((
                (u64::MAX, Duration::from_secs(remote.expires_at() - now), id),
                entry,
                None,
            ));
        }
    }
    entries
}

enum Target {
    Run(Arc<RemoteAnswering>, Choice),
    Credential(Arc<CredentialAnswering>, CredentialChoice, Vec<AnswerValue>),
}

impl Target {
    fn send(&self, proof: Option<OwnerProof>) -> Result<(), String> {
        match self {
            Self::Run(answering, choice) => answering.send(choice.clone(), proof),
            Self::Credential(answering, choice, values) => {
                answering.send(*choice, values.clone(), proof)
            }
        }
        .map(|_| ())
        .map_err(|error| error.message())
    }
}

pub(super) fn answer(
    desk: &QuestionDesk,
    host: &Host,
    request: AnswerRequest<'_>,
) -> Result<Value, QuestionError> {
    let AnswerRequest {
        id,
        view: shown,
        answer,
        scope,
        automatic,
        values,
        item,
    } = request;
    if automatic || item.is_some() {
        return Err(QuestionError::NotOffered);
    }
    let worker = host.questions.as_ref().ok_or(QuestionError::Unavailable)?;
    let snapshot = worker.view();
    let guard = unlocked(&desk.vault);
    let vault = guard
        .as_ref()
        .filter(|vault| !vault.is_locked())
        .ok_or(QuestionError::Locked)?;
    let epoch = vault.epoch();
    let (entry, target, action, expires) = if id < CREDENTIAL_BASE {
        if !values.is_empty() {
            return Err(QuestionError::NotOffered);
        }
        let remote = snapshot
            .remote
            .iter()
            .find(|remote| run_id(remote.id) == Some(id) && remote.sent.is_none())
            .ok_or(QuestionError::NotWaiting)?;
        let entry = run_entry(vault, remote).ok_or(QuestionError::NotWaiting)?;
        let choice = run_choice(&remote.question.run, answer, scope)?;
        let action = if choice.needs_owner_check() {
            crate::questions::mac_run_proof::can_approve(vault, &remote.question, &choice)
                .map_err(|_| QuestionError::NotOffered)?;
            Some(
                crate::questions::remote_owner_action(&remote.question, &choice)
                    .ok_or(QuestionError::NotOffered)?,
            )
        } else {
            None
        };
        drop(guard);
        let answering = worker
            .answering(remote.id)
            .map_err(|_| QuestionError::Changed)?;
        if answering.question() != &remote.question {
            return Err(QuestionError::Changed);
        }
        (
            entry,
            Target::Run(Arc::new(answering), choice),
            action,
            remote.expires_at(),
        )
    } else {
        if scope.is_some() {
            return Err(QuestionError::NotOffered);
        }
        let remote = snapshot
            .remote_credentials
            .iter()
            .find(|remote| credential_id(remote.id) == Some(id) && remote.sent.is_none())
            .ok_or(QuestionError::NotWaiting)?;
        let entry = credential_entry(vault, remote).ok_or(QuestionError::NotWaiting)?;
        let choice = match answer {
            QuestionAnswer::Deny if values.is_empty() => CredentialChoice::Dismiss,
            QuestionAnswer::Save => CredentialChoice::Save,
            _ => return Err(QuestionError::NotOffered),
        };
        let fields = &remote.card.card.fields;
        if choice == CredentialChoice::Save {
            if fields.len() != values.len()
                || values.iter().any(|value| value.expose().trim().is_empty())
            {
                return Err(QuestionError::MissingValues);
            }
            if fields.iter().zip(&values).any(|(field, value)| {
                field.secret
                    && value.expose().trim().len() < crate::vault::request_fields::MIN_SECRET_BYTES
            }) {
                return Err(QuestionError::ShortSecret);
            }
        }
        let values = fields
            .iter()
            .zip(values)
            .map(|(field, value)| AnswerValue {
                name: field.name.clone(),
                value: SecretText::new(value.expose().trim().to_owned()),
            })
            .collect::<Vec<_>>();
        // Release the vault before owner_action resnapshots the exact form and identity.
        drop(guard);
        let answering = Arc::new(
            worker
                .credential_answering(remote.id)
                .map_err(|_| QuestionError::Changed)?,
        );
        if answering.request() != remote {
            return Err(QuestionError::Changed);
        }
        (
            entry,
            Target::Credential(answering, choice, values),
            None,
            remote.expires_at(),
        )
    };
    if view(&entry) != shown {
        return Err(QuestionError::Changed);
    }
    if expires <= credential::now() {
        return Err(QuestionError::NotWaiting);
    }
    let action = match &target {
        Target::Credential(answering, CredentialChoice::Save, values) => Some(
            answering
                .owner_action(values)
                .map_err(|_| QuestionError::NotOffered)?,
        ),
        _ => action,
    };
    let mut state = lock(&desk.state);
    let replace = state.attempt.as_ref().is_some_and(|active| {
        answer == QuestionAnswer::Deny
            && active.checking()
            && active.view.question == id
            && !active.committing
    });
    if !replace && (state.attempt.as_ref().is_some_and(Attempt::checking) || desk.prompt.busy()) {
        return Err(QuestionError::Busy);
    }
    let attempt = state.next_attempt + 1;
    let cancel = AuthCancel::new();
    let (release, ready) = mpsc::channel::<Option<JoinHandle<()>>>();
    let state_copy = Arc::clone(&desk.state);
    let prompt = Arc::clone(&desk.prompt);
    let vault = Arc::clone(&desk.vault);
    let wake = Arc::clone(&desk.wake);
    let gate = host.owner_gate();
    let worker_cancel = cancel.clone();
    let worker = thread::Builder::new()
        .name("apassy-native-remote-answer".into())
        .spawn(move || {
            let Ok(previous) = ready.recv() else { return };
            if let Some(previous) = previous {
                let _ = previous.join();
            }
            let result = (|| {
                let mut proof = if let Some(action) = &action {
                    let active_state = Arc::clone(&state_copy);
                    let active_vault = Arc::clone(&vault);
                    let context = PromptContext {
                        attempt,
                        subject: "credential",
                        question: Some(id),
                        item: None,
                        deadline: prompt.deadline().min(
                            crate::broker::approvals::owner_window::sleep_inclusive_now()
                                .unwrap_or_default()
                                + credential::remaining(expires),
                        ),
                        still_shown: Box::new(move || {
                            if credential::remaining(expires).is_zero() {
                                return false;
                            }
                            let guard = unlocked(&active_vault);
                            guard
                                .as_ref()
                                .is_some_and(|v| !v.is_locked() && v.epoch() == epoch)
                                && lock(&active_state).attempt.as_ref().is_some_and(|active| {
                                    active.view.id == attempt && !active.cancel.is_cancelled()
                                })
                        }),
                    };
                    Some(
                        authorize_prompted(
                            &prompt,
                            &gate,
                            action,
                            Arc::new(context),
                            false,
                            &worker_cancel,
                            || Ok(()),
                        )
                        .map_err(|error| error.message())?,
                    )
                } else {
                    None
                };
                {
                    let guard = unlocked(&vault);
                    if !guard
                        .as_ref()
                        .is_some_and(|v| !v.is_locked() && v.epoch() == epoch)
                        || worker_cancel.is_cancelled()
                    {
                        return Err("The vault session changed.".into());
                    }
                    let mut state = lock(&state_copy);
                    let active = state
                        .attempt
                        .as_mut()
                        .filter(|active| active.view.id == attempt && !active.cancel.is_cancelled())
                        .ok_or("The answer ended.")?;
                    active.committing = true;
                }
                let seed = proof.as_mut().and_then(OwnerProof::take_window_seed);
                target.send(proof)?;
                if let Some(seed) = seed {
                    seed.apply();
                }
                Ok(())
            })();
            let mut state = lock(&state_copy);
            if let Some(active) = state
                .attempt
                .as_mut()
                .filter(|active| active.view.id == attempt)
            {
                (active.view.state, active.view.message) = match result {
                    Ok(()) => (AttemptStatus::Success, None),
                    Err(message) => (AttemptStatus::Failed, Some(message)),
                };
            }
            drop(state);
            wake(Topic::Questions);
            wake(Topic::Cards);
        })
        .map_err(|_| QuestionError::Unavailable)?;
    if replace && let Some(previous) = &state.attempt {
        previous.cancel.cancel();
    }
    state.next_attempt = attempt;
    state.attempt = Some(Attempt {
        view: AttemptView {
            id: attempt,
            question: id,
            answer,
            state: AttemptStatus::Checking,
            message: None,
        },
        cancel,
        automatic: false,
        committing: false,
    });
    let previous = state.worker.replace(worker);
    let _ = release.send(previous);
    drop(state);
    (desk.wake)(Topic::Questions);
    Ok(json!({"state":"checking", "attempt":attempt}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_credential_card_keeps_exact_native_form_without_granting_generic_membership() {
        use crate::questions::credential_request::{Card, Context, verify_card};
        let body = include_bytes!("../../../tests/fixtures/credential-request-v1/card-body.json");
        let wire = include_bytes!("../../../tests/fixtures/credential-request-v1/card.json");
        let vectors: Value = serde_json::from_slice(include_bytes!(
            "../../../tests/fixtures/credential-request-v1/vectors.json"
        ))
        .unwrap();
        let card: Card = serde_json::from_slice(body).unwrap();
        let context = Context {
            vault_id: &card.vault_id,
            team_id: &card.team_id,
            qid: &card.qid,
            key_id: &card.key_id,
            asker: &card.asker.device,
            relay_device_id: card.asker.relay_device_id,
            expires_at: card.expires_at,
        };
        let key = crate::sync::decode_b64u(vectors["mac_public_key"].as_str().unwrap()).unwrap();
        let verified = verify_card(wire, &key, &context, card.created_at + 30).unwrap();
        let remote = RemoteCredential {
            id: 7,
            team_id: card.team_id.clone(),
            card: verified,
            sent: None,
        };
        let dir = tempfile::tempdir().unwrap();
        let pass = "synthetic native remote eligibility";
        let mut vault = Vault::create(&dir.path().join("vault.db"), pass).unwrap();
        vault.unlock(pass).unwrap();
        // A genuine signed request and matching generic member are still not a writer grant.
        vault
            .register_trusted_device(
                &card.asker.device,
                &card.asker.name,
                crate::vault::TrustedDeviceKind::Mac,
                &key,
                None,
            )
            .unwrap();
        vault
            .set_trusted_device_relay_id(
                &card.asker.device,
                &card.team_id,
                card.asker.relay_device_id,
            )
            .unwrap();
        let entry = credential_entry(&vault, &remote).unwrap();
        assert_eq!(entry["kind"], "credential");
        assert_eq!(entry["remote_device"], card.asker.name);
        assert_eq!(entry["answers"]["save"], false);
        assert_eq!(entry["answers"]["use_existing"], false);
        assert_eq!(entry["fields"].as_array().unwrap().len(), card.fields.len());
        for (shown, field) in entry["fields"].as_array().unwrap().iter().zip(&card.fields) {
            assert_eq!(shown["label"], field.name);
            assert_eq!(shown["secret"], field.secret);
        }
        let mut replaced = remote.clone();
        replaced.card.digest = "another validly opened card revision".into();
        assert_ne!(
            view(&entry),
            view(&credential_entry(&vault, &replaced).unwrap())
        );
        assert_ne!(run_id(7), credential_id(7));
        assert!(run_id(BASE).is_none() && credential_id(BASE).is_none());
    }

    #[test]
    fn remote_remembered_answers_offer_only_the_scope_that_the_signed_protocol_names() {
        use crate::broker::project::Project;
        let mut run = PendingRun {
            id: 9,
            agent: "Synthetic native remote agent".into(),
            command: vec!["true".into()],
            cwd: String::new(),
            env_names: Vec::new(),
            purpose: String::new(),
            risk: String::new(),
            user_request: String::new(),
            request_source: String::new(),
            agent_request: String::new(),
            remember: None,
            question: QuestionInfo::default(),
        };
        run.question.project = Some(Project {
            key: "native-project".into(),
            label: "Project".into(),
            root: std::path::PathBuf::from("/synthetic/native-project"),
        });
        run.question.action = ActionKind::Change;
        run.question.valid_answers =
            vec![AnswerKind::Once, AnswerKind::InProject(ActionKind::Change)];
        assert!(run_choice(&run, QuestionAnswer::InProject, Some("always")).is_ok());
        for scope in ["until_lock", "24h"] {
            assert_eq!(
                run_choice(&run, QuestionAnswer::InProject, Some(scope)),
                Err(QuestionError::NotOffered)
            );
        }
        assert_eq!(
            run_choice(&run, QuestionAnswer::Deny, None),
            Ok(Choice::Deny)
        );
        run.question.valid_answers.clear();
        assert_eq!(
            run_choice(&run, QuestionAnswer::Once, None),
            Err(QuestionError::NotOffered)
        );
    }
}
