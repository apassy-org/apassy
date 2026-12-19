//! Tests of the Decisions view and the read-only Agents view (ADR 0025 §3, §3f; ADR 0026
//! §2): the sections and their order, the facts of a question, the main answer from the
//! answers that can take effect, the owner check for each answer that gives authority and
//! none for a stricter one, the next question after an answer, the timers, the agent page,
//! and each place at the default and the smallest window. Synthetic values only.

use std::path::PathBuf;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use eframe::egui::{self, Pos2, RawInput, Rect, Vec2};
use tempfile::TempDir;

use super::decisions::{
    self, Answer, Key, Primary, RequestAnswer, SuggestionAnswer, action_label, clock,
    next_selection, primary, primary_label, time_left,
};
use super::owner_tests::{PASS, WRONG, collect, socket_dir, unlocked_app_with_item};
use super::{agents, draw};
use crate::broker::action_kind::ActionKind;
use crate::broker::approvals::{
    AnswerKind, ApprovalOutcome, ApprovalQueue, EvaluationItem, EvaluationOffer, OwnerCheck,
    PendingRun, QuestionInfo, QuestionItem, QuestionRefusal, Settled,
};
use crate::broker::project::Project;
use crate::desktop::{BrokerState, DesktopApp, Place};
use crate::vault::OriginTool;
use crate::vault::agent_items::{
    Correction, CorrectionAnswer, CorrectionKind, CorrectionState, CredentialRequest,
    CredentialRequestState, NewCredentialRequest, RAISED_FROM_FACT,
};
use crate::vault::exceptions::ExceptionKind;

const DEFAULT: Vec2 = Vec2::new(1180.0, 800.0);
const SMALLEST: Vec2 = Vec2::new(900.0, 600.0);
const WIDE: Vec2 = Vec2::new(1800.0, 1400.0);

use crate::desktop::fake_relay;

/// Two Macs of one vault through a fake relay, with the questions on: the asking Mac
/// with its broker queue, and the answering Mac. The relay and the folders live as long
/// as the value.
struct TwoMacs {
    asker: DesktopApp,
    sender: DesktopApp,
    queue: Arc<ApprovalQueue>,
    item_id: u64,
    _relay: fake_relay::FakeRelay,
    _dirs: (TempDir, TempDir),
}

fn two_macs() -> TwoMacs {
    use crate::questions::{QuestionsConfig, QuestionsWorker};
    use crate::relay::membership::enable_questions;
    use crate::sync::{PendingJoin, RelayConfig, RelaySync};

    let dir = TempDir::new().unwrap();
    let relay = fake_relay::FakeRelay::start();
    let (mut asker, item_id) = unlocked_app_with_item(&dir);
    let queue = queue_of(&mut asker, &dir);
    let sender_dir = TempDir::new().unwrap();
    let (mut sender, _) = unlocked_app_with_item(&sender_dir);
    let a_data = dir.path().join("relay-a");
    let b_data = sender_dir.path().join("relay-b");
    std::fs::create_dir_all(&a_data).unwrap();
    std::fs::create_dir_all(&b_data).unwrap();
    let a_shared = asker.host.session.shared_vault();
    let b_shared = sender.host.session.shared_vault();
    let a_path = a_shared
        .lock()
        .unwrap()
        .as_ref()
        .unwrap()
        .path()
        .to_path_buf();
    let a_sync = RelaySync::new(RelayConfig::in_data_dir(
        &a_data, &a_path, &relay.url, "vault",
    ));
    let b_sync = RelaySync::new(RelayConfig::in_data_dir(
        &b_data,
        &b_data.join("vault.db"),
        &relay.url,
        "vault",
    ));
    {
        let mut guard = a_shared.lock().unwrap();
        let a = guard.as_mut().unwrap();
        a_sync
            .create_team(a, "Personal", &relay.team_code(), "Asking Mac")
            .unwrap();
        let code = a_sync.create_link(&mut *a).unwrap();
        let pending = PendingJoin::request(&code.link, "", "Answering Mac").unwrap();
        let links = a_sync.pending_links(&mut *a, Some(&code)).unwrap();
        a_sync.confirm_link(&mut *a, &links[0]).unwrap();
        let joined = pending.poll().unwrap().unwrap();
        let download = joined.download(&b_data.join("sync")).unwrap();
        let (mut b, _) = b_sync.adopt(&joined, &download, PASS).unwrap();
        b.unlock(PASS).unwrap();
        enable_questions(a, "Asking Mac").unwrap();
        a_sync.sync(a).unwrap();
        b_sync.sync(&mut b).unwrap();
        enable_questions(&mut b, "Answering Mac").unwrap();
        b_sync.sync(&mut b).unwrap();
        a_sync.sync(a).unwrap();
        *b_shared.lock().unwrap() = Some(b);
    }
    let config = QuestionsConfig {
        tick: Duration::from_millis(25),
        ..Default::default()
    };
    asker.host.questions = Some(QuestionsWorker::start(
        Arc::clone(&queue),
        Arc::clone(&a_shared),
        asker.owner_gate(),
        config.clone(),
    ));
    sender.host.questions = Some(QuestionsWorker::start(
        Arc::new(ApprovalQueue::new()),
        b_shared,
        sender.owner_gate(),
        config,
    ));
    TwoMacs {
        asker,
        sender,
        queue,
        item_id,
        _relay: relay,
        _dirs: (dir, sender_dir),
    }
}

/// Exercise the actual UI send, encrypted relay, signature gate, and asking queue.
#[test]
fn remote_classify_and_comment_buttons_settle_the_asking_mac() {
    use crate::vault::Environment;
    use std::time::Instant;

    let mut macs = two_macs();
    let item_id = macs.item_id;
    let queue = Arc::clone(&macs.queue);
    let (asker, sender) = (&mut macs.asker, &mut macs.sender);
    let ctx = egui::Context::default();
    for answer in [
        Answer::Development {
            item_id,
            name: "Guarded key".into(),
        },
        Answer::MarkProduction {
            item_id,
            name: "Guarded key".into(),
        },
        Answer::DenyWithComment(" Stop\n here ".into()),
    ] {
        let mut unknown = item(item_id, "Guarded key");
        unknown.unconfirmed = true;
        let template = run(
            "Synthetic agent",
            question(vec![unknown], &[AnswerKind::CorrectEnvironment]),
        );
        let (waiter, pending) = ask(asker, &queue, 1, template);
        let start = Instant::now();
        let remote = loop {
            if let Some(remote) = sender
                .host
                .questions
                .as_ref()
                .unwrap()
                .view()
                .remote
                .into_iter()
                .find(|remote| remote.question.run.id == pending.id)
            {
                break remote;
            }
            assert!(
                start.elapsed() < Duration::from_secs(10),
                "remote question did not arrive"
            );
            std::thread::sleep(Duration::from_millis(10));
        };
        decisions::apply_remote(sender, &ctx, &remote, answer.clone());
        if !matches!(answer, Answer::DenyWithComment(_)) {
            assert!(
                sender.owner.check.is_some(),
                "both classifications require the owner"
            );
            assert!(
                queue.pending().contains(&pending),
                "no approval before owner authentication"
            );
            sender
                .confirm_owner_now(OwnerCheck::passphrase(PASS))
                .unwrap();
        } else {
            assert!(sender.owner.check.is_none());
        }
        sender.settle_remote_answers_for_test();
        let settled = waiter.join().unwrap().unwrap();
        assert!(!queue.pending().contains(&pending));
        match answer {
            Answer::Development { .. } => {
                assert_eq!(settled.outcome, ApprovalOutcome::Approved);
                assert_eq!(settled.classification, Some(Environment::Development));
            }
            Answer::MarkProduction { .. } => {
                assert_eq!(settled.outcome, ApprovalOutcome::Approved);
                assert_eq!(settled.classification, Some(Environment::Production));
            }
            _ => {
                assert_eq!(settled.outcome, ApprovalOutcome::Denied);
                assert_eq!(settled.refusal_comment.as_deref(), Some("Stop here"));
                assert!(settled.classification.is_none());
            }
        }
    }
}

type Waiter = JoinHandle<Result<Settled, QuestionRefusal>>;

fn project(label: &str) -> Project {
    Project {
        key: format!("/synthetic/{label}"),
        label: label.to_owned(),
        root: PathBuf::from(format!("/synthetic/{label}")),
    }
}

/// The answers of a question without a remembered answer.
fn base_answers() -> Vec<AnswerKind> {
    vec![
        AnswerKind::Once,
        AnswerKind::NeverForAgent,
        AnswerKind::AlwaysAskForAgent,
        AnswerKind::Disconnect,
    ]
}

fn question(items: Vec<QuestionItem>, extra: &[AnswerKind]) -> QuestionInfo {
    let mut valid_answers = base_answers();
    valid_answers.extend_from_slice(extra);
    QuestionInfo {
        reason: Default::default(),
        flags: Vec::new(),
        action_known: false,
        mail: false,
        capture: false,
        id: 0,
        item_ids: items.iter().map(|item| item.item_id).collect(),
        project: Some(project("acme-billing")),
        action: ActionKind::Read,
        production: items.iter().any(|item| item.production),
        why: "This is a production key, and there is no production rule for reading in acme-billing yet.".to_owned(),
        items,
        valid_answers,
    }
}

fn item(item_id: u64, name: &str) -> QuestionItem {
    QuestionItem {
        item_id,
        name: name.to_owned(),
        ..QuestionItem::default()
    }
}

fn run(agent: &str, question: QuestionInfo) -> PendingRun {
    PendingRun {
        id: 0,
        agent: agent.to_owned(),
        command: vec![
            "curl".to_owned(),
            "https://api.stripe.com/v1/payouts".to_owned(),
        ],
        cwd: "/synthetic/acme-billing".to_owned(),
        env_names: vec!["STRIPE_SECRET_KEY".to_owned()],
        purpose: "List the payouts.".to_owned(),
        risk: String::new(),
        user_request: "Show the last payouts.".to_owned(),
        request_source: String::new(),
        agent_request: String::new(),
        remember: None,
        question,
    }
}

/// The queue of a running broker for the app.
fn queue_of(app: &mut DesktopApp, dir: &TempDir) -> Arc<ApprovalQueue> {
    app.start_broker(&socket_dir(dir));
    let BrokerState::Running(handle) = &app.host.broker else {
        panic!("the broker did not start");
    };
    Arc::clone(handle.approvals())
}

/// Put the question of `agent_id` in the queue and wait until it shows.
fn ask(
    app: &DesktopApp,
    queue: &Arc<ApprovalQueue>,
    agent_id: u64,
    pending: PendingRun,
) -> (Waiter, PendingRun) {
    ask_with_evaluation(app, queue, agent_id, pending, None)
}

fn ask_with_evaluation(
    app: &DesktopApp,
    queue: &Arc<ApprovalQueue>,
    agent_id: u64,
    pending: PendingRun,
    offer: Option<EvaluationOffer>,
) -> (Waiter, PendingRun) {
    let before: Vec<u64> = queue.pending().iter().map(|run| run.id).collect();
    let epoch = app.host.session.epoch().expect("unlocked");
    let waiter = {
        let queue = Arc::clone(queue);
        std::thread::spawn(move || {
            queue.wait_for_evaluation_question(
                pending,
                agent_id,
                epoch,
                [0; 32],
                offer,
                Duration::from_secs(30),
                || true,
            )
        })
    };
    let run = loop {
        if let Some(run) = queue
            .pending()
            .into_iter()
            .find(|run| !before.contains(&run.id))
        {
            break run;
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    (waiter, run)
}

fn evaluation_offer(item_id: u64) -> EvaluationOffer {
    EvaluationOffer {
        agent_id: 1,
        project: project("acme-billing"),
        action: ActionKind::Read,
        items: vec![EvaluationItem {
            name: "Unclassified key".to_owned(),
            confirmation: crate::vault::bouncer_scopes::EvaluationConfirmation {
                item_id,
                revision: 1,
                environment: crate::vault::Environment::Production,
                risk: crate::vault::RiskLevel::High,
                hosts: vec!["api.stripe.com".to_owned()],
            },
        }],
        command_binding: Some("synthetic-command-and-script-digest".to_owned()),
    }
}

#[test]
fn compatibility_evaluation_cannot_be_encoded_remotely_and_has_no_ui_draft() {
    let dir = TempDir::new().expect("dir");
    let (mut app, item_id) = unlocked_app_with_item(&dir);
    let queue = queue_of(&mut app, &dir);
    let pending_run = run(
        "Claude Code",
        question(vec![item(item_id, "Unclassified key")], &[]),
    );
    let (waiter, pending) = ask(&app, &queue, 1, pending_run.clone());
    app.place = Place::Decisions;
    let (text, _) = frames(&mut app, WIDE, 2);
    assert!(!text.contains("Let the bouncer decide next time"), "{text}");
    let offer = evaluation_offer(item_id);
    let evaluate = Answer::Evaluate {
        offer: offer.clone(),
        confirmations: vec![offer.items[0].confirmation.clone()],
    };
    decisions::apply(
        &mut app,
        &egui::Context::default(),
        &pending,
        evaluate.clone(),
    );
    assert!(
        app.owner.check.is_none(),
        "an unoffered permission never starts authentication"
    );
    assert!(
        decisions::remote_choice(&pending, &evaluate).is_none(),
        "remote questions cannot encode this permission"
    );
    queue.deny(pending.id);
    waiter.join().expect("waiter").expect("denied");

    let (waiter, pending) = ask_with_evaluation(&app, &queue, 1, pending_run, Some(offer.clone()));
    // The obsolete evaluation setup stays hidden even for a queued compatibility offer.
    let (text, _) = frames(&mut app, WIDE, 3);
    for hidden in [
        "Let the bouncer decide next time",
        "Allow once and enable bouncer",
    ] {
        assert!(!text.contains(hidden), "offered: {hidden}: {text}");
    }
    assert!(decisions::evaluation_confirmations(&app).is_none());
    assert!(app.owner.check.is_none(), "offered: no owner check");
    frames(&mut app, WIDE, 2);
    assert!(decisions::evaluation_confirmations(&app).is_none());
    decisions::select_key(&mut app, Key::Run(pending.id));
    assert!(
        decisions::evaluation_confirmations(&app).is_none(),
        "selection clears edits"
    );
    frames(&mut app, WIDE, 2);
    assert_eq!(decisions::evaluation_confirmations(&app), None);
    app.lock_vault(None);
    assert!(
        decisions::evaluation_confirmations(&app).is_none(),
        "locking clears edits"
    );
    waiter
        .join()
        .expect("waiter")
        .expect("lock settles the question");
}

/// A capture whose program can be kept shows "Allow Once" and "Allow This Program"
/// (owner decision D2). "Allow This Program" starts the owner check only when the
/// question offers it, and it never goes to another Mac.
#[test]
fn allow_this_program_shows_only_when_the_question_offers_it() {
    let dir = TempDir::new().expect("dir");
    let (mut app, _) = unlocked_app_with_item(&dir);
    let queue = queue_of(&mut app, &dir);
    app.place = Place::Decisions;
    let plain = question(Vec::new(), &[]);
    assert!(!decisions::offers_program(&plain));
    let (waiter, pending) = ask(&app, &queue, 1, run("Claude Code", plain));
    let (text, _) = frames(&mut app, WIDE, 2);
    assert!(!text.contains("Allow This Program"), "{text}");
    decisions::apply(
        &mut app,
        &egui::Context::default(),
        &pending,
        Answer::Program,
    );
    assert!(
        app.owner.check.is_none(),
        "an unoffered answer needs no check"
    );
    queue.deny(pending.id);
    waiter.join().expect("waiter").expect("denied");

    let mut offered = question(Vec::new(), &[]);
    offered.valid_answers = vec![AnswerKind::Once, AnswerKind::AllowProgram];
    assert!(decisions::offers_program(&offered));
    let (waiter, pending) = ask(&app, &queue, 1, run("Claude Code", offered));
    let (text, _) = frames(&mut app, WIDE, 2);
    assert!(text.contains("Allow This Program"), "{text}");
    assert!(text.contains("Allow Once"), "{text}");
    assert!(decisions::remote_choice(&pending, &Answer::Program).is_none());
    decisions::apply(
        &mut app,
        &egui::Context::default(),
        &pending,
        Answer::Program,
    );
    assert!(
        app.owner.check.is_some(),
        "Allow This Program needs the owner check"
    );
    queue.deny(pending.id);
    waiter.join().expect("waiter").expect("denied");
}

/// A capture question carries the rule flags of its argv for the watch policy, but the
/// owner's window never says that a command like it asks every time: the capture asks by
/// its own rules, and "Allow This Program" ends its questions. A run with the same flag
/// still says it.
#[test]
fn a_flagged_capture_never_says_that_it_asks_every_time() {
    const EVERY: &str = "A command like this asks every time.";
    let flagged = |capture: bool, answers: Vec<AnswerKind>| {
        let mut question = question(Vec::new(), &[]);
        question.flags = vec!["secret_output".to_owned()];
        question.why = "It runs outside the sandbox of the agent.".to_owned();
        question.capture = capture;
        question.valid_answers = answers;
        question
    };
    let run_question = flagged(false, vec![AnswerKind::Once]);
    assert_eq!(decisions::asks_every_time(&run_question), Some(EVERY));
    let capture = flagged(true, vec![AnswerKind::Once]);
    assert_eq!(decisions::asks_every_time(&capture), None);
    let kept = flagged(true, vec![AnswerKind::Once, AnswerKind::AllowProgram]);
    assert_eq!(decisions::asks_every_time(&kept), None);
    // Any question that offers "Allow This Program" leaves it out.
    let offered = flagged(false, vec![AnswerKind::Once, AnswerKind::AllowProgram]);
    assert_eq!(decisions::asks_every_time(&offered), None);
    // The flags stay for the watch policy.
    assert_eq!(kept.flags, vec!["secret_output".to_owned()]);

    // Drawn: the run says it, the capture with "Allow This Program" does not.
    let dir = TempDir::new().expect("dir");
    let (mut app, _) = unlocked_app_with_item(&dir);
    let queue = queue_of(&mut app, &dir);
    app.place = Place::Decisions;
    let (waiter, pending) = ask(&app, &queue, 1, run("Claude Code", run_question));
    let (text, _) = frames(&mut app, WIDE, 3);
    assert!(text.contains(EVERY), "{text}");
    queue.deny(pending.id);
    waiter.join().expect("waiter").expect("denied");
    let (waiter, pending) = ask(&app, &queue, 1, run("Claude Code", kept));
    let (text, _) = frames(&mut app, WIDE, 3);
    assert!(text.contains("Allow This Program"), "{text}");
    assert!(!text.contains(EVERY), "{text}");
    queue.deny(pending.id);
    waiter.join().expect("waiter").expect("denied");
}

/// `frames` frames of the whole app at `size`. Returns the painted text of the last one,
/// and each text that runs past the right edge of its clip.
fn frames(app: &mut DesktopApp, size: Vec2, frames: usize) -> (String, Vec<String>) {
    let ctx = egui::Context::default();
    let mut text = String::new();
    let mut past = Vec::new();
    for _ in 0..frames {
        let input = RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, size)),
            ..Default::default()
        };
        let output = ctx.run_ui(input, |ui| draw(app, ui));
        text.clear();
        past.clear();
        for clipped in &output.shapes {
            collect(&clipped.shape, &mut text);
            past_edge(&clipped.shape, clipped.clip_rect, size, &mut past);
        }
        output.drop_without_applying_deltas();
    }
    (text, past)
}

/// Texts that show in their clip and run past its right edge or past the window.
fn past_edge(shape: &egui::Shape, clip: Rect, size: Vec2, out: &mut Vec<String>) {
    match shape {
        egui::Shape::Text(text) => {
            let rect = text.galley.rect.translate(text.pos.to_vec2());
            let edge = clip.right().min(size.x) + 1.0;
            if rect.intersects(clip) && !text.galley.text().is_empty() && rect.right() > edge {
                out.push(text.galley.text().to_owned());
            }
        }
        egui::Shape::Vec(nested) => nested
            .iter()
            .for_each(|inner| past_edge(inner, clip, size, out)),
        _ => {}
    }
}

#[test]
fn timers_count_down_the_five_minute_wait() {
    let wait = Duration::from_secs(300);
    assert_eq!(
        time_left(wait, Duration::from_secs(8)),
        Duration::from_secs(292)
    );
    assert_eq!(time_left(wait, Duration::from_secs(400)), Duration::ZERO);
    assert_eq!(clock(Duration::from_secs(292)), "4:52");
    assert_eq!(clock(Duration::from_millis(299_400)), "5:00");
    assert_eq!(clock(Duration::from_millis(59_001)), "1:00");
    assert_eq!(clock(Duration::from_secs(9)), "0:09");
    assert_eq!(clock(Duration::ZERO), "0:00");
    assert_eq!(crate::broker::server::QUESTION_WAIT, wait);
}

/// The main button follows the answers that can take effect
/// ([`QuestionInfo::valid_answers`]): production first, then the project answer, then the
/// correction of a default production value. Without one, Allow Once is the main button.
#[test]
fn the_main_answer_follows_the_valid_answers() {
    let plain = question(vec![item(1, "Stripe test")], &[]);
    assert_eq!(primary(&plain), None);
    assert_eq!(primary_label(&plain), None);

    let in_project = question(
        vec![item(1, "Stripe test")],
        &[AnswerKind::InProject(ActionKind::Change)],
    );
    assert_eq!(
        primary(&in_project),
        Some(Primary::InProject(ActionKind::Change))
    );
    assert_eq!(
        primary_label(&in_project).as_deref(),
        Some("Allow Change in acme-billing")
    );

    let mut live = item(2, "Stripe live");
    live.production = true;
    let production = question(vec![live], &[AnswerKind::Production(ActionKind::Deploy)]);
    assert_eq!(
        primary_label(&production).as_deref(),
        Some("Allow production: Deploy in acme-billing")
    );

    let mut unknown = item(3, "OpenAI API");
    unknown.unconfirmed = true;
    let correct = question(vec![unknown.clone()], &[AnswerKind::CorrectEnvironment]);
    assert_eq!(primary(&correct), Some(Primary::Correct));
    assert_eq!(primary_label(&correct).as_deref(), Some("Development"));
    // A project answer comes before the correction; the correction stays on the card.
    let both = question(
        vec![unknown],
        &[
            AnswerKind::CorrectEnvironment,
            AnswerKind::InProject(ActionKind::Read),
        ],
    );
    assert_eq!(primary(&both), Some(Primary::InProject(ActionKind::Read)));

    // Without a project nothing is remembered.
    let mut nowhere = in_project.clone();
    nowhere.project = None;
    assert_eq!(primary_label(&nowhere), None);

    // A long project name is cut in the button.
    let mut long = in_project;
    long.project = Some(project("a-very-long-project-name-for-the-narrow-window"));
    let label = primary_label(&long).expect("a label");
    assert!(label.ends_with('…'), "{label}");
    assert!(
        label.chars().count() <= "Allow Change in ".len() + 28,
        "{label}"
    );
    assert_eq!(action_label(ActionKind::Delete), "Delete");
}

#[test]
fn the_next_question_takes_the_place_of_the_answered_one() {
    assert_eq!(next_selection(&[], Some(4), 0), None);
    assert_eq!(next_selection(&[4, 5, 6], None, 0), Some(4));
    assert_eq!(next_selection(&[4, 5, 6], Some(5), 1), Some(5));
    // 5 was answered at place 1: 6 takes its place.
    assert_eq!(next_selection(&[4, 6], Some(5), 1), Some(6));
    // The last one was answered: the one before it.
    assert_eq!(next_selection(&[4, 5], Some(6), 2), Some(5));
}

/// The list has "Waiting" with the questions, the least time left first. Requests and
/// Suggestions have no section until the vault keeps them. The badge counts what blocks
/// an agent.
#[test]
fn the_list_has_waiting_questions_in_order_and_no_empty_sections() {
    let dir = TempDir::new().expect("temp dir");
    let (mut app, item_id) = unlocked_app_with_item(&dir);
    app.place = Place::Decisions;
    let (text, _) = frames(&mut app, DEFAULT, 3);
    // A new vault: no decisions yet, and the totals of the week (frame 9c).
    assert!(text.contains("No decisions yet"), "{text}");
    assert!(text.contains("This week"), "{text}");
    assert!(text.contains("by you · 0 automatic this week"), "{text}");

    let queue = queue_of(&mut app, &dir);
    let (first_waiter, first) = ask(
        &app,
        &queue,
        1,
        run(
            "Claude Code",
            question(vec![item(item_id, "Guarded key")], &[]),
        ),
    );
    std::thread::sleep(Duration::from_millis(20));
    let (second_waiter, second) = ask(
        &app,
        &queue,
        2,
        run("Codex", question(vec![item(item_id, "Guarded key")], &[])),
    );
    let pending = queue.pending();
    let waiting = decisions::waiting(&app, &pending);
    assert_eq!(
        waiting.iter().map(|w| w.run.id).collect::<Vec<_>>(),
        [first.id, second.id],
        "the least time left first"
    );
    assert!(waiting[0].left <= waiting[1].left);
    assert_eq!(decisions::badge_count(&app, &pending), 2);

    let (text, _) = frames(&mut app, DEFAULT, 3);
    for expected in [
        "Waiting",
        "Guarded key",
        "Claude Code · acme-billing",
        "Codex · acme-billing",
        "left to answer",
    ] {
        assert!(text.contains(expected), "{expected}: {text}");
    }
    for absent in [
        "Requests",
        "Suggestions",
        "Nothing waits for you",
        "No decisions yet",
    ] {
        assert!(!text.contains(absent), "{absent}: {text}");
    }
    assert!(text.find("Claude Code · acme-billing") < text.find("Codex · acme-billing"));
    // The first question is selected.
    assert_eq!(decisions::selected(&app), Some(first.id));

    assert!(queue.deny(first.id));
    assert!(queue.deny(second.id));
    for waiter in [first_waiter, second_waiter] {
        let settled = waiter.join().expect("waiter").expect("an answer");
        assert_eq!(settled.outcome, ApprovalOutcome::Denied);
    }
}

/// The card says who wants what: the credential with its production cap, the action, the
/// project, the hosts, the command, and why the owner is asked. The bar offers Allow,
/// Dismiss with an optional comment field, and an optional project checkbox. No value
/// shows.
#[test]
fn the_detail_shows_the_facts_the_command_and_why() {
    let dir = TempDir::new().expect("temp dir");
    let (mut app, item_id) = unlocked_app_with_item(&dir);
    let queue = queue_of(&mut app, &dir);
    let mut live = item(item_id, "Live key");
    live.production = true;
    let (waiter, pending) = ask(
        &app,
        &queue,
        1,
        run(
            "Claude Code",
            question(vec![live], &[AnswerKind::Production(ActionKind::Read)]),
        ),
    );
    app.place = Place::Decisions;
    let (text, _) = frames(&mut app, WIDE, 3);
    for expected in [
        "Claude Code wants to use Live key",
        "left to answer",
        "Credential",
        "Production",
        "Action",
        "Read",
        "Project",
        "acme-billing",
        "Sends to",
        "api.stripe.com",
        "Command",
        "curl https://api.stripe.com/v1/payouts",
        "This is a production key, and there is no production rule for reading in acme-billing yet.",
        "Dismiss",
        "Allow",
        "Remember for this project",
        "What the agent says you asked",
    ] {
        assert!(text.contains(expected), "{expected}: {text}");
    }
    assert!(text.contains("Show the last payouts."), "{text}");
    assert!(
        !text.contains("Dismiss with comment"),
        "one Dismiss: {text}"
    );
    // The reason is the title here (ADR 0046): it shows once, without a "Why" group.
    let reason = "This is a production key, and there is no production rule for reading in acme-billing yet.";
    assert_eq!(text.matches(reason).count(), 1, "{text}");
    assert!(!text.contains("Why you are asked"), "{text}");
    assert!(
        text.find(decisions::question_headline(&pending.question)) < text.find("Credential"),
        "the reason headline precedes the credential facts: {text}"
    );
    assert!(!text.contains("ui-owner-token-canary"), "{text}");
    assert!(queue.deny(pending.id));
    waiter.join().expect("waiter").expect("an answer");

    // Goal item B6: when the agent sent a different request, both show.
    let mut changed = run(
        "Claude Code",
        question(vec![item(item_id, "Live key")], &[]),
    );
    changed.agent_request = "Delete the old payouts.".to_owned();
    let (waiter, pending) = ask(&app, &queue, 1, changed);
    let (text, _) = frames(&mut app, WIDE, 3);
    for expected in [
        "What the agent says you asked",
        "\"Show the last payouts.\" (from the agent)",
        "The agent sent a different request: \"Delete the old payouts.\"",
    ] {
        assert!(text.contains(expected), "{expected}: {text}");
    }
    assert!(queue.deny(pending.id));
    waiter.join().expect("waiter").expect("an answer");

    // The command of a command line tool names no host: the card has no "Sends to" row,
    // as in the mockup.
    let mut cli = run("Codex", question(vec![item(item_id, "Live key")], &[]));
    cli.command = ["stripe", "payouts", "list"].map(str::to_owned).to_vec();
    let (waiter, pending) = ask(&app, &queue, 1, cli);
    let (text, _) = frames(&mut app, WIDE, 3);
    assert!(text.contains("stripe payouts list"), "no host: {text}");
    assert!(!text.contains("Sends to"), "no host: {text}");
    assert!(!text.contains("No host in the command"), "no host: {text}");
    assert!(queue.deny(pending.id));
    waiter.join().expect("waiter").expect("an answer");
}

/// Agent avatars: Claude Code orange and Codex green as in the mockup, also for an ID or
/// a member's agent; another agent gets a steady color of its own.
#[test]
fn agent_avatars_have_the_colors_of_the_mockup() {
    use super::kit::agent_color;
    let orange = egui::Color32::from_rgb(217, 119, 87);
    let green = egui::Color32::from_rgb(16, 163, 127);
    for name in ["Claude Code", "claude-code", "Ola's Claude Code"] {
        assert_eq!(agent_color(name), orange, "{name}");
    }
    for name in ["Codex", "codex-cli"] {
        assert_eq!(agent_color(name), green, "{name}");
    }
    assert_eq!(agent_color("Aider"), agent_color("Aider"));
    assert_ne!(agent_color("Aider"), orange);
    assert_ne!(agent_color("Aider"), green);
}

/// "Allow" with "Remember for this project" opens the owner check outside the window.
/// A wrong passphrase approves nothing.
/// After the check the question ends with the answer that the broker remembers for every
/// agent in the project. The next question is selected.
#[test]
fn allow_in_project_needs_the_owner_check_and_selects_the_next_question() {
    let dir = TempDir::new().expect("temp dir");
    let (mut app, item_id) = unlocked_app_with_item(&dir);
    let queue = queue_of(&mut app, &dir);
    let offered = question(
        vec![item(item_id, "Guarded key")],
        &[AnswerKind::InProject(ActionKind::Read)],
    );
    let (waiter, first) = ask(&app, &queue, 1, run("Claude Code", offered.clone()));
    std::thread::sleep(Duration::from_millis(20));
    let (other_waiter, second) = ask(&app, &queue, 2, run("Codex", offered));
    app.place = Place::Decisions;
    let (text, _) = frames(&mut app, DEFAULT, 3);
    assert!(text.lines().any(|line| line.trim() == "Allow"), "{text}");
    assert!(text.contains("Remember for this project"), "{text}");
    assert!(!text.contains("Allow Read in acme-billing"), "{text}");
    assert_eq!(decisions::selected(&app), Some(first.id));

    let ctx = egui::Context::default();
    decisions::apply(&mut app, &ctx, &first, Answer::InProject(ActionKind::Read));
    let check = app.owner.check.as_ref().expect("the owner check opens");
    assert!(
        check
            .request
            .describe()
            .contains("Allow reading in \"acme-billing\" for every agent"),
        "{}",
        check.request.describe()
    );
    assert!(
        app.confirm_owner_now(OwnerCheck::passphrase(WRONG))
            .is_err()
    );
    assert_eq!(
        queue.pending().len(),
        2,
        "a wrong passphrase approves nothing"
    );

    decisions::apply(&mut app, &ctx, &first, Answer::InProject(ActionKind::Read));
    app.confirm_owner_now(OwnerCheck::passphrase(PASS))
        .expect("owner check");
    let settled = waiter.join().expect("waiter").expect("an answer");
    assert_eq!(settled.outcome, ApprovalOutcome::Approved);
    let answer = settled.answer.expect("the answer to remember");
    assert_eq!(answer.project.label, "acme-billing");
    assert_eq!(answer.action, ActionKind::Read);
    assert!(!answer.production);
    assert!(
        app.status_text
            .contains("Apassy remembers reading in acme-billing for all agents"),
        "{}",
        app.status_text
    );

    frames(&mut app, DEFAULT, 1);
    assert_eq!(
        decisions::selected(&app),
        Some(second.id),
        "the next question"
    );
    assert!(queue.deny(second.id));
    other_waiter.join().expect("waiter").expect("an answer");
}

/// "Never for AGENT" denies the question and saves the exception without an owner check:
/// it only takes authority away (ADR 0025 §3f). So do "Always Ask" and "Disconnect".
#[test]
fn stricter_answers_need_no_owner_check() {
    let dir = TempDir::new().expect("temp dir");
    let (mut app, item_id) = unlocked_app_with_item(&dir);
    let queue = queue_of(&mut app, &dir);
    let (agent, _) = app.host.session.register_agent("UI agent").expect("agent");
    let ctx = egui::Context::default();

    let (waiter, pending) = ask(
        &app,
        &queue,
        agent.id,
        run(
            "UI agent",
            question(vec![item(item_id, "Guarded key")], &[]),
        ),
    );
    decisions::apply(&mut app, &ctx, &pending, Answer::Never);
    assert!(app.owner.check.is_none(), "no owner check");
    let settled = waiter.join().expect("waiter").expect("an answer");
    assert_eq!(settled.outcome, ApprovalOutcome::Denied);
    let exceptions = app
        .host
        .session
        .with_vault(|vault| vault.agent_exceptions(agent.id))
        .expect("open")
        .expect("read");
    assert!(
        exceptions
            .iter()
            .any(|e| e.item_id == item_id && e.kind == ExceptionKind::Never),
        "{exceptions:?}"
    );
    assert!(
        app.status_text.contains("UI agent never gets Guarded key"),
        "{}",
        app.status_text
    );

    let (waiter, pending) = ask(
        &app,
        &queue,
        agent.id,
        run(
            "UI agent",
            question(vec![item(item_id, "Guarded key")], &[]),
        ),
    );
    decisions::apply(&mut app, &ctx, &pending, Answer::AlwaysAsk);
    assert!(app.owner.check.is_none());
    waiter.join().expect("waiter").expect("an answer");
    let standing = app
        .host
        .session
        .with_vault(|vault| vault.agent_exceptions(agent.id))
        .expect("open")
        .expect("read");
    assert!(standing.iter().any(|e| e.kind == ExceptionKind::AlwaysAsk));

    // "Disconnect…" asks once in a sheet, then revokes the agent: no owner check.
    let (waiter, pending) = ask(
        &app,
        &queue,
        agent.id,
        run(
            "UI agent",
            question(vec![item(item_id, "Guarded key")], &[]),
        ),
    );
    app.place = Place::Decisions;
    // Enter the view and select its row before opening transient detail state.
    frames(&mut app, DEFAULT, 3);
    decisions::select_key(&mut app, Key::Run(pending.id));
    decisions::apply(&mut app, &ctx, &pending, Answer::Disconnect);
    assert!(decisions::disconnecting(&app));
    let (text, _) = frames(&mut app, DEFAULT, 3);
    assert!(text.contains("Disconnect UI agent?"), "{text}");
    assert!(app.owner.check.is_none());
    assert_eq!(queue.pending().len(), 1, "nothing before the confirmation");
    assert!(queue.deny(pending.id));
    waiter.join().expect("waiter").expect("an answer");
    frames(&mut app, DEFAULT, 1);
    assert!(
        !decisions::disconnecting(&app),
        "the sheet goes with its question"
    );
}

/// "Development" on a credential that is production only by default needs the owner
/// check: the bouncer is then less careful. "Production" is stricter and needs none.
/// The question still waits after either.
#[test]
fn a_correction_toward_development_needs_the_owner_check() {
    let dir = TempDir::new().expect("temp dir");
    let (mut app, item_id) = unlocked_app_with_item(&dir);
    let queue = queue_of(&mut app, &dir);
    let mut unknown = item(item_id, "Guarded key");
    unknown.unconfirmed = true;
    let (waiter, pending) = ask(
        &app,
        &queue,
        1,
        run(
            "Codex",
            question(vec![unknown], &[AnswerKind::CorrectEnvironment]),
        ),
    );
    app.place = Place::Decisions;
    let (text, _) = frames(&mut app, DEFAULT, 3);
    for expected in ["Allow as dev", "Allow as prod", "Dismiss"] {
        assert!(text.contains(expected), "{expected}: {text}");
    }
    assert!(!text.contains("Dismiss with comment"), "{text}");
    let environment = |app: &DesktopApp| {
        app.host
            .session
            .declaration(item_id)
            .expect("read")
            .map(|declaration| declaration.environment)
    };
    let before = environment(&app);
    let ctx = egui::Context::default();
    decisions::apply(
        &mut app,
        &ctx,
        &pending,
        Answer::Development {
            item_id,
            name: "Guarded key".to_owned(),
        },
    );
    assert!(app.owner.check.is_some(), "the owner check opens");
    assert!(
        app.confirm_owner_now(OwnerCheck::passphrase(WRONG))
            .is_err()
    );
    assert_eq!(environment(&app), before);
    decisions::apply(
        &mut app,
        &ctx,
        &pending,
        Answer::Development {
            item_id,
            name: "Guarded key".to_owned(),
        },
    );
    app.confirm_owner_now(OwnerCheck::passphrase(PASS))
        .expect("owner check");
    assert_eq!(
        environment(&app),
        before,
        "broker commits after final baseline check"
    );
    assert!(
        queue.pending().is_empty(),
        "classification also allows the run"
    );
    let settled = waiter.join().expect("waiter").expect("an answer");
    assert_eq!(
        settled.classification,
        Some(crate::vault::Environment::Development)
    );
}

/// The agent page shows, it does not configure: the note saves without a check, and the
/// removal of an exception that gives authority back waits for the owner check. A listed
/// item ("Only") goes at once.
#[test]
fn the_agent_page_saves_the_note_and_removes_an_exception_after_the_check() {
    let dir = TempDir::new().expect("temp dir");
    let (mut app, item_id) = unlocked_app_with_item(&dir);
    let (agent, _) = app
        .host
        .session
        .register_agent("CI on GitHub")
        .expect("agent");
    app.host
        .session
        .with_vault(|vault| vault.add_agent_exception(agent.id, item_id, ExceptionKind::Never))
        .expect("open")
        .expect("exception");
    app.place = Place::Agents;
    app.owner_ui.selected_agent = Some(agent.id);
    let (text, _) = frames(&mut app, WIDE, 3);
    for expected in [
        "CI on GitHub",
        concat!("This ", crate::computer!(), " · connected"),
        // Four tiles, as in the mockup (frame 4).
        "Runs",
        "Asked you",
        "Denied",
        "Median answer",
        // A new agent sees no credential until the owner chooses some (frame 13a).
        "Choose what it can see",
        "It sees no credentials yet.",
        "Choose Credentials…",
        "Recent runs",
        "No runs yet",
        "Can see",
        "Guarded key",
        "Never",
        "Remove",
        "Disconnect…",
    ] {
        assert!(text.contains(expected), "{expected}: {text}");
    }
    // As in the mockup: no list of actions, no token row, no 9999; "⋯" has the rest.
    for absent in [
        "Process access",
        "Actions this week",
        "Give access",
        "Reconnect",
        "9999",
    ] {
        assert!(!text.contains(absent), "{absent}: {text}");
    }
    // A connected agent without "only these items" sees each credential name.
    app.host
        .session
        .with_vault(|vault| vault.set_agent_sees_all(agent.id, true))
        .expect("open")
        .expect("sees all");
    app.set_ok("changed");
    let (text, _) = frames(&mut app, WIDE, 3);
    assert!(
        text.contains("All credential names, never values"),
        "{text}"
    );
    assert!(!text.contains("Choose what it can see"), "{text}");

    // The note: no owner check.
    app.ui.agents.note = Some((
        agent.id,
        "CI agent for Acme, only the Stripe test key.".to_owned(),
    ));
    agents::save_note(&mut app, agent.id);
    assert!(app.owner.check.is_none());
    let note = app
        .host
        .session
        .with_vault(|vault| vault.agent_note(agent.id))
        .expect("open")
        .expect("read");
    assert_eq!(note, "CI agent for Acme, only the Stripe test key.");

    // Removing "Never" gives authority back: the owner check first.
    let exceptions = |app: &DesktopApp| {
        app.host
            .session
            .with_vault(|vault| vault.agent_exceptions(agent.id))
            .expect("open")
            .expect("read")
    };
    let never = exceptions(&app)[0].clone();
    let ctx = egui::Context::default();
    agents::remove_exception(&mut app, &ctx, &agent, &never);
    assert!(app.owner.check.is_some());
    assert!(
        app.confirm_owner_now(OwnerCheck::passphrase(WRONG))
            .is_err()
    );
    assert_eq!(
        exceptions(&app).len(),
        1,
        "a wrong passphrase removes nothing"
    );
    agents::remove_exception(&mut app, &ctx, &agent, &never);
    app.confirm_owner_now(OwnerCheck::passphrase(PASS))
        .expect("owner check");
    assert!(exceptions(&app).is_empty());

    // A listed item goes without a check: the agent sees less.
    app.host
        .session
        .with_vault(|vault| vault.add_agent_exception(agent.id, item_id, ExceptionKind::Only))
        .expect("open")
        .expect("listed");
    let only = exceptions(&app)
        .into_iter()
        .find(|e| e.kind == ExceptionKind::Only)
        .expect("listed");
    agents::remove_exception(&mut app, &ctx, &agent, &only);
    assert!(app.owner.check.is_none());
    assert!(
        exceptions(&app)
            .iter()
            .all(|e| e.kind != ExceptionKind::Only)
    );
}

/// Decisions and Agents draw at the default and the smallest window, with the sidebar
/// full, collapsed, and floating: with a question, with an agent, and empty. No text runs
/// past the edge.
#[test]
fn decisions_and_agents_draw_at_every_size_with_and_without_content() {
    #[derive(Debug, Clone, Copy)]
    enum Sidebar {
        Full,
        Collapsed,
        Float,
    }
    let dir = TempDir::new().expect("temp dir");
    let (mut app, item_id) = unlocked_app_with_item(&dir);
    let check = |app: &mut DesktopApp, place: Place, expected: &[&str]| {
        for size in [DEFAULT, SMALLEST] {
            for sidebar in [Sidebar::Full, Sidebar::Collapsed, Sidebar::Float] {
                app.place = place.clone();
                app.ui.sidebar_hidden = matches!(sidebar, Sidebar::Collapsed);
                app.ui.sidebar_float = matches!(sidebar, Sidebar::Float);
                let (text, past) = frames(app, size, 3);
                let at = format!("{place:?} at {size:?}, {sidebar:?}");
                for needle in expected {
                    assert!(text.contains(needle), "{needle} in {at}: {text}");
                }
                assert!(past.is_empty(), "past the edge in {at}: {past:?}");
            }
        }
    };
    // Empty states.
    check(
        &mut app,
        Place::Decisions,
        &["Decisions", "No decisions yet"],
    );
    check(
        &mut app,
        Place::Agents,
        &["Agents", "No agents yet", "Connect an Agent"],
    );

    // With content: a long production question and an agent with an exception.
    let queue = queue_of(&mut app, &dir);
    let mut live = item(
        item_id,
        "A production key with a rather long name for the card",
    );
    live.production = true;
    let mut long = question(vec![live], &[AnswerKind::Production(ActionKind::Delete)]);
    long.project = Some(project("a-very-long-project-name-for-the-narrow-window"));
    let (waiter, pending) = ask(&app, &queue, 1, run("Claude Code", long));
    check(
        &mut app,
        Place::Decisions,
        &[
            "Waiting",
            "Dismiss",
            "Allow",
            "Remember for this project",
            "left to answer",
        ],
    );
    let (agent, _) = app.host.session.register_agent("Codex").expect("agent");
    app.host
        .session
        .with_vault(|vault| vault.add_agent_exception(agent.id, item_id, ExceptionKind::AlwaysAsk))
        .expect("open")
        .expect("exception");
    app.owner_ui.selected_agent = Some(agent.id);
    // A new agent sees no credential: "Choose what it can see" comes first (frame 13a).
    check(
        &mut app,
        Place::Agents,
        &["Codex", "Choose what it can see", "Choose Credentials…"],
    );
    // Its exception and "Disconnect…" follow below: in view in the default window.
    app.ui.sidebar_hidden = false;
    app.ui.sidebar_float = false;
    let (text, past) = frames(&mut app, DEFAULT, 3);
    for needle in ["Guarded key", "Always Ask", "Disconnect…"] {
        assert!(
            text.contains(needle),
            "{needle} in Agents at {DEFAULT:?}: {text}"
        );
    }
    assert!(past.is_empty(), "past the edge: {past:?}");
    assert!(queue.deny(pending.id));
    waiter.join().expect("waiter").expect("an answer");
}

/// The size of the floating question window (`floating_prompt`).
const QUESTION_WINDOW: Vec2 = decisions::PROMPT_SIZE;

/// What a frame paints, in order: the fills of rects, and the texts with their clip.
enum Painted {
    Fill(Rect, egui::Color32),
    Text {
        rect: Rect,
        clip: Rect,
        text: String,
    },
}

fn painted(shapes: &[egui::epaint::ClippedShape]) -> Vec<Painted> {
    fn walk(shape: &egui::Shape, clip: Rect, out: &mut Vec<Painted>) {
        match shape {
            egui::Shape::Rect(rect) => out.push(Painted::Fill(rect.rect, rect.fill)),
            egui::Shape::Text(text) => out.push(Painted::Text {
                rect: text.galley.rect.translate(text.pos.to_vec2()),
                clip,
                text: text.galley.text().to_owned(),
            }),
            egui::Shape::Vec(nested) => nested.iter().for_each(|inner| walk(inner, clip, out)),
            _ => {}
        }
    }
    let mut out = Vec::new();
    for clipped in shapes {
        walk(&clipped.shape, clipped.clip_rect, &mut out);
    }
    out
}

/// The question window in `shapes`: a fill of the window color comes before the
/// countdown and holds it, and each text of the question that shows stays inside the
/// margin of that fill. `native`: the fill has the size of the window. The tour draws the
/// window inside an egui window of the main one, which sizes the frame to its content,
/// so there the fill is at most as wide as the window. Returns the texts of the window.
fn assert_question_window(shapes: &[egui::epaint::ClippedShape], at: &str, native: bool) -> String {
    let painted = painted(shapes);
    let color = super::kit::palette().window;
    let countdown = painted
        .iter()
        .position(|shape| matches!(shape, Painted::Text { text, .. } if text.ends_with(" left")));
    let Some(countdown) = countdown else {
        panic!("{at}: no countdown");
    };
    let Painted::Text { rect: timer, .. } = &painted[countdown] else {
        unreachable!()
    };
    let timer = timer.center();
    let fill = painted[..countdown].iter().rposition(|shape| {
        matches!(shape, Painted::Fill(rect, fill)
        if *fill == color
            && rect.contains(timer)
            && if native {
                (rect.size() - QUESTION_WINDOW).length() < 1.0
            } else {
                rect.width() <= QUESTION_WINDOW.x + 1.0
            })
    });
    let Some(fill) = fill else {
        let fills: Vec<Rect> = painted
            .iter()
            .filter_map(|shape| match shape {
                Painted::Fill(rect, fill) if *fill == color => Some(*rect),
                _ => None,
            })
            .collect();
        panic!(
            "{at}: no fill of the window color under the question window; countdown at {timer:?}, fills of the window color {fills:?}"
        );
    };
    let Painted::Fill(window, _) = &painted[fill] else {
        unreachable!()
    };
    let window = *window;
    let margin = decisions::PROMPT_MARGIN;
    let (left, right) = (
        window.left() + margin.leftf() - 1.0,
        window.right() - margin.rightf() + 1.0,
    );
    let mut texts = String::new();
    for shape in &painted[fill + 1..] {
        let Painted::Text { rect, clip, text } = shape else {
            continue;
        };
        if text.is_empty() || !rect.intersects(*clip) || !rect.intersects(window) {
            continue;
        }
        assert!(
            rect.left() >= left && rect.right() <= right,
            "{at}: {text:?} at {rect:?} is not inside the margin of the window {window:?}"
        );
        texts.push_str(text);
        texts.push('\n');
    }
    assert!(
        texts.contains(" left"),
        "{at}: the countdown is not in the window: {texts}"
    );
    texts
}

/// The floating question window is a window of its own (an immediate viewport). eframe
/// clears it to transparent black, and the window color of the app applies to the main
/// window only: Apassy 0.5.22 showed the question on black, with the countdown cut at the
/// right edge. The window paints the window color under the question and keeps a margin.
/// The screenshot tour draws it inside the main window through the same frame.
#[test]
fn the_question_window_paints_its_background_and_keeps_a_margin() {
    use std::cell::RefCell;
    use std::rc::Rc;

    let dir = TempDir::new().expect("temp dir");
    let (mut app, item_id) = unlocked_app_with_item(&dir);
    let queue = queue_of(&mut app, &dir);
    // The header has the agent and a long project name on the left, and the countdown
    // with "1 of 2" on the right.
    let mut long = question(vec![item(item_id, "Payout key")], &[]);
    long.project = Some(project("a-very-long-project-name-for-the-narrow-window"));
    let (waiter, pending) = ask(&app, &queue, 1, run("Claude Code", long));
    let mut second = question(vec![item(item_id, "Guarded key")], &[]);
    second.project = Some(project("acme-billing"));
    let (second_waiter, second_pending) = ask(&app, &queue, 2, run("Codex", second));

    // A native window, as eframe shows it: a nested pass of the same context.
    let windows = Rc::new(RefCell::new(Vec::<Vec<egui::epaint::ClippedShape>>::new()));
    {
        let windows = Rc::clone(&windows);
        egui::Context::set_immediate_viewport_renderer(move |ctx, mut viewport| {
            let input = RawInput {
                viewport_id: viewport.ids.this,
                viewports: std::iter::once((viewport.ids.this, egui::ViewportInfo::default()))
                    .collect(),
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, QUESTION_WINDOW)),
                ..Default::default()
            };
            let mut output = ctx.run_ui(input, |ui| (viewport.viewport_ui_cb)(ui));
            windows
                .borrow_mut()
                .push(std::mem::take(&mut output.shapes));
            output.drop_without_applying_deltas();
        });
    }
    let main = RawInput {
        screen_rect: Some(Rect::from_min_size(Pos2::ZERO, DEFAULT)),
        ..Default::default()
    };
    let ctx = egui::Context::default();
    ctx.set_embed_viewports(false);
    for _ in 0..3 {
        ctx.run_ui(main.clone(), |ui| draw(&mut app, ui))
            .drop_without_applying_deltas();
    }
    let native = windows
        .borrow()
        .last()
        .cloned()
        .expect("the window was shown");
    let texts = assert_question_window(&native, "native window", true);
    assert!(texts.contains("1 of 2"), "{texts}");

    // The screenshot tour: the same window inside the main one.
    app.tour_question_window(true);
    let ctx = egui::Context::default();
    let mut embedded = Vec::new();
    // An egui window fades in: a second between the frames ends the fade, so its colors
    // are the palette's.
    for second in 0..3 {
        let input = RawInput {
            time: Some(f64::from(second)),
            ..main.clone()
        };
        let mut output = ctx.run_ui(input, |ui| draw(&mut app, ui));
        embedded = std::mem::take(&mut output.shapes);
        output.drop_without_applying_deltas();
    }
    assert_question_window(&embedded, "tour window", false);
    app.tour_question_window(false);

    for (queue_id, waiter) in [(pending.id, waiter), (second_pending.id, second_waiter)] {
        assert!(queue.deny(queue_id));
        waiter.join().expect("waiter").expect("an answer");
    }
}

// ---- Requests and Suggestions (ADR 0025 §5, §6). ----

/// A synthetic key of a provider with a known prefix.
fn fake(prefix: &str, len: usize) -> String {
    format!("{prefix}{}", &"EXAMPLE0".repeat(len / 8 + 1)[..len])
}

/// The open request of `agent` for a credential. The agent is registered at its first
/// request. Returns the agent ID and the request ID.
fn ask_for_key(app: &mut DesktopApp, agent: &str, name: &str, where_to_get: &str) -> (u64, u64) {
    let known = app
        .host
        .session
        .with_vault(|vault| vault.credential_requests(false))
        .expect("open")
        .expect("read")
        .into_iter()
        .find(|request| request.agent_name == agent)
        .map(|request| request.agent_id);
    let agent_id = match known {
        Some(id) => id,
        None => app.host.session.register_agent(agent).expect("agent").0.id,
    };
    let request = app
        .host
        .session
        .with_vault(|vault| {
            vault.open_credential_request(&NewCredentialRequest {
                agent_id,
                agent_name: agent.to_owned(),
                project_key: "/synthetic/acme-billing".to_owned(),
                project_label: "acme-billing".to_owned(),
                name: name.to_owned(),
                purpose: "Run the payout tests against the Stripe test mode.".to_owned(),
                where_to_get: where_to_get.to_owned(),
                folder: None,
            })
        })
        .expect("open")
        .expect("request");
    (agent_id, request)
}

fn request_of(app: &DesktopApp, id: u64) -> CredentialRequest {
    app.host
        .session
        .with_vault(|vault| vault.credential_request(id))
        .expect("open")
        .expect("request")
}

fn propose(
    app: &DesktopApp,
    item_id: u64,
    kind: CorrectionKind,
    proposed: &str,
    facts: serde_json::Value,
) -> u64 {
    app.host
        .session
        .with_vault(|vault| vault.propose_correction(item_id, kind, proposed, &facts))
        .expect("open")
        .expect("propose")
        .expect("a new correction")
}

fn correction_of(app: &DesktopApp, item_id: u64, id: u64) -> Correction {
    app.host
        .session
        .with_vault(|vault| vault.item_corrections(item_id))
        .expect("open")
        .expect("read")
        .into_iter()
        .find(|correction| correction.id == id)
        .expect("the correction")
}

fn environment_of(app: &DesktopApp, item_id: u64) -> Option<crate::vault::Environment> {
    app.host
        .session
        .declaration(item_id)
        .expect("read")
        .map(|declaration| declaration.environment)
}

/// The domain of "where to get it" is the host that a browser would open: user info
/// does not fool it, a bare host counts, and a look-alike name that is not plain ASCII
/// shows as no domain.
#[test]
fn the_domain_of_where_to_get_it_is_the_real_host() {
    assert_eq!(
        decisions::where_domains("Create one at https://dashboard.stripe.com/test/apikeys"),
        ["dashboard.stripe.com"]
    );
    assert_eq!(
        decisions::where_domains("https://dashboard.stripe.com@keys.evil-example.net/login"),
        ["keys.evil-example.net"]
    );
    assert_eq!(
        decisions::where_domains("dashboard.stripe.com/apikeys, then Reveal"),
        ["dashboard.stripe.com"]
    );
    assert!(
        decisions::where_domains("The Stripe dashboard, e.g. Developers > API keys.").is_empty()
    );
    assert!(decisions::where_domains("https://str\u{0456}pe.com/keys").is_empty());
    assert!(decisions::where_domains("").is_empty());
}

/// A request shows in "Requests" with the agent and the project, and its detail says
/// what the agent asks for, why, the domain as plain text, and the folder. It counts in
/// the badge; a suggestion does not.
#[test]
fn a_request_shows_its_facts_and_counts_in_the_badge() {
    let dir = TempDir::new().expect("temp dir");
    let (mut app, item_id) = unlocked_app_with_item(&dir);
    let where_to_get = "Create one at https://dashboard.stripe.com@keys.evil-example.net/apikeys";
    let (_, request) = ask_for_key(&mut app, "Codex", "Stripe test key", where_to_get);
    propose(
        &app,
        item_id,
        CorrectionKind::Environment,
        "development",
        serde_json::json!({ "signal": "every use went to a development or test host", "uses": 3 }),
    );
    assert_eq!(
        decisions::badge_count(&app, &[]),
        1,
        "requests count, suggestions do not"
    );
    app.place = Place::Decisions;
    let (text, _) = frames(&mut app, WIDE, 3);
    for expected in [
        "Requests",
        "Suggestions",
        "Stripe test key",
        "Codex · acme-billing",
        "Codex asks for a Stripe test key",
        "For",
        "Run the payout tests against the Stripe test mode.",
        "Get it at",
        "keys.evil-example.net",
        where_to_get,
        "Apassy opens no link. Check the domain before you sign in.",
        "Saves to",
        "No folder",
        "Key",
        "Not Now",
        "Save",
        "Codex never sees the value.",
    ] {
        assert!(text.contains(expected), "{expected}: {text}");
    }
    assert_eq!(decisions::selected_key(&app), Some(Key::Request(request)));
    // The domain is the host that a browser opens, not the user info before "@".
    assert!(!text.contains("\ndashboard.stripe.com\n"), "{text}");
}

/// Save adds the pasted credential with the origin of the request (the agent asked, the
/// owner pasted: not an own item of the agent), settles the request with it, erases the
/// paste, and selects the next decision. No owner check, and no value shows.
#[test]
fn save_adds_the_item_with_the_request_origin_and_settles_the_request() {
    let dir = TempDir::new().expect("temp dir");
    let (mut app, _) = unlocked_app_with_item(&dir);
    let (agent_id, first) = ask_for_key(
        &mut app,
        "Codex",
        "Stripe test key",
        "https://dashboard.stripe.com/test/apikeys",
    );
    let (_, second) = ask_for_key(
        &mut app,
        "Codex",
        "OpenAI key",
        "platform.openai.com/api-keys",
    );
    app.place = Place::Decisions;
    frames(&mut app, DEFAULT, 2);
    assert_eq!(decisions::selected_key(&app), Some(Key::Request(first)));
    let key = fake("sk_test_", 24);
    decisions::set_paste(&mut app, &key);
    let (text, _) = frames(&mut app, WIDE, 3);
    assert!(text.contains("Stripe"), "the provider: {text}");
    assert!(!text.contains(&key), "the paste is masked: {text}");

    let ctx = egui::Context::default();
    let request = request_of(&app, first);
    decisions::apply_request(&mut app, &ctx, &request, RequestAnswer::Save);
    assert!(app.owner.check.is_none(), "a new item needs no owner check");
    assert!(decisions::paste_is_empty(&app), "the paste is erased");
    let saved = request_of(&app, first);
    assert_eq!(saved.state, CredentialRequestState::Saved);
    let item_id = saved.item_id.expect("the saved item");
    let origin = app
        .host
        .session
        .with_vault(|vault| vault.item_origin(item_id))
        .expect("open")
        .expect("read")
        .expect("an origin");
    assert_eq!(origin.origin.tool, OriginTool::AskOwner);
    assert_eq!(origin.origin.agent_id, agent_id);
    assert_eq!(origin.origin.project_label, "acme-billing");
    let own = app
        .host
        .session
        .with_vault(|vault| vault.agent_owns_item(agent_id, item_id))
        .expect("open")
        .expect("read");
    assert!(!own, "the owner pasted the value: not the agent's own item");
    let details = app.host.session.details(item_id).expect("details");
    assert_eq!(details.name, "Stripe test key");
    assert!(
        app.status_text.contains("Saved Stripe test key for Codex."),
        "{}",
        app.status_text
    );
    assert!(!app.status_text.contains(&key));

    let (text, _) = frames(&mut app, WIDE, 3);
    assert_eq!(
        decisions::selected_key(&app),
        Some(Key::Request(second)),
        "the next request"
    );
    assert!(text.contains("Codex asks for a OpenAI key"), "{text}");
    assert!(!text.contains(&key), "{text}");
    assert_eq!(decisions::badge_count(&app, &[]), 1);
}

/// Not Now dismisses the request without a check and adds nothing. A paste of another
/// request is erased when the selection moves.
#[test]
fn not_now_dismisses_the_request() {
    let dir = TempDir::new().expect("temp dir");
    let (mut app, _) = unlocked_app_with_item(&dir);
    let (_, first) = ask_for_key(&mut app, "Codex", "Stripe test key", "");
    let (_, second) = ask_for_key(
        &mut app,
        "Codex",
        "GitHub token",
        "github.com/settings/tokens",
    );
    app.place = Place::Decisions;
    frames(&mut app, DEFAULT, 2);
    decisions::set_paste(&mut app, &fake("ghp_", 36));
    decisions::select_key(&mut app, Key::Request(second));
    let (text, _) = frames(&mut app, DEFAULT, 2);
    assert!(
        decisions::paste_is_empty(&app),
        "another selection erases the paste"
    );
    assert!(text.contains("github.com"), "{text}");
    decisions::select_key(&mut app, Key::Request(first));
    let (text, _) = frames(&mut app, DEFAULT, 2);
    assert!(text.contains("The agent did not say"), "{text}");

    let items_before = app.host.session.search("").expect("search").len();
    let ctx = egui::Context::default();
    let request = request_of(&app, first);
    decisions::apply_request(&mut app, &ctx, &request, RequestAnswer::NotNow);
    assert!(app.owner.check.is_none());
    assert_eq!(
        request_of(&app, first).state,
        CredentialRequestState::Dismissed
    );
    assert_eq!(
        app.host.session.search("").expect("search").len(),
        items_before
    );
    assert!(
        app.status_text
            .contains("Not now. Codex gets no Stripe test key."),
        "{}",
        app.status_text
    );
    frames(&mut app, DEFAULT, 1);
    assert_eq!(decisions::selected_key(&app), Some(Key::Request(second)));
    // Save without a paste saves nothing.
    let request = request_of(&app, second);
    decisions::apply_request(&mut app, &ctx, &request, RequestAnswer::Save);
    assert_eq!(request_of(&app, second).state, CredentialRequestState::Open);
}

/// The matrix of the owner check for suggestions: a stricter answer (production, a
/// project, ignoring a development proposal) acts at once; an answer that leaves the
/// credential at development waits for the check, and a wrong passphrase changes nothing.
#[test]
fn suggestions_accept_a_stricter_value_at_once_and_a_looser_one_after_the_check() {
    let dir = TempDir::new().expect("temp dir");
    let (mut app, item_id) = unlocked_app_with_item(&dir);
    let development = propose(
        &app,
        item_id,
        CorrectionKind::Environment,
        "development",
        serde_json::json!({
            "signal": "every use went to a development or test host",
            "hosts": ["api.sandbox.example", "files.test"],
            "uses": 3,
        }),
    );
    app.place = Place::Decisions;
    let (text, _) = frames(&mut app, WIDE, 3);
    for expected in [
        "Suggestions",
        "Development or production?",
        "Is Guarded key a development key?",
        "Apassy noticed this from how agents use it.",
        "Seen",
        "every use went to a development or test host",
        "Sends to",
        "only api.sandbox.example, files.test",
        "Uses",
        "Ignore",
        "Development",
        "Production",
        concat!("Development needs ", crate::owner_check!(), "."),
    ] {
        assert!(text.contains(expected), "{expected}: {text}");
    }
    assert_eq!(
        decisions::selected_key(&app),
        Some(Key::Suggestion(development))
    );
    let correction = correction_of(&app, item_id, development);
    assert!(decisions::suggestion_needs_check(
        &app,
        &correction,
        SuggestionAnswer::Environment(crate::vault::Environment::Development)
    ));
    assert!(!decisions::suggestion_needs_check(
        &app,
        &correction,
        SuggestionAnswer::Environment(crate::vault::Environment::Production)
    ));
    assert!(!decisions::suggestion_needs_check(
        &app,
        &correction,
        SuggestionAnswer::Ignore
    ));

    let ctx = egui::Context::default();
    let before = environment_of(&app, item_id);
    let looser = SuggestionAnswer::Environment(crate::vault::Environment::Development);
    decisions::apply_suggestion(&mut app, &ctx, &correction, "Guarded key", looser);
    let check = app.owner.check.as_ref().expect("the owner check opens");
    assert!(
        check
            .request
            .describe()
            .contains("Mark \"Guarded key\" as development"),
        "{}",
        check.request.describe()
    );
    assert!(
        app.confirm_owner_now(OwnerCheck::passphrase(WRONG))
            .is_err()
    );
    assert_eq!(environment_of(&app, item_id), before);
    assert_eq!(
        correction_of(&app, item_id, development).state,
        CorrectionState::Open
    );
    // The session refuses a looser answer without a proof, also when called directly.
    let refused = app.host.session.answer_correction(
        development,
        item_id,
        CorrectionAnswer::Accepted,
        None,
        None,
    );
    assert_eq!(refused.expect_err("refused").code, "owner_check_required");
    decisions::apply_suggestion(&mut app, &ctx, &correction, "Guarded key", looser);
    app.confirm_owner_now(OwnerCheck::passphrase(PASS))
        .expect("owner check");
    assert_eq!(
        environment_of(&app, item_id),
        Some(crate::vault::Environment::Development)
    );
    assert_eq!(
        correction_of(&app, item_id, development).state,
        CorrectionState::Accepted
    );
    let sources = app
        .host
        .session
        .with_vault(|vault| vault.declaration_sources(item_id))
        .expect("open")
        .expect("read");
    assert_eq!(sources.environment, crate::vault::DeclarationSource::Owner);

    // Production is stricter: no check.
    let production = propose(
        &app,
        item_id,
        CorrectionKind::Environment,
        "production",
        serde_json::json!({ "signal": "the value has a production prefix of its provider", "provider": "stripe" }),
    );
    let correction = correction_of(&app, item_id, production);
    decisions::apply_suggestion(
        &mut app,
        &ctx,
        &correction,
        "Guarded key",
        SuggestionAnswer::Environment(crate::vault::Environment::Production),
    );
    assert!(app.owner.check.is_none(), "stricter: no owner check");
    assert_eq!(
        environment_of(&app, item_id),
        Some(crate::vault::Environment::Production)
    );
    assert_eq!(
        correction_of(&app, item_id, production).state,
        CorrectionState::Accepted
    );

    // A project is stricter: no check.
    let project = propose(
        &app,
        item_id,
        CorrectionKind::Project,
        "acme-billing",
        serde_json::json!({ "project_label": "acme-billing", "project_key": "/synthetic/acme-billing", "uses": 5, "agents": ["Codex"] }),
    );
    frames(&mut app, WIDE, 2);
    decisions::select_key(&mut app, Key::Suggestion(project));
    let (text, _) = frames(&mut app, WIDE, 3);
    for expected in [
        "Limit Guarded key to acme-billing?",
        "Only in acme-billing",
        "Agents",
        "Codex",
    ] {
        assert!(text.contains(expected), "{expected}: {text}");
    }
    let correction = correction_of(&app, item_id, project);
    decisions::apply_suggestion(
        &mut app,
        &ctx,
        &correction,
        "Guarded key",
        SuggestionAnswer::Accept,
    );
    assert!(app.owner.check.is_none());
    let declaration = app
        .host
        .session
        .declaration(item_id)
        .expect("read")
        .expect("declared");
    assert_eq!(declaration.project, "acme-billing");
}

/// Ignore needs no check when it changes nothing. Ignoring a raise to production gives
/// the credential its looser environment back, so that Ignore waits for the check.
#[test]
fn ignore_needs_the_check_only_when_it_restores_a_looser_environment() {
    let dir = TempDir::new().expect("temp dir");
    let (mut app, item_id) = unlocked_app_with_item(&dir);
    let ctx = egui::Context::default();
    let development = propose(
        &app,
        item_id,
        CorrectionKind::Environment,
        "development",
        serde_json::json!({ "uses": 3 }),
    );
    let correction = correction_of(&app, item_id, development);
    decisions::apply_suggestion(
        &mut app,
        &ctx,
        &correction,
        "Guarded key",
        SuggestionAnswer::Ignore,
    );
    assert!(app.owner.check.is_none());
    assert_eq!(
        correction_of(&app, item_id, development).state,
        CorrectionState::Ignored
    );
    assert!(app.status_text.contains("Ignored."), "{}", app.status_text);

    // The use log raised the item from development to production until the answer.
    app.host
        .session
        .with_vault(|vault| {
            vault.set_declaration_environment(item_id, crate::vault::Environment::Production)
        })
        .expect("open")
        .expect("raise");
    let raised = propose(
        &app,
        item_id,
        CorrectionKind::Environment,
        "production",
        serde_json::json!({ "signal": "the value has a production prefix of its provider", RAISED_FROM_FACT: "development" }),
    );
    let correction = correction_of(&app, item_id, raised);
    assert!(decisions::suggestion_needs_check(
        &app,
        &correction,
        SuggestionAnswer::Ignore
    ));
    let choices = decisions::suggestion_choices(&correction);
    assert_eq!(choices[0].0, "Production");
    assert_eq!(choices[1].0, "Development");
    app.place = Place::Decisions;
    let (text, _) = frames(&mut app, WIDE, 3);
    for expected in [
        "Is Guarded key a production key?",
        "Before",
        "Ignore makes it development again.",
        concat!("Development and Ignore need ", crate::owner_check!(), "."),
    ] {
        assert!(text.contains(expected), "{expected}: {text}");
    }
    decisions::apply_suggestion(
        &mut app,
        &ctx,
        &correction,
        "Guarded key",
        SuggestionAnswer::Ignore,
    );
    let check = app.owner.check.as_ref().expect("the owner check opens");
    assert!(
        check
            .request
            .describe()
            .contains("Ignore the suggestion for \"Guarded key\": it is development again."),
        "{}",
        check.request.describe()
    );
    assert!(
        app.confirm_owner_now(OwnerCheck::passphrase(WRONG))
            .is_err()
    );
    assert_eq!(
        environment_of(&app, item_id),
        Some(crate::vault::Environment::Production)
    );
    decisions::apply_suggestion(
        &mut app,
        &ctx,
        &correction,
        "Guarded key",
        SuggestionAnswer::Ignore,
    );
    app.confirm_owner_now(OwnerCheck::passphrase(PASS))
        .expect("owner check");
    assert_eq!(
        environment_of(&app, item_id),
        Some(crate::vault::Environment::Development)
    );
    assert_eq!(
        correction_of(&app, item_id, raised).state,
        CorrectionState::Ignored
    );
    frames(&mut app, WIDE, 1);
    assert_eq!(decisions::selected_key(&app), None, "nothing waits");
}

/// The facts of a correction read as rows in the order of the mockup (the uses, where it
/// sends, the provider, then the signal); a provider shows its name, and the
/// bookkeeping of the correction shows no row.
#[test]
fn the_facts_of_a_suggestion_read_as_rows() {
    let rows = decisions::fact_rows(&serde_json::json!({
        "uses": 4,
        "hosts": ["api.sandbox.example"],
        "signal": "every use went to a development or test host",
        "provider": "stripe",
        "extra_note": true,
        "nothing": null,
        "applied": false,
        "previous_environment": "production",
    }));
    let labels: Vec<&str> = rows.iter().map(|(label, _)| label.as_str()).collect();
    assert_eq!(
        labels,
        ["Uses", "Sends to", "Provider", "Seen", "Extra note"]
    );
    assert_eq!(rows[0].1, "4");
    assert_eq!(rows[1].1, "only api.sandbox.example");
    assert_eq!(rows[2].1, "Stripe");
    assert_eq!(rows[4].1, "Yes");
    assert!(decisions::fact_rows(&serde_json::Value::Null).is_empty());
}

/// A request (with a detected paste) and a suggestion draw at the default and the
/// smallest window, with the sidebar full, collapsed, and floating. No text runs past
/// the edge, and the paste never shows.
#[test]
fn requests_and_suggestions_draw_at_every_size() {
    #[derive(Debug, Clone, Copy)]
    enum Sidebar {
        Full,
        Collapsed,
        Float,
    }
    let dir = TempDir::new().expect("temp dir");
    let (mut app, item_id) = unlocked_app_with_item(&dir);
    let (_, request) = ask_for_key(
        &mut app,
        "A coding agent with a rather long name",
        "A Stripe test key with a rather long name for the narrow card",
        "Open https://dashboard.stripe.com/test/apikeys and create a restricted key with write access to payouts",
    );
    let suggestion = propose(
        &app,
        item_id,
        CorrectionKind::Environment,
        "development",
        serde_json::json!({
            "signal": "every use went to a development or test host",
            "hosts": ["api.sandbox.example", "uploads.sandbox.example", "files.test"],
            "uses": 12,
        }),
    );
    let key = fake("sk_test_", 24);
    for (selected, expected) in [
        (Key::Request(request), ["Get it at", "Not Now", "Save"]),
        (
            Key::Suggestion(suggestion),
            ["Seen", "Ignore", "Development"],
        ),
    ] {
        for size in [DEFAULT, SMALLEST] {
            for sidebar in [Sidebar::Full, Sidebar::Collapsed, Sidebar::Float] {
                app.place = Place::Decisions;
                app.ui.sidebar_hidden = matches!(sidebar, Sidebar::Collapsed);
                app.ui.sidebar_float = matches!(sidebar, Sidebar::Float);
                decisions::select_key(&mut app, selected);
                frames(&mut app, size, 1);
                if matches!(selected, Key::Request(_)) {
                    decisions::set_paste(&mut app, &key);
                }
                let (text, past) = frames(&mut app, size, 3);
                let at = format!("{selected:?} at {size:?}, {sidebar:?}");
                for needle in expected {
                    assert!(text.contains(needle), "{needle} in {at}: {text}");
                }
                assert!(!text.contains(&key), "the paste shows in {at}");
                assert!(past.is_empty(), "past the edge in {at}: {past:?}");
            }
        }
    }
}

/// "Connect an Agent" offers the four hosts and says that a question waits 5 minutes.
#[test]
fn connect_an_agent_lists_the_hosts() {
    let dir = TempDir::new().expect("temp dir");
    let (mut app, _) = unlocked_app_with_item(&dir);
    app.place = Place::Agents;
    app.ui.sheet = Some(super::Sheet::RegisterAgent);
    let (text, past) = frames(&mut app, SMALLEST, 3);
    for expected in [
        "Connect an Agent",
        "Claude Code",
        "Codex",
        "T3 Code",
        "Through Claude Code or Codex",
        "Other",
        "Token and command line, also remote",
        "a question waits up to 5 minutes for you",
    ] {
        assert!(text.contains(expected), "{expected}: {text}");
    }
    assert!(past.is_empty(), "{past:?}");
}

/// The unlock erases a previous value that is no longer valid (an allowed use came after
/// the new value), so no stale secret waits in the file.
#[test]
fn unlock_prunes_the_previous_values_that_are_no_longer_valid() {
    use crate::vault::usage::{NewItemUse, UseDecidedBy, UseOutcome};
    use crate::vault::{ItemOrigin, OriginTool};

    let dir = TempDir::new().expect("temp dir");
    let (mut app, item_id) = unlocked_app_with_item(&dir);
    let (agent, _) = app
        .host
        .session
        .register_agent("Prune agent")
        .expect("agent");
    app.host
        .session
        .with_vault(|vault| {
            vault
                .set_item_origin(
                    item_id,
                    &ItemOrigin {
                        agent_id: agent.id,
                        agent_name: "Prune agent".to_owned(),
                        project_key: String::new(),
                        project_label: String::new(),
                        tool: OriginTool::Generate,
                    },
                )
                .expect("origin");
            vault
                .replace_own_item_value(agent.id, item_id, "FAKE-new-value-0002")
                .expect("replace");
            assert!(vault.previous_value(item_id).expect("read").is_some());
            vault
                .record_item_use(&NewItemUse {
                    item_id,
                    agent_id: Some(agent.id),
                    agent_name: "Prune agent".to_owned(),
                    project_key: String::new(),
                    project_label: String::new(),
                    action: ActionKind::Read,
                    command_summary: "synthetic".to_owned(),
                    hosts: Vec::new(),
                    outcome: UseOutcome::Allowed,
                    decided_by: UseDecidedBy::Bouncer,
                    answered_on: String::new(),
                    decision_log_id: None,
                })
                .expect("use");
        })
        .expect("open");
    app.host.session.lock().expect("lock");
    app.host.session.unlock(PASS).expect("unlock");
    let left = app
        .host
        .session
        .with_vault(|vault| vault.prune_previous_values())
        .expect("open")
        .expect("prune");
    assert_eq!(left, 0, "the unlock pruned it already");
}

// ---- Questions of other Macs (relay-questions-v1 section 13). ----

/// A question of the Mac "Synthetic Mac mini" for `run`, as the lister opens it.
pub(super) fn remote_opened(pending: &PendingRun) -> crate::questions::OpenedQuestion {
    use crate::questions::{Card, OpenedQuestion, QuestionRecord};
    use crate::vault::{TrustedDevice, TrustedDeviceKind};
    let qid = "oKGio6SlpqeoqaqrrK2urw";
    let asker = "0b7e5c3a-9d1f-4a2b-8c6d-4e0f1a2b3c4d";
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let card = Card::from_run(qid, asker, "Synthetic Mac mini", now, pending);
    let run = card.to_run().expect("the card names a run");
    OpenedQuestion {
        team_id: "t_7k2m5q4x3c".to_owned(),
        record: QuestionRecord {
            qid: qid.to_owned(),
            seq: 1,
            to: "member".to_owned(),
            from_device_id: 2,
            from_device_name: "Synthetic Mac mini".to_owned(),
            key_id: "630dcd2966c43366".to_owned(),
            nonce: String::new(),
            ciphertext: String::new(),
            created_at: now,
            expires_at: now + 240,
            state: "open".to_owned(),
            settled_at: None,
            settle: None,
            card_ext: None,
        },
        card,
        run,
        asker: TrustedDevice {
            uuid: asker.to_owned(),
            name: "Synthetic Mac mini".to_owned(),
            kind: TrustedDeviceKind::Mac,
            relay_devices: Default::default(),
            sign_key: vec![4; 65],
            answer_key: None,
            created_at: 0,
            updated_at: 0,
            updated_by: String::new(),
        },
        extension: None,
    }
}

/// A question of another Mac waits in Waiting after the questions of this Mac, "from
/// MAC", with the same detail and bar, and counts in the badge. "Allow Once" opens the
/// owner check for `OwnerAction::AnswerRemoteQuestion` of exactly this question and
/// answer; a stricter answer opens none, and "Disconnect" asks once. (The relay round
/// trip is in `tests/relay_questions.rs`.)
#[test]
fn a_question_of_another_mac_waits_from_that_mac_and_allow_needs_the_owner_check() {
    use crate::broker::approvals::OwnerAction;
    use crate::desktop::owner_check::OwnerRequest;
    use crate::questions::{QuestionsConfig, QuestionsWorker};
    let dir = TempDir::new().expect("temp dir");
    let (mut app, item_id) = unlocked_app_with_item(&dir);
    let queue = queue_of(&mut app, &dir);
    // The questions waiter of the app, without a relay membership: it calls no relay.
    let worker = QuestionsWorker::start(
        Arc::clone(&queue),
        app.host.session.shared_vault(),
        app.owner_gate(),
        QuestionsConfig {
            question_wait: Duration::from_secs(300),
            tick: Duration::from_millis(50),
            device_name: "Synthetic MacBook".to_owned(),
            ..QuestionsConfig::default()
        },
    );
    let mut pending = run(
        "claude-code",
        question(vec![item(item_id, "Guarded key")], &[]),
    );
    pending.id = 41;
    let opened = remote_opened(&pending);
    let remote_id = worker.insert_remote_for_test(opened.clone());
    app.host.questions = Some(worker);
    app.place = Place::Decisions;
    let ctx = egui::Context::default();

    let (text, past) = frames(&mut app, DEFAULT, 3);
    assert!(text.contains("Waiting"), "{text}");
    assert!(
        !text.contains("Let the bouncer decide next time"),
        "remote cards have no evaluation permission: {text}"
    );
    assert!(
        text.contains("claude-code · acme-billing · from Synthetic Mac mini"),
        "{text}"
    );
    assert!(past.is_empty(), "{past:?}");
    assert_eq!(decisions::badge_count(&app, &[]), 1);
    assert_eq!(decisions::selected_key(&app), Some(Key::Remote(remote_id)));
    for expected in [
        "claude-code wants to use Guarded key",
        "Asked on Synthetic Mac mini.",
        "Allow",
        "Dismiss",
    ] {
        assert!(text.contains(expected), "{expected}: {text}");
    }
    let (_, past) = frames(&mut app, SMALLEST, 3);
    assert!(past.is_empty(), "{past:?}");

    // "Allow Once": the owner check of this Mac for exactly this answer.
    let remote = app.host.questions.as_ref().expect("worker").view().remote[0].clone();
    decisions::apply_remote(&mut app, &ctx, &remote, Answer::Once);
    let request = app
        .owner
        .check
        .as_ref()
        .expect("owner check")
        .request
        .clone();
    assert!(matches!(
        request,
        OwnerRequest::AnswerRemoteQuestion { remote_id: id, .. } if id == remote_id
    ));
    let action = request.action();
    assert_eq!(
        action,
        OwnerAction::AnswerRemoteQuestion {
            qid: opened.record.qid.clone(),
            asker: "Synthetic Mac mini".to_owned(),
            answer: Box::new(OwnerAction::ApproveRun(opened.run.clone())),
        }
    );
    assert!(
        action.reason().ends_with(" on Synthetic Mac mini"),
        "{}",
        action.reason()
    );
    assert!(
        request.describe().starts_with(
            "Answer \"Allow Once\" to the question of claude-code on Synthetic Mac mini."
        ),
        "{}",
        request.describe()
    );
    // A wrong passphrase sends nothing.
    assert!(
        app.confirm_owner_now(crate::broker::approvals::OwnerCheck::passphrase(WRONG))
            .is_err()
    );
    app.settle_remote_answers_for_test();
    assert!(app.owner.check.is_none());

    // A stricter answer: no owner check. Without a relay session it goes nowhere, and
    // says so.
    decisions::apply_remote(&mut app, &ctx, &remote, Answer::Never);
    assert!(app.owner.check.is_none(), "no owner check");
    app.settle_remote_answers_for_test();
    assert_eq!(
        app.status_text,
        concat!(
            "This question no longer waits on this ",
            crate::computer!(),
            "."
        ),
        "{}",
        app.status_text
    );
    decisions::apply_remote(&mut app, &ctx, &remote, Answer::Disconnect);
    assert!(decisions::disconnecting(&app), "Disconnect asks once");
    assert!(app.owner.check.is_none());
    let (text, _) = frames(&mut app, DEFAULT, 3);
    assert!(text.contains("Disconnect claude-code?"), "{text}");
    assert_eq!(queue.pending().len(), 0, "the local queue is untouched");
}

/// ALERT-01: a question of another Mac comes forward as the small question window does
/// for a question of this Mac (here its fallback in the main window, since a test has no
/// second window), and its notification opens exactly it. An unknown one opens none.
/// "N questions expired" opens Decisions.
#[test]
fn a_question_of_another_mac_opens_from_its_notification_and_from_the_small_window() {
    use crate::desktop::inbox::EventKey;
    use crate::desktop::notify::NotificationDestination;
    use crate::desktop::question_alerts::remote_key;
    use crate::questions::{QuestionsConfig, QuestionsWorker};
    let dir = TempDir::new().expect("temp dir");
    let (mut app, item_id) = unlocked_app_with_item(&dir);
    let queue = queue_of(&mut app, &dir);
    let worker = QuestionsWorker::start(
        Arc::clone(&queue),
        app.host.session.shared_vault(),
        app.owner_gate(),
        QuestionsConfig {
            question_wait: Duration::from_secs(300),
            tick: Duration::from_millis(50),
            device_name: "Synthetic MacBook".to_owned(),
            ..QuestionsConfig::default()
        },
    );
    let mut pending = run(
        "claude-code",
        question(vec![item(item_id, "Guarded key")], &[]),
    );
    pending.id = 41;
    let opened = remote_opened(&pending);
    let qid = opened.record.qid.clone();
    let remote_id = worker.insert_remote_for_test(opened);
    app.host.questions = Some(worker);

    // The owner is on another page: the question of the other Mac comes forward.
    app.place = Place::Overview;
    frames(&mut app, DEFAULT, 2);
    assert_eq!(app.place, Place::Decisions);
    assert_eq!(decisions::selected_key(&app), Some(Key::Remote(remote_id)));

    // A click on its notification opens exactly it.
    app.place = Place::Overview;
    let at = |key| NotificationDestination::Event {
        key,
        vault_path: app.host.session.vault_path().unwrap(),
        session_epoch: app.host.session.epoch().unwrap(),
    };
    let known = at(EventKey::Remote(remote_key(&qid)));
    let unknown = at(EventKey::Remote(remote_key("another-qid")));
    decisions::route_notification(&mut app, known);
    assert_eq!(app.place, Place::Decisions);
    assert_eq!(decisions::selected_key(&app), Some(Key::Remote(remote_id)));
    decisions::route_notification(&mut app, unknown);
    assert_eq!(decisions::selected_key(&app), None);

    // "N questions expired" opens Decisions; "Apassy is locked" changes nothing.
    app.place = Place::Overview;
    decisions::route_notification(&mut app, NotificationDestination::Missed);
    assert_eq!(app.place, Place::Decisions);
    app.place = Place::Overview;
    decisions::route_notification(&mut app, NotificationDestination::Unlock);
    assert_eq!(app.place, Place::Overview);
}

/// FLOW-20: the card names the other places of a question in one short line.
#[test]
fn the_card_names_the_other_places_of_a_question() {
    assert_eq!(decisions::also_on_line(&[]), None);
    assert_eq!(
        decisions::also_on_line(&["Synthetic iPhone".to_owned()]).as_deref(),
        Some("Also on: Synthetic iPhone")
    );
    let many: Vec<String> = ["A", "B", "C", "D", "E"]
        .iter()
        .map(|name| (*name).to_owned())
        .collect();
    assert_eq!(
        decisions::also_on_line(&many).as_deref(),
        Some("Also on: A, B, C and 2 more")
    );
}

/// Each answer on the bar is the answer kind of the card (section 9.1).
#[test]
fn the_answers_of_the_bar_map_to_the_answer_kinds() {
    use crate::questions::Choice;
    let pending = run(
        "claude-code",
        question(
            vec![item(7, "Guarded key")],
            &[AnswerKind::InProject(ActionKind::Read)],
        ),
    );
    let key = "/synthetic/acme-billing".to_owned();
    let cases = [
        (Answer::Deny, Choice::Deny),
        (
            Answer::DenyWithComment(" No\n ".into()),
            Choice::DenyWithComment {
                comment: "No".into(),
            },
        ),
        (Answer::Once, Choice::ApproveOnce),
        (
            Answer::InProject(ActionKind::Read),
            Choice::ApproveInProject {
                action: ActionKind::Read,
                project_key: key.clone(),
            },
        ),
        (
            Answer::Production(ActionKind::Read),
            Choice::AllowProduction {
                action: ActionKind::Read,
                project_key: key,
            },
        ),
        (
            Answer::Development {
                item_id: 7,
                name: "Guarded key".to_owned(),
            },
            Choice::ApproveAsDevelopment,
        ),
        (
            Answer::MarkProduction {
                item_id: 7,
                name: "Guarded key".to_owned(),
            },
            Choice::ApproveAsProduction,
        ),
        (Answer::Never, Choice::NeverForAgent),
        (Answer::AlwaysAsk, Choice::AlwaysAskForAgent),
        (Answer::Disconnect, Choice::Disconnect),
    ];
    for (answer, choice) in cases {
        let mapped = decisions::remote_choice(&pending, &answer).expect("an answer kind");
        assert_eq!(mapped, choice, "{answer:?}");
        let approving = matches!(
            answer,
            Answer::Once
                | Answer::InProject(_)
                | Answer::Production(_)
                | Answer::Development { .. }
                | Answer::MarkProduction { .. }
        );
        assert_eq!(mapped.needs_owner_check(), approving, "{answer:?}");
    }
    let mut no_project = pending.clone();
    no_project.question.project = None;
    assert!(decisions::remote_choice(&no_project, &Answer::InProject(ActionKind::Read)).is_none());
}

/// A notifier that lists each notification at once. It keeps the route of each one in
/// `route-<id>`; after a click (the route in `clicked`) the next ask for clicks returns
/// it. Each request line goes to `requests.log`: one line, one notifier process.
const CLICKABLE_NOTIFIER: &str = r#"#!/bin/sh
IFS= read -r line
dir=$(dirname "$0")
printf '%s\n' "$line" >> "$dir/requests.log"
status='"authorization":"authorized","alert":"enabled","alert_style":"banner","notification_center":"enabled","lock_screen":"enabled","sound":"enabled"'
case "$line" in
*'"cmd":"notify_activations"'*)
  if [ -f "$dir/clicked" ]; then
    printf '{"ok":true,"routes":["%s"]}\n' "$(cat "$dir/clicked")"
    rm -f "$dir/clicked"
  else
    printf '%s\n' '{"ok":true,"routes":[]}'
  fi ;;
*'"cmd":"notify"'*)
  id=$(printf '%s\n' "$line" | sed -n 's/.*"id":"\([a-z0-9-]*\)".*/\1/p')
  route=$(printf '%s\n' "$line" | sed -n 's/.*"route":"\([0-9a-f]*\)".*/\1/p')
  if [ -n "$route" ]; then printf '%s' "$route" > "$dir/route-$id"; fi
  printf '{"ok":true,"delivered":true,%s}\n' "$status" ;;
*'"cmd":"notify_status"'*) printf '{"ok":true,%s}\n' "$status" ;;
*) printf '%s\n' '{"ok":true}' ;;
esac
"#;

/// A click on the notification of a question opens that question, not the one that was
/// selected. The notifier keeps the route of the click and opens Apassy; Apassy asks for
/// it when one of its windows takes the focus. Each ask starts the notifier, so it asks
/// once at start and then only when a click can wait: with no notification on screen
/// the notifier does not start (0.5.22 started it every second).
#[test]
fn a_click_on_a_question_notification_opens_it_and_the_notifier_rests() {
    use std::os::unix::fs::PermissionsExt;
    use std::time::Instant;

    use crate::desktop::notify::NotificationCenter;
    use crate::native::NativeHelper;

    fn wait_for(what: &str, done: &dyn Fn() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !done() {
            assert!(Instant::now() < deadline, "{what}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    let dir = TempDir::new().expect("temp dir");
    let (mut app, item_id) = unlocked_app_with_item(&dir);
    let queue = queue_of(&mut app, &dir);
    let notifier = dir.path().join("notifier");
    std::fs::write(&notifier, CLICKABLE_NOTIFIER).expect("fake notifier");
    std::fs::set_permissions(&notifier, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    app.host.notifications = Some(NotificationCenter::start(
        Arc::clone(&queue),
        app.host.session.shared_vault(),
        NativeHelper::with_paths(&notifier, &notifier),
        || {},
    ));
    let asks = || {
        std::fs::read_to_string(dir.path().join("requests.log"))
            .unwrap_or_default()
            .lines()
            .filter(|line| line.contains(r#""cmd":"notify_activations""#))
            .count()
    };
    wait_for("the ask at start", &|| asks() == 1);
    std::thread::sleep(Duration::from_millis(2500));
    assert_eq!(
        asks(),
        1,
        "the notifier started with no notification on screen"
    );

    let ask_once = |agent_id, agent: &str| {
        ask(
            &app,
            &queue,
            agent_id,
            run(agent, question(vec![item(item_id, "Guarded key")], &[])),
        )
    };
    let (first_waiter, first) = ask_once(1, "Claude Code");
    std::thread::sleep(Duration::from_millis(20));
    let (second_waiter, second) = ask_once(2, "Codex");
    let route = dir.path().join(format!("route-run-{}", second.id));
    wait_for("the notification of the second question", &|| {
        route.is_file()
    });

    app.place = Place::Decisions;
    let ctx = egui::Context::default();
    let frame = |app: &mut DesktopApp, focused: bool| {
        let input = RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, DEFAULT)),
            focused,
            ..Default::default()
        };
        ctx.run_ui(input, |ui| {
            super::watch_activation(app, ui.ctx());
            draw(app, ui);
        })
        .drop_without_applying_deltas();
    };
    for _ in 0..3 {
        frame(&mut app, false);
    }
    assert_ne!(decisions::selected_key(&app), Some(Key::Run(second.id)));

    // The click: the notifier keeps the route and opens Apassy, whose window takes the
    // focus.
    std::fs::copy(&route, dir.path().join("clicked")).expect("click");
    let deadline = Instant::now() + Duration::from_secs(10);
    while decisions::selected_key(&app) != Some(Key::Run(second.id)) {
        assert!(
            Instant::now() < deadline,
            "the click did not open the question"
        );
        frame(&mut app, true);
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(app.place, Place::Decisions);

    for (id, waiter) in [(first.id, first_waiter), (second.id, second_waiter)] {
        assert!(queue.deny(id));
        waiter.join().expect("waiter").expect("an answer");
    }
}

#[test]
fn notification_navigation_never_replaces_a_settled_request_with_a_newer_one() {
    use crate::desktop::inbox::EventKey;
    use crate::desktop::notify::NotificationDestination;
    let dir = TempDir::new().expect("temp dir");
    let (mut app, _) = unlocked_app_with_item(&dir);
    let (_, newer) = ask_for_key(
        &mut app,
        "Synthetic agent",
        "Newer request",
        "https://example.com",
    );
    let destination = NotificationDestination::Event {
        key: EventKey::Request(u64::MAX),
        vault_path: app.host.session.vault_path().unwrap(),
        session_epoch: app.host.session.epoch().unwrap(),
    };
    decisions::route_notification(&mut app, destination);
    frames(&mut app, DEFAULT, 3);
    assert_eq!(decisions::selected_key(&app), None);
    decisions::route_notification(&mut app, NotificationDestination::Requests);
    frames(&mut app, DEFAULT, 3);
    assert_eq!(decisions::selected_key(&app), None);
    let destination = NotificationDestination::Event {
        key: EventKey::Request(newer),
        vault_path: app.host.session.vault_path().unwrap(),
        session_epoch: app.host.session.epoch().unwrap(),
    };
    decisions::route_notification(&mut app, destination);
    frames(&mut app, DEFAULT, 3);
    assert_eq!(decisions::selected_key(&app), Some(Key::Request(newer)));
}

#[test]
fn queued_notification_is_downgraded_across_lock_and_vault_switch_with_reused_id() {
    use crate::desktop::inbox::EventKey;
    use crate::desktop::notify::NotificationDestination;
    let dir = TempDir::new().expect("temp dir");
    let (mut app, _) = unlocked_app_with_item(&dir);
    let (_, request_a) = ask_for_key(&mut app, "Agent A", "Request A", "https://example.com");
    super::poll_notifications(&mut app);
    app.ui.notification_destination = Some(NotificationDestination::Event {
        key: EventKey::Request(request_a),
        vault_path: app.host.session.vault_path().unwrap(),
        session_epoch: app.host.session.epoch().unwrap(),
    });
    app.lock_vault(None);
    super::poll_notifications(&mut app);
    assert!(matches!(
        app.ui.notification_destination,
        Some(NotificationDestination::Requests)
    ));
    app.host
        .session
        .create_file(&dir.path().join("other-notification-vault.db"), PASS)
        .expect("create B");
    app.host.session.unlock(PASS).expect("unlock B");
    app.reset_vault_state(None);
    let (_, request_b) = ask_for_key(&mut app, "Agent B", "Request B", "https://example.com");
    assert_eq!(request_a, request_b, "Independent vaults reuse numeric IDs");
    frames(&mut app, DEFAULT, 3);
    assert_eq!(app.place, Place::Decisions);
    assert_eq!(
        decisions::selected_key(&app),
        None,
        "A must never open B's request"
    );
}

#[test]
fn owner_window_allow_once_requires_each_click_and_skips_only_touch_id() {
    use crate::broker::approvals::OwnerFrequency;
    let dir = TempDir::new().unwrap();
    let (mut app, item_id) = unlocked_app_with_item(&dir);
    let queue = queue_of(&mut app, &dir);
    let (agent, _) = app
        .host
        .session
        .register_agent("Synthetic window agent")
        .unwrap();
    let window = app.host.session.owner_window.clone();
    window.configure(OwnerFrequency::OneMinute);
    window.observe(true);
    app.host.session.lock().unwrap();
    app.host.session.unlock(PASS).unwrap();
    window.observe(true);
    let ctx = egui::Context::default();
    let (waiter, pending) = ask(
        &app,
        &queue,
        agent.id,
        run(
            "Synthetic window agent",
            question(vec![item(item_id, "Synthetic key")], &[]),
        ),
    );
    assert!(
        queue.pending().iter().any(|r| r.id == pending.id),
        "a window must never answer on its own"
    );
    decisions::apply(&mut app, &ctx, &pending, Answer::Once);
    assert!(
        app.owner.check.is_none(),
        "the explicit click can reuse local verification"
    );
    assert_eq!(
        waiter.join().unwrap().unwrap().outcome,
        ApprovalOutcome::Approved
    );
    window.invalidate();
    let (waiter, pending) = ask(
        &app,
        &queue,
        agent.id,
        run(
            "Synthetic window agent",
            question(vec![item(item_id, "Synthetic key")], &[]),
        ),
    );
    decisions::apply(&mut app, &ctx, &pending, Answer::Once);
    assert!(
        app.owner.check.is_some(),
        "outside the window, authenticate again"
    );
    queue.deny(pending.id);
    waiter.join().unwrap().unwrap();
    app.close_owner_check(None);
}

#[test]
fn owner_window_development_requires_a_live_exact_question_click() {
    use crate::broker::approvals::{CheckMethod, OwnerFrequency};
    let dir = TempDir::new().unwrap();
    let (mut app, item_id) = unlocked_app_with_item(&dir);
    let queue = queue_of(&mut app, &dir);
    let mut unknown = item(item_id, "Synthetic key");
    unknown.unconfirmed = true;
    let (waiter, pending) = ask(
        &app,
        &queue,
        1,
        run(
            "Synthetic",
            question(vec![unknown], &[AnswerKind::CorrectEnvironment]),
        ),
    );
    let window = app.host.session.owner_window.clone();
    window.configure(OwnerFrequency::UntilLock);
    window.observe(true);
    window.seed(
        app.host.session.epoch().unwrap(),
        CheckMethod::Passphrase,
        window.generation(),
    );
    let ctx = egui::Context::default();
    decisions::apply(
        &mut app,
        &ctx,
        &pending,
        Answer::Development {
            item_id: item_id + 1,
            name: "Synthetic".into(),
        },
    );
    assert!(app.owner.check.is_none());
    decisions::apply(
        &mut app,
        &ctx,
        &pending,
        Answer::Development {
            item_id,
            name: "Synthetic".into(),
        },
    );
    assert!(
        app.owner.check.is_none(),
        "valid window completes Development without a check"
    );
    assert!(
        queue.pending().is_empty(),
        "classification approves the exact pending run"
    );
    let settled = waiter.join().unwrap().unwrap();
    assert_eq!(
        settled.classification,
        Some(crate::vault::Environment::Development)
    );
    decisions::apply(
        &mut app,
        &ctx,
        &pending,
        Answer::Development {
            item_id,
            name: "Synthetic".into(),
        },
    );
    assert!(app.owner.check.is_none(), "stale click has no authority");
}

/// The initial UI snapshot is valid, then another thread holds the vault while
/// the question ends. Channels order the race without sleeps or timing guesses.
#[test]
fn development_rechecks_the_question_after_vault_contention() {
    use crate::broker::approvals::{CheckMethod, LocalWindowSource, OwnerAction, OwnerFrequency};
    use crate::vault::Environment;
    use std::sync::mpsc;

    for environment in [Environment::Development, Environment::Production] {
        for reuse in [false, true] {
            for end in ["removed", "expired", "remote-deny", "replaced", "happy"] {
                let dir = TempDir::new().unwrap();
                let (mut app, item_id) = unlocked_app_with_item(&dir);
                let queue = queue_of(&mut app, &dir);
                let mut unknown = item(item_id, "Synthetic key");
                unknown.unconfirmed = true;
                let template = run(
                    "Synthetic",
                    question(vec![unknown], &[AnswerKind::CorrectEnvironment]),
                );
                let (waiter, pending) = ask(&app, &queue, 1, template.clone());
                let epoch = app.host.session.epoch().unwrap();
                let action = OwnerAction::QuestionDevelopment {
                    run_id: pending.id,
                    item_id,
                };
                let proof = if reuse {
                    let window = &app.host.session.owner_window;
                    window.configure(OwnerFrequency::UntilLock);
                    window.observe(true);
                    window.seed(epoch, CheckMethod::Passphrase, window.generation());
                    app.owner_gate()
                        .reuse_local(action, LocalWindowSource::DevelopmentClick)
                        .unwrap()
                } else {
                    app.owner_gate()
                        .authorize(action, OwnerCheck::passphrase(PASS))
                        .unwrap()
                };
                let before = app.host.session.declaration(item_id).unwrap();
                let vault = app.host.session.shared_vault();
                let q = Arc::clone(&queue);
                let id = pending.id;
                let (held_tx, held_rx) = mpsc::channel();
                let (validated_tx, validated_rx) = mpsc::channel();
                let blocker = std::thread::spawn(move || {
                    let guard = vault.lock().unwrap();
                    held_tx.send(()).unwrap();
                    validated_rx.recv().unwrap();
                    let replacement = match end {
                        "removed" => {
                            q.invalidate_all();
                            None
                        }
                        "expired" => {
                            q.expire_question_for_test(id);
                            None
                        }
                        // The authenticated iPhone denial uses this same queue method.
                        "remote-deny" => {
                            assert!(q.deny(id));
                            None
                        }
                        "replaced" => {
                            assert!(q.deny(id));
                            let next = Arc::clone(&q);
                            let waiter = std::thread::spawn(move || {
                                next.wait_for_question(
                                    template,
                                    1,
                                    epoch,
                                    [1; 32],
                                    Duration::from_secs(30),
                                    || true,
                                )
                            });
                            while !q.pending().iter().any(|run| run.id != id) {
                                std::thread::yield_now();
                            }
                            Some(waiter)
                        }
                        "happy" => None,
                        _ => unreachable!(),
                    };
                    drop(guard);
                    replacement
                });
                held_rx.recv().unwrap();
                assert!(
                    queue.pending().contains(&pending),
                    "initial validation succeeds"
                );
                validated_tx.send(()).unwrap();
                let result = app.host.session.correct_environment(
                    &queue,
                    &pending,
                    item_id,
                    environment,
                    proof,
                );
                let replacement = blocker.join().unwrap();
                if end == "happy" {
                    result.unwrap();
                    assert_eq!(
                        app.host.session.declaration(item_id).unwrap(),
                        before,
                        "the broker persists classification after its final baseline check"
                    );
                    assert!(
                        !queue.pending().contains(&pending),
                        "classification allows this run"
                    );
                } else {
                    assert_eq!(result.unwrap_err().code, "not_waiting");
                    assert_eq!(app.host.session.declaration(item_id).unwrap(), before);
                }
                for run in queue.pending() {
                    queue.deny(run.id);
                }
                let settled = waiter.join().unwrap().unwrap();
                if end == "happy" {
                    assert_eq!(settled.classification, Some(environment));
                }
                if let Some(waiter) = replacement {
                    let settled = waiter.join().unwrap().unwrap();
                    if end == "happy" {
                        assert_eq!(settled.classification, Some(environment));
                    }
                }
            }
        }
    }
}

#[test]
fn fresh_biometry_probe_recovers_and_ignores_old_dialogs() {
    use crate::desktop::owner_check::{NativeState, OwnerRequest};
    use crate::native::{Biometry, HelperErrorCode, NativeHelper};
    let dir = TempDir::new().unwrap();
    let (mut app, item_id) = unlocked_app_with_item(&dir);
    let ctx = egui::Context::default();
    app.prepare_owner(OwnerRequest::Reveal { item_id }, Some(&ctx), false);
    let identity = app.owner.check.as_ref().unwrap().identity;
    app.finish_biometry_probe(
        identity,
        NativeState {
            biometry: Some(Biometry::Unavailable(HelperErrorCode::NotAvailable)),
            problem: None,
        },
        &ctx,
    );
    assert!(!app.touch_id_ready());
    // A missing synthetic helper cannot touch a real helper, vault or keychain.
    app.host.helper = Some(NativeHelper::with_paths(
        dir.path().join("missing"),
        dir.path().join("missing"),
    ));
    app.finish_biometry_probe(
        identity + 1,
        NativeState {
            biometry: Some(Biometry::Available),
            problem: None,
        },
        &ctx,
    );
    assert!(!app.touch_id_ready(), "stale result is ignored");
    app.finish_biometry_probe(
        identity,
        NativeState {
            biometry: Some(Biometry::Available),
            problem: None,
        },
        &ctx,
    );
    assert!(
        app.touch_id_ready(),
        "next fresh probe replaces startup failure"
    );
    assert!(
        app.owner.check.as_ref().unwrap().running.is_some(),
        "Touch ID starts automatically"
    );
    // Let the worker thread end first. Under cargo-nextest the process exits when the
    // test returns, and a worker still inside the vault code then crashes it.
    let (_, task, _) = app.owner.check.as_ref().unwrap().running.as_ref().unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while matches!(task.poll(), crate::desktop::owner_check::TaskPoll::Waiting) {
        assert!(
            std::time::Instant::now() < deadline,
            "the Touch ID worker ends"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    app.close_owner_check(None);
}

#[test]
fn durable_and_evaluation_answers_reuse_global_window_only_while_valid() {
    use crate::broker::approvals::{CheckMethod, OwnerFrequency};
    // The 2026-11-02 owner decision includes durable and evaluation answers.
    // Each still needs an explicit click; revoked windows and Every time ask again.
    for (policy, revoke) in [
        (OwnerFrequency::UntilLock, false),
        (OwnerFrequency::UntilLock, true),
        (OwnerFrequency::EveryTime, false),
    ] {
        for choice in 0..3 {
            let dir = TempDir::new().unwrap();
            let (mut app, item_id) = unlocked_app_with_item(&dir);
            let queue = queue_of(&mut app, &dir);
            let offer = evaluation_offer(item_id);
            let answer = match choice {
                0 => Answer::InProject(ActionKind::Read),
                1 => Answer::Production(ActionKind::Read),
                _ => Answer::Evaluate {
                    confirmations: offer.items.iter().map(|i| i.confirmation.clone()).collect(),
                    offer: offer.clone(),
                },
            };
            let production = matches!(answer, Answer::Production(_));
            // A production allowance is offered only for a production credential.
            // Otherwise ApprovalQueue::answer_choice correctly refuses NotProduction.
            let mut credential = item(item_id, "Synthetic");
            credential.production = production;
            let (waiter, pending) = ask_with_evaluation(
                &app,
                &queue,
                1,
                run(
                    "Synthetic",
                    question(
                        vec![credential],
                        &[if production {
                            AnswerKind::Production(ActionKind::Read)
                        } else {
                            AnswerKind::InProject(ActionKind::Read)
                        }],
                    ),
                ),
                (choice == 2).then_some(offer.clone()),
            );
            let w = app.host.session.owner_window.clone();
            w.configure(policy);
            w.observe(true);
            w.seed(
                app.host.session.epoch().unwrap(),
                CheckMethod::Passphrase,
                w.generation(),
            );
            if revoke {
                w.invalidate();
            }
            assert!(
                queue.pending().iter().any(|r| r.id == pending.id),
                "verification alone never answers a question"
            );
            decisions::apply(&mut app, &egui::Context::default(), &pending, answer);
            if policy == OwnerFrequency::UntilLock && !revoke {
                assert!(app.owner.check.is_none(), "global verification is reused");
                assert!(
                    !queue.pending().iter().any(|r| r.id == pending.id),
                    "choice {choice} must settle: {}",
                    app.status_text
                );
                let settled = waiter.join().unwrap().unwrap();
                assert_eq!(settled.outcome, ApprovalOutcome::Approved);
                if choice != 2 {
                    let remembered = settled.answer.expect("durable answer is preserved");
                    assert_eq!(remembered.action, ActionKind::Read);
                    assert_eq!(remembered.project.label, "acme-billing");
                    assert_eq!(remembered.production, production);
                } else {
                    let evaluation = settled.evaluation.expect("exact evaluation permission");
                    assert_eq!(evaluation.offer, offer);
                    assert_eq!(
                        evaluation.confirmations,
                        offer
                            .items
                            .iter()
                            .map(|i| i.confirmation.clone())
                            .collect::<Vec<_>>()
                    );
                }
            } else {
                assert!(
                    app.owner.check.is_some(),
                    "fresh authentication is required"
                );
                assert!(queue.pending().iter().any(|r| r.id == pending.id));
                app.close_owner_check(None);
                queue.deny(pending.id);
                waiter.join().unwrap().unwrap();
            }
        }
    }
}

#[test]
fn unconfirmed_question_headlines_show_blocking_reason_before_classification() {
    use crate::broker::route_diagnostics::ReasonKind;
    // A flagged run is titled by its first rule flag (ADR 0046).
    let mut flagged = question(vec![item(1, "Synthetic sandbox")], &[]);
    flagged.reason = ReasonKind::HookFlags;
    flagged.flags = vec!["injection_phrase".to_owned(), "secret_output".to_owned()];
    assert_eq!(
        decisions::question_headline(&flagged),
        "The command could print the secret."
    );
    flagged.flags = vec!["injection_phrase".to_owned()];
    assert_eq!(
        decisions::question_headline(&flagged),
        "The request text mentions the bouncer or an approval."
    );
    for (reason, headline) in [
        (
            ReasonKind::MissingTask,
            "The agent didn't say what you asked it to do.",
        ),
        (
            ReasonKind::LowTaskMatch,
            "The bouncer brain wasn't sure this fits your task.",
        ),
        (
            ReasonKind::ModelUnavailable,
            "The bouncer brain is not running.",
        ),
        (
            ReasonKind::ModelTimeout,
            "The bouncer brain didn't answer in time.",
        ),
        (
            ReasonKind::ModelUnsure,
            "The bouncer brain wasn't sure this run is safe.",
        ),
        (ReasonKind::HookFlags, "A safety rule flagged this run."),
        (ReasonKind::NotProject, "This folder isn't a project."),
        (
            ReasonKind::BrowserFill,
            "The agent wants to fill a credential in your browser.",
        ),
    ] {
        let dir = TempDir::new().unwrap();
        let (mut app, item_id) = unlocked_app_with_item(&dir);
        let queue = queue_of(&mut app, &dir);
        let mut credential = item(item_id, "Synthetic sandbox");
        credential.unconfirmed = true;
        let mut info = question(vec![credential], &[AnswerKind::CorrectEnvironment]);
        info.reason = reason;
        assert_eq!(decisions::question_headline(&info), headline);
        let (waiter, pending) = ask(&app, &queue, 1, run("Synthetic agent", info));
        app.place = Place::Decisions;
        let (text, _) = frames(&mut app, WIDE, 3);
        // The cap of the credential row says that the environment is unknown; no
        // paragraph says it again.
        assert!(
            text.find(headline).unwrap() < text.find("Environment unknown").unwrap(),
            "{text}"
        );
        assert!(!text.contains("environment unknown"), "{text}");
        for label in ["Dismiss", "Allow as prod", "Allow as dev"] {
            assert!(text.contains(label), "{text}");
        }
        assert!(queue.deny(pending.id));
        waiter.join().unwrap().unwrap();
    }
}

/// Painted texts with their positions, of one shape.
fn placed_texts(shape: &egui::Shape, out: &mut Vec<(String, Pos2)>) {
    match shape {
        egui::Shape::Text(text) => out.push((text.galley.text().to_owned(), text.pos)),
        egui::Shape::Vec(nested) => nested.iter().for_each(|inner| placed_texts(inner, out)),
        _ => {}
    }
}

/// One context that keeps the state of egui between frames, so a click lands.
struct Screen {
    ctx: egui::Context,
    size: Vec2,
}

impl Screen {
    fn frame(
        &self,
        app: &mut DesktopApp,
        events: Vec<egui::Event>,
    ) -> (String, Vec<(String, Pos2)>) {
        let input = RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, self.size)),
            events,
            ..Default::default()
        };
        let output = self.ctx.run_ui(input, |ui| draw(app, ui));
        let (mut text, mut placed) = (String::new(), Vec::new());
        for clipped in &output.shapes {
            collect(&clipped.shape, &mut text);
            placed_texts(&clipped.shape, &mut placed);
        }
        output.drop_without_applying_deltas();
        (text, placed)
    }

    /// Click the last painted text `needle`, then draw two more frames.
    fn click(&self, app: &mut DesktopApp, needle: &str) -> String {
        self.frame(app, Vec::new());
        let (_, placed) = self.frame(app, Vec::new());
        let at = placed
            .iter()
            .rev()
            .find(|(text, _)| text == needle)
            .map(|(_, pos)| *pos + Vec2::new(4.0, 4.0))
            .unwrap_or_else(|| panic!("{needle} is not on the screen"));
        let button = |pressed| egui::Event::PointerButton {
            pos: at,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        self.frame(app, vec![egui::Event::PointerMoved(at)]);
        self.frame(app, vec![button(true)]);
        self.frame(app, vec![button(false)]);
        self.frame(app, Vec::new());
        self.frame(app, Vec::new()).0
    }
}

/// A click on a History row shows the "Why" of that past decision even while a question
/// waits; a new question does not take its place. "1 Waiting" goes back to what waits.
#[test]
fn a_past_decision_opens_its_why_while_a_question_waits() {
    use crate::broker::bouncer::Thresholds;
    use crate::vault::{DecidedBy, DecisionEntry, LoggedDecision, RequestSource};

    let dir = TempDir::new().expect("temp dir");
    let (mut app, item_id) = unlocked_app_with_item(&dir);
    app.host
        .session
        .with_vault(|vault| {
            vault
                .record_decision(&DecisionEntry {
                    at: super::kit::now() - 600,
                    agent_id: 1,
                    agent_name: "Codex".to_owned(),
                    project_dir: "/synthetic/acme-billing".to_owned(),
                    cwd_rel: ".".to_owned(),
                    items: vec![item_id],
                    user_request: "Check the October payout.".to_owned(),
                    user_request_source: RequestSource::Host,
                    command: vec!["./report.sh".to_owned()],
                    purpose: "Report.".to_owned(),
                    env_names: vec!["GUARDED_KEY".to_owned()],
                    declarations: vec![None],
                    rule_flags: vec!["writes".to_owned()],
                    known_safe: false,
                    model_facts: vec![("task_match".to_owned(), 0.69)],
                    pattern: String::new(),
                    grant_asks: false,
                    asked: false,
                    decision: LoggedDecision::Allow,
                    decided_by: DecidedBy::Model,
                    remembered: false,
                    policy: Thresholds::default().policy_label(),
                    note: "The command fits the task.".to_owned(),
                    instruction: String::new(),
                })
                .and_then(|decision| {
                    vault.record_item_use(&crate::vault::usage::NewItemUse {
                        item_id,
                        agent_id: None,
                        agent_name: "Codex".to_owned(),
                        project_key: "/synthetic/acme-billing/.git".to_owned(),
                        project_label: "acme-billing".to_owned(),
                        action: ActionKind::Read,
                        command_summary: "run ./report.sh".to_owned(),
                        hosts: Vec::new(),
                        outcome: crate::vault::usage::UseOutcome::Allowed,
                        decided_by: crate::vault::usage::UseDecidedBy::Bouncer,
                        answered_on: String::new(),
                        decision_log_id: Some(decision),
                    })
                })
        })
        .expect("vault")
        .expect("decision");
    let queue = queue_of(&mut app, &dir);
    let (first_waiter, first) = ask(
        &app,
        &queue,
        1,
        run(
            "Claude Code",
            question(vec![item(item_id, "Guarded key")], &[]),
        ),
    );
    app.place = Place::Decisions;
    let screen = Screen {
        ctx: egui::Context::default(),
        size: WIDE,
    };
    let (text, _) = screen.frame(&mut app, Vec::new());
    assert_eq!(
        decisions::selected(&app),
        Some(first.id),
        "what waits first"
    );
    assert!(text.contains("Codex · Guarded key"), "History: {text}");
    // The short reason of the row comes from the decision row through the load of the
    // Bouncer data (ADR 0046).
    assert!(text.contains("Judged safe"), "History: {text}");

    let text = screen.click(&mut app, "Codex · Guarded key");
    assert_eq!(decisions::selected_key(&app), None, "{text}");
    assert!(decisions::selected_past(&app).is_some(), "{text}");
    // ADR 0046: one sentence under "Why"; the facts wait behind "Details".
    for expected in [
        "Why",
        "The bouncer brain judged this run safe.",
        "Details",
        &decisions::waiting_label(1),
    ] {
        assert!(text.contains(expected), "{expected}: {text}");
    }
    let facts = [
        "The command fits the task.",
        "Asked you",
        "From the prompt hook: \u{201c}Check the October payout.\u{201d}",
        "Rule flags",
        "fits the task 69%",
    ];
    for hidden in facts {
        assert!(!text.contains(hidden), "{hidden}: {text}");
    }
    assert!(!text.contains("left to answer"), "{text}");
    // The header names the outcome and the project; the "Decision" table waits behind
    // "Details" for a decision of this Mac.
    assert!(
        text.lines()
            .any(|line| line.starts_with("Allowed by bouncer · acme-billing · ")),
        "{text}"
    );
    for label in ["Environment", "Outcome"] {
        assert!(!text.lines().any(|line| line == label), "{label}: {text}");
    }
    let text = screen.click(&mut app, "Details");
    for expected in facts {
        assert!(text.contains(expected), "{expected}: {text}");
    }
    for label in ["Environment", "Outcome"] {
        assert!(text.lines().any(|line| line == label), "{label}: {text}");
    }

    // A new question does not take the place of the chosen decision.
    let (second_waiter, second) = ask(
        &app,
        &queue,
        2,
        run("Codex", question(vec![item(item_id, "Guarded key")], &[])),
    );
    let (text, _) = screen.frame(&mut app, Vec::new());
    let (text2, _) = screen.frame(&mut app, Vec::new());
    assert!(decisions::selected_past(&app).is_some(), "{text}");
    assert!(
        text2.contains("The bouncer brain judged this run safe."),
        "{text2}"
    );
    assert!(text2.contains(&decisions::waiting_label(2)), "{text2}");

    // The way back: what waits comes first again.
    let text = screen.click(&mut app, &decisions::waiting_label(2));
    assert_eq!(decisions::selected_past(&app), None, "{text}");
    assert_eq!(decisions::selected(&app), Some(first.id), "{text}");
    assert!(text.contains("left to answer"), "{text}");

    for (id, waiter) in [(first.id, first_waiter), (second.id, second_waiter)] {
        assert!(queue.deny(id));
        waiter.join().expect("waiter").expect("an answer");
    }
}

/// ADR 0031, amended 2026-11-06: two credentials without a label. The bar labels the
/// first one and says so, and "Allow once" labels nothing.
#[test]
fn two_unknown_credentials_label_the_first_one() {
    let dir = tempfile::tempdir().unwrap();
    let (mut app, item_id) = unlocked_app_with_item(&dir);
    let queue = queue_of(&mut app, &dir);
    let mut first = item(item_id, "Guarded key");
    first.unconfirmed = true;
    let mut second = item(item_id + 1, "Second key");
    second.unconfirmed = true;
    let (waiter, pending) = ask(
        &app,
        &queue,
        1,
        run(
            "Codex",
            question(vec![first, second], &[AnswerKind::CorrectEnvironment]),
        ),
    );
    app.place = Place::Decisions;
    let (text, _) = frames(&mut app, DEFAULT, 3);
    for expected in [
        "Allow as dev",
        "Allow as prod",
        "Allow once",
        "label \"Guarded key\"",
    ] {
        assert!(text.contains(expected), "{expected}: {text}");
    }
    assert!(queue.deny(pending.id));
    waiter.join().unwrap().unwrap();
}

/// One Dismiss: it sends the comment of the field when the field holds one.
#[test]
fn dismiss_sends_a_typed_comment() {
    use super::decisions::{Answer, dismiss_answer};
    assert_eq!(dismiss_answer(""), Answer::Deny);
    assert_eq!(dismiss_answer("  "), Answer::Deny);
    assert_eq!(
        dismiss_answer("No"),
        Answer::DenyWithComment("No".to_owned())
    );
    let dir = TempDir::new().unwrap();
    let (mut app, item_id) = unlocked_app_with_item(&dir);
    let queue = queue_of(&mut app, &dir);
    let (waiter, pending) = ask(
        &app,
        &queue,
        1,
        run("Codex", question(vec![item(item_id, "Guarded key")], &[])),
    );
    app.place = Place::Decisions;
    let (text, _) = frames(&mut app, WIDE, 3);
    assert!(text.lines().any(|line| line.trim() == "Dismiss"), "{text}");
    assert!(!text.contains("Dismiss with comment"), "{text}");
    assert!(queue.pending().iter().any(|run| run.id == pending.id));
    // Type a comment into the painted field and press the painted Dismiss.
    let screen = Screen {
        ctx: egui::Context::default(),
        size: WIDE,
    };
    screen.click(&mut app, "Comment");
    screen.frame(&mut app, vec![egui::Event::Text("Not now".to_owned())]);
    screen.click(&mut app, "Dismiss");
    let settled = waiter.join().unwrap().unwrap();
    assert_eq!(settled.outcome, ApprovalOutcome::Denied);
    assert_eq!(settled.refusal_comment.as_deref(), Some("Not now"));
}

/// C3: "Why you are asked" says only what the title does not. With a real reason, the
/// title is its sentence and the why text shows under the group; with the reason
/// `Other`, the why text is the title and the group is not drawn. A flagged run drops
/// the title sentence from its why text, and a production question does not repeat
/// that it asks every time.
#[test]
fn the_why_group_shows_only_what_the_title_does_not_say() {
    use crate::broker::route_diagnostics::ReasonKind;
    let production = "\"Live key\" is a production credential with write or admin scope: you approve each run in \"acme-billing\": reading.";
    let flags = vec!["injection_phrase".to_owned(), "secret_output".to_owned()];
    let flagged = crate::broker::reasons::flags_sentence(&flags);
    for (reason, why, flags, group, shown) in [
        (
            ReasonKind::Production,
            production.to_owned(),
            Vec::new(),
            true,
            vec![production],
        ),
        (
            ReasonKind::Other,
            production.to_owned(),
            Vec::new(),
            false,
            vec![],
        ),
        (
            ReasonKind::HookFlags,
            flagged.clone(),
            flags.clone(),
            true,
            vec![
                "The request text mentions the bouncer or an approval.",
                "A command like this asks every time.",
            ],
        ),
    ] {
        let dir = TempDir::new().unwrap();
        let (mut app, item_id) = unlocked_app_with_item(&dir);
        let queue = queue_of(&mut app, &dir);
        let mut info = question(vec![item(item_id, "Live key")], &[]);
        info.reason = reason;
        info.why = why.clone();
        info.flags = flags;
        let title = decisions::question_headline(&info).to_owned();
        let (waiter, pending) = ask(&app, &queue, 1, run("Codex", info));
        app.place = Place::Decisions;
        let (text, _) = frames(&mut app, WIDE, 3);
        assert_eq!(
            text.contains("Why you are asked"),
            group,
            "{reason:?}: {text}"
        );
        assert_eq!(
            text.matches(title.as_str()).count(),
            1,
            "{reason:?}: {text}"
        );
        for expected in shown {
            assert_eq!(text.matches(expected).count(), 1, "{expected}: {text}");
        }
        assert!(
            !text.contains("This production credential asks every time."),
            "{reason:?}: {text}"
        );
        assert!(queue.deny(pending.id));
        waiter.join().unwrap().unwrap();
    }
}

/// ADR 0046: a painted button of "Next time" acts, and the detail shows the new state at
/// once: "Always Ask" for the agent, then its row with "Remove…".
#[test]
fn a_next_time_button_acts_and_the_detail_follows() {
    use crate::broker::bouncer::Thresholds;
    use crate::vault::{DecidedBy, DecisionEntry, LoggedDecision, RequestSource};

    let dir = TempDir::new().expect("temp dir");
    let (mut app, item_id) = unlocked_app_with_item(&dir);
    let agent = app
        .host
        .session
        .with_vault(|vault| {
            let agent = vault.register_agent("Claude Code").expect("agent").0.id;
            vault.set_agent_sees_all(agent, true).expect("see all");
            vault
                .record_decision(&DecisionEntry {
                    at: super::kit::now() - 600,
                    agent_id: agent,
                    agent_name: "Claude Code".to_owned(),
                    project_dir: "/synthetic/acme-billing".to_owned(),
                    cwd_rel: ".".to_owned(),
                    items: vec![item_id],
                    user_request: "Check the October payout.".to_owned(),
                    user_request_source: RequestSource::Host,
                    command: vec!["./report.sh".to_owned()],
                    purpose: "Report.".to_owned(),
                    env_names: Vec::new(),
                    declarations: vec![None],
                    rule_flags: Vec::new(),
                    known_safe: false,
                    model_facts: Vec::new(),
                    pattern: String::new(),
                    grant_asks: false,
                    asked: false,
                    decision: LoggedDecision::Allow,
                    decided_by: DecidedBy::Model,
                    remembered: false,
                    policy: Thresholds::default().policy_label(),
                    note: String::new(),
                    instruction: String::new(),
                })
                .expect("decision");
            agent
        })
        .expect("vault");
    app.place = Place::Decisions;
    let screen = Screen {
        ctx: egui::Context::default(),
        size: WIDE,
    };
    screen.frame(&mut app, Vec::new());
    let text = screen.click(&mut app, "Claude Code · Guarded key");
    assert!(text.contains("Next uses by Claude Code"), "{text}");
    // The two buttons read left to right: "Always Ask", then "Never".
    let (_, placed) = screen.frame(&mut app, Vec::new());
    let x = |label: &str| {
        placed
            .iter()
            .find(|(text, _)| text == label)
            .map(|(_, pos)| pos.x)
            .unwrap_or_else(|| panic!("{label} is not painted"))
    };
    assert!(x("Always Ask") < x("Never"), "{placed:?}");
    let text = screen.click(&mut app, "Always Ask");
    assert_eq!(
        app.status_text,
        "Each use of Guarded key by Claude Code now asks you."
    );
    assert!(text.contains("Always asks for Claude Code"), "{text}");
    assert!(text.contains("Remove…"), "{text}");
    assert!(!text.contains("Next uses by Claude Code"), "{text}");
    let view = app
        .host
        .session
        .with_vault(|vault| vault.agent_view(agent))
        .expect("open")
        .expect("view");
    assert!(view.always_ask.contains(&item_id));
}

// ---- The question window starts the owner check (ADR 0030, amendment 2026-12-02). ----

mod window_check {
    use std::cell::RefCell;
    use std::rc::Rc;
    use std::sync::mpsc;
    use std::time::Instant;

    use super::*;
    use crate::broker::approvals::{CheckMethod, OwnerAction, OwnerAuthError, OwnerProof};
    use crate::desktop::owner_check::{OwnerRequest, QuestionTarget, Task};
    use crate::native::AuthCancel;

    type Shown = (String, Vec<(String, Pos2)>);

    /// The main window with the floating question window as a window of its own, as
    /// eframe shows it: a nested pass of the same context, with events of its own.
    struct WindowScreen {
        ctx: egui::Context,
        events: Rc<RefCell<Vec<egui::Event>>>,
        /// The next pass of the window gets the close button of its title bar.
        close: Rc<std::cell::Cell<bool>>,
        window: Rc<RefCell<Shown>>,
    }

    impl WindowScreen {
        fn new() -> Self {
            let ctx = egui::Context::default();
            ctx.set_embed_viewports(false);
            let events = Rc::new(RefCell::new(Vec::new()));
            let close = Rc::new(std::cell::Cell::new(false));
            let window = Rc::new(RefCell::new(Shown::default()));
            {
                let (events, close, window) =
                    (Rc::clone(&events), Rc::clone(&close), Rc::clone(&window));
                egui::Context::set_immediate_viewport_renderer(move |ctx, mut viewport| {
                    let info = egui::ViewportInfo {
                        events: if close.take() {
                            vec![egui::ViewportEvent::Close]
                        } else {
                            Vec::new()
                        },
                        ..Default::default()
                    };
                    let input = RawInput {
                        viewport_id: viewport.ids.this,
                        viewports: std::iter::once((viewport.ids.this, info)).collect(),
                        screen_rect: Some(Rect::from_min_size(Pos2::ZERO, QUESTION_WINDOW)),
                        events: std::mem::take(&mut *events.borrow_mut()),
                        ..Default::default()
                    };
                    let output = ctx.run_ui(input, |ui| (viewport.viewport_ui_cb)(ui));
                    let mut painted = Shown::default();
                    for clipped in &output.shapes {
                        collect(&clipped.shape, &mut painted.0);
                        placed_texts(&clipped.shape, &mut painted.1);
                    }
                    *window.borrow_mut() = painted;
                    output.drop_without_applying_deltas();
                });
            }
            Self {
                ctx,
                events,
                close,
                window,
            }
        }

        /// One frame in which the owner clicks the close button of the window.
        fn close_window(&self, app: &mut DesktopApp) {
            self.close.set(true);
            self.frame(app, Vec::new());
        }

        /// One frame; `events` go to the question window. Returns the texts of the main
        /// window. The question window's are in [`Self::window`].
        fn frame(&self, app: &mut DesktopApp, events: Vec<egui::Event>) -> String {
            self.pass(app, events, Vec::new())
        }

        /// `key` with `modifiers` in the main window: the press, the release, then two
        /// frames. Returns the texts of the main window.
        fn press_in_main(
            &self,
            app: &mut DesktopApp,
            key: egui::Key,
            modifiers: egui::Modifiers,
        ) -> String {
            let event = |pressed| egui::Event::Key {
                key,
                physical_key: None,
                pressed,
                repeat: false,
                modifiers,
            };
            self.pass(app, Vec::new(), vec![event(true)]);
            self.pass(app, Vec::new(), vec![event(false)]);
            self.frame(app, Vec::new());
            self.frame(app, Vec::new())
        }

        /// One frame: `window` goes to the question window, `main` to the main window.
        fn pass(
            &self,
            app: &mut DesktopApp,
            window: Vec<egui::Event>,
            main: Vec<egui::Event>,
        ) -> String {
            *self.events.borrow_mut() = window;
            *self.window.borrow_mut() = Shown::default();
            let input = RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, DEFAULT)),
                events: main,
                ..Default::default()
            };
            let output = self.ctx.run_ui(input, |ui| draw(app, ui));
            let mut text = String::new();
            for clipped in &output.shapes {
                collect(&clipped.shape, &mut text);
            }
            output.drop_without_applying_deltas();
            text
        }

        /// `count` frames; the texts of the question window in the last one.
        fn frames(&self, app: &mut DesktopApp, count: usize) -> String {
            for _ in 0..count {
                self.frame(app, Vec::new());
            }
            self.window()
        }

        fn window(&self) -> String {
            self.window.borrow().0.clone()
        }

        /// Click the last painted text `needle` of the question window.
        fn click(&self, app: &mut DesktopApp, needle: &str) {
            self.frame(app, Vec::new());
            let at = self
                .window
                .borrow()
                .1
                .iter()
                .rev()
                .find(|(text, _)| text == needle)
                .map(|(_, pos)| *pos + Vec2::new(4.0, 4.0))
                .unwrap_or_else(|| panic!("{needle} is not in the window: {}", self.window()));
            let button = |pressed| egui::Event::PointerButton {
                pos: at,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            };
            self.frame(app, vec![egui::Event::PointerMoved(at)]);
            self.frame(app, vec![button(true)]);
            self.frame(app, vec![button(false)]);
            self.frames(app, 2);
        }

        /// Type `text` and Enter in the focused field of the question window.
        fn type_and_enter(&self, app: &mut DesktopApp, text: &str) {
            self.frame(app, vec![egui::Event::Text(text.to_owned())]);
            self.frame(
                app,
                vec![egui::Event::Key {
                    key: egui::Key::Enter,
                    physical_key: None,
                    pressed: true,
                    repeat: false,
                    modifiers: egui::Modifiers::NONE,
                }],
            );
        }

        /// Frames until `done`, at most ten seconds.
        fn until(&self, app: &mut DesktopApp, what: &str, done: impl Fn(&DesktopApp) -> bool) {
            let start = Instant::now();
            while !done(app) {
                assert!(start.elapsed() < Duration::from_secs(10), "{what}");
                std::thread::sleep(Duration::from_millis(10));
                self.frame(app, Vec::new());
            }
        }
    }

    /// The action of the open owner check and whether the window started it by itself.
    fn open_check(app: &DesktopApp) -> Option<(OwnerAction, Option<bool>)> {
        app.owner.check.as_ref().map(|dialog| {
            (
                dialog.request.action(),
                dialog.question.as_ref().map(|question| question.automatic),
            )
        })
    }

    /// A question of agent `agent_id` about the guarded key. The queue joins a second
    /// question of the same agent into the first: two questions need two agents.
    fn guarded(
        app: &DesktopApp,
        queue: &Arc<ApprovalQueue>,
        item_id: u64,
        agent_id: u64,
        agent: &str,
    ) -> (Waiter, PendingRun) {
        ask(
            app,
            queue,
            agent_id,
            run(agent, question(vec![item(item_id, "Guarded key")], &[])),
        )
    }

    /// The question still waits: nothing answered it.
    fn waits(queue: &ApprovalQueue, run: &PendingRun) -> bool {
        queue.pending().iter().any(|pending| pending == run)
    }

    /// A Touch ID check of the open dialog that the test ends: `result` comes when the
    /// sender sends, or `Cancelled` when it is dropped. Returns its `AuthCancel`.
    fn touch_id_running(
        app: &mut DesktopApp,
        result: Result<OwnerProof, OwnerAuthError>,
    ) -> (mpsc::Sender<()>, AuthCancel) {
        let (send, wait) = mpsc::channel::<()>();
        let cancel = AuthCancel::new();
        let task = Task::spawn(None, move || match wait.recv() {
            Ok(()) => result,
            Err(_) => Err(OwnerAuthError::Cancelled),
        });
        let dialog = app.owner.check.as_mut().expect("an open check");
        dialog.running = Some((CheckMethod::TouchId, task, cancel.cancel_on_drop()));
        (send, cancel)
    }

    /// The window starts the check of Allow once for exactly the question it shows,
    /// once: in the window, not in the main window's sheet. Cancel answers nothing, and
    /// the check does not start again; Allow checks again, in the window. A browser or
    /// AutoFill request of the owner comes before an automatic check.
    #[test]
    fn the_window_starts_the_check_of_its_question_once() {
        let dir = TempDir::new().expect("temp dir");
        let (mut app, item_id) = unlocked_app_with_item(&dir);
        let queue = queue_of(&mut app, &dir);
        let (waiter, pending) = guarded(&app, &queue, item_id, 1, "Codex");
        let screen = WindowScreen::new();
        let window = screen.frames(&mut app, 3);
        assert_eq!(
            open_check(&app),
            Some((OwnerAction::ApproveRun(pending.clone()), Some(true))),
            "the check starts when the window shows the question"
        );
        // No Touch ID helper in a test: the passphrase field of the window.
        for expected in [
            "Codex · acme-billing",
            "Passphrase",
            "Allow",
            "Cancel",
            "Dismiss",
        ] {
            assert!(window.contains(expected), "{expected}: {window}");
        }
        let main = screen.frame(&mut app, Vec::new());
        assert!(!main.contains("Confirm that it is you"), "{main}");
        assert!(waits(&queue, &pending), "a started check answers nothing");

        screen.click(&mut app, "Cancel");
        assert!(app.owner.check.is_none(), "Cancel ends the check");
        let window = screen.frames(&mut app, 4);
        assert!(app.owner.check.is_none(), "it does not start again");
        assert!(waits(&queue, &pending), "Cancel answers nothing");
        assert!(
            window.contains("Allow") && !window.contains("Cancel"),
            "{window}"
        );

        // Allow checks again, in the window: no check without a click covers it.
        screen.click(&mut app, "Allow");
        assert_eq!(
            open_check(&app),
            Some((OwnerAction::ApproveRun(pending.clone()), Some(false)))
        );
        let window = screen.frames(&mut app, 2);
        assert!(window.contains("Passphrase"), "{window}");
        screen.click(&mut app, "Cancel");
        assert!(app.owner.check.is_none());
        assert!(queue.deny(pending.id));
        waiter.join().unwrap().unwrap();

        // A fill of the browser ends an automatic check, through the browser socket.
        let (waiter, pending) = guarded(&app, &queue, item_id, 1, "Codex");
        screen.frames(&mut app, 3);
        assert_eq!(
            open_check(&app).and_then(|(_, automatic)| automatic),
            Some(true)
        );
        let github =
            super::super::browser_tests::add_login(&mut app, "GitHub", "rafal", &["github.com"]);
        let ctx = egui::Context::default();
        let fill = super::super::browser_tests::ask(
            &mut app,
            &ctx,
            crate::browser::wire::Command::Fill {
                url: "https://github.com/".to_owned(),
                item: github,
            },
        );
        assert!(fill.try_recv().is_err(), "the fill waits for its own check");
        assert!(
            app.owner
                .check
                .as_ref()
                .is_some_and(|dialog| dialog.browser.is_some() && dialog.question.is_none())
        );
        app.close_owner_check(Some(&ctx));
        screen.frames(&mut app, 3);
        assert!(app.owner.check.is_none(), "it does not start again");
        assert!(waits(&queue, &pending));
        assert!(queue.deny(pending.id));
        waiter.join().unwrap().unwrap();
    }

    /// The passphrase of the window approves exactly the question that it showed, as
    /// Allow once does. The next question waits for its turn: one check at a time,
    /// oldest first.
    #[test]
    fn a_confirmed_check_approves_exactly_the_shown_question() {
        let dir = TempDir::new().expect("temp dir");
        let (mut app, item_id) = unlocked_app_with_item(&dir);
        let queue = queue_of(&mut app, &dir);
        let (first_waiter, first) = guarded(&app, &queue, item_id, 1, "Codex");
        let (second_waiter, second) = guarded(&app, &queue, item_id, 2, "Claude Code");
        let screen = WindowScreen::new();
        let window = screen.frames(&mut app, 3);
        assert_eq!(
            open_check(&app),
            Some((OwnerAction::ApproveRun(first.clone()), Some(true)))
        );
        assert!(window.contains("1 of 2"), "{window}");
        // A wrong passphrase keeps the field, and answers nothing.
        screen.type_and_enter(&mut app, WRONG);
        screen.until(&mut app, "the wrong passphrase is checked", |app| {
            app.owner
                .check
                .as_ref()
                .is_some_and(|dialog| dialog.running.is_none() && dialog.message.is_some())
        });
        let window = screen.frames(&mut app, 2);
        assert!(window.contains("The passphrase is incorrect."), "{window}");
        assert!(waits(&queue, &first) && waits(&queue, &second));
        // The field takes the focus again: the right passphrase and Enter confirm.
        screen.type_and_enter(&mut app, PASS);
        screen.until(&mut app, "the check ends", |app| {
            app.owner.check.as_ref().is_none_or(|dialog| {
                dialog.request.action() != OwnerAction::ApproveRun(first.clone())
            })
        });
        assert_eq!(
            first_waiter.join().unwrap().unwrap().outcome,
            ApprovalOutcome::Approved
        );
        assert!(
            waits(&queue, &second),
            "only the shown question is approved"
        );
        // Then the next question, by itself.
        screen.frames(&mut app, 3);
        assert_eq!(
            open_check(&app),
            Some((OwnerAction::ApproveRun(second.clone()), Some(true)))
        );
        app.close_owner_check(None);
        assert!(queue.deny(second.id));
        assert_eq!(
            second_waiter.join().unwrap().unwrap().outcome,
            ApprovalOutcome::Denied
        );
    }

    /// Touch ID cancelled or failed: nothing is answered, the window shows its answers
    /// again, and the check does not start again. "Use Passphrase" keeps the check, with
    /// the passphrase field of the window.
    #[test]
    fn a_cancelled_touch_id_answers_nothing_and_does_not_start_again() {
        let dir = TempDir::new().expect("temp dir");
        let (mut app, item_id) = unlocked_app_with_item(&dir);
        let queue = queue_of(&mut app, &dir);
        let screen = WindowScreen::new();
        for (error, toast) in [
            (OwnerAuthError::TouchIdCancelled, false),
            (OwnerAuthError::TouchIdFailed, true),
        ] {
            let (waiter, pending) = guarded(&app, &queue, item_id, 1, "Codex");
            screen.frames(&mut app, 3);
            let status = app.status_seq;
            let (send, _cancel) = touch_id_running(&mut app, Err(error.clone()));
            let window = screen.frames(&mut app, 1);
            assert!(window.contains(decisions::CHECK_WAITING), "{window}");
            send.send(()).unwrap();
            screen.until(&mut app, "the check ends", |app| app.owner.check.is_none());
            let window = screen.frames(&mut app, 4);
            assert!(
                app.owner.check.is_none(),
                "{error:?}: it does not start again"
            );
            assert!(waits(&queue, &pending), "{error:?} answers nothing");
            assert!(window.contains("Allow"), "{window}");
            assert_eq!(
                app.status_seq != status,
                toast,
                "{error:?}: {}",
                app.status_text
            );
            assert!(queue.deny(pending.id));
            waiter.join().unwrap().unwrap();
        }
        let (waiter, pending) = guarded(&app, &queue, item_id, 1, "Codex");
        screen.frames(&mut app, 3);
        let (send, _cancel) = touch_id_running(&mut app, Err(OwnerAuthError::PassphraseRequested));
        send.send(()).unwrap();
        screen.until(&mut app, "Touch ID ends", |app| {
            app.owner
                .check
                .as_ref()
                .is_some_and(|dialog| dialog.running.is_none())
        });
        let window = screen.frames(&mut app, 2);
        assert!(window.contains("Passphrase"), "{window}");
        assert!(waits(&queue, &pending));
        app.close_owner_check(None);
        assert!(queue.deny(pending.id));
        waiter.join().unwrap().unwrap();
    }

    /// The question of a running check is answered on another device, or it expires:
    /// the check is cancelled through its `AuthCancel`, and its proof, when it comes,
    /// approves nothing. The next question starts its own check.
    #[test]
    fn a_check_ends_when_its_question_goes() {
        let dir = TempDir::new().expect("temp dir");
        let (mut app, item_id) = unlocked_app_with_item(&dir);
        let queue = queue_of(&mut app, &dir);
        let (first_waiter, first) = guarded(&app, &queue, item_id, 1, "Codex");
        // The window sees the first question first; then a second question comes, which
        // ends after a few seconds without an answer.
        let screen = WindowScreen::new();
        screen.frames(&mut app, 3);
        assert_eq!(
            open_check(&app),
            Some((OwnerAction::ApproveRun(first.clone()), Some(true)))
        );
        let (second_waiter, second) = {
            let before: Vec<u64> = queue.pending().iter().map(|run| run.id).collect();
            let epoch = app.host.session.epoch().expect("unlocked");
            let pending = run(
                "Claude Code",
                question(vec![item(item_id, "Guarded key")], &[]),
            );
            let waiter = {
                let queue = Arc::clone(&queue);
                std::thread::spawn(move || {
                    queue.wait_for_evaluation_question(
                        pending,
                        2,
                        epoch,
                        [0; 32],
                        None,
                        Duration::from_secs(6),
                        || true,
                    )
                })
            };
            let start = Instant::now();
            let second = loop {
                if let Some(run) = queue
                    .pending()
                    .into_iter()
                    .find(|run| !before.contains(&run.id))
                {
                    break run;
                }
                assert!(
                    start.elapsed() < Duration::from_secs(10),
                    "the question waits"
                );
                std::thread::sleep(Duration::from_millis(5));
            };
            (waiter, second)
        };
        screen.frames(&mut app, 2);
        assert_eq!(
            open_check(&app).map(|(action, _)| action),
            Some(OwnerAction::ApproveRun(first.clone())),
            "the first question keeps its place, with less time left than the second"
        );
        // Touch ID passes for the first question, but only after it went.
        let proof = app
            .owner_gate()
            .authorize(
                OwnerAction::ApproveRun(first.clone()),
                OwnerCheck::passphrase(PASS),
            )
            .unwrap();
        let (send, cancel) = touch_id_running(&mut app, Ok(proof));
        assert!(queue.deny(first.id), "answered on another device");
        assert_eq!(
            first_waiter.join().unwrap().unwrap().outcome,
            ApprovalOutcome::Denied
        );
        screen.frames(&mut app, 1);
        assert!(cancel.is_cancelled(), "the check is cancelled");
        let _ = send.send(());
        screen.frames(&mut app, 3);
        assert_eq!(
            open_check(&app),
            Some((OwnerAction::ApproveRun(second.clone()), Some(true))),
            "the next question starts its own check"
        );
        assert!(waits(&queue, &second), "the proof approves nothing else");

        // The second question expires while its check runs.
        let (_send, cancel) = touch_id_running(&mut app, Err(OwnerAuthError::Cancelled));
        assert_eq!(
            second_waiter.join().unwrap().unwrap().outcome,
            ApprovalOutcome::TimedOut
        );
        screen.frames(&mut app, 2);
        assert!(cancel.is_cancelled());
        assert!(app.owner.check.is_none());
    }

    /// "How often to ask" covers a click on Allow: the window starts no check, and
    /// never answers by itself; one click on Allow answers. When the window ends, the
    /// check starts again by itself.
    #[test]
    fn the_global_window_starts_no_check_and_answers_nothing_by_itself() {
        use crate::broker::approvals::OwnerFrequency;
        let dir = TempDir::new().unwrap();
        let (mut app, item_id) = unlocked_app_with_item(&dir);
        let queue = queue_of(&mut app, &dir);
        let window = app.host.session.owner_window.clone();
        window.configure(OwnerFrequency::OneMinute);
        window.observe(true);
        app.host.session.lock().unwrap();
        app.host.session.unlock(PASS).unwrap();
        window.observe(true);
        let (waiter, pending) = guarded(&app, &queue, item_id, 1, "Codex");
        let screen = WindowScreen::new();
        screen.frames(&mut app, 5);
        assert!(app.owner.check.is_none(), "no check starts");
        assert!(waits(&queue, &pending), "a window never answers by itself");
        screen.click(&mut app, "Allow");
        assert!(app.owner.check.is_none(), "the click reuses the window");
        assert_eq!(
            waiter.join().unwrap().unwrap().outcome,
            ApprovalOutcome::Approved
        );
        window.invalidate();
        let (waiter, pending) = guarded(&app, &queue, item_id, 1, "Codex");
        screen.frames(&mut app, 3);
        assert_eq!(
            open_check(&app),
            Some((OwnerAction::ApproveRun(pending.clone()), Some(true))),
            "outside the window, the check starts"
        );
        app.close_owner_check(None);
        assert!(queue.deny(pending.id));
        waiter.join().unwrap().unwrap();
    }

    /// Nothing starts while another owner check is open; then the oldest question
    /// starts, one at a time.
    #[test]
    fn the_window_waits_for_another_check() {
        let dir = TempDir::new().unwrap();
        let (mut app, item_id) = unlocked_app_with_item(&dir);
        let queue = queue_of(&mut app, &dir);
        let (first_waiter, first) = guarded(&app, &queue, item_id, 1, "Codex");
        let (second_waiter, second) = guarded(&app, &queue, item_id, 2, "Claude Code");
        let screen = WindowScreen::new();
        let ctx = egui::Context::default();
        app.prepare_owner(OwnerRequest::Reveal { item_id }, Some(&ctx), false);
        screen.frames(&mut app, 4);
        assert_eq!(
            open_check(&app),
            Some((OwnerAction::Reveal { item_id }, None)),
            "the other check stays"
        );
        app.close_owner_check(None);
        screen.frames(&mut app, 3);
        assert_eq!(
            open_check(&app),
            Some((OwnerAction::ApproveRun(first.clone()), Some(true)))
        );
        screen.frames(&mut app, 3);
        assert_eq!(
            open_check(&app).map(|(action, _)| action),
            Some(OwnerAction::ApproveRun(first.clone())),
            "one check at a time"
        );
        for (pending, waiter) in [(first, first_waiter), (second, second_waiter)] {
            assert!(queue.deny(pending.id));
            waiter.join().unwrap().unwrap();
        }
    }

    /// The check that the window started by itself shows in the window only, so the
    /// main window keeps its keys: Escape closes its sheet and ⌘3 opens Decisions, and
    /// the check and its question still wait. A check over the main window keeps them.
    #[test]
    fn the_main_window_keeps_its_keys_beside_the_check_of_the_window() {
        use egui::{Key, Modifiers};
        let dir = TempDir::new().unwrap();
        let (mut app, item_id) = unlocked_app_with_item(&dir);
        let queue = queue_of(&mut app, &dir);
        let (waiter, pending) = guarded(&app, &queue, item_id, 1, "Codex");
        let screen = WindowScreen::new();
        screen.frames(&mut app, 3);
        let automatic = Some((OwnerAction::ApproveRun(pending.clone()), Some(true)));
        assert_eq!(open_check(&app), automatic);

        app.ui.sheet = Some(super::super::Sheet::MoveToFolder { item_id });
        screen.frame(&mut app, Vec::new());
        let main = screen.frame(&mut app, Vec::new());
        assert!(main.contains("Move “"), "{main}");
        screen.press_in_main(&mut app, Key::Escape, Modifiers::NONE);
        assert!(app.ui.sheet.is_none(), "Escape closes the sheet");
        app.place = Place::CREDENTIALS;
        screen.press_in_main(&mut app, Key::Num3, Modifiers::COMMAND);
        assert_eq!(app.place, Place::Decisions, "⌘3 opens Decisions");
        assert_eq!(open_check(&app), automatic, "the check of the window stays");
        assert!(waits(&queue, &pending), "a key answers nothing");

        app.prepare_owner(OwnerRequest::Reveal { item_id }, None, false);
        screen.press_in_main(&mut app, Key::Num1, Modifiers::COMMAND);
        assert_eq!(
            open_check(&app),
            Some((OwnerAction::Reveal { item_id }, None))
        );
        assert_eq!(
            app.place,
            Place::Decisions,
            "the check over the main window"
        );
        app.close_owner_check(None);
        assert!(queue.deny(pending.id));
        waiter.join().unwrap().unwrap();
    }

    /// A lock ends the check of the window as its Cancel does: Touch ID stops, and
    /// nothing approves the question, which ends as a lock ends every waiting question.
    /// ⌘L locks, and so does a screen lock or a sleep (every lock path calls
    /// `lock_vault`). A check over the main window still holds ⌘L.
    #[test]
    fn a_lock_ends_the_check_of_the_window_and_answers_nothing() {
        use crate::broker::approvals::ApprovalOutcome;
        use crate::desktop::auto_lock::LockPolicy;
        use egui::{Key, Modifiers};
        let dir = TempDir::new().unwrap();
        let (mut app, item_id) = unlocked_app_with_item(&dir);
        let queue = queue_of(&mut app, &dir);
        let screen = WindowScreen::new();
        let outcome = |waiter: Waiter| waiter.join().unwrap().expect("settled").outcome;

        app.prepare_owner(OwnerRequest::Reveal { item_id }, None, false);
        screen.press_in_main(&mut app, Key::L, Modifiers::COMMAND);
        assert!(
            !app.host.session.is_locked(),
            "a check over the main window"
        );
        app.close_owner_check(None);

        let (waiter, _) = guarded(&app, &queue, item_id, 1, "Codex");
        screen.frames(&mut app, 3);
        assert_eq!(open_check(&app).and_then(|(_, auto)| auto), Some(true));
        let (_send, cancel) = touch_id_running(&mut app, Err(OwnerAuthError::TouchIdCancelled));
        screen.press_in_main(&mut app, Key::L, Modifiers::COMMAND);
        assert!(app.host.session.is_locked(), "⌘L locks");
        assert!(app.owner.check.is_none(), "the check ends");
        assert!(cancel.is_cancelled(), "Touch ID stops");
        assert_eq!(outcome(waiter), ApprovalOutcome::Invalidated);

        app.host.session.unlock(PASS).expect("unlock");
        let (waiter, _) = guarded(&app, &queue, item_id, 1, "Codex");
        screen.frames(&mut app, 3);
        assert_eq!(open_check(&app).and_then(|(_, auto)| auto), Some(true));
        app.host.auto_lock.policy = LockPolicy::Session;
        app.poll_auto_lock(&screen.ctx);
        assert!(!app.host.session.is_locked());
        app.host.auto_lock.source.record(None, true);
        app.poll_auto_lock(&screen.ctx);
        assert!(app.host.session.is_locked(), "a screen lock locks");
        assert!(app.owner.check.is_none(), "the check ends");
        assert_eq!(outcome(waiter), ApprovalOutcome::Invalidated);
    }

    /// A passed check whose question went before the next frame (answered on another
    /// device): its result is ready when the frame starts, and still nothing is
    /// answered, no other question is approved, and the owner window is not seeded. The
    /// passed check of the next question, which the queue takes, seeds the window.
    #[test]
    fn a_ready_result_counts_only_for_the_shown_question_and_seeds_only_when_taken() {
        use crate::broker::approvals::OwnerFrequency;
        let dir = TempDir::new().unwrap();
        let (mut app, item_id) = unlocked_app_with_item(&dir);
        let queue = queue_of(&mut app, &dir);
        let window = app.host.session.owner_window.clone();
        window.configure(OwnerFrequency::OneMinute);
        window.observe(true);
        window.invalidate();
        let epoch = app.host.session.epoch().expect("unlocked");
        assert!(!window.covers(epoch));
        let (first_waiter, first) = guarded(&app, &queue, item_id, 1, "Codex");
        let (second_waiter, second) = guarded(&app, &queue, item_id, 2, "Claude Code");
        let screen = WindowScreen::new();
        screen.frames(&mut app, 3);
        assert_eq!(
            open_check(&app),
            Some((OwnerAction::ApproveRun(first.clone()), Some(true)))
        );
        // The check of the window passes for the first question and keeps its seed.
        let proof = app
            .owner_gate()
            .authorize_deferred(
                OwnerAction::ApproveRun(first.clone()),
                OwnerCheck::passphrase(PASS),
                &AuthCancel::new(),
            )
            .unwrap();
        assert!(!window.covers(epoch), "a deferred check seeds nothing yet");
        app.owner.check.as_mut().unwrap().running = Some((
            CheckMethod::Passphrase,
            Task::ready(Ok(proof)),
            AuthCancel::new().cancel_on_drop(),
        ));
        assert!(queue.deny(first.id), "answered on another device");
        assert_eq!(
            first_waiter.join().unwrap().unwrap().outcome,
            ApprovalOutcome::Denied
        );
        let status = app.status_seq;
        screen.frames(&mut app, 1);
        assert_eq!(
            app.status_seq, status,
            "the proof was dropped before the queue saw it"
        );
        assert!(!window.covers(epoch), "a dropped answer seeds nothing");
        assert!(waits(&queue, &second), "nothing else is approved");
        // The next question: its passed check is taken, and only then seeds.
        screen.frames(&mut app, 2);
        assert_eq!(
            open_check(&app),
            Some((OwnerAction::ApproveRun(second.clone()), Some(true)))
        );
        screen.type_and_enter(&mut app, PASS);
        screen.until(&mut app, "the check ends", |app| app.owner.check.is_none());
        assert_eq!(
            second_waiter.join().unwrap().unwrap().outcome,
            ApprovalOutcome::Approved
        );
        assert!(window.covers(epoch), "an answer that took effect seeds");
    }

    /// The bar of the window's check names the answer it gives, also a remembered
    /// one, and keeps the other ways to confirm of the owner check sheet.
    #[test]
    fn the_check_of_the_window_names_its_answer() {
        use crate::broker::action_kind::ActionKind;
        let dir = TempDir::new().unwrap();
        let (mut app, item_id) = unlocked_app_with_item(&dir);
        let queue = queue_of(&mut app, &dir);
        let (waiter, pending) = ask(
            &app,
            &queue,
            1,
            run(
                "Codex",
                question(
                    vec![item(item_id, "Guarded key")],
                    &[AnswerKind::InProject(ActionKind::Read)],
                ),
            ),
        );
        let screen = WindowScreen::new();
        let window = screen.frames(&mut app, 3);
        assert!(window.contains("Allow once\n"), "{window}");
        // No Touch ID helper in a test: system authentication on Linux only.
        assert_eq!(
            window.contains(decisions::CHECK_SYSTEM),
            cfg!(target_os = "linux"),
            "{window}"
        );
        screen.click(&mut app, "Cancel");
        screen.click(&mut app, "Remember for this project");
        screen.click(&mut app, "Allow");
        let window = screen.frames(&mut app, 2);
        assert!(
            matches!(
                app.owner.check.as_ref().map(|dialog| &dialog.request),
                Some(OwnerRequest::ApproveInProject { .. })
            ),
            "{window}"
        );
        assert!(window.contains("Allow Read in acme-billing"), "{window}");
        assert!(window.contains("Passphrase"), "{window}");
        app.close_owner_check(None);
        assert!(queue.deny(pending.id));
        waiter.join().unwrap().unwrap();
    }

    /// The whole path of a question of another Mac: the window of the answering Mac
    /// starts the check by itself, the passphrase of the window confirms it, the answer
    /// is signed and goes through the relay, and the asking Mac approves exactly that run.
    #[test]
    fn a_check_of_the_window_answers_a_question_of_another_mac_through_the_relay() {
        use crate::questions::Card;
        let mut macs = two_macs();
        let item_id = macs.item_id;
        let queue = Arc::clone(&macs.queue);
        let (waiter, pending) = ask(
            &macs.asker,
            &queue,
            1,
            run(
                "Synthetic agent",
                question(vec![item(item_id, "Guarded key")], &[]),
            ),
        );
        let sender = &mut macs.sender;
        // "How often to ask" is on, and no check opened it yet.
        let window = sender.host.session.owner_window.clone();
        window.configure(crate::broker::approvals::OwnerFrequency::OneMinute);
        window.observe(true);
        window.invalidate();
        let epoch = sender.host.session.epoch().expect("unlocked");
        let start = Instant::now();
        let remote = loop {
            if let Some(remote) = sender
                .host
                .questions
                .as_ref()
                .unwrap()
                .view()
                .remote
                .into_iter()
                .find(|remote| remote.question.run.id == pending.id)
            {
                break remote;
            }
            assert!(
                start.elapsed() < Duration::from_secs(10),
                "the question did not arrive"
            );
            std::thread::sleep(Duration::from_millis(10));
        };
        // Today's asking Mac seals a card v1, which keeps its buttons; a newer one seals
        // a card v2 that names the reason. The same question, as a card v2.
        let mut sealed = remote.question.clone();
        sealed.card = Card::from_run_with_version(
            &sealed.card.qid,
            &sealed.card.asker.device,
            &sealed.card.asker.name,
            sealed.card.created_at,
            &sealed.run,
            2,
        );
        let remote_id = sender
            .host
            .questions
            .as_ref()
            .unwrap()
            .insert_remote_for_test(sealed);
        let screen = WindowScreen::new();
        screen.frames(sender, 3);
        assert!(matches!(
            sender.owner.check.as_ref().map(|dialog| (&dialog.request, dialog.question.as_ref().map(|q| q.automatic))),
            Some((OwnerRequest::AnswerRemoteQuestion { remote_id: id, .. }, Some(true))) if *id == remote_id
        ));
        assert!(
            queue.pending().contains(&pending),
            "nothing before the check"
        );
        screen.type_and_enter(sender, PASS);
        screen.until(sender, "the check ends", |app| app.owner.check.is_none());
        sender.settle_remote_answers_for_test();
        let settled = waiter.join().unwrap().unwrap();
        assert_eq!(settled.outcome, ApprovalOutcome::Approved);
        assert!(!queue.pending().contains(&pending));
        assert!(
            !window.covers(epoch),
            "an answer to another computer never seeds the owner window"
        );
    }

    /// A question of this computer and one of another computer with nearly the same
    /// time left: the remote one counts whole seconds, so by time left alone the two
    /// would swap places every second and cancel each other's check. The window keeps
    /// the order in which it saw them: one check, for the first, for seconds on end.
    #[test]
    fn local_and_remote_questions_with_close_deadlines_keep_their_places() {
        use crate::questions::{QuestionsConfig, QuestionsWorker};
        let dir = TempDir::new().unwrap();
        let (mut app, item_id) = unlocked_app_with_item(&dir);
        let queue = queue_of(&mut app, &dir);
        let worker = QuestionsWorker::start(
            Arc::clone(&queue),
            app.host.session.shared_vault(),
            app.owner_gate(),
            QuestionsConfig {
                question_wait: Duration::from_secs(300),
                tick: Duration::from_millis(50),
                device_name: "Synthetic MacBook".to_owned(),
                ..QuestionsConfig::default()
            },
        );
        let (waiter, local) = guarded(&app, &queue, item_id, 1, "Codex");
        // The local question shows its own deadline: the remote one ends in as many
        // whole seconds, so by time left alone the two would cross every second.
        let local_left = queue.pending_with_left()[0].1.as_secs_f64().ceil() as u64;
        let mut pending = run(
            "claude-code",
            question(vec![item(item_id, "Guarded key")], &[]),
        );
        pending.id = 41;
        let mut opened = remote_opened(&pending);
        let mut asked = opened.run.clone();
        asked.question.reason = crate::broker::route_diagnostics::ReasonKind::Other;
        opened.card = crate::questions::Card::from_run_with_version(
            &opened.card.qid,
            &opened.card.asker.device,
            &opened.card.asker.name,
            opened.card.created_at,
            &asked,
            2,
        );
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_secs();
        opened.record.expires_at = now + local_left;
        worker.insert_remote_for_test(opened);
        app.host.questions = Some(worker);
        let screen = WindowScreen::new();
        screen.frames(&mut app, 2);
        let identity = app.owner.check.as_ref().expect("a check").identity;
        assert_eq!(
            open_check(&app).and_then(|(_, automatic)| automatic),
            Some(true),
            "one of the two starts its check"
        );
        let start = Instant::now();
        while start.elapsed() < Duration::from_millis(2500) {
            screen.frame(&mut app, Vec::new());
            assert_eq!(
                app.owner.check.as_ref().map(|dialog| dialog.identity),
                Some(identity),
                "the first question keeps its place and its check"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        app.close_owner_check(None);
        assert!(queue.deny(local.id));
        waiter.join().unwrap().unwrap();
    }

    /// A question whose own wait is shorter than the broker's (a mail send ends with its
    /// task) shows its own time left, and ends in the window with its deadline.
    #[test]
    fn a_question_shows_its_own_time_left() {
        let dir = TempDir::new().unwrap();
        let (mut app, item_id) = unlocked_app_with_item(&dir);
        let queue = queue_of(&mut app, &dir);
        let epoch = app.host.session.epoch().expect("unlocked");
        let waiter = {
            let queue = Arc::clone(&queue);
            let pending = run("Codex", question(vec![item(item_id, "Guarded key")], &[]));
            std::thread::spawn(move || {
                queue.wait_for_evaluation_question(
                    pending,
                    1,
                    epoch,
                    [0; 32],
                    None,
                    Duration::from_secs(6),
                    || true,
                )
            })
        };
        let start = Instant::now();
        while queue.pending().is_empty() {
            assert!(
                start.elapsed() < Duration::from_secs(10),
                "the question waits"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        let left = decisions::waiting(&app, &queue.pending())[0].left;
        assert!(left <= Duration::from_secs(6), "{left:?}");
        let screen = WindowScreen::new();
        let window = screen.frames(&mut app, 2);
        assert!(
            window.contains("0:06 left") || window.contains("0:05 left"),
            "{window}"
        );
        assert_eq!(
            waiter.join().unwrap().unwrap().outcome,
            ApprovalOutcome::TimedOut
        );
        screen.frames(&mut app, 2);
        assert!(
            app.owner.check.is_none(),
            "the check ends with the question"
        );
    }

    /// Once the owner acts on an automatic check (types in its passphrase field, or
    /// chooses "Use Passphrase" in the Touch ID panel), the check is theirs: a browser
    /// request is then busy and does not end it.
    #[test]
    fn an_owner_action_makes_the_check_of_the_window_manual() {
        let dir = TempDir::new().unwrap();
        let (mut app, item_id) = unlocked_app_with_item(&dir);
        let queue = queue_of(&mut app, &dir);
        let github =
            super::super::browser_tests::add_login(&mut app, "GitHub", "rafal", &["github.com"]);
        let ctx = egui::Context::default();
        let fill = |app: &mut DesktopApp| {
            super::super::browser_tests::ask(
                app,
                &ctx,
                crate::browser::wire::Command::Fill {
                    url: "https://github.com/".to_owned(),
                    item: github,
                },
            )
        };
        let (waiter, pending) = guarded(&app, &queue, item_id, 1, "Codex");
        let screen = WindowScreen::new();
        screen.frames(&mut app, 3);
        assert_eq!(
            open_check(&app).and_then(|(_, automatic)| automatic),
            Some(true)
        );
        // The owner types in the passphrase field.
        screen.frame(&mut app, vec![egui::Event::Text("s".to_owned())]);
        assert_eq!(
            open_check(&app).and_then(|(_, automatic)| automatic),
            Some(false)
        );
        let response = fill(&mut app).try_recv().expect("an answer at once");
        assert_eq!(response.code, "busy");
        assert_eq!(
            open_check(&app),
            Some((OwnerAction::ApproveRun(pending.clone()), Some(false))),
            "the check of the window stays"
        );
        app.close_owner_check(None);
        assert!(queue.deny(pending.id));
        waiter.join().unwrap().unwrap();

        // "Use Passphrase" in the Touch ID panel.
        let (waiter, pending) = guarded(&app, &queue, item_id, 1, "Codex");
        screen.frames(&mut app, 3);
        assert_eq!(
            open_check(&app).and_then(|(_, automatic)| automatic),
            Some(true)
        );
        let (send, _cancel) = touch_id_running(&mut app, Err(OwnerAuthError::PassphraseRequested));
        send.send(()).unwrap();
        screen.until(&mut app, "Touch ID ends", |app| {
            app.owner
                .check
                .as_ref()
                .is_some_and(|dialog| dialog.running.is_none())
        });
        assert_eq!(
            open_check(&app).and_then(|(_, automatic)| automatic),
            Some(false)
        );
        let response = fill(&mut app).try_recv().expect("an answer at once");
        assert_eq!(response.code, "busy");
        app.close_owner_check(None);
        assert!(queue.deny(pending.id));
        waiter.join().unwrap().unwrap();
    }

    /// The close button of the window ends its check as Cancel does: nothing is
    /// answered, and the check does not start again.
    #[test]
    fn the_close_button_of_the_window_ends_its_check() {
        let dir = TempDir::new().unwrap();
        let (mut app, item_id) = unlocked_app_with_item(&dir);
        let queue = queue_of(&mut app, &dir);
        let (waiter, pending) = guarded(&app, &queue, item_id, 1, "Codex");
        let screen = WindowScreen::new();
        screen.frames(&mut app, 3);
        let (_send, cancel) = touch_id_running(&mut app, Err(OwnerAuthError::Cancelled));
        screen.close_window(&mut app);
        assert!(app.owner.check.is_none(), "the close button ends the check");
        assert!(cancel.is_cancelled(), "Touch ID stops");
        screen.frames(&mut app, 3);
        assert!(app.owner.check.is_none(), "it does not start again");
        assert!(waits(&queue, &pending), "nothing is answered");
        assert!(queue.deny(pending.id));
        waiter.join().unwrap().unwrap();
    }

    /// "Allow as dev" names the credential that it labels in the bar of the check.
    #[test]
    fn a_classification_check_names_its_credential() {
        let dir = TempDir::new().unwrap();
        let (mut app, item_id) = unlocked_app_with_item(&dir);
        let queue = queue_of(&mut app, &dir);
        let mut unknown = item(item_id, "Guarded key");
        unknown.unconfirmed = true;
        let (waiter, pending) = ask(
            &app,
            &queue,
            1,
            run(
                "Codex",
                question(vec![unknown], &[AnswerKind::CorrectEnvironment]),
            ),
        );
        let screen = WindowScreen::new();
        screen.frames(&mut app, 3);
        assert!(
            app.owner.check.is_none(),
            "a classification keeps its buttons"
        );
        screen.click(&mut app, "Allow as dev");
        let window = screen.frames(&mut app, 2);
        assert!(window.contains("Allow as dev: Guarded key"), "{window}");
        app.close_owner_check(None);
        assert!(queue.deny(pending.id));
        waiter.join().unwrap().unwrap();
    }

    /// The window remembers a question of another computer by its asking computer and
    /// its run: the same run posted again under a new `qid` does not start the check
    /// again; another run does.
    #[test]
    fn the_same_remote_run_under_a_new_qid_does_not_start_again() {
        use crate::questions::{QuestionsConfig, QuestionsWorker};
        let dir = TempDir::new().unwrap();
        let (mut app, item_id) = unlocked_app_with_item(&dir);
        let queue = queue_of(&mut app, &dir);
        let worker = QuestionsWorker::start(
            Arc::clone(&queue),
            app.host.session.shared_vault(),
            app.owner_gate(),
            QuestionsConfig {
                question_wait: Duration::from_secs(300),
                tick: Duration::from_millis(50),
                device_name: "Synthetic MacBook".to_owned(),
                ..QuestionsConfig::default()
            },
        );
        let sealed = |id: u64, qid: &str| {
            let mut pending = run(
                "claude-code",
                question(vec![item(item_id, "Guarded key")], &[]),
            );
            pending.id = id;
            let mut opened = remote_opened(&pending);
            opened.record.qid = qid.to_owned();
            opened.card = crate::questions::Card::from_run_with_version(
                qid,
                &opened.card.asker.device,
                &opened.card.asker.name,
                opened.card.created_at,
                &opened.run,
                2,
            );
            opened
        };
        app.host.questions = Some(worker);
        app.host
            .questions
            .as_ref()
            .unwrap()
            .insert_remote_for_test(sealed(41, "qid-first"));
        let screen = WindowScreen::new();
        screen.frames(&mut app, 3);
        assert!(app.owner.check.is_some(), "the check starts");
        screen.click(&mut app, "Cancel");
        assert!(app.owner.check.is_none());
        // The asking computer posts the same run again under a new qid.
        app.host
            .questions
            .as_ref()
            .unwrap()
            .remove_remote_for_test("qid-first");
        app.host
            .questions
            .as_ref()
            .unwrap()
            .insert_remote_for_test(sealed(41, "qid-again"));
        let window = screen.frames(&mut app, 4);
        assert!(window.contains("from Synthetic Mac mini"), "{window}");
        assert!(
            app.owner.check.is_none(),
            "the same run does not start again"
        );
        // Another run of that computer does.
        app.host
            .questions
            .as_ref()
            .unwrap()
            .remove_remote_for_test("qid-again");
        app.host
            .questions
            .as_ref()
            .unwrap()
            .insert_remote_for_test(sealed(42, "qid-other"));
        screen.frames(&mut app, 3);
        assert!(app.owner.check.is_some(), "another run starts its check");
        app.close_owner_check(None);
    }

    /// A question that labels an unknown credential, a cloud run, and a question of
    /// another computer: the first two keep their buttons; the last starts the check of
    /// "Allow Once" for exactly that question and answer, as its click does.
    #[test]
    fn which_questions_start_the_check() {
        use crate::questions::{Choice, QuestionsConfig, QuestionsWorker, remote_owner_action};
        let dir = TempDir::new().unwrap();
        let (mut app, item_id) = unlocked_app_with_item(&dir);
        let queue = queue_of(&mut app, &dir);
        let screen = WindowScreen::new();
        let mut unknown = item(item_id, "Guarded key");
        unknown.unconfirmed = true;
        let mut cloud = question(vec![item(item_id, "Guarded key")], &[]);
        cloud.reason = crate::broker::route_diagnostics::ReasonKind::CloudAgent;
        for (label, question) in [
            (
                "unknown credential",
                question(vec![unknown], &[AnswerKind::CorrectEnvironment]),
            ),
            ("cloud run", cloud),
        ] {
            let (waiter, pending) = ask(&app, &queue, 1, run("Codex", question));
            screen.frames(&mut app, 4);
            assert!(app.owner.check.is_none(), "{label}");
            assert!(queue.deny(pending.id));
            waiter.join().unwrap().unwrap();
        }

        let worker = QuestionsWorker::start(
            Arc::clone(&queue),
            app.host.session.shared_vault(),
            app.owner_gate(),
            QuestionsConfig {
                question_wait: Duration::from_secs(300),
                tick: Duration::from_millis(50),
                device_name: "Synthetic MacBook".to_owned(),
                ..QuestionsConfig::default()
            },
        );
        // Each card names a run of its own: the window remembers a run that it saw once.
        let opened = |id: u64| {
            let mut pending = run(
                "claude-code",
                question(vec![item(item_id, "Guarded key")], &[]),
            );
            pending.id = id;
            remote_opened(&pending)
        };
        // The card as a newer asking computer seals it (v2): its owner prompt names the
        // kind of reason. The run of a card has no reason on this computer.
        let v2 = |id: u64, reason: crate::broker::route_diagnostics::ReasonKind| {
            let opened = opened(id);
            let mut asked = opened.run.clone();
            asked.question.reason = reason;
            let mut sealed = opened.clone();
            sealed.card = crate::questions::Card::from_run_with_version(
                &opened.card.qid,
                &opened.card.asker.device,
                &opened.card.asker.name,
                opened.card.created_at,
                &asked,
                2,
            );
            sealed
        };
        use crate::broker::route_diagnostics::ReasonKind;
        app.host.questions = Some(worker);
        let insert = |app: &DesktopApp, card| {
            app.host
                .questions
                .as_ref()
                .expect("the worker")
                .insert_remote_for_test(card)
        };
        // A card v1 names no reason, and a cloud run of a card v2 is a cloud run: both
        // keep their buttons. The same question again replaces the one before.
        let mut prompted_v1 = v2(43, ReasonKind::Other);
        prompted_v1.card.v = 1;
        for (label, card) in [
            ("card v1", opened(41)),
            ("cloud run", v2(42, ReasonKind::CloudAgent)),
            ("card v1 with an owner prompt", prompted_v1),
        ] {
            let remote_id = insert(&app, card);
            let window = screen.frames(&mut app, 4);
            assert!(
                window.contains("from Synthetic Mac mini"),
                "{label}: {window}"
            );
            assert!(app.owner.check.is_none(), "{label} ({remote_id})");
        }
        let sealed = v2(44, ReasonKind::Other);
        let remote_id = insert(&app, sealed.clone());
        screen.frames(&mut app, 3);
        let dialog = app.owner.check.as_ref().expect("the check starts");
        assert!(matches!(
            &dialog.request,
            OwnerRequest::AnswerRemoteQuestion { remote_id: id, choice: Choice::ApproveOnce, .. }
                if *id == remote_id
        ));
        assert_eq!(
            Some(dialog.request.action()),
            remote_owner_action(&sealed, &Choice::ApproveOnce)
        );
        assert_eq!(
            dialog
                .question
                .as_ref()
                .map(|question| (question.target, question.automatic)),
            Some((QuestionTarget::Remote(remote_id), true))
        );
        app.close_owner_check(None);
    }
}
