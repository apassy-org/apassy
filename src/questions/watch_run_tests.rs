//! The tests of `watch_run`: the vectors of relay-questions-v1 section 20.7, the
//! eligibility matrix of section 22.4 (ADR 0051), the policy flags, the strict JSON, and
//! the limits. Synthetic values only.

use super::*;
use crate::broker::action_kind::{action_known, classify};
use crate::broker::approvals::{PendingRun, QuestionItem, RememberOffer};
use crate::broker::project::Project;
use crate::broker::shell_risk::analyze_run;
use crate::companion::digest::question_digest_v2_hex;
use crate::questions::envelope::{Card, Sealed};
use crate::sync::{DeviceKey, verify_signature};
use crate::vault::QuestionKey;

// The inputs of section 20.7.
const TEAM: &str = "t_7k2m5q4x3c";
const QID: &str = "oKGio6SlpqeoqaqrrK2urw";
const KEY_ID: &str = "630dcd2966c43366";
const TO: &str = "member";
const EXPIRES_AT: u64 = 1_790_000_300;
const ASKER: &str = "0b7e5c3a-9d1f-4a2b-8c6d-4e0f1a2b3c4d";
const WATCH: &str = "9a8b7c6d-5e4f-4a3b-9c2d-1e0f9a8b7c6d";
const PHONE: &str = "6f1c0e2a-3b4d-4e5f-8a9b-0c1d2e3f4a5b";
const DIGEST_A: &str = "0807a3e555dbde9f82b73ab8a6660911c1a28149eb1fe6382460166a798bf274";
const DIGEST_B: &str = "f3b3231d5e65efa3edf428f34bb446d0b6d81ac964256e973c2ebf1d517f267d";
const HASH_A: &str = "af451031685fa0d415d07db94c036548c926a9be99655db6b6a1dc102d54bbad";
const HASH_B: &str = "aa34b4ca0303523a1429e816c0e02f92687171d2cfb2e7b3bb067464664208bf";

const EXT_AAD_HEX: &str = "6170617373792d7175657374696f6e2d6578742d7631000000000c745f376b326d357134783363000000166f4b47696f36536c7071656f71617172724b327572770000001036333064636432393636633433333636000000066d656d626572000000006ab13cac";
const POLICY_A_HEX: &str = "6170617373792d77617463682d72756e2d706f6c6963792d7631000000000c745f376b326d357134783363000000166f4b47696f36536c7071656f71617172724b327572770000001036333064636432393636633433333636000000066d656d6265720000002430623765356333612d396431662d346132622d386336642d3465306631613262336334640807a3e555dbde9f82b73ab8a6660911c1a28149eb1fe6382460166a798bf274000000006ab13cac0000000a616c6c6f775f6f6e636500000000010000000d7365637265745f6f7574707574";
const POLICY_B_HEX: &str = "6170617373792d77617463682d72756e2d706f6c6963792d7631000000000c745f376b326d357134783363000000166f4b47696f36536c7071656f71617172724b327572770000001036333064636432393636633433333636000000066d656d6265720000002430623765356333612d396431662d346132622d386336642d346530663161326233633464f3b3231d5e65efa3edf428f34bb446d0b6d81ac964256e973c2ebf1d517f267d000000006ab13cac0000000964656e795f6f6e6c790100000000";
const ANSWER_APPROVE_HEX: &str = "6170617373792d7175657374696f6e2d616e737765722d7632000000000c745f376b326d357134783363000000166f4b47696f36536c7071656f71617172724b3275727700000010363330646364323936366334333336360000002430623765356333612d396431662d346132622d386336642d3465306631613262336334640000002439613862376336642d356534662d346133622d396332642d31653066396138623763366400000007617070726f76650807a3e555dbde9f82b73ab8a6660911c1a28149eb1fe6382460166a798bf2740000000a616c6c6f775f6f6e6365af451031685fa0d415d07db94c036548c926a9be99655db6b6a1dc102d54bbad000000006ab13cac000000006ab13b9e";
const ANSWER_DENY_HEX: &str = "6170617373792d7175657374696f6e2d616e737765722d7632000000000c745f376b326d357134783363000000166f4b47696f36536c7071656f71617172724b3275727700000010363330646364323936366334333336360000002430623765356333612d396431662d346132622d386336642d3465306631613262336334640000002439613862376336642d356534662d346133622d396332642d3165306639613862376336640000000464656e79f3b3231d5e65efa3edf428f34bb446d0b6d81ac964256e973c2ebf1d517f267d0000000964656e795f6f6e6c79aa34b4ca0303523a1429e816c0e02f92687171d2cfb2e7b3bb067464664208bf000000006ab13cac000000006ab13b9e";
const SETTLE_APPROVED_HEX: &str = "6170617373792d7175657374696f6e2d736574746c652d7632000000000c745f376b326d357134783363000000166f4b47696f36536c7071656f71617172724b3275727700000010363330646364323936366334333336360000002430623765356333612d396431662d346132622d386336642d3465306631613262336334640807a3e555dbde9f82b73ab8a6660911c1a28149eb1fe6382460166a798bf27401af451031685fa0d415d07db94c036548c926a9be99655db6b6a1dc102d54bbad000000006ab13cac00000008617070726f766564010000002439613862376336642d356534662d346133622d396332642d316530663961386237633664010000000a54657374205761746368010000000577617463680100000007617070726f7665000000006ab13b9f00";
const SETTLE_TIMED_OUT_HEX: &str = "6170617373792d7175657374696f6e2d736574746c652d7632000000000c745f376b326d357134783363000000166f4b47696f36536c7071656f71617172724b3275727700000010363330646364323936366334333336360000002430623765356333612d396431662d346132622d386336642d346530663161326233633464f3b3231d5e65efa3edf428f34bb446d0b6d81ac964256e973c2ebf1d517f267d01aa34b4ca0303523a1429e816c0e02f92687171d2cfb2e7b3bb067464664208bf000000006ab13cac0000000974696d65645f6f757400000000000000006ab13cac00";
const SETTLE_NULL_HASH_HEX: &str = "6170617373792d7175657374696f6e2d736574746c652d7632000000000c745f376b326d357134783363000000166f4b47696f36536c7071656f71617172724b3275727700000010363330646364323936366334333336360000002430623765356333612d396431662d346132622d386336642d346530663161326233633464f3b3231d5e65efa3edf428f34bb446d0b6d81ac964256e973c2ebf1d517f267d00000000006ab13cac0000000664656e696564010000002436663163306532612d336234642d346535662d386139622d306331643265336634613562010000000b54657374206950686f6e6501000000066970686f6e65010000000464656e79000000006ab13b9f00";

/// The 18 flag names of this version (ADR 0051 decision 5).
const FLAG_NAMES: [&str; 18] = [
    "secret_output",
    "foreign_host",
    "remote_code",
    "production",
    "privilege",
    "system_change",
    "real_recipient",
    "remote_access",
    "new_dependency",
    "hook_channel",
    "data_loss",
    "irreversible",
    "db_host_from_command",
    "ask_owner",
    "rule_pack_error",
    "hook_unverified",
    "hook_ambiguous",
    "injection_phrase",
];

fn sha(bytes: &[u8]) -> String {
    hex(&policy_hash(bytes))
}

fn digest_a() -> [u8; 32] {
    hash_of_hex(DIGEST_A).unwrap()
}

fn digest_b() -> [u8; 32] {
    hash_of_hex(DIGEST_B).unwrap()
}

fn posted(digest: &[u8; 32]) -> PostedQuestion<'_> {
    PostedQuestion {
        team_id: TEAM,
        qid: QID,
        key_id: KEY_ID,
        to: TO,
        asker: ASKER,
        digest,
        expires_at: EXPIRES_AT,
    }
}

/// The base run of section 20.1 (`src/companion/digest.rs`).
fn base() -> PendingRun {
    PendingRun {
        id: 123_456_789_012_345,
        agent: "claude-code".to_owned(),
        command: vec!["npm".to_owned(), "run".to_owned(), "migrate".to_owned()],
        cwd: "/tmp/synthetic-shop".to_owned(),
        env_names: vec!["DATABASE_URL".to_owned(), "API_TOKEN".to_owned()],
        purpose: "Apply the new migration.".to_owned(),
        risk: "production credential: always asks the owner".to_owned(),
        user_request: "Deploy the new schema to staging.".to_owned(),
        request_source: "from the host hook".to_owned(),
        agent_request: "Run the migration.".to_owned(),
        remember: Some(RememberOffer {
            pattern: "npm run migrate".to_owned(),
            approvals: 1,
            needed: 3,
        }),
        question: Default::default(),
    }
}

/// The question of section 7.1: an unconfirmed item and `correct_environment`.
fn question_7_1() -> QuestionInfo {
    QuestionInfo {
        id: 123_456_789_012_345,
        item_ids: vec![7, 9],
        project: Some(Project {
            key: "/tmp/synthetic-shop/.git".to_owned(),
            label: "synthetic-shop".to_owned(),
            root: std::path::PathBuf::from("/tmp/synthetic-shop"),
        }),
        action: ActionKind::Deploy,
        production: true,
        why: "A production credential goes to a deploy.".to_owned(),
        items: vec![
            QuestionItem {
                item_id: 7,
                name: "Shop database".to_owned(),
                production: true,
                unconfirmed: false,
                always_ask: false,
            },
            QuestionItem {
                item_id: 9,
                name: "API token".to_owned(),
                production: false,
                unconfirmed: true,
                always_ask: false,
            },
        ],
        valid_answers: vec![
            AnswerKind::Once,
            AnswerKind::Production(ActionKind::Deploy),
            AnswerKind::CorrectEnvironment,
            AnswerKind::NeverForAgent,
            AnswerKind::AlwaysAskForAgent,
            AnswerKind::Disconnect,
        ],
        action_known: true,
        ..QuestionInfo::default()
    }
}

fn policy_a() -> RunPolicy {
    RunPolicy {
        watch_policy: WatchPolicy::AllowOnce,
        action_known: false,
        flags: vec!["secret_output".to_owned()],
    }
}

fn policy_b() -> RunPolicy {
    RunPolicy {
        watch_policy: WatchPolicy::DenyOnly,
        action_known: true,
        flags: Vec::new(),
    }
}

#[test]
fn the_section_20_7_bytes_and_hashes_reproduce_exactly() {
    let (a, b) = (digest_a(), digest_b());
    // The digests are those of section 20.1.
    assert_eq!(question_digest_v2_hex(&base()), DIGEST_A);
    assert_eq!(
        question_digest_v2_hex(&PendingRun {
            remember: None,
            question: question_7_1(),
            ..base()
        }),
        DIGEST_B
    );
    let aad = ext_aad(TEAM, QID, KEY_ID, TO, EXPIRES_AT);
    assert_eq!((hex(&aad).as_str(), aad.len()), (EXT_AAD_HEX, 103));
    assert_eq!(
        sha(&aad),
        "e1635986c4d7471f051cf00ff36f011bf53b13d3d12a42f736c1c5134988e664"
    );
    let message_a = policy_message(&posted(&a), &policy_a());
    assert_eq!(
        (hex(&message_a).as_str(), message_a.len()),
        (POLICY_A_HEX, 215)
    );
    assert_eq!(sha(&message_a), HASH_A);
    let message_b = policy_message(&posted(&b), &policy_b());
    assert_eq!(
        (hex(&message_b).as_str(), message_b.len()),
        (POLICY_B_HEX, 197)
    );
    assert_eq!(sha(&message_b), HASH_B);
    let (hash_a, hash_b) = (policy_hash(&message_a), policy_hash(&message_b));
    let approve = answer_message(
        &posted(&a),
        &AnswerSigned {
            by: WATCH,
            kind: WatchAnswerKind::Approve,
            watch_policy: WatchPolicy::AllowOnce,
            policy_hash: &hash_a,
            time: 1_790_000_030,
        },
    );
    assert_eq!(
        (hex(&approve).as_str(), approve.len()),
        (ANSWER_APPROVE_HEX, 273)
    );
    assert_eq!(
        sha(&approve),
        "854f412b8d9ef95cef91130b6a760e6953049c7c0c6b9b2c3f4a6a888b84e3c1"
    );
    let deny = answer_message(
        &posted(&b),
        &AnswerSigned {
            by: WATCH,
            kind: WatchAnswerKind::Deny,
            watch_policy: WatchPolicy::DenyOnly,
            policy_hash: &hash_b,
            time: 1_790_000_030,
        },
    );
    assert_eq!((hex(&deny).as_str(), deny.len()), (ANSWER_DENY_HEX, 269));
    assert_eq!(
        sha(&deny),
        "240f29fff2217e60158450757a74bffff8c45ca400b90e2c3d2ea79d95568d55"
    );
    let approved = settle_message(
        &posted(&a),
        &SettleSigned {
            policy_hash: Some(&hash_a),
            outcome: SettleOutcome::Approved,
            answered_by: Some(WATCH),
            device_name: Some("Test Watch"),
            device_kind: Some(DeviceKind::Watch),
            kind: Some("approve"),
            at: 1_790_000_031,
            replaced_by: None,
        },
    );
    assert_eq!(
        (hex(&approved).as_str(), approved.len()),
        (SETTLE_APPROVED_HEX, 300)
    );
    assert_eq!(
        sha(&approved),
        "fe6d6a54a642ce67fa5d072f6f9b662b58a8ecdba5ad0d080521685e45c70fdb"
    );
    let timed_out = settle_message(
        &posted(&b),
        &SettleSigned {
            policy_hash: Some(&hash_b),
            outcome: SettleOutcome::TimedOut,
            answered_by: None,
            device_name: None,
            device_kind: None,
            kind: None,
            at: 1_790_000_300,
            replaced_by: None,
        },
    );
    assert_eq!(
        (hex(&timed_out).as_str(), timed_out.len()),
        (SETTLE_TIMED_OUT_HEX, 227)
    );
    assert_eq!(
        sha(&timed_out),
        "860640a144afae00f4207877bde3fc49ab93238b68cb380c35f3ac4f8d1e92dd"
    );
    let null_hash = settle_message(
        &posted(&b),
        &SettleSigned {
            policy_hash: None,
            outcome: SettleOutcome::Denied,
            answered_by: Some(PHONE),
            device_name: Some("Test iPhone"),
            device_kind: Some(DeviceKind::Iphone),
            kind: Some("deny"),
            at: 1_790_000_031,
            replaced_by: None,
        },
    );
    assert_eq!(
        (hex(&null_hash).as_str(), null_hash.len()),
        (SETTLE_NULL_HASH_HEX, 265)
    );
    assert_eq!(
        sha(&null_hash),
        "78a25b06eafbd653908d581bc6c592576422f7ae81f50d349f5d42111e432f8e"
    );
}

#[test]
fn the_predicate_gives_a_allow_once_and_b_deny_only() {
    let mut a = QuestionInfo {
        flags: vec!["secret_output".to_owned()],
        ..QuestionInfo::default()
    };
    assert_eq!(watch_run_policy(&a), WatchPolicy::AllowOnce);
    assert_eq!(RunPolicy::of(&a), Some(policy_a()));
    assert_eq!(
        hex(&policy_hash(&policy_message(
            &posted(&digest_a()),
            &RunPolicy::of(&a).unwrap()
        ))),
        HASH_A
    );
    assert_eq!(watch_run_policy(&question_7_1()), WatchPolicy::DenyOnly);
    assert_eq!(RunPolicy::of(&question_7_1()), Some(policy_b()));
    // One changed flag, `action_known`, or `watch_policy` changes the hash.
    let hash = |policy: &RunPolicy| policy_hash(&policy_message(&posted(&digest_a()), policy));
    let original = hash(&policy_a());
    a.flags = vec!["secret_outputs".to_owned()];
    assert_ne!(hash(&RunPolicy::of(&a).unwrap()), original);
    let mut known = policy_a();
    known.action_known = true;
    assert_ne!(hash(&known), original);
    let mut deny = policy_a();
    deny.watch_policy = WatchPolicy::DenyOnly;
    assert_ne!(hash(&deny), original);
    let mut more = policy_a();
    more.flags.push("system_change".to_owned());
    assert_ne!(hash(&more), original);
    // The digest, the qid, and the asker are bound too.
    assert_ne!(
        policy_hash(&policy_message(&posted(&digest_b()), &policy_a())),
        original
    );
}

/// A waiting run of `action` with `edit` applied.
fn run_question(edit: impl FnOnce(&mut QuestionInfo)) -> QuestionInfo {
    let mut question = QuestionInfo {
        action: ActionKind::Change,
        action_known: true,
        ..QuestionInfo::default()
    };
    edit(&mut question);
    question
}

fn item(production: bool, unconfirmed: bool) -> QuestionItem {
    QuestionItem {
        item_id: 7,
        name: "Synthetic item".to_owned(),
        production,
        unconfirmed,
        always_ask: false,
    }
}

/// The full eligibility matrix of section 22.4 and ADR 0051 "Eligibility on the Mac".
#[test]
fn the_eligibility_matrix_of_the_contract() {
    use WatchPolicy::{AllowOnce, DenyOnly};
    let cases: Vec<(&str, QuestionInfo, WatchPolicy)> = vec![
        ("a plain run with once", run_question(|_| {}), AllowOnce),
        (
            "a production run",
            run_question(|q| q.production = true),
            AllowOnce,
        ),
        (
            "a production item",
            run_question(|q| q.items = vec![item(true, false)]),
            AllowOnce,
        ),
        (
            "production with its lasting answer offered too",
            run_question(|q| {
                q.production = true;
                q.items = vec![item(true, false)];
                q.valid_answers =
                    vec![AnswerKind::Once, AnswerKind::Production(ActionKind::Change)];
            }),
            AllowOnce,
        ),
        (
            "a flagged run",
            run_question(|q| {
                q.flags = vec!["secret_output".to_owned(), "foreign_host".to_owned()];
            }),
            AllowOnce,
        ),
        (
            "every flag but the two of delete",
            run_question(|q| {
                q.flags = FLAG_NAMES
                    .iter()
                    .filter(|flag| !DENY_ONLY_FLAGS.contains(*flag))
                    .map(|flag| (*flag).to_owned())
                    .collect();
            }),
            AllowOnce,
        ),
        (
            "an unclear command",
            run_question(|q| q.action_known = false),
            AllowOnce,
        ),
        (
            "a read, a deploy, an admin action",
            run_question(|q| q.action = ActionKind::Deploy),
            AllowOnce,
        ),
        (
            "a delete",
            run_question(|q| q.action = ActionKind::Delete),
            DenyOnly,
        ),
        (
            "data_loss on a run that a later classifier would not call delete",
            run_question(|q| q.flags = vec!["data_loss".to_owned()]),
            DenyOnly,
        ),
        (
            "irreversible on such a run",
            run_question(|q| q.flags = vec!["irreversible".to_owned()]),
            DenyOnly,
        ),
        (
            "no once",
            run_question(|q| q.valid_answers = Vec::new()),
            DenyOnly,
        ),
        (
            "only lasting answers",
            run_question(|q| {
                q.valid_answers = vec![
                    AnswerKind::InProject(ActionKind::Change),
                    AnswerKind::NeverForAgent,
                ];
            }),
            DenyOnly,
        ),
        (
            "an unconfirmed item",
            run_question(|q| q.items = vec![item(false, false), item(false, true)]),
            DenyOnly,
        ),
        (
            "correct_environment offered",
            run_question(|q| {
                q.valid_answers = vec![AnswerKind::Once, AnswerKind::CorrectEnvironment];
            }),
            DenyOnly,
        ),
        (
            "a cloud-agent run (once only)",
            run_question(|q| q.valid_answers = vec![AnswerKind::Once]),
            AllowOnce,
        ),
        (
            "a file read",
            run_question(|q| q.action = ActionKind::Read),
            AllowOnce,
        ),
        (
            "a capture with Allow This Program offered",
            run_question(|q| {
                q.valid_answers = vec![AnswerKind::Once, AnswerKind::AllowProgram];
            }),
            AllowOnce,
        ),
        (
            "a mail send",
            run_question(|q| {
                q.mail = true;
                q.flags = vec!["hook_unverified".to_owned()];
            }),
            AllowOnce,
        ),
        (
            "a connector read of an unconfirmed item",
            run_question(|q| {
                q.action = ActionKind::Read;
                q.items = vec![item(false, true)];
                q.valid_answers = vec![AnswerKind::Once, AnswerKind::CorrectEnvironment];
            }),
            DenyOnly,
        ),
    ];
    for (name, question, expected) in cases {
        assert_eq!(watch_run_policy(&question), expected, "{name}");
        // The policy never depends on the certainty of the command.
        let mut other = question.clone();
        other.action_known = !other.action_known;
        assert_eq!(watch_run_policy(&other), expected, "{name}: action_known");
    }
}

/// Capture commands are classified as runs are (section 22.4): the argv of the card,
/// with the resolved path of the program first, and the capture's own purpose.
#[test]
fn capture_commands_classify_as_runs_with_their_paths() {
    let argv = |words: &[&str]| words.iter().map(|w| (*w).to_owned()).collect::<Vec<_>>();
    let classified = |words: &[&str]| {
        let argv = argv(words);
        let analysis = analyze_run(&argv, "", &[], &[]);
        let question = QuestionInfo {
            action: classify(&argv, &analysis),
            flags: analysis.flags,
            action_known: action_known(&argv),
            valid_answers: vec![AnswerKind::Once, AnswerKind::AllowProgram],
            ..QuestionInfo::default()
        };
        (
            question.action,
            question.action_known,
            watch_run_policy(&question),
        )
    };
    // A path outside the system folders is not certain, and a read by it is a change.
    assert_eq!(
        classified(&["/opt/homebrew/bin/gh", "auth", "status"]),
        (ActionKind::Change, false, WatchPolicy::AllowOnce)
    );
    assert_eq!(
        classified(&["/opt/homebrew/bin/gh", "auth", "token"]).0,
        ActionKind::Change
    );
    // The bare program is a certain read: the path is what makes it unclear.
    assert!(action_known(&argv(&["gh", "auth", "status"])));
    // Delete detection reads the base name of the program.
    let (action, _, policy) = classified(&["/opt/homebrew/bin/rm", "-rf", "build"]);
    assert_eq!(
        (action, policy),
        (ActionKind::Delete, WatchPolicy::DenyOnly)
    );
    // A shell text is never certain.
    assert!(!action_known(&argv(&["/bin/sh", "-c", "printf synthetic"])));
}

#[test]
fn unclear_commands_are_certain_only_by_their_argv() {
    let argv = |words: &[&str]| words.iter().map(|w| (*w).to_owned()).collect::<Vec<_>>();
    assert!(action_known(&argv(&["git", "log"])));
    assert!(action_known(&argv(&["ls"])));
    assert!(!action_known(&argv(&["./ship.sh"])));
    assert!(!action_known(&argv(&["npm", "run", "migrate"])));
    assert!(!action_known(&argv(&["python", "-c", "print(1)"])));
    assert!(!action_known(&argv(&["synthetic-unknown-tool", "go"])));
    assert!(!action_known(&argv(&["sudo", "ls"])));
}

#[test]
fn policy_flags_are_sorted_unique_and_bounded() {
    // Mail adds `real_recipient` to the policy flags, not to the run's flags.
    let mail = QuestionInfo {
        mail: true,
        flags: vec!["injection_phrase".to_owned(), "hook_unverified".to_owned()],
        action_known: true,
        ..QuestionInfo::default()
    };
    assert_eq!(
        policy_flags(&mail).unwrap(),
        vec!["hook_unverified", "injection_phrase", "real_recipient"]
    );
    assert_eq!(mail.flags.len(), 2, "the run keeps its own flags");
    assert_eq!(watch_run_policy(&mail), WatchPolicy::AllowOnce);
    // The same mail policy at the answer: the same hash.
    let digest = digest_a();
    let hash = |question: &QuestionInfo| {
        policy_hash(&policy_message(
            &posted(&digest),
            &RunPolicy::of(question).unwrap(),
        ))
    };
    assert_eq!(hash(&mail), hash(&mail.clone()));
    // A run flag `real_recipient` and the mail one are one flag.
    let twice = QuestionInfo {
        flags: vec!["real_recipient".to_owned()],
        ..mail.clone()
    };
    assert_eq!(policy_flags(&twice).unwrap(), vec!["real_recipient"]);
    // A run that is not mail gets no `real_recipient`.
    assert!(policy_flags(&QuestionInfo::default()).unwrap().is_empty());
    // Sorted by their bytes, without duplicates.
    let flags = |list: &[&str]| QuestionInfo {
        flags: list.iter().map(|f| (*f).to_owned()).collect(),
        ..QuestionInfo::default()
    };
    assert_eq!(
        policy_flags(&flags(&[
            "remote_code",
            "foreign_host",
            "remote_code",
            "ask_owner"
        ]))
        .unwrap(),
        vec!["ask_owner", "foreign_host", "remote_code"]
    );
    // Every one of the 18 names fits, and so does the policy of all of them.
    let all = flags(&FLAG_NAMES);
    assert_eq!(policy_flags(&all).unwrap().len(), 18);
    assert!(FLAG_NAMES.iter().all(|flag| valid_flag(flag)));
    // 24 flags of 24 bytes fit; a 25th, a 25-byte flag, or a flag out of its form is no
    // policy, never a cut list.
    let long: Vec<String> = (0..24).map(|n| format!("flag_{n:0>19}")).collect();
    assert!(long.iter().all(|flag| flag.len() == 24));
    let at_bound = QuestionInfo {
        flags: long.clone(),
        ..QuestionInfo::default()
    };
    assert_eq!(policy_flags(&at_bound).unwrap().len(), 24);
    let mut over = long.clone();
    over.push("flag_extra".to_owned());
    assert!(
        RunPolicy::of(&QuestionInfo {
            flags: over,
            ..QuestionInfo::default()
        })
        .is_none()
    );
    // Mail at 24 run flags passes the bound with `real_recipient`: no policy.
    assert!(
        policy_flags(&QuestionInfo {
            mail: true,
            flags: long,
            ..QuestionInfo::default()
        })
        .is_none()
    );
    for bad in [
        "",
        "Secret_output",
        "secret-output",
        "secret output",
        "a234567890123456789012345",
        "flagé",
    ] {
        assert!(!valid_flag(bad), "{bad}");
        assert!(policy_flags(&flags(&[bad])).is_none(), "{bad}");
    }
    assert!(valid_flag("a23456789012345678901234"));
}

/// The flags, the certainty, and the mail mark are not in digest v2 and not on the card:
/// the digest and the card bytes of a run stay the same.
#[test]
fn the_digest_and_the_card_do_not_change() {
    let plain = base();
    let mut marked = base();
    marked.question.flags = vec!["secret_output".to_owned()];
    marked.question.action_known = true;
    marked.question.mail = true;
    assert_eq!(question_digest_v2_hex(&marked), DIGEST_A);
    assert_eq!(question_digest_v2_hex(&plain), DIGEST_A);
    let card = |run: &PendingRun| {
        Card::from_run(QID, ASKER, "Synthetic Mac", 1_790_000_000, run)
            .to_plaintext()
            .unwrap()
            .to_vec()
    };
    assert_eq!(card(&plain), card(&marked));
    // A card read back has neither: it is not on the wire.
    let back = Card::parse(&card(&marked)).unwrap().to_run().unwrap();
    assert!(!back.question.action_known && !back.question.mail);
    assert!(back.question.flags.is_empty());
}

fn signature() -> String {
    encode_b64u(&[0x30; MAX_SIGNATURE_BYTES])
}

fn extension() -> ExtensionPlaintext {
    ExtensionPlaintext {
        v: 1,
        qid: QID.to_owned(),
        asker: ASKER.to_owned(),
        digest: DIGEST_A.to_owned(),
        expires_at: EXPIRES_AT,
        watch_policy: WatchPolicy::AllowOnce,
        action_known: false,
        flags: vec!["secret_output".to_owned()],
        signature: signature(),
    }
}

/// Replaces `from` once in the padded plaintext of `extension()` and pads again.
fn padded_with(from: &str, to: &str) -> Vec<u8> {
    let text = String::from_utf8(serde_json::to_vec(&extension()).unwrap()).unwrap();
    assert!(text.contains(from), "{from}");
    let mut bytes = text.replacen(from, to, 1).into_bytes();
    bytes.resize(EXTENSION_BYTES.max(bytes.len()), b' ');
    bytes
}

#[test]
fn the_extension_is_padded_to_1024_bytes_and_parsed_strictly() {
    let padded = extension().to_padded().unwrap();
    assert_eq!(padded.len(), EXTENSION_BYTES);
    assert_eq!(
        &padded[..12],
        b"{\"v\":1,\"qid\"",
        "the order of the contract, no whitespace"
    );
    assert_eq!(
        ExtensionPlaintext::parse_padded(&padded).unwrap(),
        extension()
    );
    let (a, b) = (digest_a(), digest_b());
    assert!(extension().matches(&posted(&a)));
    assert!(!extension().matches(&posted(&b)));
    let mut later = posted(&a);
    later.expires_at += 1;
    assert!(!extension().matches(&later));
    let mut other = posted(&a);
    other.qid = "AAAAAAAAAAAAAAAAAAAAAA";
    assert!(!extension().matches(&other));
    // A plaintext of another size, or another byte after the object.
    assert_eq!(
        ExtensionPlaintext::parse_padded(&padded[..1023]),
        Err(WatchRunError::Size)
    );
    let mut longer = padded.clone();
    longer.push(b' ');
    assert_eq!(
        ExtensionPlaintext::parse_padded(&longer),
        Err(WatchRunError::Size)
    );
    for byte in [b'\n', b'\t', 0, b'x', b'}'] {
        let mut tail = padded.clone();
        tail[1000] = byte;
        assert!(ExtensionPlaintext::parse_padded(&tail).is_err(), "{byte}");
    }
    let mut leading = vec![b' '];
    leading.extend_from_slice(&padded[..1023]);
    assert!(ExtensionPlaintext::parse_padded(&leading).is_err());
    assert!(ExtensionPlaintext::parse_padded(&[b' '; EXTENSION_BYTES]).is_err());
    // Duplicate, unknown, and missing fields; unknown values; flags out of their rules;
    // a non-canonical signature; values out of their forms.
    for (from, to) in [
        ("\"v\":1,", "\"v\":1,\"v\":1,"),
        ("\"v\":1,", "\"v\":1,\"extra\":0,"),
        ("\"action_known\":false,", ""),
        ("\"v\":1,", "\"v\":2,"),
        ("allow_once", "allow_twice"),
        ("allow_once", "ALLOW_ONCE"),
        ("[\"secret_output\"]", "[\"secret_output\",\"ask_owner\"]"),
        (
            "[\"secret_output\"]",
            "[\"secret_output\",\"secret_output\"]",
        ),
        ("[\"secret_output\"]", "[\"Secret_output\"]"),
        ("[\"secret_output\"]", "[\"\"]"),
        ("\"action_known\":false", "\"action_known\":0"),
        ("0807a3e5", "0807A3E5"),
        (QID, "oKGio6SlpqeoqaqrrK2ur"),
        (ASKER, "0B7E5C3A-9D1F-4A2B-8C6D-4E0F1A2B3C4D"),
    ] {
        assert!(
            ExtensionPlaintext::parse_padded(&padded_with(from, to)).is_err(),
            "{from} -> {to}"
        );
    }
    let sig = signature();
    for bad in [format!("{sig}="), sig.replace('M', "+"), String::new()] {
        let mut ext = extension();
        ext.signature = bad.clone();
        assert!(ext.validate().is_err(), "{bad}");
        assert!(
            ExtensionPlaintext::parse_padded(&padded_with(&sig, &bad)).is_err(),
            "{bad}"
        );
    }
    // A signature over 72 bytes.
    let mut long_signature = extension();
    long_signature.signature = encode_b64u(&[0x30; MAX_SIGNATURE_BYTES + 1]);
    assert!(long_signature.to_padded().is_err());
    // More than 24 flags.
    let mut many = extension();
    many.flags = (0..25).map(|n| format!("flag_{n:0>2}")).collect();
    assert!(many.to_padded().is_err());
}

/// The worst case of section 22.3 is 1013 bytes: the padding is never negative. The 18
/// names of this version make at most 650.
#[test]
fn the_worst_case_extension_fits_and_the_18_names_fit_in_650_bytes() {
    let mut worst = extension();
    worst.expires_at = u64::MAX;
    assert_eq!(worst.expires_at.to_string().len(), 20);
    worst.action_known = false;
    worst.watch_policy = WatchPolicy::AllowOnce;
    worst.flags = (0..24).map(|n| format!("flag_{n:0>19}")).collect();
    worst.signature = encode_b64u(&[0x30; MAX_SIGNATURE_BYTES]);
    assert_eq!(worst.signature.len(), 96);
    assert_eq!(serde_json::to_vec(&worst).unwrap().len(), 1013);
    assert_eq!(worst.to_padded().unwrap().len(), EXTENSION_BYTES);
    let mut names = extension();
    names.expires_at = u64::MAX;
    let mut sorted: Vec<String> = FLAG_NAMES.iter().map(|f| (*f).to_owned()).collect();
    sorted.sort();
    names.flags = sorted;
    assert!(serde_json::to_vec(&names).unwrap().len() <= 650);
    assert_eq!(names.to_padded().unwrap().len(), EXTENSION_BYTES);
}

/// The asker signs `policy_message` with its `sign_key`; the extension seals under
/// `ext_aad` with the question key, opens to the same bytes, and never opens as a card.
#[test]
fn a_signed_extension_seals_opens_and_verifies() {
    let key = DeviceKey::generate().unwrap();
    let digest = digest_a();
    let posted = posted(&digest);
    let policy = RunPolicy::of(&QuestionInfo {
        flags: vec!["secret_output".to_owned()],
        ..QuestionInfo::default()
    })
    .unwrap();
    let message = policy_message(&posted, &policy);
    let signature = key.sign(&message).unwrap();
    let ext = ExtensionPlaintext::new(&posted, &policy, &signature);
    let padded = ext.to_padded().unwrap();
    let question_key = QuestionKey::from_bytes([7; 32]);
    let aad = ext_aad(TEAM, QID, KEY_ID, TO, EXPIRES_AT);
    let sealed = Sealed::with_nonce(&question_key, b"0123456789:;", &aad, &padded);
    assert_eq!(sealed.ciphertext_len(), EXTENSION_CIPHERTEXT_BYTES);
    let opened = sealed.open(&question_key, &aad).unwrap();
    let parsed = ExtensionPlaintext::parse_padded(&opened).unwrap();
    assert!(parsed.matches(&posted));
    let rebuilt = policy_message(&posted, &parsed.policy());
    assert_eq!(rebuilt, message);
    let signature = decode_b64u(&parsed.signature).unwrap();
    assert!(verify_signature(key.public_key(), &rebuilt, &signature));
    // Another policy does not verify with the same signature.
    let mut other = parsed.policy();
    other.watch_policy = WatchPolicy::DenyOnly;
    assert!(!verify_signature(
        key.public_key(),
        &policy_message(&posted, &other),
        &signature
    ));
    // The extension does not open with the card AAD, and a card does not open with the
    // extension AAD.
    let card_aad = crate::questions::envelope::card_aad(TEAM, QID, KEY_ID, TO, EXPIRES_AT);
    assert!(sealed.open(&question_key, &card_aad).is_none());
    let card = Sealed::with_nonce(&question_key, b"0123456789:;", &card_aad, b"{}");
    assert!(card.open(&question_key, &aad).is_none());
}

fn answer() -> WatchAnswerV2 {
    WatchAnswerV2 {
        v: 2,
        qid: QID.to_owned(),
        asker: ASKER.to_owned(),
        by: WATCH.to_owned(),
        kind: WatchAnswerKind::Approve,
        digest: DIGEST_A.to_owned(),
        watch_policy: WatchPolicy::AllowOnce,
        policy_hash: HASH_A.to_owned(),
        expires_at: EXPIRES_AT,
        time: 1_790_000_030,
        signature: signature(),
    }
}

fn answer_with(from: &str, to: &str) -> Vec<u8> {
    let text = String::from_utf8(serde_json::to_vec(&answer()).unwrap()).unwrap();
    assert!(text.contains(from), "{from}");
    text.replacen(from, to, 1).into_bytes()
}

#[test]
fn a_watch_answer_v2_parses_strictly() {
    let plaintext = answer().to_plaintext().unwrap();
    assert_eq!(WatchAnswerV2::parse(&plaintext).unwrap(), answer());
    let deny = WatchAnswerV2 {
        kind: WatchAnswerKind::Deny,
        watch_policy: WatchPolicy::DenyOnly,
        ..answer()
    };
    assert_eq!(
        WatchAnswerV2::parse(&deny.to_plaintext().unwrap()).unwrap(),
        deny
    );
    // A deny under an allow_once policy counts; an approve under deny_only does not.
    let deny_allow = WatchAnswerV2 {
        kind: WatchAnswerKind::Deny,
        ..answer()
    };
    assert!(deny_allow.validate().is_ok());
    let approve_deny_only = WatchAnswerV2 {
        watch_policy: WatchPolicy::DenyOnly,
        ..answer()
    };
    assert_eq!(approve_deny_only.validate(), Err(WatchRunError::Form));
    for (from, to) in [
        ("\"approve\"", "\"approve_once\""),
        ("\"approve\"", "\"approve_in_project\""),
        ("\"approve\"", "\"never_for_agent\""),
        ("\"v\":2,", "\"v\":1,"),
        ("\"v\":2,", "\"v\":2,\"v\":2,"),
        ("\"v\":2,", "\"v\":2,\"comment\":\"x\","),
        ("\"time\":1790000030,", ""),
        ("af451031", "AF451031"),
        (HASH_A, DIGEST_A.split_at(62).0),
        (WATCH, "watch"),
    ] {
        assert!(
            WatchAnswerV2::parse(&answer_with(from, to)).is_err(),
            "{from} -> {to}"
        );
    }
    // The answer limit of section 6.3.
    let mut big = answer_with("\"v\":2,", "\"v\":2,     ");
    big.resize(MAX_ANSWER_BYTES + 1, b' ');
    assert_eq!(WatchAnswerV2::parse(&big), Err(WatchRunError::Size));
    // The signed bytes rebuild from the JSON fields.
    let hash = hash_of_hex(&answer().policy_hash).unwrap();
    let digest = hash_of_hex(&answer().digest).unwrap();
    assert_eq!(
        hex(&answer_message(&posted(&digest), &answer().signed(&hash))),
        ANSWER_APPROVE_HEX
    );
}

fn settle() -> SettleV2 {
    SettleV2 {
        v: 2,
        qid: QID.to_owned(),
        asker: ASKER.to_owned(),
        digest: DIGEST_A.to_owned(),
        policy_hash: Some(HASH_A.to_owned()),
        expires_at: EXPIRES_AT,
        outcome: SettleOutcome::Approved,
        answered_by: Some(WATCH.to_owned()),
        device_name: Some("Test Watch".to_owned()),
        device_kind: Some(DeviceKind::Watch),
        kind: Some("approve".to_owned()),
        at: 1_790_000_031,
        replaced_by: None,
        signature: signature(),
    }
}

fn settle_with(from: &str, to: &str) -> Vec<u8> {
    let text = String::from_utf8(serde_json::to_vec(&settle()).unwrap()).unwrap();
    assert!(text.contains(from), "{from}");
    text.replacen(from, to, 1).into_bytes()
}

#[test]
fn a_settle_v2_parses_strictly_with_every_nullable_field_present() {
    let plaintext = settle().to_plaintext().unwrap();
    assert!(
        String::from_utf8(plaintext.clone())
            .unwrap()
            .contains("\"replaced_by\":null")
    );
    assert_eq!(SettleV2::parse(&plaintext).unwrap(), settle());
    let hash = hash_of_hex(HASH_A).unwrap();
    let digest = digest_a();
    assert_eq!(
        hex(&settle_message(
            &posted(&digest),
            &settle().signed(Some(&hash))
        )),
        SETTLE_APPROVED_HEX
    );
    // The reserved null hash parses (a reader decides what it means for a record).
    let null_hash = SettleV2 {
        policy_hash: None,
        ..settle()
    };
    assert_eq!(
        SettleV2::parse(&null_hash.to_plaintext().unwrap()).unwrap(),
        null_hash
    );
    let timed_out = SettleV2 {
        outcome: SettleOutcome::TimedOut,
        answered_by: None,
        device_name: None,
        device_kind: None,
        kind: None,
        ..settle()
    };
    assert!(SettleV2::parse(&timed_out.to_plaintext().unwrap()).is_ok());
    let replaced = SettleV2 {
        outcome: SettleOutcome::Replaced,
        replaced_by: Some("AAAAAAAAAAAAAAAAAAAAAA".to_owned()),
        ..timed_out.clone()
    };
    assert!(replaced.validate().is_ok());
    // An answer on the asker's own card names the device without an answer kind
    // (sections 9.4 and 22.7: `kind` "or null").
    let local = SettleV2 {
        device_kind: Some(DeviceKind::Mac),
        kind: None,
        ..settle()
    };
    assert!(local.validate().is_ok());
    // The fields that go with the outcome.
    for wrong in [
        SettleV2 {
            kind: Some("deny".to_owned()),
            ..timed_out.clone()
        },
        SettleV2 {
            answered_by: None,
            ..settle()
        },
        SettleV2 {
            device_kind: None,
            ..settle()
        },
        SettleV2 {
            outcome: SettleOutcome::TimedOut,
            ..settle()
        },
        SettleV2 {
            replaced_by: None,
            ..replaced.clone()
        },
        SettleV2 {
            replaced_by: Some(QID.to_owned()),
            ..timed_out.clone()
        },
        SettleV2 {
            kind: Some("allow_connect".to_owned()),
            ..settle()
        },
        SettleV2 {
            device_name: Some("n".repeat(MAX_SETTLE_DEVICE_NAME_BYTES + 1)),
            ..settle()
        },
    ] {
        assert!(wrong.validate().is_err(), "{wrong:?}");
    }
    for (from, to) in [
        (",\"replaced_by\":null", ""),
        (",\"policy_hash\":\"", ",\"policy_hash\":null,\"x\":\""),
        ("\"v\":2,", "\"v\":1,"),
        ("\"v\":2,", "\"v\":2,\"v\":2,"),
        ("\"watch\"", "\"ipad\""),
        ("\"approved\"", "\"allowed\""),
        ("\"approve\"", "\"approve_twice\""),
    ] {
        assert!(
            SettleV2::parse(&settle_with(from, to)).is_err(),
            "{from} -> {to}"
        );
    }
    // The settle limit: 1024 bytes.
    let mut big = settle_with("\"v\":2,", "\"v\":2,   ");
    big.resize(MAX_SETTLE_BYTES + 1, b' ');
    assert_eq!(SettleV2::parse(&big), Err(WatchRunError::Size));
    assert!(SettleV2::parse(&big[..MAX_SETTLE_BYTES]).is_ok());
}

#[test]
fn a_device_name_is_shortened_on_a_utf8_boundary() {
    assert_eq!(shorten_device_name("Test Watch", 64), "Test Watch");
    let name = format!("{}é", "a".repeat(63));
    assert_eq!(name.len(), 65);
    assert_eq!(shorten_device_name(&name, 64), "a".repeat(63));
    assert_eq!(shorten_device_name(&"é".repeat(40), 64).len(), 64);
    assert_eq!(shorten_device_name("ééé", 3), "é");
}

#[test]
fn hex_and_forms_round_trip() {
    assert_eq!(hex(&digest_a()), DIGEST_A);
    assert!(hash_of_hex(&DIGEST_A.to_uppercase()).is_none());
    assert!(hash_of_hex(&DIGEST_A[..62]).is_none());
    assert!(hash_of_hex(&format!("{}g", &DIGEST_A[..63])).is_none());
    let digest = digest_a();
    assert!(valid_posted(&posted(&digest)));
    let mut wrong = posted(&digest);
    wrong.to = "everyone";
    assert!(!valid_posted(&wrong));
    assert_eq!(WatchPolicy::AllowOnce.as_str(), "allow_once");
    assert_eq!(
        serde_json::to_string(&WatchPolicy::DenyOnly).unwrap(),
        "\"deny_only\""
    );
    assert_eq!(EXTENSION_CIPHERTEXT_BYTES, 1040);
    assert_eq!(CARD_EXT_V, 1);
}
