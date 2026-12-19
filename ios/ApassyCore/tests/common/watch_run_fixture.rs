//! The asking Mac of a run question for an Apple Watch (ADR 0051, relay-questions-v1
//! section 22), played with the Mac's own code of `apassy::questions::watch_run`: the card
//! from a waiting run, its policy from the Mac's predicate, the sealed card extension, the
//! check of a watch answer v2, and the signed settle v2. Synthetic keys only.
#![allow(dead_code)]

use apassy::broker::action_kind::ActionKind;
use apassy::broker::approvals::{AnswerKind, PendingRun, QuestionInfo, QuestionItem};
use apassy::broker::project::Project;
use apassy::questions::envelope::Card;
use apassy::questions::watch_run::{
    DeviceKind, ExtensionPlaintext, PostedQuestion, RunPolicy, SettleOutcome, SettleV2,
    WatchAnswerV2, answer_message, ext_aad, hash_of_hex, hex, policy_hash, policy_message,
    settle_message,
};
use apassy::sync::{DeviceKey, decode_b64u, encode_b64u, verify_signature};
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use serde_json::{Value, json};

use super::questions_fixture::{ASKER, KEY_ID, QUESTION_KEY, TEAM, aad, open, seal};
use super::questions_relay::{QuestionsRelay, StoredAnswer, now};

/// A waiting run of a deploy in a project, with one confirmed item: `allow_once` by the
/// Mac's predicate. `edit` changes its question.
pub(super) fn run_with(edit: impl FnOnce(&mut QuestionInfo)) -> PendingRun {
    let mut question = QuestionInfo {
        id: 4242,
        item_ids: vec![7],
        project: Some(Project {
            key: "/tmp/synthetic-shop/.git".to_owned(),
            label: "synthetic-shop".to_owned(),
            root: std::path::PathBuf::from("/tmp/synthetic-shop"),
        }),
        action: ActionKind::Deploy,
        production: false,
        why: "A credential goes to a deploy.".to_owned(),
        items: vec![QuestionItem {
            item_id: 7,
            name: "Shop database".to_owned(),
            production: false,
            unconfirmed: false,
            always_ask: false,
        }],
        valid_answers: vec![
            AnswerKind::Once,
            AnswerKind::InProject(ActionKind::Deploy),
            AnswerKind::NeverForAgent,
        ],
        flags: Vec::new(),
        action_known: true,
        ..QuestionInfo::default()
    };
    edit(&mut question);
    question.id = 4242;
    PendingRun {
        id: 4242,
        agent: "claude-code".to_owned(),
        command: vec![
            "npm".to_owned(),
            "run".to_owned(),
            "deploy -- --force".to_owned(),
        ],
        cwd: "/tmp/synthetic-shop".to_owned(),
        env_names: vec!["DATABASE_URL".to_owned()],
        purpose: "Ship the release.".to_owned(),
        risk: "credential of a deploy".to_owned(),
        user_request: "Deploy the shop.".to_owned(),
        request_source: "from the host hook".to_owned(),
        agent_request: "Run the deploy script.".to_owned(),
        remember: None,
        question,
    }
}

/// What the Mac posts with a run card.
pub(super) enum Ext<'a> {
    /// Body v1: an old Mac, a team without a watch, or a relay without `card_ext_v`.
    None,
    /// The policy of the Mac's predicate (`RunPolicy::of`), signed by `signer`.
    Signed(&'a DeviceKey),
    /// `policy`, signed by `signer`.
    Policy(RunPolicy, &'a DeviceKey),
    /// The policy of the run signed by `signer`, then the plaintext changed by `edit`
    /// after the signature.
    Edited(&'a DeviceKey, fn(&mut ExtensionPlaintext)),
    /// A good extension, sealed with the nonce of the card.
    SameNonce(&'a DeviceKey),
    /// A good extension with one byte of its ciphertext changed.
    Corrupt(&'a DeviceKey),
}

/// A posted run question, as the asking Mac keeps it.
pub(super) struct Posted {
    pub qid: String,
    pub digest: String,
    pub expires_at: u64,
    /// The published policy hash, `None` for body v1.
    pub hash: Option<[u8; 32]>,
}

impl Posted {
    pub(super) fn digest_bytes(&self) -> [u8; 32] {
        hash_of_hex(&self.digest).unwrap()
    }

    pub(super) fn hash_hex(&self) -> String {
        hex(&self.hash.unwrap())
    }

    fn question<'a>(&'a self, digest: &'a [u8; 32]) -> PostedQuestion<'a> {
        PostedQuestion {
            team_id: TEAM,
            qid: &self.qid,
            key_id: KEY_ID,
            to: "member",
            asker: ASKER,
            digest,
            expires_at: self.expires_at,
        }
    }
}

fn seal_with(nonce: [u8; 12], aad: &[u8], plaintext: &[u8]) -> String {
    let key = LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, &QUESTION_KEY).unwrap());
    let mut sealed = plaintext.to_vec();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(aad),
        &mut sealed,
    )
    .unwrap();
    encode_b64u(&sealed)
}

/// The Mac posts `run` as `qid` with the extension `ext` (body v2), or without one.
pub(super) fn post_run(
    relay: &QuestionsRelay,
    qid: &str,
    run: &PendingRun,
    expires_at: u64,
    ext: Ext<'_>,
) -> Posted {
    // The card names the Mac otherwise than its trusted row ("MacBook Pro"): the card's name is
    // not signed, and the watch shows the row's.
    let card = Card::from_run(qid, ASKER, "Unsigned card name", now(), run);
    let plaintext = card.to_plaintext().unwrap();
    let card_aad = aad(&[
        "apassy-question-v1",
        "card",
        TEAM,
        qid,
        KEY_ID,
        "member",
        &expires_at.to_string(),
    ]);
    let (nonce, ciphertext) = seal(&QUESTION_KEY, &card_aad, &plaintext);
    let mut posted = Posted {
        qid: qid.to_owned(),
        digest: card.digest.clone(),
        expires_at,
        hash: None,
    };
    let (signer, policy) = match &ext {
        Ext::None => {
            relay.post_question(qid, KEY_ID, &nonce, &ciphertext, expires_at);
            return posted;
        }
        Ext::Policy(policy, signer) => (*signer, policy.clone()),
        Ext::Signed(signer)
        | Ext::Edited(signer, _)
        | Ext::SameNonce(signer)
        | Ext::Corrupt(signer) => (*signer, RunPolicy::of(&run.question).unwrap()),
    };
    let digest = posted.digest_bytes();
    let message = policy_message(&posted.question(&digest), &policy);
    let signature = signer.sign(&message).unwrap();
    let mut extension = ExtensionPlaintext::new(&posted.question(&digest), &policy, &signature);
    if let Ext::Edited(_, edit) = &ext {
        edit(&mut extension);
    }
    // Padded as the Mac pads it, without its validation, so an edit can break a form.
    let mut padded = serde_json::to_vec(&extension).unwrap();
    padded.resize(1024, b' ');
    let ext_aad = ext_aad(TEAM, qid, KEY_ID, "member", expires_at);
    let ext_nonce: [u8; 12] = if matches!(ext, Ext::SameNonce(_)) {
        decode_b64u(&nonce).unwrap().try_into().unwrap()
    } else {
        let mut fresh = [0u8; 12];
        getrandom::fill(&mut fresh).unwrap();
        fresh
    };
    let mut ext_ciphertext = seal_with(ext_nonce, &ext_aad, &padded);
    if matches!(ext, Ext::Corrupt(_)) {
        let mut bytes = decode_b64u(&ext_ciphertext).unwrap();
        bytes[100] ^= 1;
        ext_ciphertext = encode_b64u(&bytes);
    }
    relay.post_question_with_ext(
        qid,
        KEY_ID,
        &nonce,
        &ciphertext,
        expires_at,
        Some(json!({"key_id": KEY_ID, "nonce": encode_b64u(&ext_nonce),
                    "ciphertext": ext_ciphertext})),
    );
    posted.hash = Some(policy_hash(&message));
    posted
}

/// The answer v2 of the stored answer `stored`, as the asking Mac opens it with the AAD
/// of the device that the relay stamped.
pub(super) fn watch_answer(stored: &StoredAnswer) -> WatchAnswerV2 {
    let aad = aad(&[
        "apassy-question-v1",
        "answer",
        TEAM,
        &stored.qid,
        KEY_ID,
        &stored.device_id.to_string(),
    ]);
    let plaintext = open(&QUESTION_KEY, &aad, &stored.nonce, &stored.ciphertext).unwrap();
    WatchAnswerV2::parse(&plaintext).unwrap()
}

/// The exact `answer_message` that the Mac rebuilds for `answer` (section 22.6 step 8).
pub(super) fn rebuilt_answer_message(posted: &Posted, answer: &WatchAnswerV2) -> Vec<u8> {
    let digest = posted.digest_bytes();
    let hash = hash_of_hex(&answer.policy_hash).unwrap();
    answer_message(&posted.question(&digest), &answer.signed(&hash))
}

/// Whether the Mac's checks of the signed fields of `answer` pass with `key`: the qid,
/// the asker, the digest, the published policy, the expiry, and the signature.
pub(super) fn answer_verifies(posted: &Posted, answer: &WatchAnswerV2, key: &[u8]) -> bool {
    answer.qid == posted.qid
        && answer.asker == ASKER
        && answer.digest == posted.digest
        && Some(answer.policy_hash.clone()) == posted.hash.map(|hash| hex(&hash))
        && answer.expires_at == posted.expires_at
        && verify_signature(
            key,
            &rebuilt_answer_message(posted, answer),
            &decode_b64u(&answer.signature).unwrap(),
        )
}

/// The Mac settles `posted` with a settle v2 signed by `signer`: `outcome` by the device
/// `by` (`Test Watch`, a watch) with `kind`, and the policy hash `hash` (`None`: the
/// reserved null).
pub(super) fn settle_v2(
    relay: &QuestionsRelay,
    posted: &Posted,
    signer: &DeviceKey,
    outcome: SettleOutcome,
    by: &str,
    kind: &str,
    hash: Option<[u8; 32]>,
) {
    let mut settle = SettleV2 {
        v: 2,
        qid: posted.qid.clone(),
        asker: ASKER.to_owned(),
        digest: posted.digest.clone(),
        policy_hash: hash.map(|hash| hex(&hash)),
        expires_at: posted.expires_at,
        outcome,
        answered_by: Some(by.to_owned()),
        device_name: Some("Test Watch".to_owned()),
        device_kind: Some(DeviceKind::Watch),
        kind: Some(kind.to_owned()),
        at: now(),
        replaced_by: None,
        signature: String::new(),
    };
    let digest = posted.digest_bytes();
    let message = settle_message(&posted.question(&digest), &settle.signed(hash.as_ref()));
    settle.signature = encode_b64u(&signer.sign(&message).unwrap());
    seal_settle(relay, &posted.qid, &settle.to_plaintext().unwrap());
}

/// The Mac settles `qid` with an unsigned settle v1 (section 9.4).
pub(super) fn settle_v1(relay: &QuestionsRelay, qid: &str, by: &str) {
    let settle = json!({"v": 1, "qid": qid, "outcome": "approved", "answered_by": by,
                        "device_name": "Test Watch", "device_kind": "watch",
                        "kind": "approve", "at": now(), "replaced_by": Value::Null});
    seal_settle(relay, qid, settle.to_string().as_bytes());
}

fn seal_settle(relay: &QuestionsRelay, qid: &str, plaintext: &[u8]) {
    let aad = aad(&["apassy-question-v1", "settle", TEAM, qid, KEY_ID]);
    let (nonce, ciphertext) = seal(&QUESTION_KEY, &aad, plaintext);
    relay.settle(qid, KEY_ID, &nonce, &ciphertext);
}
