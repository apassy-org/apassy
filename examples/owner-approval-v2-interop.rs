//! Synthetic interoperability only. Never creates an owner identity or accesses a vault.
//! stdin: one bounded JSON fixture from the Swift --owner-approval-v2-fixture mode.
#[cfg(feature = "vault")]
use apassy::questions::owner_approval_v2::{self as v2, Context, Purpose, Role};
#[cfg(feature = "vault")]
use base64::{Engine, engine::general_purpose::STANDARD};
#[cfg(feature = "vault")]
use std::io::{self, Read};

#[cfg(not(feature = "vault"))]
fn main() {
    panic!("run with --features vault");
}

#[cfg(feature = "vault")]
fn main() {
    let mut input = Vec::new();
    io::stdin().take(32_769).read_to_end(&mut input).unwrap();
    assert!(input.len() <= 32_768, "fixture too large");
    let row: serde_json::Value = serde_json::from_slice(&input).expect("JSON fixture");
    let read = |key| {
        STANDARD
            .decode(row[key].as_str().expect("base64 field"))
            .expect("base64")
    };
    let public = read("public_key");
    let proof = read("proof");
    let message = read("prepared_message");
    let mut expected = Context {
        account: "fixture-account",
        team: "fixture-team",
        vault: "fixture-vault",
        device: "fixture-device",
        role: Role::Phone,
        purpose: Purpose::AccessAllow,
        epoch: 1,
        expires: 2_000_000_000,
        prepared_message: &message,
    };
    assert_eq!(expected.transcript(&public).unwrap(), read("transcript"));
    assert_eq!(
        v2::verify(&proof, &public, &expected, 1_999_999_999),
        Ok(())
    );
    assert_eq!(
        v2::verify(&proof, &public, &expected, 2_000_000_000),
        Err(v2::Error::Expired)
    );
    expected.epoch = 2;
    assert!(v2::verify(&proof, &public, &expected, 1_999_999_999).is_err());
    expected.epoch = 1;
    expected.account = "other-account";
    assert!(v2::verify(&proof, &public, &expected, 1_999_999_999).is_err());
    expected.account = "fixture-account";
    expected.prepared_message = b"another request or choice";
    assert!(v2::verify(&proof, &public, &expected, 1_999_999_999).is_err());
    expected.prepared_message = &message;
    assert!(v2::verify(&proof[..proof.len() - 1], &public, &expected, 1_999_999_999).is_err());
    assert!(v2::verify(&[0u8; 72], &public, &expected, 1_999_999_999).is_err());
    expected.role = Role::Watch;
    assert!(v2::verify(&proof, &public, &expected, 1_999_999_999).is_err());
    expected.purpose = Purpose::Question;
    assert!(expected.transcript(&public).is_err());
    use apassy::questions::envelope::{
        Choice, ConnectChoice, answer_string, connect_answer_string,
    };
    let run = answer_string(
        "fixture-device",
        "fixture-team",
        "fixture-qid",
        &Choice::ApproveOnce,
        &"a".repeat(64),
        1_999_999_939,
    )
    .unwrap();
    let connect = connect_answer_string(
        "fixture-device",
        "fixture-team",
        "fixture-qid",
        ConnectChoice::Allow,
        &"a".repeat(64),
        1_999_999_939,
    )
    .unwrap();
    for (prefix, purpose, canonical) in [
        ("question", Purpose::Question, run),
        ("connect", Purpose::ConnectAllow, connect),
    ] {
        let expected = Context {
            account: "fixture-account",
            team: "fixture-team",
            vault: "fixture-vault",
            device: "fixture-device",
            role: Role::Phone,
            purpose,
            epoch: 1,
            expires: 2_000_000_000,
            prepared_message: canonical.as_bytes(),
        };
        let decode = |suffix: &str| {
            STANDARD
                .decode(row[format!("{prefix}_{suffix}")].as_str().unwrap())
                .unwrap()
        };
        assert_eq!(decode("message"), canonical.as_bytes());
        assert_eq!(decode("transcript"), expected.transcript(&public).unwrap());
        assert!(v2::verify(&decode("proof"), &public, &expected, 1_999_999_999).is_ok());
        let wrong_domain = Context {
            purpose: Purpose::AccessAllow,
            ..expected
        };
        assert!(v2::verify(&decode("proof"), &public, &wrong_domain, 1_999_999_999).is_err());
    }
    println!(
        "PASS: CryptoKit -> AWS-LC access/run/connect proofs, canonical strings, domains, expiry and classical refusal (synthetic only)"
    );
}
