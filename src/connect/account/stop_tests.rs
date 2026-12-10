//! A stopped host session cannot begin another authentication or account request.
//! Synthetic loopback Connect responses set the flag before returning, without sleeps.

use super::*;
use crate::connect as connect_api;
use crate::sync as relay_api;

#[path = "../../../tests/common/fake_connect.rs"]
mod fake_connect;

use fake_connect::FakeConnect;

struct Session {
    _dir: tempfile::TempDir,
    connect: FakeConnect,
    account: ConnectAccount,
    stop: Arc<AtomicBool>,
}

fn session() -> Session {
    let connect = FakeConnect::start();
    let dir = tempfile::tempdir().unwrap();
    let (mut account, _) = ConnectAccount::create(
        ConnectClient::new(&connect.url).unwrap(),
        &super::super::MemoryKeyStore::new(),
        &account_file(dir.path()),
        "Synthetic Owner",
        "Synthetic Mac",
    )
    .unwrap();
    account.recovery_code_seen().unwrap();
    account.set_sleeper(Arc::new(|_| {}));
    assert!(account.signer().unwrap().login_pq_active());
    assert!(account.is_signed_in());
    let stop = Arc::new(AtomicBool::new(false));
    account.set_stop(Some(Arc::clone(&stop)));
    Session {
        _dir: dir,
        connect,
        account,
        stop,
    }
}

#[test]
fn a_401_after_the_host_stops_does_not_reauthenticate() {
    let mut session = session();
    let before = session.connect.log();
    let mut calls = 0;
    let answer: Result<(), _> = session.account.with_token(|_, _| {
        calls += 1;
        session.stop.store(true, Ordering::SeqCst);
        Err(ConnectError::Unauthenticated)
    });
    assert_eq!(answer.unwrap_err(), ConnectError::SignedOut);
    assert_eq!(calls, 1);
    assert_eq!(
        session.account.sign_in().unwrap_err(),
        ConnectError::SignedOut
    );
    assert_eq!(session.connect.log(), before);
}

#[test]
fn a_live_session_still_reauthenticates_once_after_a_401() {
    let mut session = session();
    let challenges = session.connect.count("POST /v1/account/challenge");
    let tokens = session.connect.count("POST /v1/account/token");
    let mut calls = 0;
    session
        .account
        .with_token(|_, _| {
            calls += 1;
            if calls == 1 {
                Err(ConnectError::Unauthenticated)
            } else {
                Ok(())
            }
        })
        .unwrap();
    assert_eq!(calls, 2);
    assert_eq!(
        session.connect.count("POST /v1/account/challenge"),
        challenges + 1
    );
    assert_eq!(session.connect.count("POST /v1/account/token"), tokens + 1);
    assert!(session.account.is_signed_in());
}

#[test]
fn a_stop_at_the_pq_challenge_sends_no_token_or_account_request() {
    let mut session = session();
    session.account.token = None;
    let challenges = session.connect.count("POST /v1/account/challenge");
    let tokens = session.connect.count("POST /v1/account/token");
    session
        .connect
        .stop_before_next_answer("POST /v1/account/challenge", Arc::clone(&session.stop));
    let answer: Result<(), _> = session
        .account
        .with_token(|_, _| panic!("a stopped session cannot use a bearer"));
    assert_eq!(answer.unwrap_err(), ConnectError::SignedOut);
    assert_eq!(
        session.connect.count("POST /v1/account/challenge"),
        challenges + 1
    );
    assert_eq!(session.connect.count("POST /v1/account/token"), tokens);
    assert!(!session.account.is_signed_in());
}

#[test]
fn a_token_returned_after_the_host_stops_is_not_kept_or_used() {
    let mut session = session();
    session.account.token = None;
    let challenges = session.connect.count("POST /v1/account/challenge");
    let tokens = session.connect.count("POST /v1/account/token");
    session
        .connect
        .stop_before_next_answer("POST /v1/account/token", Arc::clone(&session.stop));
    let answer: Result<(), _> = session
        .account
        .with_token(|_, _| panic!("a stopped session cannot use a bearer"));
    assert_eq!(answer.unwrap_err(), ConnectError::SignedOut);
    assert_eq!(
        session.connect.count("POST /v1/account/challenge"),
        challenges + 1
    );
    assert_eq!(session.connect.count("POST /v1/account/token"), tokens + 1);
    assert!(!session.account.is_signed_in());
}

#[test]
fn a_stop_during_sign_in_backoff_prevents_the_next_round() {
    let mut session = session();
    let stop = Arc::clone(&session.stop);
    session
        .account
        .set_sleeper(Arc::new(move |_| stop.store(true, Ordering::SeqCst)));
    session.connect.restart_before_next_tokens(1);
    let challenges = session.connect.count("POST /v1/account/challenge");
    let tokens = session.connect.count("POST /v1/account/token");
    assert_eq!(
        session.account.sign_in().unwrap_err(),
        ConnectError::SignedOut
    );
    assert_eq!(
        session.connect.count("POST /v1/account/challenge"),
        challenges + 1
    );
    assert_eq!(session.connect.count("POST /v1/account/token"), tokens + 1);
    assert!(!session.account.is_signed_in());
}
