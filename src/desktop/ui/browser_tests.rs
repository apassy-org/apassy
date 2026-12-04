//! Headless tests of the browser socket in the app (ADR 0021). Synthetic values only.

use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use eframe::egui;
use tempfile::TempDir;

use super::owner_tests::{PASS, WRONG, app_frame, finish_check, unlocked_app_with_item};
use crate::broker::approvals::{OwnerAction, OwnerCheck};
use crate::browser::site::Page;
use crate::browser::wire::{Command, Data, EXTENSION_ORIGIN, Response, VaultState};
use crate::contracts::CredentialKind;
use crate::desktop::DesktopApp;
use crate::desktop::browser::{BROWSER_ORIGIN_NOTE, BrowserWire, REMOTE_CONTROL_NOTE};
use crate::desktop::model::{DetailDraft, ItemDraft};
use crate::desktop::owner_check::OwnerRequest;
use crate::desktop::owner_socket::Envelope;
use crate::desktop::owner_store::SecretForm;
use crate::vault::{FILL_DETAIL_PREFIX, ItemEventKind};

const PASSWORD: &str = "browser-fill-canary-0123456789";
const OTHER_PASSWORD: &str = "browser-other-canary-9876543210";

pub(super) fn add_login(
    app: &mut DesktopApp,
    name: &str,
    username: &str,
    websites: &[&str],
) -> u64 {
    let mut secrets = SecretForm::default();
    secrets.password = PASSWORD.to_owned();
    let details = websites
        .iter()
        .enumerate()
        .map(|(index, website)| DetailDraft {
            label: if index == 0 {
                "Website".to_owned()
            } else {
                format!("Website {}", index + 1)
            },
            value: (*website).to_owned(),
            hidden: false,
            stored: None,
        })
        .collect();
    app.host
        .session
        .add(
            &ItemDraft {
                name: name.to_owned(),
                kind: CredentialKind::Login,
                username: username.to_owned(),
                details,
                ..ItemDraft::default()
            },
            &secrets,
        )
        .expect("add login")
        .id
}

/// An API key with a website detail. It is not a login, so it never matches.
fn add_api_key_with_website(app: &mut DesktopApp) -> u64 {
    let mut secrets = SecretForm::default();
    secrets.token = OTHER_PASSWORD.to_owned();
    app.host
        .session
        .add(
            &ItemDraft {
                name: "GitHub token".to_owned(),
                kind: CredentialKind::ApiKey,
                details: vec![DetailDraft {
                    label: "Website".to_owned(),
                    value: "https://github.com".to_owned(),
                    hidden: false,
                    stored: None,
                }],
                ..ItemDraft::default()
            },
            &secrets,
        )
        .expect("add key")
        .id
}

pub(super) fn ask(
    app: &mut DesktopApp,
    ctx: &egui::Context,
    command: Command,
) -> Receiver<Response> {
    let (reply, answer) = mpsc::channel();
    app.handle_browser(
        Envelope {
            request: command,
            reply,
        },
        ctx,
    );
    answer
}

fn now(answer: &Receiver<Response>) -> Response {
    answer.try_recv().expect("an answer without an owner check")
}

fn logins(app: &mut DesktopApp, ctx: &egui::Context, url: &str) -> Response {
    now(&ask(
        app,
        ctx,
        Command::Logins {
            url: url.to_owned(),
        },
    ))
}

fn fill(app: &mut DesktopApp, ctx: &egui::Context, url: &str, item: u64) -> Receiver<Response> {
    ask(
        app,
        ctx,
        Command::Fill {
            url: url.to_owned(),
            item,
        },
    )
}

fn json(response: &Response) -> String {
    serde_json::to_string(response).expect("json")
}

#[test]
fn logins_list_only_the_logins_of_the_page_and_no_value() {
    let dir = TempDir::new().unwrap();
    let (mut app, _key) = unlocked_app_with_item(&dir);
    let ctx = egui::Context::default();
    let github = add_login(&mut app, "GitHub", "rafal", &["https://github.com/login"]);
    let work = add_login(
        &mut app,
        "Work GitHub",
        "rafal-work",
        &["gitlab.com", "https://www.github.com"],
    );
    add_login(&mut app, "GitLab", "rafal", &["gitlab.com"]);
    add_login(&mut app, "No website", "rafal", &[]);
    let archived = add_login(&mut app, "Old GitHub", "old", &["github.com"]);
    app.host.session.archive(archived).unwrap();
    add_api_key_with_website(&mut app);

    let response = logins(&mut app, &ctx, "https://gist.github.com/rafal");
    assert!(response.ok, "{response:?}");
    let text = json(&response);
    assert!(!text.contains(PASSWORD), "{text}");
    assert!(!text.contains(OTHER_PASSWORD), "{text}");
    let Data::Logins {
        origin,
        host,
        logins: rows,
    } = response.data
    else {
        panic!("no logins: {text}");
    };
    assert_eq!(origin, "https://gist.github.com");
    assert_eq!(host, "gist.github.com");
    let found: Vec<(u64, &str, &str)> = rows
        .iter()
        .map(|login| (login.item, login.title.as_str(), login.username.as_str()))
        .collect();
    // "www.github.com" of the work login matches github.com, not gist.github.com.
    assert_eq!(found, vec![(github, "GitHub", "rafal")]);

    let response = logins(&mut app, &ctx, "https://github.com/login");
    let Data::Logins { logins: rows, .. } = response.data else {
        panic!("no logins");
    };
    let found: Vec<u64> = rows.iter().map(|login| login.item).collect();
    assert_eq!(found, vec![github, work]);

    let response = logins(&mut app, &ctx, "https://github.com.evil.example/login");
    assert!(response.ok);
    let Data::Logins { logins: rows, .. } = response.data else {
        panic!("no logins");
    };
    assert!(rows.is_empty(), "a look-alike host gets nothing");
}

#[test]
fn pages_that_are_not_https_get_nothing() {
    let dir = TempDir::new().unwrap();
    let (mut app, _) = unlocked_app_with_item(&dir);
    let ctx = egui::Context::default();
    let github = add_login(&mut app, "GitHub", "rafal", &["github.com"]);
    for url in [
        "http://github.com/login",
        "chrome://settings",
        "file:///Users/x",
    ] {
        assert_eq!(
            logins(&mut app, &ctx, url).code,
            "unsupported_page",
            "{url}"
        );
        assert_eq!(
            now(&fill(&mut app, &ctx, url, github)).code,
            "unsupported_page"
        );
    }
    assert!(app.owner.check.is_none());
}

#[test]
fn status_follows_the_vault_and_a_locked_vault_lists_nothing() {
    let ctx = egui::Context::default();
    let mut empty = DesktopApp::new();
    let status = now(&ask(&mut empty, &ctx, Command::Status));
    assert!(matches!(
        status.data,
        Data::Status {
            vault: VaultState::None,
            ..
        }
    ));
    assert_eq!(
        logins(&mut empty, &ctx, "https://github.com/").code,
        "none_open"
    );

    let dir = TempDir::new().unwrap();
    let (mut app, _) = unlocked_app_with_item(&dir);
    let github = add_login(&mut app, "GitHub", "rafal", &["github.com"]);
    let status = now(&ask(&mut app, &ctx, Command::Status));
    let Data::Status { vault, version } = status.data else {
        panic!("no status");
    };
    assert_eq!(vault, VaultState::Unlocked);
    assert_eq!(version, env!("CARGO_PKG_VERSION"));

    app.lock_vault(None);
    let status = now(&ask(&mut app, &ctx, Command::Status));
    assert!(matches!(
        status.data,
        Data::Status {
            vault: VaultState::Locked,
            ..
        }
    ));
    assert_eq!(
        logins(&mut app, &ctx, "https://github.com/").code,
        "vault_locked"
    );
    assert_eq!(
        now(&fill(&mut app, &ctx, "https://github.com/", github)).code,
        "vault_locked"
    );
    assert!(app.owner.check.is_none());
}

#[test]
fn each_fill_waits_for_its_own_owner_check() {
    let dir = TempDir::new().unwrap();
    let (mut app, _) = unlocked_app_with_item(&dir);
    let ctx = egui::Context::default();
    let github = add_login(&mut app, "GitHub", "rafal", &["https://github.com/login"]);

    let answer = fill(&mut app, &ctx, "https://github.com/login?next=/", github);
    assert!(
        answer.try_recv().is_err(),
        "a fill waits for the owner check"
    );
    let dialog = app.owner.check.as_ref().expect("the owner check is open");
    assert!(
        dialog.browser.is_some(),
        "the dialog knows that the browser asked"
    );
    assert_eq!(
        dialog.request.action(),
        OwnerAction::FillLogin {
            item_id: github,
            login: "GitHub".to_owned(),
            origin: "https://github.com".to_owned()
        }
    );
    let text = app_frame(&ctx, &mut app);
    assert!(
        text.contains("Fill the login \"GitHub\" (rafal) on https://github.com"),
        "{text}"
    );
    assert!(text.contains(BROWSER_ORIGIN_NOTE), "{text}");
    assert!(
        !text.contains(REMOTE_CONTROL_NOTE),
        "a normal browser shows no remote-control note: {text}"
    );
    assert!(!text.contains(PASSWORD));

    // A wrong passphrase keeps the dialog and the request open.
    if let Some(dialog) = app.owner.check.as_mut() {
        dialog.passphrase.push_str(WRONG);
    }
    app.start_passphrase_check(&ctx);
    finish_check(&mut app, &ctx);
    assert!(app.owner.check.is_some());
    assert!(answer.try_recv().is_err(), "nothing for a wrong passphrase");

    app.confirm_owner_now(OwnerCheck::passphrase(PASS))
        .expect("owner check");
    let response = answer.try_recv().expect("the fill answer");
    assert!(response.ok, "{response:?}");
    let Data::Fill {
        item,
        origin,
        username,
        password,
    } = response.data
    else {
        panic!("no fill: {:?}", response.data);
    };
    assert_eq!(item, github);
    assert_eq!(origin, "https://github.com");
    assert_eq!(username, "rafal");
    assert_eq!(password.expose(), PASSWORD);
    assert!(!response.message.contains(PASSWORD));
    assert!(app.browser_filled_is_empty(), "the app keeps no copy");

    let events = app.host.session.item_events(github, 10).unwrap();
    assert!(
        events
            .iter()
            .any(|event| event.kind == ItemEventKind::Revealed
                && event.detail == format!("{FILL_DETAIL_PREFIX}https://github.com")),
        "{events:?}"
    );

    // The next fill asks again.
    let again = fill(&mut app, &ctx, "https://github.com/", github);
    assert!(again.try_recv().is_err(), "a second fill waits too");
    assert!(app.owner.check.is_some());
}

#[test]
fn a_login_of_another_site_is_refused_before_the_check() {
    let dir = TempDir::new().unwrap();
    let (mut app, key) = unlocked_app_with_item(&dir);
    let ctx = egui::Context::default();
    let gitlab = add_login(&mut app, "GitLab", "rafal", &["gitlab.com"]);
    let token = add_api_key_with_website(&mut app);
    for item in [gitlab, token, key, 9999] {
        let response = now(&fill(&mut app, &ctx, "https://github.com/", item));
        assert_eq!(response.code, "no_match", "{item}");
        assert!(!json(&response).contains(PASSWORD));
        assert!(!json(&response).contains(OTHER_PASSWORD));
    }
    assert!(app.owner.check.is_none(), "no owner check for a wrong site");
}

#[test]
fn a_closed_dialog_or_a_lock_fills_nothing() {
    let dir = TempDir::new().unwrap();
    let (mut app, _) = unlocked_app_with_item(&dir);
    let ctx = egui::Context::default();
    let github = add_login(&mut app, "GitHub", "rafal", &["github.com"]);

    let answer = fill(&mut app, &ctx, "https://github.com/", github);
    app.close_owner_check(Some(&ctx));
    let response = answer.try_recv().expect("an answer after cancel");
    assert_eq!(response.code, "cancelled");
    assert!(!json(&response).contains(PASSWORD));

    let answer = fill(&mut app, &ctx, "https://github.com/", github);
    app.lock_vault(Some(&ctx));
    let response = answer.try_recv().expect("an answer after the lock");
    assert_eq!(response.code, "cancelled");
}

#[test]
fn a_fill_while_another_check_is_open_is_busy() {
    let dir = TempDir::new().unwrap();
    let (mut app, key) = unlocked_app_with_item(&dir);
    let ctx = egui::Context::default();
    let github = add_login(&mut app, "GitHub", "rafal", &["github.com"]);
    app.ask_owner(OwnerRequest::Reveal { item_id: key }, Some(&ctx));
    let response = now(&fill(&mut app, &ctx, "https://github.com/", github));
    assert_eq!(response.code, "busy");
    assert_eq!(
        app.owner.check.as_ref().map(|d| d.request.clone()),
        Some(OwnerRequest::Reveal { item_id: key }),
        "the open dialog stays"
    );
}

/// A check that the question window started by itself gives way to a fill, a save or
/// a create of the browser: that check ends, and the request gets its own check. A check
/// that the owner started from the window keeps the dialog: the request is busy.
#[test]
fn a_browser_request_ends_an_automatic_question_check_but_not_a_clicked_one() {
    use crate::broker::approvals::{PendingRun, QuestionInfo};
    use crate::desktop::owner_check::{QuestionTarget, WindowQuestion};
    let dir = TempDir::new().unwrap();
    let (mut app, _) = unlocked_app_with_item(&dir);
    let ctx = egui::Context::default();
    let github = add_login(&mut app, "GitHub", "rafal", &["github.com"]);
    let run = PendingRun {
        id: 5,
        agent: "Codex".to_owned(),
        command: vec!["true".to_owned()],
        cwd: "/synthetic".to_owned(),
        env_names: Vec::new(),
        purpose: String::new(),
        risk: String::new(),
        user_request: String::new(),
        request_source: String::new(),
        agent_request: String::new(),
        remember: None,
        question: QuestionInfo::default(),
    };
    let window_check = |app: &mut DesktopApp, automatic: bool| {
        app.prepare_owner(OwnerRequest::ApproveRun(run.clone()), Some(&ctx), false);
        app.owner.check.as_mut().unwrap().question = Some(WindowQuestion {
            target: QuestionTarget::Run(run.id),
            run: run.clone(),
            automatic,
        });
    };
    let command = |index: usize| match index {
        0 => Command::Fill {
            url: "https://github.com/".to_owned(),
            item: github,
        },
        1 => Command::Save {
            url: "https://example.com/login".to_owned(),
            title: "Example".to_owned(),
            username: "rafal@example.com".to_owned(),
            password: crate::owner::wire::SecretText::new(OTHER_PASSWORD.to_owned()),
        },
        _ => Command::Create {
            url: "https://example.com/join".to_owned(),
            title: "Example".to_owned(),
            username: "rafal@example.com".to_owned(),
            length: 24,
            symbols: false,
        },
    };
    for index in 0..3 {
        window_check(&mut app, true);
        let answer = ask(&mut app, &ctx, command(index));
        assert!(
            answer.try_recv().is_err(),
            "{index}: the request waits for its own check"
        );
        let dialog = app.owner.check.as_ref().expect("the request's check");
        assert!(dialog.question.is_none(), "{index}");
        assert!(dialog.browser.is_some(), "{index}");
        app.close_owner_check(Some(&ctx));
        assert_eq!(answer.try_recv().expect("cancelled").code, "cancelled");

        window_check(&mut app, false);
        let response = now(&ask(&mut app, &ctx, command(index)));
        assert_eq!(response.code, "busy", "{index}");
        assert!(
            app.owner
                .check
                .as_ref()
                .is_some_and(|dialog| dialog.question.is_some()),
            "the clicked check stays"
        );
        app.close_owner_check(Some(&ctx));
    }
}

#[test]
fn a_login_archived_during_the_check_is_refused() {
    let dir = TempDir::new().unwrap();
    let (mut app, _) = unlocked_app_with_item(&dir);
    let ctx = egui::Context::default();
    let github = add_login(&mut app, "GitHub", "rafal", &["github.com"]);
    let answer = fill(&mut app, &ctx, "https://github.com/", github);
    app.host.session.archive(github).unwrap();
    app.confirm_owner_now(OwnerCheck::passphrase(PASS))
        .expect("owner check");
    let response = answer.try_recv().expect("an answer");
    assert_eq!(response.code, "refused");
    assert!(!json(&response).contains(PASSWORD));
}

#[test]
fn a_proof_for_one_site_does_not_fill_another() {
    let dir = TempDir::new().unwrap();
    let (mut app, _) = unlocked_app_with_item(&dir);
    let github = add_login(&mut app, "GitHub", "rafal", &["github.com"]);
    let proof = app
        .owner_gate()
        .authorize(
            OwnerAction::FillLogin {
                item_id: github,
                login: "GitHub".to_owned(),
                origin: "https://github.com".to_owned(),
            },
            OwnerCheck::passphrase(PASS),
        )
        .expect("proof");
    let other = Page::parse("https://gist.github.com/").unwrap();
    let err = app
        .host
        .session
        .fill_login(github, &other, proof)
        .expect_err("the proof names another site");
    assert_eq!(err.code, "owner_check_required");
}

/// The whole path without the browser: the host relay, the socket, and the app. This
/// test program is not the signed host of a known browser, so `status` passes and
/// `logins` is refused by the peer check before the UI thread sees it.
#[test]
fn the_host_reaches_the_app_through_the_socket() {
    use std::ffi::OsString;
    use std::io::Cursor;

    use crate::browser::relay::{read_frame, run_fixture, write_frame};

    let dir = TempDir::new().unwrap();
    let (mut app, _) = unlocked_app_with_item(&dir);
    let ctx = egui::Context::default();
    let github = add_login(&mut app, "GitHub", "rafal", &["github.com"]);
    let socket = dir.path().join("s").join("browser.sock");
    app.start_browser(&socket, &ctx);
    assert_eq!(app.host.browser.socket_path(), Some(socket.as_path()));

    let mut input = Vec::new();
    write_frame(&mut input, br#"{"v":1,"cmd":"status"}"#).unwrap();
    write_frame(
        &mut input,
        br#"{"v":1,"cmd":"logins","url":"https://github.com/login"}"#,
    )
    .unwrap();
    let host_socket = socket.clone();
    let host = std::thread::spawn(move || {
        let mut out = Vec::new();
        let status = run_fixture(
            [
                OsString::from("apassy-browser-host"),
                OsString::from(EXTENSION_ORIGIN),
            ],
            Cursor::new(input),
            &mut out,
            &host_socket,
        );
        (status, out)
    });
    let deadline = Instant::now() + Duration::from_secs(20);
    while !host.is_finished() {
        assert!(Instant::now() < deadline, "the host did not finish");
        app.poll_browser(&ctx);
        std::thread::sleep(Duration::from_millis(5));
    }
    let (status, out) = host.join().unwrap();
    assert_eq!(status, 0);
    let mut out = out.as_slice();
    let first: serde_json::Value =
        serde_json::from_slice(&read_frame(&mut out).unwrap().unwrap()).unwrap();
    assert_eq!(first["data"]["vault"], "unlocked", "{first}");
    let second: serde_json::Value =
        serde_json::from_slice(&read_frame(&mut out).unwrap().unwrap()).unwrap();
    assert_eq!(second["code"], "unsupported", "{second}");
    assert!(second["data"].get("logins").is_none(), "{second}");
    assert!(
        !second.to_string().contains(&github.to_string()),
        "{second}"
    );
    app.host.browser.stop();
    assert!(!socket.exists(), "the socket file goes when the app stops");
}

/// One request line from a direct client of `browser.sock`, and the answer line.
fn raw_request(socket: &std::path::Path, line: &str) -> serde_json::Value {
    use std::io::{BufRead, BufReader, Write};
    let mut stream = std::os::unix::net::UnixStream::connect(socket).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    stream.write_all(line.as_bytes()).unwrap();
    stream.write_all(b"\n").unwrap();
    let mut answer = Vec::new();
    BufReader::new(stream)
        .read_until(b'\n', &mut answer)
        .unwrap();
    serde_json::from_slice(&answer).unwrap()
}

/// A program of the same user that connects to `browser.sock` itself is not the signed
/// host of a known browser: it cannot list logins, fill, save, create, or update, also
/// with a forged gesture marker, and the UI thread never sees the request.
#[test]
fn a_direct_socket_client_gets_no_login_list_fill_or_write() {
    let dir = TempDir::new().unwrap();
    let (mut app, _) = unlocked_app_with_item(&dir);
    let ctx = egui::Context::default();
    let github = add_login(&mut app, "GitHub", "rafal", &["github.com"]);
    let socket = dir.path().join("raw").join("browser.sock");
    app.start_browser(&socket, &ctx);
    let url = "https://github.com/login";
    let packets = [
        format!(r#"{{"v":1,"cmd":"logins","url":"{url}"}}"#),
        format!(r#"{{"v":1,"cmd":"suggestions","url":"{url}","username":"ra"}}"#),
        format!(r#"{{"v":1,"cmd":"fill","url":"{url}","item":{github}}}"#),
        format!(
            r#"{{"v":1,"cmd":"fill","url":"{url}","item":{github},"trusted_gesture":true,"owner_window_host":1}}"#
        ),
        format!(
            r#"{{"v":1,"cmd":"save","url":"{url}","title":"Raw","username":"raw","password":"{OTHER_PASSWORD}"}}"#
        ),
        format!(r#"{{"v":1,"cmd":"create","url":"{url}","title":"Raw","username":"raw"}}"#),
        format!(
            r#"{{"v":1,"cmd":"update","url":"{url}","item":{github},"username":"rafal","password":"{OTHER_PASSWORD}"}}"#
        ),
        r#"{"v":1,"cmd":"bypass_status"}"#.to_owned(),
    ];
    for packet in &packets {
        let answer = raw_request(&socket, packet);
        assert_eq!(answer["ok"], false, "{packet}: {answer}");
        assert_eq!(answer["code"], "unsupported", "{packet}: {answer}");
        let text = answer.to_string();
        assert!(
            !text.contains(PASSWORD) && !text.contains("GitHub"),
            "{text}"
        );
    }
    // Nothing reached the UI thread: no dialog, no request seen, no login added.
    app.poll_browser(&ctx);
    assert!(app.owner.check.is_none());
    assert!(app.host.browser.last_seen.is_none());
    assert!(app.browser_pending_is_empty());
    let Data::Logins { logins: rows, .. } = logins(&mut app, &ctx, url).data else {
        panic!("no logins");
    };
    assert_eq!(rows.len(), 1, "the save and the create added nothing");
    // `status` stays open to any client of this user: it has no vault data.
    let status = std::thread::spawn({
        let socket = socket.clone();
        move || raw_request(&socket, r#"{"v":1,"cmd":"status"}"#)
    });
    let deadline = Instant::now() + Duration::from_secs(20);
    while !status.is_finished() {
        assert!(Instant::now() < deadline, "no status answer");
        app.poll_browser(&ctx);
        std::thread::sleep(Duration::from_millis(5));
    }
    let status = status.join().unwrap();
    assert_eq!(status["ok"], true, "{status}");
    app.host.browser.stop();
}

/// A user without a home in the user database gets the path where no socket can be.
/// Settings then names that cause, not a path and an error number.
#[test]
fn a_user_without_a_home_sees_why_the_browser_socket_did_not_start() {
    use crate::browser::wire::{NO_HOME_MESSAGE, NO_SOCKET};
    let mut app = DesktopApp::new();
    app.start_browser(std::path::Path::new(NO_SOCKET), &egui::Context::default());
    assert_eq!(app.host.browser.problem.as_deref(), Some(NO_HOME_MESSAGE));
    assert!(app.host.browser.socket_path().is_none());
}

/// One request line in the inbox of the window, as the socket thread passes it on, with
/// or without the mark of its peer check.
fn inbox_request(
    inbox: &mpsc::Sender<crate::desktop::owner_socket::WireEnvelope<BrowserWire>>,
    line: &str,
    peer_checked: bool,
) -> Receiver<Response> {
    use crate::desktop::owner_socket::LineWire;
    let Ok(request) = BrowserWire::parse(line.as_bytes()) else {
        panic!("not a request: {line}");
    };
    request
        .peer_checked
        .store(peer_checked, std::sync::atomic::Ordering::SeqCst);
    let (reply, answer) = mpsc::channel();
    inbox.send(Envelope { request, reply }).unwrap();
    answer
}

/// The window checks the mark of the peer check again (defense in depth): a request of
/// `needs_peer` without it is refused before any vault access, and opens no dialog. The
/// same request with the mark goes on. `status` and `show` need no mark.
#[test]
fn the_window_refuses_a_request_without_a_checked_peer() {
    let dir = TempDir::new().unwrap();
    let (mut app, _) = unlocked_app_with_item(&dir);
    let ctx = egui::Context::default();
    let github = add_login(&mut app, "GitHub", "rafal", &["github.com"]);
    let inbox = app.browser_test_inbox();
    let url = "https://github.com/login";
    let logins_line = format!(r#"{{"v":1,"cmd":"logins","url":"{url}"}}"#);
    let fill_line = format!(r#"{{"v":1,"cmd":"fill","url":"{url}","item":{github}}}"#);
    let unchecked = [
        logins_line.clone(),
        format!(r#"{{"v":1,"cmd":"suggestions","url":"{url}","username":"ra"}}"#),
        fill_line.clone(),
        format!(
            r#"{{"v":1,"cmd":"save","url":"{url}","title":"Raw","username":"raw","password":"{OTHER_PASSWORD}"}}"#
        ),
        format!(r#"{{"v":1,"cmd":"create","url":"{url}","title":"Raw","username":"raw"}}"#),
        format!(
            r#"{{"v":1,"cmd":"update","url":"{url}","item":{github},"username":"rafal","password":"{OTHER_PASSWORD}"}}"#
        ),
        r#"{"v":1,"cmd":"bypass_status"}"#.to_owned(),
    ];
    for line in &unchecked {
        let answer = inbox_request(&inbox, line, false);
        app.poll_browser(&ctx);
        let answer = now(&answer);
        assert!(!answer.ok, "{line}");
        assert_eq!(answer.code, "unsupported", "{line}");
        let text = json(&answer);
        assert!(
            !text.contains(PASSWORD) && !text.contains("GitHub"),
            "{text}"
        );
    }
    assert!(app.owner.check.is_none(), "no dialog opened");
    assert!(
        app.host.browser.last_seen.is_none(),
        "no request was handled"
    );
    assert!(app.browser_pending_is_empty());

    // `status` and `show` carry no vault data and need no mark.
    for line in [r#"{"v":1,"cmd":"status"}"#, r#"{"v":1,"cmd":"show"}"#] {
        let answer = inbox_request(&inbox, line, false);
        app.poll_browser(&ctx);
        assert!(now(&answer).ok, "{line}");
    }

    // With the mark the same requests go on: the list, then a fill that waits for its
    // owner check.
    let answer = inbox_request(&inbox, &logins_line, true);
    app.poll_browser(&ctx);
    let Data::Logins { logins: rows, .. } = now(&answer).data else {
        panic!("no logins");
    };
    assert_eq!(rows.len(), 1, "the save and the create added nothing");
    assert_eq!(rows[0].item, github);
    let answer = inbox_request(&inbox, &fill_line, true);
    app.poll_browser(&ctx);
    assert!(answer.try_recv().is_err(), "the fill waits for the owner");
    assert!(app.owner.check.is_some(), "the fill opened its owner check");
}

/// Another program can drive a verified unsafe browser instance (remote debugging), and
/// with it the extension's gesture. Its password commands never reuse the owner window:
/// each waits for a fresh owner check of the exact request. The same gesture from a
/// normal browser inside the window fills at once.
#[test]
fn an_unsafe_browser_password_command_needs_a_fresh_exact_check() {
    use crate::broker::approvals::OwnerFrequency;
    use crate::desktop::owner_socket::PeerGone;
    let dir = TempDir::new().unwrap();
    let (mut app, _) = unlocked_app_with_item(&dir);
    let ctx = egui::Context::default();
    let github = add_login(&mut app, "GitHub", "rafal", &["github.com"]);
    let window = app.host.session.owner_window.clone();
    window.configure(OwnerFrequency::FiveMinutes);
    window.observe(true);
    app.host.session.lock().unwrap();
    app.host.session.unlock(PASS).unwrap();
    window.observe(true);
    let unsafe_identity = crate::browser::trust::InstanceIdentity {
        bundle_id: "net.imput.helium".into(),
        team_id: "S4Q33XPHB4".into(),
        user_data_root: "/tmp/synthetic-unsafe".into(),
        debugging: "9223".into(),
        unsafe_switches: vec!["remote-debugging-port".into()],
    };
    let url = "https://github.com/login";
    let gesture = |app: &mut DesktopApp, command: Command, identity| {
        let (reply, answer) = mpsc::channel();
        app.handle_browser_verified(
            Envelope {
                request: command,
                reply,
            },
            Some(PeerGone::default()),
            true,
            identity,
            &ctx,
        );
        answer
    };
    let commands = || {
        [
            Command::Fill {
                url: url.to_owned(),
                item: github,
            },
            Command::Save {
                url: url.to_owned(),
                title: "Unsafe".to_owned(),
                username: "unsafe".to_owned(),
                password: crate::owner::wire::SecretText::new(OTHER_PASSWORD.to_owned()),
            },
            Command::Create {
                url: url.to_owned(),
                title: "Unsafe".to_owned(),
                username: "unsafe-new".to_owned(),
                length: 20,
                symbols: true,
            },
            Command::Update {
                url: url.to_owned(),
                item: github,
                username: "rafal".to_owned(),
                password: crate::owner::wire::SecretText::new(OTHER_PASSWORD.to_owned()),
            },
        ]
    };
    for command in commands() {
        let label = format!("{command:?}");
        let answer = gesture(&mut app, command, Some(unsafe_identity.clone()));
        let ticket = app
            .owner
            .check
            .as_ref()
            .and_then(|dialog| dialog.browser.as_ref());
        assert!(
            ticket.is_some(),
            "{label}: the exact request asks the owner"
        );
        assert!(
            !ticket.unwrap().allows_window(),
            "{label}: the gesture of an unsafe browser is ignored"
        );
        let text = app_frame(&ctx, &mut app);
        assert!(
            text.contains(REMOTE_CONTROL_NOTE),
            "{label}: the dialog says why it asks: {text}"
        );
        assert!(
            answer.try_recv().is_err(),
            "{label}: nothing without a check"
        );
        assert!(app.browser_filled_is_empty());
        app.close_owner_check(Some(&ctx));
        assert_eq!(answer.try_recv().unwrap().code, "cancelled", "{label}");
    }
    // The same gesture from a verified normal browser fills inside the window.
    let answer = gesture(
        &mut app,
        Command::Fill {
            url: url.to_owned(),
            item: github,
        },
        None,
    );
    assert!(
        app.owner.check.is_none(),
        "the window covers a normal gesture"
    );
    let filled = answer.try_recv().expect("an answer inside the window");
    assert!(filled.ok, "{filled:?}");
}

/// The extension shows the same sentence as the owner check.
#[test]
fn the_extension_shows_the_remote_control_note_of_the_app() {
    for (file, text) in [
        (
            "background.js",
            include_str!("../../../extension/background.js"),
        ),
        ("popup.js", include_str!("../../../extension/popup.js")),
    ] {
        assert!(text.contains(REMOTE_CONTROL_NOTE), "{file}");
    }
}

/// `bypass_status` tells the extension whether its browser instance asks each time: true
/// only for a verified unsafe instance, and absent from the JSON for a normal browser.
#[test]
fn bypass_status_says_when_a_remote_controlled_browser_asks_each_time() {
    use crate::desktop::owner_socket::LineWire;
    let dir = TempDir::new().unwrap();
    let (mut app, _) = unlocked_app_with_item(&dir);
    let ctx = egui::Context::default();
    let inbox = app.browser_test_inbox();
    let unsafe_identity = crate::browser::trust::InstanceIdentity {
        bundle_id: "net.imput.helium".into(),
        team_id: "S4Q33XPHB4".into(),
        user_data_root: "/tmp/synthetic-unsafe".into(),
        debugging: "9223".into(),
        unsafe_switches: vec!["remote-debugging-port".into()],
    };
    for (identity, expected) in [(Some(unsafe_identity), true), (None, false)] {
        let Ok(request) = BrowserWire::parse(br#"{"v":1,"cmd":"bypass_status"}"#) else {
            panic!("not a request");
        };
        *request.identity.lock().unwrap() = identity;
        request
            .peer_checked
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let (reply, answer) = mpsc::channel();
        inbox.send(Envelope { request, reply }).unwrap();
        app.poll_browser(&ctx);
        let answer = now(&answer);
        assert!(answer.ok, "{answer:?}");
        let text = json(&answer);
        assert_eq!(
            text.contains(r#""asks_each_time":true"#),
            expected,
            "{text}"
        );
        assert_eq!(text.contains("asks_each_time"), expected, "{text}");
        let Data::Bypass { asks_each_time, .. } = answer.data else {
            panic!("no bypass answer");
        };
        assert_eq!(asks_each_time, expected);
    }
}

#[test]
fn a_check_after_the_browser_stopped_waiting_fills_nothing() {
    let dir = TempDir::new().unwrap();
    let (mut app, _) = unlocked_app_with_item(&dir);
    let ctx = egui::Context::default();
    let github = add_login(&mut app, "GitHub", "rafal", &["github.com"]);

    // The dialog closes at the deadline of the socket.
    let answer = fill(&mut app, &ctx, "https://github.com/", github);
    app.age_browser_check();
    app.poll_owner_flows(&ctx);
    assert!(
        app.owner.check.is_none(),
        "the dialog closed at the deadline"
    );
    assert_eq!(answer.try_recv().expect("an answer").code, "cancelled");

    // A browser that is gone gets nothing, and the history records no fill.
    let answer = fill(&mut app, &ctx, "https://github.com/", github);
    drop(answer);
    app.confirm_owner_now(OwnerCheck::passphrase(PASS))
        .expect("owner check");
    assert!(app.browser_filled_is_empty());
    assert!(
        app.status_text.contains("The browser stopped waiting"),
        "{}",
        app.status_text
    );
    let events = app.host.session.item_events(github, 10).unwrap();
    assert!(
        !events
            .iter()
            .any(|event| event.detail.starts_with(FILL_DETAIL_PREFIX)),
        "{events:?}"
    );
}

#[test]
fn the_touch_id_prompt_names_the_login_and_the_site() {
    let action = OwnerAction::FillLogin {
        item_id: 7,
        login: "GitHub \"work\"\n".to_owned(),
        origin: "https://github.com".to_owned(),
    };
    assert_eq!(action.reason(), "fill \"GitHub work\" on github.com");
}

#[test]
fn a_proof_for_a_renamed_login_is_refused() {
    let dir = TempDir::new().unwrap();
    let (mut app, _) = unlocked_app_with_item(&dir);
    let github = add_login(&mut app, "GitHub", "rafal", &["github.com"]);
    let proof = app
        .owner_gate()
        .authorize(
            OwnerAction::FillLogin {
                item_id: github,
                login: "Another title".to_owned(),
                origin: "https://github.com".to_owned(),
            },
            OwnerCheck::passphrase(PASS),
        )
        .expect("proof");
    let page = Page::parse("https://github.com/").unwrap();
    let err = app
        .host
        .session
        .fill_login(github, &page, proof)
        .expect_err("the proof names another title");
    assert_eq!(err.code, "owner_check_required");
}

fn save(
    app: &mut DesktopApp,
    ctx: &egui::Context,
    url: &str,
    title: &str,
    username: &str,
    password: &str,
) -> Receiver<Response> {
    ask(
        app,
        ctx,
        Command::Save {
            url: url.to_owned(),
            title: title.to_owned(),
            username: username.to_owned(),
            password: crate::owner::wire::SecretText::new(password.to_owned()),
        },
    )
}

/// Fill login `item` on `url` with the passphrase check. Returns the password.
fn fill_now(app: &mut DesktopApp, ctx: &egui::Context, url: &str, item: u64) -> String {
    let answer = fill(app, ctx, url, item);
    app.confirm_owner_now(OwnerCheck::passphrase(PASS))
        .expect("owner check");
    let response = answer.try_recv().expect("the fill answer");
    let Data::Fill { password, .. } = response.data else {
        panic!("no fill: {}", response.message);
    };
    password.expose().to_owned()
}

#[test]
fn save_adds_the_typed_login_after_the_owner_check() {
    let dir = TempDir::new().unwrap();
    let (mut app, _) = unlocked_app_with_item(&dir);
    let ctx = egui::Context::default();
    let typed = "typed-on-the-page-canary-42";

    let answer = save(
        &mut app,
        &ctx,
        "https://example.com/signin",
        "Example",
        "rafal",
        typed,
    );
    assert!(
        answer.try_recv().is_err(),
        "a save waits for the owner check"
    );
    let text = app_frame(&ctx, &mut app);
    assert!(
        text.contains(
            "For https://example.com: save the login \"Example\" (rafal). The password comes from the page."
        ),
        "{text}"
    );
    assert!(text.contains(BROWSER_ORIGIN_NOTE), "{text}");
    assert!(!text.contains(typed));
    assert_eq!(
        app.owner.check.as_ref().unwrap().request.action().reason(),
        "save the login \"Example\" for example.com"
    );

    app.confirm_owner_now(OwnerCheck::passphrase(PASS))
        .expect("owner check");
    let response = answer.try_recv().expect("the save answer");
    assert!(response.ok, "{}", response.message);
    let Data::Saved { item } = response.data else {
        panic!("no saved data");
    };
    assert!(!json(&response).contains(typed));

    // The new login has the website of the page and the typed password.
    let details = app.host.session.details(item).unwrap();
    assert_eq!(details.kind, CredentialKind::Login);
    assert_eq!(details.username, "rafal");
    assert_eq!(details.website, "https://example.com");
    assert_eq!(
        fill_now(&mut app, &ctx, "https://example.com/", item),
        typed
    );

    // The same username again, without regard to case, is refused before a dialog.
    let again = now(&save(
        &mut app,
        &ctx,
        "https://example.com/",
        "Example 2",
        "RAFAL",
        "other",
    ));
    assert_eq!(again.code, "exists");
    assert!(again.message.contains("\"Example\""), "{}", again.message);
    assert!(app.owner.check.is_none());
}

#[test]
fn a_cancelled_save_adds_nothing() {
    let dir = TempDir::new().unwrap();
    let (mut app, _) = unlocked_app_with_item(&dir);
    let ctx = egui::Context::default();
    let before = app.host.session.search("").unwrap().len();
    let answer = save(
        &mut app,
        &ctx,
        "https://example.com/",
        "Example",
        "rafal",
        "pw",
    );
    app.close_owner_check(Some(&ctx));
    assert_eq!(answer.try_recv().expect("an answer").code, "cancelled");
    assert_eq!(app.host.session.search("").unwrap().len(), before);
    assert!(app.browser_pending_is_empty());
}

#[test]
fn create_makes_a_password_and_fills_it() {
    let dir = TempDir::new().unwrap();
    let (mut app, _) = unlocked_app_with_item(&dir);
    let ctx = egui::Context::default();
    let answer = ask(
        &mut app,
        &ctx,
        Command::Create {
            url: "https://example.com/join".to_owned(),
            title: "Example".to_owned(),
            username: "rafal@example.com".to_owned(),
            length: 24,
            symbols: false,
        },
    );
    assert!(
        answer.try_recv().is_err(),
        "a create waits for the owner check"
    );
    let text = app_frame(&ctx, &mut app);
    assert!(
        text.contains("For https://example.com: create the login \"Example\" (rafal@example.com) with a new 24-character password of letters and digits"),
        "{text}"
    );
    app.confirm_owner_now(OwnerCheck::passphrase(PASS))
        .expect("owner check");
    let response = answer.try_recv().expect("the create answer");
    assert!(response.ok, "{}", response.message);
    let Data::Fill {
        item,
        origin,
        username,
        password,
    } = response.data
    else {
        panic!("no fill data");
    };
    assert_eq!(origin, "https://example.com");
    assert_eq!(username, "rafal@example.com");
    assert_eq!(password.expose().len(), 24);
    assert!(password.expose().bytes().all(|b| b.is_ascii_alphanumeric()));
    let created = password.expose().to_owned();
    assert!(
        app.status_text
            .contains("The new login \"Example\" is in Apassy"),
        "{}",
        app.status_text
    );

    // The vault has the same password, and the history has the fill.
    assert_eq!(
        fill_now(&mut app, &ctx, "https://example.com/", item),
        created
    );
    let events = app.host.session.item_events(item, 10).unwrap();
    assert!(events.iter().any(|e| e.kind == ItemEventKind::Created));
    assert!(
        events
            .iter()
            .any(|e| e.detail == format!("{FILL_DETAIL_PREFIX}https://example.com"))
    );

    // A second create with the same username is refused before a dialog.
    let again = now(&ask(
        &mut app,
        &ctx,
        Command::Create {
            url: "https://example.com/join".to_owned(),
            title: "Example".to_owned(),
            username: "rafal@example.com".to_owned(),
            length: 20,
            symbols: true,
        },
    ));
    assert_eq!(again.code, "exists");
}

#[test]
fn the_website_field_of_a_login_matches_and_a_bad_one_is_refused() {
    let dir = TempDir::new().unwrap();
    let (mut app, _) = unlocked_app_with_item(&dir);
    let ctx = egui::Context::default();
    let mut secrets = SecretForm::default();
    secrets.password = PASSWORD.to_owned();
    let draft = |website: &str| ItemDraft {
        name: "GitHub".to_owned(),
        kind: CredentialKind::Login,
        username: "rafal".to_owned(),
        website: website.to_owned(),
        ..ItemDraft::default()
    };
    let item = app
        .host
        .session
        .add(&draft("https://github.com/login"), &secrets)
        .unwrap()
        .id;
    assert_eq!(
        app.host.session.details(item).unwrap().website,
        "https://github.com/login"
    );
    let response = logins(&mut app, &ctx, "https://github.com/");
    let Data::Logins { logins: rows, .. } = response.data else {
        panic!("no logins");
    };
    assert_eq!(rows.iter().map(|r| r.item).collect::<Vec<_>>(), vec![item]);

    let err = app
        .host
        .session
        .add(&draft("not a web address"), &secrets)
        .expect_err("a bad website");
    assert_eq!(err.code, "invalid_input");
}

#[test]
fn settings_show_the_browser_extension_and_the_last_request() {
    let dir = TempDir::new().unwrap();
    let (mut app, _) = unlocked_app_with_item(&dir);
    let ctx = egui::Context::default();
    super::open_settings(&mut app, super::SettingsSection::Tools);
    let text = app_frame(&ctx, &mut app);
    assert!(text.contains("Browser extension"), "{text}");
    // A test program is not in an app bundle, so it connects no browser.
    assert!(
        text.contains(super::browser_settings::SOURCE_BUILD_NOTE),
        "{text}"
    );
    // The Settings list has a "Connect" row of its own: look at the extension group only.
    let extension = &text[text.find("Browser extension").expect("the extension group")..];
    assert!(!extension.contains("Connect\n"), "{text}");
    assert!(app.host.browser.last_seen.is_none());
    let _ = now(&ask(&mut app, &ctx, Command::Status));
    assert!(
        app.host.browser.last_seen.is_some(),
        "a request counts as seen"
    );
}

/// One frame of the window: the painted texts (joined, and each with its centre) and
/// the AccessKit names of the controls.
#[cfg(not(target_os = "linux"))]
type Frame = (String, Vec<(String, egui::Pos2)>, Vec<String>);

#[cfg(not(target_os = "linux"))]
fn tools_frame(ctx: &egui::Context, app: &mut DesktopApp, events: Vec<egui::Event>) -> Frame {
    fn placed(shape: &egui::Shape, out: &mut Vec<(String, egui::Pos2)>) {
        match shape {
            egui::Shape::Text(text) => out.push((
                text.galley.text().to_owned(),
                text.pos + text.galley.size() / 2.0,
            )),
            egui::Shape::Vec(nested) => nested.iter().for_each(|inner| placed(inner, out)),
            _ => {}
        }
    }
    let output = ctx.run_ui(super::owner_tests::input(0.0, events), |ui| {
        super::draw(app, ui)
    });
    let mut text = String::new();
    let mut texts = Vec::new();
    for clipped in &output.shapes {
        super::owner_tests::collect(&clipped.shape, &mut text);
        placed(&clipped.shape, &mut texts);
    }
    let names = output
        .platform_output
        .accesskit_update
        .iter()
        .flat_map(|update| update.nodes.iter())
        .filter_map(|(_, node)| node.label().map(str::to_owned))
        .collect();
    output.drop_without_applying_deltas();
    (text, texts, names)
}

/// Settings › Tools after three frames.
#[cfg(not(target_os = "linux"))]
fn tools_settled(ctx: &egui::Context, app: &mut DesktopApp) -> Frame {
    super::open_settings(app, super::SettingsSection::Tools);
    let mut last = tools_frame(ctx, app, Vec::new());
    for _ in 0..2 {
        last = tools_frame(ctx, app, Vec::new());
    }
    last
}

/// The Browser Debugging group (macOS) is drawn only with a row. No instance draws no
/// label. An instance to trust draws its row with "Trust…", which VoiceOver names, and
/// which starts the owner check for browser debugging. A trusted instance draws "Remove",
/// spoken with the instance. A protected setting that cannot be read draws the warning.
#[cfg(not(target_os = "linux"))]
#[test]
fn the_debugging_group_is_drawn_only_with_a_row() {
    use crate::browser::trust::InstanceIdentity;

    let dir = TempDir::new().unwrap();
    let (mut app, _) = unlocked_app_with_item(&dir);
    let ctx = egui::Context::default();
    ctx.enable_accesskit();
    app.host.browser.unsafe_instance = None;
    app.host.browser.trusted_instances = Some(Ok(Vec::new()));
    let (text, _, _) = tools_settled(&ctx, &mut app);
    assert!(text.contains("Browser extension"), "{text}");
    for gone in ["Browser Debugging", "Trust…", "remote debugging"] {
        assert!(!text.contains(gone), "{gone}: {text}");
    }

    let identity = InstanceIdentity {
        bundle_id: "net.imput.helium".into(),
        team_id: "S4Q33XPHB4".into(),
        user_data_root: "/tmp/synthetic-browser".into(),
        debugging: "9333".into(),
        unsafe_switches: vec!["remote-debugging-port".into()],
    };
    assert!(identity.valid());

    // A trusted instance: "Remove", spoken with the instance.
    app.host.browser.trusted_instances = Some(Ok(vec![identity.clone()]));
    let (text, _, names) = tools_settled(&ctx, &mut app);
    assert!(text.contains("Browser Debugging"), "{text}");
    assert!(text.contains("Remove\n"), "{text}");
    let remove = format!("Remove trust of {}", identity.description());
    assert!(names.contains(&remove), "{remove}: {names:?}");
    assert!(!text.contains("Trust…"), "{text}");

    // The protected setting cannot be read: the warning, and no instance row.
    app.host.browser.trusted_instances = Some(Err("synthetic read error".to_owned()));
    let (text, _, _) = tools_settled(&ctx, &mut app);
    assert!(text.contains("Browser Debugging"), "{text}");
    assert!(
        text.contains("Protected device setting unavailable. Agent fills are refused."),
        "{text}"
    );
    assert!(!text.contains("synthetic read error"), "{text}");

    // An instance to trust: its row with "Trust…", above the extension group.
    app.host.browser.trusted_instances = Some(Ok(Vec::new()));
    app.host.browser.unsafe_instance = Some(identity.clone());
    let (text, texts, names) = tools_settled(&ctx, &mut app);
    let debugging = text.find("Browser Debugging").expect("the group label");
    let extension = text.find("Browser extension").expect("the extension group");
    assert!(debugging < extension, "{text}");
    assert!(text.contains("remote debugging on port 9333"), "{text}");
    assert!(
        names
            .iter()
            .any(|name| name == "Trust this browser instance"),
        "{names:?}"
    );

    // "Trust…" starts the owner check for browser debugging of this instance.
    assert!(app.owner.check.is_none());
    let at = texts
        .iter()
        .rev()
        .find(|(text, _)| text == "Trust…")
        .map(|(_, at)| *at)
        .expect("Trust…");
    let button = |pressed| egui::Event::PointerButton {
        pos: at,
        button: egui::PointerButton::Primary,
        pressed,
        modifiers: egui::Modifiers::NONE,
    };
    tools_frame(&ctx, &mut app, vec![egui::Event::PointerMoved(at)]);
    tools_frame(&ctx, &mut app, vec![button(true)]);
    tools_frame(&ctx, &mut app, vec![button(false)]);
    let request = app.owner.check.as_ref().map(|check| &check.request);
    assert!(
        matches!(
            request,
            Some(OwnerRequest::BrowserDebugging {
                identity: asked,
                scope: None,
                ..
            }) if *asked == identity
        ),
        "{request:?}"
    );
}

fn update_login(
    app: &mut DesktopApp,
    ctx: &egui::Context,
    item: u64,
    url: &str,
    username: &str,
) -> Receiver<Response> {
    ask(
        app,
        ctx,
        Command::Update {
            url: url.to_owned(),
            item,
            username: username.to_owned(),
            password: crate::owner::wire::SecretText::new(OTHER_PASSWORD.to_owned()),
        },
    )
}

#[test]
fn field_suggestions_filter_metadata_without_an_owner_check() {
    let dir = TempDir::new().unwrap();
    let (mut app, _) = unlocked_app_with_item(&dir);
    let ctx = egui::Context::default();
    let alice = add_login(
        &mut app,
        "Example Alice",
        "alice@example.test",
        &["example.test"],
    );
    add_login(
        &mut app,
        "Example Bob",
        "bob@example.test",
        &["example.test"],
    );
    add_login(
        &mut app,
        "Other Alice",
        "alice@example.test",
        &["other.test"],
    );
    let response = now(&ask(
        &mut app,
        &ctx,
        Command::Suggestions {
            url: "https://example.test/login".to_owned(),
            username: " ALI ".to_owned(),
        },
    ));
    assert!(response.ok);
    assert!(app.owner.check.is_none());
    let packet = serde_json::to_value(&response).unwrap();
    let Data::Logins { logins, .. } = response.data else {
        panic!("no metadata");
    };
    assert_eq!(
        logins.iter().map(|row| row.item).collect::<Vec<_>>(),
        vec![alice]
    );
    let keys: Vec<_> = packet["data"]["logins"][0]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(keys, vec!["has_totp", "item", "title", "username"]);
    assert!(!packet.to_string().contains(PASSWORD));

    // The filter comes before the limit of rows: more logins of the site than the
    // limit sort before the one that matches.
    for index in 0..crate::browser::wire::MAX_LOGINS {
        add_login(
            &mut app,
            &format!("A account {index:03}"),
            "other",
            &["example.test"],
        );
    }
    let selected = add_login(&mut app, "Z account", "needle", &["example.test"]);
    let response = now(&ask(
        &mut app,
        &ctx,
        Command::Suggestions {
            url: "https://example.test".to_owned(),
            username: "need".to_owned(),
        },
    ));
    let Data::Logins { logins, .. } = response.data else {
        panic!("no metadata");
    };
    assert_eq!(logins.len(), 1, "filter before the limit");
    assert_eq!(logins[0].item, selected, "filter before the limit");
}

#[test]
fn update_requires_exact_account_and_preserves_unrelated_fields_and_passkey() {
    let dir = TempDir::new().unwrap();
    let (mut app, _) = unlocked_app_with_item(&dir);
    let ctx = egui::Context::default();
    let item = app
        .host
        .session
        .with_vault(|vault| {
            let item = vault
                .add(crate::vault::ItemDraft {
                    title: "Synthetic login".to_owned(),
                    kind: CredentialKind::Login,
                    notes: "Keep notes".to_owned(),
                    tags: vec!["keep-tag".to_owned()],
                    fields: vec![
                        crate::vault::Field {
                            name: "username".to_owned(),
                            value: crate::vault::SecretValue::new("alice".to_owned()),
                            secret: false,
                        },
                        crate::vault::Field {
                            name: "password".to_owned(),
                            value: crate::vault::SecretValue::new(PASSWORD.to_owned()),
                            secret: true,
                        },
                        crate::vault::Field {
                            name: "website".to_owned(),
                            value: crate::vault::SecretValue::new(
                                "https://example.test/path".to_owned(),
                            ),
                            secret: false,
                        },
                        crate::vault::Field {
                            name: crate::desktop::owner_store::detail_field_name("OTP"),
                            value: crate::vault::SecretValue::new(
                                "otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP".to_owned(),
                            ),
                            secret: true,
                        },
                        crate::vault::Field {
                            name: crate::desktop::owner_store::detail_field_name("Extra"),
                            value: crate::vault::SecretValue::new("keep-secret-detail".to_owned()),
                            secret: true,
                        },
                    ],
                })
                .unwrap();
            vault
                .create_passkey(crate::vault::PasskeyCreate {
                    rp_id: "example.test",
                    user_handle: &[7; 16],
                    user_name: "alice",
                    user_display_name: "Alice",
                    client_data_hash: &[1; 32],
                    algorithms: &[],
                    exclude: &[],
                    target: crate::vault::PasskeyTarget::Attach {
                        item_id: item.id,
                        revision: item.revision,
                    },
                })
                .unwrap();
            item.id
        })
        .unwrap();
    let (before, passkey, fields) = app
        .host
        .session
        .with_vault(|vault| {
            let details = vault.details(item).unwrap();
            let fields: Vec<_> = details
                .fields
                .iter()
                .filter(|field| field.name != "password")
                .map(|field| {
                    (
                        field.name.clone(),
                        field.secret,
                        vault.reveal(item, &field.name).unwrap().expose().to_owned(),
                    )
                })
                .collect();
            (details, vault.passkey_info(item).unwrap(), fields)
        })
        .unwrap();
    let other = add_login(&mut app, "Other account", "bob", &["example.test"]);
    let answer = update_login(&mut app, &ctx, item, "https://example.test/change", "alice");
    assert!(answer.try_recv().is_err());
    let request = &app.owner.check.as_ref().unwrap().request;
    assert!(request.needs_live_ticket());
    assert!(matches!(request, OwnerRequest::UpdateLogin { item_id, .. } if *item_id == item));
    assert!(!request.describe().contains(OTHER_PASSWORD));
    app.confirm_owner_now(OwnerCheck::passphrase(PASS)).unwrap();
    let response = now(&answer);
    assert!(response.ok, "{response:?}");
    assert!(matches!(response.data, Data::Updated { item: updated, .. } if updated == item));
    assert!(!json(&response).contains(OTHER_PASSWORD));
    app.host
        .session
        .with_vault(|vault| {
            let after = vault.details(item).unwrap();
            assert_eq!(after.summary.revision, before.summary.revision + 1);
            assert_eq!(after.summary.title, before.summary.title);
            assert_eq!(after.notes, before.notes);
            assert_eq!(after.tags, before.tags);
            assert_eq!(after.fields, before.fields);
            for (field, secret, value) in fields {
                assert_eq!(vault.reveal(item, &field).unwrap().expose(), value);
                assert_eq!(
                    after
                        .fields
                        .iter()
                        .find(|f| f.name == field)
                        .unwrap()
                        .secret,
                    secret
                );
            }
            let after_key = vault.passkey_info(item).unwrap();
            assert_eq!(after_key.credential_id, passkey.credential_id);
            assert_eq!(after_key.user_handle, passkey.user_handle);
        })
        .unwrap();
    assert_eq!(
        fill_now(&mut app, &ctx, "https://example.test/", item),
        OTHER_PASSWORD
    );
    assert_eq!(
        fill_now(&mut app, &ctx, "https://example.test/", other),
        PASSWORD
    );
}

#[test]
fn update_refuses_wrong_site_account_stale_item_and_cancelled_requests() {
    let dir = TempDir::new().unwrap();
    let (mut app, _) = unlocked_app_with_item(&dir);
    let ctx = egui::Context::default();
    let item = add_login(&mut app, "Example", "alice", &["example.test"]);
    for (url, username) in [
        ("https://other.test", "alice"),
        ("https://example.test", "ALICE"),
    ] {
        assert_eq!(
            now(&update_login(&mut app, &ctx, item, url, username)).code,
            "no_match"
        );
        assert!(app.owner.check.is_none());
    }
    let answer = update_login(&mut app, &ctx, item, "https://example.test", "alice");
    app.close_owner_check(Some(&ctx));
    assert_eq!(now(&answer).code, "cancelled");
    assert_eq!(
        fill_now(&mut app, &ctx, "https://example.test", item),
        PASSWORD
    );

    // An update that loses its browser ticket before the owner check changes nothing.
    // (Before the edit below: it needs the first revision.)
    let gone = crate::desktop::owner_socket::PeerGone::default();
    let (reply, answer) = mpsc::channel();
    app.handle_browser_watched(
        Envelope {
            request: Command::Update {
                url: "https://example.test".to_owned(),
                item,
                username: "alice".to_owned(),
                password: crate::owner::wire::SecretText::new(OTHER_PASSWORD.to_owned()),
            },
            reply,
        },
        Some(gone.clone()),
        &ctx,
    );
    gone.set();
    app.confirm_owner_now(OwnerCheck::passphrase(PASS)).unwrap();
    assert_eq!(now(&answer).code, "cancelled", "lost browser ticket");
    assert!(app.browser_pending_is_empty(), "lost browser ticket");
    assert_eq!(
        fill_now(&mut app, &ctx, "https://example.test", item),
        PASSWORD,
        "lost browser ticket"
    );

    let answer = update_login(&mut app, &ctx, item, "https://example.test", "alice");
    // A separate edit during the owner check invalidates the approved revision.
    app.host
        .session
        .with_vault(|vault| {
            let current = vault.details(item).unwrap();
            let fields = current
                .fields
                .iter()
                .map(|field| crate::vault::Field {
                    name: field.name.clone(),
                    secret: field.secret,
                    value: vault.reveal(item, &field.name).unwrap(),
                })
                .collect();
            vault
                .update(
                    item,
                    current.summary.revision,
                    crate::vault::ItemDraft {
                        title: current.summary.title,
                        kind: current.summary.kind,
                        notes: "changed during approval".to_owned(),
                        tags: current.tags,
                        fields,
                    },
                )
                .unwrap();
        })
        .unwrap();
    app.confirm_owner_now(OwnerCheck::passphrase(PASS)).unwrap();
    assert_eq!(now(&answer).code, "stale_item");
    assert_eq!(
        fill_now(&mut app, &ctx, "https://example.test", item),
        PASSWORD
    );
}

#[test]
fn update_proof_names_the_exact_item_site_account_and_revision() {
    let dir = TempDir::new().unwrap();
    let (mut app, _) = unlocked_app_with_item(&dir);
    let ctx = egui::Context::default();
    let item = add_login(&mut app, "Example", "alice", &["example.test"]);
    let page = Page::parse("https://example.test").unwrap();
    let revision = app.host.session.details(item).unwrap().revision;
    let expected = OwnerAction::UpdateLogin {
        item_id: item,
        login: "Example".to_owned(),
        username: "alice".to_owned(),
        origin: page.origin(),
        revision,
    };
    // Another item, account, site or revision, and a fill proof for the same login and
    // site: none authorizes the update.
    for mismatch in 0..5 {
        let mut action = expected.clone();
        if let OwnerAction::UpdateLogin {
            item_id,
            username,
            origin,
            revision,
            ..
        } = &mut action
        {
            match mismatch {
                0 => *item_id += 1,
                1 => *username = "bob".to_owned(),
                2 => *origin = "https://other.test".to_owned(),
                3 => *revision += 1,
                _ => {}
            }
        }
        if mismatch == 4 {
            action = OwnerAction::FillLogin {
                item_id: item,
                login: "Example".to_owned(),
                origin: page.origin(),
            };
        }
        let proof = app
            .owner_gate()
            .authorize(action, OwnerCheck::passphrase(PASS))
            .unwrap();
        let error = app
            .host
            .session
            .update_page_login(
                item,
                revision,
                "alice",
                crate::owner::wire::SecretText::new(OTHER_PASSWORD.to_owned()),
                &page,
                proof,
            )
            .unwrap_err();
        assert_eq!(error.code, "owner_check_required", "mismatch {mismatch}");
    }
    assert_eq!(
        fill_now(&mut app, &ctx, "https://example.test", item),
        PASSWORD
    );
}
