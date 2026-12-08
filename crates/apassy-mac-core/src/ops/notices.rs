use std::sync::Mutex;

use apassy::host::{Host, notices::NoticeDesk};
use serde::Deserialize;
use serde_json::json;

use super::{Context, Error, Reply, Result, parse};

pub(super) const OPS: &[&str] = &["notices", "notice_dismiss"];

pub(super) struct State(NoticeDesk);

impl State {
    pub(super) fn new(context: &Context<'_>) -> Self {
        Self(context.host.notices().clone())
    }

    pub(super) fn tick(&self, _host: &Host) {}

    pub(super) fn shutdown(&self) {
        self.0.shutdown();
    }
}

#[derive(Deserialize)]
struct Dismiss {
    id: u64,
}

pub(super) fn call(state: &State, _host: &Mutex<Host>, op: &str, input: &str) -> Result<Reply> {
    let result = match op {
        "notices" => json!({"notices": state.0.list()}),
        "notice_dismiss" => {
            let Dismiss { id } = parse(input)?;
            state.0.dismiss(id);
            json!({})
        }
        _ => return Err(Error::invalid_input()),
    };
    Ok(Reply::Json(result))
}

#[cfg(test)]
mod tests {
    use super::*;
    use apassy::host::{notices::NoticeKind, owner_prompt::OwnerPromptEvent};
    use serde_json::Value;
    use std::{sync::mpsc, time::Duration};

    #[test]
    fn post_emits_event_and_ffi_can_read_and_dismiss() {
        let dir = tempfile::tempdir_in("/private/tmp").unwrap();
        let (send, receive) = mpsc::channel();
        let config = json!({
            "data_dir": dir.path(),
            "host_home": dir.path(),
            "start_broker": false,
            "log_decisions": false,
        });
        let core = crate::MacCore::new(
            &config.to_string(),
            move |topics| {
                if topics.contains(&"notices") {
                    let _ = send.send(());
                }
            },
            None::<fn(OwnerPromptEvent<'_>)>,
            None,
        )
        .unwrap();
        let call = |request: &Value| -> Value {
            let reply = super::super::reply(super::super::call(&core, &request.to_string()));
            serde_json::from_slice(reply.as_bytes()).unwrap()
        };
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../../docs/contracts/mac-core-v1/fixtures/notices.json"
        ))
        .unwrap();
        let session = call(&json!({
            "op": "vault_create",
            "name": "Test",
            "passphrase": "synthetic-passphrase",
            "touch_id": false,
        }));
        assert_eq!(session["result"]["state"], "unlocked");
        let poster = core.host.lock().unwrap().notices().at_epoch();
        poster.post(
            "autofill",
            NoticeKind::Warning,
            "The passkey is saved in Apassy, but macOS stopped waiting.",
        );
        receive.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(call(&fixture["read"]["request"]), fixture["read"]["reply"]);
        let malformed = call(&json!({"op":"notice_dismiss","id":-1}));
        assert_eq!(malformed["error"]["code"], "invalid_input");
        assert_eq!(
            call(&fixture["dismiss"]["request"]),
            fixture["dismiss"]["reply"]
        );
        receive.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(
            call(&fixture["empty"]["request"]),
            fixture["empty"]["reply"]
        );
        assert_eq!(
            call(&fixture["dismiss"]["request"]),
            fixture["dismiss"]["reply"]
        );
    }
}
