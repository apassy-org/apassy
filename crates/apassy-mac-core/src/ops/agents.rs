use std::io::{self, Write};
use std::sync::{Arc, Mutex};

use apassy::agent_hosts::AgentHost;
use apassy::host::{
    Host,
    agents::{AgentDesk, AgentError, HostHome, SetupStatus},
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::{Context, Error, Reply, Result, SecretReply, parse};

pub(super) struct State(AgentDesk);

impl State {
    pub(super) fn new(context: &Context<'_>) -> Self {
        Self(AgentDesk::new(
            context.host,
            Arc::clone(context.owner_prompt),
            match context.host_home {
                Some(path) => HostHome::Under(path.to_path_buf()),
                None if context.real_host_home => HostHome::Real,
                None => HostHome::Temporary,
            },
        ))
    }

    pub(super) fn tick(&self, _host: &Host) {
        self.0.tick();
    }

    pub(super) fn shutdown(&self) {
        self.0.shutdown();
    }
}

pub(super) const OPS: &[&str] = &[
    "agents",
    "agent",
    "agent_report",
    "agent_add",
    "agent_setup",
    "agent_setup_finish",
    "agent_remove",
];

#[derive(Deserialize)]
struct AgentId {
    id: u64,
}

#[derive(Deserialize)]
struct AgentDetail {
    id: u64,
    since: Option<u64>,
}

#[derive(Deserialize)]
struct AgentReport {
    /// The start of each local day, oldest first.
    days: Vec<u64>,
    /// The end of the last day. It is not part of the report.
    until: u64,
}

#[derive(Deserialize)]
struct AddAgent {
    host: AgentHost,
    name: Option<String>,
    /// Replace the connection of another vault that the last setup showed.
    #[serde(default)]
    replace: bool,
}

#[derive(Deserialize)]
struct SetupId {
    setup: String,
}

impl SetupId {
    fn parse(input: &str) -> Result<Self> {
        let value: Self = parse(input)?;
        if value.setup.len() != 32 || !value.setup.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(Error::invalid_input());
        }
        Ok(value)
    }
}

impl From<AgentError> for Error {
    fn from(error: AgentError) -> Self {
        Self::new(error.code, error.message)
    }
}

pub(super) fn call(state: &State, _host: &Mutex<Host>, op: &str, input: &str) -> Result<Reply> {
    let desk = &state.0;
    let value = match op {
        "agents" => json!(desk.list()?),
        "agent" => {
            let request: AgentDetail = parse(input)?;
            json!(desk.detail(request.id, request.since)?)
        }
        "agent_report" => {
            let request: AgentReport = parse(input)?;
            json!(desk.report(&request.days, request.until)?)
        }
        "agent_add" => {
            let add: AddAgent = parse(input)?;
            json!(desk.add(add.host, add.name.as_deref(), add.replace)?)
        }
        "agent_setup" => return setup_reply(desk.setup(&SetupId::parse(input)?.setup)?),
        "agent_setup_finish" => {
            desk.finish(&SetupId::parse(input)?.setup);
            json!({})
        }
        "agent_remove" => json!(desk.remove(parse::<AgentId>(input)?.id)?),
        _ => return Err(Error::invalid_input()),
    };
    Ok(Reply::Json(value))
}

#[derive(Serialize)]
struct SetupFields<'a> {
    #[serde(flatten)]
    status: &'a SetupStatus,
    token: Option<&'a str>,
}

#[derive(Serialize)]
struct Envelope<T> {
    ok: bool,
    result: T,
}

fn setup_reply(status: SetupStatus) -> Result<Reply> {
    let fields = SetupFields {
        status: &status,
        token: status.token.as_deref().map(String::as_str),
    };
    if fields.token.is_none() {
        return serde_json::to_value(fields)
            .map(Reply::Json)
            .map_err(|_| Error::internal());
    }
    // Serialize the token directly into the zeroizing FFI allocation.
    let envelope = Envelope {
        ok: true,
        result: fields,
    };
    let mut count = ByteCount(0);
    serde_json::to_writer(&mut count, &envelope).map_err(|_| Error::internal())?;
    let mut reply = SecretReply::new(count.0);
    serde_json::to_writer(reply.json_mut(), &envelope).map_err(|_| Error::internal())?;
    Ok(Reply::Secret(reply))
}

struct ByteCount(usize);

impl Write for ByteCount {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.0 += data.len();
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
