use std::sync::{Arc, Mutex};

use apassy::connect::link::{LinkOptions, LinkTarget};
use apassy::host::Host;
use apassy::host::sharing::{RevokeLink, SharingDesk};
use apassy::owner::model::ModelError;
use apassy::vault::FolderChange;
use serde::de::IgnoredAny;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::lock_host;

use super::{Context, Error, Passphrase, Reply, Result, parse};

pub(super) struct State(SharingDesk);

impl State {
    pub(super) fn new(context: &Context<'_>) -> Self {
        Self(SharingDesk::new(
            context.host,
            Arc::clone(context.owner_prompt),
        ))
    }

    pub(super) fn tick(&self, host: &Host) {
        self.0.tick(host);
    }

    pub(super) fn shutdown(&self) {
        self.0.shutdown();
    }
}

pub(super) const OPS: &[&str] = &[
    "folders",
    "folder_create",
    "folder_rename",
    "folder_move",
    "folder_delete",
    "item_folders",
    "folder_items_change",
    "folder_undo",
    "links",
    "links_refresh",
    "link_create",
    "link_retry",
    "link_cancel",
    "link_revoke",
    "link_attempt",
    "link_copy",
    "people",
    "people_refresh",
    "people_share",
    "people_stop",
    "people_accept",
    "people_join",
    "people_confirm",
    "people_cancel",
    "people_code_copy",
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {
    #[serde(rename = "op")]
    _op: IgnoredAny,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateFolder {
    #[serde(rename = "op")]
    _op: IgnoredAny,
    parent: Option<String>,
    name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RenameFolder {
    #[serde(rename = "op")]
    _op: IgnoredAny,
    uuid: String,
    name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MoveFolder {
    #[serde(rename = "op")]
    _op: IgnoredAny,
    uuid: String,
    parent: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Uuid {
    #[serde(rename = "op")]
    _op: IgnoredAny,
    uuid: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Item {
    #[serde(rename = "op")]
    _op: IgnoredAny,
    id: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChangeItems {
    #[serde(rename = "op")]
    _op: IgnoredAny,
    changes: Vec<Change>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Change {
    Move(MoveItem),
    Add(AddItem),
    Remove(RemoveItem),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MoveItem {
    id: u64,
    #[serde(rename = "move")]
    movement: Movement,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Movement {
    from: Option<String>,
    to: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AddItem {
    id: u64,
    add: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RemoveItem {
    id: u64,
    remove: String,
}

impl From<Change> for (u64, FolderChange) {
    fn from(change: Change) -> Self {
        match change {
            Change::Move(MoveItem { id, movement }) => (
                id,
                FolderChange::Move {
                    from: movement.from,
                    to: movement.to,
                },
            ),
            Change::Add(AddItem { id, add }) => (id, FolderChange::Add(add)),
            Change::Remove(RemoveItem { id, remove }) => (id, FolderChange::Remove(remove)),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Undo {
    #[serde(rename = "op")]
    _op: IgnoredAny,
    undo: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Target {
    Item(u64),
    Folder(String),
}

impl From<Target> for LinkTarget {
    fn from(target: Target) -> Self {
        match target {
            Target::Item(id) => Self::Item(id),
            Target::Folder(uuid) => Self::Folder(uuid),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Links {
    #[serde(rename = "op")]
    _op: IgnoredAny,
    target: Option<Target>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateLink {
    #[serde(rename = "op")]
    _op: IgnoredAny,
    target: Target,
    expires_in: u64,
    one_time: bool,
    emails: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Attempt {
    #[serde(rename = "op")]
    _op: IgnoredAny,
    attempt: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Revoke {
    #[serde(rename = "op")]
    _op: IgnoredAny,
    uuid: Option<String>,
    link_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Account {
    #[serde(rename = "op")]
    _op: IgnoredAny,
    account_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AcceptCode {
    #[serde(rename = "op")]
    _op: IgnoredAny,
    code: Passphrase,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JoinVault {
    #[serde(rename = "op")]
    _op: IgnoredAny,
    team_id: String,
    owner: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfirmWords {
    #[serde(rename = "op")]
    _op: IgnoredAny,
    attempt: u64,
    matches: bool,
}

pub(super) fn call(state: &State, host: &Mutex<Host>, op: &str, input: &str) -> Result<Reply> {
    let mut host = lock_host(host)?;
    let desk = &state.0;
    let reply = match op {
        "folders" => {
            parse::<Empty>(input)?;
            encode(desk.folders(&host))?
        }
        "folder_create" => {
            let request: CreateFolder = parse(input)?;
            let folder = host
                .folder_create(request.parent.as_deref(), &request.name)
                .map_err(map_error)?;
            json!({"uuid": folder.uuid})
        }
        "folder_rename" => {
            let request: RenameFolder = parse(input)?;
            host.folder_rename(&request.uuid, &request.name)
                .map_err(map_error)?;
            json!({})
        }
        "folder_move" => {
            let request: MoveFolder = parse(input)?;
            host.folder_move(&request.uuid, request.parent.as_deref())
                .map_err(map_error)?;
            json!({})
        }
        "folder_delete" => {
            let request: Uuid = parse(input)?;
            let moved = host.folder_delete(&request.uuid).map_err(map_error)?;
            json!({"moved": moved})
        }
        "item_folders" => {
            let request: Item = parse(input)?;
            let folders = host.item_folders(request.id).map_err(map_error)?;
            json!({"id": request.id, "folders": folders})
        }
        "folder_items_change" => {
            let request: ChangeItems = parse(input)?;
            let changes: Vec<_> = request.changes.into_iter().map(Into::into).collect();
            encode(desk.folder_items_change(&mut host, &changes))?
        }
        "folder_undo" => {
            let request: Undo = parse(input)?;
            desk.folder_undo(&mut host, request.undo)
                .map_err(map_error)?;
            json!({})
        }
        "links" => {
            let request: Links = parse(input)?;
            encode(desk.links(&host, request.target.map(Into::into)))?
        }
        "links_refresh" => {
            parse::<Empty>(input)?;
            desk.refresh(&host).map_err(map_error)?;
            json!({"state": "checking"})
        }
        "link_create" => {
            let request: CreateLink = parse(input)?;
            encode(desk.create(
                &host,
                request.target.into(),
                LinkOptions {
                    expires_in: request.expires_in,
                    one_time: request.one_time,
                    emails: request.emails,
                },
            ))?
        }
        "link_retry" => {
            let request: Attempt = parse(input)?;
            encode(desk.retry(&host, request.attempt))?
        }
        "link_cancel" => {
            let request: Attempt = parse(input)?;
            desk.cancel(&host, request.attempt).map_err(map_error)?;
            json!({})
        }
        "link_revoke" => {
            let request: Revoke = parse(input)?;
            let target = match (request.uuid, request.link_id) {
                (Some(uuid), None) => RevokeLink::Vault(uuid),
                (None, Some(id)) => RevokeLink::Connect(id),
                _ => return Err(Error::invalid_input()),
            };
            encode(desk.revoke(&host, target))?
        }
        "link_attempt" => {
            let request: Attempt = parse(input)?;
            encode(desk.attempt(&host, request.attempt))?
        }
        "link_copy" => {
            let request: Uuid = parse(input)?;
            let clear_in = desk.copy(&host, &request.uuid).map_err(map_error)?;
            json!({"clear_in": clear_in})
        }
        "people" => {
            parse::<Empty>(input)?;
            encode(desk.people(&host))?
        }
        "people_refresh" => {
            parse::<Empty>(input)?;
            desk.people_refresh(&host).map_err(map_error)?;
            json!({})
        }
        "people_share" => {
            let request: Account = parse(input)?;
            encode(desk.people_share(&host, &request.account_id))?
        }
        "people_stop" => {
            let request: Account = parse(input)?;
            encode(desk.people_stop(&host, &request.account_id))?
        }
        "people_accept" => {
            let request: AcceptCode = parse(input)?;
            encode(desk.people_accept(&host, request.code.0))?
        }
        "people_join" => {
            let request: JoinVault = parse(input)?;
            encode(desk.people_join(&host, &request.team_id, &request.owner))?
        }
        "people_confirm" => {
            let request: ConfirmWords = parse(input)?;
            desk.people_confirm(&host, request.attempt, request.matches)
                .map_err(map_error)?;
            json!({})
        }
        "people_cancel" => {
            let request: Attempt = parse(input)?;
            desk.people_cancel(&host, request.attempt)
                .map_err(map_error)?;
            json!({})
        }
        "people_code_copy" => {
            let request: Attempt = parse(input)?;
            let clear_in = desk
                .people_copy_code(&host, request.attempt)
                .map_err(map_error)?;
            json!({"clear_in": clear_in})
        }
        _ => return Err(Error::invalid_input()),
    };
    Ok(Reply::Json(reply))
}

fn encode<T: Serialize>(result: std::result::Result<T, ModelError>) -> Result<Value> {
    serde_json::to_value(result.map_err(map_error)?).map_err(|_| Error::internal())
}

fn map_error(error: ModelError) -> Error {
    Error::new(error.code, error.message)
}
