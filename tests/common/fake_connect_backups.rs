//! The backup versions of connect-account-v1 section 17 in the fake Connect: the two
//! lists and the download, for the account that made the store only (`404 not_found` for
//! any other). A test puts the versions in ([`FakeConnect::add_backup`]), so it chooses
//! the bytes, the head, and the signer, also those of a lying Connect. A recovery
//! leaves them, and the owner's deletion of a store takes them, as section 17.4 says. Before the first call of
//! [`FakeConnect::add_backup`] the lists are empty; [`FakeConnect::without_backups`] plays
//! a server from before the section.

use super::*;

/// A version, with what Connect says about it.
#[derive(Clone)]
pub struct FakeBackup {
    pub backup_id: String,
    pub vault_id: String,
    pub name: String,
    pub team_id: String,
    pub version: u64,
    pub size: u64,
    pub snapshot_sha256: String,
    pub pushed_at: u64,
    pub head: String,
    pub signature: String,
    pub signer_key: String,
    pub signer_device: Option<String>,
    pub signer_account: Option<String>,
    /// The bytes that the download answers.
    pub bytes: Vec<u8>,
    /// The head that the download names, when not `head`.
    pub served_head: Option<String>,
}

#[derive(Default)]
pub(super) struct BackupState {
    /// The versions with their account, oldest first.
    versions: Vec<(String, FakeBackup)>,
    unsupported: bool,
}

impl FakeConnect {
    /// Keep `backup` as the newest version of its vault in `account`.
    pub fn add_backup(&self, account: &str, backup: FakeBackup) {
        lock(&self.shared)
            .backups
            .versions
            .push((account.to_owned(), backup));
    }

    /// How many versions `account` has of `vault`.
    pub fn backup_count(&self, account: &str, vault: &str) -> usize {
        of_vault(&lock(&self.shared), account, vault).count()
    }

    /// Another vault of `account` with the versions of `vault`.
    pub fn copy_backups(&self, account: &str, vault: &str, other: &str) {
        let mut state = lock(&self.shared);
        let copies: Vec<FakeBackup> = of_vault(&state, account, vault).cloned().collect();
        for mut backup in copies {
            backup.vault_id = other.to_owned();
            backup.backup_id = format!("{}x", backup.backup_id);
            state.backups.versions.push((account.to_owned(), backup));
        }
    }

    /// Change the version `backup_id`: a damaged file, or a lying Connect.
    pub fn change_backup(&self, backup_id: &str, change: impl FnOnce(&mut FakeBackup)) {
        let mut state = lock(&self.shared);
        let (_, backup) = state
            .backups
            .versions
            .iter_mut()
            .find(|(_, backup)| backup.backup_id == backup_id)
            .expect("the version");
        change(backup);
    }

    /// Play a server from before section 17: `404` on its routes.
    pub fn without_backups(&self) {
        lock(&self.shared).backups.unsupported = true;
    }
}

/// The owner deleted the store of `vault`: its versions go too.
pub(super) fn delete_vault(state: &mut State, account: &str, vault: &str) {
    state
        .backups
        .versions
        .retain(|(owner, backup)| owner != account || backup.vault_id != vault);
}

fn of_vault<'a>(
    state: &'a State,
    account: &'a str,
    vault_id: &'a str,
) -> impl DoubleEndedIterator<Item = &'a FakeBackup> {
    state
        .backups
        .versions
        .iter()
        .filter(move |(owner, backup)| owner == account && backup.vault_id == vault_id)
        .map(|(_, backup)| backup)
}

pub(super) fn route(state: &State, method: &str, rest: &[&str], account: &str) -> Option<Outgoing> {
    if state.backups.unsupported {
        return None;
    }
    match (method, rest) {
        ("GET", ["backups"]) => {
            let vaults: std::collections::BTreeSet<&str> = state
                .backups
                .versions
                .iter()
                .filter(|(owner, _)| owner == account)
                .map(|(_, backup)| backup.vault_id.as_str())
                .collect();
            let views = vaults
                .into_iter()
                .map(|vault| {
                    let newest = of_vault(state, account, vault)
                        .next_back()
                        .expect("a version");
                    let store = state
                        .stores
                        .iter()
                        .find(|store| store.account == account && store.vault_id == vault)
                        .map(|store| store.team_id.clone());
                    json!({"vault_id": vault, "name": newest.name, "store": store,
                           "versions": of_vault(state, account, vault).count(),
                           "bytes": of_vault(state, account, vault).map(|b| b.size).sum::<u64>(),
                           "newest_at": newest.pushed_at})
                })
                .collect();
            Some(ok(Value::Array(views)))
        }
        ("GET", ["backups", vault]) => {
            let views: Vec<Value> = of_vault(state, account, vault)
                .rev()
                .map(|b| {
                    json!({"backup_id": b.backup_id, "vault_id": b.vault_id, "name": b.name,
                           "team_id": b.team_id, "version": b.version, "size": b.size,
                           "snapshot_sha256": b.snapshot_sha256, "pushed_at": b.pushed_at,
                           "head": b.head, "signature": b.signature,
                           "signer": {"public_key": b.signer_key, "device_id": b.signer_device,
                                      "account_id": b.signer_account}})
                })
                .collect();
            Some(if views.is_empty() {
                fail(404, "not_found")
            } else {
                ok(Value::Array(views))
            })
        }
        _ => None,
    }
}

/// The whole answer of `GET /v1/account/backups/{vault_id}/{backup_id}` when `request` is
/// a download that the caller may have. Any other request goes on to [`super::route`].
pub(super) fn download(state: &State, request: &Incoming) -> Option<Vec<u8>> {
    if state.backups.unsupported || request.method != "GET" {
        return None;
    }
    let path = request.path.strip_prefix("/v1/account/backups/")?;
    let (vault, id) = path.split_once('/')?;
    let (account, _) = caller(state, request)?;
    let backup = of_vault(state, &account, vault).find(|backup| backup.backup_id == id)?;
    let mut answer = format!(
        "HTTP/1.1 200 X\r\nContent-Length: {}\r\nContent-Type: application/octet-stream\r\nETag: \"{}\"\r\nX-Apassy-Sync-Head: {}\r\nX-Apassy-Sync-Signature: {}\r\nConnection: close\r\n\r\n",
        backup.bytes.len(),
        backup.version,
        backup.served_head.as_ref().unwrap_or(&backup.head),
        backup.signature,
    )
    .into_bytes();
    answer.extend_from_slice(&backup.bytes);
    Some(answer)
}
