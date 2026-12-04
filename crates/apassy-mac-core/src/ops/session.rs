use apassy::host::Host;
use apassy::vaults;
use serde_json::{Value, json};

pub(super) fn vaults(host: &Host) -> Value {
    let current_id = host
        .session()
        .location()
        .and_then(|path| host.registry().find_path(path))
        .map(|entry| &entry.id);
    let rows: Vec<_> = host.registry().entries().iter().map(|entry| {
        json!({"name": entry.name, "path": entry.path, "current": current_id == Some(&entry.id)})
    }).collect();
    json!({"vaults": rows, "touch_id": host.touch_id_available()})
}

pub(super) fn status(host: &Host) -> Value {
    let session = host.session();
    let Some(path) = session.location() else {
        return json!({"state": "no_vault", "vault": null, "touch_id_unlock": false});
    };
    let name = host
        .registry()
        .find_path(path)
        .map_or_else(|| vaults::name_from_path(path), |entry| entry.name.clone());
    let state = if session.is_locked() {
        "locked"
    } else {
        "unlocked"
    };
    json!({
        "state": state,
        "vault": {"name": name, "path": path},
        "touch_id_unlock": host.touch_id_unlock_enabled(),
    })
}
