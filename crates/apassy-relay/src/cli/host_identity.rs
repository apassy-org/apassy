//! Private host identity persistence. Uses the core's ownership-checked, no-follow,
//! 0600 atomic file store. Generation is serialized by the existing team-host lock.
use crate::{
    cli::CliError,
    host_identity::{Enrollment, SigningKey},
    hostkeys,
    ids::TeamId,
    secret::SecretString,
};
use apassy::connect::{device_key::DeviceKeyStore, key_file::FileKeyStore};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::path::Path;
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    version: u16,
    origin: String,
    team_id: TeamId,
    member_id: u64,
    pkcs8: SecretString,
}
fn file(dir: &Path, origin: &str, team: &TeamId) -> FileKeyStore {
    let scope = format!("{origin}\0{team}");
    let hash = hostkeys::encode_b64(&Sha256::digest(scope.as_bytes()));
    FileKeyStore::new(dir.join(format!("host-identity-{hash}.key")))
}
fn failure() -> CliError {
    CliError::usage(
        "The private host identity is missing or invalid. Run host-identity and complete the operator enrollment; do not replace an enrolled key implicitly.",
    )
}

pub fn load(dir: &Path, origin: &str, team: &TeamId) -> Result<(SigningKey, u64), CliError> {
    let bytes = file(dir, origin, team)
        .read()
        .map_err(|_| failure())?
        .ok_or_else(failure)?;
    let doc: Document = serde_json::from_slice(&bytes).map_err(|_| failure())?;
    if doc.version != 2 || doc.origin != origin || &doc.team_id != team || doc.member_id == 0 {
        return Err(failure());
    }
    let encoded = doc.pkcs8.expose();
    let private = Zeroizing::new(hostkeys::decode_b64(encoded, 8192).map_err(|_| failure())?);
    Ok((
        SigningKey::from_pkcs8(&private).map_err(|_| failure())?,
        doc.member_id,
    ))
}

/// Caller holds the team-host lock. Never replaces existing/corrupt private data.
pub fn prepare(
    dir: &Path,
    origin: &str,
    team: &TeamId,
    member: u64,
) -> Result<Enrollment, CliError> {
    if member == 0 {
        return Err(failure());
    }
    let storage = file(dir, origin, team);
    match storage.read().map_err(|_| failure())? {
        Some(_) => {}
        None => {
            let key = SigningKey::generate().map_err(|_| failure())?;
            let private = key.pkcs8().map_err(|_| failure())?;
            let encoded = Zeroizing::new(hostkeys::encode_b64(&private));
            #[derive(serde::Serialize)]
            struct Ref<'a> {
                version: u16,
                origin: &'a str,
                team_id: &'a TeamId,
                member_id: u64,
                pkcs8: &'a str,
            }
            let doc = Zeroizing::new(
                serde_json::to_vec(&Ref {
                    version: 2,
                    origin,
                    team_id: team,
                    member_id: member,
                    pkcs8: &encoded,
                })
                .map_err(|_| failure())?,
            );
            storage.store(&doc).map_err(|_| failure())?;
        }
    }
    let (key, stored_member) = load(dir, origin, team)?;
    if stored_member != member {
        return Err(failure());
    }
    key.enrollment(origin, team, member).map_err(|_| failure())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    #[test]
    fn identity_retry_is_private_stable_and_preserves_legacy_keys() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let legacy = dir.path().join("keys.json");
        std::fs::write(&legacy, b"synthetic existing item-key data").unwrap();
        let team = TeamId::parse("t_abcdefgh23").unwrap();
        let origin = "https://synthetic.example";
        let first = prepare(dir.path(), origin, &team, 1).unwrap();
        let private_path = file(dir.path(), origin, &team).path().to_path_buf();
        let before = std::fs::read(&private_path).unwrap();
        let again = prepare(dir.path(), origin, &team, 1).unwrap();
        assert_eq!(first.public_key, again.public_key);
        assert_eq!(before, std::fs::read(&private_path).unwrap());
        assert_eq!(
            std::fs::read(legacy).unwrap(),
            b"synthetic existing item-key data"
        );
        assert_eq!(
            std::fs::metadata(&private_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert!(prepare(dir.path(), origin, &team, 2).is_err());
        assert!(load(dir.path(), "https://wrong.example", &team).is_err());
        std::fs::set_permissions(&private_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load(dir.path(), origin, &team).is_err());
        assert!(prepare(dir.path(), origin, &team, 1).is_err());
    }
}
