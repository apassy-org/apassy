//! Device-local proposals survive response loss, process lock and cancellation.
//! No key in this module is written to a vault, export, backup or ordinary file.

use std::sync::Arc;

use apassy::relay::pairing::PairingChannel;
use apassy::sync::standalone_authority::SigningKey;
use apassy::sync::standalone_store::{self, StoreError};
use apassy::sync::{DeviceKey, RelayUrl, sha256_hex};
use zeroize::Zeroizing;

use super::{CoreError, CoreResult};

const MAGIC: &[u8] = b"apassy-ios-join-draft-v1\0";

pub(super) struct Draft {
    pub key: DeviceKey,
    pub writer: Arc<SigningKey>,
}

pub(super) fn scope(link: &str, url: &RelayUrl, team: &str) -> CoreResult<String> {
    let (_, channel) = PairingChannel::parse(link).ok_or_else(enrollment_required)?;
    if team.is_empty() || channel.team_id() != Some(team) {
        return Err(enrollment_required());
    }
    // The QR includes the exact authenticated route, handoff capability and owner
    // key. Only its digest enters the protected identifier; no bearer URL is saved.
    let transcript = sha256_hex(
        link.trim_matches(|c: char| c.is_ascii_whitespace())
            .as_bytes(),
    );
    let context = serde_json::to_vec(&(
        "apassy-ios-standalone-vault-join-v1",
        url.as_str(),
        team,
        transcript,
    ))
    .map_err(|_| enrollment_required())?;
    Ok(sha256_hex(&context))
}

fn enrollment_required() -> CoreError {
    CoreError::new(
        "standalone_enrollment_required",
        "Scan a new standalone vault code from the owner Mac. This code must include its authenticated enrollment handoff.",
    )
}

fn store_error(error: StoreError) -> CoreError {
    CoreError::new(
        match error {
            StoreError::Busy => "busy",
            StoreError::Unavailable | StoreError::Cancelled => "device_key_unavailable",
            _ => "standalone_enrollment_required",
        },
        "The protected joining identity cannot be used. Unlock this iPhone and retry the same code. If it was lost, remove the pending device on the owner Mac before making a new code.",
    )
}

impl Draft {
    pub fn load(scope: &str, device_name: &str) -> CoreResult<Self> {
        Self::load_using(
            scope,
            device_name,
            standalone_store::platform_pending_read,
            standalone_store::platform_pending_store,
        )
    }

    fn load_using(
        scope: &str,
        name: &str,
        read: impl Fn(&str) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError>,
        store: impl Fn(&str, &[u8]) -> Result<(), StoreError>,
    ) -> CoreResult<Self> {
        if let Some(bytes) = read(scope).map_err(store_error)? {
            return Self::decode(&bytes, name);
        }
        let draft = Self {
            key: DeviceKey::generate()?,
            writer: Arc::new(SigningKey::generate().map_err(|_| enrollment_required())?),
        };
        let bytes = draft.encode(name)?;
        match store(scope, &bytes) {
            Ok(()) => Ok(draft),
            // A concurrent process may have staged the exact context first. Its
            // identity wins; never submit the losing pair to the relay.
            Err(StoreError::Conflict) => {
                let saved = read(scope)
                    .map_err(store_error)?
                    .ok_or_else(enrollment_required)?;
                Self::decode(&saved, name)
            }
            Err(error) => Err(store_error(error)),
        }
    }

    fn encode(&self, name: &str) -> CoreResult<Zeroizing<Vec<u8>>> {
        let key = self.key.pkcs8().ok_or_else(enrollment_required)?;
        let writer = self.writer.pkcs8().map_err(|_| enrollment_required())?;
        let size = MAGIC.len() + 64 + 4 + key.len() + writer.len();
        if size > standalone_store::MAX_PENDING_BYTES || key.len() > u16::MAX as usize {
            return Err(enrollment_required());
        }
        // Allocate once so a growing buffer never leaves an old private-key copy.
        let mut bytes = Zeroizing::new(Vec::with_capacity(size));
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(sha256_hex(name.as_bytes()).as_bytes());
        bytes.extend_from_slice(&(key.len() as u16).to_be_bytes());
        bytes.extend_from_slice(&(writer.len() as u16).to_be_bytes());
        bytes.extend_from_slice(key);
        bytes.extend_from_slice(&writer);
        Ok(bytes)
    }

    fn decode(bytes: &[u8], name: &str) -> CoreResult<Self> {
        let header = MAGIC.len() + 64;
        if bytes.len() < header + 4
            || bytes.len() > standalone_store::MAX_PENDING_BYTES
            || !bytes.starts_with(MAGIC)
        {
            return Err(enrollment_required());
        }
        if &bytes[MAGIC.len()..header] != sha256_hex(name.as_bytes()).as_bytes() {
            return Err(CoreError::new(
                "join_identity_changed",
                "Retry this code with the same device name and answer key. Remove the pending device on the owner Mac before starting a different identity.",
            ));
        }
        let key_len = usize::from(u16::from_be_bytes([bytes[header], bytes[header + 1]]));
        let writer_len = usize::from(u16::from_be_bytes([bytes[header + 2], bytes[header + 3]]));
        let start = header + 4;
        if key_len == 0 || writer_len == 0 || start + key_len + writer_len != bytes.len() {
            return Err(enrollment_required());
        }
        let key = DeviceKey::from_pkcs8(Zeroizing::new(bytes[start..start + key_len].to_vec()))
            .map_err(|_| enrollment_required())?;
        let writer =
            SigningKey::from_pkcs8(&bytes[start + key_len..]).map_err(|_| enrollment_required())?;
        Ok(Self {
            key,
            writer: Arc::new(writer),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[test]
    fn draft_scope_requires_owner_channel_and_binds_the_exact_qr() {
        let team = "t_7k2m5q4x3c";
        let raw = format!(
            "https://relay.example.test/link#apassy_lnk_{team}_{}",
            "ab".repeat(32)
        );
        let url = RelayUrl::parse("https://relay.example.test").unwrap();
        assert_eq!(
            scope(&raw, &url, team).unwrap_err().code,
            "standalone_enrollment_required"
        );
        let channel = PairingChannel::generate(&raw).unwrap();
        let link = channel.link(&raw);
        let first = scope(&link, &url, team).unwrap();
        assert_eq!(
            first,
            scope(&format!(" \n{}\t", link.as_str()), &url, team).unwrap()
        );
        assert_eq!(first.len(), 64);
        assert_ne!(
            first,
            scope(
                &PairingChannel::generate(&raw).unwrap().link(&raw),
                &url,
                team
            )
            .unwrap()
        );
        assert!(scope(&link, &url, "t_aaaaaaaaaa").is_err());
    }

    #[test]
    fn draft_retry_reuses_both_keys_and_rejects_changed_identity() {
        let saved = RefCell::new(None::<Zeroizing<Vec<u8>>>);
        let read = |_: &str| Ok(saved.borrow().clone());
        let store = |_: &str, bytes: &[u8]| {
            assert!(saved.borrow().is_none());
            *saved.borrow_mut() = Some(Zeroizing::new(bytes.to_vec()));
            Ok(())
        };
        let first = Draft::load_using("scope", "Phone", read, store).unwrap();
        let retry = Draft::load_using("scope", "Phone", read, store).unwrap();
        assert_eq!(first.key.public_key(), retry.key.public_key());
        assert_eq!(first.writer.public_key(), retry.writer.public_key());
        assert_eq!(
            Draft::load_using("scope", "Changed", read, store)
                .err()
                .unwrap()
                .code,
            "join_identity_changed"
        );
        let bytes = saved.borrow();
        assert!(bytes.as_ref().unwrap().len() <= standalone_store::MAX_PENDING_BYTES);
    }

    #[test]
    fn draft_failed_store_or_corrupt_existing_record_cannot_issue_keys() {
        assert_eq!(
            Draft::load_using(
                "scope",
                "Phone",
                |_| Ok(None),
                |_, _| Err(StoreError::Unavailable)
            )
            .err()
            .unwrap()
            .code,
            "device_key_unavailable"
        );
        let error = Draft::load_using(
            "scope",
            "Phone",
            |_| Ok(Some(Zeroizing::new(vec![0; 8]))),
            |_, _| panic!("must never overwrite"),
        )
        .err()
        .unwrap();
        assert_eq!(error.code, "standalone_enrollment_required");
    }

    #[test]
    fn draft_concurrent_creation_uses_the_winning_proposal() {
        let winner = Draft {
            key: DeviceKey::generate().unwrap(),
            writer: Arc::new(SigningKey::generate().unwrap()),
        };
        let bytes = winner.encode("Phone").unwrap();
        let reads = RefCell::new(0);
        let result = Draft::load_using(
            "scope",
            "Phone",
            |_| {
                let mut count = reads.borrow_mut();
                *count += 1;
                Ok((*count > 1).then(|| bytes.clone()))
            },
            |_, _| Err(StoreError::Conflict),
        )
        .unwrap();
        assert_eq!(result.key.public_key(), winner.key.public_key());
        assert_eq!(result.writer.public_key(), winner.writer.public_key());
    }
}
