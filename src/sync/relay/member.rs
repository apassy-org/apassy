//! A device of one relay team with its own key, for calls outside relay sync: the
//! questions of stage 5 (contract relay-questions-v1, sections 10 and 13). The caller
//! builds each request and reads each answer; this type signs in (contract relay-sync-v1
//! section 5), adds the access token, and keeps the retries and the `429` hold of every
//! relay call.
//!
//! The iPhone core uses it with the key of a relay membership of its vault, and with
//! the device of a join that confirms a notifications-only team (plan §A7). Debug is
//! redacted; the key goes with the last holder, and [`RelayMember::close`] ends every
//! call in flight at once (the vault locked).

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use zeroize::Zeroizing;

use super::{ApiError, JoinedDevice, Request, Session, call, json_request};
use crate::sync::relay_crypto::DeviceKey;
use crate::sync::relay_http::{Cancel, RelayUrl, TlsTrust};
use crate::sync::{SyncError, relay_crypto::valid_team_id};
use crate::vault::{RelayMembership, VaultErrorKind};

/// Why a call of [`RelayMember::call`] failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayCallError {
    /// No relay answered, the connection broke, or the answer is not the relay's.
    Unreachable,
    /// The relay answered with an error envelope: its status and code.
    Relay { status: u16, code: String },
    /// A failure on this device: the key, a lock, a removal.
    Sync(SyncError),
}

impl From<ApiError> for RelayCallError {
    fn from(error: ApiError) -> Self {
        match error {
            ApiError::Unreachable | ApiError::Broken => Self::Unreachable,
            ApiError::Relay { status, code, .. } => Self::Relay { status, code },
            ApiError::Sync(error) => Self::Sync(error),
        }
    }
}

/// A device of one team on one relay, with its key in memory.
pub struct RelayMember {
    session: Arc<Session>,
}

impl fmt::Debug for RelayMember {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayMember")
            .field("url", &self.session.url.as_str())
            .field("team_id", &self.session.team_id)
            .finish_non_exhaustive()
    }
}

impl RelayMember {
    pub(super) fn from_session(session: Arc<Session>) -> Self {
        Self { session }
    }
    /// The device `device_id` of `team_id` on `relay_url`, with its PKCS#8 key (a relay
    /// membership of the vault).
    pub fn new(
        relay_url: &str,
        team_id: &str,
        device_id: u64,
        key_pkcs8: Zeroizing<Vec<u8>>,
    ) -> Result<Self, SyncError> {
        Self::with_url(RelayUrl::parse(relay_url)?, team_id, device_id, key_pkcs8)
    }

    /// [`Self::new`] for an address with its trust: a pinned node connects only with
    /// its pin and its alternatives (contract node-pairing-v1 section 4).
    pub fn with_url(
        url: RelayUrl,
        team_id: &str,
        device_id: u64,
        key_pkcs8: Zeroizing<Vec<u8>>,
    ) -> Result<Self, SyncError> {
        if !valid_team_id(team_id) || device_id == 0 {
            return Err(SyncError::Damaged);
        }
        let key = DeviceKey::from_pkcs8(key_pkcs8)?;
        let session = Session::new(url, team_id, key, Some(device_id)).for_membership();
        Ok(Self {
            session: Arc::new(session),
        })
    }

    /// The device of the relay membership `membership` of a vault, with the pin and the
    /// alternatives that the membership keeps (vault schema 28). A stored pin that is
    /// not a pin is `InvalidRelayAddress`: a pinned membership never connects without it.
    pub fn from_membership(membership: &RelayMembership) -> Result<Self, SyncError> {
        Self::with_url(
            membership_relay_url(membership)?,
            &membership.team_id,
            membership.device_id,
            membership.key_pkcs8.clone(),
        )
    }

    /// Re-read standalone writer authority with a fresh challenge and co-signed
    /// login. This bypasses cached bearer tokens and persists signed revocations
    /// before a remote owner grant can use the registry. Call outside the vault lock.
    pub(crate) fn refresh_standalone_authority(&self) -> Result<(), SyncError> {
        if self.session.key.is_account() {
            return Err(SyncError::StandaloneEnrollmentRequired);
        }
        self.session.require_standalone_sync()?;
        self.session
            .sign_in(None)
            .map(|_| ())
            .map_err(super::sync_error)
    }

    /// The relay address with its trust and alternatives.
    pub fn url(&self) -> &RelayUrl {
        &self.session.url
    }

    /// The team on the relay.
    pub fn team_id(&self) -> &str {
        &self.session.team_id
    }

    /// The relay origin.
    pub fn relay_url(&self) -> &str {
        self.session.url.as_str()
    }

    /// The device number on the relay, once known.
    pub fn device_id(&self) -> Option<u64> {
        self.session.device_id()
    }

    /// The public key, X9.63 (65 bytes).
    pub fn public_key(&self) -> &[u8] {
        self.session.key.public_key()
    }

    /// An ECDSA P-256 SHA-256 signature by the device key, DER.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SyncError> {
        self.session.key.sign(message)
    }

    /// One call with the access token: `method` on `path` (with its query), a JSON
    /// `body` when given, and a long poll of `wait` (at most 25 s) when the path asks
    /// for one. Returns the `result` of the envelope. A `401` signs in again once.
    pub fn call(
        &self,
        method: &'static str,
        path: &str,
        body: Option<&Value>,
        wait: Duration,
    ) -> Result<Value, RelayCallError> {
        self.call_until(method, path, body, wait, None)
    }

    /// Send one answer POST without automatic 503 retries. This lets the caller
    /// distinguish a fresh definitive rejection from an ambiguous prior delivery.
    /// Authentication may retry after 401 (an unauthenticated POST is not accepted).
    /// Existing generic call/retry behavior is unchanged for every other caller.
    pub fn call_answer_once(&self, path: &str, body: &Value) -> Result<Value, RelayCallError> {
        if !path.starts_with("/v1/questions/") || !path.ends_with("/answers") {
            return Err(RelayCallError::Sync(SyncError::Damaged));
        }
        let session = &self.session;
        let result = session.authed(|bearer| {
            if let Some(left) = super::rate_limited(&session.url) {
                return Err(super::rate_limit_error(left));
            }
            let mut request = json_request("POST", path, Some(bearer), body);
            session.bind(&mut request, None);
            let answer = crate::sync::relay_http::exchange(&session.url, &request)
                .map_err(super::http_error)?;
            let result = super::decode(&answer);
            if let Err(ApiError::Relay {
                status: 429,
                retry_after,
                ..
            }) = &result
            {
                let wait = Duration::from_secs(
                    retry_after
                        .unwrap_or(super::RATE_WAIT)
                        .clamp(1, super::MAX_RATE_WAIT),
                );
                super::lock(super::rate_limits()).insert(
                    session.url.as_str().to_owned(),
                    std::time::Instant::now() + wait,
                );
            }
            result
        });
        match result {
            Err(_) if session.cancel.is_closed() => Err(RelayCallError::Sync(SyncError::Vault(
                VaultErrorKind::Locked,
            ))),
            other => other.map_err(RelayCallError::from),
        }
    }

    /// [`Self::call`] that `cancel` ends: a long poll that the caller ends when it has
    /// another question to wait for. A request has one cancel, so a call in flight
    /// with `cancel` ends by `cancel` only: the caller closes it at a lock too. A later
    /// call after [`Self::close`] still fails at once.
    pub fn call_until(
        &self,
        method: &'static str,
        path: &str,
        body: Option<&Value>,
        wait: Duration,
        cancel: Option<&Cancel>,
    ) -> Result<Value, RelayCallError> {
        let wait = wait.min(super::MAX_WAIT);
        let session = &self.session;
        let closed = || session.cancel.is_closed() || cancel.is_some_and(Cancel::is_closed);
        let result = session.authed(|bearer| {
            let mut request = match body {
                Some(body) => json_request(method, path, Some(bearer), body),
                None => Request::new(method, path.to_owned(), Some(bearer)),
            };
            request.wait = wait;
            session.bind(&mut request, None);
            if let Some(cancel) = cancel {
                if cancel.is_closed() {
                    return Err(ApiError::Sync(SyncError::Vault(VaultErrorKind::Locked)));
                }
                request.cancel = Some(cancel);
            }
            call::<Value>(&session.url, &request)
        });
        match result {
            Err(_) if closed() => Err(RelayCallError::Sync(SyncError::Vault(
                VaultErrorKind::Locked,
            ))),
            other => other.map_err(RelayCallError::from),
        }
    }

    /// Drop the access token, end every call in flight, and refuse every later one.
    pub fn close(&self) {
        self.session.close();
    }
}

impl JoinedDevice {
    /// The device as a [`RelayMember`] that shares this session: for a team that never
    /// holds a copy (a notifications-only team), where the device does not download.
    pub fn member(&self) -> RelayMember {
        RelayMember {
            session: Arc::clone(&self.session),
        }
    }

    /// The PKCS#8 document of the device key, for the vault that keeps it.
    pub fn key_pkcs8(&self) -> Option<Zeroizing<Vec<u8>>> {
        self.session.key.pkcs8().cloned()
    }
}

/// The address of the relay membership `membership`: its origin with its pin and its
/// alternatives when it keeps them (vault schema 28).
pub fn membership_relay_url(membership: &RelayMembership) -> Result<RelayUrl, SyncError> {
    if membership.uses_account_key() {
        return Ok(RelayUrl::parse(&membership.relay_url)?.require_service_identity());
    }
    let trust = TlsTrust::from_pin_text(membership.pin.as_deref())?;
    Ok(RelayUrl::parse_with_trust(&membership.relay_url, trust)?
        .alternatives(&membership.alt)?
        .require_first_party_identity())
}

#[cfg(test)]
mod service_trust_tests {
    use super::*;
    use crate::connect::client::{ConnectServiceIdentity, install_service_identity};
    use crate::questions::QuestionsClient;
    use crate::vault::MembershipPurpose;
    use std::collections::BTreeSet;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    #[test]
    fn reloaded_questions_membership_never_sends_proofs_or_cached_tokens_without_current_service_trust()
     {
        let old = crate::net::NodeCertificate::generate("synthetic questions service").unwrap();
        let new =
            crate::net::NodeCertificate::generate("synthetic rotated questions service").unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!(
            "https://127.0.0.1:{}",
            listener.local_addr().unwrap().port()
        );
        let key = DeviceKey::generate().unwrap();
        // This is the persisted generic membership shape, not an account SessionKey.
        let membership = RelayMembership {
            relay_url: origin.clone(),
            team_id: "t_7k2m5q4x3c".to_owned(),
            device_id: 1,
            public_key: key.public_key().to_vec(),
            key_pkcs8: key.pkcs8().unwrap().clone(),
            purposes: BTreeSet::from([MembershipPurpose::Questions]),
            created_at: 1,
            pin: None,
            alt: Vec::new(),
        };
        let client = QuestionsClient::from_membership(&membership).unwrap();
        assert!(client.list(0, Duration::ZERO).is_err());
        listener.set_nonblocking(true).unwrap();
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock,
            "missing service trust must fail before even opening TCP"
        );
        listener.set_nonblocking(false).unwrap();
        let probe = listener.try_clone().unwrap();
        let old_config = crate::net::tls_front::server_config(&old.der, &old.key).unwrap();
        let new_config = crate::net::tls_front::server_config(&new.der, &new.key).unwrap();
        let server_origin = origin.clone();
        let server = std::thread::spawn(move || {
            let mut observed = Vec::new();
            for attempt in 0..5 {
                let (tcp, _) = listener.accept().unwrap();
                tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                tcp.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
                let config = if attempt == 4 {
                    new_config.clone()
                } else {
                    old_config.clone()
                };
                let mut stream =
                    rustls::StreamOwned::new(rustls::ServerConnection::new(config).unwrap(), tcp);
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    match stream.read(&mut byte) {
                        Ok(1) => head.push(byte[0]),
                        _ => break,
                    }
                }
                if head.is_empty() {
                    observed.push(Vec::new());
                    continue;
                }
                let length = String::from_utf8_lossy(&head)
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse::<usize>().unwrap())
                    })
                    .unwrap_or(0);
                let mut body = vec![0; length];
                stream.read_exact(&mut body).unwrap();
                head.extend_from_slice(&body);
                let result = match attempt {
                    0 => {
                        serde_json::json!({"origin": server_origin, "nonce": crate::sync::encode_b64u(&[8; 32])})
                    }
                    1 => {
                        serde_json::json!({"token": format!("apassy_acc_t_7k2m5q4x3c_{}", "ab".repeat(32)), "team_id": "t_7k2m5q4x3c", "device_id": 1, "expires_at": super::super::unix_now() + 300})
                    }
                    _ => serde_json::json!({"seq": 0, "questions": []}),
                };
                let body =
                    serde_json::to_vec(&serde_json::json!({"ok": true, "result": result})).unwrap();
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
                .unwrap();
                stream.write_all(&body).unwrap();
                stream.flush().unwrap();
                observed.push(head);
            }
            observed
        });
        install_service_identity(&ConnectServiceIdentity {
            origin: origin.clone(),
            leaf_sha256: old.pin.text(),
        })
        .unwrap();
        assert!(client.list(0, Duration::ZERO).unwrap().questions.is_empty());
        install_service_identity(&ConnectServiceIdentity {
            origin,
            leaf_sha256: new.pin.text(),
        })
        .unwrap();
        assert!(
            client.list(0, Duration::ZERO).is_err(),
            "cached bearer cannot use retired service identity"
        );
        assert!(client.list(0, Duration::ZERO).unwrap().questions.is_empty());
        let observed = server.join().unwrap();
        assert!(
            String::from_utf8_lossy(&observed[1]).contains("signature"),
            "normal membership proof path was exercised"
        );
        assert!(
            String::from_utf8_lossy(&observed[2]).contains("Authorization: Bearer apassy_acc_")
        );
        assert!(
            observed[3].is_empty(),
            "retired service receives zero HTTP/auth bytes"
        );
        assert!(!observed[4].is_empty());
        client.close();
        assert!(client.list(0, Duration::ZERO).is_err());
        probe.set_nonblocking(true).unwrap();
        assert_eq!(
            probe.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock,
            "cancelled membership opens no replacement socket"
        );
    }

    #[test]
    fn membership_policy_preserves_paired_node_pins_and_explicit_http_loopback() {
        let key = DeviceKey::generate().unwrap();
        let pin = crate::net::pin::Pin::of_certificate(b"synthetic paired node");
        let url =
            RelayUrl::parse_with_trust("https://127.0.0.1:9449", TlsTrust::Pinned(pin)).unwrap();
        let member =
            RelayMember::with_url(url, "t_7k2m5q4x3c", 1, key.pkcs8().unwrap().clone()).unwrap();
        assert_eq!(member.url().pin(), Some(pin));
        assert!(!member.url().is_private_service());
        let local = RelayMember::new(
            "http://127.0.0.1:9449",
            "t_7k2m5q4x3c",
            1,
            key.pkcs8().unwrap().clone(),
        )
        .unwrap();
        assert!(local.url().is_loopback());
        assert!(!local.url().is_private_service());
    }
}
