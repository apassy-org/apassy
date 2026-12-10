//! Candidate carrier attribution and narrow post-TLS public policy. Not mounted by
//! the production relay. All attribution is process-local and tied to live sockets.
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use super::auth;
use crate::secret::SecretString;
use ring::hmac;

pub const CLIENT: &str = "x-apassy-carrier-client";
pub const PROOF: &str = "x-apassy-carrier-client-mac";
const DOMAIN: &[u8] = b"apassy-connect carrier client v1\0";
const MAX_KEYS: usize = 4096;

#[derive(Default)]
pub(crate) struct Policy(Mutex<HashMap<(u8, String), (Instant, u32)>>);
impl Policy {
    fn take(&self, bucket: u8, key: String, limit: u32) -> bool {
        let mut table = self.0.lock().unwrap();
        table.retain(|_, (born, _)| born.elapsed() < Duration::from_secs(60));
        if !table.contains_key(&(bucket, key.clone())) && table.len() >= MAX_KEYS {
            return false;
        }
        let (_, count) = table.entry((bucket, key)).or_insert((Instant::now(), 0));
        if *count >= limit {
            return false;
        }
        *count += 1;
        true
    }
}

#[derive(Clone)]
pub(crate) struct Context {
    address: IpAddr,
    pub coarse: String,
    pub fine: String,
    policy: Arc<Policy>,
}
impl Context {
    pub fn from_edge(
        headers: &[(String, String)],
        secret: &SecretString,
        policy: Arc<Policy>,
    ) -> Option<Self> {
        let one = |name: &str| {
            let mut values = headers.iter().filter(|(n, _)| n.eq_ignore_ascii_case(name));
            let value = &values.next()?.1;
            if values.next().is_some() {
                None
            } else {
                Some(value.as_str())
            }
        };
        if !auth::edge_ok(secret, one("x-apassy-edge")) {
            return None;
        }
        let address_text = one(CLIENT)?;
        if address_text.len() > 45 {
            return None;
        }
        let address = address_text.parse::<IpAddr>().ok()?.to_canonical();
        let proof = one(PROOF)?;
        if proof.len() != 64 {
            return None;
        }
        let mut tag = [0; 32];
        for (byte, pair) in tag.iter_mut().zip(proof.as_bytes().chunks_exact(2)) {
            *byte = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
        }
        let key = hmac::Key::new(hmac::HMAC_SHA256, secret.expose().as_bytes());
        let mut message = DOMAIN.to_vec();
        message.extend_from_slice(address_text.as_bytes());
        hmac::verify(&key, &message, &tag).ok()?;
        let (fine, coarse) = match address {
            IpAddr::V4(v4) => {
                let a = v4.octets();
                (v4.to_string(), format!("{}.{}.{}.0/24", a[0], a[1], a[2]))
            }
            IpAddr::V6(v6) => {
                let a = v6.segments();
                (
                    format!("{:x}:{:x}:{:x}:{:x}::/64", a[0], a[1], a[2], a[3]),
                    format!("{:x}:{:x}:{:x}::/48", a[0], a[1], a[2]),
                )
            }
        };
        Some(Self {
            address,
            coarse,
            fine,
            policy,
        })
    }

    pub fn open_allowed(&self) -> bool {
        self.policy.take(0, self.fine.clone(), 20)
    }

    pub fn route_allowed(&self, method: &str, path: &str) -> bool {
        let path = path.split_once('?').map_or(path, |(path, _)| path);
        match (method, path) {
            ("POST", "/v1/account") => self.policy.take(1, self.fine.clone(), 5),
            ("POST", "/v1/account/challenge" | "/v1/account/token") => {
                self.policy.take(2, self.address.to_string(), 60)
            }
            ("GET", "/v1/account/list-authority") => self.policy.take(3, self.fine.clone(), 60),
            ("POST", "/v1/account/list-authority") => self.policy.take(4, self.fine.clone(), 60),
            _ => true,
        }
    }
}

/// Match the exact raw target (only the authority pagination query is allowed),
/// so unrelated queries, escaped paths and dot segments cannot
/// acquire another route's policy. Expanding this list needs corresponding guards.
pub(crate) fn supports(method: &str, path: &str) -> bool {
    if method == "GET"
        && let Some(after) = path.strip_prefix("/v1/account/list-authority?after=")
    {
        return after
            .parse::<u64>()
            .is_ok_and(|value| value.to_string() == after);
    }
    matches!(
        (method, path),
        (
            "GET",
            "/healthz" | "/v1/plans" | "/v1/account" | "/v1/account/list-authority"
        ) | (
            "POST",
            "/v1/account"
                | "/v1/account/challenge"
                | "/v1/account/token"
                | "/v1/account/list-authority"
        )
    )
}

type Key = (SocketAddr, SocketAddr);
fn key(source: SocketAddr, target: SocketAddr) -> Key {
    (
        SocketAddr::new(source.ip().to_canonical(), source.port()),
        SocketAddr::new(target.ip().to_canonical(), target.port()),
    )
}
fn table() -> &'static Mutex<HashMap<Key, Context>> {
    static TABLE: OnceLock<Mutex<HashMap<Key, Context>>> = OnceLock::new();
    TABLE.get_or_init(|| Mutex::new(HashMap::new()))
}
pub(crate) struct Entry(Key);
impl Drop for Entry {
    fn drop(&mut self) {
        table().lock().unwrap().remove(&self.0);
    }
}
pub(crate) fn register(source: SocketAddr, target: SocketAddr, context: Context) -> Entry {
    let key = key(source, target);
    table().lock().unwrap().insert(key, context);
    Entry(key)
}
pub(crate) fn lookup(source: SocketAddr, target: SocketAddr) -> Option<Context> {
    table().lock().unwrap().get(&key(source, target)).cloned()
}

#[cfg(test)]
pub(crate) fn fixture_headers(secret: &str, address: &str) -> Vec<(String, String)> {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    let mut message = DOMAIN.to_vec();
    message.extend_from_slice(address.as_bytes());
    vec![
        ("x-apassy-edge".into(), secret.into()),
        (CLIENT.into(), address.into()),
        (
            PROOF.into(),
            crate::sync_head::hex(hmac::sign(&key, &message).as_ref()),
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn request_attribution_survives_socket_registry_removal() {
        let secret = SecretString::new("synthetic-edge-secret-at-least-32-bytes".into());
        let context = Context::from_edge(
            &fixture_headers(secret.expose(), "192.0.2.9"),
            &secret,
            Arc::new(Policy::default()),
        )
        .unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let target = listener.local_addr().unwrap();
        let socket = std::net::TcpStream::connect(target).unwrap();
        let source = socket.local_addr().unwrap();
        let entry = register(source, target, context);
        let request_context = lookup(source, target).unwrap();
        drop(entry);
        assert!(lookup(source, target).is_none());
        // A body already delivered to the HTTP handler keeps its original proof
        // even when a TLS error/cancellation tears down the socket concurrently.
        assert_eq!(request_context.coarse, "192.0.2.0/24");
    }

    #[test]
    fn proof_duplicate_headers_prefixes_and_independent_budgets() {
        let secret = SecretString::new("synthetic-edge-secret-at-least-32-bytes".into());
        let headers = fixture_headers(secret.expose(), "2001:db8:0:1::12");
        let policy = Arc::new(Policy::default());
        let context = Context::from_edge(&headers, &secret, policy.clone()).unwrap();
        assert_eq!(context.fine, "2001:db8:0:1::/64");
        assert_eq!(context.coarse, "2001:db8:0::/48");
        let mut spoof = headers.clone();
        spoof[1].1 = "192.0.2.9".into();
        assert!(Context::from_edge(&spoof, &secret, policy.clone()).is_none());
        let mut duplicate = headers.clone();
        duplicate.push(headers[1].clone());
        assert!(Context::from_edge(&duplicate, &secret, policy.clone()).is_none());
        for _ in 0..5 {
            assert!(context.route_allowed("POST", "/v1/account"));
        }
        assert!(!context.route_allowed("POST", "/v1/account"));
        let other = Context::from_edge(
            &fixture_headers(secret.expose(), "2001:db8:0:1::13"),
            &secret,
            policy.clone(),
        )
        .unwrap();
        assert!(!other.route_allowed("POST", "/v1/account"));
        for _ in 0..60 {
            assert!(context.route_allowed("POST", "/v1/account/challenge"));
        }
        assert!(!context.route_allowed("POST", "/v1/account/token"));
        assert!(other.route_allowed("POST", "/v1/account/token"));
        assert!(!supports("POST", "/v1/account?query=1"));
        assert!(!supports("GET", "/v1/tunnel/node"));
    }
}
