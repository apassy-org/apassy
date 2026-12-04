//! The existing Swift companion wire over a host-provided TCP byte stream. The host
//! controls interface policy; Rust owns TLS and HTTP. No bearer or arbitrary route.
use super::*;

fn route(method: &str, path: &str) -> Option<&'static str> {
    let id = |s: &str| {
        !s.is_empty()
            && s.len() <= 128
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    match (method, path) {
        ("GET", "/v1/status" | "/v1/inbox") => Some("GET"),
        ("POST", "/v1/pair") => Some("POST"),
        ("DELETE", "/v1/device") => Some("DELETE"),
        ("GET", p) if p.strip_prefix("/v1/pair/").is_some_and(id) => Some("GET"),
        ("POST", p) => {
            let (prefix, rest) = if let Some(rest) = p.strip_prefix("/v1/runs/") {
                (true, rest)
            } else {
                (false, p.strip_prefix("/v1/access-requests/")?)
            };
            let (value, action) = rest.split_once('/')?;
            (id(value) && (action == "deny" || (prefix && action == "approve"))).then_some("POST")
        }
        _ => None,
    }
}

/// A single companion request on an already-open TCP pipe. `pipe` must connect to
/// `host:port` with the app's local-network/cellular policy. It carries TLS records
/// only. The strict pinned handshake completes before signed HTTP bytes are written.
/// The pipe must enforce its own total deadline and cancellation in addition to the
/// per-operation timeouts. No redirects, retries, credentials, or connection reuse.
#[allow(clippy::too_many_arguments)]
pub fn companion_exchange(
    host: &str,
    port: u16,
    pin: Pin,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: &[u8],
    pipe: Box<dyn TunnelPipe>,
) -> Result<(u16, Zeroizing<Vec<u8>>), HttpError> {
    let method = route(method, path).ok_or(HttpError::Protocol)?;
    if host.is_empty()
        || host.len() > 253
        || port == 0
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        || body.len() > 16 * 1024
        || (method != "POST" && !body.is_empty())
        || headers.len() > 6
    {
        return Err(HttpError::Protocol);
    }
    let mut request = Request::new(method, path.to_owned(), None);
    for (name, value) in headers {
        let canonical = match name.to_ascii_lowercase().as_str() {
            "content-type" if value == "application/json" => continue,
            "x-apassy-device" => "X-Apassy-Device",
            "x-apassy-time" => "X-Apassy-Time",
            "x-apassy-nonce" => "X-Apassy-Nonce",
            "x-apassy-signature" => "X-Apassy-Signature",
            "x-apassy-pair-proof" => "X-Apassy-Pair-Proof",
            _ => return Err(HttpError::Protocol),
        };
        if value.len() > 1024
            || !valid_header_text(value)
            || request.headers.iter().any(|(name, _)| *name == canonical)
        {
            return Err(HttpError::Protocol);
        }
        request.headers.push((canonical, value.clone()));
    }
    if !body.is_empty() {
        request.body = Body::Json(Zeroizing::new(body.to_vec()));
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    request.deadline = Some(deadline);
    // Companion permits any nonzero port, including 443; do not broaden RelayUrl's
    // node parsing rules or its local-route map to accommodate this separate wire.
    let url = RelayUrl {
        origin: format!("https://{host}:{port}"),
        destination: DestinationUrl::Https {
            host: host.to_owned(),
            port,
        },
        trust: TlsTrust::Pinned(pin),
        private_service: false,
        alternatives: Vec::new(),
        tunnel: None,
        dialer: None,
    };
    let head = request_head(&url, &request, true)?;
    let tls = TlsClient::pinned(&pin).map_err(|_| HttpError::Connect)?;
    pipe.set_read_timeout(Duration::from_secs(5))
        .map_err(|_| HttpError::Connect)?;
    pipe.set_write_timeout(Duration::from_secs(5))
        .map_err(|_| HttpError::Connect)?;
    let stream = handshake(
        tls.client_config(),
        host,
        CountingPipe { pipe, sent: 0 },
        true,
    )?;
    let mut conn = Conn::Tunnel(Box::new(stream));
    if !write_request(&mut conn, &head, &request, None)? {
        return Err(HttpError::Broken);
    }
    let start = first_bytes(&mut conn, deadline).map_err(|_| HttpError::Broken)?;
    let Head {
        status,
        headers,
        source,
        ..
    } = read_head(&mut conn, start, deadline, Some(deadline))?;
    let kind = body_kind(status, &headers)?;
    let mut reader = BodyReader {
        source,
        kind,
        chunk_left: 0,
        done: false,
    };
    Ok((status, read_limited(&mut reader, MAX_JSON_ANSWER)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::io::Cursor;

    struct Peer {
        tls: rustls::ServerConnection,
        wire: VecDeque<u8>,
        seen: Arc<Mutex<Vec<u8>>>,
        replied: bool,
    }
    impl Read for Peer {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            let mut wire = Vec::new();
            self.tls.write_tls(&mut wire)?;
            self.wire.extend(wire);
            let n = out.len().min(self.wire.len());
            if n == 0 {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            for byte in &mut out[..n] {
                *byte = self.wire.pop_front().unwrap();
            }
            Ok(n)
        }
    }
    impl Write for Peer {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            let mut cursor = Cursor::new(bytes);
            while cursor.position() < bytes.len() as u64 {
                self.tls.read_tls(&mut cursor)?;
                self.tls.process_new_packets().map_err(io::Error::other)?;
            }
            let mut plain = [0; 16384];
            while let Ok(n) = self.tls.reader().read(&mut plain) {
                if n == 0 {
                    break;
                }
                self.seen.lock().unwrap().extend_from_slice(&plain[..n]);
            }
            if !self.replied
                && self
                    .seen
                    .lock()
                    .unwrap()
                    .windows(4)
                    .any(|s| s == b"\r\n\r\n")
            {
                assert_eq!(
                    self.tls.negotiated_key_exchange_group().unwrap().name(),
                    rustls::NamedGroup::X25519MLKEM768
                );
                self.tls.writer().write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                )?;
                self.replied = true;
            }
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    impl TunnelPipe for Peer {
        fn set_read_timeout(&self, _: Duration) -> io::Result<()> {
            Ok(())
        }
        fn set_write_timeout(&self, _: Duration) -> io::Result<()> {
            Ok(())
        }
        fn closer(&self) -> Arc<dyn Fn() + Send + Sync> {
            Arc::new(|| {})
        }
    }
    fn peer(config: Arc<rustls::ServerConfig>) -> (Box<dyn TunnelPipe>, Arc<Mutex<Vec<u8>>>) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        (
            Box::new(Peer {
                tls: rustls::ServerConnection::new(config).unwrap(),
                wire: VecDeque::new(),
                seen: Arc::clone(&seen),
                replied: false,
            }),
            seen,
        )
    }

    #[test]
    fn ordinary_companion_exchange_authenticates_before_sending_signed_bytes() {
        let node = crate::net::NodeCertificate::generate("Synthetic companion").unwrap();
        let config = crate::net::tls_front::server_config(&node.der, &node.key).unwrap();
        let headers = vec![("X-Apassy-Device".to_owned(), "synthetic-device".to_owned())];
        let (pipe, seen) = peer(Arc::clone(&config));
        let answer = companion_exchange(
            "Mac.local",
            48620,
            node.pin,
            "GET",
            "/v1/status",
            &headers,
            b"",
            pipe,
        )
        .unwrap();
        assert_eq!(answer.0, 200);
        assert_eq!(&*answer.1, b"{}");
        let request = String::from_utf8(seen.lock().unwrap().clone()).unwrap();
        assert!(request.starts_with("GET /v1/status HTTP/1.1\r\n"));
        assert!(request.contains("X-Apassy-Device: synthetic-device\r\n"));
        assert!(!request.contains("Authorization:"));

        let (pipe, seen) = peer(config);
        assert_eq!(
            companion_exchange(
                "Mac.local",
                48620,
                Pin::of_certificate(b"wrong"),
                "GET",
                "/v1/status",
                &headers,
                b"",
                pipe
            )
            .unwrap_err(),
            HttpError::PinMismatch
        );
        assert!(seen.lock().unwrap().is_empty());
    }

    #[test]
    fn ordinary_companion_exchange_refuses_classical_identity_and_forbidden_authority() {
        let classical = crate::broker::http::test_support::test_tls_with_leaf(false);
        let (pipe, seen) = peer(Arc::clone(&classical.config));
        assert!(
            companion_exchange(
                "Mac.local",
                48620,
                Pin::of_certificate(&classical.leaf),
                "GET",
                "/v1/status",
                &[],
                b"",
                pipe
            )
            .is_err()
        );
        assert!(seen.lock().unwrap().is_empty());
        for headers in [
            vec![("Authorization".to_owned(), "Bearer synthetic".to_owned())],
            vec![(
                "X-Apassy-Device".to_owned(),
                "a\r\nAuthorization: secret".to_owned(),
            )],
        ] {
            let (pipe, seen) = peer(Arc::clone(&classical.config));
            assert_eq!(
                companion_exchange(
                    "Mac.local",
                    48620,
                    Pin::of_certificate(&classical.leaf),
                    "GET",
                    "/v1/status",
                    &headers,
                    b"",
                    pipe
                )
                .unwrap_err(),
                HttpError::Protocol
            );
            assert!(seen.lock().unwrap().is_empty());
        }
    }

    #[test]
    fn ordinary_companion_exchange_refuses_classical_kex_even_with_the_pinned_ml_dsa_key() {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        let node = crate::net::NodeCertificate::generate("Synthetic classical KEX").unwrap();
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
        let server = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(node.der)],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(node.key.to_vec())),
            )
            .unwrap();
        let (pipe, seen) = peer(Arc::new(server));
        assert!(
            companion_exchange(
                "Mac.local",
                48620,
                node.pin,
                "GET",
                "/v1/status",
                &[],
                b"",
                pipe
            )
            .is_err()
        );
        assert!(seen.lock().unwrap().is_empty());
    }

    #[test]
    fn only_companion_routes_are_accepted() {
        for (method, path) in [
            ("GET", "/v1/status"),
            ("GET", "/v1/inbox"),
            ("POST", "/v1/pair"),
            ("GET", "/v1/pair/abcd"),
            ("POST", "/v1/runs/abc-123/approve"),
            ("DELETE", "/v1/device"),
        ] {
            assert_eq!(route(method, path), Some(method));
        }
        for path in [
            "/v1/account",
            "/v1/runs/a/approve?x=1",
            "/v1/pair/../status",
            "/v1/access-requests/a/approve",
            "https://evil.test/v1/status",
        ] {
            assert!(route("POST", path).is_none());
        }
    }
}
