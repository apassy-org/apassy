//! Synthetic loopback carrier, real strict TLS, and real Connect account handlers.
//! No public deployment, Web PKI frontend, billing entitlement or device acceptance.
use apassy::broker::http::TlsClient;
use apassy::connect::{ConnectAccount, ConnectClient, MemoryKeyStore};
use apassy::net::{NodeCertificate, pin::Pin};
use apassy::sync::{HttpError, PinnedStreamTransport, TunnelPipe};
use apassy_relay::server::prelaunch_service::{CarrierOptions, Options, Service};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::hmac;
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const SECRET: &str = "synthetic-carrier-edge-secret-32-bytes";
fn headers(address: &str) -> Vec<(String, String)> {
    let key = hmac::Key::new(hmac::HMAC_SHA256, SECRET.as_bytes());
    let mac = hmac::sign(
        &key,
        format!("apassy-connect carrier client v1\0{address}").as_bytes(),
    );
    vec![
        ("x-apassy-edge".into(), SECRET.into()),
        ("x-apassy-carrier-client".into(), address.into()),
        (
            "x-apassy-carrier-client-mac".into(),
            mac.as_ref().iter().map(|b| format!("{b:02x}")).collect(),
        ),
    ]
}
fn exchange(origin: &str, headers: &[(String, String)], path: &str, body: Value) -> (u16, Value) {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(5)))
        .build()
        .into();
    let mut request = agent.post(format!("{origin}{path}"));
    for (name, value) in headers {
        request = request.header(name.as_str(), value.as_str());
    }
    let mut response = request.send(serde_json::to_vec(&body).unwrap()).unwrap();
    let status = response.status().as_u16();
    let value = serde_json::from_slice(&response.body_mut().read_to_vec().unwrap()).unwrap();
    (status, value)
}
struct Pipe {
    origin: String,
    headers: Vec<(String, String)>,
    session: Arc<Mutex<Option<String>>>,
    sequence: u64,
    received: VecDeque<u8>,
    eof: bool,
    read_timeout: Mutex<Duration>,
}
impl Pipe {
    fn new(origin: String, headers: Vec<(String, String)>) -> Self {
        Self {
            origin,
            headers,
            session: Arc::new(Mutex::new(None)),
            sequence: 0,
            received: VecDeque::new(),
            eof: false,
            read_timeout: Mutex::new(Duration::from_secs(5)),
        }
    }
    fn step(&mut self, data: &[u8]) -> io::Result<()> {
        let session = {
            let mut session = self.session.lock().unwrap();
            if session.is_none() {
                let (status, result) = exchange(
                    &self.origin,
                    &self.headers,
                    "/v1/tls-carrier",
                    json!({"version":1}),
                );
                assert_eq!(status, 201);
                *session = Some(result["session"].as_str().unwrap().into());
            }
            session.clone().unwrap()
        };
        let body = json!({"version":1,"session":session,"sequence":self.sequence,
            "send_b64u":URL_SAFE_NO_PAD.encode(data),"receive_max":65536,"wait_ms":1000});
        let (status, result) = exchange(
            &self.origin,
            &self.headers,
            "/v1/tls-carrier/step",
            body.clone(),
        );
        if status != 200 {
            return Err(io::Error::other(format!("carrier status {status}")));
        }
        // Retry each completed step: the same ciphertext is not written twice.
        assert_eq!(
            exchange(&self.origin, &self.headers, "/v1/tls-carrier/step", body),
            (status, result.clone())
        );
        self.sequence += 1;
        self.eof = result["eof"].as_bool().unwrap();
        self.received.extend(
            URL_SAFE_NO_PAD
                .decode(result["received_b64u"].as_str().unwrap())
                .unwrap(),
        );
        Ok(())
    }
}
impl Read for Pipe {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        let deadline = Instant::now() + *self.read_timeout.lock().unwrap();
        while self.received.is_empty() && !self.eof {
            if Instant::now() >= deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            self.step(&[])?;
        }
        let n = bytes.len().min(self.received.len());
        for byte in &mut bytes[..n] {
            *byte = self.received.pop_front().unwrap();
        }
        Ok(n)
    }
}
impl Write for Pipe {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let n = bytes.len().min(65536);
        self.step(&bytes[..n])?;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
impl TunnelPipe for Pipe {
    fn set_read_timeout(&self, timeout: Duration) -> io::Result<()> {
        *self.read_timeout.lock().unwrap() = timeout;
        Ok(())
    }
    fn set_write_timeout(&self, _: Duration) -> io::Result<()> {
        Ok(())
    }
    fn closer(&self) -> Arc<dyn Fn() + Send + Sync> {
        let session = self.session.clone();
        let origin = self.origin.clone();
        let headers = self.headers.clone();
        Arc::new(move || {
            if let Some(session) = session.lock().unwrap().take() {
                let agent: ureq::Agent = ureq::Agent::config_builder()
                    .http_status_as_error(false)
                    .timeout_global(Some(Duration::from_secs(5)))
                    .build()
                    .into();
                let mut request = agent
                    .delete(format!("{origin}/v1/tls-carrier"))
                    .force_send_body();
                for (name, value) in &headers {
                    request = request.header(name.as_str(), value.as_str());
                }
                let _ = request
                    .send(serde_json::to_vec(&json!({"version":1,"session":session})).unwrap());
            }
        })
    }
}
impl Drop for Pipe {
    fn drop(&mut self) {
        self.closer()();
    }
}
struct Transport {
    origin: String,
    pin: Pin,
    carrier: String,
}
impl PinnedStreamTransport for Transport {
    fn open(&self, origin: &str, pin: Pin, _: Duration) -> Result<Box<dyn TunnelPipe>, HttpError> {
        if origin != self.origin || pin != self.pin {
            return Err(HttpError::Connect);
        }
        Ok(Box::new(Pipe::new(
            self.carrier.clone(),
            headers("192.0.2.9"),
        )))
    }
}
fn raw(
    service: &Service,
    carrier: &str,
    address: &str,
    method: &str,
    path: &str,
    extra: &str,
) -> u16 {
    raw_sized(service, carrier, address, method, path, extra, None)
}
fn raw_sized(
    service: &Service,
    carrier: &str,
    address: &str,
    method: &str,
    path: &str,
    extra: &str,
    declared: Option<usize>,
) -> u16 {
    let pin = apassy::net::pin::parse(&service.identity.leaf_sha256).unwrap();
    let client = TlsClient::pinned(&pin).unwrap();
    let connection = rustls::ClientConnection::new(
        client.client_config(),
        "carrier-inner.example.test".try_into().unwrap(),
    )
    .unwrap();
    let mut stream =
        rustls::StreamOwned::new(connection, Pipe::new(carrier.into(), headers(address)));
    let body = if method == "POST" { "{}" } else { "" };
    write!(stream, "{method} {path} HTTP/1.1\r\nHost: carrier-inner.example.test\r\nConnection: close\r\nContent-Length: {}\r\n{extra}\r\n{body}", declared.unwrap_or(body.len())).unwrap();
    stream.flush().unwrap();
    assert_eq!(
        stream.conn.negotiated_key_exchange_group().unwrap().name(),
        rustls::NamedGroup::X25519MLKEM768
    );
    let mut status = Vec::new();
    let mut byte = [0];
    while !status.ends_with(b"\r\n") {
        stream.read_exact(&mut byte).unwrap();
        status.push(byte[0]);
    }
    String::from_utf8(status)
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap()
}

#[test]
fn guarded_carrier_runs_account_flow_and_enforces_inner_policy_and_outer_attribution() {
    let dir = tempfile::tempdir().unwrap();
    let certificate = NodeCertificate::generate("synthetic carrier identity").unwrap();
    let entitlement = NodeCertificate::generate("synthetic isolated entitlement").unwrap();
    for (name, value) in [
        ("service.der", certificate.der.as_slice()),
        ("service.pk8", certificate.key.as_slice()),
        ("entitlement.pk8", entitlement.key.as_slice()),
        ("edge", SECRET.as_bytes()),
    ] {
        fs::write(dir.path().join(name), value).unwrap();
        fs::set_permissions(dir.path().join(name), fs::Permissions::from_mode(0o600)).unwrap();
    }
    let options = Options {
        v: 1,
        data_dir: dir.path().join("data"),
        origin: "https://carrier-inner.example.test".into(),
        listen: "127.0.0.1:0".parse().unwrap(),
        certificate_der: dir.path().join("service.der"),
        private_key_pkcs8: dir.path().join("service.pk8"),
        entitlement_key_pkcs8: dir.path().join("entitlement.pk8"),
        carrier: Some(CarrierOptions {
            listen: "127.0.0.1:0".parse().unwrap(),
            edge_secret_file: dir.path().join("edge"),
        }),
    };
    options.initialize().unwrap();
    let service = Service::start(&options).unwrap();
    let carrier = format!("http://{}", service.carrier_addr.unwrap());
    apassy::connect::client::install_service_identity(&service.identity).unwrap();
    assert!(apassy::sync::set_pinned_stream_transport(Box::new(
        Transport {
            origin: options.origin.clone(),
            pin: certificate.pin,
            carrier: carrier.clone(),
        }
    )));
    let (mut account, _) = ConnectAccount::create(
        ConnectClient::new(&options.origin).unwrap(),
        &MemoryKeyStore::new(),
        &dir.path().join("account.json"),
        "Synthetic carrier account",
        "Synthetic client",
    )
    .unwrap();
    assert_eq!(
        account.view().unwrap().account_id,
        account.state().account_id
    );
    assert_eq!(
        raw(&service, &carrier, "192.0.2.10", "GET", "/v1/account", ""),
        401
    );
    assert_eq!(
        raw(&service, &carrier, "192.0.2.10", "GET", "/healthz", ""),
        200
    );
    assert_eq!(
        raw_sized(
            &service,
            &carrier,
            "192.0.2.10",
            "POST",
            "/v1/account/token",
            "",
            Some(65_537)
        ),
        413
    );
    assert_eq!(
        raw_sized(
            &service,
            &carrier,
            "192.0.2.10",
            "GET",
            "/v1/account",
            "",
            Some(1)
        ),
        413
    );
    for path in [
        "/internal/push",
        "/v1/tunnel/node",
        "/v1/account/recover",
        "/v1/account?x=1",
        "/v1/sync/snapshot",
    ] {
        assert_eq!(
            raw(&service, &carrier, "192.0.2.10", "GET", path, ""),
            404,
            "{path}"
        );
    }
    for extra in [
        "X-Apassy-Edge: fake\r\n",
        "X-Apassy-Client-Prefix: 203.0.113.0/24\r\n",
        "CF-Connecting-IP: 203.0.113.9\r\n",
        "X-Forwarded-For: 203.0.113.9\r\n",
    ] {
        assert_eq!(
            raw(
                &service,
                &carrier,
                "192.0.2.10",
                "GET",
                "/v1/account",
                extra
            ),
            400
        );
    }
    for _ in 0..5 {
        assert_eq!(
            raw(
                &service,
                &carrier,
                "2001:db8:1:2::1",
                "POST",
                "/v1/account",
                ""
            ),
            400
        );
    }
    assert_eq!(
        raw(
            &service,
            &carrier,
            "2001:db8:1:2::2",
            "POST",
            "/v1/account",
            ""
        ),
        429
    );
    assert_eq!(
        raw(
            &service,
            &carrier,
            "2001:db8:1:3::1",
            "POST",
            "/v1/account",
            ""
        ),
        400
    );
    assert_eq!(
        exchange(&carrier, &[], "/v1/tls-carrier", json!({"version":1})).0,
        403
    );
    let mut spoof = headers("192.0.2.1");
    spoof[1].1 = "203.0.113.9".into();
    assert_eq!(
        exchange(&carrier, &spoof, "/v1/tls-carrier", json!({"version":1})).0,
        403
    );
    let (_, opened) = exchange(
        &carrier,
        &headers("198.51.100.1"),
        "/v1/tls-carrier",
        json!({"version":1}),
    );
    assert_eq!(
        exchange(
            &carrier,
            &headers("198.51.100.2"),
            "/v1/tls-carrier/step",
            json!({"version":1,
        "session":opened["session"],"sequence":0,"send_b64u":"","receive_max":1,"wait_ms":1})
        )
        .0,
        404
    );
    service.stop();
}
