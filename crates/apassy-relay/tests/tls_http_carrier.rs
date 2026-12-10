//! Synthetic loopback HTTP carrier + real strict Rustls handshake + HTTP request.
//! This is not a Watch device, HTTPS frontend, or production topology acceptance.
use apassy::broker::http::TlsClient;
use apassy::net::{certificate::NodeCertificate, tls_front};
use apassy_relay::server::tls_carrier::{PATH, STEP_PATH, StagedCarrier, StagingServer};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use std::io::{self, Read, Write};
use std::net::TcpListener;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;

fn decode(body: &mut ureq::Body) -> io::Result<Value> {
    serde_json::from_slice(&body.read_to_vec().map_err(io::Error::other)?).map_err(io::Error::other)
}

struct CarrierPipe {
    origin: String,
    agent: ureq::Agent,
    session: String,
    sequence: u64,
    received: std::collections::VecDeque<u8>,
    sent: u64,
    read: u64,
}
impl CarrierPipe {
    fn open(origin: String) -> Self {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .into();
        let answer: Value = decode(
            agent
                .post(format!("{origin}{PATH}"))
                .header("Content-Type", "application/json")
                .send(serde_json::to_vec(&json!({"version":1})).unwrap())
                .unwrap()
                .body_mut(),
        )
        .unwrap();
        Self {
            origin,
            agent,
            session: answer["session"].as_str().unwrap().to_owned(),
            sequence: 0,
            received: Default::default(),
            sent: 0,
            read: 0,
        }
    }
    fn step(&mut self, data: &[u8], wait: u64) -> io::Result<()> {
        assert!(
            !data
                .windows(b"synthetic-only".len())
                .any(|part| part == b"synthetic-only"),
            "application bearer escaped inner TLS"
        );
        let input = serde_json::to_vec(
            &json!({"version":1,"session":self.session,"sequence":self.sequence,
            "send_b64u":URL_SAFE_NO_PAD.encode(data),"receive_max":65536,"wait_ms":wait}),
        )
        .unwrap();
        let mut response = self
            .agent
            .post(format!("{}{STEP_PATH}", self.origin))
            .header("Content-Type", "application/json")
            .send(input.clone())
            .map_err(io::Error::other)?;
        assert_eq!(response.status().as_u16(), 200);
        let value = decode(response.body_mut())?;
        // Retry the exact same HTTP operation after its response: no second write or read.
        let duplicate = decode(
            self.agent
                .post(format!("{}{STEP_PATH}", self.origin))
                .header("Content-Type", "application/json")
                .send(input)
                .map_err(io::Error::other)?
                .body_mut(),
        )?;
        assert_eq!(value, duplicate);
        assert_eq!(value["sequence"], self.sequence);
        self.sequence += 1;
        let bytes = URL_SAFE_NO_PAD
            .decode(value["received_b64u"].as_str().unwrap())
            .unwrap();
        self.sent += data.len() as u64;
        self.read += bytes.len() as u64;
        assert_eq!(value["sent_total"], self.sent);
        assert_eq!(value["received_total"], self.read);
        self.received.extend(bytes);
        Ok(())
    }
}
impl Read for CarrierPipe {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        if self.received.is_empty() {
            self.step(&[], 1000)?;
        }
        let n = bytes.len().min(self.received.len());
        for byte in &mut bytes[..n] {
            *byte = self.received.pop_front().unwrap();
        }
        if n == 0 {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(n)
    }
}
impl Write for CarrierPipe {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let n = data.len().min(65536);
        self.step(&data[..n], 1)?;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn actual_strict_tls_http_request_survives_duplicate_carrier_steps() {
    let identity = NodeCertificate::generate("synthetic carrier endpoint").unwrap();
    let config = tls_front::server_config(&identity.der, &identity.key).unwrap();
    let tls = TlsClient::pinned(&identity.pin).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = listener.local_addr().unwrap();
    let target = std::thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut stream =
            rustls::StreamOwned::new(rustls::ServerConnection::new(config).unwrap(), socket);
        let mut request = Vec::new();
        let mut byte = [0; 1];
        while !request.ends_with(b"\r\n\r\n") {
            stream.read_exact(&mut byte).unwrap();
            request.push(byte[0]);
            assert!(request.len() < 4096);
        }
        assert_eq!(
            stream.conn.negotiated_key_exchange_group().unwrap().name(),
            rustls::NamedGroup::X25519MLKEM768
        );
        assert_eq!(request, b"GET /v1/me HTTP/1.1\r\nHost: synthetic.invalid\r\nAuthorization: Bearer synthetic-only\r\nConnection: close\r\n\r\n");
        stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}",
            )
            .unwrap();
        stream.flush().unwrap();
    });
    let server = StagingServer::bind("127.0.0.1:0".parse().unwrap(), endpoint).unwrap();
    let origin = format!("http://{}", server.address());
    let stop = Arc::new(AtomicBool::new(false));
    let worker_stop = stop.clone();
    let server_thread = std::thread::spawn(move || server.serve(&worker_stop).unwrap());
    let pipe = CarrierPipe::open(origin);
    let connection =
        rustls::ClientConnection::new(tls.client_config(), "synthetic.invalid".try_into().unwrap())
            .unwrap();
    let mut stream = rustls::StreamOwned::new(connection, pipe);
    stream.write_all(b"GET /v1/me HTTP/1.1\r\nHost: synthetic.invalid\r\nAuthorization: Bearer synthetic-only\r\nConnection: close\r\n\r\n").unwrap();
    stream.flush().unwrap();
    let mut response = vec![0; 69];
    let expected =
        b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}";
    response.resize(expected.len(), 0);
    stream.read_exact(&mut response).unwrap();
    assert_eq!(response, expected);
    target.join().unwrap();
    stop.store(true, Ordering::Release);
    server_thread.join().unwrap();
}

#[test]
fn outer_credentials_and_target_selection_are_rejected_without_connecting() {
    let carrier = StagedCarrier::new("127.0.0.1:9".parse().unwrap()).unwrap();
    for name in [
        "Authorization",
        "Proxy-Authorization",
        "Cookie",
        "Origin",
        "Upgrade",
        "X-Apassy-Edge",
    ] {
        assert_eq!(
            carrier
                .handle(
                    "POST",
                    PATH,
                    &[(name.into(), "synthetic".into())],
                    br#"{"version":1}"#
                )
                .status,
            400
        );
    }
    assert_eq!(
        carrier
            .handle(
                "POST",
                PATH,
                &[],
                br#"{"version":1,"target":"https://external.invalid"}"#
            )
            .status,
        400
    );
    assert_eq!(
        carrier
            .handle("CONNECT", "external.invalid:443", &[], &[])
            .status,
        404
    );
    assert!(StagedCarrier::new("192.0.2.1:443".parse().unwrap()).is_err());
    assert!(
        StagingServer::bind("0.0.0.0:0".parse().unwrap(), "127.0.0.1:9".parse().unwrap()).is_err()
    );
}

#[test]
fn changed_duplicate_closes_stream_and_cancellation_is_idempotent() {
    let target = TcpListener::bind("127.0.0.1:0").unwrap();
    let carrier = StagedCarrier::new(target.local_addr().unwrap()).unwrap();
    let opened = carrier.handle("POST", PATH, &[], br#"{"version":1}"#);
    assert_eq!(opened.status, 201);
    let session: Value = serde_json::from_slice(&opened.body).unwrap();
    let (mut socket, _) = target.accept().unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut step = json!({"version":1,"session":session["session"],"sequence":0,
        "send_b64u":URL_SAFE_NO_PAD.encode(b"one write"),"receive_max":65536,"wait_ms":1});
    let response = carrier.handle("POST", STEP_PATH, &[], &serde_json::to_vec(&step).unwrap());
    assert_eq!(response.status, 200);
    assert_eq!(
        response,
        carrier.handle("POST", STEP_PATH, &[], &serde_json::to_vec(&step).unwrap())
    );
    let mut read = [0; 9];
    socket.read_exact(&mut read).unwrap();
    assert_eq!(&read, b"one write");
    step["send_b64u"] = json!(URL_SAFE_NO_PAD.encode(b"second write"));
    assert_eq!(
        carrier
            .handle("POST", STEP_PATH, &[], &serde_json::to_vec(&step).unwrap())
            .status,
        409
    );
    assert_eq!(socket.read(&mut read).unwrap(), 0);
    let close = serde_json::to_vec(&json!({"version":1,"session":session["session"]})).unwrap();
    for _ in 0..2 {
        assert_eq!(carrier.handle("DELETE", PATH, &[], &close).status, 204);
    }
}
