//! Explicit, isolated Connect staging service. Never started by the production binary.
//! TLS and HTTP parsing are the existing implementations; this module supplies only
//! bounded loopback acceptance, offline identity loading and a restricted HTTP scope.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use apassy::connect::client::ConnectServiceIdentity;
use apassy::net::pin::Pin;
use apassy::net::tls_front::{self, FrontLimits};
use serde::Deserialize;
use zeroize::Zeroizing;

use super::{Relay, RunningRelay, http::Scope};
use crate::config::{
    ConnectConfig, ConnectSigningKey, EdgeMode, Limits, RelayConfig, RelayMode, UpstreamOptions,
};
use crate::error::{RelayError, RelayResult};
use crate::secret::SecretString;

const MARKER: &str = "apassy-isolated-prelaunch-v1";
const MAX_FILE: u64 = 64 * 1024;
const MAX_CONNECTIONS: usize = 16;

/// Dedicated operator file; no production environment or credentials are inherited.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Options {
    pub v: u32,
    pub data_dir: PathBuf,
    pub origin: String,
    pub listen: SocketAddr,
    pub certificate_der: PathBuf,
    pub private_key_pkcs8: PathBuf,
    pub entitlement_key_pkcs8: PathBuf,
    #[serde(default)]
    pub carrier: Option<CarrierOptions>,
}

/// Opt-in isolated edge adapter, never loaded by the production binary.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CarrierOptions {
    pub listen: SocketAddr,
    pub edge_secret_file: PathBuf,
}

fn invalid(message: &str) -> RelayError {
    RelayError::invalid(message)
}

fn read_file(path: &Path, private: bool) -> RelayResult<Zeroizing<Vec<u8>>> {
    let metadata =
        fs::symlink_metadata(path).map_err(|_| invalid("Cannot inspect a staging input file."))?;
    if !metadata.is_file()
        || metadata.len() > MAX_FILE
        || (private && metadata.permissions().mode() & 0o077 != 0)
    {
        return Err(invalid(
            "Staging inputs must be bounded regular files; private keys must have mode 0600 or stricter.",
        ));
    }
    let file = File::open(path).map_err(|_| invalid("Cannot read a staging input file."))?;
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(MAX_FILE + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| invalid("Cannot read a staging input file."))?;
    if bytes.len() as u64 > MAX_FILE {
        return Err(invalid("Staging input exceeds its size limit."));
    }
    Ok(bytes)
}

impl Options {
    pub fn from_file(path: &Path) -> RelayResult<Self> {
        if !path.is_absolute() {
            return Err(invalid("The staging configuration path must be absolute."));
        }
        let options: Self = serde_json::from_slice(&read_file(path, false)?)
            .map_err(|_| invalid("The isolated staging configuration is not valid."))?;
        options.check()?;
        Ok(options)
    }

    fn check(&self) -> RelayResult<()> {
        let url = apassy::sync::RelayUrl::parse(&self.origin)
            .map_err(|_| invalid("The staging origin must be a canonical HTTPS origin."))?;
        if self.v != 1
            || url.is_loopback()
            || url.as_str() != self.origin
            || self.origin == apassy::connect::DEFAULT_CONNECT_URL
            || !self.listen.ip().to_canonical().is_loopback()
        {
            return Err(invalid(
                "Use profile v1, a separate canonical HTTPS origin and a loopback-only TLS bind.",
            ));
        }
        if [
            &self.data_dir,
            &self.certificate_der,
            &self.private_key_pkcs8,
            &self.entitlement_key_pkcs8,
        ]
        .iter()
        .any(|path| !path.is_absolute())
        {
            return Err(invalid("All staging file paths must be absolute."));
        }
        if let Some(carrier) = &self.carrier
            && (!carrier.listen.ip().to_canonical().is_loopback()
                || !carrier.edge_secret_file.is_absolute())
        {
            return Err(invalid(
                "The carrier requires a loopback bind and an absolute private edge-secret file.",
            ));
        }
        Ok(())
    }

    fn identity(&self) -> RelayResult<(Arc<rustls::ServerConfig>, ConnectServiceIdentity)> {
        self.check()?;
        let certificate = read_file(&self.certificate_der, false)?;
        let key = read_file(&self.private_key_pkcs8, true)?;
        let tls = tls_front::server_config(&certificate, &key)
            .map_err(|_| invalid("The staging service requires a matching ML-DSA-65 DER leaf and PKCS#8 private key."))?;
        let identity = ConnectServiceIdentity {
            origin: self.origin.clone(),
            leaf_sha256: Pin::of_certificate(&certificate).text(),
        };
        Ok((tls, identity))
    }

    /// Public provisioning output only. No secret is printed or generated.
    pub fn provisioned_identity(&self) -> RelayResult<ConnectServiceIdentity> {
        self.identity().map(|(_, identity)| identity)
    }

    fn relay_config(&self) -> RelayResult<RelayConfig> {
        let signing_key =
            ConnectSigningKey::from_file_bytes(&read_file(&self.entitlement_key_pkcs8, true)?)?;
        Ok(RelayConfig {
            data_dir: self.data_dir.clone(),
            listen: "127.0.0.1:0".parse().expect("literal loopback"),
            public_listen: None,
            tailnet_listen: None,
            tailnet_agents: false,
            public_url: self.origin.clone(),
            public_origins: Vec::new(),
            sign_in_origins: Vec::new(),
            edge: EdgeMode::Off,
            master_key: SecretString::new(String::new()),
            session_ttl_secs: 300,
            approval_timeout_secs: 60,
            upstream: UpstreamOptions::default(),
            limits: Limits::default(),
            request_read_timeout: Duration::from_secs(30),
            request_handle_timeout: Duration::from_secs(90),
            backup_dir: self.data_dir.join("backups"),
            push: None,
            team_vaults: false,
            questions_to_approvers: false,
            connect_teams_per_day: 0,
            connect_teams_max: 0,
            connect_sync_bytes: 0,
            free_connect: false,
            auth_limiter: true,
            operator_socket: false,
            oauth: None,
            connect: ConnectConfig {
                mode: RelayMode::Connect,
                accounts: true,
                signing_key: Some(signing_key),
                accounts_per_day: 20,
                accounts_max: 100,
                site_url: self.origin.clone(),
                ..ConnectConfig::default()
            },
        })
    }

    /// Initialize only a brand-new staging directory. Never opens an existing relay.
    pub fn initialize(&self) -> RelayResult<()> {
        self.identity()?;
        let config = self.relay_config()?;
        fs::DirBuilder::new().mode(0o700).create(&self.data_dir)
            .map_err(|_| invalid("Initialization requires a new staging directory; existing directories are refused."))?;
        let mut marker = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(self.data_dir.join(MARKER))
            .map_err(|_| invalid("Cannot mark the staging directory."))?;
        marker
            .write_all(self.origin.as_bytes())
            .and_then(|_| marker.sync_all())
            .map_err(|_| invalid("Cannot persist the staging marker."))?;
        Relay::init_empty(&config)
    }

    fn check_marker(&self) -> RelayResult<()> {
        let meta = fs::symlink_metadata(&self.data_dir)
            .map_err(|_| invalid("Initialize a separate staging directory first."))?;
        if !meta.is_dir()
            || meta.permissions().mode() & 0o077 != 0
            || read_file(&self.data_dir.join(MARKER), true)?.as_slice() != self.origin.as_bytes()
        {
            return Err(invalid(
                "The private staging directory marker does not bind this origin.",
            ));
        }
        Ok(())
    }
}

/// A staging listener. Drop/stop closes TLS streams and the restricted application.
pub struct Service {
    pub addr: SocketAddr,
    pub identity: ConnectServiceIdentity,
    pub carrier_addr: Option<SocketAddr>,
    carrier: Option<JoinHandle<()>>,
    stop: Arc<AtomicBool>,
    accept: Option<JoinHandle<()>>,
    relay: Option<RunningRelay>,
}

impl Service {
    pub fn start(options: &Options) -> RelayResult<Self> {
        options.check()?;
        let listener = TcpListener::bind(options.listen)
            .map_err(|_| invalid("Cannot bind the staging TLS listener."))?;
        Self::start_bound(options, listener)
    }

    fn start_bound(options: &Options, listener: TcpListener) -> RelayResult<Self> {
        let (tls, identity) = options.identity()?;
        options.check_marker()?;
        listener
            .set_nonblocking(true)
            .map_err(|_| invalid("Cannot configure the staging TLS listener."))?;
        let addr = listener
            .local_addr()
            .map_err(|_| invalid("Cannot read staging listener address."))?;
        let carrier_secret = options
            .carrier
            .as_ref()
            .map(|carrier| {
                let bytes = read_file(&carrier.edge_secret_file, true)?;
                let text = std::str::from_utf8(&bytes)
                    .map_err(|_| invalid("The carrier edge secret must be UTF-8."))?;
                if text.len() < crate::config::MIN_EDGE_SECRET_BYTES
                    || text
                        .bytes()
                        .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
                {
                    return Err(invalid(
                        "The carrier edge secret must contain at least 32 bytes and no whitespace.",
                    ));
                }
                Ok(SecretString::new(text.to_owned()))
            })
            .transpose()?;
        let guarded = carrier_secret.is_some();
        let relay = Relay::start_scoped(
            options.relay_config()?,
            if guarded {
                Scope::CarrierConnect
            } else {
                Scope::PrelaunchConnect
            },
        )?;
        let target = relay.addr;
        let stop = Arc::new(AtomicBool::new(false));
        let stopping = Arc::clone(&stop);
        let accept = thread::Builder::new()
            .name("apassy-staging-tls".to_owned())
            .spawn(move || {
                let mut workers: Vec<(JoinHandle<()>, TcpStream)> = Vec::new();
                while !stopping.load(Ordering::SeqCst) {
                    let mut index = 0;
                    while index < workers.len() {
                        if workers[index].0.is_finished() {
                            let (worker, _) = workers.swap_remove(index);
                            let _ = worker.join();
                        } else {
                            index += 1;
                        }
                    }
                    match listener.accept() {
                        Ok((socket, peer)) => {
                            if !peer.ip().to_canonical().is_loopback()
                                || workers.len() >= MAX_CONNECTIONS
                            {
                                continue;
                            }
                            // BSD sockets inherit O_NONBLOCK from the accepting
                            // listener. The existing TLS pump uses bounded blocking
                            // reads; normalize this exactly as the node front does.
                            if socket.set_nonblocking(false).is_err() {
                                continue;
                            }
                            let Ok(closer) = socket.try_clone() else {
                                continue;
                            };
                            let config = Arc::clone(&tls);
                            let stop = Arc::clone(&stopping);
                            let limits = FrontLimits {
                                handshake: Duration::from_secs(10),
                                idle: Duration::from_secs(90),
                                ..FrontLimits::default()
                            };
                            if let Ok(worker) = thread::Builder::new()
                                .name("apassy-staging-connection".to_owned())
                                .spawn(move || {
                                    if guarded {
                                        tls_front::serve_connection_registered(
                                            socket,
                                            config,
                                            target,
                                            limits,
                                            &stop,
                                            |source, backend| {
                                                // Carrier registration precedes the first TLS byte.
                                                // A direct loopback caller has no such entry.
                                                super::connect_ingress::lookup(peer, addr).map(
                                                    |context| {
                                                        super::connect_ingress::register(
                                                            source, backend, context,
                                                        )
                                                    },
                                                )
                                            },
                                        );
                                    } else {
                                        tls_front::serve_connection(
                                            socket, config, target, limits, &stop,
                                        );
                                    }
                                })
                            {
                                workers.push((worker, closer));
                            }
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(25))
                        }
                        Err(_) => break,
                    }
                }
                for (_, socket) in &workers {
                    let _ = socket.shutdown(Shutdown::Both);
                }
                for (worker, _) in workers {
                    let _ = worker.join();
                }
            });
        match accept {
            Ok(accept) => {
                let mut service = Self {
                    addr,
                    identity,
                    carrier_addr: None,
                    carrier: None,
                    stop,
                    accept: Some(accept),
                    relay: Some(relay),
                };
                if let (Some(carrier), Some(secret)) = (&options.carrier, carrier_secret) {
                    let server = super::tls_carrier::StagingServer::bind_authenticated(
                        carrier.listen,
                        addr,
                        secret,
                    )
                    .map_err(|_| invalid("Cannot bind the isolated carrier."))?;
                    service.carrier_addr = Some(server.address());
                    let stop = service.stop.clone();
                    service.carrier = Some(
                        thread::Builder::new()
                            .name("apassy-carrier".into())
                            .spawn(move || {
                                let _ = server.serve(&stop);
                            })
                            .map_err(|_| invalid("Cannot start the isolated carrier."))?,
                    );
                }
                Ok(service)
            }
            Err(_) => {
                relay.stop();
                Err(invalid("Cannot start the staging TLS listener."))
            }
        }
    }

    pub fn stop(mut self) {
        self.finish();
    }

    fn finish(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(carrier) = self.carrier.take() {
            let _ = carrier.join();
        }
        if let Some(accept) = self.accept.take() {
            let _ = accept.join();
        }
        if let Some(relay) = self.relay.take() {
            relay.stop();
        }
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        self.finish();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use apassy::broker::http::TlsClient;
    use apassy::connect::{ConnectAccount, ConnectClient, MemoryKeyStore};

    fn inputs(dir: &Path, listen: SocketAddr) -> Options {
        let service = apassy::net::NodeCertificate::generate("synthetic staging service").unwrap();
        let entitlement =
            apassy::net::NodeCertificate::generate("synthetic staging entitlement").unwrap();
        let cert_path = dir.join("service.der");
        let key_path = dir.join("service.pk8");
        let entitlement_path = dir.join("entitlement.pk8");
        fs::write(&cert_path, &service.der).unwrap();
        fs::write(&key_path, &*service.key).unwrap();
        fs::write(&entitlement_path, &*entitlement.key).unwrap();
        for path in [&key_path, &entitlement_path] {
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        Options {
            v: 1,
            data_dir: dir.join("isolated-data"),
            origin: format!("https://{listen}"),
            listen,
            certificate_der: cert_path,
            private_key_pkcs8: key_path,
            entitlement_key_pkcs8: entitlement_path,
            carrier: None,
        }
    }

    fn request(service: &Service, path: &str, headers: &str, body: Option<&[u8]>) -> u16 {
        let pin = apassy::net::pin::parse(&service.identity.leaf_sha256).unwrap();
        let tls = TlsClient::pinned(&pin).unwrap();
        let tcp = TcpStream::connect(service.addr).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        tcp.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
        let connection = rustls::ClientConnection::new(
            tls.client_config(),
            rustls::pki_types::ServerName::try_from("127.0.0.1")
                .unwrap()
                .to_owned(),
        )
        .unwrap();
        let mut stream = rustls::StreamOwned::new(connection, tcp);
        let method = if body.is_some() { "POST" } else { "GET" };
        write!(stream, "{method} {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nContent-Length: {}\r\n{headers}\r\n", service.identity.origin.strip_prefix("https://").unwrap(), body.map_or(0, <[u8]>::len)).unwrap();
        if let Some(body) = body {
            stream.write_all(body).unwrap();
        }
        stream.flush().unwrap();
        assert_eq!(
            stream.conn.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
        assert_eq!(
            stream
                .conn
                .negotiated_key_exchange_group()
                .map(|group| group.name()),
            Some(rustls::NamedGroup::X25519MLKEM768)
        );
        let mut response = Vec::new();
        loop {
            let mut byte = [0];
            if stream.read(&mut byte).unwrap_or(0) == 0 {
                break;
            }
            response.push(byte[0]);
            if response.ends_with(b"\r\n") {
                break;
            }
        }
        String::from_utf8(response)
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap()
    }

    #[test]
    fn isolated_service_runs_real_account_auth_and_refuses_management_and_edge_claims() {
        let dir = tempfile::tempdir().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let options = inputs(dir.path(), listener.local_addr().unwrap());
        options.initialize().unwrap();
        let service = Service::start_bound(&options, listener).unwrap();
        apassy::connect::client::install_service_identity(&service.identity).unwrap();
        assert_eq!(
            request(&service, "/healthz", "", None),
            200,
            "strict staging TLS front must reach its restricted HTTP handler"
        );
        assert_eq!(
            request(&service, "/v1/account", "", Some(b"{}")),
            400,
            "account creation must reach the real validation handler"
        );
        // The real core performs creation, dual account sign-in and its authenticated
        // account view through the shipped TLS front and the existing HTTP handlers.
        let (mut account, _recovery) = ConnectAccount::create(
            ConnectClient::new(&options.origin).unwrap(),
            &MemoryKeyStore::new(),
            &dir.path().join("account.json"),
            "Synthetic staging account",
            "Synthetic client",
        )
        .unwrap();
        assert_eq!(
            account.view().unwrap().account_id,
            account.state().account_id
        );
        assert_eq!(request(&service, "/v1/account", "", None), 401);
        for path in [
            "/v1/teams",
            "/v1/items",
            "/v1/host/requests",
            "/v1/push/handle",
            "/internal/dispatch",
            "/oauth/token",
            "/mcp",
            "/p/example",
        ] {
            assert_eq!(request(&service, path, "", None), 404, "{path}");
        }
        for header in [
            "X-Apassy-Edge: synthetic\r\n",
            "X-Apassy-Client-Prefix: synthetic\r\n",
            "X-Apassy-Client-Prefix-Mac: synthetic\r\n",
            "X-Forwarded-For: 100.64.0.7\r\n",
            "CF-Connecting-IP: 100.64.0.7\r\n",
            "Host: wrong-staging.example\r\n",
        ] {
            assert_eq!(request(&service, "/v1/account", header, None), 400);
        }
        assert!(!options.data_dir.join("admin.sock").exists());
        service.stop();
    }

    #[test]
    fn staging_requires_separate_marked_data_and_valid_operator_identity_files() {
        let dir = tempfile::tempdir().unwrap();
        let mut options = inputs(dir.path(), "127.0.0.1:8449".parse().unwrap());
        assert!(options.check_marker().is_err());
        fs::create_dir(&options.data_dir).unwrap();
        fs::write(options.data_dir.join("sentinel"), b"existing operator data").unwrap();
        assert!(options.initialize().is_err());
        assert_eq!(
            fs::read(options.data_dir.join("sentinel")).unwrap(),
            b"existing operator data"
        );
        options.listen = "0.0.0.0:8449".parse().unwrap();
        assert!(options.check().is_err());
        options.listen = "100.64.0.7:8449".parse().unwrap();
        assert!(options.check().is_err());
        options.listen = "127.0.0.1:8449".parse().unwrap();
        options.origin = apassy::connect::DEFAULT_CONNECT_URL.to_owned();
        assert!(options.check().is_err());
        options.origin = "https://127.0.0.1:8449".to_owned();
        fs::set_permissions(
            &options.private_key_pkcs8,
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        assert!(options.provisioned_identity().is_err());
        fs::set_permissions(
            &options.private_key_pkcs8,
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        let other = apassy::net::NodeCertificate::generate("synthetic wrong leaf").unwrap();
        fs::write(&options.certificate_der, &other.der).unwrap();
        assert!(
            options.provisioned_identity().is_err(),
            "mismatched operator files"
        );
        let legacy = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let legacy_cert = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
            .unwrap()
            .self_signed(&legacy)
            .unwrap();
        fs::write(&options.certificate_der, legacy_cert.der()).unwrap();
        fs::write(&options.private_key_pkcs8, legacy.serialize_der()).unwrap();
        assert!(
            options.provisioned_identity().is_err(),
            "classical service identity"
        );
        fs::write(&options.certificate_der, b"not a certificate").unwrap();
        assert!(options.provisioned_identity().is_err());
    }
}
