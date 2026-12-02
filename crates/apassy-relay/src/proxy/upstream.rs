//! Track proxy: the connection to an upstream host and its response head.
//!
//! The TLS client follows `TlsClient::build` of `src/broker/http.rs` and the
//! `open_service` handshake of `src/broker/proxy/mod.rs` of apassy-org/apassy at rev
//! 77f6628 (Apache-2.0): rustls with ring, the platform verifier, and a finished
//! handshake before the first request byte.
//!
//! HTTPS only, HTTP/1.1, one connection per request (`Connection: close`).
//!
//! Every wait has an end: all the TCP attempts of one connection share
//! `connect_timeout`, the TLS handshake and the whole response head (with every interim
//! `1xx` head) each have one absolute deadline of `io_timeout`, and a host name gives
//! at most `MAX_CANDIDATE_ADDRESSES` distinct addresses to try.

use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, StreamOwned};
use zeroize::Zeroizing;

/// The public-address rule is the core's, shared with the run proxy.
pub use apassy::broker::proxy::is_public_ip;

use super::stream::{BodyLen, Conn};
use crate::config::{IpNet, UpstreamOptions};
use crate::error::{RelayError, RelayResult};

/// A finished TLS connection to an upstream host.
pub(super) type ServiceStream = StreamOwned<ClientConnection, UpstreamSocket>;

/// The most distinct addresses of one host name that the relay tries. DNS can answer
/// with many; each one would cost a connection attempt.
pub(super) const MAX_CANDIDATE_ADDRESSES: usize = 4;

/// The most interim (`1xx`) heads before the final head. The relay does not pass them
/// on, so more of them only hold a worker.
pub(super) const MAX_INTERIM_RESPONSES: usize = 8;

/// The most bytes of all interim heads of one response together.
pub(super) const MAX_INTERIM_BYTES: usize = 16 * 1024;

/// The TCP socket under the TLS connection. With a deadline, every read and write
/// waits at most until the deadline, however the bytes trickle in, so a host that
/// sends one byte at a time cannot stretch a wait that has an end. Without one, each
/// read and write waits at most `io_timeout`, as before.
pub(super) struct UpstreamSocket {
    tcp: TcpStream,
    io_timeout: Duration,
    deadline: Option<Instant>,
}

impl UpstreamSocket {
    fn new(tcp: TcpStream, io_timeout: Duration) -> io::Result<Self> {
        tcp.set_read_timeout(Some(io_timeout))?;
        tcp.set_write_timeout(Some(io_timeout))?;
        Ok(Self {
            tcp,
            io_timeout,
            deadline: None,
        })
    }

    /// Sets (`Some`) or clears (`None`) the absolute deadline.
    fn until(&mut self, deadline: Option<Instant>) -> io::Result<()> {
        self.deadline = deadline;
        if deadline.is_none() {
            self.tcp.set_read_timeout(Some(self.io_timeout))?;
            self.tcp.set_write_timeout(Some(self.io_timeout))?;
        }
        Ok(())
    }

    /// The time left before the deadline, at most `io_timeout`. An error once it passed.
    fn left(&self) -> io::Result<Option<Duration>> {
        let Some(deadline) = self.deadline else {
            return Ok(None);
        };
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(Some(left.min(self.io_timeout)))
    }
}

impl Read for UpstreamSocket {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some(left) = self.left()? {
            self.tcp.set_read_timeout(Some(left))?;
        }
        self.tcp.read(buf)
    }
}

impl Write for UpstreamSocket {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if let Some(left) = self.left()? {
            self.tcp.set_write_timeout(Some(left))?;
        }
        self.tcp.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.tcp.flush()
    }
}

/// The buffered connection.
pub(super) type ServiceConn = Conn<ServiceStream>;

/// How the relay reaches upstream hosts. One per relay.
pub(super) struct Upstream {
    config: Arc<ClientConfig>,
    options: UpstreamOptions,
}

/// The one message for a host that cannot be resolved, is not public, is blocked, or
/// does not answer.
const UNREACHABLE: &str = "The upstream host cannot be reached.";

/// Why an upstream exchange failed. The text names no value.
#[derive(Debug)]
pub(super) struct UpstreamError(pub &'static str);

impl From<io::Error> for UpstreamError {
    fn from(_: io::Error) -> Self {
        Self("The upstream connection failed.")
    }
}

impl Upstream {
    /// The system roots (rustls-platform-verifier), plus `options.extra_roots_der`.
    pub fn new(options: &UpstreamOptions) -> RelayResult<Self> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier = if options.extra_roots_der.is_empty() {
            rustls_platform_verifier::Verifier::new(Arc::clone(&provider))
        } else {
            let roots: Vec<CertificateDer<'static>> = options
                .extra_roots_der
                .iter()
                .map(|der| CertificateDer::from(der.clone()))
                .collect();
            rustls_platform_verifier::Verifier::new_with_extra_roots(roots, Arc::clone(&provider))
        }
        .map_err(|_| RelayError::internal("The system certificate roots cannot be loaded."))?;
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|_| RelayError::internal("The TLS protocol versions cannot be set."))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth();
        Ok(Self {
            config: Arc::new(config),
            options: options.clone(),
        })
    }

    /// The addresses of a host. A fixed address of the options (tests) is used as it
    /// is. From DNS, only public addresses are kept: a team must not reach the relay's
    /// own machine, its networks, or other services on them (ADR 0019).
    fn addresses(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, UpstreamError> {
        if let Some((_, _, addr)) = self
            .options
            .resolve
            .iter()
            .find(|(name, fixed_port, _)| name == host && *fixed_port == port)
        {
            return Ok(vec![*addr]);
        }
        // One message for a name that does not resolve, an address that is not public or
        // is blocked, and a port that does not answer: an agent cannot tell them apart.
        let found = (host, port)
            .to_socket_addrs()
            .map_err(|_| UpstreamError(UNREACHABLE))?;
        let allowed = candidates(found, &self.options.blocked);
        if allowed.is_empty() {
            return Err(UpstreamError(UNREACHABLE));
        }
        Ok(allowed)
    }

    /// Opens TCP, and finishes the TLS handshake with SNI `host`. No request byte
    /// goes out before the handshake is done and the certificate is checked.
    pub fn connect(&self, host: &str, port: u16) -> Result<ServiceConn, UpstreamError> {
        let addresses = self.addresses(host, port)?;
        let tcp = connect_within(
            &addresses,
            self.options.connect_timeout,
            Instant::now,
            TcpStream::connect_timeout,
        )
        .ok_or(UpstreamError(UNREACHABLE))?;
        let _ = tcp.set_nodelay(true);
        let mut sock = UpstreamSocket::new(tcp, self.options.io_timeout)?;
        sock.until(Some(Instant::now() + self.options.io_timeout))?;
        let name = ServerName::try_from(host.to_owned())
            .map_err(|_| UpstreamError("The host name is not valid."))?;
        let conn = ClientConnection::new(Arc::clone(&self.config), name)
            .map_err(|_| UpstreamError("The TLS client cannot start."))?;
        let mut stream = StreamOwned::new(conn, sock);
        while stream.conn.is_handshaking() {
            stream
                .conn
                .complete_io(&mut stream.sock)
                .map_err(|_| UpstreamError("The TLS handshake with the upstream host failed."))?;
        }
        stream.sock.until(None)?;
        Ok(Conn::new(stream))
    }

    /// Reads the response head, with every interim head before it, by one deadline of
    /// `io_timeout` from now. The body has no such deadline: each read of it waits at
    /// most `io_timeout`.
    pub fn read_response_head(
        &self,
        conn: &mut ServiceConn,
        method: &str,
    ) -> Result<ResponseHead, UpstreamError> {
        conn.inner
            .sock
            .until(Some(Instant::now() + self.options.io_timeout))?;
        let head = read_response_head(conn, method);
        conn.inner.sock.until(None)?;
        head
    }
}

/// The addresses to try, from what DNS gave: only public ones, none in `blocked`,
/// each address once (an IPv4-mapped IPv6 address is its IPv4 address), and at most
/// `MAX_CANDIDATE_ADDRESSES`. Within each family the order is the DNS order. When DNS
/// gives both families, the two alternate, starting with the family of the first
/// address kept, so a host whose first answers are all of one family (one that may not
/// work from here) is still tried over the other.
fn candidates(found: impl IntoIterator<Item = SocketAddr>, blocked: &[IpNet]) -> Vec<SocketAddr> {
    // At most `MAX_CANDIDATE_ADDRESSES` of each family: no more of one can be used.
    let mut v4: Vec<(IpAddr, SocketAddr)> = Vec::new();
    let mut v6: Vec<(IpAddr, SocketAddr)> = Vec::new();
    let mut v4_first = None;
    for addr in found {
        if v4.len() == MAX_CANDIDATE_ADDRESSES && v6.len() == MAX_CANDIDATE_ADDRESSES {
            break;
        }
        let ip = addr.ip();
        if !is_public_ip(ip) || blocked.iter().any(|net| net.contains(ip)) {
            continue;
        }
        let canonical = ip.to_canonical();
        let family = if canonical.is_ipv4() {
            &mut v4
        } else {
            &mut v6
        };
        if family.len() == MAX_CANDIDATE_ADDRESSES
            || family.iter().any(|(known, _)| *known == canonical)
        {
            continue;
        }
        family.push((canonical, addr));
        v4_first.get_or_insert(canonical.is_ipv4());
    }
    let (first, second) = if v4_first.unwrap_or(true) {
        (v4, v6)
    } else {
        (v6, v4)
    };
    let mut first = first.into_iter().map(|(_, addr)| addr);
    let mut second = second.into_iter().map(|(_, addr)| addr);
    let mut out = Vec::with_capacity(MAX_CANDIDATE_ADDRESSES);
    while out.len() < MAX_CANDIDATE_ADDRESSES {
        let (a, b) = (first.next(), second.next());
        if a.is_none() && b.is_none() {
            break;
        }
        out.extend(a);
        if out.len() < MAX_CANDIDATE_ADDRESSES {
            out.extend(b);
        }
    }
    out
}

/// Tries `addresses` in order until one connects, all within `budget`. Each attempt
/// gets an equal share of the time left, so one address that never answers does not
/// use the time of the next, and a quick refusal leaves its time to the rest.
fn connect_within<T>(
    addresses: &[SocketAddr],
    budget: Duration,
    now: impl Fn() -> Instant,
    mut attempt: impl FnMut(&SocketAddr, Duration) -> io::Result<T>,
) -> Option<T> {
    let deadline = now() + budget;
    for (index, addr) in addresses.iter().enumerate() {
        let left = deadline.saturating_duration_since(now());
        let remaining = u32::try_from(addresses.len() - index).unwrap_or(u32::MAX);
        let share = left / remaining;
        if share.is_zero() {
            return None;
        }
        if let Ok(stream) = attempt(addr, share) {
            return Some(stream);
        }
    }
    None
}

/// What the relay sends: a swapped request. Values sit in `Zeroizing` buffers.
pub(super) struct UpstreamRequest<'a> {
    pub method: &'a str,
    pub target: &'a str,
    /// `host` or `host:port`, the `Host` header.
    pub authority: &'a str,
    pub headers: &'a [(String, Zeroizing<String>)],
    pub body: &'a [u8],
}

/// Writes the request head and body. The head is built in a buffer that is erased.
pub(super) fn send_request(
    conn: &mut ServiceConn,
    request: &UpstreamRequest<'_>,
) -> io::Result<()> {
    let mut head = Zeroizing::new(Vec::with_capacity(512));
    head.extend_from_slice(request.method.as_bytes());
    head.push(b' ');
    head.extend_from_slice(request.target.as_bytes());
    head.extend_from_slice(b" HTTP/1.1\r\nHost: ");
    head.extend_from_slice(request.authority.as_bytes());
    head.extend_from_slice(b"\r\n");
    for (name, value) in request.headers {
        head.extend_from_slice(name.as_bytes());
        head.extend_from_slice(b": ");
        head.extend_from_slice(value.as_bytes());
        head.extend_from_slice(b"\r\n");
    }
    head.extend_from_slice(b"Connection: close\r\n");
    let has_body_method = ["POST", "PUT", "PATCH"]
        .iter()
        .any(|method| request.method.eq_ignore_ascii_case(method));
    if !request.body.is_empty() || has_body_method {
        head.extend_from_slice(format!("Content-Length: {}\r\n", request.body.len()).as_bytes());
    }
    head.extend_from_slice(b"\r\n");
    conn.inner.write_all(&head)?;
    conn.inner.write_all(request.body)?;
    conn.inner.flush()
}

/// A parsed response head, before the values are put back to placeholders.
pub(super) struct ResponseHead {
    pub status: u16,
    /// Header names and raw values, in order. Values may hold a real value.
    pub headers: Vec<(String, Zeroizing<Vec<u8>>)>,
    pub body: BodyLen,
    /// The value of `Content-Length`, if the head has a valid one.
    pub content_length: Option<u64>,
    /// `Content-Encoding` is present and is not `identity`.
    pub encoded: bool,
    /// A body follows, and it has a transfer coding other than `chunked` alone
    /// (`gzip, chunked`): the relay removes the chunked framing but cannot undo the
    /// rest, so it cannot search the body for a real value either. A response without
    /// a body (`HEAD`, `1xx`, `204`, `304`) is never transfer coded here: the relay
    /// reads no body of it, so the header alone hides nothing.
    pub transfer_coded: bool,
}

impl ResponseHead {
    /// The relay cannot search the body for a real value: a content coding other than
    /// `identity`, or a transfer coding other than `chunked`.
    pub fn unreadable(&self) -> bool {
        self.encoded || self.transfer_coded
    }
}

/// Reads the response head. Skips `100 Continue` and other 1xx heads, at most
/// `MAX_INTERIM_RESPONSES` of them and `MAX_INTERIM_BYTES` together. A `101` comes
/// back as it is, and the caller refuses it.
fn read_response_head<S: Read>(
    conn: &mut Conn<S>,
    method: &str,
) -> Result<ResponseHead, UpstreamError> {
    let mut interim = 0usize;
    let mut interim_bytes = 0usize;
    loop {
        let raw = conn
            .read_head()
            .map_err(|_| UpstreamError("The upstream response head could not be read."))?;
        let mut slots = [httparse::EMPTY_HEADER; 100];
        let mut response = httparse::Response::new(&mut slots);
        match response.parse(&raw) {
            Ok(httparse::Status::Complete(_)) => {}
            _ => return Err(UpstreamError("The upstream response head is not valid.")),
        }
        if response.version != Some(1) {
            return Err(UpstreamError("The upstream response is not HTTP/1.1."));
        }
        let status = response
            .code
            .filter(|code| (100..600).contains(code))
            .ok_or(UpstreamError("The upstream status is not valid."))?;
        if (100..200).contains(&status) && status != 101 {
            interim += 1;
            interim_bytes = interim_bytes.saturating_add(raw.len());
            if interim > MAX_INTERIM_RESPONSES || interim_bytes > MAX_INTERIM_BYTES {
                return Err(UpstreamError(
                    "The upstream host sent too many interim responses.",
                ));
            }
            continue;
        }
        let headers: Vec<(String, Zeroizing<Vec<u8>>)> = response
            .headers
            .iter()
            .map(|header| {
                (
                    header.name.to_owned(),
                    Zeroizing::new(header.value.to_vec()),
                )
            })
            .collect();
        return framing(status, headers, method);
    }
}

/// The coding that a `Transfer-Encoding` value of bytes that are not UTF-8 stands for.
const UNREADABLE_CODING: &str = "\u{fffd}";

fn framing(
    status: u16,
    headers: Vec<(String, Zeroizing<Vec<u8>>)>,
    method: &str,
) -> Result<ResponseHead, UpstreamError> {
    let mut content_length = None;
    for (_, value) in headers
        .iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case("content-length"))
    {
        // A value that is not UTF-8 is not valid. It is never left out: without it the
        // body would be read until close and the length the upstream sent ignored.
        let value = std::str::from_utf8(value)
            .map_err(|_| UpstreamError("The upstream Content-Length is not valid."))?;
        for part in value.split(',') {
            let part = part.trim();
            let parsed: u64 = part
                .parse()
                .ok()
                .filter(|_| part.bytes().all(|b| b.is_ascii_digit()))
                .ok_or(UpstreamError("The upstream Content-Length is not valid."))?;
            if content_length.is_some_and(|known| known != parsed) {
                return Err(UpstreamError(
                    "The upstream sent two Content-Length values.",
                ));
            }
            content_length = Some(parsed);
        }
    }
    // A value that is not UTF-8 counts as a coding other than `chunked`, as an unreadable
    // `Content-Encoding` counts as a coding other than `identity`: it is never left out.
    let codings: Vec<String> = headers
        .iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case("transfer-encoding"))
        .flat_map(|(_, value)| match std::str::from_utf8(value) {
            Ok(text) => text
                .split(',')
                .map(|coding| coding.trim().to_ascii_lowercase())
                .collect::<Vec<_>>(),
            Err(_) => vec![UNREADABLE_CODING.to_owned()],
        })
        .filter(|coding| !coding.is_empty())
        .collect();
    let body = if method.eq_ignore_ascii_case("HEAD")
        || (100..200).contains(&status)
        || status == 204
        || status == 304
    {
        BodyLen::None
    } else if !codings.is_empty() {
        if codings.last().is_some_and(|last| last == "chunked") {
            BodyLen::Chunked
        } else {
            BodyLen::UntilClose
        }
    } else {
        match content_length {
            Some(0) => BodyLen::None,
            Some(length) => BodyLen::Length(length),
            None => BodyLen::UntilClose,
        }
    };
    let encoded = headers
        .iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case("content-encoding"))
        .any(|(_, value)| {
            std::str::from_utf8(value)
                .map(|text| !text.trim().eq_ignore_ascii_case("identity"))
                .unwrap_or(true)
        });
    let transfer_coded = body != BodyLen::None && !codings.is_empty() && codings != ["chunked"];
    Ok(ResponseHead {
        status,
        headers,
        body,
        content_length,
        encoded,
        transfer_coded,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_public_addresses_pass() {
        for text in [
            "127.0.0.1",
            "10.1.2.3",
            "172.20.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "255.255.255.255",
            "224.0.0.1",
            "192.0.2.1",
            "198.18.0.1",
            "240.0.0.1",
            "::1",
            "::",
            "fc00::1",
            "fd12::1",
            "fe80::1",
            "ff02::1",
            "2001:db8::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "64:ff9b::a00:1",
            "::127.0.0.1",
            "64:ff9b:1::808:808",
            "2002:a00:1::1",
            "2002:808:808::1",
            "fec0::1",
        ] {
            assert!(!is_public_ip(text.parse().unwrap()), "{text}");
        }
        for text in [
            "1.1.1.1",
            "9.9.9.117",
            "2620:fe::1",
            "::ffff:8.8.8.8",
            "64:ff9b::808:808",
        ] {
            assert!(is_public_ip(text.parse().unwrap()), "{text}");
        }
    }

    fn head_of(text: &str, method: &str) -> ResponseHead {
        let mut slots = [httparse::EMPTY_HEADER; 100];
        let mut response = httparse::Response::new(&mut slots);
        assert!(matches!(
            response.parse(text.as_bytes()),
            Ok(httparse::Status::Complete(_))
        ));
        let headers = response
            .headers
            .iter()
            .map(|h| (h.name.to_owned(), Zeroizing::new(h.value.to_vec())))
            .collect();
        framing(response.code.unwrap(), headers, method).expect("framing")
    }

    #[test]
    fn response_framing() {
        assert_eq!(
            head_of("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n", "GET").body,
            BodyLen::Length(3)
        );
        let head = head_of("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n", "HEAD");
        assert_eq!(head.body, BodyLen::None);
        assert_eq!(head.content_length, Some(3));
        assert_eq!(
            head_of(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
                "GET"
            )
            .body,
            BodyLen::Chunked
        );
        assert_eq!(
            head_of("HTTP/1.1 200 OK\r\n\r\n", "GET").body,
            BodyLen::UntilClose
        );
        assert_eq!(
            head_of("HTTP/1.1 204 No Content\r\n\r\n", "GET").body,
            BodyLen::None
        );
        assert_eq!(
            head_of(
                "HTTP/1.1 304 Not Modified\r\nContent-Length: 9\r\n\r\n",
                "GET"
            )
            .body,
            BodyLen::None
        );
        assert_eq!(
            head_of("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", "GET").body,
            BodyLen::None
        );
    }

    /// The framing of a raw head, whose header values may be bytes that are not UTF-8.
    fn head_of_bytes(raw: &[u8], method: &str) -> ResponseHead {
        let mut slots = [httparse::EMPTY_HEADER; 100];
        let mut response = httparse::Response::new(&mut slots);
        assert!(matches!(
            response.parse(raw),
            Ok(httparse::Status::Complete(_))
        ));
        let headers = response
            .headers
            .iter()
            .map(|h| (h.name.to_owned(), Zeroizing::new(h.value.to_vec())))
            .collect();
        framing(response.code.unwrap(), headers, method).expect("framing")
    }

    /// A `Transfer-Encoding` value that is not UTF-8 is a coding other than `chunked`,
    /// as a `Content-Encoding` value that is not UTF-8 is a coding other than
    /// `identity`: never read as no coding, which would frame the body by its length.
    #[test]
    fn a_transfer_coding_that_is_not_utf8_is_unreadable() {
        for raw in [
            &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: \xff\r\nContent-Length: 3\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\xff\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: \xfe\r\nTransfer-Encoding: chunked\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: \xfe\r\n\r\n"[..],
        ] {
            let head = head_of_bytes(raw, "GET");
            let text = String::from_utf8_lossy(raw);
            assert!(head.transfer_coded && head.unreadable(), "{text}");
            assert!(!head.encoded, "{text}");
            assert_ne!(head.body, BodyLen::Length(3), "{text}");
        }
        // Without a body there is nothing to search, as for any transfer coding.
        let head = head_of_bytes(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: \xff\r\n\r\n",
            "HEAD",
        );
        assert_eq!(head.body, BodyLen::None);
        assert!(!head.unreadable());
        // A `Content-Encoding` that is not UTF-8 stays refused.
        assert!(head_of_bytes(b"HTTP/1.1 200 OK\r\nContent-Encoding: \xff\r\n\r\n", "GET").encoded);
    }

    #[test]
    fn content_encoding_other_than_identity_is_encoded() {
        assert!(head_of("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n", "GET").encoded);
        assert!(
            !head_of(
                "HTTP/1.1 200 OK\r\nContent-Encoding: Identity\r\n\r\n",
                "GET"
            )
            .encoded
        );
        assert!(!head_of("HTTP/1.1 200 OK\r\n\r\n", "GET").encoded);
    }

    #[test]
    fn bad_lengths_are_errors() {
        let bad = |text: &str| {
            let mut slots = [httparse::EMPTY_HEADER; 100];
            let mut response = httparse::Response::new(&mut slots);
            response.parse(text.as_bytes()).expect("parse");
            let headers = response
                .headers
                .iter()
                .map(|h| (h.name.to_owned(), Zeroizing::new(h.value.to_vec())))
                .collect();
            framing(200, headers, "GET").is_err()
        };
        assert!(bad(
            "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n"
        ));
        assert!(bad("HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n"));
        assert!(bad("HTTP/1.1 200 OK\r\nContent-Length: 1x\r\n\r\n"));
        // A value that is not UTF-8 is refused, alone or beside a valid one.
        for values in [&[&b"3\xff"[..]][..], &[&b"3"[..], &b"\xff"[..]][..]] {
            let headers = values
                .iter()
                .map(|value| ("Content-Length".to_owned(), Zeroizing::new(value.to_vec())))
                .collect();
            assert!(framing(200, headers, "GET").is_err(), "{values:?}");
        }
    }

    /// Only `chunked` alone is a transfer coding the relay can undo. `gzip, chunked` is
    /// de-chunked to gzip bytes, which would hide a real value from the search and lose
    /// the `gzip` the client needs to read them.
    #[test]
    fn a_transfer_coding_other_than_chunked_is_unreadable() {
        for readable in [
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: ChUnKeD\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n",
            "HTTP/1.1 200 OK\r\n\r\n",
        ] {
            let head = head_of(readable, "GET");
            assert!(!head.transfer_coded && !head.unreadable(), "{readable}");
        }
        for coded in [
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, chunked\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: identity\r\n\r\n",
            "HTTP/1.1 404 Not Found\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
        ] {
            let head = head_of(coded, "GET");
            assert!(head.transfer_coded && head.unreadable(), "{coded}");
            assert!(!head.encoded, "{coded}");
        }
        assert!(head_of("HTTP/1.1 200 OK\r\nContent-Encoding: br\r\n\r\n", "GET").unreadable());
    }

    /// A response without a body is not refused for its transfer coding: the relay
    /// reads no body of it, so there is nothing to search. The header says how the body
    /// of a `GET` would have been sent (`HEAD`, `304`), or is simply there.
    #[test]
    fn a_transfer_coding_without_a_body_is_readable() {
        for (text, method) in [
            (
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
                "HEAD",
            ),
            ("HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n", "head"),
            (
                "HTTP/1.1 404 Not Found\r\nTransfer-Encoding: br\r\n\r\n",
                "HEAD",
            ),
            (
                "HTTP/1.1 204 No Content\r\nTransfer-Encoding: deflate, chunked\r\n\r\n",
                "GET",
            ),
            (
                "HTTP/1.1 304 Not Modified\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
                "GET",
            ),
            (
                "HTTP/1.1 304 Not Modified\r\nTransfer-Encoding: gzip\r\n\r\n",
                "POST",
            ),
            (
                "HTTP/1.1 101 Switching Protocols\r\nTransfer-Encoding: gzip\r\n\r\n",
                "GET",
            ),
            (
                "HTTP/1.1 199 Misc\r\nTransfer-Encoding: gzip\r\n\r\n",
                "GET",
            ),
        ] {
            let head = head_of(text, method);
            assert_eq!(head.body, BodyLen::None, "{method} {text}");
            assert!(
                !head.transfer_coded && !head.unreadable(),
                "{method} {text}"
            );
        }
        // The same heads with a body are refused.
        for (text, method) in [
            (
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
                "GET",
            ),
            ("HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n", "POST"),
        ] {
            assert!(head_of(text, method).unreadable(), "{method} {text}");
        }
        // Through the reader too: interim heads first, then a HEAD answer.
        let mut raw = interim(1, "");
        raw.extend_from_slice(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n");
        let mut conn = Conn::new(io::Cursor::new(raw));
        let head = read_response_head(&mut conn, "HEAD")
            .map_err(|e| e.0)
            .expect("head");
        assert_eq!((head.status, head.body), (200, BodyLen::None));
        assert!(!head.unreadable());
        // A content coding is still refused, as before, with or without a body.
        assert!(
            head_of(
                "HTTP/1.1 304 Not Modified\r\nContent-Encoding: gzip\r\n\r\n",
                "GET"
            )
            .unreadable()
        );
    }

    /// A reader that gives at most `step` bytes per call.
    struct Slow {
        data: Vec<u8>,
        at: usize,
        step: usize,
    }

    impl Read for Slow {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let count = (self.data.len() - self.at).min(self.step).min(buf.len());
            buf[..count].copy_from_slice(&self.data[self.at..self.at + count]);
            self.at += count;
            Ok(count)
        }
    }

    fn head_from(raw: Vec<u8>) -> Result<ResponseHead, UpstreamError> {
        let mut conn = Conn::new(Slow {
            data: raw,
            at: 0,
            step: 7,
        });
        read_response_head(&mut conn, "GET")
    }

    fn interim(count: usize, extra: &str) -> Vec<u8> {
        let mut raw = Vec::new();
        for _ in 0..count {
            raw.extend_from_slice(
                format!("HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload{extra}\r\n\r\n")
                    .as_bytes(),
            );
        }
        raw
    }

    #[test]
    fn interim_heads_are_skipped_within_their_limits() {
        let mut raw = b"HTTP/1.1 100 Continue\r\n\r\n".to_vec();
        raw.extend(interim(MAX_INTERIM_RESPONSES - 1, ""));
        raw.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        let head = head_from(raw).map_err(|e| e.0).expect("final head");
        assert_eq!(head.status, 200);
        assert_eq!(head.body, BodyLen::Length(2));
        // A 101 after an interim head still comes back, for the caller to refuse.
        let mut raw = interim(1, "");
        raw.extend_from_slice(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n");
        assert_eq!(head_from(raw).map_err(|e| e.0).expect("101").status, 101);
    }

    #[test]
    fn too_many_interim_heads_are_an_error() {
        let mut raw = interim(MAX_INTERIM_RESPONSES + 1, "");
        raw.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        let error = head_from(raw).err().expect("too many");
        assert_eq!(
            error.0,
            "The upstream host sent too many interim responses."
        );
        // An endless stream of them ends at the limit too, without reading the rest.
        let mut conn = Conn::new(io::Cursor::new(interim(1000, "")));
        assert!(read_response_head(&mut conn, "GET").is_err());
    }

    #[test]
    fn interim_heads_over_their_byte_limit_are_an_error() {
        // Two large interim heads, each well below the head limit, over the total.
        let padding = format!("\r\nX-Pad: {}", "p".repeat(MAX_INTERIM_BYTES / 2));
        let mut raw = interim(2, &padding);
        raw.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        let error = head_from(raw).err().expect("too many bytes");
        assert_eq!(
            error.0,
            "The upstream host sent too many interim responses."
        );
        // One of them is fine.
        let mut raw = interim(1, &padding);
        raw.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        assert_eq!(head_from(raw).map_err(|e| e.0).expect("one").status, 200);
    }

    /// A host that sends one byte at a time, each well within `io_timeout`, cannot hold
    /// a read past the deadline.
    #[test]
    fn a_trickling_host_cannot_stretch_the_deadline() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().expect("accept");
            for _ in 0..100 {
                if socket.write_all(b"H").is_err() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        });
        let tcp = TcpStream::connect(addr).expect("connect");
        let mut sock = UpstreamSocket::new(tcp, Duration::from_secs(30)).expect("socket");
        let started = Instant::now();
        sock.until(Some(started + Duration::from_millis(300)))
            .expect("deadline");
        let mut conn = Conn::new(sock);
        assert!(conn.read_head().is_err());
        let elapsed = started.elapsed();
        assert!(elapsed < Duration::from_secs(3), "{elapsed:?}");
        drop(conn);
        server.join().expect("server");
    }

    #[test]
    fn candidates_are_public_unblocked_distinct_and_few() {
        let addr = |text: &str| -> SocketAddr { text.parse().unwrap() };
        let found = vec![
            addr("127.0.0.1:443"),
            addr("1.1.1.1:443"),
            addr("[::ffff:1.1.1.1]:443"),
            addr("1.1.1.1:443"),
            addr("10.0.0.1:443"),
            addr("9.9.9.117:443"),
            addr("8.8.8.8:443"),
            addr("8.8.4.4:443"),
            addr("[2620:fe::1]:443"),
            addr("[2620:fe::9]:443"),
            addr("1.0.0.1:443"),
        ];
        let blocked = vec![IpNet::parse("9.9.9.0/24").expect("net")];
        // The families alternate, IPv4 first because DNS gave an IPv4 address first.
        assert_eq!(
            candidates(found.clone(), &blocked),
            vec![
                addr("1.1.1.1:443"),
                addr("[2620:fe::1]:443"),
                addr("8.8.8.8:443"),
                addr("[2620:fe::9]:443"),
            ]
        );
        assert_eq!(candidates(found, &[]).len(), MAX_CANDIDATE_ADDRESSES);
        assert!(candidates(vec![addr("127.0.0.1:443"), addr("[::1]:443")], &[]).is_empty());
        // A thousand answers of one address are one candidate.
        assert_eq!(
            candidates(std::iter::repeat_n(addr("1.1.1.1:443"), 1000), &[]),
            vec![addr("1.1.1.1:443")]
        );
    }

    /// Four or more addresses of one family first do not push out the other family.
    #[test]
    fn candidates_keep_both_families() {
        let addr = |text: &str| -> SocketAddr { text.parse().unwrap() };
        let v6 = |i: u16| SocketAddr::new(IpAddr::from([0x2620, 0xfe, 0, 0, 0, 0, 0, i]), 443);
        let v4 = |i: u8| SocketAddr::from(([1, 1, 1, i], 443));
        // Six IPv6 answers, then one IPv4: IPv6 leads, the IPv4 one is kept.
        let mut found: Vec<SocketAddr> = (1..=6).map(v6).collect();
        found.push(v4(1));
        assert_eq!(candidates(found, &[]), vec![v6(1), v4(1), v6(2), v6(3)]);
        // Six IPv4 answers, then two IPv6: alternate from IPv4.
        let mut found: Vec<SocketAddr> = (1..=6).map(v4).collect();
        found.extend([v6(1), v6(2)]);
        assert_eq!(candidates(found, &[]), vec![v4(1), v6(1), v4(2), v6(2)]);
        // Many of each, in mixed order: each family keeps its DNS order.
        let found = vec![v6(9), v4(7), v4(3), v6(1), v4(5), v6(4), v4(1), v6(2)];
        assert_eq!(candidates(found, &[]), vec![v6(9), v4(7), v6(1), v4(3)]);
        // One family only: up to the cap, in DNS order.
        let found: Vec<SocketAddr> = (1..=9).map(v6).collect();
        assert_eq!(candidates(found, &[]), vec![v6(1), v6(2), v6(3), v6(4)]);
        let found: Vec<SocketAddr> = [9, 2, 5].into_iter().map(v4).collect();
        assert_eq!(candidates(found, &[]), vec![v4(9), v4(2), v4(5)]);
        // A mapped address is IPv4: it counts once with its IPv4 form, and in the IPv4
        // family; the first form DNS gave is the one kept.
        let found = vec![
            addr("[::ffff:1.1.1.1]:443"),
            v4(1),
            v6(1),
            v6(2),
            v6(3),
            v6(4),
            v4(2),
        ];
        assert_eq!(
            candidates(found, &[]),
            vec![addr("[::ffff:1.1.1.1]:443"), v6(1), v4(2), v6(2)]
        );
        // Rejected answers decide nothing: a private IPv6 first, then IPv4 and IPv6.
        let found = vec![
            addr("[::1]:443"),
            addr("[fd00::1]:443"),
            v4(3),
            v6(5),
            v6(6),
            v6(7),
        ];
        assert_eq!(candidates(found, &[]), vec![v4(3), v6(5), v6(6), v6(7)]);
        // A blocked family is left out, and the other fills the cap.
        let blocked = vec![IpNet::parse("2620:fe::/32").expect("net")];
        let mut found: Vec<SocketAddr> = (1..=4).map(v6).collect();
        found.extend((1..=5).map(v4));
        assert_eq!(
            candidates(found, &blocked),
            vec![v4(1), v4(2), v4(3), v4(4)]
        );
        // Duplicates of a full family do not count and do not end the search.
        let mut found: Vec<SocketAddr> = (1..=4).map(v6).collect();
        found.extend(std::iter::repeat_n(v6(1), 1000));
        found.push(v4(8));
        assert_eq!(candidates(found, &[]), vec![v6(1), v4(8), v6(2), v6(3)]);
        assert!(candidates(Vec::new(), &[]).is_empty());
    }

    /// A fake clock: each attempt that fails takes all the time it was given.
    fn run_attempts(
        count: usize,
        budget: Duration,
        succeed_at: Option<usize>,
    ) -> (Option<usize>, Vec<Duration>, Duration) {
        let addresses: Vec<SocketAddr> = (0..count)
            .map(|i| SocketAddr::from(([1, 1, 1, u8::try_from(i).unwrap()], 443)))
            .collect();
        let start = Instant::now();
        let clock = std::cell::Cell::new(start);
        let mut given = Vec::new();
        let mut index = 0;
        let found = connect_within(
            &addresses,
            budget,
            || clock.get(),
            |_, timeout| {
                given.push(timeout);
                let this = index;
                index += 1;
                if Some(this) == succeed_at {
                    return Ok(this);
                }
                clock.set(clock.get() + timeout);
                Err(io::ErrorKind::TimedOut.into())
            },
        );
        (found, given, clock.get() - start)
    }

    #[test]
    fn connection_attempts_share_one_deadline() {
        let budget = Duration::from_secs(10);
        // Four addresses that never answer take the budget once, not four times.
        let (found, given, spent) = run_attempts(4, budget, None);
        assert_eq!(found, None);
        assert_eq!(given.len(), 4);
        assert!(spent <= budget, "{spent:?}");
        assert_eq!(given[0], Duration::from_millis(2500));
        // One address gets the whole budget.
        let (found, given, _) = run_attempts(1, budget, Some(0));
        assert_eq!((found, given), (Some(0), vec![budget]));
        // A later address is still tried after the earlier ones time out.
        let (found, given, spent) = run_attempts(3, budget, Some(2));
        assert_eq!(found, Some(2));
        assert_eq!(given.len(), 3);
        assert!(spent <= budget);
        // No addresses, or no time: no attempt.
        assert_eq!(run_attempts(0, budget, None).1.len(), 0);
        assert_eq!(run_attempts(3, Duration::ZERO, None).1.len(), 0);
    }

    /// The host name of the slow peers below.
    const SLOW_HOST: &str = "slow-upstream.test";
    /// The deadline of the slow-peer tests: short, so the tests are fast.
    const SLOW_DEADLINE: Duration = Duration::from_millis(500);
    /// A slow peer sends one byte this often, well within [`SLOW_DEADLINE`] each, for
    /// [`TRICKLE_STEPS`] steps (4 s in all), then closes.
    const TRICKLE_EVERY: Duration = Duration::from_millis(50);
    const TRICKLE_STEPS: usize = 80;
    /// A wait that ends at its deadline ends well before the trickle does.
    const ENDS_BY: Duration = Duration::from_millis(2_500);

    /// A test root and a server configuration with a leaf for [`SLOW_HOST`] that it
    /// signed, valid around today (macOS refuses a long validity).
    fn slow_tls() -> (Vec<u8>, Arc<rustls::ServerConfig>) {
        use rcgen::{
            BasicConstraints, CertificateParams, DistinguishedName, DnType,
            ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose,
        };
        use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let year = 1970 + i32::try_from(secs / 31_556_952).unwrap_or(56);
        let validity = |params: &mut CertificateParams| {
            params.not_before = rcgen::date_time_ymd(year - 1, 12, 1);
            params.not_after = rcgen::date_time_ymd(year + 1, 1, 5);
        };
        let mut root = CertificateParams::default();
        let mut name = DistinguishedName::new();
        name.push(DnType::CommonName, "Apassy relay slow peer root");
        root.distinguished_name = name;
        root.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        root.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        validity(&mut root);
        let root_key = KeyPair::generate().expect("root key");
        let root_cert = root.self_signed(&root_key).expect("root");
        let issuer = Issuer::new(root, root_key);
        let mut leaf = CertificateParams::new(vec![SLOW_HOST.to_owned()]).expect("leaf");
        leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        leaf.use_authority_key_identifier_extension = true;
        validity(&mut leaf);
        let leaf_key = KeyPair::generate().expect("leaf key");
        let leaf_cert = leaf.signed_by(&leaf_key, &issuer).expect("leaf cert");
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf_cert.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
        )
        .expect("server config");
        (root_cert.der().to_vec(), Arc::new(config))
    }

    /// The relay's client for [`SLOW_HOST`] at `addr`, with the deadline [`SLOW_DEADLINE`].
    fn slow_upstream(addr: SocketAddr, root: Vec<u8>) -> Upstream {
        Upstream::new(&UpstreamOptions {
            extra_roots_der: vec![root],
            resolve: vec![(SLOW_HOST.to_owned(), 443, addr)],
            blocked: Vec::new(),
            connect_timeout: Duration::from_secs(5),
            io_timeout: SLOW_DEADLINE,
        })
        .expect("upstream")
    }

    /// Write `first`, then one byte each [`TRICKLE_EVERY`], until the steps end or the
    /// relay is gone.
    fn trickle(out: &mut impl Write, first: &[u8]) {
        if out.write_all(first).and_then(|()| out.flush()).is_err() {
            return;
        }
        for _ in 0..TRICKLE_STEPS {
            std::thread::sleep(TRICKLE_EVERY);
            if out.write_all(b"a").and_then(|()| out.flush()).is_err() {
                return;
            }
        }
    }

    /// A host that starts the TLS handshake and then sends its first record one byte at
    /// a time, each byte well within `io_timeout`: `Upstream::connect` gives up at the
    /// handshake deadline, not when the host stops.
    #[test]
    fn a_trickling_handshake_ends_at_its_deadline() {
        let (root, _) = slow_tls();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().expect("accept");
            // A handshake record of 16 KiB, which the relay waits for.
            trickle(&mut socket, &[0x16, 0x03, 0x03, 0x40, 0x00]);
        });
        let upstream = slow_upstream(addr, root);
        let started = Instant::now();
        let error = upstream
            .connect(SLOW_HOST, 443)
            .err()
            .expect("no handshake");
        let elapsed = started.elapsed();
        assert_eq!(error.0, "The TLS handshake with the upstream host failed.");
        assert!(elapsed >= SLOW_DEADLINE && elapsed < ENDS_BY, "{elapsed:?}");
        server.join().expect("server");
    }

    /// A host that finishes the handshake and then sends the response head one byte at a
    /// time: `Upstream::read_response_head` gives up at the head deadline.
    #[test]
    fn a_trickling_response_head_ends_at_its_deadline() {
        let (root, config) = slow_tls();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = std::thread::spawn(move || {
            let (socket, _) = listener.accept().expect("accept");
            let conn = rustls::ServerConnection::new(config).expect("server");
            let mut tls = StreamOwned::new(conn, socket);
            while tls.conn.is_handshaking() {
                if tls.conn.complete_io(&mut tls.sock).is_err() {
                    return;
                }
            }
            trickle(&mut tls, b"HTTP/1.1 200 OK\r\nX-Slow: ");
        });
        let upstream = slow_upstream(addr, root);
        let mut conn = upstream
            .connect(SLOW_HOST, 443)
            .map_err(|e| e.0)
            .expect("handshake");
        let started = Instant::now();
        let error = upstream
            .read_response_head(&mut conn, "GET")
            .err()
            .expect("no head");
        let elapsed = started.elapsed();
        assert_eq!(error.0, "The upstream response head could not be read.");
        assert!(elapsed >= SLOW_DEADLINE && elapsed < ENDS_BY, "{elapsed:?}");
        drop(conn);
        server.join().expect("server");
    }
}
