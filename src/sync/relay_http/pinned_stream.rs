//! Host-provided ciphertext carrier. TLS, HTTP and credential handling stay here.
use super::*;

/// A native host's constrained carrier for an exact logical HTTPS origin and pin.
/// The returned stream contains TLS records only. Implementations must reject any
/// unconfigured origin/pin, enforce bounded I/O, and make `closer` interrupt I/O.
/// `open` must not perform blocking network work: defer it to the first read/write,
/// after the request's cancellation handle has been registered.
pub trait PinnedStreamTransport: Send + Sync {
    fn open(
        &self,
        origin: &str,
        pin: Pin,
        timeout: Duration,
    ) -> Result<Box<dyn TunnelPipe>, HttpError>;
}

static TRANSPORT: OnceLock<Box<dyn PinnedStreamTransport>> = OnceLock::new();

/// Install once, before the first core is created. Watch hosts install their ordinary
/// HTTPS ciphertext carrier here; a refusal never falls back to native raw sockets.
pub fn set_pinned_stream_transport(transport: Box<dyn PinnedStreamTransport>) -> bool {
    TRANSPORT.set(transport).is_ok()
}

pub(super) fn installed() -> Option<&'static dyn PinnedStreamTransport> {
    TRANSPORT.get().map(Box::as_ref)
}

pub(super) fn connect<'a>(
    transport: &dyn PinnedStreamTransport,
    url: &RelayUrl,
    request: &Request<'a>,
) -> Result<(Conn, Held<'a>), HttpError> {
    if request.cancel.is_some_and(Cancel::is_closed) {
        return Err(HttpError::Connect);
    }
    // Hosted Questions memberships historically have no node pin. They may use the
    // independently installed service identity, never platform trust or a pin from
    // the outer carrier response. The opener still checks its one exact origin/pin.
    let service;
    let url = if url.pin().is_none() {
        service = crate::connect::ConnectClient::new(url.as_str())
            .and_then(|client| client.authenticated_url())
            .map_err(|_| HttpError::Connect)?;
        &service
    } else {
        url
    };
    let pin = url.pin().ok_or(HttpError::Connect)?;
    let DestinationUrl::Https { host, .. } = &url.destination else {
        return Err(HttpError::Connect);
    };
    let timeout = time_left(
        request.deadline,
        Duration::from_secs(120),
        HttpError::Connect,
    )?;
    let pipe = transport.open(url.as_str(), pin, timeout)?;
    let mut held = Held(None);
    if let Some(cancel) = request.cancel {
        let number = cancel.hold_pipe(pipe.closer())?;
        held = Held(Some((cancel, number)));
    }
    let handshake_limit = timeout.min(CONNECT_LIMIT);
    pipe.set_read_timeout(handshake_limit)
        .map_err(|_| HttpError::Connect)?;
    pipe.set_write_timeout(handshake_limit)
        .map_err(|_| HttpError::Connect)?;
    let tls = TlsClient::pinned(&pin).map_err(|_| HttpError::Connect)?;
    let stream = handshake(
        tls.client_config(),
        host,
        CountingPipe { pipe, sent: 0 },
        true,
    )?;
    Ok((Conn::Tunnel(Box::new(stream)), held))
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Refusing {
        seen: Mutex<Vec<(String, Pin)>>,
    }
    impl PinnedStreamTransport for Refusing {
        fn open(
            &self,
            origin: &str,
            pin: Pin,
            _: Duration,
        ) -> Result<Box<dyn TunnelPipe>, HttpError> {
            self.seen.lock().unwrap().push((origin.to_owned(), pin));
            Err(HttpError::Protocol)
        }
    }
    #[test]
    fn hosted_questions_resolve_current_trusted_identity_before_the_carrier_opens() {
        let origin = "https://watch-carrier-questions.example.test";
        let url = RelayUrl::parse(origin).unwrap();
        let transport = Refusing {
            seen: Mutex::default(),
        };
        let request = Request::new(
            "GET",
            "/v1/questions".to_owned(),
            Some("synthetic-private-bearer"),
        );
        assert!(connect(&transport, &url, &request).is_err());
        assert!(
            transport.seen.lock().unwrap().is_empty(),
            "no trust: no outer request"
        );
        for pin in [
            Pin::of_certificate(b"first trusted identity"),
            Pin::of_certificate(b"rotated trusted identity"),
        ] {
            crate::connect::client::install_service_identity(
                &crate::connect::client::ConnectServiceIdentity {
                    origin: origin.to_owned(),
                    leaf_sha256: pin.text(),
                },
            )
            .unwrap();
            assert!(matches!(
                connect(&transport, &url, &request),
                Err(HttpError::Protocol)
            ));
            assert_eq!(
                transport.seen.lock().unwrap().last().unwrap(),
                &(origin.to_owned(), pin)
            );
        }
        let cancel = Cancel::default();
        cancel.close();
        let mut cancelled = Request::new("GET", "/v1/questions".to_owned(), None);
        cancelled.cancel = Some(&cancel);
        assert!(connect(&transport, &url, &cancelled).is_err());
        assert_eq!(transport.seen.lock().unwrap().len(), 2);
    }
}
