//! Explicit TLS key-exchange policy shared by all Rust transports.
//!
//! Paired node routes have no classical alternative. Public Web PKI and third-party
//! routes offer hybrid first while retaining interoperability with classical peers.
//! Certificate authentication is configured separately by each caller.

use rustls::crypto::{CryptoProvider, aws_lc_rs};
use std::sync::Arc;

/// Offer the standardized hybrid group first, regardless of Cargo feature unification.
pub fn external_provider() -> Arc<CryptoProvider> {
    let mut provider = aws_lc_rs::default_provider();
    provider
        .kx_groups
        .retain(|group| group.name() != rustls::NamedGroup::X25519MLKEM768);
    provider
        .kx_groups
        .insert(0, aws_lc_rs::kx_group::X25519MLKEM768);
    Arc::new(provider)
}

/// Require hybrid key exchange on a paired node route, including an inner tunnel.
pub fn paired_provider() -> Arc<CryptoProvider> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
    Arc::new(provider)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::broker::http::TlsClient;
    use crate::net::{NodeCertificate, Pin, tls_front};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
    use rustls::{ClientConnection, ServerConfig, ServerConnection};
    use std::io::{Cursor, Read, Write};

    /// Keep the transport buffer until Rustls has consumed every byte. `read_tls`
    /// may read only a prefix (its initial deframer read is 4096 bytes); discarding
    /// a temporary cursor here truncates the larger ML-DSA handshake flight.
    fn receive<Data: rustls::SideData>(
        receiver: &mut rustls::ConnectionCommon<Data>,
        wire: &[u8],
    ) -> Result<(), rustls::Error> {
        let mut cursor = Cursor::new(wire);
        while cursor.position() < wire.len() as u64 {
            let read = receiver.read_tls(&mut cursor).unwrap();
            assert!(
                read > 0,
                "TLS receiver stopped before consuming its wire bytes"
            );
            receiver.process_new_packets()?;
        }
        Ok(())
    }

    /// Exchange actual TLS records without opening a socket. No verifier bypasses.
    fn handshake(
        tls: &TlsClient,
        server: Arc<ServerConfig>,
    ) -> Result<(ClientConnection, ServerConnection), rustls::Error> {
        let mut client = ClientConnection::new(
            tls.client_config(),
            ServerName::try_from("localhost").unwrap(),
        )
        .unwrap();
        let mut server = ServerConnection::new(server).unwrap();
        for _ in 0..20 {
            let mut wire = Vec::new();
            client.write_tls(&mut wire).unwrap();
            let client_bytes = wire.len();
            receive(&mut server, &wire)?;
            let mut wire = Vec::new();
            server.write_tls(&mut wire).unwrap();
            let server_bytes = wire.len();
            receive(&mut client, &wire)?;
            assert!(
                client_bytes + server_bytes > 0,
                "unfinished TLS handshake made no transport progress"
            );
            if !client.is_handshaking() && !server.is_handshaking() {
                return Ok((client, server));
            }
        }
        panic!("the handshake did not finish");
    }

    fn assert_hybrid(tls: &TlsClient, server: Arc<ServerConfig>) {
        let (mut client, mut server) = handshake(tls, server).expect("authenticated handshake");
        for group in [
            client.negotiated_key_exchange_group(),
            server.negotiated_key_exchange_group(),
        ] {
            assert_eq!(group.unwrap().name(), rustls::NamedGroup::X25519MLKEM768);
        }
        assert_eq!(
            client.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
        // A synthetic secret is written only after the handshake has authenticated the peer.
        client
            .writer()
            .write_all(b"synthetic-after-authentication")
            .unwrap();
        let mut wire = Vec::new();
        client.write_tls(&mut wire).unwrap();
        receive(&mut server, &wire).unwrap();
        let mut plaintext = [0; b"synthetic-after-authentication".len()];
        server.reader().read_exact(&mut plaintext).unwrap();
        assert_eq!(&plaintext, b"synthetic-after-authentication");
    }

    #[test]
    fn ordinary_direct_and_tunnel_constructors_require_hybrid_and_node_identity() {
        let node = NodeCertificate::generate("Synthetic TLS node").unwrap();
        let client = TlsClient::pinned(&node.pin).unwrap();
        assert_hybrid(
            &client,
            tls_front::server_config(&node.der, &node.key).unwrap(),
        );
        let picker = Arc::new(
            crate::node::public_cert::CertPicker::new(&node, "abcdefghij.node.example.test")
                .unwrap(),
        );
        assert_hybrid(
            &client,
            picker
                .config(crate::node::tunnel::frame::Kind::Device)
                .unwrap(),
        );
        let wrong = TlsClient::pinned(&Pin::of_certificate(b"substituted identity")).unwrap();
        assert!(
            handshake(
                &wrong,
                tls_front::server_config(&node.der, &node.key).unwrap()
            )
            .is_err()
        );
        assert!(
            handshake(
                &wrong,
                picker
                    .config(crate::node::tunnel::frame::Kind::Device)
                    .unwrap()
            )
            .is_err()
        );
    }

    #[test]
    fn paired_client_refuses_classical_kex_even_with_correct_ml_dsa_identity() {
        let node = NodeCertificate::generate("Synthetic classical KEX").unwrap();
        let client = TlsClient::pinned(&node.pin).unwrap();
        let mut provider = aws_lc_rs::default_provider();
        provider.kx_groups = vec![aws_lc_rs::kx_group::X25519];
        let server = ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(node.der)],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(node.key.to_vec())),
            )
            .unwrap();
        assert!(handshake(&client, Arc::new(server)).is_err());
    }

    #[test]
    fn paired_client_refuses_hybrid_kex_with_classical_identity_and_correct_pin() {
        let pki = crate::broker::http::test_support::test_tls();
        let client = TlsClient::pinned(&Pin::of_certificate(&pki.leaf)).unwrap();
        assert!(handshake(&client, pki.config).is_err());
    }

    #[test]
    fn external_platform_trust_interoperates_with_hybrid_and_classical_servers() {
        let pki = crate::broker::http::test_support::test_tls();
        assert_hybrid(&pki.client, Arc::clone(&pki.config));
        // Use the ordinary server's authenticated resolver, changing only the KEX offer.
        let mut provider = aws_lc_rs::default_provider();
        provider.kx_groups = vec![aws_lc_rs::kx_group::X25519];
        let classical = ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::clone(&pki.config.cert_resolver));
        let (client, _) = handshake(&pki.client, Arc::new(classical)).unwrap();
        assert_eq!(
            client.negotiated_key_exchange_group().unwrap().name(),
            rustls::NamedGroup::X25519
        );
        let unrelated = crate::broker::http::test_support::test_tls();
        assert!(handshake(&unrelated.client, pki.config).is_err());
    }
}
