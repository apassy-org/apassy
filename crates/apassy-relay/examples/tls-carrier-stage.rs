//! Explicit private staging entrypoint; never used by the production relay binary.
use apassy_relay::server::tls_carrier::StagingServer;
use std::net::SocketAddr;
use std::sync::atomic::AtomicBool;

fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() != 2 {
        return Err(
            "usage: tls-carrier-stage LOOPBACK_LISTEN_IP:PORT FIXED_LOOPBACK_TLS_IP:PORT".into(),
        );
    }
    let server = StagingServer::bind(
        args[0].parse::<SocketAddr>()?,
        args[1].parse::<SocketAddr>()?,
    )?;
    eprintln!(
        "Private staging HTTP carrier listening on {}. No production routes enabled.",
        server.address()
    );
    server.serve(&AtomicBool::new(false))?;
    Ok(())
}
