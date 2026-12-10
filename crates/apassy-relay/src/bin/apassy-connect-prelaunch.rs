//! Explicit foreground staging utility; never part of `apassy-relay serve`.
use apassy_relay::server::prelaunch_service::{Options, Service};
use std::path::Path;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() != 2 || !matches!(args[0].as_str(), "init" | "identity" | "serve") {
        eprintln!("Usage: apassy-connect-prelaunch init|identity|serve /absolute/staging.json");
        return ExitCode::FAILURE;
    }
    let result = (|| -> Result<(), Box<dyn std::error::Error>> {
        let options = Options::from_file(Path::new(&args[1]))?;
        match args[0].as_str() {
            "init" => options.initialize()?,
            "identity" => println!(
                "{}",
                serde_json::to_string(&options.provisioned_identity()?)?
            ),
            "serve" => {
                let service = Service::start(&options)?;
                println!("Isolated staging TLS: {}", service.addr);
                if let Some(addr) = service.carrier_addr {
                    println!("Isolated authenticated carrier HTTP: {addr}");
                }
                println!("{}", serde_json::to_string(&service.identity)?);
                println!("Press Enter (or close stdin) to stop. No production service is mounted.");
                let mut line = String::new();
                std::io::stdin().read_line(&mut line)?;
                service.stop();
            }
            _ => unreachable!(),
        }
        Ok(())
    })();
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
