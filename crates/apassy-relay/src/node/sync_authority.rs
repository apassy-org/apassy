//! Local operator boundary for an explicit standalone sync migration. The package
//! is public; the root fingerprint must come independently from the owner's screen.
use super::{NodeCliError, node_dir, parse_options};
use crate::server::operator::{self, Command};
use std::io::Read;
use std::os::unix::fs::MetadataExt;

pub fn command(args: &[String]) -> Result<i32, NodeCliError> {
    let options = parse_options(args, &["file", "confirm-root"], &[])?;
    let path = options.value("file").ok_or_else(|| {
        NodeCliError::usage("Pass --file with the public enrollment package from the owner device.")
    })?;
    let fingerprint = options.value("confirm-root").ok_or_else(||NodeCliError::usage("Compare the full root fingerprint on the owner device, then pass it with --confirm-root."))?;
    // Never derive the confirmation from the package or a remote server response.
    if fingerprint.len() != 64
        || !fingerprint
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(NodeCliError::usage(
            "--confirm-root needs all 64 lowercase hexadecimal characters from the owner device.",
        ));
    }
    let before = std::fs::symlink_metadata(path)
        .map_err(|_| NodeCliError::failed("Cannot inspect the enrollment package."))?;
    if !before.is_file() {
        return Err(NodeCliError::failed(
            "The enrollment package must be a regular file, not a symbolic link.",
        ));
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .open(path)
        .map_err(|_| NodeCliError::failed("The enrollment package cannot be opened."))?;
    let opened = file
        .metadata()
        .map_err(|_| NodeCliError::failed("Cannot inspect the enrollment package."))?;
    if !opened.is_file() || before.dev() != opened.dev() || before.ino() != opened.ino() {
        return Err(NodeCliError::failed(
            "The enrollment package must be a regular file.",
        ));
    }
    let mut bytes = Vec::new();
    file.take(256 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| NodeCliError::failed("Cannot read the enrollment package."))?;
    if bytes.len() > 256 * 1024 {
        return Err(NodeCliError::failed("The enrollment package is too large."));
    }
    let enrollment: apassy::sync::standalone_bootstrap::OperatorEnrollment =
        serde_json::from_slice(&bytes)
            .map_err(|_| NodeCliError::failed("The enrollment package is not valid."))?;
    enrollment.verify(fingerprint).map_err(|_| {
        NodeCliError::failed(
            "The complete fingerprint and signed registry must match the owner device.",
        )
    })?;
    let result = operator::send(
        &super::config::admin_socket(&node_dir(&options)?),
        &Command::StandaloneEnroll {
            enrollment,
            confirmed_fingerprint: fingerprint.to_owned(),
        },
    )
    .map_err(|error| NodeCliError::failed(error.to_string()))?;
    if options.json {
        println!("{result}");
    } else {
        println!(
            "The signed sync registry is installed. Choose Upgrade node sync authority again on the owner device to verify and finish enrollment."
        );
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn args(words: &[&str]) -> Vec<String> {
        words.iter().map(|word| (*word).to_owned()).collect()
    }
    #[test]
    fn synthetic_operator_requires_independently_supplied_complete_fingerprint() {
        let missing = command(&args(&["--file", "/nonexistent/public-enrollment.json"]));
        assert!(missing.is_err());
        for fingerprint in [
            "abcd",
            "ABCDEF",
            "000000000000000000000000000000000000000000000000000000000000000g",
        ] {
            let error = command(&args(&[
                "--file",
                "/nonexistent/public-enrollment.json",
                "--confirm-root",
                fingerprint,
            ]))
            .unwrap_err();
            assert!(error.message.contains("64 lowercase hexadecimal"));
        }
    }
}
