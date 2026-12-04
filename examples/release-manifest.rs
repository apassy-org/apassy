//! Offline release tool. Never run with real signing keys in an agent session.
//! Build: cargo build --locked --example release-manifest --features vault
#[path = "../src/desktop/update/release_signature.rs"]
#[allow(dead_code)]
mod release_signature;

use aws_lc_rs::signature::{KeyPair, ML_DSA_65_SIGNING, PqdsaKeyPair};
use release_signature::{Root, hex, roots};
use std::fs;
use std::io::{Read, Write};
use std::path::Path;

fn bounded(path: &str, max: u64) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    fs::File::open(path)
        .map_err(|e| e.to_string())?
        .take(max + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > max {
        return Err("Input is too large.".into());
    }
    Ok(bytes)
}

fn create(path: &str, bytes: &[u8]) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| e.to_string())?;
    file.write_all(bytes)
        .and_then(|_| file.sync_all())
        .map_err(|e| e.to_string())
}

fn read_roots(path: &str) -> Result<Vec<Root>, String> {
    roots(std::str::from_utf8(&bounded(path, 32768)?).map_err(|_| "Roots must be UTF-8.")?)
}

fn check_artifact(
    bytes: &[u8],
    image: &str,
    expected_version: &str,
    expected_commit: &str,
) -> Result<(), String> {
    let value: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|_| "Malformed manifest.")?;
    let text = |field: &str| {
        value[field]
            .as_str()
            .ok_or_else(|| format!("Missing {field}"))
    };
    if text("version")? != expected_version || text("commit")? != expected_commit {
        return Err(
            "Manifest differs from the independently expected release version/commit.".into(),
        );
    }
    if release_signature::unhex(expected_commit, 20).is_err()
        || !expected_version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".+-".contains(&b))
        || expected_version.is_empty()
        || text("arch")? != "arm64"
        || value["notarized"] != true
        || !expected_commit.starts_with(text("build")?)
        || !(7..=40).contains(&text("build")?.len())
    {
        return Err("Invalid release identity, platform or notarization declaration.".into());
    }
    let filename = Path::new(image)
        .file_name()
        .and_then(|v| v.to_str())
        .ok_or("Invalid image path.")?;
    if filename != format!("Apassy-{expected_version}.dmg")
        || (text("file")? != "Apassy.dmg" && text("file")? != filename)
    {
        return Err("Image filename does not match release version.".into());
    }
    let mut file = fs::File::open(image).map_err(|e| e.to_string())?;
    let size = file.metadata().map_err(|e| e.to_string())?.len();
    if size == 0 || size > 1024 * 1024 * 1024 || value["size"].as_u64() != Some(size) {
        return Err("Image size mismatch.".into());
    }
    let mut hash = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
    let mut buffer = [0; 65536];
    loop {
        let len = file.read(&mut buffer).map_err(|e| e.to_string())?;
        if len == 0 {
            break;
        }
        hash.update(&buffer[..len]);
    }
    if text("sha256")? != hex(hash.finish().as_ref()) {
        return Err("Image SHA-256 mismatch.".into());
    }
    Ok(())
}

fn run(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("keygen") if args.len() == 5 => {
            let key = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).map_err(|_| "Key generation failed.")?;
            let root = Root { channel: args[1].clone(), key_id: args[2].clone(), public_key: hex(key.public_key().as_ref()) };
            let json = serde_json::to_string(&vec![root]).map_err(|e| e.to_string())?;
            roots(&json)?;
            if Path::new(&args[3]).exists() || Path::new(&args[4]).exists() { return Err("Output already exists; refusing to overwrite keys.".into()); }
            let private = key.to_pkcs8v1().map_err(|_| "Cannot encode key.")?;
            create(&args[3], private.as_ref())?;
            create(&args[4], json.as_bytes())?;
            println!("Created independent ML-DSA-65 key and public trust file. Protect the private file offline; authenticate the public file separately.");
        }
        Some("sign") if args.len() == 9 => {
            let roots = read_roots(&args[1])?;
            let root = roots.iter().find(|r| r.key_id == args[2]).ok_or("Unknown key ID.")?;
            let private = zeroize::Zeroizing::new(bounded(&args[3], 32768)?);
            let key = PqdsaKeyPair::from_pkcs8(&ML_DSA_65_SIGNING, &private).map_err(|_| "Invalid ML-DSA-65 PKCS#8 private key.")?;
            let bytes = bounded(&args[4], release_signature::MAX_BYTES as u64)?;
            check_artifact(&bytes, &args[5], &args[7], &args[8])?;
            let signed = release_signature::sign(&bytes, &key, root)?;
            create(&args[6], &signed)?;
            println!("Signed and verified release manifest; nothing published.");
        }
        Some("verify") if args.len() == 6 => {
            let roots = read_roots(&args[1])?;
            let bytes = bounded(&args[2], release_signature::MAX_BYTES as u64)?;
            release_signature::verify(&bytes, &roots)?;
            check_artifact(&bytes, &args[3], &args[4], &args[5])?;
            println!("Signature, exact image digest/size, platform, version and commit verified. Apple signing/notarization must be checked on macOS.");
        }
        _ => return Err("Usage:\n  release-manifest keygen CHANNEL KEY_ID PRIVATE.der ROOTS.json\n  release-manifest sign ROOTS.json KEY_ID PRIVATE.der UNSIGNED.json Apassy-VERSION.dmg SIGNED.json EXPECTED_VERSION EXPECTED_COMMIT\n  release-manifest verify ROOTS.json SIGNED.json Apassy-VERSION.dmg EXPECTED_VERSION EXPECTED_COMMIT\nChannels: production or private-staging. No command publishes or manages secrets.".into()),
    }
    Ok(())
}

fn main() {
    if let Err(error) = run(&std::env::args().skip(1).collect::<Vec<_>>()) {
        eprintln!("release-manifest: {error}");
        std::process::exit(1);
    }
}
