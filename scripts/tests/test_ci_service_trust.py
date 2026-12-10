"""Public release trust validation and nested Apple build wiring, without Cargo/Xcode/network."""
import base64
import importlib.util
import json
import os
from pathlib import Path
import plistlib
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/service-trust.py"
spec = importlib.util.spec_from_file_location("service_trust", SCRIPT)
trust = importlib.util.module_from_spec(spec)
spec.loader.exec_module(trust)
PIN = base64.urlsafe_b64encode(bytes(range(32))).decode().rstrip("=")
ENTRIES = [{"origin": origin, "leaf_sha256": PIN} for origin in sorted(trust.REQUIRED_ORIGINS)]
RAW = json.dumps(ENTRIES, indent=2).encode()
CANONICAL = trust.canonical_identities(RAW)
CARRIER = {"carrier_origin": "https://carrier.example:9443", "carrier_leaf_sha256": PIN,
           "target_origin": "https://apassy-relay.wyderka.cc", "target_leaf_sha256": PIN}


def clean_env(**changes):
    env = dict(os.environ)
    for key in (trust.VARIABLE, "APASSY_CONNECT_SERVICE_IDENTITY", "APASSY_WATCH_CARRIER_JSON",
                "APASSY_PROVISIONED_RELEASE", "APASSY_CORE_PROFILE"):
        env.pop(key, None)
    env.update(changes)
    return env


class ServiceTrustTests(unittest.TestCase):
    def test_source_default_routes_are_required(self):
        for path, origin in [("src/sync/relay_http.rs", ENTRIES[0]["origin"]),
                             ("src/node/tailnet.rs", ENTRIES[1]["origin"])]:
            self.assertIn('"' + origin + '"', (ROOT / path).read_text())

    def test_canonical_json_preserves_additional_operator_origins(self):
        extra = {"origin": "https://another.example:8443", "leaf_sha256": PIN}
        parsed = json.loads(trust.canonical_identities(json.dumps([extra] + ENTRIES[::-1]).encode()))
        self.assertIn(extra, parsed)
        self.assertEqual(len(parsed), 3)
        self.assertEqual(trust.canonical_identities(CANONICAL), CANONICAL)
        self.assertNotIn(b"\n", CANONICAL)

    def test_missing_malformed_duplicate_private_or_partial_config_is_refused(self):
        samples = [b"", b"[]", b"{}", b"null", b"x", b" " * (trust.MAX_BYTES + 1),
                   json.dumps(ENTRIES[:1]).encode(), json.dumps(ENTRIES * 2).encode(),
                   RAW.replace(b'"origin":', b'"origin":"https://evil.example","origin":', 1)]
        for field, value in [("private_key", "never accepted"), ("origin", "https://UPPER.example"),
                             ("origin", "http://127.0.0.1:9443"), ("origin", "https://other.example/"),
                             ("origin", "https://other.example:443"), ("origin", "https://other.example:08443"),
                             ("origin", "https://other.example?x=y"), ("origin", "https://a@other.example"),
                             ("leaf_sha256", PIN + "="), ("leaf_sha256", "short"),
                             ("leaf_sha256", "_" * 43)]:
            entries = [dict(entry) for entry in ENTRIES]
            entries[0][field] = value
            samples.append(json.dumps(entries).encode())
        for raw in samples:
            with self.subTest(raw=raw[:100]):
                with self.assertRaises(ValueError):
                    trust.canonical_identities(raw)

    def test_cli_exports_exact_single_line_and_checks_binary_bytes(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            identities, binary, envfile, output = [root / name for name in ("ids", "app", "env", "proof")]
            identities.write_bytes(RAW)
            binary.write_bytes(b"executable prefix" + CANONICAL + b"suffix")
            command = [sys.executable, "-I", str(SCRIPT), "--identities", str(identities),
                       "--binary", str(binary), "--github-env", str(envfile), "--output", str(output)]
            result = subprocess.run(command, env=clean_env(), capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, CANONICAL + b"\n")
            self.assertEqual(envfile.read_bytes(), trust.VARIABLE.encode() + b"=" + CANONICAL + b"\nAPASSY_PROVISIONED_RELEASE=1\n")
            self.assertEqual(json.loads(output.read_text()), trust.evidence(CANONICAL))
            binary.write_bytes(RAW)  # Equivalent JSON is not the verified compile-time bytes.
            self.assertNotEqual(subprocess.run(command, env=clean_env(), capture_output=True).returncode, 0)
            binary.write_bytes(CANONICAL)
            for singular in ("{}", ""):
                self.assertNotEqual(subprocess.run(command, env=clean_env(APASSY_CONNECT_SERVICE_IDENTITY=singular),
                                                   capture_output=True).returncode, 0)

    def test_watch_carrier_requires_public_schema_and_matching_independent_target(self):
        self.assertEqual(json.loads(trust.canonical_watch_carrier(json.dumps(CARRIER).encode(), CANONICAL)), CARRIER)
        for change in [{"target_leaf_sha256": base64.urlsafe_b64encode(b"x" * 32).decode().rstrip("=")},
                       {"target_origin": "https://push.apassy.wyderka.cc"},
                       {"carrier_origin": "https://carrier.example/"}, {"private_key": "forbidden"}]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                trust.canonical_watch_carrier(json.dumps(dict(CARRIER, **change)).encode(), CANONICAL)

    def test_archive_requires_phone_watch_and_exact_bundled_carrier_before_upload(self):
        with tempfile.TemporaryDirectory() as temp:
            archive = Path(temp)
            phone = archive / "Products/Applications/Phone.app"
            watch = phone / "Watch/Watch.app"
            for app, bundle in [(phone, "com.wydrox.apassy.companion"),
                                (watch, "com.wydrox.apassy.companion.watchkitapp")]:
                app.mkdir(parents=True, exist_ok=True)
                (app / "Info.plist").write_bytes(plistlib.dumps({"CFBundleIdentifier": bundle,
                                                               "CFBundleExecutable": "main"}))
                (app / "main").write_bytes(CANONICAL)
            carrier = trust.canonical_watch_carrier(json.dumps(CARRIER).encode(), CANONICAL)
            (watch / "ApassyWatchCarrier.json").write_bytes(carrier)
            command = [sys.executable, "-I", str(SCRIPT), "--apple-archive", str(archive), "--watch-carrier"]
            env = clean_env(APASSY_FIRST_PARTY_SERVICE_IDENTITIES=RAW.decode(),
                            APASSY_WATCH_CARRIER_JSON=json.dumps(CARRIER))
            self.assertEqual(subprocess.run(command, env=env, capture_output=True).returncode, 0)
            for path in [watch / "main", phone / "main", watch / "ApassyWatchCarrier.json"]:
                before = path.read_bytes()
                path.write_bytes(b"wrong")
                self.assertNotEqual(subprocess.run(command, env=env, capture_output=True).returncode, 0)
                path.write_bytes(before)
            (watch / "Info.plist").unlink()
            self.assertNotEqual(subprocess.run(command, env=env, capture_output=True).returncode, 0)

    def test_real_core_script_transfers_same_canonical_value_to_phone_and_watch(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "scripts").mkdir()
            for name in ("service-trust.py", "build-ios-core.sh"):
                shutil.copy2(ROOT / "scripts" / name, root / "scripts" / name)
            (root / "bin").mkdir()
            cargo = root / "bin/cargo"
            cargo.write_text('''#!/bin/bash
set -eu
if [ "$1" = metadata ]; then printf '{"target_directory":"%s"}\\n' "$TEST_TARGET_DIR"; exit; fi
while [ "$#" -gt 0 ]; do
  if [ "$1" = --target ]; then target=$2; shift; fi
  shift
done
printf '%s\\n' "${APASSY_FIRST_PARTY_SERVICE_IDENTITIES-unset}" >> "$TEST_CALLS"
mkdir -p "$TEST_TARGET_DIR/$target/release"
printf '%s' "${APASSY_FIRST_PARTY_SERVICE_IDENTITIES-unset}" > "$TEST_TARGET_DIR/$target/release/libapassy_core.a"
''')
            cargo.chmod(0o755)
            for name, body in [("rustup", 'printf "aarch64-apple-ios\\naarch64-apple-watchos\\n"'), ("xcodebuild", "exit 0")]:
                tool = root / "bin" / name
                tool.write_text("#!/bin/bash\n" + body + "\n")
                tool.chmod(0o755)
            env = clean_env(PATH=str(root / "bin") + ":" + os.environ["PATH"],
                            TEST_TARGET_DIR=str(root / "target"), TEST_CALLS=str(root / "calls"),
                            APASSY_PROVISIONED_RELEASE="1", APASSY_FIRST_PARTY_SERVICE_IDENTITIES=RAW.decode())
            command = ["bash", str(root / "scripts/build-ios-core.sh"), "device", "watch"]
            result = subprocess.run(command, env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((root / "calls").read_text().splitlines(), [CANONICAL.decode()] * 2)
            (root / "calls").unlink()
            env.pop(trust.VARIABLE)
            self.assertNotEqual(subprocess.run(command, env=env, capture_output=True).returncode, 0)
            self.assertFalse((root / "calls").exists())
            env.pop("APASSY_PROVISIONED_RELEASE")
            result = subprocess.run(command, env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((root / "calls").read_text().splitlines(), ["unset"] * 2)

    def test_actual_testflight_upload_gate_requires_both_inputs_and_cleans_its_resource(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "scripts").mkdir()
            (root / "bin").mkdir()
            resource = root / "ios/ApassyCompanion/Watch/Resources/ApassyWatchCarrier.json"
            resource.parent.mkdir(parents=True)
            for name in ("service-trust.py", "ios-testflight.sh"):
                shutil.copy2(ROOT / "scripts" / name, root / "scripts" / name)
            git = root / "bin/git"
            git.write_text('#!/bin/bash\nprintf "%s\\n" "$*" >> "$TEST_CALLS"\n'
                           'if [ "$1" = rev-parse ]; then printf "%040d\\n" 1; fi\n')
            git.chmod(0o755)
            (root / "bin/python3").symlink_to(sys.executable)
            command = ["bash", str(root / "scripts/ios-testflight.sh")]
            env = clean_env(PATH=str(root / "bin") + ":" + os.environ["PATH"], TEST_CALLS=str(root / "calls"))
            for name in ("APASSY_TEAM", "APASSY_BUILD_COMMIT"):
                env.pop(name, None)
            result = subprocess.run(command, env=env, capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("service identities are missing", result.stderr)
            self.assertIn("fetch --no-tags origin main", (root / "calls").read_text())
            env[trust.VARIABLE] = RAW.decode()
            result = subprocess.run(command, env=env, capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Watch carrier configuration is missing", result.stderr)
            self.assertFalse(resource.exists())
            env["APASSY_WATCH_CARRIER_JSON"] = json.dumps(CARRIER)
            result = subprocess.run(command, env=env, capture_output=True, text=True)
            self.assertIn("set APASSY_TEAM", result.stderr)
            self.assertFalse(resource.exists(), "its generated public resource must be cleaned after a later failure")
            (root / "calls").unlink()
            env.pop(trust.VARIABLE)
            env.pop("APASSY_WATCH_CARRIER_JSON")
            result = subprocess.run(command + ["--no-upload"], env=env, capture_output=True, text=True)
            self.assertIn("set APASSY_TEAM", result.stderr)
            self.assertNotIn("fetch", (root / "calls").read_text())

    def test_only_trusted_events_provision_ci_and_release_gate_requires_readback(self):
        ci = (ROOT / ".github/workflows/ci.yml").read_text()
        self.assertIn("github.event_name == 'push' && github.ref == 'refs/heads/main' && vars.APASSY_FIRST_PARTY_SERVICE_IDENTITIES != ''", ci)
        self.assertIn("scripts/service-trust.py --binary target/release/apassy-app", ci)
        relay = (ROOT / ".github/workflows/relay-image.yml").read_text()
        self.assertEqual(relay.count("if: needs.guard.outputs.publish == 'true'\n        env:\n          APASSY_FIRST_PARTY_SERVICE_IDENTITIES:"), 4)
        self.assertIn('--build-arg "APASSY_FIRST_PARTY_SERVICE_IDENTITIES=${APASSY_FIRST_PARTY_SERVICE_IDENTITIES:-}"', relay)
        self.assertIn('git merge-base --is-ancestor "$GITHUB_SHA" origin/main', relay)
        release = (ROOT / ".github/workflows/release.yml").read_text()
        self.assertIn('--binary "$RUNNER_TEMP/apassy-release/apassy"', release)
        self.assertIn('target/offline-signing/service-trust.json', release)
        ios = (ROOT / "scripts/ios-testflight.sh").read_text()
        self.assertLess(ios.index('--apple-archive "$archive" --watch-carrier'), ios.index('xcodebuild -exportArchive'))


if __name__ == "__main__":
    unittest.main()
