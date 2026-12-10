#!/usr/bin/env python3
"""Validate operator-supplied public service identities for provisioned releases.

This never contacts a service or discovers certificates. Unprovisioned test and
self-host builds do not call this release gate. Only public origins/leaf hashes
are accepted; the canonical JSON is the exact Rust compile-time input.
"""
import argparse
import base64
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import plistlib
import re
from urllib.parse import urlsplit

# Source defaults: src/sync/relay_http.rs and src/node/tailnet.rs (also the phone
# push gateway). These are required client routes, not a claim of live PQ support.
REQUIRED_ORIGINS = frozenset({
    "https://apassy-relay.wyderka.cc",
    "https://push.apassy.wyderka.cc",
})
VARIABLE = "APASSY_FIRST_PARTY_SERVICE_IDENTITIES"
MAX_BYTES = 16 * 1024


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def canonical_origin(origin):
    if not isinstance(origin, str) or not origin.isascii() or any(ord(c) < 33 for c in origin):
        raise ValueError("service origin must be canonical HTTPS")
    url = urlsplit(origin)
    if (url.scheme != "https" or not url.hostname or url.username is not None
            or url.password is not None or url.path or url.query or url.fragment):
        raise ValueError("service origin must be canonical HTTPS")
    host = url.hostname
    if ":" in host:
        ipaddress.IPv6Address(host)
        authority = "[" + host + "]"
    else:
        if len(host) > 253 or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                                      for label in host.split(".")):
            raise ValueError("invalid service host")
        authority = host
    if url.port is not None:
        if not 1 <= url.port <= 65535 or url.port == 443:
            raise ValueError("noncanonical service port")
        authority += ":" + str(url.port)
    if origin != "https://" + authority:
        raise ValueError("service origin must be canonical HTTPS")
    return origin


def checked_pin(pin):
    if not isinstance(pin, str) or re.fullmatch(r"[A-Za-z0-9_-]{43}", pin) is None:
        raise ValueError("leaf_sha256 must be a full canonical base64url SHA-256")
    decoded = base64.urlsafe_b64decode(pin + "=")
    if len(decoded) != 32 or base64.urlsafe_b64encode(decoded).decode().rstrip("=") != pin:
        raise ValueError("leaf_sha256 must be a full canonical base64url SHA-256")
    return pin


def canonical_identities(raw):
    if not raw or len(raw) > MAX_BYTES:
        raise ValueError("official public service identities are missing or exceed 16 KiB")
    entries = json.loads(raw, object_pairs_hook=unique)
    if not isinstance(entries, list) or not 1 <= len(entries) <= 32:
        raise ValueError("expected one to 32 public service identities")
    seen = set()
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {"origin", "leaf_sha256"}:
            raise ValueError("service identity must contain only origin and leaf_sha256")
        origin, pin = entry["origin"], entry["leaf_sha256"]
        canonical_origin(origin)
        if origin in seen:
            raise ValueError("duplicate service origin")
        seen.add(origin)
        checked_pin(pin)
    if not REQUIRED_ORIGINS <= seen:
        raise ValueError("missing required official service origin")
    return json.dumps(sorted(entries, key=lambda entry: entry["origin"]),
                      sort_keys=True, separators=(",", ":")).encode("ascii")


def evidence(canonical):
    return {"service_identities_sha256": hashlib.sha256(canonical).hexdigest(),
            "origins": sorted(entry["origin"] for entry in json.loads(canonical))}


def canonical_watch_carrier(raw, canonical):
    if not raw or len(raw) > 4096:
        raise ValueError("official Watch carrier configuration is missing or exceeds 4 KiB")
    config = json.loads(raw, object_pairs_hook=unique)
    fields = {"carrier_origin", "carrier_leaf_sha256", "target_origin", "target_leaf_sha256"}
    if not isinstance(config, dict) or set(config) != fields:
        raise ValueError("Watch carrier must contain only public carrier/target origins and leaf hashes")
    canonical_origin(config["carrier_origin"])
    canonical_origin(config["target_origin"])
    checked_pin(config["carrier_leaf_sha256"])
    checked_pin(config["target_leaf_sha256"])
    pins = {entry["origin"]: entry["leaf_sha256"] for entry in json.loads(canonical)}
    if (config["target_origin"] != "https://apassy-relay.wyderka.cc"
            or pins.get(config["target_origin"]) != config["target_leaf_sha256"]):
        raise ValueError("Watch Connect carrier target must match the independently provisioned Connect identity")
    return json.dumps(config, sort_keys=True, separators=(",", ":")).encode("ascii")


def embedded(binary, canonical):
    tail = b""
    with binary.open("rb") as stream:
        while block := stream.read(1024 * 1024):
            data = tail + block
            if canonical in data:
                return
            tail = data[-len(canonical):]
    raise ValueError(f"{binary}: does not embed the exact verified public service identities")


def apple_binaries(archive):
    """Require both actual linked main executables, not just static core inputs."""
    wanted = {"com.wydrox.apassy.companion", "com.wydrox.apassy.companion.watchkitapp"}
    found = {}
    for info in (archive / "Products/Applications").rglob("*.app/Info.plist"):
        with info.open("rb") as source:
            values = plistlib.load(source)
        bundle = values.get("CFBundleIdentifier")
        if bundle not in wanted:
            continue
        executable = values.get("CFBundleExecutable")
        if (bundle in found or not isinstance(executable, str) or not executable
                or Path(executable).name != executable or executable in {".", ".."}):
            raise ValueError("invalid or duplicate release app executable")
        found[bundle] = info.parent / executable
    if set(found) != wanted:
        raise ValueError("archive must contain the iPhone and Apple Watch main apps")
    return found


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--identities", type=Path, help="public JSON file; otherwise use " + VARIABLE)
    parser.add_argument("--github-env", type=Path)
    parser.add_argument("--binary", type=Path, action="append", default=[])
    parser.add_argument("--apple-archive", type=Path)
    parser.add_argument("--output", type=Path, help="write public digest/origin evidence")
    parser.add_argument("--watch-carrier-output", type=Path, help="stage validated APASSY_WATCH_CARRIER_JSON in a new resource file")
    parser.add_argument("--watch-carrier", action="store_true", help="validate APASSY_WATCH_CARRIER_JSON and its archived Watch resource")
    args = parser.parse_args()
    # The legacy singular compile-time input can add/override trust. An official
    # build must use just one validated source, including across nested builds.
    if "APASSY_CONNECT_SERVICE_IDENTITY" in os.environ:
        raise ValueError("unset APASSY_CONNECT_SERVICE_IDENTITY for an official build")
    raw = args.identities.read_bytes() if args.identities else os.environ.get(VARIABLE, "").encode()
    canonical = canonical_identities(raw)
    apps = apple_binaries(args.apple_archive) if args.apple_archive else {}
    binaries = args.binary + list(apps.values())
    proof = evidence(canonical)
    if args.watch_carrier or args.watch_carrier_output:
        carrier = canonical_watch_carrier(os.environ.get("APASSY_WATCH_CARRIER_JSON", "").encode(), canonical)
        proof["watch_carrier_sha256"] = hashlib.sha256(carrier).hexdigest()
        if args.watch_carrier_output:
            with args.watch_carrier_output.open("xb") as target:
                target.write(carrier)
        if args.apple_archive:
            resource = apps["com.wydrox.apassy.companion.watchkitapp"].parent / "ApassyWatchCarrier.json"
            if resource.read_bytes() != carrier:
                raise ValueError("Watch archive does not bundle the exact verified carrier configuration")
    for binary in binaries:
        embedded(binary, canonical)
    if args.github_env:
        with args.github_env.open("a", encoding="utf-8") as target:
            target.write(VARIABLE + "=" + canonical.decode() + "\nAPASSY_PROVISIONED_RELEASE=1\n")
    if args.output:
        args.output.write_text(json.dumps(proof, sort_keys=True,
                                         separators=(",", ":")) + "\n", encoding="utf-8")
    # Safe as a shell command substitution: one line of schema-checked public JSON.
    print(canonical.decode())


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as error:
        raise SystemExit(f"service-trust: {error}")
