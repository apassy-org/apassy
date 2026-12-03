#!/usr/bin/env python3
"""Validate owner-provisioned public release roots and read them back from a binary."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re


def unique(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError(f"duplicate JSON key: {key}")
        value[key] = item
    return value


def validate_roots(raw):
    if not raw or len(raw) > 32768:
        raise ValueError("Production release roots are not provisioned or exceed the size limit")
    roots = json.loads(raw, object_pairs_hook=unique)
    if not isinstance(roots, list) or not 1 <= len(roots) <= 4:
        raise ValueError("Expected one to four public release roots")
    ids = set()
    for root in roots:
        if not isinstance(root, dict) or set(root) != {"key_id", "channel", "public_key"}:
            raise ValueError("Invalid public root fields")
        key_id = root["key_id"]
        if not isinstance(key_id, str) or re.fullmatch(r"[A-Za-z0-9-]{1,64}", key_id) is None or key_id in ids:
            raise ValueError("Invalid or duplicated release root ID")
        ids.add(key_id)
        if root["channel"] != "production":
            raise ValueError("A production promotion cannot trust private-staging roots")
        if not isinstance(root["public_key"], str) or re.fullmatch(r"[0-9a-f]{3904}", root["public_key"]) is None:
            raise ValueError("Expected a lowercase raw ML-DSA-65 public key")
    return {"roots_sha256": hashlib.sha256(raw).hexdigest(), "channel": "production", "key_ids": sorted(ids)}


def embedded(binary, raw):
    tail = b""
    with binary.open("rb") as stream:
        while block := stream.read(1024 * 1024):
            joined = tail + block
            if raw in joined:
                return
            tail = joined[-len(raw):]
    raise ValueError("The CI binary does not embed the exact owner-provisioned roots; rebuild with trusted build configuration")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--roots", type=Path, help="public JSON file; otherwise use APASSY_RELEASE_ROOTS_JSON")
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    raw = args.roots.read_bytes() if args.roots else os.environ.get("APASSY_RELEASE_ROOTS_JSON", "").encode()
    evidence = validate_roots(raw)
    embedded(args.binary, raw)
    args.output.write_text(json.dumps(evidence, sort_keys=True, separators=(",", ":")), encoding="utf-8")
    print(f"Read back production release roots from CI binary: {evidence['roots_sha256']}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as error:
        raise SystemExit(f"release-trust: {error}")
