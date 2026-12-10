"""Synthetic, non-network promotion metadata rejection checks; no real keys."""
import base64
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "promote-pq-release.py"
spec = importlib.util.spec_from_file_location("promotion", SCRIPT)
promotion = importlib.util.module_from_spec(spec)
spec.loader.exec_module(promotion)


class PromotionMetadata(unittest.TestCase):
    def setUp(self):
        self.args = SimpleNamespace(repository="example/repo", commit="a" * 40, version="1.2.3", release_run_id="12")
        self.roots = json.dumps([{"key_id": "synthetic", "channel": "production", "public_key": "00" * 1952}]).encode()
        self.record = promotion.trust.validate_roots(self.roots)
        self.stage = {"schema": 1, **vars(self.args), "release_run_attempt": "1", "ci_run_id": "11", "ci_artifact_attempt": "1"}
        self.unsigned = {"version": "1.2.3", "commit": "a" * 40, "arch": "arm64", "notarized": True, "sha256": "b" * 64, "size": 123}
        self.signed = {**self.unsigned, "release_proof": {"synthetic": "cryptographic checks are separate"}}

    def check(self):
        promotion.check_metadata(self.stage, self.signed, self.unsigned, self.record, self.roots, self.args)

    def test_exact_handoff_passes_metadata_only(self):
        self.check()

    def test_unsigned_cannot_cross_boundary(self):
        self.signed.pop("release_proof")
        with self.assertRaisesRegex(ValueError, "Unsigned"):
            self.check()

    def test_signed_different_rebuild_or_metadata_rejected(self):
        for field in ("commit", "sha256", "size", "version", "arch", "notarized"):
            with self.subTest(field=field):
                original = self.signed[field]
                self.signed[field] = "different"
                with self.assertRaisesRegex(ValueError, "different metadata"):
                    self.check()
                self.signed[field] = original

    def test_foreign_source_identity_rejected(self):
        for field in ("repository", "commit", "version", "release_run_id"):
            with self.subTest(field=field):
                original = self.stage[field]
                self.stage[field] = "different"
                with self.assertRaises(ValueError):
                    self.check()
                self.stage[field] = original

    def test_root_substitution_and_private_staging_rejected(self):
        self.record["roots_sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "Build trust differs"):
            self.check()
        roots = json.loads(self.roots)
        roots[0]["channel"] = "private-staging"
        with self.assertRaisesRegex(ValueError, "private-staging"):
            promotion.trust.validate_roots(json.dumps(roots).encode())

    def test_promotion_requires_the_independently_approved_service_pins(self):
        def encoded(byte):
            return base64.urlsafe_b64encode(bytes([byte]) * 32).decode().rstrip("=")

        services = [{"origin": origin, "leaf_sha256": encoded(1)}
                    for origin in sorted(promotion.service_trust.REQUIRED_ORIGINS)]
        approved = promotion.service_trust.canonical_identities(json.dumps(services).encode())
        record = promotion.service_trust.evidence(approved)
        promotion.check_service_trust(record, approved)
        services[0]["leaf_sha256"] = encoded(2)
        changed = promotion.service_trust.canonical_identities(json.dumps(services).encode())
        with self.assertRaisesRegex(ValueError, "approved service pins"):
            promotion.check_service_trust(record, changed)

    def test_duplicate_root_keys_rejected(self):
        with self.assertRaisesRegex(ValueError, "duplicate"):
            promotion.trust.validate_roots(b'[{"key_id":"a","key_id":"b"}]')


if __name__ == "__main__":
    unittest.main()
