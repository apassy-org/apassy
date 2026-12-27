"""The global cargo-audit ignore is only for the AccessKit bridge."""

from pathlib import Path
import runpy
import unittest

check = runpy.run_path(str(Path(__file__).parents[1] / "check_zbus.py"))["check"]
OLD = {
    "name": "zbus", "version": "5.19.0",
    "source": "registry+https://github.com/rust-lang/crates.io-index",
}
FIXED = {"name": "zbus", "version": "6.9.0"}
BRIDGE = {"name": "accesskit_unix", "dependencies": ["zbus 5.19.0"]}


class ZbusGuard(unittest.TestCase):
    def test_only_the_bridge_can_use_old_zbus(self):
        check([OLD, FIXED, BRIDGE, {"name": "apassy", "dependencies": ["zbus 6.9.0"]}])
        for name in ("apassy", "atspi-lookalike", "new-dependency"):
            with self.subTest(name=name), self.assertRaisesRegex(SystemExit, name):
                check([OLD, FIXED, BRIDGE, {
                    "name": name, "dependencies": ["zbus 5.19.0 (registry+https://example.org)"],
                }])

    def test_single_version_can_be_unqualified(self):
        with self.assertRaisesRegex(SystemExit, "apassy"):
            check([OLD, {"name": "apassy", "dependencies": ["zbus"]}])

    def test_prerelease_and_older_majors_are_not_exempt(self):
        for version in ("4.4.0", "6.8.0", "6.9.0-rc.1"):
            with self.subTest(version=version), self.assertRaisesRegex(SystemExit, "Only AccessKit"):
                check([OLD, BRIDGE, {"name": "zbus", "version": version}])

    def test_exemption_requires_one_reviewed_registry_copy(self):
        other = dict(OLD, version="5.18.0")
        git = dict(OLD, source="git+https://example.org/zbus")
        for versions in ([OLD, other], [OLD, git], [git], [other]):
            with self.subTest(versions=versions), self.assertRaisesRegex(SystemExit, "crates.io"):
                check([*versions, FIXED, BRIDGE])

    def test_accesskit_chain_cannot_be_used_as_a_back_door(self):
        chain = [
            {"name": "accesskit_winit", "dependencies": ["accesskit_unix"]},
            {"name": "accesskit_unix", "dependencies": ["atspi", "accesskit_atspi_common"]},
            {"name": "atspi", "dependencies": ["atspi-common", "atspi-proxies"]},
            {"name": "atspi-common", "dependencies": ["zbus 5.19.0", "zbus-lockstep"]},
        ]
        check([OLD, FIXED, *chain])
        for dep in ("atspi", "atspi-common 0.13.0", "atspi-proxies", "accesskit_unix",
                    "accesskit_atspi_common", "zbus-lockstep", "zbus-lockstep-macros"):
            with self.subTest(dep=dep), self.assertRaisesRegex(SystemExit, "apassy"):
                check([OLD, FIXED, *chain, {"name": "apassy", "dependencies": [dep]}])

    def test_exception_must_expire(self):
        with self.assertRaisesRegex(SystemExit, "Remove RUSTSEC-2026-0724"):
            check([FIXED, {"name": "accesskit_unix", "dependencies": ["zbus"]}])
