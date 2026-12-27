"""The global cargo-audit ignore is only for the AccessKit bridge."""

from pathlib import Path
import runpy
import unittest

check = runpy.run_path(str(Path(__file__).parents[1] / "check_zbus.py"))["check"]
CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"


def crate(name, version, *dependencies, source=CRATES_IO):
    return {"name": name, "version": version, "source": source, "dependencies": list(dependencies)}


OLD = crate("zbus", "5.19.0")
FIXED = crate("zbus", "6.9.0")
BRIDGE = crate("accesskit_unix", "0.24.2", "zbus 5.19.0")


class ZbusGuard(unittest.TestCase):
    def test_only_the_bridge_can_use_old_zbus(self):
        check([OLD, FIXED, BRIDGE, {"name": "apassy", "dependencies": ["zbus 6.9.0"]}])
        for name in ("apassy", "atspi-lookalike", "new-dependency"):
            with self.subTest(name=name), self.assertRaisesRegex(SystemExit, name):
                check([OLD, FIXED, BRIDGE, {
                    "name": name, "dependencies": [f"zbus 5.19.0 ({CRATES_IO})"],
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
            crate("accesskit_winit", "0.33.2", "accesskit_unix"),
            crate("accesskit_unix", "0.24.2", "atspi", "accesskit_atspi_common"),
            crate("accesskit_atspi_common", "0.20.0", "atspi-common 0.13.0"),
            crate("atspi", "0.29.0", "atspi-common 0.13.0", "atspi-proxies"),
            crate("atspi-proxies", "0.13.0", "atspi-common 0.13.0", "zbus 5.19.0"),
            crate("atspi-common", "0.13.0", "zbus 5.19.0", "zbus-lockstep"),
            crate("zbus-lockstep", "0.5.2"),
        ]
        check([OLD, FIXED, *chain])
        for dep in ("atspi", "atspi-common 0.13.0", "atspi-proxies", "accesskit_unix",
                    "accesskit_atspi_common"):
            with self.subTest(dep=dep), self.assertRaisesRegex(SystemExit, "apassy"):
                check([OLD, FIXED, *chain, {"name": "apassy", "dependencies": [dep]}])

        # Crates that do not reach the old copy are free to use.
        fixed = crate("atspi-common", "0.14.0", "zbus 6.9.0")
        for dep in ("zbus-lockstep", "atspi-common 0.14.0"):
            with self.subTest(dep=dep):
                check([OLD, FIXED, *chain, fixed, {"name": "apassy", "dependencies": [dep]}])

    def test_a_local_copy_of_a_reviewed_crate_is_not_exempt(self):
        with self.assertRaisesRegex(SystemExit, "accesskit_unix"):
            check([OLD, {"name": "accesskit_unix", "version": "0.24.2", "dependencies": ["zbus"]}])

    def test_an_unused_old_copy_is_reported(self):
        with self.assertRaisesRegex(SystemExit, "stale lock"):
            check([OLD, FIXED])

    def test_exception_must_expire(self):
        with self.assertRaisesRegex(SystemExit, "Remove RUSTSEC-2026-0724"):
            check([FIXED, {"name": "accesskit_unix", "dependencies": ["zbus"]}])
