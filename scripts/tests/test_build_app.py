#!/usr/bin/env python3
"""Check the bundle selector without a macOS build."""

import os
from pathlib import Path
import plistlib
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "build-app.sh"


class BuildAppTests(unittest.TestCase):
    def run_selector(self, ui):
        with tempfile.TemporaryDirectory() as scratch:
            # Stop valid selections at the platform check, on every test host.
            uname = Path(scratch) / "uname"
            uname.write_text("#!/bin/sh\nprintf '%s\\n' Linux\n")
            uname.chmod(0o755)
            env = {
                "PATH": f"{scratch}{os.pathsep}{os.defpath}",
                "TMPDIR": scratch,
            }
            if ui is not None:
                env["APASSY_MAC_UI"] = ui
            return subprocess.run(
                ["/bin/bash", str(SCRIPT)], env=env, capture_output=True, text=True, timeout=5,
            )

    def test_accepts_default_egui_and_swiftui(self):
        for ui in (None, "egui", "swiftui"):
            with self.subTest(ui=ui):
                result = self.run_selector(ui)
                self.assertEqual(result.returncode, 1)
                self.assertIn("this script runs on macOS only", result.stderr)

    def test_swiftui_release_keeps_the_name_and_identity_of_the_released_app(self):
        # Xcode names its product "Apassy Next.app". The release copies only its
        # executable into Apassy.app with the Info.plist of the egui releases.
        script = SCRIPT.read_text()
        for line in (
            'APP="$STAGE/Apassy.app"',
            'fill_plist packaging/Info.plist "$APP/Contents/Info.plist"',
            'cp "$MAIN_EXE_SOURCE" "$APP/Contents/MacOS/apassy"',
            'Set :LSMinimumSystemVersion 26.0',
            'Add :ApassyMacUI string swiftui',
            'Add :CFBundleURLTypes:0:CFBundleURLSchemes:0 string otpauth',
        ):
            self.assertIn(line, script)
        with (SCRIPT.parents[1] / "packaging/Info.plist").open("rb") as stream:
            info = plistlib.load(stream)
        self.assertEqual(info["CFBundleIdentifier"], "com.wydrox.apassy")
        self.assertEqual(info["CFBundleExecutable"], "apassy")
        self.assertEqual(info["CFBundleName"], "Apassy")
        self.assertEqual(info["CFBundleDisplayName"], "Apassy")
        # The egui app cannot open a link, so only the swiftui branch adds the scheme.
        self.assertNotIn("CFBundleURLTypes", info)

    def test_rejects_other_values_before_checking_the_host(self):
        for ui in ("", "SwiftUI", "unknown"):
            with self.subTest(ui=ui):
                result = self.run_selector(ui)
                self.assertEqual(result.returncode, 2)
                self.assertIn("APASSY_MAC_UI must be egui or swiftui", result.stderr)
                self.assertEqual(result.stdout, "")


if __name__ == "__main__":
    unittest.main()
