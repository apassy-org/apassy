"""The relay image's build context holds every workspace member.

`docker build -f crates/apassy-relay/Dockerfile .` sends only what
crates/apassy-relay/Dockerfile.dockerignore lets in. Cargo loads the manifest of every
workspace member, also for `-p apassy-relay`, so a member that is not let in stops the
image build ("failed to read `/src/crates/<member>/Cargo.toml`"). PR CI does not build
the image; this test does the check instead.
"""

import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
IGNORE = ROOT / "crates/apassy-relay/Dockerfile.dockerignore"


def workspace_members():
    text = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
    workspace = re.search(r"^\[workspace\]\s*$(.*?)(?=^\[)", text, re.M | re.S)
    assert workspace, "no [workspace] table in Cargo.toml"
    members = re.search(r"^members\s*=\s*\[(.*?)\]", workspace.group(1), re.M | re.S)
    assert members, "no members list in [workspace]"
    return re.findall(r'"([^"]+)"', members.group(1))


def let_in():
    lines = IGNORE.read_text(encoding="utf-8").splitlines()
    return {line[1:].strip() for line in lines if line.startswith("!")}


class RelayImageContext(unittest.TestCase):
    def test_every_workspace_member_is_in_the_build_context(self):
        members = workspace_members()
        self.assertIn("crates/apassy-relay", members)
        allowed = let_in()
        for member in members:
            prefix = "" if member == "." else member.rstrip("/") + "/"
            for need in (prefix + "Cargo.toml", prefix + "src/"):
                with self.subTest(member=member, path=need):
                    self.assertIn(need, allowed, f"add !{need} to {IGNORE.relative_to(ROOT)}")
                    self.assertTrue((ROOT / need).exists(), f"{need} does not exist")


if __name__ == "__main__":
    unittest.main()
