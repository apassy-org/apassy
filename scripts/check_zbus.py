"""Limit the temporary RUSTSEC-2026-0724 exception to AccessKit's zbus 5."""

from pathlib import Path
import tomllib

ROOT = Path(__file__).resolve().parents[1]
CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"
# Check reverse dependencies as far as the window adapter. In particular,
# atspi re-exports zbus, so checking only direct zbus dependencies is insufficient.
USERS = {
    "zbus": {"accesskit_unix", "atspi-common", "atspi-proxies"},
    "atspi-common": {"accesskit_atspi_common", "atspi", "atspi-proxies"},
    "atspi-proxies": {"atspi"},
    "zbus-lockstep": {"atspi-common", "zbus-lockstep-macros"},
    "zbus-lockstep-macros": {"atspi-common"},
    "atspi": {"accesskit_unix"},
    "accesskit_atspi_common": {"accesskit_unix"},
    "accesskit_unix": {"accesskit_winit"},
}


def affected(version):
    core, _, prerelease = version.split("+", 1)[0].partition("-")
    parts = tuple(map(int, core.split(".")))
    return parts < (6, 9, 0) or (parts == (6, 9, 0) and bool(prerelease))


def check(packages):
    old = [p for p in packages if p["name"] == "zbus" and affected(p["version"])]
    if not old:
        raise SystemExit("Remove RUSTSEC-2026-0724 from .cargo/audit.toml and retire this guard")
    if len(old) != 1 or old[0]["version"] != "5.19.0" or old[0].get("source") != CRATES_IO:
        raise SystemExit("Only AccessKit's single crates.io copy of zbus 5.19.0 is exempt")

    # Cargo omits the version when a package name is unambiguous. A source
    # qualifier, when present, follows the version. Renames use the real name.
    used = False
    for package in packages:
        for dep in package.get("dependencies", []):
            words = dep.split()
            name = words[0]
            if name == "zbus":
                if len(words) > 1 and words[1] != old[0]["version"]:
                    continue
                used = True
            if name in USERS and package["name"] not in USERS[name]:
                raise SystemExit(f"Unexpected dependency in the zbus exception: {package['name']} -> {dep}")
    if not used:
        raise SystemExit("No AccessKit dependency on old zbus. Remove the exception and stale lock entries.")


if __name__ == "__main__":
    with (ROOT / "Cargo.lock").open("rb") as lock:
        check(tomllib.load(lock)["package"])
