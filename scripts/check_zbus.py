"""Limit the temporary RUSTSEC-2026-0724 exception to AccessKit's zbus 5."""

from pathlib import Path
import tomllib

ROOT = Path(__file__).resolve().parents[1]
ACCESSKIT = {
    "accesskit_unix", "atspi", "atspi-common", "atspi-proxies",
    "zbus-lockstep", "zbus-lockstep-macros",
}


def affected(version):
    core, _, prerelease = version.split("+", 1)[0].partition("-")
    parts = tuple(map(int, core.split(".")))
    return parts < (6, 9, 0) or (parts == (6, 9, 0) and bool(prerelease))


def check(packages):
    old = {p["version"] for p in packages if p["name"] == "zbus" and affected(p["version"])}
    if not old:
        raise SystemExit("Remove RUSTSEC-2026-0724 from .cargo/audit.toml and retire this guard")
    if any(not v.startswith("5.") for v in old):
        raise SystemExit(f"Only AccessKit's zbus 5 is exempt, found {sorted(old)}")

    # Cargo omits the version when a package name is unambiguous. A source
    # qualifier, when present, follows the version. Renames use the real name.
    users = set()
    for package in packages:
        for dep in package.get("dependencies", []):
            words = dep.split()
            if words[0] == "zbus" and (len(words) == 1 or words[1] in old):
                users.add(package["name"])
    if unexpected := users - ACCESSKIT:
        raise SystemExit(f"Unexpected dependency on vulnerable zbus: {sorted(unexpected)}")
    if not users:
        raise SystemExit("No AccessKit dependency on old zbus. Remove the exception and stale lock entries.")


if __name__ == "__main__":
    with (ROOT / "Cargo.lock").open("rb") as lock:
        check(tomllib.load(lock)["package"])
