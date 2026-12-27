"""Limit the temporary RUSTSEC-2026-0724 exception to AccessKit's zbus 5."""

from pathlib import Path
import tomllib

ROOT = Path(__file__).resolve().parents[1]
CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"
# The reviewed way from the old zbus up to the window adapter. A crate on it can
# re-export zbus (atspi does), so checking only the direct users is not enough.
USERS = {
    "zbus": {"accesskit_unix", "atspi-common", "atspi-proxies"},
    "atspi-common": {"accesskit_atspi_common", "atspi", "atspi-proxies"},
    "atspi-proxies": {"atspi"},
    "atspi": {"accesskit_unix"},
    "accesskit_atspi_common": {"accesskit_unix"},
    "accesskit_unix": {"accesskit_winit"},
}


def affected(version):
    core, _, prerelease = version.split("+", 1)[0].partition("-")
    parts = tuple(map(int, core.split(".")))
    return parts < (6, 9, 0) or (parts == (6, 9, 0) and bool(prerelease))


def refers(dependency, package):
    """Cargo writes `name`, `name version` or `name version (source)`, as short as it is clear."""
    name, _, rest = dependency.partition(" ")
    version, _, source = rest.partition(" ")
    return (
        name == package["name"]
        and version in ("", package["version"])
        and source in ("", f"({package.get('source')})")
    )


def check(packages):
    old = [p for p in packages if p["name"] == "zbus" and affected(p["version"])]
    if not old:
        raise SystemExit("Remove RUSTSEC-2026-0724 from .cargo/audit.toml and retire this guard")
    if len(old) != 1 or old[0]["version"] != "5.19.0" or old[0].get("source") != CRATES_IO:
        raise SystemExit("Only AccessKit's single crates.io copy of zbus 5.19.0 is exempt")

    # Follow only the packages that really reach the old copy.
    todo, seen = [old[0]], []
    while todo:
        package = todo.pop()
        seen.append(package)
        for user in packages:
            if not any(refers(dep, package) for dep in user.get("dependencies", [])):
                continue
            if user["name"] not in USERS[package["name"]] or user.get("source") != CRATES_IO:
                raise SystemExit(
                    f"Unexpected dependency in the zbus exception: {user['name']} -> {package['name']}"
                )
            if user["name"] in USERS and user not in seen and user not in todo:
                todo.append(user)
    if len(seen) == 1:
        raise SystemExit("No AccessKit dependency on old zbus. Remove the exception and stale lock entries.")


if __name__ == "__main__":
    with (ROOT / "Cargo.lock").open("rb") as lock:
        check(tomllib.load(lock)["package"])
