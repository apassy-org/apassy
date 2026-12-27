# Linux session observer dependencies, 2026-12-27

[RUSTSEC-2026-0724](https://rustsec.org/advisories/RUSTSEC-2026-0724)
affects the D-Bus reader before zbus 6.9.0. A peer can interrupt screen lock
and sleep observation. Losing a source ends the owner window, but is not
itself a vault lock event. The [upstream fix](https://github.com/z-galaxy/zbus/pull/2251)
keeps the reader running across unknown header fields. Version 6 also accepts
unknown flags. The crates.io index lists 6.9.0 as unyanked. The archive SHA-256
matches the index and lockfile, `e4adc72f1c326825fe21d3f56b348c70f0c300910f33154204b9b661f0803142`.

The observer uses only `default-rt`. Its connection thread drives zbus during
idle periods, synchronous calls and the wait for a sleep acknowledgement.
The observer uses the same zruntime for timers and futures-lite to poll
callers' futures and streams. Only tests enable `service` and `p2p`.

The desktop starts observation synchronously during eframe window creation,
before opening the vault. The system and session bus handshakes share a
five-second deadline. Previously setup could wait indefinitely. Subsequent
calls each have a 500 ms limit. Signal threads bound `async_drop` to 500 ms
because a detached `RemoveMatch` write can hold the socket lock needed by
`Connection::close`. The bus thread also bounds that close to 500 ms.
Malformed state or sleep signals end reuse but leave monitoring in place.

zbus registers the local receiver only after the bus has confirmed `AddMatch`.
A signal in this short interval is lost. zbus 5.19.0 has the same order. The
heartbeat still finds a session that stays locked, and both subscriptions
start before the vault opens.

The new Linux crates are zbus and zbus_macros 6.9.0, zbus_utils 6.2.0,
zruntime 0.2.5 and zocket 0.2.2. All are MIT licensed and require at most
Rust 1.89. The workspace uses 1.97. zbus requires zcheapstr 1.3.0 and both
zruntime and zocket need libc 0.2.191, so all exact workspace libc pins move
together. libc 0.2.191 defines the `SYSPROTO_*` constants for macOS only, and
rustix 1.1.4 then fails to compile for iOS. rustix 1.1.5 is the first release
that compiles there, so both rustix pins move to it. The two new Windows-only packages, windows-sys and windows-link
0.101.0, allow MIT or Apache-2.0. The Linux package copies
[the notices and license texts](../../licenses/THIRD-PARTY-NOTICES.md).
The release workflow includes Cargo.lock in the SBOM input.

The desktop still links zbus 5.19.0 for AccessKit. The affected direct users
are accesskit_unix, atspi-common and atspi-proxies. No patched 5.x exists.
Accessibility of the Linux window can stop. Track AccessKit
[#881](https://github.com/AccessKit/accesskit/issues/881) and
[#927](https://github.com/AccessKit/accesskit/issues/927), and atspi
[#391](https://github.com/odilia-app/atspi/pull/391). Remove the
[exception](../../.cargo/audit.toml) and the [CI guard](../../scripts/check_zbus.py)
as soon as this dependency chain leaves the affected versions.

Both readers contribute to the Linux desktop build. The release checks in
`packaging/linux/build-vault-release.sh` still require glibc 2.31 or older
and at most 25 MiB per archive. Verify both architectures in Linux CI.
A lockfile review cannot establish either binary limit.
