# Linux session observer dependencies, 2026-12-30

[RUSTSEC-2026-0724](https://rustsec.org/advisories/RUSTSEC-2026-0724)
affects the D-Bus reader before zbus 6.9.0. A peer can interrupt screen lock
and sleep observation. Losing a source ends the owner window, but is not
itself a vault lock event. The [upstream fix](https://github.com/z-galaxy/zbus/pull/2251)
keeps the reader running across unknown header fields. Version 6 also accepts
unknown flags.

[RUSTSEC-2026-0740](https://rustsec.org/advisories/RUSTSEC-2026-0740) affects zbus
before 5.19.2 and 6.10.0, and [RUSTSEC-2026-0741](https://rustsec.org/advisories/RUSTSEC-2026-0741)
affects zvariant before 5.15.2, which only AccessKit's zbus 5 chain uses. One message from a peer can end
the connection, use up memory or cause a panic. The lockfile has zbus 6.10.0 for the
observer, and zbus 5.19.2 with zvariant 5.15.2 for AccessKit. The crates.io index lists
them as unyanked. The archive SHA-256 of zbus 6.10.0 matches the lockfile,
`864b30029321e952c93213b115aa6d5f66380f0ae60d2b754acabcf5917cec74`.

The observer uses only `default-rt`. Its connection thread drives zbus during
idle periods, synchronous calls and the wait for a sleep acknowledgement.
The observer uses the same zruntime for timers and futures-lite to poll
callers' futures and streams. Since zruntime 0.3 its `Event` comes from
`zruntime::sync`, because `zruntime::Event` is now for the tasks of one thread. Only tests enable `service` and `p2p`.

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

The Linux crates are zbus and zbus_macros 6.10.0, zbus_utils 6.2.1,
zruntime 0.3.0 and zocket 0.2.2. All are MIT licensed and require at most
Rust 1.89. The workspace uses 1.97. zbus requires zcheapstr 1.3.0 and both
zruntime and zocket need libc 0.2.191, so all exact workspace libc pins move
together. libc 0.2.191 defines the `SYSPROTO_*` constants for macOS only, and
rustix 1.1.4 then fails to compile for iOS. rustix 1.1.5 is the first release
that compiles there, so both rustix pins move to it. The two new Windows-only packages, windows-sys and windows-link
0.101.0, allow MIT or Apache-2.0. The Linux package copies
[the notices and license texts](../../licenses/THIRD-PARTY-NOTICES.md).
The release workflow includes Cargo.lock in the SBOM input.

The desktop still links zbus 5 for AccessKit, through accesskit_unix, atspi-common
and atspi-proxies. Until 5.19.2 no patched 5.x existed, so `cargo audit` had an
exception for RUSTSEC-2026-0724 and a CI guard. Version 5.19.2 fixes all three
advisories, and both are removed.

Both readers contribute to the Linux desktop build. The release checks in
`packaging/linux/build-vault-release.sh` still require glibc 2.31 or older
and at most 25 MiB per archive. Verify both architectures in Linux CI.
A lockfile review cannot establish either binary limit.
