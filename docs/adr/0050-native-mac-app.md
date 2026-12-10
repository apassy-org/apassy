# ADR 0050 — A native SwiftUI Mac app over the Rust core

Date: 2026-12-04.
Status: accepted by the owner (2026-12-04: "Tak", and the answers to the three questions below).
Implementation in slices S0–S11; S0 is #207. No release, deployment or account change is
authorized by this ADR.

Design: the Apassy design system (a claude.ai Design System named "Apassy", revision of
2026-12-04), with its reference SwiftUI views (`native/ApassyMock.swift` in that design system,
not in this repository) and its journeys J1–J10. Slice S1 copies the views it ports into
`mac/`. UX evidence: the owner's live test of 0.5.23 on 2026-12-03 (root causes R1–R8; the test
record is the owner's, not in this repository).

Amends [ADR 0026](0026-simple-app.md) (the window), [ADR 0038](0038-touch-id-panel.md) (Touch ID
panel), and, at slice S11, [ADR 0037](0037-own-relay-open-source.md) stage 8,
[ADR 0041](0041-linux-window.md) and [ADR 0045](0045-linux-vault-passkeys.md) (the Linux window).

## Context

The Mac app draws its window, its question window and its owner checks with egui (eframe). The
live test of 2026-12-03 found that the question window lives in the drawing loop of the main
window (R1), that one approval shows two overlays (R3), and that five kinds of questions show five
ways (R4). Native macOS behaviour (a panel above every app and Space, `LAAuthenticationView` in
the same window, the menu bar, keyboard focus, VoiceOver, Liquid Glass) needs AppKit and SwiftUI.

The engine is almost free of egui already: `OwnerSession`, the inbox, notifications, the unlock
store and the updater do not use it. The coupling is `egui::Context::request_repaint` as a wake-up
and the auto-lock's reading of egui input events.

The iPhone app already uses the Rust vault core through a JSON C interface in the same signed
process (`ios/ApassyCore`, [ios-core-v1](../contracts/ios-core-v1.md)).

## Decision

1. **SwiftUI draws, Rust decides.** The Mac app is a SwiftUI app. The broker, the bouncer, the MCP
   bridge, the relay, sync, the node and the vault stay in Rust and run in the same process.
2. **The engine is `apassy::host`.** A Cargo feature `host` without eframe owns every service that
   the egui app started. Threads wake the UI through a `Waker` with a `Topic`, not through egui.
   The auto-lock hears activity through `Host::note_activity()`. Slice S0.
3. **A JSON C interface for the Mac.** A new crate `crates/apassy-mac-core` (static library) gives
   `apassy_mac_new`, `apassy_mac_call` (a JSON envelope as in ios-core-v1), `apassy_mac_free_string`
   (zeroizes) and `apassy_mac_free`. Rust pushes topics to Swift; Swift reads with `call` off the
   main thread. Only `reveal` returns a secret value, with an owner proof; copy writes the
   clipboard in Rust. The Mac binary does not link the iPhone core as well.
4. **Rust alone issues owner proofs.** The owner gate takes a `LocalAuthenticator`. On the Mac,
   Rust asks Swift for a check; Swift shows the check in the tray of the request panel with
   `LAAuthenticationView` on the same `LAContext` and evaluates the policy; Rust receives the
   outcome (or the passphrase) and issues the proof.
   - Rust trusts only the authenticator that the Mac app registers at start, in the same signed
     process; it verifies a passphrase itself. Proofs stay bound to the exact action and the vault
     epoch (ADR 0030).
   - On a cancel or a timeout, Swift invalidates the `LAContext`, and Rust discards a late result.
   - Rust applies the global owner window of ADR 0030 and its fresh-check exceptions; ADR 0048
     governs how production runs are routed. None of this policy moves to Swift.
   - This replaces the separate panel of ADR 0038 for the Mac app. The keychain ACLs of ADR 0038
     stay, and keychain access and the lifecycle probes stay in their signed helpers.
5. **One request panel.** Every question (run, credential request, access request, browser card)
   shows in one `NSPanel` (non-activating, status-bar level, all Spaces) that does not depend on
   the main window. The owner check, the passphrase and the end states (answered elsewhere,
   expired) show in its tray. Slice S2.
6. **The binary keeps its name and identity.** The executable stays `Contents/MacOS/apassy` with
   the bundle identifier `com.wydrox.apassy`, because the browser guard, the caller checks and the
   updater verify them. Command-line use of the same binary keeps working.
7. **Minimum macOS 26.0** for the Mac app (owner, 2026-12-04).
8. **Release after J1–J10.** Until the SwiftUI app covers journeys J1–J10, it is a development
   bundle that is not released; the egui app stays the released app and gets bug fixes only.
   The release that switches ships all six components at one version (AGENTS.md).
9. **No window on Linux.** When egui is removed (slice S11), Linux keeps `apassy owner serve`,
   the node and the command line, without a window (owner, 2026-12-04). That slice amends ADR 0037
   (stage 8), 0041 and 0045, defines the transition of the `apassy-vault` package, and decides
   what happens to Connect sync on Linux, which `owner serve` does not run today.

## Slices

S0 host engine · S1 app shell and read-only vault · S2 request panel end to end · S3 History with
Why and Next time · S4 agents (Add Agent, first request) · S5 credential requests and one queue for
every question kind · S6 item editing · S7 settings, devices, sync · S8 menu bar window, vault
switcher, Quick Access · S9 sharing · S10 the release switch · S11 egui removed.

## What this does not change

- The broker wire, the MCP tools, the relay contracts and the vault format.
- What needs an owner check, and how long an owner window lasts.
- The iPhone and Apple Watch apps.

## Not decided

- Whether an owner check on the Mac also signs a nonce with a Secure Enclave key, as the iPhone's
  answer key does.
