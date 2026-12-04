# ADR 0050 — A native Mac window: SwiftUI over the Rust desktop backend

Date: 2026-12-04.
Status: PROPOSED. The owner chose this option on 2026-12-04 ("do it"), then asked for the whole
interface in SwiftUI, "not 1:1, but SwiftUI, good standards and good UX" (2026-12-04). Stages 1
to 5 are built on the branch `feat/native-mac-window`: every place of the egui window has a
SwiftUI view over `src/desktop/headless/`. Nothing is released or published; no release is
authorized by this ADR.

## Context

On 2026-12-04 the owner said that the Mac window "looks very poor" and "looks glued together
from ten pieces": it must look professional and native.

- The Mac window is eframe/egui (ADR 0001): about 96,000 lines in `src/desktop`. egui draws its
  own pixels on OpenGL. `kit.rs` imitates SwiftUI, but the window has no system materials, no
  system toolbar, no system text fields, lists, menus, or scrolling. Each control is close to
  the system's and none is the same. Polishing `kit.rs` cannot close that gap.
- The iPhone app is already SwiftUI over the Rust vault: a static library with a C interface
  and JSON calls (`ios/ApassyCore`, contract ios-core-v1), wrapped by `ios/ApassyVaultKit`.
- The egui backend and its drawing are already apart. `DesktopApp::logic` runs the broker, the
  node, the owner socket, the browser socket, sync, and auto-lock each frame; `ui` only draws.
- ADR 0041 rejected a web UI: a loopback port is in reach of every local program, agents
  included. A native window must keep the owner channel in one process.

| | A. Polish egui | B. SwiftUI, Rust backend in the same process | C. A web view (Tauri) |
| --- | --- | --- | --- |
| Look | closer, never native | the system's own | a web page in a window (rejected in ADR 0026) |
| Owner channel | one process | one process | one process, but the UI is HTML and JavaScript |
| Cost | small | large: every view again in SwiftUI | large, and not native |

## Decision

### 1. The Mac window is SwiftUI (option B)

- `macos/ApassyMac` is a SwiftUI app (macOS 15 and later). It uses the system's split view,
  toolbar, search field, lists, grouped forms, sheets, and menus. On macOS 26 it gets the
  system's current materials with no work of its own.
- The Rust backend is linked into the app as a static library,
  `crates/apassy-desktop-core` (`libapassy_desktop.a`). There is no socket, no port, and no
  second process between the window and the backend.
- The app calls the backend with JSON, as the iPhone calls its core: `{"method": ...}` in,
  `{"ok": ..., "result" | "error": ...}` out (ios-core-v1 §4).

### 2. One backend for both windows during the move

- `apassy::desktop::headless::Host` owns a `DesktopApp` on one thread. It answers each call,
  and between calls it runs `DesktopApp::tick`, the step that the egui window runs each frame
  (`logic` now calls `tick`). The construction is shared too: `DesktopApp::with_context`.
- The calls reuse the backend's own functions (`OwnerSession::search`, `details`,
  `add_in_folder`, `unlock`, `lock_vault`, `sync_after_unlock`, the vault list). The native
  window adds no vault logic of its own.
- `src/desktop/headless.rs` is safe Rust. The only `unsafe` code is the C interface in
  `crates/apassy-desktop-core/src/lib.rs`: it reads C strings, hands out the host as an opaque
  pointer, and erases and frees the answers.

### 3. Stages

| Stage | What moves to SwiftUI | State |
| --- | --- | --- |
| 1 | Unlock, first vault, sidebar with folders, list with search, credential detail, New Credential | built |
| 2 | Owner checks (one shared sheet, `headless/owner.rs`), Reveal and Copy, one-time codes, editing, folders, archive, duplicates, import, Hosts and Risk, sharing links, Undo | built |
| 3 | Decisions (with credential requests and the floating question window) and Agents (connect, tokens, activity, remote access); the backend wakes the window (`state.changes`) | built |
| 4 | Settings scene (⌘,): Vault (vaults, folder sync, backup), Security, Devices (iPhone, Watch, Macs, relay), Apassy Connect, Bouncer, Tools, Updates; the start screens | built |
| 5 | The Swift app becomes `Apassy.app/Contents/MacOS/apassy` (scripts/build-app.sh); egui leaves the macOS bundle | built: see "Stage 5" |

Before stage 5 the egui window was the shipped Mac window. The preview is not a release
component. Its version follows the repository version (`MARKETING_VERSION`, and the crate in
`scripts/check-release-versions.py`).

### 4. Stage 5: the shipped bundle

- `macos/ApassyMac/project.yml` has two targets of the same sources: `ApassyMac` ("Apassy
  Preview", `com.wydrox.apassy.native-preview`, for development) and `Apassy` (the shipped app:
  `com.wydrox.apassy`, executable `apassy`, `packaging/Info.plist` and its icon).
- One executable is the window and the command line. `Main.swift` passes a command to
  `apassy_desktop_cli_main` (`crates/apassy-desktop-core`), which mirrors `main` of
  `crates/apassy-app` without the window: hardening first, `apassy owner`, the node commands
  (`serve`, `up`, `pair`, `team`), `--smoke-test`, `--notify-check`, and `apassy::cli::run`
  (`setup` included, which the backend runs as `<current exe> setup`). Without a command, or
  with only the arguments of a window launch (`-psn_…`, `-NS…`, `-Apple…`, `-Apassy…`), it starts
  the window. The "Apassy Is Open" guard is only for the preview: the shipped app is that bundle.
- `scripts/build-app.sh` builds the Rust tools, then the SwiftUI app with the release backend
  (`APASSY_MAC_SCHEME=Apassy scripts/build-mac-native.sh`), and takes its executable as
  `Contents/MacOS/apassy`; the layout, the helpers, the signatures, and the checks stay. The CI
  job `release-binaries` puts the same executable into the release artifact as `apassy`.
- The signature checks hold because the main executable keeps its path, its identifier
  (`com.wydrox.apassy`, from the bundle signature), and the team: the helpers' caller check
  (`native/ApassyHelper/Caller.swift`), the browser guard's check of the app on the socket
  (main executable `Contents/MacOS/apassy`), the app's check of its helpers
  (`src/native/child_trust.rs`, `crates/apassy-spawn`: the kernel's cdhash and signature of the
  running process, whatever its language), and the updater's Developer ID requirement
  (`src/desktop/update/system.rs`).
- egui stays the Linux window. Its code still compiles on macOS (tests, `cargo clippy -p
  apassy-app`), and the static backend still links eframe through `apassy/desktop`; removing
  egui from the macOS build is later work.

### 5. Linux

Linux keeps the egui window (ADR 0041) until the owner decides otherwise. After stage 5 the
egui UI ships only on Linux.

## The preview of stage 1

- `scripts/build-mac-native.sh` builds the backend and `macos/ApassyMac/build/Apassy Preview.app`
  (bundle `com.wydrox.apassy.native-preview`, signed ad hoc). CI builds it in the `mac-native`
  job and uploads it as `apassy-native-preview`.
- It opens the same data folder as the egui app: the same vaults, the same broker, the same
  node. The vault file has an exclusive lock and the broker one socket, so the preview starts
  only while the egui app is closed. It offers to quit it.
- A dev backend (`APASSY_CORE_PROFILE=dev`) honors `APASSY_DEBUG_DATA_DIR`, for a synthetic
  vault. `-ApassyDemo` (and `-ApassyDemoUnlocked`) runs the window on synthetic data in memory,
  without the backend; a build without the backend has only the demo.
- Ad hoc signing has no Touch ID helper and no Keychain unlock (they answer only the signed
  Apassy app): the passphrase unlocks. No owner check is offered, so values stay hidden. The
  shipped app (stage 5) has them: `scripts/build-app.sh` signs it as before.

## What this does not protect

- A Swift `String` cannot be erased. The window erases its copy of each request (it can hold a
  passphrase) and clears the passphrase field at once, as the iPhone app does. Best effort.
- The preview runs the full backend: agents can use the vault while it is unlocked, as with the
  egui window.
- Starting the egui app while the preview runs is not prevented; the vault lock refuses the
  second open.

## Relation to other records

- ADR 0001: egui stays for Linux; the Mac window moves to SwiftUI.
- ADR 0026: the layout (sidebar, list, detail) stays; SwiftUI draws it. One deliberate change
  for the owner to confirm or undo: §3 (2026-10-13) made Settings a view of the main window; the
  SwiftUI app uses the standard macOS `Settings` scene (⌘,, a window with a sidebar of
  sections, as System Settings), because that is what SwiftUI and the HIG expect. Moving it back
  into the main window is a small change of `App/MainView.swift` and `Settings/SettingsView.swift`.
- ADR 0041: one process for the owner channel stays. "One UI for macOS and Linux" ends at stage 5.
