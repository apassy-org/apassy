# ADR 0050 — A native Mac window: SwiftUI over the Rust desktop backend

Date: 2026-12-04.
Status: PROPOSED. The owner chose this option on 2026-12-04 ("do it"). Stage 1 is built as a
preview app. No release or publication is authorized by this ADR.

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
| 1 | Unlock, first vault, sidebar with folders, list with search, credential detail (values hidden), New Credential (login, API key) | built: "Apassy Preview" |
| 2 | Owner checks (Touch ID helper in the signed bundle), Reveal and Copy, editing, folder actions, archive, Undo | |
| 3 | Decisions and Agents, notifications, the question window; a push from the backend replaces the 1-second state read | |
| 4 | Settings: vault, sync, devices, bouncer, tools, updates; import and backup | |
| 5 | The Swift app becomes `Apassy.app/Contents/MacOS/apassy` (scripts/build-app.sh); egui leaves the macOS build | |

Until stage 5 the egui window is the shipped Mac window, and the preview is not a release
component. Its version follows the repository version (`MARKETING_VERSION`, and the crate in
`scripts/check-release-versions.py`).

### 4. Linux

Linux keeps the egui window (ADR 0041) until the owner decides otherwise. After stage 5 the
egui UI is Linux-only.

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
  Apassy app): the passphrase unlocks. No owner check is offered, so values stay hidden.

## What this does not protect

- A Swift `String` cannot be erased. The window erases its copy of each request (it can hold a
  passphrase) and clears the passphrase field at once, as the iPhone app does. Best effort.
- The preview runs the full backend: agents can use the vault while it is unlocked, as with the
  egui window.
- Starting the egui app while the preview runs is not prevented; the vault lock refuses the
  second open.

## Relation to other records

- ADR 0001: egui stays for Linux; the Mac window moves to SwiftUI.
- ADR 0026: the layout (sidebar, list, detail) stays; SwiftUI draws it.
- ADR 0041: one process for the owner channel stays. "One UI for macOS and Linux" ends at stage 5.
