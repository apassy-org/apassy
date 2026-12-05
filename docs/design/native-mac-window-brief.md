# Native Mac window — working brief for each area (ADR 0050)

The goal: the whole Mac interface moves from egui (`src/desktop/ui/`, `src/desktop/*_ui.rs`)
to SwiftUI (`macos/ApassyMac`). It does not have to be 1:1. It must follow SwiftUI and the
macOS Human Interface Guidelines, be consistent, and have good UX. Every owner-facing
feature that matters keeps working; drop what the egui window only needed for itself
(hand-made widgets, focus juggling, its toast, its menu glue).

## Architecture (already built — use it, do not redesign it)

- **Backend in Rust, same process.** `src/desktop/headless/` owns a `DesktopApp` on one
  thread. Each area has its own file with three functions:
  - `call(app, method, request) -> Option<Answer>`: the area's JSON calls. Return `None`
    for a method that is not yours. Answer `Ok(json!(...))` or `Err(fail(code, message))`.
    `Request` has `str`, `opt_str`, `secret` (erased on drop: passphrases, values), `u64`,
    `bool`, `get`.
  - `summary(app) -> Value`: what your area adds to `state.areas.<area>` (badges, counts).
    Keep it small: `state` is read after every change.
  - `tick(app, ctx)`: the polls that the egui views of your area ran *while they drew*
    (a `Task` that a view polled, a pairing step, a timer). Read your egui views for
    `poll`/`Task`/`request_repaint` calls and move them here. `DesktopApp::tick` (the old
    `logic`), `poll_owner_flows`, and `poll_sync` already run.
- **Reuse the backend's own functions.** The egui views call methods on `DesktopApp`,
  `OwnerSession` (`app.owner_ui.session`), the broker, etc. Call the same methods. Do not
  write new vault, broker, or policy logic; when a step is buried in a view function that
  also draws, move the non-drawing part into a `pub(crate)` function next to it (in the
  egui file) and call it from both. Keep error handling and validation.
- **Guarded actions use the owner check.** Call `app.ask_owner(OwnerRequest::…, None)`
  exactly as the egui view does; answer `state(app)` (`super::state`). The window shows
  the one shared sheet (`App/OwnerCheckSheet.swift`, `headless/owner.rs`); the action runs
  in the backend after the check passes. Never skip or weaken a check.
- **Secrets.** No answer carries a secret value, except a value the owner revealed after
  an owner check, read with `session.revealed_value(...)` exactly as the egui view does.
  Copy goes through the backend's own clipboard code (it clears the clipboard later), not
  through Swift. Erase typed secrets: take them with `request.secret(...)`.
- **Changes.** Every repaint request of the backend wakes the window and grows
  `state.changes`. `AppModel.apply` then calls `stateChanged(_:)` on each area model:
  reload your data there (cheaply: skip when your summary did not change, if you can).
- **Swift.** Your area has `Sources/<Area>/<Area>Model.swift` (an `@Observable`
  `@MainActor` model; `app.run(method, fields)` shows failures in the window's alert,
  `app.call` throws for inline form errors, `app.runState` applies an answered `state`)
  and views. Models of the answers are `Codable & Sendable` structs; keys are snake_case
  in JSON (`Client.decoder` converts). The shell (`App/MainView.swift`) shows your list
  and detail views; Settings is the `Settings` scene (⌘,).
- **Demo.** `Sources/Demo/Demo<Area>.swift` answers your calls with synthetic data, in
  the same JSON shape, so the window runs without Rust (`-ApassyDemo`). Return
  `.ownerCheck(action:then:)` for a guarded action. No real-looking secrets.

## SwiftUI and UX standards

- System components first: `NavigationSplitView`, `List` (sidebar/inset), `Form` with
  `.formStyle(.grouped)`, `LabeledContent`, `Section`, `Toggle`, `Picker`, `Menu`,
  `.toolbar`, `.searchable`, `.sheet`, `.confirmationDialog` for destructive actions,
  `.contextMenu`, `ContentUnavailableView`, `ProgressView`, `ShareLink`, `.fileImporter`
  / `.fileExporter`, `Table` where a table fits, SF Symbols. No hand-drawn controls, no
  custom colors except meaning (red for production/destructive, orange for warnings).
- macOS conventions: title-case buttons and menu items ("Move to Folder…" with an
  ellipsis when more input follows), default and cancel keyboard shortcuts in sheets,
  menu commands with standard shortcuts, context menus on rows, multi-selection where
  the egui window had it, drag and drop where it had it, Undo where it had it.
- Text: short, plain, sentence case for descriptions. Keep the meaning of the egui
  strings; fix them where they are long or unclear.
- Accessibility: labels on icon-only buttons (`.help` and `Label`), no information by
  color only, Dynamic Type friendly (no fixed text sizes except tiles).
- Empty, loading, locked, and error states for every view.
- Swift 6 strict concurrency, warnings are errors. macOS 15 deployment target; the CI
  runner has Xcode 16 (Swift 6.1): no APIs newer than macOS 15 without `#available`.

## Working rules

- Work only in your worktree and on your branch. Commit there (small commits, message
  ending with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`). Never push,
  never open a PR, never touch other worktrees or `/Users/radnok/Developer/apassy-org`.
- Own only your files (listed in your task). If you must touch a shared file
  (`App/*.swift`, `headless/mod.rs`, `Demo/DemoBackend.swift`), keep the change to a few
  lines and say so in your report.
- Environment (every shell):
  `export PATH="$HOME/.cargo/bin:$PATH" CARGO_TARGET_DIR=/Users/radnok/Developer/apassy-org/target/native-ui-session`
  The target directory is shared: cargo waits for its lock while another area builds.
- Checks before you finish (all must pass):
  - `cargo fmt -p apassy -p apassy-desktop-core`
  - `cargo clippy --features desktop,vault --lib --tests -- -D warnings`
  - `cargo test --features desktop,vault --lib desktop::headless` — add tests for your
    calls in your area file (`#[cfg(test)] mod tests`, use
    `super::super::tests::{call, unlocked_app}`): at least the main flows, a refusal
    while locked, and that no answer contains a secret value.
  - Demo build: `cd macos/ApassyMac && xcodegen generate --spec project.yml && xcodebuild -project ApassyMac.xcodeproj -scheme ApassyMac -configuration Debug -derivedDataPath build/DerivedData build`
  - Real build once at the end: `APASSY_CORE_PROFILE=dev bash scripts/build-mac-native.sh`
- Look at your work. A Debug build draws itself into a PNG, off screen:
  `"macos/ApassyMac/build/DerivedData/Build/Products/Debug/Apassy Preview.app/Contents/MacOS/Apassy Preview" -ApassyDemoUnlocked [-ApassyDemoPlace decisions|agents] [-ApassyOpenSettings] -ApassySnapshot /path/out.png`
  Add your own demo launch arguments in your area files to open a sheet or select a row
  (read `CommandLine.arguments` in your model). Read the PNG, judge it against the
  standards above, fix, repeat. `cacheDisplay` draws no sidebar material (it comes out
  blank): that is expected. Save your final PNGs under
  `/private/tmp/claude-501/-Users-radnok-Developer-apassy-org/3388b902-3d36-485f-8bc0-b767ad2d9580/scratchpad/shots/<area>/`.
- Never run `screencapture`, AppleScript, or anything that types or clicks: the Mac is
  in use. Never run the app against the owner's real data: only the demo, or the dev
  backend with `APASSY_DEBUG_DATA_DIR` and `HOME` set to a temporary folder.
- Remove `macos/ApassyMac/build` in your worktree when you finish.
- Report: what moved (features), what you dropped or deferred and why, shared files you
  touched, the checks and their results, and the PNG paths.

## UI tests on screen (XCUITest)

`macos/ApassyMac/UITests` (target `ApassyMacUITests`, scheme `ApassyMacUITests`) drives the
running preview app with the mouse and the keyboard: unlock, selection and context menus,
Move to Folder and Undo, the edit sheet and Discard Changes?, Delete, the Share sheet before
and after its first link, the owner check on the main window, over a sheet and in Settings,
the toast, the menu commands and their shortcuts, Decisions and the floating question window, Agents, and Settings. Each test
launches the demo (`-ApassyDemo…`); `RealBackendUITests` seeds a synthetic vault with
`-ApassySelfTest` in a fresh `/tmp/apui.*` home and data folder and runs on the dev Rust
backend (it skips unless `build/Native.generated.xcconfig` has `APASSY_DEV_CORE`). The
test runner is sandboxed: it reads `/tmp` but cannot write there, so the self-test makes
the two folders (0700) and the folder stays after the run (`rm -rf /tmp/apui.*`). The
tests take over the screen, so they are not in CI (macOS runners are scarce, and draft
runs skip macOS jobs): run them by hand on a Mac that nobody uses meanwhile. All 31 pass on the dev backend build (about twelve minutes).

    APASSY_MAC_CONFIGURATION=Debug APASSY_CORE_PROFILE=dev bash scripts/build-mac-native.sh  # optional: the real backend
    cd macos/ApassyMac && xcodegen generate --spec project.yml
    xcodebuild test -project ApassyMac.xcodeproj -scheme ApassyMacUITests -destination 'platform=macOS' \
        -derivedDataPath build/DerivedData -resultBundlePath build/ui.xcresult

The test runner needs macOS Automation Mode: the first run asks for an administrator's
authentication (and Accessibility for the runner) and fails with "Timed out while
enabling automation mode" when nobody answers within a minute. Screenshots of key steps
are attachments of the result bundle, of the app's front window only (not the screen):
`xcrun xcresulttool export attachments --path build/ui.xcresult --output-path <folder>`.

`VisualTourUITests` checks nothing: it opens every screen, sheet, and state (search focus,
menus, the context menu) in dark and light and keeps a screenshot of the app's window for
each. Unlike `-ApassySnapshot`, these show materials, focus, and bars that appear only on
input. Run it on its own (`-only-testing:ApassyMacUITests/VisualTourUITests`, about 18
minutes) after a visual change and look at every image.

Queries that hold on this SwiftUI (`UITests/Elements.swift`):

- A `Text` has its words as the value; a section header or a sidebar row as the label.
  `text(in:_:)` matches either; a `staticTexts["…"]` subscript misses labels.
- A Form's field has its label beside it, not on it: take the fields in order
  (`secureTextFields.element(boundBy: 1)`), or give the field an identifier.
- The context menu is a child of the window (`contextItem`): `app.menuItems["…"]` also
  matches the menu bar's item of the same name.
- `firstMatch` misses the title of a sidebar folder with subfolders; `element(boundBy: 0)`
  finds it. Rows below the visible part of the list are not hittable: open a folder that
  fits.
- The toast stays three seconds; `waitForExistence` checks once a second, `toastShows`
  polls.
