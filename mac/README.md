# Apassy Next for Mac

This SwiftUI development app implements slice S1c of [ADR 0050](../docs/adr/0050-native-mac-app.md).
It shows the vault, credential list, and read-only credential details. This app is not released.

The Xcode app links the `apassy-mac-core` static library. The app builds the library and reads its
system linker flags from `crates/apassy-mac-core/build/<configuration>/link-flags.txt`.
`ApassyMacKit` and its Swift tests can build without the library.

## Build and test

Use an Apple silicon Mac with Xcode and the macOS 26 SDK or later. Install Rust 1.97.0 with rustup.
Set `DEVELOPER_DIR` to your Xcode developer directory.
The Mac owner must accept the full Xcode license once with `sudo xcodebuild -license accept`.
Run the commands below from the repository root.

```sh
export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
apassy_build=$(mktemp -d)
swift test --package-path mac/ApassyMacKit --scratch-path "$apassy_build/swiftpm"
xcodebuild -project mac/Apassy.xcodeproj -scheme Apassy -destination 'platform=macOS' \
  -derivedDataPath "$apassy_build/xcode" CODE_SIGNING_ALLOWED=NO build
xcodebuild -project mac/Apassy.xcodeproj -scheme ApassyCoreSmoke -destination 'platform=macOS' \
  -derivedDataPath "$apassy_build/xcode" CODE_SIGNING_ALLOWED=NO build
"$apassy_build/xcode/Build/Products/Debug/ApassyCoreSmoke"
```

The smoke test uses a temporary data directory. It creates, locks, and unlocks a vault. It checks
that Rust events update the model and that the unlocked vault has an empty credential list.

If you change `project.yml` or the list of app source files, generate the project again with XcodeGen 2.49.0.

```sh
(cd mac && xcodegen generate --spec project.yml)
```

Commit the generated project and the change to its source.

project.pbxproj is generated: never hand-edit; run xcodegen; on a merge conflict take either side and regenerate.

## Use a temporary vault

The Debug app creates a new temporary directory for each launch and shows the subtitle "Temporary data".
To use the same test vault across launches, set `APASSY_DEBUG_DATA_DIR` to a short absolute path for the Unix sockets.
Release builds use the standard data directory.

```sh
apassy_app="$apassy_build/xcode/Build/Products/Debug/Apassy Next.app"
apassy_data=$(mktemp -d /private/tmp/apassy-data.XXXXXX)
APASSY_DEBUG_DATA_DIR="$apassy_data" "$apassy_app/Contents/MacOS/apassy"
```

Quit the app before you remove the temporary data directory and build files.

## Use the fake core

Start a debug build with `-ApassyFakeCore YES`. The fake core keeps its data in memory.
On first launch, the app shows the Create Vault sheet. Use a sample passphrase.

```sh
apassy_app="$apassy_build/xcode/Build/Products/Debug/Apassy Next.app"
open -n "$apassy_app" --args -ApassyFakeCore YES
```

In a debug build, set `APASSY_FAKE_STATE` to `unlocked` or `locked` for the Personal sample vault.
Use `correct horse battery` to unlock it with a passphrase.

```sh
APASSY_FAKE_STATE=unlocked "$apassy_app/Contents/MacOS/apassy" -ApassyFakeCore YES
```

Quit the app when the check is complete. Remove the temporary build directory after the app and build tools stop.

To show a sample request, set `APASSY_FAKE_QUESTION` with the fake core.

```sh
APASSY_FAKE_QUESTION=queue "$apassy_app/Contents/MacOS/apassy" -ApassyFakeCore YES
```

Use `queue` for three requests, `production` for a production request, `passphrase` for a check
with the sample passphrase, `error` for a Touch ID retry, `closed` for an answer from another
device, or `locked` for a vault that must unlock first. Click the Touch ID glyph in the sample
request to simulate a match.

The real request panel uses the S2a1 core operations. S2a2 adds the two temporary answer
durations. S2a3 adds requests that wait for an unlock. The real locked request tray uses the
passphrase until the core and Keychain helper provide inline Touch ID unlock.
