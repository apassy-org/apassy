# Apassy Next for Mac

This SwiftUI development app implements slice S1b of [ADR 0050](../docs/adr/0050-native-mac-app.md).
It shows the vault, credential list, and read-only credential details. This app is not released.

`ApassyMacKit` uses JSON requests over `CoreTransport`. Slice S1c will link `apassy-mac-core`.
Until then, a normal launch reports that the core is unavailable.

## Build and test

Use Xcode with the macOS 26 SDK or later. Set `DEVELOPER_DIR` to your Xcode developer directory.
The Mac owner must accept the full Xcode license once with `sudo xcodebuild -license accept`.
Run the commands below from the repository root.

```sh
export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
apassy_build=$(mktemp -d)
swift test --package-path mac/ApassyMacKit --scratch-path "$apassy_build/swiftpm"
xcodebuild -project mac/Apassy.xcodeproj -scheme Apassy -destination 'platform=macOS' \
  -derivedDataPath "$apassy_build/xcode" CODE_SIGNING_ALLOWED=NO build
```

If you change `project.yml` or the list of app source files, generate the project again with XcodeGen.

```sh
(cd mac && xcodegen generate --spec project.yml)
```

Commit the generated project and the change to its source.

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
