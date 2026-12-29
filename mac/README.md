# Apassy Next for Mac

Apassy Next is the SwiftUI development app for [ADR 0050](../docs/adr/0050-native-mac-app.md).

The Xcode app links the `apassy-mac-core` static library. The app builds the library and reads its
system linker flags from `crates/apassy-mac-core/build/<configuration>/link-flags.txt`.
`ApassyMacKit` and its Swift tests can build without the library.

## Build and test

Use an Apple silicon Mac with Xcode and the macOS 26 SDK or later. Install Rust 1.97.0 with rustup.
Install XcodeGen with `brew install xcodegen`.
Set `DEVELOPER_DIR` to your Xcode developer directory.
The Mac owner must accept the full Xcode license once with `sudo xcodebuild -license accept`.
Run `scripts/mac-project.sh` before you open `mac/Apassy.xcodeproj` in Xcode. Git ignores the generated project.
Use a separate macOS account to run the test app and the smoke test. Use synthetic vault files.
The Rust core can read model and system settings outside the temporary data directory.
Run the commands below from the repository root.

```sh
export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
apassy_build=$(mktemp -d)
scripts/mac-project.sh
swift test --package-path mac/ApassyMacKit --scratch-path "$apassy_build/swiftpm"
xcodebuild -project mac/Apassy.xcodeproj -scheme Apassy -configuration Debug -destination 'platform=macOS' \
  -derivedDataPath "$apassy_build/xcode" CODE_SIGNING_ALLOWED=NO build
xcodebuild -project mac/Apassy.xcodeproj -scheme ApassyCoreSmoke -configuration Debug -destination 'platform=macOS' \
  -derivedDataPath "$apassy_build/xcode" CODE_SIGNING_ALLOWED=NO build
"$apassy_build/xcode/Build/Products/Debug/ApassyCoreSmoke"
```

The smoke test uses a temporary data directory. It creates, locks, and unlocks a vault. It checks
that Rust events update the model and that the unlocked vault has an empty credential list.

Edit `mac/project.yml` to change the project settings.
If you change `mac/project.yml` or the list of app source files, run `scripts/mac-project.sh` again.

## Use a temporary vault

Debug builds and the Release builds from this project create a new private temporary directory at each launch.
The app shows "Temporary data" when it uses this directory.
A Release build uses the standard data directory at startup only if `ApassyMacUI` is `swiftui` in its `Info.plist`.
This project leaves that key unset. The `APASSY_DEBUG_DATA_DIR` variable applies only to Debug builds.

To keep a synthetic test vault between launches, use the Debug build above.
Set `APASSY_DEBUG_DATA_DIR` to a short absolute path so that the Unix socket paths fit.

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

Set `APASSY_FAKE_MULTI_VAULT=1` alongside `APASSY_FAKE_STATE=unlocked` to open Work and
Personal together. Both have a GitHub item with the same number and a folder named Shared.
Use these fixtures to exercise search, filters and switching. Moves between vaults require
the real core and two temporary vaults.

Set `APASSY_FAKE_DEVICES` to select what Settings › Devices can pair: `both`, `tailscaleOnly`,
`connectOnly`, `relayTeam`, `macTeam`, `otherMac`, `removing`, `noRoute`, `connectSetup`,
`slowStart` or `startFailed`.

Set `APASSY_FAKE_REMOTE` to a state of remote access for Agents › Remote and the Add Agent sheet, for
example `off`, `on`, `policy`, `notInstalled`, `connectNoAddress` or `connectOffline`. With
`onThenAgent`, a synthetic agent connects after 20 seconds. The names are in `FakeRemote.State`.
Use `APASSY_FAKE_STATE=unlocked APASSY_FAKE_REMOTE=onWithAgent` with `-ApassyFakeCore YES`
to try **Choose Credentials…** in Agents › Remote. With `onThenAgent`, open Add Agent › Remote
before the agent connects to try the same sheet from the last step or the open token steps.
Adding a credential shows the simulated Touch ID button with a passphrase alternative.

The development app does not declare the `otpauth` scheme, so macOS never sends it the links of the owner.
To test a setup link, name the app. Use a synthetic seed:

```sh
open -a "$apassy_app" 'otpauth://totp/GitHub:owner@example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub'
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
