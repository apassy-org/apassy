# A vault made on the iPhone, without a Mac

Date: 2026-12-30. Status: **stages 1 and 2 are built locally, not released and not tried on an iPhone** (section 8
says what is open). Sections 1 to 7 are the proposal as the owner approved it for a local build. It answers App Review
Guideline 4.2.3(i) ("Your app should work on its own without requiring installation of another app to
function"). In the released app a new owner without a Mac can only try the demo.

## 1. What is there already

Read from the source of 2026-12-30; nothing was built or run for this document.

- The core has the call: `create_local_vault` ([ios-core-v1](../contracts/ios-core-v1.md) section 5.1), with
  `VaultService.createLocalVault` in Swift. It makes the same vault file as the Mac does: the same schema, its
  own vault ID, no relay. The Rust and Swift tests use it in most flows. "The app offers it only in a
  Simulator build and in tests": no screen calls it.
- The rest works on a vault without sync: items, folders, AutoFill, passkeys, Watchtower, Face ID,
  Credential Exchange. Settings › Devices already says "This vault is only on this iPhone."

So this needs **no new vault model, no schema change, and no migration**. What is missing is the screen, the
care around the only copy, and a way to a second device.

## 2. Stage 1: Create a Vault

1. The welcome gets "Create a Vault". "iCloud · Free" and "From your Mac" stay. One line less elsewhere, so
   the screen does not grow. "Add another vault" offers it too.
2. One screen: a name ("Personal" by default), the passphrase, and the passphrase again. The rule is the one
   of the Mac: at least 12 bytes. One line: "Nobody can reset this passphrase."
3. Then the steps that the iCloud flow has: Face ID, AutoFill, done. `ICloudVaultModel` has the states for the
   background and a cancel; share them, do not copy them.
4. Then the empty vault with "New Credential" and "Import from another app".

What must change with it:

| # | Point | Why |
| --- | --- | --- |
| 1 | **Remove vault** needs its own text and an owner check for a vault that is only here | The text of today says "The vault stays on your Macs." For this vault that is false: the removal deletes the only copy |
| 2 | `create_local_vault` gets the crash safety of `icloud_import` | It renames the new file first and saves the list after it. A crash between the two leaves a vault file that no list names. `icloud_import` has a marker for this |
| 3 | `create_local_vault` keeps the open vault when it fails | It closes the open vault before it makes the new one |
| 4 | One rule for names | This call takes 64 bytes and does not refuse control characters; the iCloud import refuses them; the Mac takes 1 to 40 characters (`src/vaults.rs`) |
| 5 | The contract sentence "only in a Simulator build and in tests" | It gets untrue |
| 6 | A forgotten passphrase | With Face ID on, the owner can still open the vault. Say in Settings › Security what is lost without both |

## 3. Stage 2: a second copy and a second device

A vault that lives on one phone is lost with the phone. The app must offer a second copy soon after the
creation, not only in Settings.

**Proposal: "Save to iCloud Drive".** The owner picks the folder in the iOS file dialog. The core writes a
stripped, encrypted copy (`Vault::write_sync_copy`, which the iCloud sync uses already), Swift publishes it
under file coordination and keeps the bookmark, and the entry gets `sync_source: icloud`. From then on it is
the iCloud vault of today ([ios-core-v1](../contracts/ios-core-v1.md) section 5.2a). A Mac opens the same file
as a synced vault. The vault ID stays, so the two merge.

- New: one core call for the first copy (the calls of today need a file that exists), and the change of the
  entry only after the publication succeeded. An existing file is never replaced.
- Not needed: an iCloud container or another entitlement. The document picker gives the access, as today.
- To check on a device: whether a new file from the iOS export dialog gives a bookmark that stays valid, and
  what the backup of the iPhone holds. The passphrase in the keychain is for this device only, so a restored
  phone needs the typed passphrase.

Not proposed: a Connect account made on the iPhone. It would bring account deletion in the app (5.1.1(v)) and
the question of purchases in the app (3.1.1), and guideline 4.2.3 does not ask for it.

## 4. What stays the same

- Approvals of agents still need a Mac or a Linux computer: agents do not run on the iPhone. The store text
  must say so, and the vault must be useful without them.
- The rules of passphrase, Face ID, clipboard, and lock ([ADR 0023](../adr/0023-iphone-vault.md)).

## 5. Order

**Decide the seller and the app record before stage 1 reaches a tester.** Another record with another bundle
ID is another app for iOS: it cannot read the files or the keychain of the first one. Today every vault on an
iPhone has a second copy on a Mac or in iCloud Drive, so a tester loses nothing. A vault of stage 1 without
stage 2 would be stuck in the old app. So ship stage 1 to testers only with stage 2, or only in the final app.

## 6. Tests that prove it

- Core: a crash between each two steps leaves no orphan file and no entry without a file; a failure keeps the
  open vault; names; the first iCloud copy never replaces a file, and the Mac code opens it with the same
  vault ID and merges a change in both directions.
- Model: background, cancel, and a wrong repeat of the passphrase; the removal text and its owner check.
- Device: create, add a login, AutoFill in Safari, restart, unlock; save to iCloud Drive, open on a Mac,
  change on both, sync; remove with and without a second copy.
- Review: a phone that never saw a Mac does all of the first line, without the demo.

## 7. Decisions for the owner

1. Stage 1 and 2 before the first submission (recommended), or stage 1 alone with a clear warning.
2. The place on the welcome: "Create a Vault" as the first button (recommended for a store app), or below
   iCloud.

## 8. What is built, and what is open

Built on 2026-12-30 in the core, the Swift package, and the app:
[ios-core-v1](../contracts/ios-core-v1.md) sections 5.1b, 5.2b, and 5.6 have the calls. "Create a Vault" is the first
button of the welcome, as recommended in section 7. The tests use synthetic vaults and local folders; the
[build checks](../store/app-store/build-checks.md) list them.

Open:

- **An iPhone has not run it.** The iCloud steps ran against local folders only: the folder choice of iOS, a bookmark
  that stays valid, a file at the top level of iCloud Drive, and the upload need a device.
- **A crash in the middle of the write** to iCloud Drive can leave a cut file. The next try takes the next name and
  leaves the cut file there, because Apassy deletes no file that it cannot prove to be its own.
- **Another key.** A file of the same vault under another passphrase is not attached; the app makes a second file.
- **A forgotten passphrase** (row 6 of section 2): Settings › Security does not say yet what is lost without both.
- **The order of section 5** still holds: the seller and the app record come before a tester gets this.
