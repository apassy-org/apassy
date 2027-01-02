import UIKit
import XCTest

/// The start of Apassy (flow letter S): the first launch, a new vault, a vault from iCloud Drive or
/// from a Mac, Apassy Connect, the connection for requests, the old Wi-Fi pairing, the lock screen,
/// and the demo. Every code is synthetic, and no request leaves this machine: the only connection,
/// of the Wi-Fi pairing, goes to 127.0.0.1.
///
/// The dark look follows `PreviewAppearance`, which only a launch with `-ApassyPreviewVault` starts.
/// So `both` is on in those flows only.
@MainActor
final class TourStart: XCTestCase {
    private static let passphrase = PreviewVaultID.passphrase
    private static let zeros = String(repeating: "0", count: 64)
    private static let deviceLink = "https://relay.example.test/link#apassy_lnk_t_7k2m5q4x3c_\(zeros)"
    /// A node on the tailnet, with the synthetic pin whose words the preview knows.
    private static let nodeLink =
        "https://100.64.0.9:8444/link#apassy_lnk_t_7k2m5q4x3c_\(zeros)"
        + "&pin=u7Ri74l_xMBm74XnZDWpOC6Z4p6n4aUqwWmsV6firLE&name=Mac%20mini"
    private static let accountCode =
        "apassy_alk_acc_abcdefghij_\(zeros)_\(String(repeating: "0", count: 32))"
    /// The link of `ConnectUITests`: with a handoff, so the Mac shows six words.
    private static let requestsLink =
        "https://relay.example.test/link#apassy_lnk_t_7k2m5q4x3c_\(zeros)"
        + "&handoff=2.AQEBAQEBAQEBAQEBAQEBAQ.AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI."
        + "BOpHkB5VvTHXawpUXZxgu44Q97I2bzq9G_uI6tFM9mj8De047e1fNWI8MIERDsaxhBC0ih1DPfXaM4mdBbExjrA"

    private static func wifiCode(port: UInt16, expiresIn seconds: Int = 3600) -> String {
        let key = String(repeating: "A", count: 43)
        let end = Int(Date().timeIntervalSince1970) + seconds
        return "apassy://pair?v=1&h=127.0.0.1&p=\(port)&c=\(key)&s=\(key)&n=Mac%20mini&e=\(end)"
    }

    /// No vault, with a code as if it had been scanned. "YES" keeps the next flag out of the value
    /// of `-ApassyPreviewEmpty`.
    private static func noVault(code: String) -> [String] { Tour.noVault + ["YES", "-ApassyJoinLink", code] }

    private let springboard = XCUIApplication(bundleIdentifier: "com.apple.springboard")

    // MARK: S01 The first launch

    func testS01FirstLaunch() {
        let t = Tour(self, flow: "S01", job: "J1", Tour.noVault)
        t.wait(t.app.buttons["welcome.create"], 30)
        t.captureAll("S01-01-welcome", "First launch: how to start", audit: true)
    }

    /// The same screen after the last vault left this iPhone. Here it also has its dark look.
    func testS01WelcomeAfterTheLastVault() {
        let t = Tour(self, flow: "S01", job: "J1", Tour.vault)
        t.wait(t.app.buttons["Settings"], 30)
        guard t.tap("Settings"), t.tap(t.app.buttons["settings.manage"], "Manage vault"),
            t.tap(t.app.buttons["manage.remove"], "Remove from this iPhone")
        else { return notReached(t, "S01-02-welcome-again", "The start screen after the last vault was removed") }
        let confirm = t.app.buttons["Remove"].firstMatch
        t.tap(confirm.exists ? confirm : t.app.buttons["Remove anyway"].firstMatch, "Remove", scrolls: false)
        t.wait(t.app.buttons["welcome.create"], 15)
        t.capture("S01-02-welcome-again", "The start screen after the last vault was removed (from Settings)", both: true)
    }

    // MARK: S02 and S03 A new vault

    func testS02CreateAVault() {
        let t = Tour(self, flow: "S02", job: "J1", Tour.noVault)
        t.wait(t.app.buttons["welcome.create"], 30)
        t.tap("Create a vault")
        t.capture("S02-01-form", "Create a vault", state: "empty", audit: true)
        t.tap(t.app.secureTextFields["Passphrase, at least 12 characters"], "Passphrase")
        t.settle(1.5)
        t.capture("S02-08-after-first-tap", "Create a vault: after a tap on the passphrase field")
        t.closeStrongPasswordOffer(over: t.app.secureTextFields["Passphrase again"])
        fillNewVault(t, "short", "short")
        press(t, t.app.buttons["create.vault"], "Create the vault")
        t.wait(t.app.anything(containing: "Use at least 12 characters."))
        t.settle(1)
        t.capture("S02-02-too-short", "Create a vault: the passphrase is too short", state: "error")
        fillNewVault(t, Self.passphrase, "another passphrase")
        press(t, t.app.buttons["create.vault"], "Create the vault")
        t.wait(t.app.anything(containing: "The two passphrases differ."))
        t.settle(1)
        t.capture("S02-03-differ", "Create a vault: the two passphrases differ", state: "error")
        fillNewVault(t, Self.passphrase, Self.passphrase)
        t.capture("S02-04-filled", "Create a vault: filled in")
        press(t, t.app.buttons["create.vault"], "Create the vault")
        guard t.wait(t.app.buttons["Later"], 15) else {
            return notReached(t, "S02-05-created", "The vault is on this iPhone, AutoFill is off")
        }
        t.settle(1)
        t.capture("S02-05-created", "The vault is on this iPhone, AutoFill is off", state: "success", audit: true)
        t.tap("Later")
        t.capture("S02-06-save-to-icloud", "Save to iCloud Drive?", state: "confirm", audit: true)
        t.tap("Not now")
        t.wait(t.app.buttons["vault.selector"], 15)
        t.capture("S02-07-empty-vault", "The new vault, without credentials", state: "empty", audit: true)
    }

    func testS03SaveTheNewVaultToICloudDrive() {
        let t = Tour(self, flow: "S03", job: "J1", Tour.noVault)
        t.wait(t.app.buttons["welcome.create"], 30)
        t.tap("Create a vault")
        fillNewVault(t, Self.passphrase, Self.passphrase)
        press(t, t.app.buttons["create.vault"], "Create the vault")
        guard t.wait(t.app.buttons["Enable AutoFill"], 15) else {
            return notReached(t, "S03-01-after-autofill-settings", "Back from the AutoFill settings of iOS")
        }
        // iOS opens its Settings. The owner comes back without a change there.
        t.tap("Enable AutoFill")
        t.settle(4)
        t.app.activate()
        _ = t.app.wait(for: .runningForeground, timeout: 15)
        t.wait(t.app.buttons["Later"], 10)
        t.settle(1)
        t.capture("S03-01-after-autofill-settings", "Back from the AutoFill settings of iOS, still off")
        t.tap("Later")
        t.capture("S03-02-save-to-icloud", "Save to iCloud Drive?", state: "confirm")
        guard type(t, Self.passphrase, into: t.app.secureTextFields["Passphrase"], "Passphrase") else { return }
        t.capture("S03-03-passphrase-typed", "Save to iCloud Drive: the passphrase is typed")
        t.tap(t.app.buttons["copy.save"], "Save to iCloud Drive", scrolls: false)
        let open = t.app.buttons["Open"].firstMatch
        t.wait(open, 12)
        t.settle(2)
        t.capture("S03-04-folder-picker", "The folder picker of iOS")
        if open.exists, open.isEnabled, t.tap(open, "Open", scrolls: false),
            t.wait(t.app.anything(containing: "Saved to the iCloud file"), 15)
        {
            t.capture("S03-05-saved", "The iCloud file is there", state: "success")
            t.tap("Open the vault")
            t.wait(t.app.buttons["vault.selector"], 15)
            t.capture("S03-06-vault", "The new vault after it was saved", state: "empty")
        } else {
            t.blocked(
                "S03-05-saved", "The iCloud file is there",
                "The folder picker of iOS did not give a folder: the Simulator has no iCloud Drive account.")
        }
    }

    // MARK: S04 A vault from iCloud Drive

    func testS04OpenFromICloudDrive() {
        let t = Tour(self, flow: "S04", job: "J1", Tour.noVault)
        t.wait(t.app.buttons["welcome.create"], 30)
        t.tap("Open from iCloud Drive")
        t.capture("S04-01-instructions", "Your personal vault in iCloud", audit: true)
        t.tap("Select the iCloud vault file")
        t.settle(4)
        t.capture("S04-02-file-picker", "The file picker of iOS", state: "empty")
        let reason =
            "The file picker of iOS needs an .apassy file in Files. The Simulator has no iCloud Drive account, "
            + "the preview vault writes no file, and no launch argument gives one."
        t.blocked("S04-03-passphrase", "Open the file with its passphrase", reason)
        t.blocked("S04-04-wrong-passphrase", "The passphrase does not open the file", reason)
        t.blocked("S04-05-face-id", "Unlock with Face ID? after the file opened", reason)
        t.blocked("S04-06-done", "The vault from iCloud is on this iPhone", reason)
        t.blocked("S04-07-cleanup-failed", "Cancel could not remove the local copy", reason)
    }

    // MARK: S05 A vault from the Mac

    func testS05JoinFromTheMac() {
        var t = Tour(self, flow: "S05", job: "J1", Tour.noVault)
        t.wait(t.app.buttons["welcome.create"], 30)
        t.tap("Add a vault from your Mac")
        t.capture("S05-01-instructions", "Join from your Mac", audit: true)
        t.tap("Scan the QR code")
        t.capture("S05-02-no-camera", "Scan the code, without a camera", state: "error", audit: true)
        t.tap("Back")
        if paste(t, Self.deviceLink) {
            t.capture("S05-04-name", "Name this iPhone", audit: true)
            let name = t.app.textFields["Name of this iPhone"]
            type(t, String(repeating: XCUIKeyboardKey.delete.rawValue, count: 40), into: name, "Name, cleared")
            t.capture("S05-05-name-missing", "Name this iPhone: no name", state: "error")
            type(t, "Test iPhone", into: name, "Name")
            t.tap(t.app.buttons["Continue"].firstMatch, "Continue", scrolls: false)
        } else {
            let reason = "The Paste control of iOS gave the app no text in this run, and the Simulator has no camera."
            t.blocked("S05-04-name", "Name this iPhone", reason)
            t.blocked("S05-05-name-missing", "Name this iPhone: no name", reason)
            // As if the code had been scanned. The app then skips the name.
            t = Tour(self, flow: "S05", job: "J1", Self.noVault(code: Self.deviceLink))
        }
        if t.wait(words(t), 15) {
            t.capture("S05-06-two-words", "Check the two words, waiting for the Mac", state: "loading")
        } else {
            t.blocked("S05-06-two-words", "Check the two words", "The preview confirms after 4 s, before the picture.")
        }
        guard t.wait(passphraseField(t), 20) else {
            return notReached(t, "S05-07-passphrase", "The passphrase of the joined vault")
        }
        t.settle(1)
        t.capture("S05-07-passphrase", "The passphrase of the joined vault", audit: true)
        type(t, "wrong passphrase", into: passphraseField(t), "Passphrase, wrong")
        press(t, t.app.buttons["Open the vault"], "Open the vault")
        t.wait(t.app.anything(containing: "The passphrase does not open this vault."))
        t.capture("S05-08-wrong-passphrase", "The passphrase does not open the joined vault", state: "error")
        type(t, Self.passphrase, into: passphraseField(t), "Passphrase")
        press(t, t.app.buttons["Open the vault"], "Open the vault")
        t.wait(t.app.anything(containing: "is on this iPhone"), 15)
        t.capture("S05-09-joined", "The vault of the Mac is on this iPhone", state: "success", audit: true)
        t.tap("Continue")
        t.wait(t.app.buttons["vault.selector"], 15)
        t.capture("S05-10-vault", "The joined vault")
    }

    /// Codes that the join refuses, given as if they had been scanned.
    func testS05CodesThatDoNotWork() {
        let codes = [
            ("S05-03-not-apassy", "a text that is no Apassy code", "https://example.com/not-a-code", "This is not an Apassy code"),
            ("S05-11-expired", "an expired code", Self.wifiCode(port: 9, expiresIn: -60), "This code has expired"),
            (
                "S05-12-node-code", "a code for a Mac and a node",
                "https://node.example.test/pair#apassy_tcd_\(Self.zeros)", "This code connects a Mac to a node"
            ),
        ]
        for (id, title, code, note) in codes {
            let t = Tour(self, flow: "S05", job: "J1", Self.noVault(code: code))
            t.wait(t.app.anything(containing: note), 15)
            t.capture(id, "Join from your Mac: \(title) (launched with the code)", state: "error")
        }
        let t = Tour(self, flow: "S05", job: "J1", Tour.noVault)
        let reason = "Only a real relay or Mac gives this answer, and no launch argument sets it."
        t.blocked("S05-19-code-for-requests", "This code is for requests", reason)
        t.blocked("S05-20-expired-waiting", "The link has expired while it waited", reason)
        t.blocked("S05-21-wait-note", "A network note while the Mac confirms", reason)
    }

    /// The ends of a join that the preview gives with `-ApassyPreviewJoin`.
    func testS05JoinsThatFail() {
        let ends = [
            ("S05-13-link-used", "link-used", "This code does not work", Self.deviceLink),
            ("S05-14-refused", "refused", "The Mac did not add this iPhone", Self.deviceLink),
            ("S05-15-words-differ", "words-differ", "The words do not match", Self.deviceLink),
            ("S05-16-relay-silent", "silent", "The relay does not answer", Self.deviceLink),
            ("S05-17-mac-silent", "silent", "Your Mac does not answer", Self.nodeLink),
            ("S05-18-certificate", "certificate", "The certificate does not match", Self.nodeLink),
        ]
        for (id, end, title, link) in ends {
            let t = Tour(self, flow: "S05", job: "J1", Self.noVault(code: link) + ["-ApassyPreviewJoin", end])
            guard t.wait(t.app.anything(containing: title), 20) else {
                notReached(t, id, title)
                continue
            }
            t.settle(1)
            t.capture(id, title, state: "error", audit: id == "S05-15-words-differ")
        }
    }

    /// S05-09 shows the same screen with requests off.
    func testS05JoinedWithRequestsOn() {
        let t = Tour(
            self, flow: "S05", job: "J1", Self.noVault(code: Self.deviceLink) + ["-ApassyPreviewJoin", "requests-on"])
        guard t.wait(passphraseField(t), 30) else {
            return notReached(t, "S05-22-joined-requests-on", "The vault is here, requests are on")
        }
        type(t, Self.passphrase, into: passphraseField(t), "Passphrase")
        press(t, t.app.buttons["Open the vault"], "Open the vault")
        t.wait(t.app.anything(containing: "This iPhone can receive requests"), 15)
        t.capture("S05-22-joined-requests-on", "The vault is here, requests are on", state: "success", audit: true)
    }

    // MARK: S06 One more vault

    /// From the vault selector, with the code of a Mac that is its own relay (a node).
    func testS06AddAnotherVault() {
        let t = Tour(self, flow: "S06", job: "J1", Tour.vault + ["-ApassyJoinLink", Self.nodeLink])
        t.wait(t.app.buttons["vault.selector"], 30)
        t.tap(t.app.buttons["vault.selector"], "Vault selector")
        t.tap(t.app.buttons["vault.addAnother"], "Add another vault")
        t.wait(t.app.buttons["Add a vault from your Mac"], 10)
        t.capture("S06-01-choice", "Add a vault", both: true, audit: true)
        // The launch argument stands in for the scan, so the words come at once.
        t.tap("Add a vault from your Mac")
        if t.wait(words(t), 10) {
            t.capture("S06-02-words-via-mac", "Check the two words, via your Mac", state: "loading")
        } else {
            t.blocked("S06-02-words-via-mac", "Check the two words", "The preview confirms after 4 s, before the picture.")
        }
        guard t.wait(passphraseField(t), 20) else {
            return notReached(t, "S06-03-passphrase", "The passphrase of the joined vault")
        }
        t.settle(1)
        t.capture("S06-03-passphrase", "The passphrase of the joined vault", both: true)
        type(t, Self.passphrase, into: passphraseField(t), "Passphrase")
        press(t, t.app.buttons["Open the vault"], "Open the vault")
        t.wait(t.app.anything(containing: "is on this iPhone"), 15)
        t.capture("S06-04-joined-via-mac", "The vault is here and syncs over Tailscale", state: "success", both: true)
        t.tap("Continue")
        t.wait(t.app.buttons["vault.selector"], 15)
        t.capture("S06-05-vault", "The library after the join")
    }

    /// Cancel locks the vault, and the unlock opens the tab and the page of Settings of the start.
    func testS06CancelReturnsToTheStart() {
        let t = Tour(self, flow: "S06", job: "J1", Tour.vault)
        t.wait(t.app.buttons["vault.selector"], 30)
        t.tap(t.app.tabBars.buttons["Requests"], "Requests tab")
        openConnectSettings(t)
        t.tap(t.app.buttons["connect.join"], "Join with a Code from Your Mac")
        t.wait(t.app.anything(containing: "locks when you leave this setup"), 10)
        t.capture("S06-06-before-cancel", "The setup says that the vault locks", audit: true)
        t.tap("Cancel")
        t.wait(passphraseField(t), 10)
        t.settle(1)
        t.capture("S06-07-cancelled", "After Cancel: the vault is locked", state: "locked")
        type(t, Self.passphrase, into: passphraseField(t), "Passphrase")
        press(t, t.app.buttons["Unlock"].firstMatch, "Unlock")
        t.wait(t.app.navigationBars["Apassy Connect"], 15)
        t.settle(1)
        t.capture("S06-08-back-at-the-start", "After the unlock: the page of the start", state: "success")
        t.tap("Done")
        t.capture("S06-09-tab-of-the-start", "The tab of the start")
    }

    // MARK: S07 Receive requests

    /// The same way with requests on after the join. S07-04 and S07-05 show them off.
    func testS07RequestsOn() {
        let t = Tour(self, flow: "S07", job: "J9", Tour.noVault + ["YES", "-ApassyPreviewJoin", "requests-on"])
        t.tap(t.app.buttons["welcome.approve"], "Receive requests from your Mac", wait: 30)
        guard paste(t, Self.deviceLink) else {
            let reason = "The Paste control of iOS gave the app no text in this run, and the Simulator has no camera."
            t.blocked("S07-06-joined-requests-on", "Approvals: the vault is here, requests are on", reason)
            return t.blocked("S07-07-requests-on", "Requests after the join, on", reason)
        }
        press(t, t.app.buttons["Continue"].firstMatch, "Continue")
        guard t.wait(passphraseField(t), 20) else {
            return notReached(t, "S07-06-joined-requests-on", "Approvals: the vault is here, requests are on")
        }
        type(t, Self.passphrase, into: passphraseField(t), "Passphrase")
        press(t, t.app.buttons["Open the vault"], "Open the vault")
        if t.wait(t.app.buttons["Not Now"], 15) { t.tap("Not Now") }
        t.wait(t.app.anything(containing: "This iPhone can receive requests"), 10)
        t.capture("S07-06-joined-requests-on", "Approvals: the vault is here, requests are on", state: "success")
        t.tap("Open Requests")
        t.wait(t.app.buttons["Request options"], 15)
        t.settle(1)
        t.capture("S07-07-requests-on", "Requests after the join, on", state: "success")
    }

    func testS07ApproveAgentRuns() {
        let t = Tour(self, flow: "S07", job: "J9", Tour.noVault)
        t.wait(t.app.buttons["welcome.approve"], 30)
        t.tap(t.app.buttons["welcome.approve"], "Receive requests from your Mac")
        t.capture("S07-01-instructions", "Approve agent runs: get the code", audit: true)
        guard paste(t, Self.deviceLink) else {
            let reason =
                "This purpose of the join has no launch argument (`-ApassyJoinLink` opens the join for a vault). "
                + "The Paste control of iOS gave the app no text in this run, and the Simulator has no camera."
            t.blocked("S07-02-two-words", "Approvals: check the two words", reason)
            t.blocked("S07-03-notifications", "Get notified when an agent asks?", reason)
            t.blocked("S07-04-joined", "Approvals: the vault is on this iPhone", reason)
            t.blocked("S07-05-requests", "Requests after the join", reason)
            return
        }
        t.tap(t.app.buttons["Continue"].firstMatch, "Continue")
        if t.wait(words(t), 8) { t.capture("S07-02-two-words", "Approvals: check the two words", state: "loading") }
        guard t.wait(passphraseField(t), 20) else { return }
        type(t, Self.passphrase, into: passphraseField(t), "Passphrase")
        press(t, t.app.buttons["Open the vault"], "Open the vault")
        t.wait(t.app.buttons["Turn On Notifications"], 15)
        t.capture("S07-03-notifications", "Get notified when an agent asks?", state: "confirm", audit: true)
        t.tap("Not Now")
        t.capture("S07-04-joined", "Approvals: the vault is on this iPhone", state: "success")
        t.tap("Open Requests")
        t.wait(t.app.buttons["Request options"], 15)
        t.capture("S07-05-requests", "Requests after the join")
    }

    // MARK: S08 The Apassy Connect account

    func testS08JoinTheConnectAccount() {
        let t = Tour(self, flow: "S08", job: "J9", Tour.vault + ["-ApassyJoinLink", Self.accountCode])
        openConnectSettings(t)
        t.capture("S08-01-settings", "Apassy Connect in Settings, not connected", state: "empty", both: true, audit: true)
        // The launch argument stands in for the scan.
        t.tap(t.app.buttons["connect.join"], "Join with a Code from Your Mac")
        t.wait(words(t), 10)
        t.capture("S08-03-six-words", "Check the six words, waiting for the Mac", state: "loading", both: true)
        t.wait(t.app.anything(containing: "This iPhone is on Apassy Connect"), 25)
        t.capture("S08-04-connected", "This iPhone is on Apassy Connect", state: "success", both: true, audit: true)
        t.tap("Continue")
        t.settle(2)
        if passphraseField(t).exists {
            t.capture("S08-11-locked", "After Continue: the vault is locked", state: "locked")
            type(t, Self.passphrase, into: passphraseField(t), "Passphrase")
            press(t, t.app.buttons["Unlock"].firstMatch, "Unlock")
        }
        // The page where the join started opens again by itself.
        guard t.wait(t.app.navigationBars["Apassy Connect"], 15) else {
            return notReached(t, "S08-05-account", "The account in Settings after the join")
        }
        t.settle(1)
        t.captureAll("S08-05-account", "The account in Settings after the join")
        t.tap("Done")
        // The same code again, over "Add another vault".
        t.tap(t.app.buttons["vault.selector"], "Vault selector")
        t.tap(t.app.buttons["vault.addAnother"], "Add another vault")
        t.tap("Add a vault from your Mac")
        t.wait(t.app.buttons["Scan a new code"], 10)
        t.capture("S08-06-already-connected", "This iPhone is on Apassy Connect already", state: "error", both: true, audit: true)
    }

    func testS08AccountInstructions() {
        let t = Tour(self, flow: "S08", job: "J9", Tour.vault)
        openConnectSettings(t)
        t.tap(t.app.buttons["connect.join"], "Join with a Code from Your Mac")
        t.wait(t.app.buttons["join.scan"], 10)
        t.capture("S08-02-instructions", "Join Apassy Connect: get the code", both: true)

        let wrong = Tour(self, flow: "S08", job: "J9", Tour.vault + ["-ApassyJoinLink", Self.deviceLink])
        openConnectSettings(wrong)
        wrong.tap(wrong.app.buttons["connect.join"], "Join with a Code from Your Mac")
        wrong.wait(wrong.app.anything(containing: "This code is for requests"), 10)
        wrong.capture("S08-07-code-for-requests", "Join Apassy Connect: a code for requests", state: "error", both: true)

        let reason = "Only Apassy Connect gives this answer. The preview has `failNextConnect`, but no launch argument calls it."
        wrong.blocked("S08-08-refused", "The Mac refused the join of the account", reason)
        wrong.blocked("S08-09-expired", "The code of the account has expired", reason)
        wrong.blocked("S08-10-silent", "Apassy Connect does not answer", reason)
    }

    // MARK: S09 A vault of the Connect account

    /// The preview cannot open vaults of an account, so its button is not there. The real core, with
    /// no vault and no account, reads its empty folder and asks nobody. Nothing is created here.
    func testS09OpenAVaultOfTheAccount() {
        let t = Tour(self, flow: "S09", job: "J1", ["-ApassyJoinLink", Self.wifiCode(port: 9)])
        guard t.wait(t.app.buttons["Add your vault"], 30) else {
            if t.app.anything(containing: "Apassy cannot open the vault").exists {
                t.capture("S09-00-core-failed", "The vault core did not start", state: "error")
            }
            let reason = "The real core did not show the start of the app in this run."
            t.blocked("S09-01-choice", "Add a vault, with Apassy Connect", reason)
            return t.blocked("S09-02-not-signed-in", "Connect to your Mac first", reason)
        }
        t.tap("Add your vault")
        t.capture("S09-01-choice", "Add a vault, with Apassy Connect (real core, no vault)", audit: true)
        t.tap(t.app.buttons["addVault.connect"], "Apassy Connect")
        t.wait(t.app.anything(containing: "Connect to your Mac first"), 10)
        t.capture("S09-02-not-signed-in", "Apassy Connect: this iPhone is on no account", state: "empty", audit: true)
        let reason =
            "It needs a real Apassy Connect account: `PreviewVaultService` is no `ConnectVaultOpening`, "
            + "so the preview does not offer the vaults of an account."
        t.blocked("S09-03-no-vaults", "No vaults yet", reason)
        t.blocked("S09-04-choose", "Choose a vault of the account", reason)
        t.blocked("S09-05-downloading", "Downloading the vault", reason)
        t.blocked("S09-06-passphrase", "The passphrase of the vault of the account", reason)
        t.blocked("S09-07-failed", "Your vaults did not load", reason)
        t.blocked("S09-08-done", "The vault of the account is on this iPhone", reason)
    }

    // MARK: S10 Connect this iPhone for requests

    func testS10ConnectThisIPhone() {
        let t = Tour(self, flow: "S10", job: "J9", Tour.vault)
        t.wait(t.app.buttons["vault.selector"], 30)
        t.tap(t.app.tabBars.buttons["Requests"], "Requests tab")
        t.wait(t.app.buttons["Connect this iPhone"], 10)
        t.capture("S10-01-requests-off", "Requests before this iPhone is connected", state: "empty")
        t.tap("Connect this iPhone")
        t.wait(t.app.navigationBars["Connect this iPhone"], 10)
        t.captureAll("S10-02-form", "Connect this iPhone", both: true, audit: true, pages: 3)
        let link = pasteField(t)
        type(t, "hello", into: link, "Link")
        let connect = t.app.buttons["Connect"].firstMatch
        show(t, connect)
        t.tap(connect, "Connect", scrolls: false)
        show(t, t.app.anything(containing: "This is not an Apassy code"))
        t.capture("S10-03-not-apassy", "Connect this iPhone: no Apassy code", state: "error")
    }

    /// The words, the notifications, and the permission dialog of iOS, from a code that the launch
    /// argument gives. iOS asks once for each installation: the answer here is Don't Allow.
    func testS10WordsAndNotifications() {
        let t = Tour(
            self, flow: "S10", job: "J9", Tour.vault + ["-ApassyOpen", "decisions", "-ApassyConnectLink", Self.requestsLink])
        if t.wait(t.app.staticTexts["amber marble cedar river panda tulip"], 20) {
            t.capture("S10-04-words", "Your Mac shows these words (launched with the code)", state: "loading")
        }
        guard t.wait(t.app.buttons["Turn On Notifications"], 20) else {
            return notReached(t, "S10-05-connected", "Connected, and the question for notifications")
        }
        t.settle(1)
        t.capture("S10-05-connected", "Connected, and the question for notifications", state: "success", both: true, audit: true)
        t.tap("Turn On Notifications")
        let refuse = springboard.buttons.matching(NSPredicate(format: "label BEGINSWITH %@", "Don")).firstMatch
        if t.wait(refuse, 10) {
            t.capture("S10-06-permission", "iOS asks for notifications, over the privacy cover", state: "confirm")
            t.tap(refuse, "Don't Allow", scrolls: false)
        } else {
            t.blocked("S10-06-permission", "iOS asks for notifications", "iOS did not ask: this installation has an answer already.")
        }
        t.wait(t.app.buttons["Open Requests"], 10)
        t.settle(1)
        t.capture("S10-07-notifications-refused", "Connected, notifications are off in iOS", state: "error", both: true)
        t.tap("Open Requests")
        t.wait(t.app.buttons["requests.notificationsOff"], 10)
        t.capture("S10-08-requests", "Requests, connected, notifications off")
    }

    // MARK: S11 The Wi-Fi pairing

    func testS11WifiPairing() {
        // Nothing listens on port 9 of this machine, so the pairing fails at once.
        let t = Tour(self, flow: "S11", job: "J9", Self.noVault(code: Self.wifiCode(port: 9)))
        guard t.wait(t.app.buttons["Add your vault"], 30) else {
            return notReached(t, "S11-01-welcome", "Approve agent runs: a Wi-Fi code was scanned")
        }
        t.capture("S11-01-welcome", "Approve agent runs: a Wi-Fi code was scanned (launched with the code)", audit: true)
        let name = t.app.textFields["Name of this iPhone"]
        type(t, String(repeating: XCUIKeyboardKey.delete.rawValue, count: 40), into: name, "Name, cleared")
        t.capture("S11-02-name-missing", "The Wi-Fi pairing: no name", state: "error")
        type(t, "Test iPhone", into: name, "Name")
        t.tap(t.app.buttons["Continue"].firstMatch, "Continue", scrolls: false)
        t.wait(t.app.buttons["Scan a new code"], 25)
        t.capture("S11-04-not-reachable", "The Wi-Fi pairing: the Mac is not reachable", state: "error", audit: true)
        t.tap("Scan a new code")
        t.capture("S11-05-no-camera", "The Wi-Fi pairing: scan, without a camera", state: "error")
        // The page and the bar above it both have a Back. The one of the page is the lower one.
        let backs = t.app.buttons.matching(NSPredicate(format: "label == %@", "Back")).allElementsBoundByIndex
        if let back = backs.max(by: { $0.frame.minY < $1.frame.minY }) { t.tap(back, "Back", scrolls: false) }
        t.wait(t.app.buttons["companion.connect"], 10)
        t.capture("S11-06-welcome-no-code", "Approve agent runs without a code", state: "empty", audit: true)
    }

    /// A socket of this machine that takes the connection and never answers, for the waiting screen.
    func testS11WaitsForTheMac() {
        guard let silent = Self.silentPort() else {
            return Tour(self, flow: "S11", job: "J9", Tour.noVault)
                .blocked("S11-03-connecting", "The Wi-Fi pairing: connecting to the Mac", "The test could not open a local port.")
        }
        defer { close(silent.socket) }
        let t = Tour(self, flow: "S11", job: "J9", Self.noVault(code: Self.wifiCode(port: silent.port)))
        t.wait(t.app.buttons["Add your vault"], 30)
        t.tap(t.app.buttons["Continue"].firstMatch, "Continue")
        t.capture("S11-03-connecting", "The Wi-Fi pairing: connecting to the Mac", state: "loading")
        let reason = "Only a Mac with its certificate answers the pairing. No launch argument sets this step."
        t.blocked("S11-07-code", "Type this code in Apassy on your Mac", reason)
        t.blocked("S11-08-paired", "Paired with the Mac", reason)
        t.blocked("S11-09-closed", "Pairing was closed", reason)
        t.blocked("S11-10-expired", "The code has expired while it waited", reason)
        t.blocked("S11-11-refused", "The Mac refused the link", reason)
    }

    // MARK: S13 to S15 The lock screen

    func testS13UnlockWithThePassphrase() {
        let t = Tour(self, flow: "S13", job: "J8", Tour.lockedVault)
        t.wait(passphraseField(t), 30)
        t.settle(1)
        t.capture("S13-01-locked", "The locked vault", state: "locked", both: true, audit: true)
        press(t, t.app.buttons["lock.forgot"], "Forgot your passphrase?")
        t.capture("S13-06-forgot", "Help for a forgotten passphrase", state: "locked", both: true, audit: true)
        t.tap("Done")
        press(t, t.app.buttons["lock.help"], "Help")
        t.capture("S13-07-help", "Help on the lock screen", state: "locked", audit: true)
        t.tap("Done")
        type(t, "wrong passphrase", into: passphraseField(t), "Passphrase, wrong")
        t.tap(t.app.buttons["Unlock"].firstMatch, "Unlock", scrolls: false)
        t.wait(t.app.anything(containing: "The passphrase does not open this vault."))
        t.capture("S13-02-wrong-passphrase", "The passphrase does not open the vault", state: "error", both: true)
        type(t, Self.passphrase, into: passphraseField(t), "Passphrase")
        t.capture("S13-03-typed", "The passphrase is typed", state: "locked")
        t.tap(t.app.buttons["Unlock"].firstMatch, "Unlock", scrolls: false)
        t.wait(t.app.buttons["vault.selector"], 15)
        t.capture("S13-04-unlocked", "The vault is open", state: "success")
        XCUIDevice.shared.press(.home)
        t.settle(3)
        t.app.activate()
        _ = t.app.wait(for: .runningForeground, timeout: 15)
        t.wait(passphraseField(t), 10)
        t.settle(1)
        t.capture("S13-05-back-in-the-app", "Back in the app: locked at once", state: "locked")
    }

    /// Face ID from the setup of a new vault to the lock screen. The new vault has an ID of its own, so
    /// nothing that the keychain keeps here belongs to the vault of another flow.
    func testS14UnlockWithFaceID() {
        Tour.faceID(enrolled: true)
        defer { Tour.faceID(enrolled: false) }
        let t = Tour(self, flow: "S14", job: "J8", Tour.noVault)
        t.wait(t.app.buttons["welcome.create"], 30)
        t.tap("Create a vault")
        fillNewVault(t, Self.passphrase, Self.passphrase)
        press(t, t.app.buttons["create.vault"], "Create the vault")
        let turnOn = t.app.buttons["Unlock with Face ID"].firstMatch
        guard t.wait(turnOn, 15) else {
            t.capture("S14-00-no-offer", "After the creation, without an offer of Face ID", state: "error")
            return t.blocked("S14-01-offer", "Unlock with Face ID?", "The Simulator did not report Face ID as set up.")
        }
        t.capture("S14-01-offer", "Unlock with Face ID?", state: "confirm", audit: true)
        t.tap(turnOn, "Unlock with Face ID")
        t.wait(t.app.buttons["Later"], 10)
        t.settle(1)
        t.capture("S14-02-turned-on", "The vault is on this iPhone, after Face ID was turned on", state: "success")
        t.tap("Later")
        t.tap("Not now")
        t.wait(t.app.buttons["vault.selector"], 15)
        lockNow(t)

        let allow = springboard.buttons.matching(NSPredicate(format: "label IN %@", ["Allow", "OK"])).firstMatch
        if t.wait(allow, 6) {
            t.capture("S14-03-permission", "iOS asks whether Apassy may use Face ID", state: "confirm")
            t.tap(allow, "Allow", scrolls: false)
        } else {
            t.blocked("S14-03-permission", "iOS asks whether Apassy may use Face ID", "iOS showed no dialog in this run.")
        }
        guard !passphraseField(t).exists else {
            t.capture("S14-06-passphrase-instead", "The lock screen, Face ID did not ask", state: "locked")
            return t.blocked("S14-04-asks", "Face ID asks over the cover", "Face ID did not ask in the Simulator.")
        }
        t.settle(1)
        t.capture("S14-04-asks", "Face ID asks over the cover", state: "locked")
        t.faceIDMatches(false)
        t.capture("S14-05-no-match", "Face ID did not recognise the owner", state: "error")
        t.tap(springboard.buttons["Cancel"].firstMatch, "Cancel", scrolls: false)
        t.wait(passphraseField(t), 10)
        t.settle(1)
        t.capture("S14-06-passphrase-instead", "The lock screen after Face ID failed", state: "locked", audit: true)
        if t.tap(t.app.buttons["Unlock with Face ID"].firstMatch, "Unlock with Face ID", scrolls: false) { t.faceIDMatches() }
        t.wait(t.app.buttons["vault.selector"], 15)
        t.capture("S14-07-unlocked", "The vault, opened with Face ID", state: "success")
        t.blocked(
            "S14-08-enrollment-changed", "Face ID changed on this iPhone, so Apassy forgot the passphrase",
            "Device only: the keychain of the Simulator does not drop an item after a new Face ID enrollment.")
    }

    func testS15SeveralVaults() {
        let t = Tour(self, flow: "S15", job: "J8", Tour.vault + ["-ApassyPreviewDecisions", "locked"])
        t.wait(t.app.buttons["vault.selector"], 30)
        // The fixture adds the second vault after the tabs show.
        t.settle(3)
        lockNow(t)
        t.wait(passphraseField(t), 10)
        t.settle(1)
        t.capture("S15-01-locked", "The lock screen with several vaults", state: "locked", both: true, audit: true)
        t.tap(t.app.button(containing: "Personal"), "Vault", scrolls: false)
        t.capture("S15-02-choose", "Choose the vault to unlock", state: "locked")
        t.tap(t.app.buttons["Family"].firstMatch, "Family", scrolls: false)
        t.wait(t.app.staticTexts["Family"], 10)
        t.settle(1)
        t.capture("S15-03-other-vault", "The lock screen of the other vault", state: "locked")
        type(t, Self.passphrase, into: passphraseField(t), "Passphrase")
        t.tap(t.app.buttons["Unlock"].firstMatch, "Unlock", scrolls: false)
        t.wait(t.app.buttons["vault.selector"], 15)
        t.capture("S15-04-unlocked", "The other vault is open", state: "success")
    }

    // MARK: S16 The demo

    func testS16Demo() {
        let t = Tour(self, flow: "S16", job: "J10", Tour.noVault)
        t.wait(t.app.buttons["welcome.tryDemo"], 30)
        t.tap("Try the demo")
        t.wait(t.app.buttons["demo.leave"], 20)
        t.wait(t.app.row("GitHub"), 10)
        t.capture("S16-01-vault", "The demo: the vault under the banner", audit: true)
        if t.tap(t.app.row("GitHub"), "GitHub") {
            t.capture("S16-02-item", "The demo: a credential")
            t.back()
        }
        for (id, tab) in [("S16-03-requests", "Requests"), ("S16-04-agents", "Agents")] {
            t.tap(t.app.tabBars.buttons[tab].firstMatch, "\(tab) tab", scrolls: false)
            t.settle(1)
            t.capture(id, "The demo: \(tab)")
        }
        t.tap(t.app.tabBars.buttons["Vault"].firstMatch, "Vault tab", scrolls: false)
        t.tap("Settings")
        t.capture("S16-06-settings", "The demo: Settings")
        // The page before Security: the tour looks for a row downwards only.
        t.tap(t.app.buttons["settings.export"], "Export to another app")
        t.wait(t.app.navigationBars["Export to another app"], 6)
        if t.tap(t.app.buttons["Export to another app"].firstMatch, "Export to another app") {
            t.capture("S16-07-not-available", "The demo: an action that is not available", state: "error")
        }
        t.back()
        t.tap(t.app.buttons["settings.security"], "Security")
        t.tap("Lock now")
        t.wait(passphraseField(t), 10)
        t.settle(1)
        t.capture("S16-08-locked", "The demo is locked and tells its passphrase", state: "locked", audit: true)
        type(t, "demo passphrase", into: passphraseField(t), "Passphrase")
        t.tap(t.app.buttons["Unlock"].firstMatch, "Unlock", scrolls: false)
        t.wait(t.app.buttons["vault.selector"], 15)
        // Search is the last tab here: while it is open, the other tabs can fold into one button.
        t.tap(t.app.tabBars.buttons["Search"].firstMatch, "Search tab", scrolls: false)
        t.settle(1)
        t.capture("S16-05-search", "The demo: Search")
        t.tap(t.top("demo.leave"), "Leave Demo", scrolls: false)
        t.wait(t.app.buttons["welcome.create"], 10)
        t.capture("S16-09-left", "After Leave Demo: the start screen", state: "success")
    }

    /// The demo over a real vault. Here it also has its dark look.
    func testS16DemoFromSettings() {
        let t = Tour(self, flow: "S16", job: "J10", Tour.vault)
        t.wait(t.app.buttons["Settings"], 30)
        t.tap("Settings")
        t.tap(t.app.buttons["settings.help"], "Help and about")
        t.captureAll("S16-10-advanced", "Help and about, with Try the demo", pages: 2)
        t.tap(t.app.buttons["settings.tryDemo"], "Try the demo")
        t.wait(t.app.buttons["demo.leave"], 20)
        t.wait(t.app.row("GitHub"), 10)
        t.capture("S16-11-vault", "The demo, started from Settings", both: true)
        t.tap("Settings")
        t.tap(t.app.buttons["settings.help"], "Help and about")
        t.captureAll("S16-12-leave", "Help and about in the demo, with Leave demo", both: true, pages: 2)
        t.tap("Done")
        t.tap(t.top("demo.leave"), "Leave Demo", scrolls: false)
        t.settle(1)
        t.capture("S16-13-own-vault", "Back in the own vault after the demo", state: "success")
    }

    // MARK: The largest text

    func testLargestTextOfTheStart() {
        var t = Tour(self, flow: "S01", job: "J1", Tour.noVault, textSize: .largest)
        t.wait(t.app.buttons["welcome.create"], 30)
        t.captureAll("S01-01-welcome", "First launch: how to start", audit: true, pages: 6)

        t = Tour(self, flow: "S02", job: "J1", Tour.noVault, textSize: .largest)
        t.tap("Create a vault", wait: 20)
        t.captureAll("S02-01-form", "Create a vault", state: "empty", pages: 6)

        t = Tour(self, flow: "S05", job: "J1", Tour.noVault, textSize: .largest)
        t.tap("Add a vault from your Mac", wait: 20)
        t.captureAll("S05-01-instructions", "Join from your Mac", pages: 5)
    }

    func testLargestTextOfTheWordsAndTheLock() {
        var t = Tour(self, flow: "S08", job: "J9", Tour.vault + ["-ApassyJoinLink", Self.accountCode], textSize: .largest)
        openConnectSettings(t)
        t.tap(t.app.buttons["connect.join"], "Join with a Code from Your Mac")
        t.wait(words(t), 10)
        t.capture("S08-03-six-words", "Check the six words, waiting for the Mac", state: "loading")

        t = Tour(self, flow: "S13", job: "J8", Tour.lockedVault, textSize: .largest)
        t.wait(passphraseField(t), 30)
        t.settle(1)
        t.capture("S13-01-locked", "The locked vault", state: "locked", audit: true)
        // The keyboard is up: a drag of `captureAll` would start on its keys.
        drag(t)
        t.capture("S13-01-locked-2", "The locked vault", state: "locked")
        drag(t)
        t.capture("S13-01-locked-3", "The locked vault", state: "locked")

        press(t, t.app.buttons["lock.forgot"], "Forgot your passphrase?")
        t.captureAll("S13-06-forgot", "Help for a forgotten passphrase", state: "locked", pages: 4)

        t = Tour(self, flow: "S06", job: "J1", Tour.noVault + ["YES", "-ApassyJoinLink", Self.nodeLink], textSize: .largest)
        t.wait(words(t), 20)
        t.capture("S06-02-words-via-mac", "Check the words, via your Mac", state: "loading")

        t = Tour(self, flow: "S16", job: "J10", Tour.demo, textSize: .largest)
        t.wait(t.app.buttons["demo.leave"], 30)
        t.settle(2)
        t.capture("S16-01-vault", "The demo: the vault under the banner (launched into the demo)")
    }

    // MARK: What no fixture reaches

    func testStatesOutOfReach() {
        var t = Tour(self, flow: "S12", job: "J9", Tour.noVault)
        let mac =
            "It needs a paired Mac on Wi-Fi: a pairing record and keys in the keychain, and a Mac with the pinned "
            + "certificate. `SessionModel.preview` serves the Xcode previews only, and the Mac makes no new Wi-Fi codes."
        for (id, title) in [
            ("S12-01-inbox", "The Inbox with runs and access requests"), ("S12-02-inbox-empty", "Nothing waits"),
            ("S12-03-unreachable", "Mac not reachable"), ("S12-04-local-network", "Allow local network access"),
            ("S12-05-other-mac", "Not the Mac you paired with"), ("S12-06-activity", "Activity"),
            ("S12-07-mac", "The Mac, this iPhone, and Unpair"), ("S12-08-unpair", "Unpair this iPhone?"),
            ("S12-09-forget", "Forget this Mac?"), ("S12-10-run", "A run to allow or deny"),
            ("S12-11-run-changed", "The Mac changed this run"), ("S12-12-pairing-lost", "Apassy cannot read its pairing"),
        ] { t.blocked(id, title, mac) }

        t = Tour(self, flow: "S17", job: "J1", Tour.noVault)
        t.blocked(
            "S17-01-failed", "Apassy cannot open the vault",
            "The core fails only without the App Group or with a damaged data folder. No launch argument makes it fail.")

        t = Tour(self, flow: "S18", job: "J8", Tour.noVault)
        t.blocked(
            "S18-01-app-switcher", "The privacy cover in the app switcher",
            "The app switcher belongs to SpringBoard, and `Tour.capture` photographs the app. S10-06 and S14-04 show the cover.")

        t = Tour(self, flow: "S19", job: "J9", Tour.noVault)
        t.blocked(
            "S19-01-notification", "A tap on “A question is waiting”",
            "It needs a push from APNs or `simctl push` on the host. The app makes no local notification.")
        t.blocked(
            "S19-02-import", "Import from another app",
            "It needs a second app that exports with Apple's credential exchange and gives the token.")
        t.blocked(
            "S19-03-document", "An .apassy file opened from Files",
            "It needs an .apassy file in Files. The app declares the type and has no handler for the opened URL.")

        t = Tour(self, flow: "S20", job: "J8", Tour.noVault)
        t.blocked(
            "S20-01-camera", "iOS asks for the camera",
            "Device only: `DataScannerViewController.isSupported` is false in the Simulator, so the app never asks.")
        t.blocked("S20-02-camera-off", "Camera access is off", "Device only, for the same reason.")
        t.blocked("S20-03-camera-ready", "The camera reads the code", "Device only, for the same reason.")
        t.blocked(
            "S20-04-local-network", "iOS asks for the local network",
            "Device only: the Simulator does not ask, and only the Wi-Fi pairing with a Mac connects there.")

        t = Tour(self, flow: "S21", job: "J2", Tour.noVault)
        let autoFill =
            "Not tried. The extension runs in another app (Safari, Settings) after the owner turns Apassy on in the "
            + "Settings of iOS, and `Tour` launches and photographs Apassy only."
        for (id, title) in [
            ("S21-01-configuration", "AutoFill is turned on"), ("S21-02-unlock", "AutoFill: unlock"),
            ("S21-03-wrong-passphrase", "AutoFill: the passphrase is wrong"), ("S21-04-list", "AutoFill: the logins"),
            ("S21-05-codes", "AutoFill: the one-time codes"), ("S21-06-passkeys", "AutoFill: the passkeys of a website"),
            ("S21-07-no-match", "AutoFill: no login for this website"), ("S21-08-save-passkey", "AutoFill: save a passkey"),
            ("S21-09-no-vault", "AutoFill: no vault"),
        ] { t.blocked(id, title, autoFill) }
    }

    // MARK: Steps

    /// The tour lost its way: the picture of where it is, and the screen that it did not reach. The two
    /// have different IDs, so this never looks like the screen itself.
    private func notReached(_ t: Tour, _ id: String, _ title: String) {
        t.capture("\(id)-not-reached", "Where the tour stopped before: \(title)", state: "error")
        t.blocked(id, title, "The tour did not reach it in this run. The picture \(id)-not-reached shows where it stopped.")
    }

    private func words(_ t: Tour) -> XCUIElement { t.app.anything(containing: "The words:") }

    private func passphraseField(_ t: Tour) -> XCUIElement { t.app.secureTextFields["Passphrase"].firstMatch }

    /// "Or paste the link". iOS can show a field of several lines as a text view.
    private func pasteField(_ t: Tour) -> XCUIElement {
        let name = "Or paste the link"
        let named = NSPredicate(format: "label == %@ OR placeholderValue == %@", name, name)
        let field = t.app.textFields.matching(named).firstMatch
        return field.exists ? field : t.app.textViews.matching(named).firstMatch
    }

    /// Give the code through the Paste control of the join. True when the name step shows.
    private func paste(_ t: Tour, _ code: String) -> Bool {
        UIPasteboard.general.string = code
        defer { UIPasteboard.general.items = [] }
        return t.tap(t.app.buttons["Paste"].firstMatch, "Paste", scrolls: false)
            && t.wait(t.app.textFields["Name of this iPhone"], 8)
    }

    private func fillNewVault(_ t: Tour, _ passphrase: String, _ repeated: String) {
        let first = t.app.secureTextFields["Passphrase, at least 12 characters"]
        let second = t.app.secureTextFields["Passphrase again"]
        t.tap(first, "Passphrase")
        t.closeStrongPasswordOffer(over: second)
        type(t, passphrase, into: first, "Passphrase")
        type(t, repeated, into: second, "Passphrase again")
    }

    /// Tap a button that the keyboard can cover.
    private func press(_ t: Tour, _ button: XCUIElement, _ name: String) {
        show(t, button)
        t.tap(button, name, scrolls: false)
    }

    private func openConnectSettings(_ t: Tour) {
        t.wait(t.app.buttons["Settings"], 30)
        t.tap("Settings")
        t.tap(t.app.buttons["settings.connect"], "Apassy Connect")
        t.wait(t.app.navigationBars["Apassy Connect"])
        t.settle(1)
    }

    /// Settings > Security > Lock now.
    private func lockNow(_ t: Tour) {
        t.tap("Settings")
        t.tap(t.app.buttons["settings.security"], "Security")
        t.tap("Lock now")
    }

    /// Type into a field that the keyboard can cover. The scrolling of `Tour.type` starts where the
    /// keys are, so the field comes into view here first.
    @discardableResult
    private func type(_ t: Tour, _ text: String, into field: XCUIElement, _ name: String) -> Bool {
        t.wait(field, 6)
        show(t, field)
        guard t.app.canTap(field) else { return t.tap(field, name, wait: 1, scrolls: false) }
        return t.type(text, into: field, name)
    }

    /// Bring an element above the keyboard: down the page, then back up.
    private func show(_ t: Tour, _ element: XCUIElement) {
        t.wait(element, 4)
        for up in [true, true, true, false, false, false, false, false] {
            if t.app.canTap(element) { return }
            drag(t, up: up)
        }
    }

    /// A short drag in the upper half of the screen, where no keyboard is.
    private func drag(_ t: Tour, up: Bool = true) {
        let low = t.app.coordinate(withNormalizedOffset: CGVector(dx: 0.97, dy: 0.40))
        let high = t.app.coordinate(withNormalizedOffset: CGVector(dx: 0.97, dy: 0.22))
        (up ? low : high).press(
            forDuration: 0.05, thenDragTo: up ? high : low, withVelocity: .default, thenHoldForDuration: 0.1)
        t.settle(0.3)
    }

    /// A port of 127.0.0.1 that takes a connection and never answers it.
    private static func silentPort() -> (socket: Int32, port: UInt16)? {
        let listener = socket(AF_INET, SOCK_STREAM, 0)
        guard listener >= 0 else { return nil }
        var address = sockaddr_in()
        var size = socklen_t(MemoryLayout<sockaddr_in>.size)
        address.sin_len = UInt8(size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_addr.s_addr = inet_addr("127.0.0.1")
        let ready = withUnsafeMutablePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(listener, $0, size) == 0 && listen(listener, 4) == 0 && getsockname(listener, $0, &size) == 0
            }
        }
        guard ready else {
            close(listener)
            return nil
        }
        return (listener, UInt16(bigEndian: address.sin_port))
    }
}
