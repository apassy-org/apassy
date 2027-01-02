import XCTest

/// One dedicated Simulator with in-memory vault data; no real relay or owner Keychain.
@MainActor
final class ConnectUITests: XCTestCase {
    func testPairingSafetyWordsThenRequestsAndNotificationChoice() {
        continueAfterFailure = false
        let app = XCUIApplication()
        app.launchArguments = ["-ApassyPreviewVault", "-ApassyPreviewUnlocked", "-ApassyOpen", "decisions",
            "-ApassyConnectLink", "https://relay.example.test/link#apassy_lnk_t_7k2m5q4x3c_0000000000000000000000000000000000000000000000000000000000000000&handoff=2.AQEBAQEBAQEBAQEBAQEBAQ.AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI.BOpHkB5VvTHXawpUXZxgu44Q97I2bzq9G_uI6tFM9mj8De047e1fNWI8MIERDsaxhBC0ih1DPfXaM4mdBbExjrA"]
        app.launch()
        XCTAssertTrue(app.navigationBars["Connect this iPhone"].waitForExistence(timeout: 15))
        XCTAssertTrue(app.staticTexts["amber marble cedar river panda tulip"].waitForExistence(timeout: 5))
        capture(app, "iphone-connect-safety-words")
        // The next step asks for notifications, with one line on why.
        XCTAssertTrue(app.buttons["Turn On Notifications"].waitForExistence(timeout: 10))
        XCTAssertTrue(app.staticTexts.matching(NSPredicate(format: "label CONTAINS %@", "So you see requests in time.")).firstMatch.exists)
        capture(app, "iphone-connect-notifications")
        app.buttons["Not Now"].tap()
        XCTAssertTrue(app.buttons["Open Requests"].waitForExistence(timeout: 5))
        XCTAssertTrue(app.switches["notifications.requests"].exists)
        capture(app, "iphone-connect-success")
        app.buttons["Open Requests"].tap()
        XCTAssertTrue(app.buttons["Request options"].waitForExistence(timeout: 5))
        // While notifications are off, Requests keeps a way to turn them on.
        XCTAssertTrue(app.buttons["requests.notificationsOff"].waitForExistence(timeout: 5))
        capture(app, "iphone-connect-requests")
    }

    func testPairingInstructionsHaveNoAccountOrTeamCodeStep() {
        let app = XCUIApplication()
        app.launchArguments = ["-ApassyPreviewVault", "-ApassyPreviewUnlocked", "-ApassyOpen", "decisions"]
        app.launch()
        let connect = app.buttons["Connect this iPhone"]
        XCTAssertTrue(connect.waitForExistence(timeout: 15))
        connect.tap()
        XCTAssertTrue(app.textFields["Name of this iPhone"].waitForExistence(timeout: 5))
        XCTAssertTrue(app.staticTexts.matching(NSPredicate(format: "label CONTAINS %@", "Add Device…")).firstMatch.exists)
        XCTAssertFalse(app.staticTexts.matching(NSPredicate(format: "label CONTAINS %@", "Add an iPhone or a Mac…")).firstMatch.exists)
        XCTAssertFalse(app.textFields["Team code"].exists)
        capture(app, "iphone-connect-pairing")
        app.buttons["Cancel"].tap()
    }

    /// Each way in says what it gives, and the vault of a Mac is another way than its requests.
    func testWelcomeNamesFiveOutcomes() {
        continueAfterFailure = false
        let app = XCUIApplication()
        app.launchArguments = ["-ApassyPreviewEmpty"]
        app.launch()
        XCTAssertTrue(app.buttons["welcome.create"].waitForExistence(timeout: 15))
        for name in [
            "Create a vault", "Open from iCloud Drive", "Add a vault from your Mac", "Receive requests from your Mac",
            "Try the demo",
        ] { XCTAssertTrue(app.buttons[name].isHittable, name) }
        app.buttons["Add a vault from your Mac"].tap()
        XCTAssertTrue(app.buttons["join.scan"].waitForExistence(timeout: 5))
        XCTAssertFalse(app.buttons["Vault in iCloud Drive"].exists, "Only the way for requests offers it")
        XCTAssertFalse(app.anything(containing: "locks when you leave").exists, "No vault is open here")
    }

    /// The last screen of a join says apart that the vault is ready and whether requests are on.
    func testJoinSaysWhetherRequestsAreOn() {
        for (mode, text) in [
            ("requests-on", "This iPhone can receive requests"), ("requests-off", "choose Connect this iPhone"),
        ] {
            let app = launchJoin(mode)
            let passphrase = app.secureTextFields["Passphrase"]
            XCTAssertTrue(passphrase.waitForExistence(timeout: 30))
            passphrase.tap()
            passphrase.typeText(PreviewVaultID.passphrase + "\n")
            XCTAssertTrue(app.anything(containing: "is on this iPhone").waitForExistence(timeout: 10))
            XCTAssertTrue(app.anything(containing: text).waitForExistence(timeout: 10), mode)
            XCTAssertTrue(app.anything(containing: "Vault", "Ready").exists)
            capture(app, "iphone-joined-\(mode)")
        }
    }

    func testFailedJoinSaysWhyAndOffersANewCode() {
        for (mode, title) in [
            ("words-differ", "The words do not match"), ("refused", "The Mac did not add this iPhone"),
        ] {
            let app = launchJoin(mode)
            XCTAssertTrue(app.staticTexts[title].waitForExistence(timeout: 30), mode)
            XCTAssertTrue(app.buttons["Scan a new code"].exists)
            XCTAssertFalse(app.secureTextFields["Passphrase"].exists)
        }
    }

    private func launchJoin(_ mode: String) -> XCUIApplication {
        continueAfterFailure = false
        let app = XCUIApplication()
        let code = "https://relay.example.test/link#apassy_lnk_t_7k2m5q4x3c_" + String(repeating: "0", count: 64)
        app.launchArguments = ["-ApassyPreviewEmpty", "YES", "-ApassyJoinLink", code, "-ApassyPreviewJoin", mode]
        app.launch()
        return app
    }

    /// "Receive requests from your Mac" on the first screen points to the place where the Mac makes the code
    /// now, "Add Device…", never to the Wi-Fi "Pair…" that the Mac no longer has (review IOS-01).
    func testApproveAgentRunsPointsToAddADeviceOnTheMac() {
        continueAfterFailure = false
        let app = XCUIApplication()
        app.launchArguments = ["-ApassyPreviewEmpty"]
        app.launch()
        let approve = app.buttons["welcome.approve"]
        XCTAssertTrue(approve.waitForExistence(timeout: 15))
        approve.tap()
        XCTAssertTrue(app.staticTexts.matching(NSPredicate(format: "label CONTAINS %@", "Add Device…")).firstMatch.waitForExistence(timeout: 5))
        XCTAssertFalse(app.staticTexts.matching(NSPredicate(format: "label CONTAINS %@", "Pair…")).firstMatch.exists)
        XCTAssertFalse(app.staticTexts.matching(NSPredicate(format: "label CONTAINS %@", "iPhone companion")).firstMatch.exists)
        XCTAssertTrue(app.buttons["join.scan"].exists)
        XCTAssertTrue(app.buttons["Vault in iCloud Drive"].exists)
        capture(app, "iphone-approve-agent-runs")
        app.buttons["Cancel"].tap()
        XCTAssertTrue(app.buttons["welcome.approve"].waitForExistence(timeout: 5))
    }

    private func capture(_ app: XCUIApplication, _ name: String) { keepScreenshot(app, name) }
}
