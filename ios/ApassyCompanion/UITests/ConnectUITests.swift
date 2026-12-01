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
        XCTAssertTrue(app.staticTexts.matching(NSPredicate(format: "label CONTAINS %@", "So you see questions in time.")).firstMatch.exists)
        capture(app, "iphone-connect-notifications")
        app.buttons["Not Now"].tap()
        XCTAssertTrue(app.buttons["Open Requests"].waitForExistence(timeout: 5))
        XCTAssertTrue(app.switches["Request Notifications"].exists)
        capture(app, "iphone-connect-success")
        app.buttons["Open Requests"].tap()
        XCTAssertTrue(app.segmentedControls["requests.destination"].waitForExistence(timeout: 5))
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
        XCTAssertTrue(app.staticTexts.matching(NSPredicate(format: "label CONTAINS %@", "Add a Device…")).firstMatch.exists)
        XCTAssertFalse(app.staticTexts.matching(NSPredicate(format: "label CONTAINS %@", "Add an iPhone or a Mac…")).firstMatch.exists)
        XCTAssertFalse(app.textFields["Team code"].exists)
        capture(app, "iphone-connect-pairing")
        app.buttons["Cancel"].tap()
    }

    /// "Approve agent runs" on the first screen points to the place where the Mac makes the code
    /// now, "Add a Device…", never to the Wi-Fi "Pair…" that the Mac no longer has (review IOS-01).
    func testApproveAgentRunsPointsToAddADeviceOnTheMac() {
        continueAfterFailure = false
        let app = XCUIApplication()
        app.launchArguments = ["-ApassyPreviewEmpty"]
        app.launch()
        let approve = app.buttons["welcome.approve"]
        XCTAssertTrue(approve.waitForExistence(timeout: 15))
        approve.tap()
        XCTAssertTrue(app.staticTexts.matching(NSPredicate(format: "label CONTAINS %@", "Add a Device…")).firstMatch.waitForExistence(timeout: 5))
        XCTAssertFalse(app.staticTexts.matching(NSPredicate(format: "label CONTAINS %@", "Pair…")).firstMatch.exists)
        XCTAssertFalse(app.staticTexts.matching(NSPredicate(format: "label CONTAINS %@", "iPhone companion")).firstMatch.exists)
        XCTAssertTrue(app.buttons["join.scan"].exists)
        XCTAssertTrue(app.buttons["Vault in iCloud Drive"].exists)
        capture(app, "iphone-approve-agent-runs")
        app.buttons["Cancel"].tap()
        XCTAssertTrue(app.buttons["welcome.approve"].waitForExistence(timeout: 5))
    }

    private func capture(_ app: XCUIApplication, _ name: String) {
        let screenshot = app.screenshot()
        let attachment = XCTAttachment(screenshot: screenshot)
        attachment.name = name
        attachment.lifetime = .keepAlways
        add(attachment)
    }
}
