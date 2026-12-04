import XCTest

/// Agents on screen: Connect an Agent through the owner check to the token, and Disconnect.
final class AgentsUITests: UITestCase {
    private func agent(_ name: String) -> XCUIElement {
        mainWindow.descendants(matching: .any)["agent.\(name)"].firstMatch
    }

    func testConnectAnAgentThroughTheCheckToTheToken() {
        launch(["-ApassyDemoPlace", "agents"])
        choose("File", "Connect an Agent…")
        let sheet = mainWindow.sheets.firstMatch
        XCTAssertTrue(sheet.staticTexts["Connect an Agent"].waitForExistence(timeout: 3))
        shot("agents: connect sheet")
        app.typeKey(.return, modifierFlags: [])
        passOwnerCheck(in: mainWindow)
        XCTAssertTrue(sheet.staticTexts["Connect Claude Code"].waitForExistence(timeout: 5), "the token sheet shows")
        shot("agents: token sheet")
        let done = sheet.buttons.matching(NSPredicate(format: "label IN {'Done', 'Close'}")).firstMatch
        XCTAssertTrue(done.exists)
        app.typeKey(.escape, modifierFlags: [])
        XCTAssertTrue(sheet.exists, "Escape does not throw away the one-time token")
        done.click()
        XCTAssertTrue(sheet.waitForNonExistence(timeout: 3), "Done clears the token sheet")
    }

    func testDisconnectAsksFirst() {
        launch(["-ApassyDemoPlace", "agents"])
        let row = agent("Claude Code")
        XCTAssertTrue(row.waitForExistence(timeout: 5))
        row.rightClick()
        app.menuItems["Disconnect…"].click()
        XCTAssertTrue(app.staticTexts["Disconnect “Claude Code”?"].waitForExistence(timeout: 3), "Disconnect asks first")
        shot("agents: disconnect dialog")
        app.buttons["Cancel"].firstMatch.click()
        XCTAssertTrue(app.staticTexts["Disconnect “Claude Code”?"].waitForNonExistence(timeout: 3))

        row.rightClick()
        app.menuItems["Disconnect…"].click()
        app.buttons["Disconnect"].firstMatch.click()
        XCTAssertTrue(mainWindow.staticTexts["Disconnected"].firstMatch.waitForExistence(timeout: 3),
                      "Claude Code is disconnected")
    }
}
