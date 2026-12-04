import XCTest

/// Agents on screen: Connect an Agent through the owner check to the token, and Disconnect.
final class AgentsUITests: UITestCase {
    private func agent(_ name: String) -> XCUIElement {
        mainWindow.descendants(matching: .any)["agent.\(name)"].firstMatch
    }

    /// The row of a disconnected agent: its status reads "Disconnected".
    private func disconnected(_ name: String) -> XCUIElement {
        mainWindow.descendants(matching: .any).matching(NSPredicate(
            format: "identifier == %@ AND (label CONTAINS 'Disconnected' OR value CONTAINS 'Disconnected')", "agent.\(name)"
        )).firstMatch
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
        XCTAssertFalse(disconnected("Claude Code").exists, "the demo's Claude Code agents are connected")
        // The list's button stays over the list, with or without an agent's page.
        let connect = mainWindow.buttons["Connect an Agent…"].firstMatch
        XCTAssertTrue(connect.exists)
        let frame = connect.frame
        row.click()
        let more = mainWindow.menuButtons["More"].firstMatch
        until("the agent's page shows") { more.exists && more.isEnabled }
        XCTAssertEqual(connect.frame, frame, "Connect an Agent stays put")
        shot("agents: agent page")
        row.rightClick()
        contextItem("Disconnect…").click()
        XCTAssertTrue(text(in: mainWindow, "Disconnect “Claude Code”?").waitForExistence(timeout: 3), "Disconnect asks first")
        shot("agents: disconnect dialog")
        app.buttons["Cancel"].firstMatch.click()
        XCTAssertTrue(text(in: mainWindow, "Disconnect “Claude Code”?").waitForNonExistence(timeout: 3))

        row.rightClick()
        contextItem("Disconnect…").click()
        app.buttons["Disconnect"].firstMatch.click()
        XCTAssertTrue(disconnected("Claude Code").waitForExistence(timeout: 5), "Claude Code is disconnected")
    }

    /// Activity: the list's buttons stay over the list, and the detail has no dead control.
    func testActivityKeepsTheToolbarAndHasNoDeadMenu() {
        launch(["-ApassyDemoPlace", "agents"])
        let connect = mainWindow.buttons["Connect an Agent…"].firstMatch
        XCTAssertTrue(connect.waitForExistence(timeout: 5))
        segment("Activity", in: mainWindow).click()
        let event = mainWindow.descendants(matching: .any).matching(NSPredicate(format: "identifier BEGINSWITH 'activity.'")).firstMatch
        XCTAssertTrue(event.waitForExistence(timeout: 5), "Activity lists events")
        // Activity adds its Filter beside it, over the list (the rows end where the list does).
        let frame = connect.frame
        XCTAssertLessThanOrEqual(frame.maxX, event.frame.maxX + 20, "Connect an Agent is over the list")
        XCTAssertFalse(mainWindow.menuButtons["More"].exists, "no agent menu under Activity")
        event.click()
        sleep(1)
        XCTAssertEqual(connect.frame, frame, "Connect an Agent stays put with an event")
        XCTAssertFalse(mainWindow.menuButtons["More"].exists, "no agent menu for an event")
        shot("agents: activity event")

        // The row's context menu narrows the list to its agent.
        let events = mainWindow.descendants(matching: .any).matching(NSPredicate(format: "identifier BEGINSWITH 'activity.'"))
        let all = events.count
        event.rightClick()
        let only = mainWindow.menuItems.matching(NSPredicate(format: "title BEGINSWITH 'Show Only '")).firstMatch
        XCTAssertTrue(only.waitForExistence(timeout: 3), "an event's context menu has Show Only")
        only.click()
        until("the list shows the events of one agent") { events.count < all && event.exists }
    }
}
