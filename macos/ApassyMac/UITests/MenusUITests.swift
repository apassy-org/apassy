import XCTest

/// The menu bar and its shortcuts on the running window.
final class MenusUITests: UITestCase {
    func testFileCommandsOpenTheirSheets() {
        launch()
        choose("File", "New Credential…")
        let sheet = mainWindow.sheets.firstMatch
        XCTAssertTrue(sheet.waitForExistence(timeout: 3), "File › New Credential… opens it")
        shot("menus: new credential")
        // The commands are off while a sheet is open.
        XCTAssertFalse(menuEnabled("File", "New Credential…"), "New Credential… is off while a sheet is open")
        XCTAssertFalse(menuEnabled("View", "Decisions"), "View › Decisions is off while a sheet is open")
        app.typeKey(.escape, modifierFlags: [])
        XCTAssertTrue(sheet.waitForNonExistence(timeout: 3), "Escape closes New Credential")

        app.typeKey("n", modifierFlags: .command)
        XCTAssertTrue(sheet.waitForExistence(timeout: 3), "⌘N opens New Credential")
        app.typeKey(.escape, modifierFlags: [])
        XCTAssertTrue(sheet.waitForNonExistence(timeout: 3))

        app.typeKey("n", modifierFlags: [.command, .shift])
        XCTAssertTrue(text(in: sheet, "New Folder").waitForExistence(timeout: 3), "⇧⌘N opens New Folder")
        let name = sheet.textFields.firstMatch
        until("the folder name has the focus") { hasFocus(name) }
        shot("menus: new folder")
        app.typeKey(.escape, modifierFlags: [])
        XCTAssertTrue(sheet.waitForNonExistence(timeout: 3))
    }

    func testViewShortcutsSwitchPlaces() {
        launch()
        app.typeKey("2", modifierFlags: .command)
        XCTAssertTrue(text(in: mainWindow, "ENDSWITH", "Stripe live").waitForExistence(timeout: 3), "⌘2 shows Decisions")
        shot("menus: decisions")
        app.typeKey("3", modifierFlags: .command)
        XCTAssertTrue(mainWindow.descendants(matching: .any)["agent.Claude Code"].firstMatch.waitForExistence(timeout: 3),
                      "⌘3 shows Agents")
        shot("menus: agents")
        app.typeKey("1", modifierFlags: .command)
        XCTAssertTrue(credential("GitHub").waitForExistence(timeout: 3), "⌘1 shows the credentials")
    }

    func testLockReturnsToTheUnlockScreen() {
        launch()
        XCTAssertTrue(credential("GitHub").waitForExistence(timeout: 5))
        app.typeKey("l", modifierFlags: [.command, .control])
        XCTAssertTrue(text(in: mainWindow, "Apassy Is Locked").waitForExistence(timeout: 3), "⌃⌘L locks")
        let field = mainWindow.secureTextFields.firstMatch
        until("the passphrase field has the focus") { hasFocus(field) }
        XCTAssertFalse(menuEnabled("File", "New Credential…"), "File commands are off while locked")
        shot("menus: locked")
        app.typeText("demo-passphrase\r")
        XCTAssertTrue(credential("GitHub").waitForExistence(timeout: 5))
        choose("Vault", "Lock")
        XCTAssertTrue(text(in: mainWindow, "Apassy Is Locked").waitForExistence(timeout: 3), "Vault › Lock locks")
    }
}
