import XCTest

/// The owner check on screen: on the main window, over the topmost sheet, and in
/// Settings when Settings is in front, never behind or in another window.
final class OwnerCheckUITests: UITestCase {
    func testRevealOnMainWindowWrongThenRight() {
        launch()
        select("GitHub")
        XCTAssertTrue(detailShows("GitHub"))
        let show = mainWindow.buttons["Show Values"].firstMatch
        XCTAssertTrue(show.waitForExistence(timeout: 3))
        show.click()

        let field = ownerCheckField(in: mainWindow)
        XCTAssertTrue(field.waitForExistence(timeout: 3), "the owner check opens on the main window")
        XCTAssertTrue(ownerCheckTitle(in: mainWindow).exists)
        until("the passphrase field has the focus") { hasFocus(field) }
        shot("owner check: on the main window")

        app.typeText("wrong\r")
        let message = mainWindow.staticTexts["ownerCheck.message"]
        XCTAssertTrue(message.waitForExistence(timeout: 3), "a wrong passphrase says so")
        XCTAssertTrue(field.exists, "and the check stays")
        shot("owner check: wrong passphrase")
        until("the field takes the focus back") { hasFocus(field) }

        app.typeText("demo-passphrase\r")
        XCTAssertTrue(field.waitForNonExistence(timeout: 3))
        XCTAssertTrue(mainWindow.buttons["Hide Values"].firstMatch.waitForExistence(timeout: 3), "the values show")
        noteShowsOnce("hide after 30 seconds")
        shot("owner check: revealed")
    }

    func testCancelAndEscapeCloseTheCheck() {
        launch()
        select("GitHub")
        XCTAssertTrue(detailShows("GitHub"))
        mainWindow.buttons["Show Values"].firstMatch.click()
        let field = ownerCheckField(in: mainWindow)
        XCTAssertTrue(field.waitForExistence(timeout: 3))
        mainWindow.sheets.buttons["Cancel"].firstMatch.click()
        XCTAssertTrue(field.waitForNonExistence(timeout: 3), "Cancel closes the check")

        mainWindow.buttons["Show Values"].firstMatch.click()
        XCTAssertTrue(field.waitForExistence(timeout: 3))
        app.typeKey(.escape, modifierFlags: [])
        XCTAssertTrue(field.waitForNonExistence(timeout: 3), "Escape closes the check")
        XCTAssertTrue(mainWindow.buttons["Show Values"].firstMatch.exists, "nothing was revealed")
    }

    /// A guarded action of a sheet (Share › Create Link): the check is a sheet of the
    /// topmost sheet, not of the window behind it. The edit sheet has no guarded action of
    /// its own, and the menu commands that would start one are off while it is open.
    func testCheckOverTheTopmostSheet() {
        launch()
        select("GitHub")
        XCTAssertTrue(detailShows("GitHub"))
        app.typeKey("e", modifierFlags: .command)
        let sheet = mainWindow.sheets.firstMatch
        XCTAssertTrue(sheet.staticTexts["Edit “GitHub”"].waitForExistence(timeout: 3))
        XCTAssertFalse(menuEnabled("Item", "Show Values…"), "Item › Show Values… is off while the edit sheet is open")
        XCTAssertFalse(menuEnabled("Item", "Copy Password…"), "Item › Copy Password… is off while the edit sheet is open")
        app.typeKey(.escape, modifierFlags: [])
        XCTAssertTrue(sheet.waitForNonExistence(timeout: 3))

        credential("GitHub").rightClick()
        contextItem("Share…").click()
        XCTAssertTrue(sheet.waitForExistence(timeout: 3), "Share… opens its sheet")
        sheet.buttons["Create Link…"].click()
        let create = sheet.buttons["Create Link"]
        XCTAssertTrue(create.waitForExistence(timeout: 3))
        create.click()

        let field = ownerCheckField(in: sheet)
        XCTAssertTrue(field.waitForExistence(timeout: 3), "the check opens over the Share sheet")
        until("the passphrase field has the focus") { hasFocus(field) }
        shot("owner check: over the Share sheet")
        app.typeKey(.escape, modifierFlags: [])
        XCTAssertTrue(field.waitForNonExistence(timeout: 3), "Escape closes the check over a sheet")
        XCTAssertTrue(sheet.exists, "and the Share sheet stays")

        create.click()
        passOwnerCheck(in: sheet)
        XCTAssertTrue(sheet.buttons["Copy Link"].waitForExistence(timeout: 3), "the link is made")
        shot("owner check: link made")
        // Done is the default button: Return closes the sheet, and so does Escape.
        app.typeKey(.return, modifierFlags: [])
        XCTAssertTrue(sheet.waitForNonExistence(timeout: 3), "Return closes the Share sheet")
        credential("GitHub").rightClick()
        contextItem("Share…").click()
        XCTAssertTrue(sheet.waitForExistence(timeout: 3))
        app.typeKey(.escape, modifierFlags: [])
        XCTAssertTrue(sheet.waitForNonExistence(timeout: 3), "Escape closes the Share sheet")
    }

    func testSettingsCheckShowsInSettingsOnly() {
        launch()
        app.typeKey(",", modifierFlags: .command)
        XCTAssertTrue(settingsWindow.waitForExistence(timeout: 5), "⌘, opens Settings")
        text(in: settingsWindow.outlines.firstMatch, "Security").click()
        // "Ask for the passphrase": the first picker of Security (a Form's label is beside it).
        let picker = settingsWindow.popUpButtons.element(boundBy: 0)
        XCTAssertTrue(picker.waitForExistence(timeout: 5))
        picker.click()
        // Another choice than the current one.
        let items = picker.menuItems
        XCTAssertGreaterThan(items.count, 1)
        let current = picker.value as? String
        let other = (0..<items.count).map { items.element(boundBy: $0) }.first { $0.title != current && $0.isEnabled }
        XCTAssertNotNil(other)
        other?.click()

        let field = ownerCheckField(in: settingsWindow)
        XCTAssertTrue(field.waitForExistence(timeout: 3), "the check opens in Settings")
        XCTAssertFalse(ownerCheckField(in: mainWindow).exists, "and not on the main window")
        until("the passphrase field has the focus") { hasFocus(field) }
        shot("owner check: in Settings")
        app.typeText("demo-passphrase\r")
        XCTAssertTrue(field.waitForNonExistence(timeout: 3))

        // The result line shows only in the window in front.
        XCTAssertTrue(toastShows(in: settingsWindow), "the toast shows in Settings")
        XCTAssertFalse(mainWindow.descendants(matching: .any)["statusToast"].exists, "not on the main window behind")
        shot("toast: in Settings only")

        // Escape closes a check in Settings too.
        picker.click()
        let again = (0..<items.count).map { items.element(boundBy: $0) }.first { $0.title != (picker.value as? String) && $0.isEnabled }
        again?.click()
        XCTAssertTrue(field.waitForExistence(timeout: 3))
        app.typeKey(.escape, modifierFlags: [])
        XCTAssertTrue(field.waitForNonExistence(timeout: 3), "Escape closes the check in Settings")
    }
}
