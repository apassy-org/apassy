import XCTest

/// The list of credentials on screen: selection with the mouse and keys, the context
/// menu, Move to Folder and Undo, the edit sheet, and Delete.
final class CredentialsUITests: UITestCase {
    func testClickCommandClickShiftClickSelection() {
        launch()
        select("GitHub")
        XCTAssertTrue(detailShows("GitHub"), "a click selects one credential")

        select("Netflix")
        XCUIElement.perform(withKeyModifiers: .command) { credential("GitHub").click() }
        XCTAssertTrue(mainWindow.staticTexts["2 Credentials Selected"].waitForExistence(timeout: 3), "⌘-click adds a row")
        shot("credentials: two selected")

        select("GitHub")
        XCUIElement.perform(withKeyModifiers: .shift) { credential("Stripe test").click() }
        let many = mainWindow.staticTexts.matching(NSPredicate(format: "label ENDSWITH 'Credentials Selected'")).firstMatch
        XCTAssertTrue(many.waitForExistence(timeout: 3), "⇧-click selects a range")
        XCTAssertNotEqual(many.label, "1 Credentials Selected")
        shot("credentials: range selected")
    }

    func testContextMenuCopyUsernameAndMoveToFolderThenUndo() {
        launch()
        select("GitHub")
        credential("GitHub").rightClick()
        let copy = app.menuItems["Copy Username"]
        XCTAssertTrue(copy.waitForExistence(timeout: 3), "the context menu has Copy Username")
        XCTAssertTrue(app.menuItems["Move to Folder…"].exists)
        XCTAssertTrue(app.menuItems["Delete…"].exists)
        shot("credentials: context menu")
        copy.click()
        XCTAssertEqual(NSPasteboard.general.string(forType: .string), "octo@example.com", "Copy Username copies it")

        credential("GitHub").rightClick()
        app.menuItems["Move to Folder…"].click()
        let sheet = mainWindow.sheets.firstMatch
        XCTAssertTrue(sheet.staticTexts["Move “GitHub” to a Folder"].waitForExistence(timeout: 3))
        XCTAssertFalse(sheet.buttons["Move"].isEnabled, "Move waits for a folder")
        sheet.staticTexts["Side Projects"].click()
        shot("credentials: move sheet")
        sheet.buttons["Move"].click()
        XCTAssertTrue(sheet.waitForNonExistence(timeout: 3))

        sidebar("Side Projects").click()
        XCTAssertTrue(credential("GitHub").waitForExistence(timeout: 3), "GitHub moved to Side Projects")

        // Edit › Undo in the main window takes the move back.
        let undo = menuItem("Edit", "Undo Move")
        if !undo.exists {
            app.typeKey(.escape, modifierFlags: [])
            app.typeKey("z", modifierFlags: .command)
        } else {
            XCTAssertTrue(undo.isEnabled)
            undo.click()
        }
        XCTAssertTrue(credential("GitHub").waitForNonExistence(timeout: 3), "Undo moves GitHub back")
        sidebar("Apassy").click()
        XCTAssertTrue(credential("GitHub").waitForExistence(timeout: 3), "GitHub is in Apassy again")
        shot("credentials: after undo")
    }

    func testEditSheetFocusEscapeAndDiscard() {
        launch()
        select("GitHub")
        XCTAssertTrue(detailShows("GitHub"))
        app.typeKey("e", modifierFlags: .command)
        let sheet = mainWindow.sheets.firstMatch
        XCTAssertTrue(sheet.staticTexts["Edit “GitHub”"].waitForExistence(timeout: 3), "⌘E opens the edit sheet")
        let name = sheet.textFields["Name"].firstMatch
        until("the first field has the focus") { hasFocus(name) }
        shot("credentials: edit sheet")

        // Tab moves to the next field.
        app.typeKey(.tab, modifierFlags: [])
        XCTAssertFalse(hasFocus(name), "Tab moves on")
        app.typeKey(.tab, modifierFlags: .shift)
        XCTAssertTrue(hasFocus(name), "⇧Tab comes back")

        // Escape without changes closes it.
        app.typeKey(.escape, modifierFlags: [])
        XCTAssertTrue(sheet.waitForNonExistence(timeout: 3), "Escape cancels an unchanged sheet")

        // With a change, Escape asks first.
        app.typeKey("e", modifierFlags: .command)
        XCTAssertTrue(sheet.waitForExistence(timeout: 3))
        until("the first field has the focus") { hasFocus(name) }
        app.typeText(" 2")
        app.typeKey(.escape, modifierFlags: [])
        let discard = app.buttons["Discard"]
        XCTAssertTrue(discard.waitForExistence(timeout: 3), "Discard Changes? asks")
        XCTAssertTrue(app.staticTexts["Discard Changes?"].exists)
        shot("credentials: discard changes")
        app.buttons["Keep Editing"].click()
        XCTAssertTrue(discard.waitForNonExistence(timeout: 3))
        XCTAssertTrue(sheet.exists, "Keep Editing keeps the sheet")
        XCTAssertEqual(name.value as? String, "GitHub 2", "and the typed text")

        sheet.buttons["Cancel"].click()
        XCTAssertTrue(discard.waitForExistence(timeout: 3))
        discard.click()
        XCTAssertTrue(sheet.waitForNonExistence(timeout: 3), "Discard closes the sheet")
        XCTAssertTrue(credential("GitHub").exists, "nothing was saved")
    }

    func testDeleteConfirmationCancelThenDelete() {
        launch()
        select("Netflix")
        XCTAssertTrue(detailShows("Netflix"))
        app.typeKey(.delete, modifierFlags: .command)
        let delete = app.buttons["Delete"].firstMatch
        XCTAssertTrue(delete.waitForExistence(timeout: 3), "⌘⌫ asks first")
        XCTAssertTrue(app.staticTexts["Delete “Netflix”?"].exists, "the dialog names the credential")
        XCTAssertTrue(app.staticTexts.matching(NSPredicate(format: "label BEGINSWITH 'Apassy removes the credential'")).count > 0,
                      "the dialog says what happens")
        shot("credentials: delete dialog")
        app.buttons["Cancel"].firstMatch.click()
        XCTAssertTrue(delete.waitForNonExistence(timeout: 3))
        XCTAssertTrue(credential("Netflix").exists, "Cancel keeps the credential")

        app.typeKey(.delete, modifierFlags: .command)
        XCTAssertTrue(delete.waitForExistence(timeout: 3))
        delete.click()
        passOwnerCheck(in: mainWindow)
        XCTAssertTrue(credential("Netflix").waitForNonExistence(timeout: 3), "Delete removes it")
        // The result line shows in the window in front.
        XCTAssertTrue(mainWindow.descendants(matching: .any)["statusToast"].waitForExistence(timeout: 3), "the toast shows")
        shot("credentials: deleted, toast")
    }
}
