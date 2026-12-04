import XCTest

/// The list of credentials on screen: selection with the mouse and keys, the context
/// menu, Move to Folder and Undo, the edit sheet, and Delete.
final class CredentialsUITests: UITestCase {
    /// In Work (Acme: Stripe live, Stripe test, Billing database; Apassy: GitHub,
    /// Anthropic API, GitHub deploy bot): every row fits in the window, so each click lands.
    func testClickCommandClickShiftClickSelection() {
        launch()
        open("Work")
        XCTAssertTrue(credential("Stripe test").waitForExistence(timeout: 3), "Work shows its subfolders' credentials")
        select("GitHub")
        XCTAssertTrue(detailShows("GitHub"), "a click selects one credential")
        let new = mainWindow.buttons["New Credential"].firstMatch
        let frame = new.frame

        select("Anthropic API")
        XCUIElement.perform(withKeyModifiers: .command) { credential("GitHub").click() }
        XCTAssertTrue(text(in: mainWindow, "2 Credentials Selected").waitForExistence(timeout: 3), "⌘-click adds a row")
        XCTAssertEqual(new.frame, frame, "the list's toolbar buttons stay over the list")
        shot("credentials: two selected")

        select("GitHub")
        XCTAssertTrue(detailShows("GitHub"), "a plain click selects one again")
        XCUIElement.perform(withKeyModifiers: .shift) { credential("Stripe test").click() }
        XCTAssertTrue(text(in: mainWindow, "3 Credentials Selected").waitForExistence(timeout: 3),
                      "⇧-click selects the range: Stripe test, Billing database, GitHub")
        shot("credentials: range selected")
    }

    func testContextMenuCopyUsernameAndMoveToFolderThenUndo() {
        launch()
        select("GitHub")
        credential("GitHub").rightClick()
        let copy = contextItem("Copy Username")
        XCTAssertTrue(copy.waitForExistence(timeout: 3), "the context menu has Copy Username")
        XCTAssertTrue(contextItem("Edit").exists, "the context menu opens the credential to edit")
        XCTAssertTrue(contextItem("Move to Folder…").exists)
        XCTAssertTrue(contextItem("Delete…").exists)
        shot("credentials: context menu")
        copy.click()
        XCTAssertEqual(NSPasteboard.general.string(forType: .string), "octo@example.com", "Copy Username copies it")

        credential("GitHub").rightClick()
        contextItem("Move to Folder…").click()
        let sheet = mainWindow.sheets.firstMatch
        XCTAssertTrue(sheet.staticTexts["Move “GitHub” to a Folder"].waitForExistence(timeout: 3))
        XCTAssertFalse(sheet.buttons["Move"].isEnabled, "Move waits for a folder")
        text(in: sheet, "Side Projects").click()
        shot("credentials: move sheet")
        sheet.buttons["Move"].click()
        XCTAssertTrue(sheet.waitForNonExistence(timeout: 3))

        open("Side Projects")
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
        open("Work")
        XCTAssertTrue(credential("GitHub").waitForExistence(timeout: 3), "GitHub is in Work › Apassy again")
        shot("credentials: after undo")
    }

    /// A double-click on a row opens it to edit, as Finder and Mail open an item.
    func testDoubleClickOpensTheEditSheet() {
        launch()
        select("Netflix")
        XCTAssertTrue(detailShows("Netflix"))
        credential("Netflix").doubleClick()
        let sheet = mainWindow.sheets.firstMatch
        XCTAssertTrue(sheet.staticTexts["Edit “Netflix”"].waitForExistence(timeout: 3), "a double-click opens the edit sheet")
        shot("credentials: double-click edit")
        app.typeKey(.escape, modifierFlags: [])
        XCTAssertTrue(sheet.waitForNonExistence(timeout: 3), "Escape cancels the unchanged sheet")
    }

    func testEditSheetFocusEscapeAndDiscard() {
        launch()
        select("GitHub")
        XCTAssertTrue(detailShows("GitHub"))
        app.typeKey("e", modifierFlags: .command)
        let sheet = mainWindow.sheets.firstMatch
        XCTAssertTrue(sheet.staticTexts["Edit “GitHub”"].waitForExistence(timeout: 3), "⌘E opens the edit sheet")
        // The first field (a Form's label is beside it; "Name" also labels each custom detail).
        let name = sheet.textFields.element(boundBy: 0)
        until("the first field has the focus") { hasFocus(name) }
        shot("credentials: edit sheet")

        // The form scrolls above the buttons' bar: its last part ends above Save.
        sheet.scrollViews.firstMatch.scroll(byDeltaX: 0, deltaY: -2000)
        let notes = sheet.textViews["Notes"].firstMatch
        XCTAssertTrue(notes.waitForExistence(timeout: 3))
        until("the notes scroll into view") { notes.frame.maxY <= sheet.buttons["Save"].frame.minY }
        shot("credentials: edit sheet, end")
        sheet.scrollViews.firstMatch.scroll(byDeltaX: 0, deltaY: 2000)

        // Tab moves to the next field. The focus settles after the scroll and after each key
        // asynchronously, so wait for it instead of reading it once (a single read flaked).
        until("the first field keeps the focus after the scroll") { hasFocus(name) }
        app.typeKey(.tab, modifierFlags: [])
        until("Tab moves on") { !hasFocus(name) }
        app.typeKey(.tab, modifierFlags: .shift)
        until("⇧Tab comes back") { hasFocus(name) }

        // Escape without changes closes it.
        app.typeKey(.escape, modifierFlags: [])
        XCTAssertTrue(sheet.waitForNonExistence(timeout: 3), "Escape cancels an unchanged sheet")

        // With a change, Escape asks first.
        app.typeKey("e", modifierFlags: .command)
        XCTAssertTrue(sheet.waitForExistence(timeout: 3))
        until("the first field has the focus") { hasFocus(name) }
        // The focus selects the whole name, as a Tab into a field does: → goes to its end.
        app.typeKey(.rightArrow, modifierFlags: [])
        app.typeText(" 2")
        app.typeKey(.escape, modifierFlags: [])
        let discard = app.buttons["Discard"]
        XCTAssertTrue(discard.waitForExistence(timeout: 3), "Discard Changes? asks")
        XCTAssertTrue(text(in: mainWindow, "Discard Changes?").exists)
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

    /// A long value wraps inside its row: no field of Edit or New Credential grows past
    /// the sheet (a single-line field took its text's width in a grouped form).
    func testLongValuesStayInsideTheirRows() {
        launch(["-ApassyDemoLong", "-ApassyDemoEdit"])
        let sheet = mainWindow.sheets.firstMatch
        XCTAssertTrue(text(in: sheet, "BEGINSWITH", "Edit “GitHub Enterprise").waitForExistence(timeout: 5), "the edit sheet opens")
        let fields = sheet.textFields
        until("the fields show") { fields.count >= 2 }
        shot("credentials: edit, long values")
        for index in 0..<2 {
            let field = fields.element(boundBy: index)
            XCTAssertLessThanOrEqual(field.frame.maxX, sheet.frame.maxX - 16, "field \(index) stays inside its row")
        }
        app.typeKey(.escape, modifierFlags: [])
        XCTAssertTrue(sheet.waitForNonExistence(timeout: 3))

        app.typeKey("n", modifierFlags: .command)
        XCTAssertTrue(sheet.waitForExistence(timeout: 3))
        segment("Login", in: sheet).click()
        let name = sheet.textFields.firstMatch
        XCTAssertTrue(name.waitForExistence(timeout: 3))
        name.click()
        name.typeText("A very long credential name that keeps going past the width of the row")
        let password = sheet.secureTextFields.firstMatch
        password.click()
        password.typeText("a-very-long-password-value-that-keeps-going-past-the-width-of-the-row-0123456789")
        shot("credentials: new, long values")
        XCTAssertLessThanOrEqual(name.frame.maxX, sheet.frame.maxX - 16, "the name stays inside its row")
        XCTAssertLessThanOrEqual(password.frame.maxX, sheet.frame.maxX - 16, "the password stays inside its row")
    }

    func testDeleteConfirmationCancelThenDelete() {
        launch()
        select("Netflix")
        XCTAssertTrue(detailShows("Netflix"))
        app.typeKey(.delete, modifierFlags: .command)
        let delete = app.buttons["Delete"].firstMatch
        XCTAssertTrue(delete.waitForExistence(timeout: 3), "⌘⌫ asks first")
        XCTAssertTrue(text(in: mainWindow, "Delete “Netflix”?").exists, "the dialog names the credential")
        XCTAssertTrue(text(in: mainWindow, "BEGINSWITH", "Apassy removes the credential").exists, "the dialog says what happens")
        shot("credentials: delete dialog")
        app.buttons["Cancel"].firstMatch.click()
        XCTAssertTrue(delete.waitForNonExistence(timeout: 3))
        XCTAssertTrue(credential("Netflix").exists, "Cancel keeps the credential")

        app.typeKey(.delete, modifierFlags: .command)
        XCTAssertTrue(delete.waitForExistence(timeout: 3))
        delete.click()
        passOwnerCheck(in: mainWindow)
        // The result line shows in the window in front, which was under the check's sheet.
        XCTAssertTrue(toastShows(in: mainWindow), "the toast shows")
        shot("credentials: deleted, toast")
        XCTAssertTrue(credential("Netflix").waitForNonExistence(timeout: 3), "Delete removes it")
    }
}
