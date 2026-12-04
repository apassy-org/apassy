import XCTest

/// The unlock screen of the demo: the focus, a wrong and the right passphrase, Return.
final class UnlockUITests: UITestCase {
    func testWrongThenRightPassphraseWithReturn() {
        launch(locked: true)
        let field = mainWindow.secureTextFields.firstMatch
        XCTAssertTrue(field.waitForExistence(timeout: 5))
        XCTAssertTrue(mainWindow.staticTexts["Apassy Is Locked"].exists)
        until("the passphrase field has the focus on appear") { hasFocus(field) }
        shot("unlock: locked")

        // A wrong passphrase: the alert says so, and the screen stays.
        app.typeText("wrong-passphrase\r")
        let ok = app.buttons["OK"].firstMatch
        XCTAssertTrue(ok.waitForExistence(timeout: 5), "a wrong passphrase shows an alert")
        shot("unlock: wrong passphrase")
        ok.click()
        XCTAssertTrue(mainWindow.staticTexts["Apassy Is Locked"].exists)
        until("the focus comes back to the passphrase field") { hasFocus(field) }

        // The right one with Return: the list shows.
        app.typeText("demo-passphrase\r")
        XCTAssertTrue(credential("GitHub").waitForExistence(timeout: 5), "the vault opens")
        shot("unlock: open")
    }

    func testUnlockButtonIsDisabledWithoutPassphrase() {
        launch(locked: true)
        let unlock = mainWindow.buttons["Unlock"]
        XCTAssertTrue(unlock.waitForExistence(timeout: 5))
        XCTAssertFalse(unlock.isEnabled, "Unlock waits for a passphrase")
        app.typeText("demo-passphrase")
        XCTAssertTrue(unlock.isEnabled)
        unlock.click()
        XCTAssertTrue(credential("GitHub").waitForExistence(timeout: 5))
    }
}
