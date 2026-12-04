import XCTest

/// Settings (⌘,) on screen: its sections, a sheet's focus and keys, and adding a device.
final class SettingsUITests: UITestCase {
    private func openSettings(file: StaticString = #filePath, line: UInt = #line) {
        app.typeKey(",", modifierFlags: .command)
        XCTAssertTrue(settingsWindow.waitForExistence(timeout: 5), "⌘, opens Settings", file: file, line: line)
    }

    private func section(_ title: String) {
        settingsWindow.outlines.firstMatch.staticTexts[title].click()
    }

    func testEachSectionOpens() {
        launch()
        openSettings()
        let checks: [(String, String)] = [
            ("Vault", "Back Up Now…"), ("Security", "Change Passphrase…"), ("Devices", "Add a Device…"),
            ("Connect", ""), ("Bouncer", ""), ("Tools", ""), ("Updates", ""),
        ]
        for (title, button) in checks {
            section(title)
            XCTAssertTrue(settingsWindow.staticTexts[title].firstMatch.waitForExistence(timeout: 3) || settingsWindow.title == title,
                          "\(title) opens")
            if !button.isEmpty {
                XCTAssertTrue(settingsWindow.buttons[button].firstMatch.waitForExistence(timeout: 3), "\(title) shows \(button)")
            }
            XCTAssertFalse(settingsWindow.staticTexts["Apassy Is Locked"].exists)
            shot("settings: \(title)")
        }
    }

    func testChangePassphraseSheetFocusTabEscape() {
        launch()
        openSettings()
        section("Security")
        settingsWindow.buttons["Change Passphrase…"].click()
        let sheet = settingsWindow.sheets.firstMatch
        XCTAssertTrue(sheet.waitForExistence(timeout: 3))
        let current = sheet.secureTextFields["Current passphrase"]
        until("the first field has the focus") { hasFocus(current) }
        shot("settings: change passphrase")
        app.typeKey(.tab, modifierFlags: [])
        XCTAssertTrue(hasFocus(sheet.secureTextFields["New passphrase"]), "Tab moves to the next field")
        app.typeKey(.tab, modifierFlags: [])
        XCTAssertTrue(hasFocus(sheet.secureTextFields["Repeat"]), "and the next")
        app.typeKey(.escape, modifierFlags: [])
        XCTAssertTrue(sheet.waitForNonExistence(timeout: 3), "Escape closes the sheet")
    }

    func testAddADeviceInTheDemo() {
        launch()
        openSettings()
        section("Devices")
        settingsWindow.buttons["Add a Device…"].click()
        let sheet = settingsWindow.sheets.firstMatch
        XCTAssertTrue(sheet.staticTexts["Add a Device"].waitForExistence(timeout: 3))
        shot("settings: add a device")
        sheet.buttons.matching(NSPredicate(format: "label CONTAINS 'iPhone'")).firstMatch.click()
        let confirm = sheet.buttons["Confirm…"]
        XCTAssertTrue(confirm.waitForExistence(timeout: 15), "the synthetic device answers")
        shot("settings: safety words")
        confirm.click()
        passOwnerCheck(in: settingsWindow)
        XCTAssertTrue(settingsWindow.sheets.staticTexts.matching(NSPredicate(format: "label ENDSWITH 'Is Added'")).firstMatch
            .waitForExistence(timeout: 5), "the device is added")
        shot("settings: device added")
        settingsWindow.sheets.buttons["Done"].click()
        XCTAssertTrue(settingsWindow.sheets.firstMatch.waitForNonExistence(timeout: 3))
    }
}
