import XCTest

/// Settings (⌘,) on screen: its sections, a sheet's focus and keys, and adding a device.
final class SettingsUITests: UITestCase {
    private func openSettings(file: StaticString = #filePath, line: UInt = #line) {
        app.typeKey(",", modifierFlags: .command)
        XCTAssertTrue(settingsWindow.waitForExistence(timeout: 5), "⌘, opens Settings", file: file, line: line)
    }

    private func section(_ title: String) {
        text(in: settingsWindow.outlines.firstMatch, title).click()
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
            until("\(title) opens") { settingsWindow.title == title }
            if !button.isEmpty {
                XCTAssertTrue(settingsWindow.buttons[button].firstMatch.waitForExistence(timeout: 3), "\(title) shows \(button)")
            }
            XCTAssertFalse(text(in: settingsWindow, "Apassy Is Locked").exists)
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
        // A Form's field has its label beside it, not as its own: the fields in order.
        let fields = sheet.secureTextFields
        XCTAssertEqual(fields.count, 3, "current, new, and repeat")
        until("the first field has the focus") { hasFocus(fields.element(boundBy: 0)) }
        shot("settings: change passphrase")
        app.typeKey(.tab, modifierFlags: [])
        XCTAssertTrue(hasFocus(fields.element(boundBy: 1)), "Tab moves to the next field")
        app.typeKey(.tab, modifierFlags: [])
        XCTAssertTrue(hasFocus(fields.element(boundBy: 2)), "and the next")
        app.typeKey(.escape, modifierFlags: [])
        XCTAssertTrue(sheet.waitForNonExistence(timeout: 3), "Escape closes the sheet")
    }

    func testAddADeviceInTheDemo() {
        launch()
        openSettings()
        section("Devices")
        settingsWindow.buttons["Add a Device…"].click()
        let sheet = settingsWindow.sheets.firstMatch
        XCTAssertTrue(text(in: sheet, "Add a Device").waitForExistence(timeout: 3))
        shot("settings: add a device")
        // The kind is a radio group (iPhone first, chosen), then Continue; Return is Continue.
        let iPhone = sheet.radioButtons.matching(NSPredicate(format: "label CONTAINS 'iPhone'")).firstMatch
        XCTAssertTrue(iPhone.exists, "the kinds are radio buttons")
        iPhone.click()
        app.typeKey(.return, modifierFlags: [])
        let confirm = sheet.buttons["Confirm"]
        XCTAssertTrue(confirm.waitForExistence(timeout: 15), "the synthetic device answers")
        shot("settings: safety words")
        confirm.click()
        passOwnerCheck(in: settingsWindow)
        XCTAssertTrue(text(in: settingsWindow.sheets.firstMatch, "ENDSWITH", "Is Added").waitForExistence(timeout: 5),
                      "the device is added")
        shot("settings: device added")
        settingsWindow.sheets.buttons["Done"].click()
        XCTAssertTrue(settingsWindow.sheets.firstMatch.waitForNonExistence(timeout: 3))
    }

    /// "Remove <Device>?" closes with Escape, and Return never removes: Cancel is the
    /// cancel button and nothing is the default.
    func testRemoveDeviceEscapeCancelsAndReturnKeeps() {
        launch()
        openSettings()
        section("Devices")
        let removes = settingsWindow.buttons.matching(NSPredicate(format: "label == %@", "Remove…"))
        let remove = settingsWindow.buttons["Remove…"].firstMatch
        XCTAssertTrue(remove.waitForExistence(timeout: 3))
        let devices = removes.count
        remove.click()
        let sheet = settingsWindow.sheets.firstMatch
        XCTAssertTrue(sheet.buttons["Remove Device"].waitForExistence(timeout: 3))
        shot("settings: remove device")
        app.typeKey(.return, modifierFlags: [])
        RunLoop.current.run(until: .now.addingTimeInterval(1))
        XCTAssertTrue(sheet.buttons["Remove Device"].exists, "Return does not remove")
        app.typeKey(.escape, modifierFlags: [])
        XCTAssertTrue(sheet.waitForNonExistence(timeout: 3), "Escape closes the sheet")
        XCTAssertEqual(removes.count, devices, "every device stays")
    }

    /// A sheet whose only way out is Done (or Close) closes with Escape too, and Escape
    /// never takes a step of it: Macs That Sync, a device added, a Connect plan active.
    func testDoneOnlySheetsCloseWithEscape() {
        let cases: [(arguments: [String], section: String, title: String)] = [
            (["-ApassyDemoDevices", "relay-devices"], "Devices", "Macs That Sync “Personal (demo)”"),
            (["-ApassyDemoDevices", "added"], "Devices", "Demo iPhone 2 Is Added"),
            (["-ApassyDemoConnectSheet", "active"], "Connect", "Connect Family Is Active"),
        ]
        for (arguments, title, heading) in cases {
            launch(arguments)
            openSettings()
            section(title)
            let sheet = settingsWindow.sheets.firstMatch
            XCTAssertTrue(text(in: sheet, heading).waitForExistence(timeout: 5), "\(heading) shows")
            XCTAssertTrue(sheet.buttons["Done"].exists)
            shot("settings: \(heading)")
            app.typeKey(.escape, modifierFlags: [])
            XCTAssertTrue(sheet.waitForNonExistence(timeout: 3), "Escape closes \(heading)")
            app.terminate()
        }
    }
}
