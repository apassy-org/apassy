import XCTest

/// The queries of the window's parts, in one place.
extension UITestCase {
    /// A row of the sidebar (a place or a folder).
    func sidebar(_ title: String) -> XCUIElement {
        mainWindow.outlines.firstMatch.staticTexts[title].firstMatch
    }

    /// The row of a credential in the list (`credential.<name>`).
    func credential(_ name: String) -> XCUIElement {
        mainWindow.descendants(matching: .any)["credential.\(name)"].firstMatch
    }

    /// The owner check sheet's passphrase field within `host`.
    func ownerCheckField(in host: XCUIElement) -> XCUIElement {
        host.secureTextFields["ownerCheck.passphrase"].firstMatch
    }

    func ownerCheckTitle(in host: XCUIElement) -> XCUIElement {
        host.staticTexts["Confirm That It’s You"].firstMatch
    }

    /// Type the passphrase into the owner check of `host` (its field has the focus).
    func passOwnerCheck(in host: XCUIElement, passphrase: String = "demo-passphrase",
                        file: StaticString = #filePath, line: UInt = #line) {
        let field = ownerCheckField(in: host)
        XCTAssertTrue(field.waitForExistence(timeout: 5), "the owner check opens", file: file, line: line)
        XCTAssertTrue(hasFocus(field), "the passphrase field of the owner check has the focus", file: file, line: line)
        app.typeText(passphrase + "\r")
        XCTAssertTrue(field.waitForNonExistence(timeout: 5), "the owner check closes", file: file, line: line)
    }

    /// Select a credential with a click (the list shows it in the detail).
    func select(_ name: String, file: StaticString = #filePath, line: UInt = #line) {
        let row = credential(name)
        XCTAssertTrue(row.waitForExistence(timeout: 5), "\(name) is in the list", file: file, line: line)
        row.click()
    }

    /// The detail column shows this credential (its Edit button and title).
    func detailShows(_ name: String) -> Bool {
        mainWindow.buttons["Edit"].waitForExistence(timeout: 3)
            && mainWindow.staticTexts.matching(NSPredicate(format: "label == %@", name)).count > 0
    }
}
