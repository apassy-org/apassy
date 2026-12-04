import XCTest

/// The queries of the window's parts, in one place.
extension UITestCase {
    /// A text of `host` whose label or value `op` (`==`, `BEGINSWITH`, `ENDSWITH`,
    /// `CONTAINS`) `text`. SwiftUI gives a `Text` its words as the value and a section
    /// header or a sidebar row as the label; a subscript matches only some of them.
    func text(in host: XCUIElement, _ op: String, _ text: String) -> XCUIElement {
        host.staticTexts.matching(NSPredicate(format: "label \(op) %@ OR value \(op) %@", text, text)).firstMatch
    }

    func text(in host: XCUIElement, _ text: String) -> XCUIElement {
        self.text(in: host, "==", text)
    }

    /// A row of the sidebar (a place or a folder): its title is the label, its count the
    /// value. Not `firstMatch`: it misses the title of a folder with subfolders (Work),
    /// which `element(boundBy:)` finds.
    func sidebar(_ title: String) -> XCUIElement {
        mainWindow.outlines.firstMatch.staticTexts.matching(NSPredicate(format: "label == %@", title)).element(boundBy: 0)
    }

    /// Show a place or a folder: click its sidebar row once the sidebar has it (the folders
    /// come with the first listing, a moment after the window).
    func open(_ title: String, file: StaticString = #filePath, line: UInt = #line) {
        let row = sidebar(title)
        XCTAssertTrue(row.waitForExistence(timeout: 5), "the sidebar has \(title)", file: file, line: line)
        row.click()
    }

    /// The result line (`statusToast`) shows in `host`. It stays three seconds: poll it
    /// often rather than at the one-second steps of `waitForExistence`.
    func toastShows(in host: XCUIElement, timeout: TimeInterval = 3) -> Bool {
        let toast = host.descendants(matching: .any)["statusToast"]
        let end = Date.now.addingTimeInterval(timeout)
        while !toast.exists {
            if Date.now > end { return false }
            RunLoop.current.run(until: .now.addingTimeInterval(0.1))
        }
        return true
    }

    /// The detail's note (`words` of it) shows, and the toast does not repeat it.
    func noteShowsOnce(_ words: String, file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertTrue(text(in: mainWindow, "CONTAINS", words).waitForExistence(timeout: 5), "the detail's note shows",
                      file: file, line: line)
        XCTAssertFalse(toastShows(in: mainWindow, timeout: 2), "no toast repeats the note", file: file, line: line)
        let shown = mainWindow.staticTexts.matching(NSPredicate(format: "label CONTAINS %@ OR value CONTAINS %@", words, words))
        XCTAssertEqual(shown.count, 1, "the note shows once", file: file, line: line)
    }

    /// A segment of a segmented picker in `host`.
    func segment(_ title: String, in host: XCUIElement) -> XCUIElement {
        host.radioButtons.matching(NSPredicate(format: "label == %@ OR title == %@", title, title)).firstMatch
    }

    /// An item of the context menu open in `host` (the menu bar has items of the same
    /// names, so `app.menuItems` matches twice).
    func contextItem(_ title: String, in host: XCUIElement? = nil) -> XCUIElement {
        (host ?? mainWindow).menuItems[title].firstMatch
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
            && text(in: mainWindow.splitGroups.firstMatch, name).waitForExistence(timeout: 3)
    }
}
