import XCTest

/// The Share sheet of a credential that has no link yet: its empty state, Done as the
/// default button (Return), Escape, and the first link.
final class ShareUITests: UITestCase {
    func testShareBeforeAnyLink() {
        launch()
        select("GitHub")
        XCTAssertTrue(detailShows("GitHub"))
        choose("Item", "Share…")
        let sheet = mainWindow.sheets.firstMatch
        let empty = text(in: sheet, "No link yet.")
        XCTAssertTrue(text(in: sheet, "Share “GitHub”").waitForExistence(timeout: 3), "Item › Share… opens the sheet")
        XCTAssertTrue(empty.exists, "the sheet says there is no link")
        XCTAssertTrue(sheet.buttons["Create Link…"].isEnabled, "a link can be made")
        XCTAssertFalse(sheet.buttons["Copy Link"].exists)
        XCTAssertFalse(sheet.buttons["Revoke…"].exists)
        // The buttons follow the row, with no empty band between them.
        XCTAssertLessThan(sheet.buttons["Done"].frame.minY - empty.frame.maxY, 50, "the sheet fits its one row")
        shot("share: no link yet")

        // Done is the default button: Return closes the sheet and makes no link.
        app.typeKey(.return, modifierFlags: [])
        XCTAssertTrue(sheet.waitForNonExistence(timeout: 3), "Return closes the Share sheet")
        choose("Item", "Share…")
        XCTAssertTrue(empty.waitForExistence(timeout: 3), "still no link")
        app.typeKey(.escape, modifierFlags: [])
        XCTAssertTrue(sheet.waitForNonExistence(timeout: 3), "Escape closes the Share sheet")

        // The choices of a new link: Escape is their Cancel, the sheet stays.
        choose("Item", "Share…")
        let open = sheet.buttons["Create Link…"]
        XCTAssertTrue(open.waitForExistence(timeout: 3))
        open.click()
        let create = sheet.buttons["Create Link"]
        XCTAssertTrue(create.waitForExistence(timeout: 3), "Create Link… shows the choices")
        shot("share: new link")
        app.typeKey(.escape, modifierFlags: [])
        XCTAssertTrue(create.waitForNonExistence(timeout: 3), "Escape cancels the choices")
        XCTAssertTrue(sheet.exists, "and keeps the sheet")
        XCTAssertTrue(empty.waitForExistence(timeout: 3))

        // The first link: Return is Create Link, then the owner check.
        open.click()
        XCTAssertTrue(create.waitForExistence(timeout: 3))
        app.typeKey(.return, modifierFlags: [])
        passOwnerCheck(in: sheet)
        XCTAssertTrue(sheet.buttons["Copy Link"].waitForExistence(timeout: 3), "the link is made")
        XCTAssertTrue(text(in: sheet, "Link Ready").exists)
        XCTAssertTrue(text(in: sheet, "Anyone with the link").exists, "the sheet lists the new link")
        XCTAssertFalse(empty.exists)
        shot("share: first link")
        app.typeKey(.return, modifierFlags: [])
        XCTAssertTrue(sheet.waitForNonExistence(timeout: 3), "Return (Done) closes the sheet")

        choose("Item", "Share…")
        XCTAssertTrue(text(in: sheet, "Anyone with the link").waitForExistence(timeout: 3), "the link stays")
        XCTAssertTrue(sheet.buttons["Copy"].exists, "with its own Copy")
        XCTAssertFalse(empty.exists)
        app.typeKey(.escape, modifierFlags: [])
        XCTAssertTrue(sheet.waitForNonExistence(timeout: 3))
    }
}
