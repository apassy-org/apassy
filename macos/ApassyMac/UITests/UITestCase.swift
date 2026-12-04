import XCTest

/// The running app on screen: XCUITest moves the mouse and types. Each test launches the
/// preview app on the demo backend (`-ApassyDemo…`), never on the owner's data.
@MainActor
class UITestCase: XCTestCase {
    var app: XCUIApplication!

    override func setUp() async throws {
        continueAfterFailure = false
    }

    override func tearDown() async throws {
        if let app, app.state != .notRunning {
            shot("end")
            app.terminate()
        }
    }

    /// Launch on the demo, unlocked unless `locked`. `-ApplePersistenceIgnoreState` keeps
    /// a window of an earlier run (Settings) from coming back.
    func launch(_ arguments: [String] = [], locked: Bool = false) {
        app = XCUIApplication()
        app.launchArguments = ["-ApplePersistenceIgnoreState", "YES", "-ApassyDemo"]
            + (locked ? [] : ["-ApassyDemoUnlocked"]) + arguments
        app.launch()
        XCTAssertTrue(mainWindow.waitForExistence(timeout: 15), "the main window opens")
    }

    // MARK: Windows

    var mainWindow: XCUIElement { window("main") }
    var settingsWindow: XCUIElement { window("Settings") }
    var questionWindow: XCUIElement { window("question") }

    /// A SwiftUI scene's window: its identifier starts with the scene's id.
    func window(_ id: String) -> XCUIElement {
        app.windows.matching(NSPredicate(format: "identifier CONTAINS[c] %@", id)).firstMatch
    }

    // MARK: Helpers

    /// The app's window in front (with its sheets and open menus), not the whole screen:
    /// the other apps on this Mac stay out of the result bundle.
    func frontWindowScreenshot() -> XCUIScreenshot {
        let front = app.windows.firstMatch
        return front.exists ? front.screenshot() : app.screenshot()
    }

    /// A screenshot of the app for the result bundle.
    func shot(_ name: String) {
        let attachment = XCTAttachment(screenshot: frontWindowScreenshot())
        attachment.name = name
        attachment.lifetime = .keepAlways
        add(attachment)
    }

    /// The accessibility tree, for a failure that a query did not explain.
    func dump(_ name: String = "tree") {
        let attachment = XCTAttachment(string: app.debugDescription)
        attachment.name = name
        attachment.lifetime = .keepAlways
        add(attachment)
    }

    func hasFocus(_ element: XCUIElement) -> Bool {
        (element.value(forKey: "hasKeyboardFocus") as? Bool) ?? false
    }

    /// The item `title` of the menu `bar`, with the menu open (Escape closes it).
    func menuItem(_ bar: String, _ title: String) -> XCUIElement {
        let menu = app.menuBars.menuBarItems[bar]
        menu.click()
        return menu.menuItems[title]
    }

    /// Choose `title` in the menu `bar`.
    func choose(_ bar: String, _ title: String, file: StaticString = #filePath, line: UInt = #line) {
        let item = menuItem(bar, title)
        XCTAssertTrue(item.waitForExistence(timeout: 3), "\(bar) › \(title) exists", file: file, line: line)
        XCTAssertTrue(item.isEnabled, "\(bar) › \(title) is enabled", file: file, line: line)
        item.click()
    }

    /// Whether `title` of the menu `bar` is enabled; the menu closes again.
    func menuEnabled(_ bar: String, _ title: String) -> Bool {
        let item = menuItem(bar, title)
        _ = item.waitForExistence(timeout: 3)
        let enabled = item.isEnabled
        app.typeKey(.escape, modifierFlags: [])
        return enabled
    }

    /// Wait until `condition` holds, polling the app.
    func until(_ what: String, timeout: TimeInterval = 5, file: StaticString = #filePath, line: UInt = #line,
               _ condition: () -> Bool) {
        let end = Date.now.addingTimeInterval(timeout)
        while !condition() {
            if Date.now > end {
                dump("tree at failure")
                XCTFail("Timed out waiting for \(what)", file: file, line: line)
                return
            }
            RunLoop.current.run(until: .now.addingTimeInterval(0.1))
        }
    }
}
