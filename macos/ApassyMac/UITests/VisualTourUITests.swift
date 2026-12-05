import XCTest

/// A look at every screen, sheet, and state as it draws on screen (materials, focus, menus,
/// the bars that show only while a field has the focus), which the off-screen snapshot
/// (`-ApassySnapshot`) does not draw. It checks nothing: each state is a screenshot in the
/// result bundle for a person to judge. Run it on its own:
/// `-only-testing:ApassyMacUITests/VisualTourUITests`.
final class VisualTourUITests: UITestCase {
    private let appearances = ["dark", "light"]

    private func settle(_ seconds: TimeInterval = 1.5) {
        RunLoop.current.run(until: .now.addingTimeInterval(seconds))
    }

    /// Launch with `arguments` in each appearance, then `steps` (each names its shot). A state
    /// that does not open is skipped, not the rest of the tour.
    private func tour(_ name: String, _ arguments: [String] = [], locked: Bool = false,
                      settings: Bool = false, steps: ((String) -> Void)? = nil) {
        for appearance in appearances {
            guard open(arguments + ["-ApassyAppearance", appearance], locked: locked) else {
                XCTFail("\(name) [\(appearance)] opened no window")
                continue
            }
            if settings {
                app.typeKey(",", modifierFlags: .command)
                _ = settingsWindow.waitForExistence(timeout: 5)
            }
            settle(2.5)
            windowShot("\(name) [\(appearance)]")
            steps?(appearance)
            app.terminate()
            settle(1)
        }
    }

    /// The demo with its window; a launch right after a quit sometimes shows none: try again.
    private func open(_ arguments: [String], locked: Bool) -> Bool {
        for _ in 0..<3 {
            app = XCUIApplication()
            app.launchArguments = paired(["-ApplePersistenceIgnoreState", "YES", "-ApassyDemo"]
                + (locked ? [] : ["-ApassyDemoUnlocked"]) + arguments)
            app.launch()
            if mainWindow.waitForExistence(timeout: 8) { return true }
            app.terminate()
            settle(2)
        }
        return false
    }

    /// Each flag with a value: AppKit pairs `-key value`, and a word left alone ("dark" after
    /// a bare flag) is a file to open, so the app launched without its window.
    private func paired(_ arguments: [String]) -> [String] {
        var result: [String] = []
        for (index, argument) in arguments.enumerated() {
            result.append(argument)
            let next = index + 1 < arguments.count ? arguments[index + 1] : "-"
            if argument.hasPrefix("-"), next.hasPrefix("-") { result.append("YES") }
        }
        return result
    }

    /// The front window of the app only, never the whole screen (other apps stay out).
    private func windowShot(_ name: String) {
        let front = app.windows.firstMatch
        guard front.exists else { return }
        let attachment = XCTAttachment(screenshot: front.screenshot())
        attachment.name = name
        attachment.lifetime = .keepAlways
        add(attachment)
    }

    override func setUp() async throws {
        continueAfterFailure = true
    }

    override func tearDown() async throws {
        if let app, app.state != .notRunning { app.terminate() }
    }

    func testVault() {
        let states: [(String, [String])] = [
            ("main", []), ("long names", ["-ApassyDemoLong"]), ("empty vault", ["-ApassyDemoEmpty"]),
            ("folder, no selection", ["-ApassyDemoFolder", "work"]), ("three selected", ["-ApassyDemoSelectMany"]),
            ("archived", ["-ApassyDemoFilter", "archived"]), ("history", ["-ApassyDemoHistory"]),
            ("revealed", ["-ApassyDemoRevealed"]), ("reveal check", ["-ApassyDemoReveal"]),
            ("hosts and risk open", ["-ApassyDemoHostsOpen"]),
        ]
        for (name, arguments) in states { tour("vault: \(name)", arguments) }
    }

    func testVaultSheets() {
        let states: [(String, [String])] = [
            ("edit", ["-ApassyDemoEdit"]), ("edit, long", ["-ApassyDemoLong", "-ApassyDemoEdit"]),
            ("new, paste", ["-ApassyDemoNew", "paste"]), ("new, login", ["-ApassyDemoNew", "login"]),
            ("new, other", ["-ApassyDemoNew", "other"]), ("new, pasted .env", ["-ApassyDemoNew", "paste", "-ApassyDemoPaste", "env"]),
            ("share", ["-ApassyDemoShare"]), ("share, links", ["-ApassyDemoShare", "-ApassyDemoShareState", "links"]),
            ("share, form", ["-ApassyDemoShare", "-ApassyDemoShareState", "form"]),
            ("duplicates", ["-ApassyDemoDuplicates"]),
            ("import, file", ["-ApassyDemoImport", "file"]), ("import, preview", ["-ApassyDemoImport", "preview"]),
            ("import, report", ["-ApassyDemoImport", "report"]),
            ("folder, new", ["-ApassyDemoFolderSheet", "new"]), ("folder, rename", ["-ApassyDemoFolderSheet", "rename"]),
            ("folder, move", ["-ApassyDemoFolderSheet", "move"]), ("folder, delete", ["-ApassyDemoFolderSheet", "delete"]),
            ("hosts, declaration", ["-ApassyDemoHosts", "declaration"]), ("hosts, variable", ["-ApassyDemoHosts", "variable"]),
            ("hosts, connector", ["-ApassyDemoHosts", "connector"]),
        ]
        for (name, arguments) in states { tour("vault sheet: \(name)", arguments) }
    }

    func testStartScreens() {
        let states: [(String, [String])] = [
            ("locked", []), ("locked, Touch ID", ["-ApassyDemoTouchID"]),
            ("first", ["-ApassyDemoStart", "first"]), ("welcome", ["-ApassyDemoStart", "welcome"]),
            ("create", ["-ApassyDemoStart", "create"]), ("missing", ["-ApassyDemoStart", "missing"]),
            ("restore", ["-ApassyDemoStart", "restore"]),
            ("connect", ["-ApassyDemoStart", "first", "-ApassyDemoConnectStart", "join"]),
        ]
        for (name, arguments) in states { tour("start: \(name)", arguments, locked: true) }
    }

    /// The states that show only on input: the search field's focus, menus, hover.
    func testInteractions() {
        tour("vault: search focused, all") { appearance in
            self.app.typeKey("f", modifierFlags: .command)
            self.settle()
            self.windowShot("vault: search focused, all [\(appearance)]")
            self.app.typeText("zzz")
            self.settle()
            self.windowShot("vault: search, no results [\(appearance)]")
            self.app.typeKey(.escape, modifierFlags: [])
            self.app.typeKey(.escape, modifierFlags: [])
            self.settle()
            self.windowShot("vault: search closed [\(appearance)]")
        }
        tour("vault: folder", ["-ApassyDemoFolder", "work"]) { appearance in
            self.app.typeKey("f", modifierFlags: .command)
            self.settle()
            self.windowShot("vault: search focused, folder [\(appearance)]")
            self.app.typeKey(.escape, modifierFlags: [])
        }
        tour("vault: menus") { appearance in
            for label in ["View Options", "More"] {
                let menu = self.mainWindow.menuButtons[label].firstMatch
                guard menu.waitForExistence(timeout: 3) else { continue }
                menu.click()
                self.settle(0.8)
                self.windowShot("vault: \(label) menu [\(appearance)]")
                self.app.typeKey(.escape, modifierFlags: [])
            }
            let row = self.credential("GitHub")
            if row.waitForExistence(timeout: 3) {
                row.rightClick()
                self.settle(0.8)
                self.windowShot("vault: row context menu [\(appearance)]")
                self.app.typeKey(.escape, modifierFlags: [])
            }
            let vault = self.mainWindow.descendants(matching: .any)
                .matching(NSPredicate(format: "label BEGINSWITH 'Personal'")).firstMatch
            if vault.exists {
                vault.click()
                self.settle(0.8)
                self.windowShot("vault: vault switcher menu [\(appearance)]")
                self.app.typeKey(.escape, modifierFlags: [])
            }
            self.mainWindow.buttons["New Folder"].firstMatch.hover()
            self.settle(1.5)
            self.windowShot("vault: toolbar hover [\(appearance)]")
        }
    }

    func testDecisionsAndAgents() {
        let states: [(String, [String])] = [
            ("decisions", ["-ApassyDemoPlace", "decisions"]),
            ("decisions, history", ["-ApassyDemoPlace", "decisions", "-ApassyDemoHistory"]),
            ("agents", ["-ApassyDemoPlace", "agents"]),
            ("agents, empty", ["-ApassyDemoPlace", "agents", "-ApassyDemoAgentsEmpty"]),
            ("agents, token", ["-ApassyDemoPlace", "agents", "-ApassyDemoAgentsShow", "token"]),
        ]
        for (name, arguments) in states { tour(name, arguments) }
        tour("decisions: question window", ["-ApassyDemoQuestion"]) { appearance in
            if self.questionWindow.waitForExistence(timeout: 5) {
                let attachment = XCTAttachment(screenshot: self.questionWindow.screenshot())
                attachment.name = "decisions: question window only [\(appearance)]"
                attachment.lifetime = .keepAlways
                self.add(attachment)
            }
        }
        tour("agents: connect sheet") { appearance in
            self.choose("File", "Connect an Agent…")
            self.settle()
            self.windowShot("agents: connect sheet [\(appearance)]")
        }
    }

    func testSettings() {
        for section in ["vault", "security", "devices", "connect", "bouncer", "tools", "updates"] {
            tour("settings: \(section)", ["-ApassySettingsSection", section], settings: true)
        }
        let sheets: [(String, [String])] = [
            ("change passphrase", ["-ApassySettingsSection", "security", "-ApassyDemoChangePassphrase"]),
            ("Touch ID setup", ["-ApassySettingsSection", "security", "-ApassyDemoTouchIDSetup"]),
            ("restore", ["-ApassySettingsSection", "vault", "-ApassyDemoVaultSheet", "restore"]),
            ("sync passphrase", ["-ApassySettingsSection", "vault", "-ApassyDemoVaultSheet", "passphrase"]),
            ("add a device", ["-ApassySettingsSection", "devices", "-ApassyDemoDevices", "choose"]),
            ("pair", ["-ApassySettingsSection", "devices", "-ApassyDemoDevices", "pair"]),
            ("safety words", ["-ApassySettingsSection", "devices", "-ApassyDemoDevices", "words"]),
            ("relay devices", ["-ApassySettingsSection", "devices", "-ApassyDemoDevices", "relay-devices"]),
            ("connect, create", ["-ApassySettingsSection", "connect", "-ApassyDemoConnectSheet", "create"]),
            ("connect, recovery", ["-ApassySettingsSection", "connect", "-ApassyDemoConnectSheet", "recovery"]),
            ("connect, picker", ["-ApassySettingsSection", "connect", "-ApassyDemoConnectSheet", "picker"]),
            ("connect, invite", ["-ApassySettingsSection", "connect", "-ApassyDemoConnectSheet", "invite"]),
            ("connect, seats", ["-ApassySettingsSection", "connect", "-ApassyDemoConnectSheet", "seats"]),
            ("bouncer, hosting", ["-ApassySettingsSection", "bouncer", "-ApassyDemoBouncerSheet", "open"]),
        ]
        for (name, arguments) in sheets { tour("settings sheet: \(name)", arguments, settings: true) }
    }
}
