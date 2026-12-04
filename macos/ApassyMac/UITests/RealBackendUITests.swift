import XCTest

/// The window on the dev Rust backend (a Debug build of `scripts/build-mac-native.sh`
/// with `APASSY_CORE_PROFILE=dev`), on a synthetic vault in a fresh temporary home and
/// data folder: never the owner's data. The app seeds the vault itself (`-ApassySelfTest`,
/// which exits), then the test unlocks it, reveals a secret through the owner check, and
/// locks it.
final class RealBackendUITests: UITestCase {
    /// `SelfTest.passphrase`: synthetic, not a secret.
    private let passphrase = "self-test-passphrase-not-secret-1"
    private var root: URL?

    override func tearDown() async throws {
        try await super.tearDown()
        if let root { try? FileManager.default.removeItem(at: root) }
    }

    /// A short 0700 folder in /tmp (the owner socket's path has a length limit) with
    /// `home` and `data` inside.
    private func isolatedEnvironment() throws -> [String: String] {
        var template = Array("/tmp/apui.XXXXXX".utf8CString)
        guard let made = mkdtemp(&template) else { throw XCTSkip("mkdtemp failed") }
        let root = URL(fileURLWithPath: String(cString: made))
        self.root = root
        for name in ["home", "data"] {
            try FileManager.default.createDirectory(at: root.appendingPathComponent(name), withIntermediateDirectories: false,
                                                    attributes: [.posixPermissions: 0o700])
        }
        return ["HOME": root.appendingPathComponent("home").path, "APASSY_DEBUG_DATA_DIR": root.appendingPathComponent("data").path]
    }

    func testUnlockRevealAndLockOnTheRustBackend() throws {
        let environment = try isolatedEnvironment()
        let report = root!.appendingPathComponent("self-test.json").path

        // Seed: the self-test creates and fills the vault, writes its report, and exits.
        // It runs as a plain process: it opens no window.
        let products = Bundle(for: Self.self).bundleURL.deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
        let seed = Process()
        seed.executableURL = products.appendingPathComponent("Apassy Preview.app/Contents/MacOS/Apassy Preview")
        seed.arguments = ["-ApassySelfTest", report]
        seed.environment = environment
        try seed.run()
        let end = Date.now.addingTimeInterval(120)
        while seed.isRunning, Date.now < end { RunLoop.current.run(until: .now.addingTimeInterval(0.2)) }
        if seed.isRunning {
            seed.terminate()
            return XCTFail("the self-test did not finish")
        }
        guard FileManager.default.fileExists(atPath: report) else {
            throw XCTSkip("the app has no dev Rust backend (build it with APASSY_MAC_CONFIGURATION=Debug APASSY_CORE_PROFILE=dev scripts/build-mac-native.sh)")
        }
        XCTAssertEqual(seed.terminationStatus, 0, "the self-test passes")

        app = XCUIApplication()
        app.launchArguments = ["-ApplePersistenceIgnoreState", "YES"]
        app.launchEnvironment = environment
        app.launch()
        XCTAssertTrue(mainWindow.waitForExistence(timeout: 15))
        XCTAssertFalse(mainWindow.staticTexts["Apassy Is Open"].waitForExistence(timeout: 2),
                       "the shipped Apassy is running: quit it to test the preview")
        XCTAssertTrue(mainWindow.staticTexts["Apassy Is Locked"].waitForExistence(timeout: 15), "the seeded vault is locked")
        XCTAssertFalse(mainWindow.staticTexts["Demo: the passphrase is “demo-passphrase”."].exists, "this is not the demo")
        let field = mainWindow.secureTextFields.firstMatch
        until("the passphrase field has the focus") { hasFocus(field) }
        shot("real backend: locked")

        app.typeText("not-the-passphrase\r")
        let ok = app.buttons["OK"].firstMatch
        XCTAssertTrue(ok.waitForExistence(timeout: 15), "a wrong passphrase shows an alert")
        shot("real backend: wrong passphrase")
        ok.click()
        until("the focus comes back") { hasFocus(field) }
        app.typeText(passphrase + "\r")
        XCTAssertTrue(credential("Self-test Login").waitForExistence(timeout: 20), "the vault opens with its credentials")
        shot("real backend: open")

        select("Self-test Login")
        let show = mainWindow.buttons["Show Values"].firstMatch
        XCTAssertTrue(show.waitForExistence(timeout: 5))
        show.click()
        let check = ownerCheckField(in: mainWindow)
        XCTAssertTrue(check.waitForExistence(timeout: 5), "the owner check opens on the main window")
        until("its field has the focus") { hasFocus(check) }
        app.typeText("wrong-passphrase\r")
        XCTAssertTrue(mainWindow.staticTexts["ownerCheck.message"].waitForExistence(timeout: 15), "a wrong passphrase says so")
        shot("real backend: owner check, wrong")
        app.typeText(passphrase + "\r")
        XCTAssertTrue(check.waitForNonExistence(timeout: 15))
        XCTAssertTrue(mainWindow.staticTexts["not-a-real-password-1"].waitForExistence(timeout: 5), "the revealed value shows")
        shot("real backend: revealed")

        app.typeKey("l", modifierFlags: [.command, .control])
        XCTAssertTrue(mainWindow.staticTexts["Apassy Is Locked"].waitForExistence(timeout: 10), "⌃⌘L locks")
    }
}
