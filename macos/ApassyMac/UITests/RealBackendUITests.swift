import XCTest

/// The window on the dev Rust backend (a Debug build of `scripts/build-mac-native.sh`
/// with `APASSY_CORE_PROFILE=dev`), on a synthetic vault in a fresh temporary home and
/// data folder: never the owner's data. The app seeds the vault itself (`-ApassySelfTest`,
/// which exits), then the test unlocks it, reveals a secret through the owner check, and
/// locks it.
///
/// The test runner is sandboxed: it reads /tmp but cannot write there. The app makes the
/// folders (0700) of a fresh short name in /tmp (the owner socket's path has a length
/// limit), and the folder stays after the test: `rm -rf /tmp/apui.*`.
final class RealBackendUITests: UITestCase {
    /// `SelfTest.passphrase`: synthetic, not a secret.
    private let passphrase = "self-test-passphrase-not-secret-1"

    /// `/tmp/apui.<random>` with `home` and `data` inside, for the app to make.
    private func isolatedEnvironment() -> (root: String, environment: [String: String]) {
        var root: String
        repeat {
            root = "/tmp/apui." + String(UUID().uuidString.prefix(8)).lowercased()
        } while FileManager.default.fileExists(atPath: root)
        return (root, ["HOME": root + "/home", "APASSY_DEBUG_DATA_DIR": root + "/data"])
    }

    func testUnlockRevealAndLockOnTheRustBackend() throws {
        // The app has the dev backend when the build used it (`APASSY_DEV_CORE`).
        let generated = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
            .appendingPathComponent("../build/Native.generated.xcconfig").standardized
        guard let config = try? String(contentsOf: generated, encoding: .utf8), config.contains("APASSY_DEV_CORE") else {
            throw XCTSkip("the app has no dev Rust backend (build it with APASSY_MAC_CONFIGURATION=Debug APASSY_CORE_PROFILE=dev scripts/build-mac-native.sh)")
        }
        let (root, environment) = isolatedEnvironment()
        let report = root + "/self-test.json"

        // Seed: the self-test makes the folders, creates and fills the vault, writes its
        // report, and exits. It opens no window.
        let seed = XCUIApplication()
        seed.launchArguments = ["-ApplePersistenceIgnoreState", "YES", "-ApassySelfTest", report]
        seed.launchEnvironment = environment
        seed.launch()
        guard seed.wait(for: .notRunning, timeout: 180) else {
            seed.terminate()
            return XCTFail("the self-test did not finish")
        }
        let result = try JSONSerialization.jsonObject(with: Data(contentsOf: URL(fileURLWithPath: report))) as? [String: Any]
        XCTAssertEqual(result?["passed"] as? Bool, true, "the self-test passes (\(report))")

        app = XCUIApplication()
        app.launchArguments = ["-ApplePersistenceIgnoreState", "YES"]
        app.launchEnvironment = environment
        app.launch()
        XCTAssertTrue(mainWindow.waitForExistence(timeout: 15))
        XCTAssertFalse(text(in: mainWindow, "Apassy Is Open").waitForExistence(timeout: 2),
                       "the shipped Apassy is running: quit it to test the preview")
        XCTAssertTrue(text(in: mainWindow, "Apassy Is Locked").waitForExistence(timeout: 15), "the seeded vault is locked")
        XCTAssertFalse(text(in: mainWindow, "Demo: the passphrase is “demo-passphrase”.").exists, "this is not the demo")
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
        XCTAssertFalse(toastShows(in: mainWindow, timeout: 2), "the open vault says it: no toast repeats it")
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
        XCTAssertTrue(text(in: mainWindow, "not-a-real-password-1").waitForExistence(timeout: 5), "the revealed value shows")
        noteShowsOnce("visible in this window for 30 seconds")
        shot("real backend: revealed")

        app.typeKey("l", modifierFlags: [.command, .control])
        XCTAssertTrue(text(in: mainWindow, "Apassy Is Locked").waitForExistence(timeout: 10), "⌃⌘L locks")
    }
}
