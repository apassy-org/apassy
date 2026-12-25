import XCTest

/// The R9 library of the Vault tab, the lock, and Settings › Apassy Connect, in the Simulator with the
/// synthetic preview vault. No real vault, Mac, account, or relay.
@MainActor
final class LibraryUITests: XCTestCase {
    private func launch(_ arguments: [String] = ["-ApassyOpen", "vault"]) -> XCUIApplication {
        continueAfterFailure = false
        let app = XCUIApplication()
        app.launchArguments =
            ["-ApassyPreviewVault", "-ApassyPreviewUnlocked"] + XCUIApplication.libraryDefaults + arguments
        app.launch()
        return app
    }

    // MARK: Search above the list

    /// The field is hidden above the first row. A short pull at the top shows it, without the keyboard
    /// and without words about the gesture, and it searches the list in place.
    func testAPullAtTheTopShowsTheSearchFieldWithoutTheKeyboard() {
        let app = launch()
        XCTAssertTrue(app.row("OpenAI").waitForExistence(timeout: 15))
        XCTAssertFalse(app.showsSearchField, "The search field must stay hidden until a pull")

        app.pullDown(by: 110)
        let field = app.librarySearchField
        XCTAssertTrue(field.waitForExistence(timeout: 5))
        XCTAssertTrue(field.isHittable, "A short pull at the top must show the search field")
        XCTAssertEqual(field.elementType, .searchField, "VoiceOver must call it a search field")
        XCTAssertEqual(app.keyboards.count, 0, "The pull must not open the keyboard")
        assertNoGestureHint(app)
        let type = app.buttons["library.type"]
        XCTAssertTrue(type.exists)
        XCTAssertGreaterThanOrEqual(field.frame.minY, type.frame.maxY - 1, "The field is below the type row")
        XCTAssertLessThanOrEqual(field.frame.maxY, app.row("Acme, Folder").frame.minY + 1, "The field is above the list")
        keepScreenshot(app, "library-search-revealed")

        field.tap()
        field.typeText("stripe")
        XCTAssertTrue(app.row("OpenAI").waitForNonExistence(timeout: 5))
        XCTAssertTrue(app.row("Stripe live key").exists)
        XCTAssertFalse(app.navigationBars.buttons["BackButton"].exists, "Search is not another screen")
        assertNoGestureHint(app)
        keepScreenshot(app, "library-search-results")
        app.buttons["library.search.done"].tap()
        XCTAssertTrue(app.row("OpenAI").waitForExistence(timeout: 5), "Done ends the search")
        XCTAssertTrue(field.waitForNonExistence(timeout: 5))
    }

    /// The long pull refreshes; the type and the rows stay. Refresh is there without a gesture too.
    func testRefreshKeepsTheTypeFilter() {
        let app = launch()
        XCTAssertTrue(app.row("OpenAI").waitForExistence(timeout: 15))
        let type = app.buttons["library.type"]
        type.tap()
        let logins = app.buttons["Logins"]
        XCTAssertTrue(logins.waitForExistence(timeout: 5))
        logins.tap()
        XCTAssertTrue(app.row("OpenAI").waitForNonExistence(timeout: 5))
        XCTAssertFalse(app.row("Acme, Folder").exists, "A type lists no folder")
        XCTAssertTrue(app.row("Netflix").exists)
        assertType(type, "Logins")

        let pull = Date()
        app.pullDown(by: 420)
        // XCTest waits up to 60 seconds for the end of the animations after a gesture.
        XCTAssertLessThan(Date().timeIntervalSince(pull), 45, "The spinner must stop after the refresh")
        assertNoGestureHint(app)
        XCTAssertTrue(app.row("Netflix").waitForExistence(timeout: 10))
        assertType(type, "Logins")
        XCTAssertFalse(app.row("OpenAI").exists)
        let refresh = app.buttons["Refresh"]
        XCTAssertTrue(refresh.waitForExistence(timeout: 5))
        refresh.tap()
        XCTAssertTrue(app.row("Netflix").waitForExistence(timeout: 10))
        assertType(type, "Logins")
    }

    // MARK: Order and folders

    /// Recent is the order of a new install. Without folder rows, each item shows once with its place.
    func testTheListStartsWithRecentAndSortsByName() {
        let app = launch(["-ApassyOpen", "vault", "-library.hidesFolders", "YES"])
        let openAI = app.row("OpenAI")
        XCTAssertTrue(openAI.waitForExistence(timeout: 15))
        XCTAssertFalse(app.row("Acme, Folder").exists)
        let sort = app.buttons["library.sort"]
        XCTAssertEqual(sort.value as? String, "Recent")
        // Netflix changed 500 days ago, every other item 3 days ago.
        let netflix = app.row("Netflix")
        XCTAssertTrue(netflix.waitForExistence(timeout: 5))
        XCTAssertGreaterThan(netflix.frame.minY, openAI.frame.minY)
        XCTAssertGreaterThan(netflix.frame.minY, app.row("Wi-Fi at home").frame.minY)
        XCTAssertEqual(
            app.buttons.matching(NSPredicate(format: "label BEGINSWITH %@", "Stripe live key")).count, 1)
        XCTAssertTrue(app.button(containing: "Stripe live key", "Acme / Billing").exists)

        sort.tap()
        let byName = app.buttons["Name"]
        XCTAssertTrue(byName.waitForExistence(timeout: 5))
        byName.tap()
        XCTAssertTrue(byName.waitForNonExistence(timeout: 5))
        XCTAssertEqual(sort.value as? String, "Name")
        // The rows move with an animation.
        let deadline = Date().addingTimeInterval(5)
        while netflix.frame.minY >= openAI.frame.minY, Date() < deadline {
            _ = app.buttons["library.never"].waitForExistence(timeout: 0.3)
        }
        XCTAssertLessThan(netflix.frame.minY, openAI.frame.minY)
    }

    /// View options hides the folder rows, or makes a folder open in the list.
    func testViewOptionsHideAndExpandFolders() {
        let app = launch()
        let acme = app.row("Acme, Folder")
        XCTAssertTrue(acme.waitForExistence(timeout: 15))

        openOptions(app)
        tapSwitch(app.switches["Show folders"])
        app.buttons["Done"].tap()
        XCTAssertTrue(acme.waitForNonExistence(timeout: 5))
        XCTAssertTrue(app.button(containing: "Deploy key", "Acme").waitForExistence(timeout: 5))

        openOptions(app)
        tapSwitch(app.switches["Show folders"])
        let expand = app.anything(containing: "Expand in list")
        app.scroll(to: expand, swipes: 1)
        expand.tap()
        app.buttons["Done"].tap()
        XCTAssertTrue(acme.waitForExistence(timeout: 5))
        XCTAssertEqual(acme.value as? String, "Collapsed")
        XCTAssertFalse(app.row("Deploy key").exists, "A closed folder keeps its items")
        acme.tap()
        XCTAssertTrue(app.row("Deploy key").waitForExistence(timeout: 5))
        XCTAssertEqual(acme.value as? String, "Expanded")
        XCTAssertTrue(app.navigationBars["Personal"].exists, "The folder opens in the list, not as a screen")
    }

    // MARK: The lock

    /// "Lock now" of the vault selector takes the whole vault off the screen until the passphrase.
    func testLockNowInTheVaultSelectorHidesTheVault() {
        let app = launch()
        XCTAssertTrue(app.row("OpenAI").waitForExistence(timeout: 15))
        app.openVaultPicker()
        let lock = app.pickerButton("vault.lockAll")
        XCTAssertEqual(lock.label, "Lock now")
        lock.tap()
        assertLockedThenUnlock(app)
    }

    /// Security locks too: the Settings sheet closes with the vault.
    func testLockNowInSecurityClosesSettings() {
        let app = launch()
        XCTAssertTrue(app.buttons["Settings"].waitForExistence(timeout: 15))
        app.buttons["Settings"].tap()
        let security = app.button(containing: "Security", "auto-lock")
        XCTAssertTrue(security.waitForExistence(timeout: 5))
        security.tap()
        XCTAssertTrue(app.navigationBars["Security"].waitForExistence(timeout: 5))
        app.buttons["Lock now"].tap()
        XCTAssertTrue(app.navigationBars["Security"].waitForNonExistence(timeout: 5))
        assertLockedThenUnlock(app)
    }

    private func assertLockedThenUnlock(_ app: XCUIApplication) {
        let passphrase = app.secureTextFields["Passphrase"]
        XCTAssertTrue(passphrase.waitForExistence(timeout: 10))
        XCTAssertTrue(app.staticTexts["Personal"].exists)
        XCTAssertFalse(app.tabBars.firstMatch.exists)
        XCTAssertFalse(app.row("OpenAI").exists, "A locked vault shows no item")
        keepScreenshot(app, "library-locked")
        passphrase.tap()
        passphrase.typeText(PreviewVaultID.passphrase + "\n")
        XCTAssertTrue(app.navigationBars["Personal"].waitForExistence(timeout: 10))
        XCTAssertTrue(app.row("OpenAI").waitForExistence(timeout: 5))
    }

    // MARK: Two open vaults

    /// Personal is open, and Family is on this iPhone with items of its own under the same IDs.
    private static let twoVaults = [
        "-ApassyOpen", "vault", "-ApassyPreviewDecisions", "locked", "-library.hidesFolders", "YES",
    ]

    private func showAllVaults(_ app: XCUIApplication) {
        app.pickerButton("vault.select.all").tap()
        XCTAssertTrue(app.navigationBars["All unlocked"].waitForExistence(timeout: 5))
    }

    /// Search lists the item 100 of each vault with its vault, and each row opens its own item.
    func testSearchKeepsTheSameItemOfTwoVaultsApart() {
        let app = launch(Self.twoVaults)
        app.openFamilyVault()
        showAllVaults(app)
        app.tabBars.buttons["Search"].tap()
        let field = app.librarySearchField
        XCTAssertTrue(field.waitForExistence(timeout: 5))
        field.tap()
        field.typeText("github")
        XCTAssertTrue(app.buttons["library.type"].waitForExistence(timeout: 5), "The results")
        let family = app.row("GitHub, Family")
        let personal = app.row("GitHub, Personal")
        XCTAssertTrue(family.waitForExistence(timeout: 5))
        XCTAssertTrue(personal.exists)
        XCTAssertTrue(family.label.contains(PreviewVaultID.familyUsername))
        XCTAssertTrue(personal.label.contains(PreviewVaultID.personalUsername))
        keepScreenshot(app, "search-two-vaults")

        for (row, username, other) in [
            (family, PreviewVaultID.familyUsername, PreviewVaultID.personalUsername),
            (personal, PreviewVaultID.personalUsername, PreviewVaultID.familyUsername),
        ] {
            row.tap()
            XCTAssertTrue(app.navigationBars["Item details"].waitForExistence(timeout: 10))
            XCTAssertTrue(app.usernameField(username).waitForExistence(timeout: 10))
            XCTAssertFalse(app.usernameField(other).exists, "The ID must open the item of its own vault")
            app.goBack()
            XCTAssertTrue(row.waitForExistence(timeout: 5))
        }
    }

    /// A choice in the picker hides rows and locks nothing. Lock closes one vault, and only its
    /// passphrase opens it again.
    func testAFilterLocksNothingAndLockAsksForThePassphraseAgain() {
        let app = launch(Self.twoVaults)
        app.openFamilyVault()
        app.pickerButton("vault.select.\(PreviewVaultID.personal)").tap()
        XCTAssertTrue(app.navigationBars["Personal"].waitForExistence(timeout: 5))
        XCTAssertTrue(app.row("OpenAI").waitForExistence(timeout: 5))
        XCTAssertFalse(app.row("Family calendar").exists)

        // Family is hidden, not locked: it shows again without a passphrase.
        app.openVaultPicker()
        let family = app.pickerButton("vault.select.\(PreviewVaultID.family)")
        XCTAssertTrue(family.label.contains("Unlocked"))
        family.tap()
        XCTAssertTrue(app.row("Family calendar").waitForExistence(timeout: 5))
        XCTAssertFalse(app.secureTextFields["Passphrase"].exists)
        XCTAssertFalse(app.row("OpenAI").exists)

        app.openVaultPicker()
        app.pickerButton("vault.lock.\(PreviewVaultID.family)").tap()
        let unlock = app.buttons["vault.unlock.\(PreviewVaultID.family)"]
        XCTAssertTrue(unlock.waitForExistence(timeout: 10))
        app.buttons["Done"].tap()
        XCTAssertTrue(app.row("OpenAI").waitForExistence(timeout: 5), "Personal stays open")
        XCTAssertFalse(app.row("Family calendar").exists)
        XCTAssertTrue(app.tabBars.firstMatch.exists)

        app.openVaultPicker()
        app.pickerButton("vault.unlock.\(PreviewVaultID.family)").tap()
        XCTAssertTrue(app.secureTextFields["Passphrase"].waitForExistence(timeout: 5))
    }

    /// An archive of the item 100 of Family leaves the item 100 of Personal alone.
    func testArchivingChangesOnlyTheVaultOfTheItem() {
        let app = launch(Self.twoVaults)
        app.openFamilyVault()
        showAllVaults(app)
        let family = app.row("GitHub, Family")
        let personal = app.row("GitHub, Personal")
        XCTAssertTrue(family.waitForExistence(timeout: 5))
        XCTAssertTrue(personal.exists)
        family.tap()
        XCTAssertTrue(app.usernameField(PreviewVaultID.familyUsername).waitForExistence(timeout: 10))
        app.navigationBars.buttons["More"].tap()
        let archive = app.buttons["Archive"]
        XCTAssertTrue(archive.waitForExistence(timeout: 5))
        archive.tap()
        XCTAssertTrue(archive.waitForNonExistence(timeout: 5))
        app.goBack()
        XCTAssertTrue(app.navigationBars["All unlocked"].waitForExistence(timeout: 5))
        XCTAssertTrue(family.waitForNonExistence(timeout: 10))
        XCTAssertTrue(personal.exists)
        personal.tap()
        XCTAssertTrue(app.usernameField(PreviewVaultID.personalUsername).waitForExistence(timeout: 10))
    }

    /// "Lock all vaults" closes both, and the lock screen opens the home vault alone.
    func testLockAllClosesEveryVault() {
        let app = launch(Self.twoVaults)
        app.openFamilyVault()
        showAllVaults(app)
        XCTAssertTrue(app.row("Family calendar").waitForExistence(timeout: 5))
        app.openVaultPicker()
        let lock = app.pickerButton("vault.lockAll")
        XCTAssertEqual(lock.label, "Lock all vaults")
        lock.tap()
        assertLockedThenUnlock(app)
        XCTAssertFalse(app.row("Family calendar").exists)
        app.openVaultPicker()
        XCTAssertTrue(app.pickerButton("vault.unlock.\(PreviewVaultID.family)").exists)
        XCTAssertFalse(app.buttons["vault.select.all"].exists)
    }

    // MARK: Settings

    /// Apassy Connect is the first group of Settings. Without an account it offers only to join the one
    /// of the Mac, and goes on to Devices.
    func testSettingsOpensApassyConnect() {
        let app = launch()
        XCTAssertTrue(app.buttons["Settings"].waitForExistence(timeout: 15))
        app.buttons["Settings"].tap()
        XCTAssertTrue(app.navigationBars["Settings"].waitForExistence(timeout: 5))
        let connect = app.buttons["settings.connect"]
        XCTAssertTrue(connect.waitForExistence(timeout: 5))
        XCTAssertLessThan(connect.frame.minY, app.button(containing: "General", "AutoFill").frame.minY)
        connect.tap()
        XCTAssertTrue(app.navigationBars["Apassy Connect"].waitForExistence(timeout: 5))
        XCTAssertTrue(app.anything(containing: "Not connected").waitForExistence(timeout: 5))
        XCTAssertTrue(app.buttons["connect.join"].exists)
        keepScreenshot(app, "settings-connect")
        let devices = app.buttons["Sync and Approvals"]
        app.scroll(to: devices, swipes: 2)
        devices.tap()
        XCTAssertTrue(app.navigationBars["Devices"].waitForExistence(timeout: 5))
    }

    /// "Join with a Code from Your Mac" closes Settings and opens the one join flow of the app.
    func testConnectJoinOpensTheJoinFlow() {
        let app = launch(["-ApassyOpen", "settings:connect"])
        XCTAssertTrue(app.navigationBars["Apassy Connect"].waitForExistence(timeout: 15))
        let join = app.buttons["connect.join"]
        XCTAssertTrue(join.waitForExistence(timeout: 5))
        join.tap()
        XCTAssertTrue(app.buttons["join.scan"].waitForExistence(timeout: 10))
        XCTAssertFalse(app.navigationBars["Apassy Connect"].exists)
    }

    // MARK: Helpers

    /// The type of the list, without the number of its results.
    private func assertType(_ menu: XCUIElement, _ type: String, line: UInt = #line) {
        let value = menu.value as? String ?? ""
        XCTAssertTrue(value.hasPrefix("\(type), "), value, line: line)
    }

    private func openOptions(_ app: XCUIApplication) {
        let options = app.buttons["library.options"]
        XCTAssertTrue(options.waitForExistence(timeout: 5))
        options.tap()
        XCTAssertTrue(app.navigationBars["View options"].waitForExistence(timeout: 5))
    }

    /// A toggle row of a form can hold the control as a switch of its own; only that one takes the tap.
    private func tapSwitch(_ row: XCUIElement) {
        XCTAssertTrue(row.waitForExistence(timeout: 5))
        let control = row.switches.firstMatch
        if control.exists { control.tap() } else { row.tap() }
    }

    private func assertNoGestureHint(_ app: XCUIApplication) {
        let hint = NSPredicate(
            format: "label CONTAINS[c] %@ OR label CONTAINS[c] %@ OR label CONTAINS[c] %@",
            "release to", "pull to", "pull down")
        XCTAssertFalse(app.staticTexts.matching(hint).firstMatch.exists, "The gesture has no written hint")
    }
}
