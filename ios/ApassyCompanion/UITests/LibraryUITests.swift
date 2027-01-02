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
        let security = app.buttons["settings.security"]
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

    /// An archive of the item 100 of Family leaves the item 100 of Personal alone, and the archive gives
    /// it back.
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
        XCTAssertTrue(app.buttons["item.restore"].waitForExistence(timeout: 10), "The page offers the way back")
        app.goBack()
        XCTAssertTrue(app.navigationBars["All unlocked"].waitForExistence(timeout: 5))
        XCTAssertTrue(family.waitForNonExistence(timeout: 10))
        XCTAssertTrue(personal.exists)
        personal.tap()
        XCTAssertTrue(app.usernameField(PreviewVaultID.personalUsername).waitForExistence(timeout: 10))
        app.goBack()

        let tools = app.buttons["vault.tools"]
        XCTAssertTrue(tools.waitForExistence(timeout: 5))
        tools.tap()
        XCTAssertTrue(app.navigationBars["Folders and tools"].waitForExistence(timeout: 5))
        app.row("Archive").tap()
        XCTAssertTrue(family.waitForExistence(timeout: 5))
        XCTAssertFalse(personal.exists)
        family.tap()
        let restore = app.buttons["item.restore"]
        XCTAssertTrue(restore.waitForExistence(timeout: 10))
        restore.tap()
        XCTAssertTrue(restore.waitForNonExistence(timeout: 10))
        app.goBack()
        XCTAssertTrue(family.waitForNonExistence(timeout: 5), "It left the archive")
        app.goBack()
        app.goBack()
        XCTAssertTrue(family.waitForExistence(timeout: 5))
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

    /// The pages of Settings in their order, each with its name on the row and on its bar.
    private static let pages = [
        ("security", "Security"), ("autofill", "AutoFill"), ("notifications", "Notifications"),
        ("sync", "Sync and backup"), ("devices", "Devices and requests"), ("export", "Export to another app"),
        ("manage", "Manage vault"), ("connect", "Apassy Connect"), ("help", "Help and about"),
    ]

    private func openSettings(_ arguments: [String] = []) -> XCUIApplication {
        let app = launch(["-ApassyOpen", "vault"] + arguments)
        XCTAssertTrue(app.buttons["Settings"].waitForExistence(timeout: 15))
        app.buttons["Settings"].tap()
        XCTAssertTrue(app.navigationBars["Settings"].waitForExistence(timeout: 5))
        return app
    }

    private func openPage(_ app: XCUIApplication, _ page: String, _ title: String, line: UInt = #line) {
        let row = app.buttons["settings.\(page)"]
        app.scroll(to: row, swipes: 2)
        row.tap()
        XCTAssertTrue(app.navigationBars[title].waitForExistence(timeout: 5), title, line: line)
    }

    /// Nine rows, each with the name of its page and its state, in the order of the plan.
    func testSettingsHasOneRowForEachPage() {
        let app = openSettings()
        XCTAssertFalse(app.buttons["settings.folders"].exists, "The Vault tab has the folders and the tools")
        var above = -CGFloat.infinity
        for (page, title) in Self.pages {
            let row = app.buttons["settings.\(page)"]
            XCTAssertTrue(row.exists, page)
            XCTAssertTrue(row.label.hasPrefix(title), row.label)
            XCTAssertGreaterThan(row.label.count, title.count, "The row says its state: \(row.label)")
            XCTAssertGreaterThan(row.frame.minY, above, "\(page) is out of order")
            above = row.frame.minY
        }
        keepScreenshot(app, "settings-root")
        for (page, title) in Self.pages {
            openPage(app, page, title)
            app.goBack()
            XCTAssertTrue(app.navigationBars["Settings"].waitForExistence(timeout: 5))
        }
    }

    /// The launch routes of earlier versions still open the page that has their rows now.
    func testOldSettingsRoutesOpenTheirPages() {
        for (route, title) in [("general", "Manage vault"), ("advanced", "Help and about"), ("agents", "Agent Access")] {
            let app = launch(["-ApassyOpen", "settings:\(route)"])
            XCTAssertTrue(app.navigationBars[title].waitForExistence(timeout: 15), route)
        }
    }

    /// The file picker of iOS opens over Settings, and its Cancel comes back to the same page.
    func testSelectTheICloudFileAgainComesBackToItsPage() {
        let app = openSettings()
        openPage(app, "sync", "Sync and backup")
        let select = app.buttons["sync.selectFile"]
        for _ in 0..<2 {
            app.scroll(to: select, swipes: 2)
            select.tap()
            cancelFilePicker(app, over: select)
            XCTAssertTrue(app.navigationBars["Sync and backup"].waitForExistence(timeout: 5))
            XCTAssertTrue(select.waitForExistence(timeout: 5))
        }
    }

    /// "Save to iCloud Drive" opens over Settings, then the folder picker. Each Cancel goes one step back.
    func testSaveToICloudDriveComesBackToItsPage() {
        let app = openSettings(["-ApassyPreviewScenes", "design"])
        openPage(app, "sync", "Sync and backup")
        let save = app.buttons["devices.saveToICloud"]
        app.scroll(to: save, swipes: 2)
        save.tap()
        let next = app.buttons["copy.save"]
        XCTAssertTrue(next.waitForExistence(timeout: 5))
        let passphrase = app.secureTextFields["Passphrase"]
        passphrase.tap()
        passphrase.typeText(PreviewVaultID.passphrase)
        app.scroll(to: next, swipes: 2)
        next.tap()
        cancelFilePicker(app, over: next)
        XCTAssertTrue(next.waitForExistence(timeout: 5), "The question stays after Cancel of the folder")
        app.buttons["Cancel"].firstMatch.tap()
        XCTAssertTrue(next.waitForNonExistence(timeout: 5))
        XCTAssertTrue(app.navigationBars["Sync and backup"].exists)
        XCTAssertTrue(save.isHittable)
    }

    /// Wait until the picker of iOS covers `control`, and until its Cancel shows `control` again.
    private func cancelFilePicker(_ app: XCUIApplication, over control: XCUIElement, line: UInt = #line) {
        let cancels = app.buttons.matching(identifier: "Cancel")
        var cancel: XCUIElement?
        for _ in 0..<20 where cancel == nil {
            if !app.canTap(control) { cancel = cancels.allElementsBoundByIndex.last { app.canTap($0) } }
            if cancel == nil { _ = app.otherElements["picker.never"].waitForExistence(timeout: 0.5) }
        }
        XCTAssertNotNil(cancel, "The picker of iOS opens with its Cancel", line: line)
        cancel?.tap()
        let back = XCTNSPredicateExpectation(predicate: NSPredicate(format: "isHittable == YES"), object: control)
        XCTAssertEqual(XCTWaiter().wait(for: [back], timeout: 8), .completed, "Cancel closes the picker", line: line)
    }

    /// The row and its question say the same, Cancel shows, and the only copy has a way to save it first.
    func testRemovalSaysTheSameBeforeAndInItsQuestion() {
        let app = openSettings(["-ApassyPreviewScenes", "design"])
        openPage(app, "manage", "Manage vault")
        let effect = app.staticTexts.matching(NSPredicate(format: "label CONTAINS %@", "Nobody can restore it.")).firstMatch
        XCTAssertTrue(effect.waitForExistence(timeout: 5))
        XCTAssertTrue(app.buttons["manage.saveFirst"].exists)
        let text = effect.label
        app.buttons["manage.remove"].tap()
        let question = app.alerts.firstMatch
        XCTAssertTrue(question.waitForExistence(timeout: 5))
        XCTAssertTrue(question.staticTexts[text].exists, text)
        XCTAssertTrue(question.buttons["Delete the only copy"].exists)
        XCTAssertTrue(question.buttons["Cancel"].isHittable)
        keepScreenshot(app, "settings-delete-only-copy")
        question.buttons["Save to iCloud Drive first"].tap()
        XCTAssertTrue(app.buttons["copy.save"].waitForExistence(timeout: 5))
        app.buttons["Cancel"].firstMatch.tap()
        XCTAssertTrue(app.navigationBars["Manage vault"].waitForExistence(timeout: 5))
        XCTAssertTrue(app.buttons["manage.remove"].exists, "Nothing was deleted")
    }

    /// Notifications that iOS blocks show no switch that looks on, here and on the row.
    func testBlockedNotificationsDoNotLookOn() {
        let app = openSettings([
            "-ApassyPreviewNotifications", "denied", "-ApassyQuestionNotifications", "YES",
        ])
        let fault = app.buttons["settings.fault"]
        XCTAssertTrue(fault.waitForExistence(timeout: 5))
        XCTAssertTrue(app.buttons["settings.notifications"].label.contains("Blocked by iOS"))
        fault.tap()
        XCTAssertTrue(app.navigationBars["Notifications"].waitForExistence(timeout: 5))
        XCTAssertTrue(app.buttons["notifications.turnOff"].waitForExistence(timeout: 5))
        XCTAssertFalse(app.switches["notifications.requests"].exists)
        XCTAssertTrue(app.buttons["Open Settings"].exists)
        keepScreenshot(app, "settings-notifications-blocked")
    }

    /// A sync problem is one tap from Settings, and its solution is on the page that opens.
    func testASyncProblemLeadsToItsSolution() {
        let app = openSettings(["-ApassyPreviewSync", "needs_passphrase"])
        let fault = app.buttons["settings.fault"]
        XCTAssertTrue(fault.waitForExistence(timeout: 10))
        fault.tap()
        XCTAssertTrue(app.navigationBars["Sync and backup"].waitForExistence(timeout: 5))
        let field = app.secureTextFields["New passphrase"]
        XCTAssertTrue(field.waitForExistence(timeout: 5))
        field.tap()
        field.typeText(PreviewVaultID.passphrase + "\n")
        let use = app.buttons["Use new passphrase"]
        app.scroll(to: use, swipes: 2)
        use.tap()
        XCTAssertTrue(field.waitForNonExistence(timeout: 5))
    }

    /// Without an account, Apassy Connect offers only to join the one of the Mac, and goes on to the
    /// devices.
    func testSettingsOpensApassyConnect() {
        let app = openSettings()
        openPage(app, "connect", "Apassy Connect")
        XCTAssertTrue(app.anything(containing: "Not connected").waitForExistence(timeout: 5))
        XCTAssertTrue(app.buttons["connect.join"].exists)
        keepScreenshot(app, "settings-connect")
        let devices = app.buttons["connect.devices"]
        app.scroll(to: devices, swipes: 2)
        devices.tap()
        XCTAssertTrue(app.navigationBars["Devices and requests"].waitForExistence(timeout: 5))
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

    /// Cancel locks, as the setup says before. The unlock opens the tab and the page of the start.
    func testCancelOfAJoinReturnsToItsPageAfterTheUnlock() {
        // No `-ApassyOpen`: it would choose the tab again after the unlock.
        let app = launch([])
        let requests = app.tabBars.buttons["Requests"]
        XCTAssertTrue(requests.waitForExistence(timeout: 15))
        requests.tap()
        app.buttons["Settings"].tap()
        let connect = app.buttons["settings.connect"]
        XCTAssertTrue(connect.waitForExistence(timeout: 5))
        app.scroll(to: connect)
        connect.tap()
        let join = app.buttons["connect.join"]
        XCTAssertTrue(join.waitForExistence(timeout: 5))
        join.tap()
        XCTAssertTrue(app.buttons["join.scan"].waitForExistence(timeout: 10))
        XCTAssertTrue(app.anything(containing: "“Personal” locks when you leave this setup.").exists)
        app.buttons["Cancel"].tap()

        let passphrase = app.secureTextFields["Passphrase"]
        XCTAssertTrue(passphrase.waitForExistence(timeout: 10), "Cancel keeps the lock")
        XCTAssertFalse(app.tabBars.firstMatch.exists)
        passphrase.tap()
        passphrase.typeText(PreviewVaultID.passphrase + "\n")
        XCTAssertTrue(app.navigationBars["Apassy Connect"].waitForExistence(timeout: 10))
        app.buttons["Done"].tap()
        XCTAssertTrue(app.buttons["Request options"].waitForExistence(timeout: 10))
    }

    /// "Help" and "Forgot your passphrase?" work while the vault is locked, and name no vault.
    func testLockScreenHelpPromisesNoResetAndNamesNoVault() {
        continueAfterFailure = false
        let app = XCUIApplication()
        app.launchArguments = ["-ApassyPreviewVault"]
        app.launch()
        let forgot = app.buttons["lock.forgot"]
        XCTAssertTrue(forgot.waitForExistence(timeout: 15))
        app.scroll(to: forgot, swipes: 1)
        forgot.tap()
        let title = app.navigationBars["Forgot your passphrase?"]
        XCTAssertTrue(title.waitForExistence(timeout: 5))
        XCTAssertTrue(app.anything(containing: "Nobody can reset it").exists)
        keepScreenshot(app, "lock-forgot")
        title.buttons["Done"].tap()
        XCTAssertTrue(title.waitForNonExistence(timeout: 5))
        app.scroll(to: app.buttons["lock.help"], swipes: 1)
        app.buttons["lock.help"].tap()
        let help = app.navigationBars["Help"]
        XCTAssertTrue(help.waitForExistence(timeout: 5))
        // The lock screen behind the sheet has the name of the vault; the sheet has not.
        XCTAssertFalse(app.collectionViews.firstMatch.staticTexts.matching(
            NSPredicate(format: "label CONTAINS %@", "Personal")).firstMatch.exists)
        help.buttons["Done"].tap()
        XCTAssertTrue(app.secureTextFields["Passphrase"].waitForExistence(timeout: 5))
        XCTAssertFalse(app.tabBars.firstMatch.exists, "Help opens no vault")
    }

    // MARK: A new vault

    /// Each mistake shows at its field, above the keyboard. Then the right input goes on.
    func testCreateAVaultShowsEachMistakeAboveTheKeyboard() {
        continueAfterFailure = false
        let app = XCUIApplication()
        app.launchArguments = ["-ApassyPreviewEmpty"]
        app.launch()
        let create = app.buttons["welcome.create"]
        XCTAssertTrue(create.waitForExistence(timeout: 15))
        create.tap()
        XCTAssertTrue(app.anything(containing: "only key to this vault", "Nobody can reset it").waitForExistence(timeout: 5))

        fillNewVault(app, "short", "short")
        assertAboveTheKeyboard(app, app.staticTexts["Use at least 12 characters."])
        keepScreenshot(app, "create-too-short")
        fillNewVault(app, PreviewVaultID.passphrase, "another passphrase")
        assertAboveTheKeyboard(app, app.staticTexts["The two passphrases differ."])
        keepScreenshot(app, "create-differ")
        fillNewVault(app, PreviewVaultID.passphrase, PreviewVaultID.passphrase)
        let next = app.buttons.matching(NSPredicate(format: "label IN %@", ["Later", "Not now", "Continue"])).firstMatch
        XCTAssertTrue(next.waitForExistence(timeout: 15), "The next screen of the setup")
    }

    /// Type both passphrases and press Return in the second field.
    private func fillNewVault(_ app: XCUIApplication, _ passphrase: String, _ repeated: String) {
        let first = app.secureTextFields["Passphrase, at least 12 characters"]
        let second = app.secureTextFields["Passphrase again"]
        XCTAssertTrue(first.waitForExistence(timeout: 5))
        app.scroll(to: first, swipes: 2)
        first.tap()
        // iOS can offer a strong password. Its sheet is of another process and has no element here.
        if !app.keyboards.firstMatch.waitForExistence(timeout: 3) {
            app.coordinate(withNormalizedOffset: CGVector(dx: 0.908, dy: 0.580)).tap()
            XCTAssertTrue(app.keyboards.firstMatch.waitForExistence(timeout: 5), "The form works after the offer")
        }
        first.typeText(passphrase)
        second.tap()
        second.typeText(repeated + "\n")
    }

    private func assertAboveTheKeyboard(_ app: XCUIApplication, _ text: XCUIElement) {
        XCTAssertTrue(text.waitForExistence(timeout: 5))
        // The form scrolls after the keyboard has come.
        _ = app.buttons["create.never"].waitForExistence(timeout: 1)
        let keyboard = app.keyboards.firstMatch
        let bottom = keyboard.exists ? keyboard.frame.minY : app.frame.maxY
        XCTAssertGreaterThan(text.frame.minY, app.frame.minY + 50)
        XCTAssertLessThanOrEqual(text.frame.maxY, bottom, text.label)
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
