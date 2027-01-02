import XCTest

/// What the two suites of this file share.
@MainActor
extension XCTestCase {
    fileprivate func launch(_ arguments: [String]) -> XCUIApplication {
        continueAfterFailure = false
        let app = XCUIApplication()
        app.launchArguments =
            ["-ApassyPreviewVault", "-ApassyPreviewUnlocked"] + XCUIApplication.libraryDefaults + arguments
        app.launch()
        return app
    }

    /// The row of a Mac with a current report. Of the two Macs named "MacBook Pro" only one has one.
    fileprivate func currentMac(_ app: XCUIApplication, _ mac: String) -> XCUIElement {
        app.buttons.matching(
            NSPredicate(
                format: "label CONTAINS %@ AND label CONTAINS %@ AND NOT (label CONTAINS %@)", mac, "automatic", "Outdated")
        ).firstMatch
    }
}

/// The tabs of the vault, in the Simulator with the synthetic preview vault (the launch arguments
/// of ios/README.md; no real vault, Mac, or relay).
@MainActor
final class VaultTabsUITests: XCTestCase {
    func testNewLoginKeepsDraftUntilExplicitDiscard() throws {
        let app = launch(["-ApassyOpen", "vault"])
        let add = app.buttons["New Credential"]
        XCTAssertTrue(add.waitForExistence(timeout: 15))
        add.tap()
        let login = app.buttons["Login"]
        XCTAssertTrue(login.waitForExistence(timeout: 5))
        login.tap()

        let name = app.textFields["Name (required)"]
        XCTAssertTrue(name.waitForExistence(timeout: 5))
        name.tap()
        let title = "Synthetic unsaved login"
        name.typeText(title)
        XCTAssertTrue(name.waitForValue(title), "The field has \(String(describing: name.value))")
        app.buttons["Cancel"].tap()
        let confirmation = app.sheets["Discard changes?"]
        XCTAssertTrue(confirmation.waitForExistence(timeout: 5))
        let keep = confirmation.buttons["Keep Editing"]
        XCTAssertTrue(keep.waitForExistence(timeout: 5))
        XCTAssertTrue(confirmation.buttons["Discard Changes"].exists)
        keep.tap()
        XCTAssertTrue(name.waitForExistence(timeout: 5))
        XCTAssertEqual(name.value as? String, title)

        app.buttons["Cancel"].tap()
        let discard = confirmation.buttons["Discard Changes"]
        XCTAssertTrue(discard.waitForExistence(timeout: 5))
        discard.tap()
        XCTAssertTrue(name.waitForNonExistence(timeout: 5))
        XCTAssertTrue(app.navigationBars["Personal"].waitForExistence(timeout: 5))

        add.tap()
        XCTAssertTrue(login.waitForExistence(timeout: 5))
        login.tap()
        XCTAssertTrue(name.waitForExistence(timeout: 5))
        let emptyValue = try XCTUnwrap(name.value as? String)
        XCTAssertTrue(emptyValue.isEmpty || emptyValue == name.placeholderValue)
        app.buttons["Cancel"].tap()
        XCTAssertTrue(name.waitForNonExistence(timeout: 5))
    }

    func testNewLoginRetainsFolderAndCanBeFoundAfterSaving() {
        let app = launch(["-ApassyOpen", "folder:Billing"])
        XCTAssertTrue(app.navigationBars["Billing"].waitForExistence(timeout: 15))
        app.buttons["New Credential"].tap()
        // The whole row is the menu of the folder.
        let inheritedFolder = app.buttons.matching(
            NSPredicate(format: "label BEGINSWITH %@ AND label CONTAINS %@", "Folder,", "Acme / Billing")
        ).firstMatch
        XCTAssertTrue(inheritedFolder.waitForExistence(timeout: 5))
        app.buttons["Login"].tap()

        let title = "Synthetic Billing account"
        let username = "billing-flow@example.invalid"
        enter(title, into: app.textFields["Name (required)"], in: app)
        enter(username, into: app.textFields["Username"], in: app)
        enter("Synthetic-only-password-47!", into: app.secureTextFields["Password"], in: app)
        app.buttons["Save"].tap()
        assertNoSystemSavePasswordPrompt(app)

        assertItemDetail(app, title: title, username: username)
        let folder = app.buttons.matching(
            NSPredicate(format: "label BEGINSWITH %@ AND label CONTAINS %@", "Folders", "Acme / Billing")
        ).firstMatch
        XCTAssertTrue(app.buttons["Move…"].exists)
        // The folder row is on the first screen of the detail.
        XCTAssertTrue(
            folder.waitForExistence(timeout: 5), "The saved credential must retain its inherited Billing destination")

        // The detail has the whole screen: the tabs are back with the list.
        XCTAssertFalse(app.tabBars.firstMatch.isHittable)
        app.goBack()
        let searchTab = app.tabBars.buttons["Search"]
        XCTAssertTrue(searchTab.waitForExistence(timeout: 5))
        // A scroll may have minimized the tab bar; a swipe down brings the full bar back.
        if !searchTab.isHittable { app.swipeDown() }
        searchTab.tap()
        let search = app.librarySearchField
        XCTAssertTrue(search.waitForExistence(timeout: 5))
        search.tap()
        search.typeText(username)
        let result = app.buttons.matching(NSPredicate(format: "label BEGINSWITH %@", title))
        XCTAssertTrue(result.firstMatch.waitForExistence(timeout: 5))
        XCTAssertEqual(result.count, 1, "One Save must create one searchable credential")
        result.firstMatch.tap()
        assertItemDetail(app, title: title, username: username)
    }

    /// The bar says "Item details"; the name of the item is in the identity row, and a plain field is
    /// one button that copies its value.
    private func assertItemDetail(_ app: XCUIApplication, title: String, username: String) {
        XCTAssertTrue(app.navigationBars["Item details"].waitForExistence(timeout: 10))
        XCTAssertTrue(app.itemHeader(title).waitForExistence(timeout: 5))
        XCTAssertTrue(app.usernameField(username).waitForExistence(timeout: 5))
    }

    /// Saving a login in Apassy is no sign-in: iOS must not offer to keep it in Apple Passwords.
    /// Before the fix, its "Save Password?" prompt (Save Password, Not Now) showed about 4 s after
    /// Save (Xcode Cloud build 1, iPhone 17 Simulator) and covered the tab bar. The prompt is a
    /// system view: build 2 found its Not Now in the app's tree, so look in the app and SpringBoard.
    private func assertNoSystemSavePasswordPrompt(_ app: XCUIApplication, for seconds: TimeInterval = 8) {
        let springboard = XCUIApplication(bundleIdentifier: "com.apple.springboard")
        let prompt = NSPredicate(
            format: "label BEGINSWITH[c] %@ OR label ==[c] %@", "Save Password", "Not Now")
        let marks = [app, springboard].flatMap { root in
            [root.buttons.matching(prompt).firstMatch, root.staticTexts.matching(prompt).firstMatch]
        }
        let deadline = Date().addingTimeInterval(seconds)
        repeat {
            if let shown = marks.first(where: { $0.exists }) {
                let shot = XCTAttachment(screenshot: XCUIScreen.main.screenshot())
                shot.name = "system-save-password-prompt"
                shot.lifetime = .keepAlways
                add(shot)
                XCTFail("iOS offered to save the login in Apple Passwords: “\(shown.label)”")
                return
            }
            _ = marks[0].waitForExistence(timeout: 0.5)
        } while Date() < deadline
    }

    private func enter(_ text: String, into field: XCUIElement, in app: XCUIApplication) {
        for _ in 0..<4 where !field.isHittable { app.swipeUp() }
        XCTAssertTrue(field.waitForExistence(timeout: 5))
        XCTAssertTrue(field.isHittable)
        field.tap()
        field.typeText(text)
    }

    /// Four tabs. Search is a tab, and a field that a pull shows above the library; Requests and Agents
    /// have no field, pulled down or not.
    func testFourTabsAndNoSearchFieldInRequestsOrAgents() {
        let app = launch(["-ApassyOpen", "vault"])
        for tab in ["Vault", "Requests", "Agents", "Search"] {
            XCTAssertTrue(app.tabBars.buttons[tab].waitForExistence(timeout: 15), tab)
        }
        XCTAssertFalse(app.showsSearchField, "Vault, before a pull")
        app.tabBars.buttons["Requests"].tap()
        XCTAssertTrue(app.buttons["Request options"].waitForExistence(timeout: 5))
        app.swipeDown()
        XCTAssertFalse(app.showsSearchField, "Requests")
        app.tabBars.buttons["Agents"].tap()
        XCTAssertTrue(app.staticTexts["Agents run on your Mac"].waitForExistence(timeout: 10))
        app.swipeDown()
        XCTAssertFalse(app.showsSearchField, "Agents")
    }

    /// The Search tab searches the vault, and opens without the keyboard.
    func testSearchTabFindsAnItem() {
        let app = launch(["-ApassyOpen", "search"])
        let field = app.librarySearchField
        XCTAssertTrue(field.waitForExistence(timeout: 15))
        XCTAssertEqual(app.keyboards.count, 0)
        XCTAssertFalse(app.navigationBars.buttons["BackButton"].exists)
        XCTAssertFalse(app.buttons["library.search.done"].exists, "Done is only for a field in use")
        field.tap()
        field.typeText("stripe")
        XCTAssertTrue(app.buttons["library.type"].waitForExistence(timeout: 5))
        XCTAssertTrue(app.staticTexts["search.count"].exists)
        XCTAssertTrue(app.row("Stripe live key").waitForExistence(timeout: 5))
        XCTAssertTrue(app.row("OpenAI").waitForNonExistence(timeout: 5))
        XCTAssertFalse(app.staticTexts["Recently added"].exists)
        // "Done" ends the search and stays on the tab.
        app.buttons["library.search.done"].tap()
        XCTAssertTrue(app.staticTexts["Recently added"].waitForExistence(timeout: 5))
        XCTAssertTrue(app.row("OpenAI").waitForExistence(timeout: 5))
        XCTAssertTrue(app.keyboards.firstMatch.waitForNonExistence(timeout: 5))
        XCTAssertTrue(app.buttons["library.search.done"].waitForNonExistence(timeout: 5))
        XCTAssertFalse(app.buttons["library.type"].exists)
        XCTAssertTrue(app.tabBars.buttons["Search"].isSelected)
        XCTAssertTrue(field.exists)
    }

    /// Before a word is typed: the three newest items, then the three used last, and nothing else.
    func testSearchTabStartsWithRecentItems() {
        let app = launch(["-ApassyOpen", "search"])
        let added = app.staticTexts["Recently added"]
        let used = app.staticTexts["Recently used"]
        XCTAssertTrue(added.waitForExistence(timeout: 15))
        XCTAssertTrue(used.exists)
        assertOrder([
            added, app.row("OpenAI"), app.row("Deploy key"), app.row("Wi-Fi at home"),
            used, app.row("Stripe live key"), app.row("Production Postgres"), app.row("GitHub"),
        ])
        XCTAssertFalse(app.row("Netflix").exists)
        XCTAssertFalse(app.buttons["library.type"].exists)
        XCTAssertFalse(app.buttons["Refresh"].exists)
        XCTAssertFalse(app.buttons["New Credential"].exists)
        XCTAssertFalse(app.buttons["vault.selector"].exists)
    }

    /// A copied secret is the last used one at once.
    func testCopiedSecretIsTheLastUsed() {
        let app = launch(["-ApassyOpen", "search"])
        let used = app.staticTexts["Recently used"]
        XCTAssertTrue(used.waitForExistence(timeout: 15))
        app.row("OpenAI").press(forDuration: 1)
        let copy = app.buttons["Copy token"]
        XCTAssertTrue(copy.waitForExistence(timeout: 5))
        copy.tap()
        // The Simulator has no Face ID, so the app asks for the passphrase.
        app.typeVaultPassphrase(PreviewVaultID.passphrase)

        // OpenAI is in both sections now, and GitHub left the second one.
        XCTAssertTrue(app.row("GitHub").waitForNonExistence(timeout: 10))
        assertOrder([app.row("OpenAI"), used, app.row("Stripe live key"), app.row("Production Postgres")])
        let rows = app.buttons.matching(NSPredicate(format: "label BEGINSWITH %@", "OpenAI")).allElementsBoundByIndex
        let place = used.frame.maxY...app.row("Stripe live key").frame.minY
        XCTAssertTrue(rows.contains { place.contains($0.frame.midY) }, "OpenAI is not the first of Recently used")
    }

    /// Each element is below the one before it.
    private func assertOrder(_ elements: [XCUIElement], line: UInt = #line) {
        for (index, element) in elements.enumerated() {
            XCTAssertTrue(element.waitForExistence(timeout: 5), "\(index)", line: line)
            guard index > 0 else { continue }
            XCTAssertGreaterThan(element.frame.minY, elements[index - 1].frame.minY, element.label, line: line)
        }
    }

    /// The largest text: nothing of the start of Search is out of reach.
    func testSearchTabAtTheLargestText() {
        let app = launch([
            "-ApassyOpen", "search", "-UIPreferredContentSizeCategoryName", "UICTContentSizeCategoryAccessibilityXXXL",
        ])
        XCTAssertTrue(app.librarySearchField.waitForExistence(timeout: 15))
        XCTAssertTrue(app.staticTexts["Recently added"].waitForExistence(timeout: 5))
        let settings = app.buttons["Settings"]
        XCTAssertTrue(settings.isHittable)
        keepScreenshot(app, "search-largest-text")
        let last = app.row("Production Postgres")
        app.stepDown(to: last)
        XCTAssertTrue(app.canTap(last))
        XCTAssertLessThanOrEqual(last.frame.maxX, app.frame.maxX)
    }

    /// Settings is at the top left of Agents and of Search too, and not on a page above them.
    func testSettingsOpensFromAgentsAndSearch() {
        let app = launch(["-ApassyOpen", "agents", "-ApassyPreviewAgents", "list"])
        XCTAssertTrue(currentMac(app, "Mac mini").waitForExistence(timeout: 15))
        assertSettingsOpens(app)
        keepScreenshot(app, "agents-settings")
        app.tabBars.buttons["Search"].tap()
        XCTAssertTrue(app.staticTexts["Recently added"].waitForExistence(timeout: 5))
        assertSettingsOpens(app)
        app.row("OpenAI").tap()
        let page = app.navigationBars["Item details"]
        XCTAssertTrue(page.waitForExistence(timeout: 5))
        XCTAssertFalse(page.buttons["Settings"].exists)
    }

    private func assertSettingsOpens(_ app: XCUIApplication, line: UInt = #line) {
        let settings = app.buttons["Settings"].firstMatch
        XCTAssertTrue(settings.waitForExistence(timeout: 5), line: line)
        XCTAssertLessThan(settings.frame.midX, app.frame.width / 3, line: line)
        settings.tap()
        let sheet = app.navigationBars["Settings"]
        XCTAssertTrue(sheet.waitForExistence(timeout: 5), line: line)
        sheet.buttons["Done"].tap()
        XCTAssertTrue(sheet.waitForNonExistence(timeout: 5), line: line)
    }

    /// Requests offers the next useful action without empty Suggestions sections.
    func testRequestsWithoutConnectionOffersConnect() {
        let app = launch(["-ApassyOpen", "decisions"])
        XCTAssertTrue(app.buttons["Request options"].waitForExistence(timeout: 15))
        XCTAssertTrue(app.buttons["Connect this iPhone"].waitForExistence(timeout: 5))
        XCTAssertFalse(app.staticTexts["Suggestions"].exists)
        XCTAssertEqual(app.segmentedControls.count, 0, "Requests is one list")
        XCTAssertFalse(app.staticTexts["No requests waiting"].exists, "One empty state, not two")
    }

    /// TestFlight feedback 0.5.6: an unlocked vault without relay requests is off, not locked.
    func testHistoryOfAnOpenVaultWithoutRelaySaysOffNotLocked() {
        let app = launch(["-ApassyOpen", "decisions"])
        XCTAssertTrue(app.buttons["Request options"].waitForExistence(timeout: 15))
        let off = app.staticTexts["Requests are off for Personal"].waitForExistence(timeout: 5)
        keepScreenshot(app, "history-off")
        XCTAssertTrue(off)
        XCTAssertFalse(app.staticTexts["Personal is locked"].exists)
    }

    /// "Agent access" opens the options of the credential in place, and "All agents" leads to the agents.
    /// Fields remain useful without two unavailable Mac-only sections.
    func testCredentialLinksToAgentAccessWithoutMacOnlyPlaceholders() {
        let app = launch(["-ApassyOpen", "item:100"])
        XCTAssertTrue(app.navigationBars.firstMatch.waitForExistence(timeout: 15))
        XCTAssertTrue(app.itemHeader("GitHub").waitForExistence(timeout: 5))
        let access = app.row("Agent access")
        for _ in 0..<4 where !access.isHittable { app.swipeUp() }
        XCTAssertTrue(access.exists)
        XCTAssertFalse(app.staticTexts["Agent use"].exists)
        XCTAssertFalse(app.staticTexts["Rules from your answers"].exists)
        XCTAssertEqual(access.value as? String, "Collapsed")
        access.tap()
        XCTAssertTrue(app.switches["Always ask me"].waitForExistence(timeout: 5))
        let agents = app.buttons["All agents"]
        for _ in 0..<4 where !agents.isHittable { app.swipeUp() }
        XCTAssertTrue(agents.exists)
        agents.tap()
        XCTAssertTrue(app.navigationBars["Agent Access"].waitForExistence(timeout: 5))
    }

    /// A weaker environment and the end of "Always ask me" say their effect before the owner check,
    /// and Cancel leaves the choice as it was.
    func testWeakerAgentOptionsSayTheirEffectFirst() {
        let app = launch(["-ApassyOpen", "item:101"])
        XCTAssertTrue(app.itemHeader("Stripe live key").waitForExistence(timeout: 15))
        let access = app.row("Agent access")
        app.scroll(to: access)
        access.tap()
        let environment = app.button(containing: "Environment")
        XCTAssertTrue(environment.waitForExistence(timeout: 5))
        app.scroll(to: environment)
        environment.tap()
        let development = app.buttons["Development"]
        XCTAssertTrue(development.waitForExistence(timeout: 5))
        development.tap()
        let weaker = app.alerts["Mark “Stripe live key” as development?"]
        XCTAssertTrue(weaker.waitForExistence(timeout: 5))
        XCTAssertTrue(
            weaker.staticTexts.matching(NSPredicate(format: "label CONTAINS %@", "without asking you")).firstMatch.exists)
        XCTAssertFalse(app.secureTextFields["Passphrase"].exists, "The effect comes before the owner check")
        weaker.buttons["Cancel"].tap()
        XCTAssertTrue(weaker.waitForNonExistence(timeout: 5))
        XCTAssertFalse(app.secureTextFields["Passphrase"].exists)
        XCTAssertTrue(app.button(containing: "Environment", "Production").exists)

        let always = app.switches["Always ask me"]
        app.scroll(to: always)
        let knob = always.switches.firstMatch
        (knob.exists ? knob : always).tap()
        XCTAssertTrue(always.waitForValue("1"))
        (knob.exists ? knob : always).tap()
        let off = app.alerts["Turn off “Always ask me” for “Stripe live key”?"]
        XCTAssertTrue(off.waitForExistence(timeout: 5))
        off.buttons["Turn off"].tap()
        XCTAssertTrue(app.secureTextFields["Passphrase"].waitForExistence(timeout: 5), "Then the owner check")
    }

    /// A login with a passkey and no password has one deletion, which names the passkey.
    func testAPasskeyOnlyLoginHasOneDeletion() {
        continueAfterFailure = false
        let app = XCUIApplication()
        app.launchArguments = ["-ApassyDemo", "YES", "-ApassyOpen", "vault"] + XCUIApplication.libraryDefaults
        app.launch()
        let row = app.row("Demo passkey")
        XCTAssertTrue(row.waitForExistence(timeout: 20))
        app.scroll(to: row)
        row.tap()
        XCTAssertTrue(app.navigationBars["Item details"].waitForExistence(timeout: 10))
        app.navigationBars.buttons["More"].tap()
        let delete = app.buttons["Delete login"].firstMatch
        XCTAssertTrue(delete.waitForExistence(timeout: 5))
        XCTAssertFalse(app.buttons["Delete"].exists)
        delete.tap()
        let alert = app.alerts.firstMatch
        XCTAssertTrue(alert.waitForExistence(timeout: 5))
        XCTAssertTrue(
            alert.staticTexts.matching(NSPredicate(format: "label CONTAINS %@", "the passkey")).firstMatch.exists)
        alert.buttons["Cancel"].tap()
        XCTAssertTrue(app.navigationBars["Item details"].exists)
    }

    func testVaultRootShowsCredentialsAndOrganization() {
        let app = launch(["-ApassyOpen", "vault"])
        XCTAssertTrue(app.navigationBars["Personal"].waitForExistence(timeout: 15))
        let firstCredential = app.row("OpenAI")
        XCTAssertTrue(firstCredential.waitForExistence(timeout: 5))
        XCTAssertTrue(firstCredential.isHittable, "The root must show a credential before scrolling")
        XCTAssertFalse(app.button(containing: "Watchtower").exists)
        let tools = app.buttons["vault.tools"]
        XCTAssertTrue(tools.isHittable, "The tools are one row above the list")
        XCTAssertLessThan(tools.frame.midY, app.row("Acme, Folder").frame.midY)
        XCTAssertTrue(app.row("Acme, Folder").exists, "Folders are rows of the same list")
        let credential = app.button(containing: "Stripe live key", "Acme / Billing")
        for _ in 0..<4 where !credential.exists { app.swipeUp() }
        XCTAssertTrue(credential.exists)
        XCTAssertTrue(app.buttons["New Credential"].exists)
        app.scroll(to: tools)
        tools.tap()
        XCTAssertTrue(app.navigationBars["Folders and tools"].waitForExistence(timeout: 5))
        XCTAssertTrue(app.tabBars.buttons["Vault"].isSelected)
        for name in [
            "All credentials", "Favorites", "Archive", "Weak and reused passwords", "Duplicates", "Who has access",
            "Password generator", "New folder", "Acme",
        ] {
            let row = app.row(name)
            app.scroll(to: row, swipes: 2)
            XCTAssertTrue(row.exists, name)
        }
        keepScreenshot(app, "folders-and-tools")
        for (name, title) in [
            ("Archive", "Archive"), ("Weak and reused passwords", "Weak and reused passwords"), ("Duplicates", "Duplicates"),
        ] {
            app.scroll(to: app.row(name), swipes: 2)
            app.row(name).tap()
            XCTAssertTrue(app.navigationBars[title].waitForExistence(timeout: 5), title)
            app.goBack()
            XCTAssertTrue(app.navigationBars["Folders and tools"].waitForExistence(timeout: 5))
        }
    }

    /// "+" also makes a folder and a password without an item, and the types keep their place.
    func testAddMakesAFolderAndAPassword() {
        let app = launch(["-ApassyOpen", "vault"])
        let add = app.buttons["New Credential"]
        XCTAssertTrue(add.waitForExistence(timeout: 15))
        add.tap()
        XCTAssertTrue(app.buttons["Login"].waitForExistence(timeout: 5))
        XCTAssertTrue(app.buttons["Login"].isHittable, "The types come first")
        let generator = app.buttons["new.generator"]
        app.scroll(to: generator, swipes: 3)
        generator.tap()
        XCTAssertTrue(app.navigationBars["Password generator"].waitForExistence(timeout: 5))
        app.navigationBars["Password generator"].buttons.firstMatch.tap()
        XCTAssertTrue(app.navigationBars["Password generator"].waitForNonExistence(timeout: 5))

        add.tap()
        let folder = app.buttons["new.folder"]
        XCTAssertTrue(app.buttons["Login"].waitForExistence(timeout: 5))
        app.scroll(to: folder, swipes: 3)
        folder.tap()
        let prompt = app.alerts["New folder"]
        XCTAssertTrue(prompt.waitForExistence(timeout: 5))
        prompt.textFields.firstMatch.tap()
        prompt.textFields.firstMatch.typeText("Synthetic folder")
        prompt.buttons["Create"].tap()
        let row = app.row("Synthetic folder, Folder")
        XCTAssertTrue(row.waitForExistence(timeout: 10))

        // The new folder is empty: its button has words and adds to this folder.
        app.scroll(to: row)
        row.tap()
        let item = app.buttons["library.addItem"]
        XCTAssertTrue(item.waitForExistence(timeout: 5))
        XCTAssertEqual(item.label, "Add item")
        XCTAssertGreaterThan(item.frame.width, app.frame.width / 2)
        XCTAssertLessThan(item.frame.height, 80)
        keepScreenshot(app, "empty-folder")
        item.tap()
        XCTAssertTrue(app.row("Folder, Synthetic folder").waitForExistence(timeout: 5))
    }

    /// The whole row "Folder" opens its menu, also the word at its start.
    func testTheWholeFolderRowOpensItsMenu() {
        let app = launch(["-ApassyOpen", "newcredential"])
        let row = app.row("Folder, No folder")
        XCTAssertTrue(row.waitForExistence(timeout: 15))
        row.coordinate(withNormalizedOffset: CGVector(dx: 0.05, dy: 0.5)).tap()
        let acme = app.buttons["Acme"]
        XCTAssertTrue(acme.waitForExistence(timeout: 5))
        acme.tap()
        XCTAssertTrue(app.row("Folder, Acme").waitForExistence(timeout: 5))
    }

    /// Edit, Move, and More are in the bar, and More has the rest.
    func testTheItemPageShowsItsActions() {
        let app = launch(["-ApassyOpen", "item:100"])
        XCTAssertTrue(app.itemHeader("GitHub").waitForExistence(timeout: 15))
        let bar = app.navigationBars["Item details"]
        for name in ["Edit", "Move…", "More"] { XCTAssertTrue(bar.buttons[name].isHittable, name) }
        keepScreenshot(app, "item-actions")
        bar.buttons["More"].tap()
        for name in ["Favorite", "Archive", "Delete"] {
            XCTAssertTrue(app.buttons[name].waitForExistence(timeout: 5), name)
        }
        app.coordinate(withNormalizedOffset: CGVector(dx: 0.02, dy: 0.13)).tap()
        XCTAssertTrue(app.buttons["Favorite"].waitForNonExistence(timeout: 5))
        bar.buttons["Edit"].tap()
        XCTAssertTrue(app.buttons["Save"].waitForExistence(timeout: 5))
    }

    /// A conflict copy names its original and what differs, and leads to the merge, which says what stays.
    func testAConflictLeadsToAMergeThatSaysWhatStays() {
        let app = launch(["-ApassyOpen", "vault"])
        let copy = app.row("GitHub (conflict copy")
        XCTAssertTrue(copy.waitForExistence(timeout: 15))
        copy.tap()
        XCTAssertTrue(
            app.anything(containing: "This is a conflict copy of “GitHub”", "Differs: Password").waitForExistence(timeout: 10))
        keepScreenshot(app, "conflict-copy")
        app.buttons["item.compare"].tap()
        XCTAssertTrue(app.navigationBars["Duplicates"].waitForExistence(timeout: 5))
        let merge = app.buttons["Merge"].firstMatch
        XCTAssertTrue(merge.waitForExistence(timeout: 10))
        app.scroll(to: merge, swipes: 2)
        merge.tap()
        let question = app.alerts.firstMatch
        XCTAssertTrue(question.waitForExistence(timeout: 5))
        XCTAssertTrue(
            question.staticTexts.matching(NSPredicate(format: "label CONTAINS %@", "stays and keeps its values")).firstMatch
                .exists)
        XCTAssertTrue(
            question.staticTexts.matching(NSPredicate(format: "label CONTAINS %@", "moves to the archive")).firstMatch
                .exists)
        keepScreenshot(app, "merge-question")
        question.buttons["Cancel"].tap()
        XCTAssertTrue(question.waitForNonExistence(timeout: 5))
        XCTAssertTrue(merge.exists, "Cancel merges nothing")
    }

    /// A vault without a password gets no green result.
    func testNoCheckedPasswordIsNoGoodResult() {
        let app = launch(["-ApassyPreviewScenes", "design", "-ApassyOpen", "vault"])
        XCTAssertTrue(app.navigationBars["All unlocked"].waitForExistence(timeout: 20))
        app.buttons["vault.tools"].tap()
        let report = app.button(containing: "Weak and reused passwords", "Personal")
        XCTAssertTrue(report.waitForExistence(timeout: 5))
        app.scroll(to: report, swipes: 2)
        report.tap()
        XCTAssertTrue(app.staticTexts["No passwords checked"].waitForExistence(timeout: 10))
        XCTAssertFalse(app.staticTexts["All clear"].exists)
    }

    /// The sheet of the vault name leads to the people of the vault, and comes back.
    func testTheVaultSheetShowsWhoHasAccess() {
        let app = launch(["-ApassyOpen", "vault"])
        app.openVaultPicker()
        let access = app.pickerButton("vault.access")
        XCTAssertTrue(access.label.contains("Personal"), access.label)
        access.tap()
        let page = app.navigationBars["Who has access"]
        XCTAssertTrue(page.waitForExistence(timeout: 5))
        page.buttons["Close"].tap()
        XCTAssertTrue(page.waitForNonExistence(timeout: 5))
        XCTAssertTrue(app.buttons["vault.lockAll"].exists)
    }

    /// The tag has a menu of its own beside the type.
    func testTheTagNarrowsTheListFromTheBar() {
        let app = launch(["-ApassyOpen", "vault"])
        XCTAssertTrue(app.row("OpenAI").waitForExistence(timeout: 15))
        let tag = app.buttons["library.tag"]
        XCTAssertTrue(tag.isHittable)
        tag.tap()
        let home = app.buttons["home"]
        XCTAssertTrue(home.waitForExistence(timeout: 5))
        home.tap()
        XCTAssertTrue(app.row("OpenAI").waitForNonExistence(timeout: 5))
        XCTAssertTrue(app.row("Netflix").waitForExistence(timeout: 5))
        XCTAssertEqual(tag.value as? String, "home")
    }

    /// The largest text: the controls above the list stay on the screen, and so does the row of the tools.
    func testTheLibraryBarFitsTheLargestText() {
        let app = launch([
            "-ApassyOpen", "vault", "-UIPreferredContentSizeCategoryName", "UICTContentSizeCategoryAccessibilityXXXL",
        ])
        let tools = app.buttons["vault.tools"]
        XCTAssertTrue(tools.waitForExistence(timeout: 15))
        keepScreenshot(app, "library-largest-text")
        for id in ["library.type", "library.tag", "library.sort", "library.options", "vault.tools"] {
            let control = app.buttons[id]
            XCTAssertTrue(control.isHittable, id)
            XCTAssertGreaterThanOrEqual(control.frame.minX, 0, id)
            XCTAssertLessThanOrEqual(control.frame.maxX, app.frame.width, id)
        }
    }

    /// The title opens the vault picker. Another vault needs its own passphrase, a wrong one opens
    /// nothing, and Personal stays open meanwhile. A choice there filters the list.
    func testVaultTitleSelectorAsksForThePassphraseOfAnotherVault() {
        let app = launch(["-ApassyOpen", "vault", "-ApassyPreviewDecisions", "locked"])
        let bar = app.navigationBars["Personal"]
        XCTAssertTrue(bar.waitForExistence(timeout: 15))
        let selector = bar.buttons["vault.selector"]
        XCTAssertTrue(selector.waitForExistence(timeout: 5))
        XCTAssertTrue(selector.isHittable)
        XCTAssertGreaterThanOrEqual(selector.frame.width, 28)
        XCTAssertGreaterThanOrEqual(selector.frame.height, 28)
        captureHeader(app, "compact-vault")
        // Check the actual native control edge. iOS constrains title menus to
        // 36 points here, within Apple's 28-point minimum (44 recommended).
        tapTitleEdge(selector, in: app, top: true)
        XCTAssertTrue(app.navigationBars["Vaults"].waitForExistence(timeout: 5))
        let family = app.pickerButton("vault.select.\(PreviewVaultID.family)")
        XCTAssertTrue(family.label.contains("Locked"))
        XCTAssertTrue(app.buttons["vault.select.\(PreviewVaultID.personal)"].isSelected)
        XCTAssertFalse(
            app.buttons["vault.lock.\(PreviewVaultID.personal)"].exists, "The home vault closes with every other one only")
        captureHeader(app, "compact-vault-selector")

        // A tap on a locked vault never shows it: it asks for the passphrase.
        family.tap()
        XCTAssertTrue(app.navigationBars["Unlock Family"].waitForExistence(timeout: 5))
        app.typeVaultPassphrase("wrong passphrase")
        XCTAssertTrue(app.anything(containing: "The passphrase does not open this vault.").waitForExistence(timeout: 10))
        XCTAssertTrue(app.navigationBars["Unlock Family"].exists)
        app.typeVaultPassphrase(PreviewVaultID.passphrase)
        XCTAssertTrue(app.buttons["vault.lock.\(PreviewVaultID.family)"].waitForExistence(timeout: 10))
        XCTAssertTrue(family.label.contains("Unlocked"))

        family.tap()
        let selected = app.navigationBars["Family"]
        XCTAssertTrue(selected.waitForExistence(timeout: 10))
        XCTAssertLessThanOrEqual(selected.frame.height, 64)
        XCTAssertFalse(app.navigationBars["Personal"].exists)
        XCTAssertTrue(app.row("Family calendar").waitForExistence(timeout: 5))
        XCTAssertFalse(app.row("OpenAI").exists)
    }

    func testCompactFolderFormAndSearchNavigation() {
        let app = launch(["-ApassyOpen", "folder:Billing"])
        let folderBar = app.navigationBars["Billing"]
        XCTAssertTrue(folderBar.waitForExistence(timeout: 15))
        XCTAssertLessThanOrEqual(folderBar.frame.height, 64)
        captureHeader(app, "compact-folder")
        app.buttons["New Credential"].tap()
        let formBar = app.navigationBars["New Credential"]
        XCTAssertTrue(formBar.waitForExistence(timeout: 5))
        XCTAssertLessThanOrEqual(formBar.frame.height, 64)
        captureHeader(app, "compact-form")
        app.buttons["Cancel"].tap()
        XCTAssertTrue(folderBar.waitForExistence(timeout: 5))
        app.tabBars.buttons["Search"].tap()
        let field = app.librarySearchField
        XCTAssertTrue(field.waitForExistence(timeout: 5))
        XCTAssertEqual(app.keyboards.count, 0, "The tab must open without the keyboard")
        XCTAssertFalse(app.navigationBars.staticTexts["Search"].exists)
        XCTAssertFalse(app.staticTexts["Search the vault"].exists)
        captureHeader(app, "compact-search-empty")
        field.tap()
        field.typeText("stripe")
        XCTAssertTrue(app.buttons["library.type"].waitForExistence(timeout: 5), "The results")
        let item = app.row("Stripe live key")
        XCTAssertTrue(item.waitForExistence(timeout: 5))
        captureHeader(app, "compact-search-results")
        item.tap()
        let detailBar = app.navigationBars["Item details"]
        XCTAssertTrue(detailBar.waitForExistence(timeout: 5))
        XCTAssertLessThanOrEqual(detailBar.frame.height, 64)
        XCTAssertTrue(app.itemHeader("Stripe live key").waitForExistence(timeout: 5))
        XCTAssertFalse(detailBar.staticTexts["Stripe live key"].exists,
                       "The credential title belongs in the identity row without a duplicate in the bar")
        captureHeader(app, "compact-credential-detail")
        app.goBack()
        XCTAssertTrue(field.waitForExistence(timeout: 5))
        XCTAssertEqual(field.value as? String, "stripe")
    }

    func testVaultSelectorRemainsReachableAtAccessibilityTextSize() {
        let app = launch(["-ApassyOpen", "vault", "-UIPreferredContentSizeCategoryName", "UICTContentSizeCategoryAccessibilityXXXL"])
        let bar = app.navigationBars["Personal"]
        XCTAssertTrue(bar.waitForExistence(timeout: 15))
        let selector = bar.buttons["vault.selector"]
        XCTAssertTrue(selector.waitForExistence(timeout: 5))
        XCTAssertTrue(selector.isHittable)
        XCTAssertGreaterThanOrEqual(selector.frame.width, 28)
        XCTAssertGreaterThanOrEqual(selector.frame.height, 28)
        captureHeader(app, "compact-vault-accessibility")
        tapTitleEdge(selector, in: app, top: false)
        XCTAssertTrue(app.buttons["vault.select.\(PreviewVaultID.personal)"].waitForExistence(timeout: 5))
        XCTAssertTrue(app.pickerButton("vault.addAnother").isHittable)
        XCTAssertTrue(app.pickerButton("vault.lockAll").isHittable)
    }

    private func tapTitleEdge(_ selector: XCUIElement, in app: XCUIApplication, top: Bool) {
        let frame = selector.frame
        app.coordinate(withNormalizedOffset: .zero)
            .withOffset(CGVector(dx: frame.midX, dy: top ? frame.minY + 1 : frame.maxY - 1)).tap()
    }

    private func captureHeader(_ app: XCUIApplication, _ name: String) { keepScreenshot(app, name) }

    /// A vault whose questions are not open shows one row with Unlock; its passphrase opens its
    /// questions, and the vault on screen stays.
    func testLockedVaultOpensItsQuestions() {
        let app = launch(["-ApassyOpen", "decisions", "-ApassyPreviewDecisions", "locked"])
        XCTAssertTrue(app.buttons["Request options"].waitForExistence(timeout: 15))
        let unlock = app.buttons["Unlock Family"]
        app.scroll(to: unlock)
        XCTAssertTrue(unlock.exists)
        XCTAssertFalse(app.staticTexts["Family is locked"].exists, "A locked vault has one row")
        XCTAssertTrue(app.staticTexts["Family is locked. Unlock to see its questions."].exists)
        let family = app.descendants(matching: .any).matching(NSPredicate(format: "label CONTAINS %@", "Home router"))
        XCTAssertFalse(family.firstMatch.exists)
        unlock.tap()
        let field = app.secureTextFields["Passphrase"]
        XCTAssertTrue(field.waitForExistence(timeout: 5))
        field.tap()
        field.typeText("preview passphrase\n")
        XCTAssertTrue(field.waitForNonExistence(timeout: 10))
        // The queue starts with the shortest time left, and this question is the newest: it is last.
        app.scroll(to: family.firstMatch)
        XCTAssertTrue(family.firstMatch.exists)
        XCTAssertFalse(app.buttons["Unlock Family"].exists)
    }
}

/// The agents and their Macs, with the synthetic feeds of `-ApassyPreviewAgents`. A suite of its own:
/// parallel testing gives a whole class to one Simulator, so a long class at the end leaves the other idle.
@MainActor
final class AgentsUITests: XCTestCase {
    /// An iPhone with an iCloud vault and nothing connected: Agents says where the agents are and
    /// offers to connect, never "when the Mac is connected".
    func testAgentAccessSaysWhereTheAgentsAre() {
        let app = launch(["-ApassyOpen", "agents"])
        XCTAssertTrue(app.staticTexts["Agents run on your Mac"].waitForExistence(timeout: 15))
        XCTAssertFalse(app.staticTexts["Available when the Mac is connected"].exists)
        // The feed and connection state load independently; wait for the actionable state.
        XCTAssertTrue(app.buttons["Connect this iPhone"].waitForExistence(timeout: 10))
    }

    /// The Agents tab is the one place of the agents: Settings has no row for them.
    func testAgentsTabReachesAgentAccessAndRevocation() {
        let app = launch(["-ApassyOpen", "vault", "-ApassyPreviewAgents", "list"])
        XCTAssertTrue(app.tabBars.buttons["Agents"].waitForExistence(timeout: 15))
        app.tabBars.buttons["Agents"].tap()
        openAgent(app, mac: "MacBook Pro", agent: "Claude Code")
        let remove = app.buttons["Remove access: Deploy key"]
        XCTAssertTrue(remove.waitForExistence(timeout: 5))
        for _ in 0..<6 where !remove.isHittable { app.swipeUp() }
        remove.tap()
        let confirm = app.alerts.firstMatch.buttons["Remove access"]
        XCTAssertTrue(confirm.waitForExistence(timeout: 5))
        confirm.tap()
        XCTAssertTrue(app.staticTexts["Access removed on MacBook Pro."].waitForExistence(timeout: 10))
    }

    /// From the list to an agent, by name.
    private func openAgent(_ app: XCUIApplication, mac: String, agent name: String) {
        let agent = app.row("\(name), \(mac)")
        XCTAssertTrue(agent.waitForExistence(timeout: 15))
        bringUp(app, agent)
        agent.tap()
        XCTAssertTrue(app.navigationBars[name].waitForExistence(timeout: 5))
    }

    /// Scroll until `element` is above the tab bar, which takes the taps of what is under it.
    private func bringUp(_ app: XCUIApplication, _ element: XCUIElement) {
        for _ in 0..<6 {
            if element.exists, element.isHittable, element.frame.midY < app.frame.height * 0.82 { return }
            app.swipeUp()
        }
    }

    /// The question of a rule of `agent` on the Mac mini.
    private func question(_ app: XCUIApplication, agent: String, action: String) -> XCUIElement {
        openAgent(app, mac: "Mac mini", agent: agent)
        let button = app.buttons[action]
        bringUp(app, button)
        button.tap()
        let alert = app.alerts.firstMatch
        XCTAssertTrue(alert.waitForExistence(timeout: 5))
        return alert
    }

    private func says(_ alert: XCUIElement, _ text: String) -> Bool {
        alert.staticTexts.matching(NSPredicate(format: "label CONTAINS %@", text)).firstMatch.exists
    }

    /// "Never" and "Always ask" have their own action and effect, and Cancel keeps the rule.
    func testTheRulesSayWhatTheirRemovalAllows() {
        let app = launch(["-ApassyOpen", "agents", "-ApassyPreviewAgents", "list"])
        let never = question(app, agent: "Codex", action: "Lift block: Stripe live key")
        XCTAssertTrue(never.label.contains("Lift the block on Stripe live key"))
        XCTAssertTrue(says(never, "Apassy may allow a use without asking you"))
        XCTAssertTrue(never.buttons["Lift block"].exists)
        never.buttons["Cancel"].tap()
        XCTAssertTrue(never.waitForNonExistence(timeout: 5))
        XCTAssertTrue(app.buttons["Lift block: Stripe live key"].exists)
        app.goBack()

        let asks = question(app, agent: "Claude Code", action: "Stop asking every time: Production Postgres")
        XCTAssertTrue(says(asks, "without asking you each time"))
        XCTAssertTrue(asks.buttons["Stop asking every time"].exists)
        asks.buttons["Cancel"].tap()
        XCTAssertTrue(app.buttons["Stop asking every time: Production Postgres"].waitForExistence(timeout: 5))
    }

    /// The numbers of a Mac are one tap from the list, and its page lists its agents too.
    func testTheReportOfAMacKeepsItsNumbers() {
        let app = launch(["-ApassyOpen", "agents", "-ApassyPreviewAgents", "list"])
        let report = currentMac(app, "Mac mini")
        XCTAssertTrue(report.waitForExistence(timeout: 15))
        bringUp(app, report)
        report.tap()
        XCTAssertTrue(app.navigationBars["Mac mini"].waitForExistence(timeout: 5))
        XCTAssertTrue(app.anything(containing: "Your median answer time").waitForExistence(timeout: 5))
        XCTAssertTrue(app.row("Claude Code, Mac mini").exists)
    }

    /// With the synthetic feeds of two Macs and two vaults, Agents starts with the agents of each Mac,
    /// and an agent opens its page with what it can use, its rules, and its use.
    func testAgentsListOpensAnAgent() {
        let app = launch(["-ApassyOpen", "agents", "-ApassyPreviewAgents", "list"])
        XCTAssertTrue(currentMac(app, "Mac mini").waitForExistence(timeout: 15))
        XCTAssertTrue(app.staticTexts["Personal"].exists)
        XCTAssertTrue(app.staticTexts["Work"].exists)
        let outdated = app.button(containing: "MacBook Pro", "Outdated")
        XCTAssertTrue(outdated.exists)
        XCTAssertFalse(outdated.label.contains("automatic"), "An old report shows no current counts")
        XCTAssertTrue(app.row("Claude Code, Mac mini").isHittable, "An agent shows before any scroll")
        XCTAssertTrue(app.button(containing: "Codex, Mac mini", "All credentials except 1").exists)
        XCTAssertFalse(app.staticTexts["Agents run on your Mac"].exists)
        keepScreenshot(app, "agents-macs")

        openAgent(app, mac: "Mac mini", agent: "Claude Code")
        XCTAssertTrue(app.navigationBars["Claude Code"].waitForExistence(timeout: 5))
        XCTAssertTrue(app.staticTexts["On Mac mini · Personal"].exists)
        XCTAssertTrue(app.staticTexts["Can access"].exists)
        XCTAssertTrue(app.staticTexts["Rules"].exists)
        let exception = app.staticTexts["Always ask: Production Postgres"]
        for _ in 0..<6 where !exception.isHittable { app.swipeUp() }
        XCTAssertTrue(exception.exists)
        XCTAssertTrue(app.buttons["Stop asking every time: Production Postgres"].exists)
        for _ in 0..<5 where !app.staticTexts["Deploys only from the main branch."].isHittable {
            app.swipeUp()
        }
        XCTAssertTrue(app.staticTexts["Deploys only from the main branch."].exists)
    }

    /// "Remove access" asks first, naming the agent, the credential, and the Mac; an "only" item needs no
    /// Face ID, and the row says where it was removed.
    func testRemovingAnExceptionAsksFirst() {
        let app = launch(["-ApassyOpen", "agents", "-ApassyPreviewAgents", "list"])
        openAgent(app, mac: "MacBook Pro", agent: "Claude Code")
        XCTAssertTrue(app.navigationBars["Claude Code"].waitForExistence(timeout: 5))
        let remove = app.buttons["Remove access: Deploy key"]
        for _ in 0..<6 where !(remove.exists && remove.isHittable) { app.swipeUp() }
        remove.tap()
        let alert = app.alerts.firstMatch
        XCTAssertTrue(alert.waitForExistence(timeout: 5))
        XCTAssertTrue(alert.label.contains("Claude Code"))
        XCTAssertTrue(alert.label.contains("Deploy key"))
        XCTAssertTrue(alert.label.contains("MacBook Pro"))
        alert.buttons["Remove access"].tap()
        XCTAssertTrue(app.staticTexts["Access removed on MacBook Pro."].waitForExistence(timeout: 10))
        XCTAssertFalse(app.buttons["Remove access: Deploy key"].exists)
    }

    /// On a vault that is not selected, whose feed came after its keys were read, the action shows
    /// when its passphrase is behind Face ID (the preview passphrase stands in): the tap reads the
    /// keys again, then asks as usual, and the Mac removes it.
    func testRemovingOnAnotherVaultReadsItsKeysFirst() {
        let app = launch(["-ApassyOpen", "agents", "-ApassyPreviewAgents", "othervault"])
        XCTAssertTrue(app.navigationBars["Claude Code"].waitForExistence(timeout: 15))
        XCTAssertTrue(app.staticTexts["On MacBook Pro · Work"].waitForExistence(timeout: 5))
        let remove = app.buttons["Remove access: Deploy key"]
        for _ in 0..<6 where !(remove.exists && remove.isHittable) { app.swipeUp() }
        XCTAssertTrue(remove.exists)
        XCTAssertFalse(app.staticTexts["Select Work on this iPhone to change the rules of its agents."].exists)
        remove.tap()
        let alert = app.alerts.firstMatch
        XCTAssertTrue(alert.waitForExistence(timeout: 10))
        XCTAssertTrue(alert.label.contains("Deploy key"))
        alert.buttons["Remove access"].tap()
        XCTAssertTrue(app.staticTexts["Access removed on MacBook Pro."].waitForExistence(timeout: 10))
    }

    /// A Mac that has not reported for days says so and offers no removal.
    func testAStaleMacOffersNoRemoval() {
        let app = launch(["-ApassyOpen", "agents", "-ApassyPreviewAgents", "stale"])
        XCTAssertTrue(app.navigationBars["CI on GitHub"].waitForExistence(timeout: 15))
        XCTAssertTrue(app.staticTexts["Report over 24 hours old"].exists)
        XCTAssertTrue(app.staticTexts.matching(Self.starts("MacBook Pro has not reported since")).firstMatch.exists)
        let exception = app.staticTexts["Never: Stripe live key"]
        for _ in 0..<6 where !exception.isHittable { app.swipeUp() }
        XCTAssertTrue(exception.exists)
        XCTAssertFalse(app.buttons["Lift block: Stripe live key"].exists)
    }

    /// "Can access" of an "only these items" agent lists the rows of its Mac and says that access granted
    /// on the Mac is not shown.
    func testSeesSaysWhatTheMacLists() {
        let app = launch(["-ApassyOpen", "agents", "-ApassyPreviewAgents", "restricted"])
        XCTAssertTrue(app.navigationBars["Claude Code"].waitForExistence(timeout: 15))
        XCTAssertTrue(app.staticTexts["On MacBook Pro · Work"].exists)
        let footer = app.staticTexts.matching(
            NSPredicate(format: "label CONTAINS %@", "Listed for this agent on MacBook Pro.")
        ).firstMatch
        for _ in 0..<6 where !(footer.exists && footer.isHittable) { app.swipeUp() }
        XCTAssertTrue(footer.exists)
        XCTAssertTrue(footer.label.contains("Access granted on the Mac is not shown here."))
        XCTAssertFalse(app.staticTexts["None listed"].exists)
    }

    /// A settle that this iPhone cannot open is "not applied, or unknown", never "removed", and the
    /// row stays.
    func testAnUnopenableSettleIsNeverRemoved() {
        let app = launch([
            "-ApassyOpen", "agents", "-ApassyPreviewAgents", "unverified", "-ApassyPreviewAgentsScroll", "exceptions",
        ])
        XCTAssertTrue(app.navigationBars["Claude Code"].waitForExistence(timeout: 15))
        let line = app.staticTexts.matching(
            NSPredicate(format: "label CONTAINS %@", "Not applied, or unknown. Check the list on MacBook Pro.")
        ).firstMatch
        XCTAssertTrue(line.waitForExistence(timeout: 10))
        XCTAssertFalse(app.staticTexts["Access removed on MacBook Pro."].exists)
        XCTAssertTrue(app.buttons["Remove access: Cloudflare API (not on this iPhone)"].exists)
    }

    private static func starts(_ text: String) -> NSPredicate {
        NSPredicate(format: "label BEGINSWITH %@", text)
    }
}
