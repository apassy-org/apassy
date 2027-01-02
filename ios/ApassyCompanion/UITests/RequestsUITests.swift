import XCTest

/// In-memory fixtures on a dedicated Simulator; this does not prove biometric or relay delivery.
@MainActor
final class RequestsUITests: XCTestCase {
    private func launch(_ arguments: [String] = []) -> XCUIApplication {
        continueAfterFailure = false
        let app = XCUIApplication()
        app.launchArguments = ["-ApassyPreviewVault", "-ApassyPreviewUnlocked", "-ApassyOpen", "decisions", "-ApassyPreviewDecisions", "list"] + arguments
        app.launch()
        XCTAssertTrue(app.buttons["Request options"].waitForExistence(timeout: 15))
        return app
    }

    /// A production request and a routine read both answer on the card; production asks for Face ID
    /// at each answer (IOS-07, `QuestionsModel.asksEveryTime`), which the Simulator cannot show.
    func testProductionAndRoutineReadsAnswerOnTheCard() {
        let app = launch()
        let production = app.buttons["Allow Stripe live"]
        XCTAssertTrue(production.waitForExistence(timeout: 10))
        XCTAssertTrue(app.buttons["Dismiss Stripe live"].exists)
        XCTAssertFalse(app.buttons["Review Stripe live"].exists)
        // The identifiers keep the names of the answers; these are the words that VoiceOver reads.
        XCTAssertEqual(production.label, "Allow once, Stripe live")
        XCTAssertEqual(app.buttons["Dismiss Stripe live"].label, "Deny, Stripe live")
        XCTAssertTrue(app.buttons["Deny with comment, Stripe live"].exists)
        let allow = app.buttons["Allow OpenAI API"]
        for _ in 0..<4 where !allow.isHittable { app.swipeUp() }
        XCTAssertTrue(allow.isHittable)
        XCTAssertFalse(app.staticTexts["Suggestions"].exists)
        XCTAssertTrue(app.staticTexts["Waiting · 2"].exists)
        attach(app, "native-waiting")
        allow.tap()
        let sent = app.staticTexts.matching(NSPredicate(format: "label == %@", "Allowed once · Waiting for Mac mini to confirm")).firstMatch
        XCTAssertTrue(sent.waitForExistence(timeout: 10))
        XCTAssertTrue(app.buttons["Done"].exists)
        XCTAssertFalse(app.buttons["Allow OpenAI API"].exists)
        XCTAssertTrue(app.staticTexts["Waiting · 1"].exists, "An answered card is not counted")
        attach(app, "native-sent-unconfirmed")
    }

    /// One list, as on the Mac: the cards, then the history by day. The history has a row for each
    /// question that waits; the list shows the card only.
    func testWaitingAndHistoryAreOneListAndShowEachRequestOnce() {
        let app = launch()
        XCTAssertEqual(app.segmentedControls.count, 0)
        XCTAssertTrue(app.buttons["Allow Stripe live"].waitForExistence(timeout: 10))
        let bar = app.navigationBars.firstMatch
        XCTAssertFalse(bar.staticTexts["Requests"].exists)
        XCTAssertLessThanOrEqual(bar.frame.height, 64, "The root navigation bar must stay compact")
        let refresh = bar.buttons["Refresh"]
        XCTAssertTrue(refresh.exists)
        XCTAssertGreaterThanOrEqual(refresh.frame.width, 43.5, "The target of Refresh: \(refresh.frame)")
        // The bar of iOS makes each of its items 36 points high; Apple asks for 28 at least.
        XCTAssertGreaterThanOrEqual(refresh.frame.height, 36, "The target of Refresh: \(refresh.frame)")
        XCTAssertLessThan(refresh.frame.maxX, bar.buttons["Request options"].frame.minX)
        refresh.tap()
        XCTAssertTrue(refresh.wait(for: \.isEnabled, toEqual: true, timeout: 15), "The refresh must end")
        XCTAssertTrue(app.buttons["Allow Stripe live"].waitForExistence(timeout: 5))
        let initialBar = bar.frame
        attach(app, "one-list-waiting")
        app.stepDown(to: historyRow(app, "GitHub read token"))
        XCTAssertTrue(historyRow(app, "GitHub read token").exists)
        XCTAssertTrue(app.staticTexts["Today"].exists || app.staticTexts["Yesterday"].exists)
        XCTAssertFalse(app.button(containing: "Stripe live", "No decision confirmed").exists)
        XCTAssertFalse(app.button(containing: "OpenAI API", "No decision confirmed").exists)
        app.stepDown(to: historyRow(app, "Resend key"))
        XCTAssertTrue(historyRow(app, "Resend key").exists)
        XCTAssertFalse(app.button(containing: "No decision confirmed").exists)
        XCTAssertEqual(bar.frame.minY, initialBar.minY, accuracy: 1)
        XCTAssertEqual(bar.frame.height, initialBar.height, accuracy: 1)
        attach(app, "one-list-earlier-day")
    }

    func testNothingWaitsStaysAboveTheHistory() {
        let app = launch(["-ApassyPreviewDecisions", "history"])
        let nothing = app.staticTexts["No requests waiting"]
        XCTAssertTrue(nothing.waitForExistence(timeout: 10))
        let row = historyRow(app, "GitHub read token")
        XCTAssertTrue(row.waitForExistence(timeout: 5))
        XCTAssertLessThan(nothing.frame.maxY, row.frame.minY)
        XCTAssertFalse(app.buttons["View History"].exists)
        attach(app, "one-list-nothing-waits")
    }

    func testHistorySearchReadOnlyDetailAndClear() {
        let app = launch()
        let approved = historyRow(app, "GitHub read token")
        let unknown = historyRow(app, "Deploy token")
        app.stepDown(to: approved)
        XCTAssertTrue(approved.exists)
        attach(app, "native-history")
        approved.tap()
        XCTAssertTrue(app.navigationBars["Request history"].waitForExistence(timeout: 5))
        XCTAssertTrue(app.staticTexts["Allowed once"].exists)
        XCTAssertTrue(app.descendants(matching: .any).matching(NSPredicate(format: "label CONTAINS %@", "Execution")).firstMatch.exists)
        XCTAssertFalse(app.buttons["Allow Once"].exists)
        attach(app, "native-history-detail")
        app.navigationBars.buttons.firstMatch.tap()
        choose(app, "Allowed")
        let activeFilter = app.buttons["Remove filter Allowed"]
        XCTAssertTrue(activeFilter.waitForExistence(timeout: 5), "An active filter stays visible")
        XCTAssertTrue(app.staticTexts["2 more requests outside this filter"].exists)
        XCTAssertTrue(approved.waitForExistence(timeout: 5))
        XCTAssertFalse(unknown.exists)
        choose(app, "All")
        XCTAssertTrue(activeFilter.waitForNonExistence(timeout: 5))
        let search = openSearch(app)
        search.typeText("Deploy")
        XCTAssertTrue(unknown.waitForExistence(timeout: 5))
        XCTAssertFalse(approved.exists)
        XCTAssertTrue(app.staticTexts["2 more requests outside this filter"].exists)
        search.typeText("\n")
        unknown.tap()
        XCTAssertTrue(app.staticTexts["Not confirmed"].waitForExistence(timeout: 5))
        XCTAssertFalse(app.staticTexts["Denied"].exists)
        attach(app, "native-history-unconfirmed")
        app.navigationBars.buttons.firstMatch.tap()
        app.buttons["library.search.done"].tap()
        XCTAssertTrue(search.waitForNonExistence(timeout: 5))
        choose(app, "Clear Personal History")
        let clear = app.buttons["Clear History"].firstMatch
        XCTAssertTrue(clear.waitForExistence(timeout: 5))
        clear.tap()
        XCTAssertTrue(app.buttons["Allow Stripe live"].waitForExistence(timeout: 5), "What waits stays")
        // The first row of the history: a longer way could pass it, and a lazy list then drops it.
        app.stepDown(to: approved, steps: 5)
        XCTAssertTrue(unknown.waitForNonExistence(timeout: 5))
        XCTAssertFalse(approved.exists)
    }

    /// Every kind of filter says what waits outside it, and one tap clears them all.
    func testShowAllClearsEveryFilter() {
        let app = launch()
        XCTAssertTrue(app.buttons["Allow Stripe live"].waitForExistence(timeout: 10))
        choose(app, "Denied")
        let search = openSearch(app)
        search.typeText("Mailgun\n")
        XCTAssertTrue(historyRow(app, "Mailgun key").waitForExistence(timeout: 5))
        XCTAssertFalse(app.buttons["Allow Stripe live"].exists)
        XCTAssertTrue(app.staticTexts["2 more requests outside this filter"].exists)
        app.buttons["Show All"].tap()
        XCTAssertTrue(app.buttons["Allow Stripe live"].waitForExistence(timeout: 5))
        XCTAssertFalse(app.buttons["Remove filter Denied"].exists)
        XCTAssertFalse(search.exists)
        choose(app, "Waiting")
        XCTAssertTrue(app.buttons["Remove filter Waiting"].waitForExistence(timeout: 5))
        XCTAssertTrue(app.buttons["Allow Stripe live"].exists)
        // The first row of the history: a longer way could pass it, and a lazy list then drops it.
        app.stepDown(to: historyRow(app, "GitHub read token"), steps: 5)
        XCTAssertFalse(historyRow(app, "GitHub read token").exists)
    }

    /// A vault filter changes what shows, never what waits: the list says how many requests are outside
    /// it and brings them back.
    func testVaultFilterNeverHidesThatOtherRequestsWait() {
        let app = launch(["-ApassyPreviewDecisions", "vaults"])
        let personal = app.buttons["Allow Stripe live"]
        let work = app.buttons["Allow Cloudflare API"]
        XCTAssertTrue(personal.waitForExistence(timeout: 10))
        XCTAssertTrue(work.waitForExistence(timeout: 10))
        app.buttons["Request options"].tap()
        // The Vault tab has the same first word as the submenu.
        let tabs = app.tabBars.firstMatch.frame
        let matches = app.buttons.matching(NSPredicate(format: "label BEGINSWITH %@", "Vault"))
        var submenu: XCUIElement?
        for _ in 0..<10 where submenu == nil {
            submenu = matches.allElementsBoundByIndex.first { $0.isHittable && !$0.frame.intersects(tabs) }
            if submenu == nil { _ = app.buttons["requests.never"].waitForExistence(timeout: 0.5) }
        }
        guard let vaults = submenu else { return XCTFail("Request options must offer the vault filter") }
        vaults.tap()
        let choice = app.buttons["Work"]
        XCTAssertTrue(choice.waitForExistence(timeout: 5))
        choice.tap()
        XCTAssertTrue(app.buttons["Remove filter Work"].waitForExistence(timeout: 5))
        XCTAssertTrue(work.exists)
        XCTAssertFalse(personal.exists)
        XCTAssertTrue(app.staticTexts["2 more requests outside this filter"].exists)
        attach(app, "requests-vault-filter")
        let showAll = app.buttons["Show All"]
        app.scroll(to: showAll)
        showAll.tap()
        XCTAssertTrue(personal.waitForExistence(timeout: 5))
        XCTAssertFalse(app.buttons["Remove filter Work"].exists)
    }

    func testListRetainsSearchWhenSwitchingTabs() {
        let app = launch()
        let search = openSearch(app)
        search.typeText("GitHub\n")
        app.tabBars.buttons["Vault"].tap()
        XCTAssertTrue(app.tabBars.buttons["Vault"].isSelected)
        app.tabBars.buttons["Requests"].tap()
        XCTAssertTrue(search.waitForExistence(timeout: 5))
        XCTAssertEqual(search.value as? String, "GitHub")
        XCTAssertTrue(historyRow(app, "GitHub read token").exists)
    }

    func testAccessibilityTextKeepsActionsReachable() {
        let app = launch(["-UIPreferredContentSizeCategoryName", "UICTContentSizeCategoryAccessibilityXXXL"])
        let allow = app.buttons["Allow Stripe live"]
        // A full-screen fling can skip both stacked actions at accessibility sizes.
        let start = app.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.70))
        let end = app.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.52))
        // The request with the shortest time left is first, so this card is the second one.
        for _ in 0..<50 {
            if app.canTap(allow) { break }
            start.press(forDuration: 0.1, thenDragTo: end)
        }
        attach(app, "native-accessibility-text")
        XCTAssertTrue(allow.isHittable)
        XCTAssertGreaterThanOrEqual(allow.frame.height, 44)
        let deny = app.buttons["Dismiss Stripe live"]
        XCTAssertTrue(deny.isHittable)
        XCTAssertGreaterThanOrEqual(deny.frame.height, 44)
    }

    private func accessDetail(_ app: XCUIApplication) {
        let row=app.buttons.matching(NSPredicate(format:"label CONTAINS %@", "Synthetic API key")).firstMatch
        app.stepDown(to: row)
        XCTAssertTrue(row.waitForExistence(timeout:10));row.tap()
        XCTAssertTrue(app.navigationBars["Access request"].waitForExistence(timeout:5))
    }
    private func accessActions(_ app: XCUIApplication) {
        app.stepDown(to: app.buttons["access.deny"])
        XCTAssertTrue(app.buttons["access.deny"].isHittable)
    }
    func testAccessDenyIsSeparateFromExecutionAndHistoryIsReadOnly() {
        let app=launch(["-ApassyPreviewDecisions","access"])
        accessDetail(app)
        XCTAssertTrue(app.buttons["access.deny"].isHittable, "the answer shows without a scroll")
        attach(app,"iphone-access-card")
        XCTAssertTrue(app.staticTexts["Read data"].exists)
        // One row has every host with its port, and says that the key works only there.
        let hosts=app.anything(containing:"api.example.test:8443","xn--bcher-kva.example","only these 3 hosts")
        XCTAssertTrue(hosts.exists)
        XCTAssertTrue(app.staticTexts["Synthetic Codex agent says"].exists)
        // What the approval covers, and until when, is not behind Details.
        let scope=app.anything(containing:"Allow once covers","One attempt before","only to the hosts above")
        XCTAssertTrue(scope.exists)
        XCTAssertLessThan(scope.frame.maxY,app.buttons["access.allow-once"].frame.minY)
        XCTAssertEqual(app.buttons["access.deny"].frame.size,app.buttons["access.allow-once"].frame.size)
        // The folder and the variable are one tap away.
        XCTAssertFalse(app.anything(containing:"API_TOKEN").exists)
        let details=app.buttons["Details"]
        for _ in 0..<5 where !app.canTap(details) {app.swipeUp()}
        details.tap()
        XCTAssertTrue(app.anything(containing:"Variable","API_TOKEN").waitForExistence(timeout:5))
        attach(app,"iphone-access-details")
        accessActions(app)
        XCTAssertGreaterThanOrEqual(app.buttons["access.deny"].frame.height,44)
        XCTAssertTrue(app.buttons["access.allow-once"].exists)
        XCTAssertFalse(app.buttons["Always allow"].exists)
        app.buttons["access.deny"].tap()
        // The receipt shows under the headline, above the details that the page is scrolled to.
        let answered=app.staticTexts["Answered on Synthetic iPhone"]
        for _ in 0..<4 where !answered.waitForExistence(timeout:3) {app.swipeDown()}
        XCTAssertTrue(answered.exists)
        XCTAssertFalse(app.buttons["access.allow-once"].exists)
        attach(app,"iphone-access-denied")
        app.navigationBars.buttons.firstMatch.tap()
        // The answered request is a history row now, and no card.
        let saved=historyRow(app, "Synthetic API key")
        app.stepDown(to: saved)
        XCTAssertTrue(saved.waitForExistence(timeout:5))
        XCTAssertFalse(app.buttons["access.request.81"].exists)
        saved.tap()
        XCTAssertTrue(app.navigationBars["Access consent history"].waitForExistence(timeout:5))
        XCTAssertFalse(app.buttons["access.allow-once"].exists)
        XCTAssertFalse(app.buttons["access.deny"].exists)
        attach(app,"iphone-access-history")
    }
    func testAccessFaceIDStateCancellationAndFreshRetry() {
        let app=launch(["-ApassyPreviewDecisions","access"])
        accessDetail(app);accessActions(app)
        app.buttons["access.allow-once"].tap()
        let cancel=app.buttons["Cancel Face ID"]
        XCTAssertTrue(cancel.waitForExistence(timeout:5))
        attach(app,"iphone-face-id-fixture-pending")
        cancel.tap()
        XCTAssertTrue(app.staticTexts["The check was cancelled. Nothing was sent."].waitForExistence(timeout:5))
        app.buttons["access.allow-once"].tap()
        XCTAssertTrue(app.staticTexts["Answered on Synthetic iPhone"].waitForExistence(timeout:15))
        attach(app,"iphone-access-allowed-once")
    }
    func testAccessExpiryAndAccessibilitySizeDisableControls() {
        let app=launch(["-ApassyPreviewDecisions","access-expiry","-UIPreferredContentSizeCategoryName","UICTContentSizeCategoryAccessibilityXXXL"])
        // The request ends after five seconds, and its card then moves below the open ones. Scroll after that.
        let expired=app.buttons.matching(NSPredicate(format:"label CONTAINS %@ AND label CONTAINS %@", "Synthetic API key", "Access expired")).firstMatch
        XCTAssertTrue(expired.waitForExistence(timeout:20))
        accessDetail(app);accessActions(app)
        XCTAssertTrue(app.staticTexts["Access expired"].exists)
        XCTAssertFalse(app.buttons["access.deny"].isEnabled)
        XCTAssertFalse(app.buttons["access.allow-once"].isEnabled)
        guard ReviewPictures.areOn else { return }
        // iOS has no launch argument for the appearance: `-AppleInterfaceStyle` is one of macOS.
        XCTAssertTrue(app.setAppearance(dark: true), "The picture must be dark, as its name says")
        attach(app,"iphone-access-expired-accessibility-dark")
    }

    /// A card with Allow once has every fact that its page has: the effect, the key, the destination,
    /// the reason of Apassy, the reason of the agent, and the command.
    func testCardSaysWhatThePageSays() {
        let app = launch()
        let stripe = app.button(
            containing: "Read live data", "This is a production key", "production key", "api.stripe.com",
            "Claude Code says: List the last payouts.", "stripe payouts list --limit 10")
        XCTAssertTrue(stripe.waitForExistence(timeout: 10))
        XCTAssertTrue(
            app.button(
                containing: "Read data", "Codex has not used OpenAI API", "not a production key", "Destination unknown",
                "Codex gave no reason.", "git status --short"
            ).exists)
        app.button(containing: "OpenAI API", "git status").tap()
        let deny = app.buttons["Deny"]
        XCTAssertTrue(deny.waitForExistence(timeout: 5))
        XCTAssertTrue(app.anything(containing: "Destination unknown").exists)
        XCTAssertEqual(deny.frame.size, app.button(containing: "Allow once").frame.size, "Deny is as large as Allow")
        app.goBack()
        let denyStripe = app.buttons["Dismiss Stripe live"]
        app.stepDown(to: denyStripe)
        denyStripe.tap()
        XCTAssertTrue(app.staticTexts["Denied · Waiting for Mac mini to confirm"].waitForExistence(timeout: 10))
    }

    /// One access request through the relay is one waiting request, and none after the answer.
    func testOneAccessRequestIsCountedUntilItsAnswer() {
        let app = launch(["-ApassyPreviewDecisions", "access-only"])
        XCTAssertTrue(app.staticTexts["Waiting · 1"].waitForExistence(timeout: 10))
        attach(app, "one-access-request-badge")
        accessDetail(app)
        app.buttons["access.deny"].tap()
        XCTAssertTrue(app.staticTexts["Answered on Synthetic iPhone"].waitForExistence(timeout: 10))
        app.navigationBars.buttons.firstMatch.tap()
        XCTAssertTrue(app.staticTexts["No requests waiting"].waitForExistence(timeout: 10))
    }

    func testRiskOfAnAccessRequestShowsBeforeTheAnswers() {
        let app = launch(["-ApassyPreviewDecisions", "access-risk"])
        accessDetail(app)
        XCTAssertTrue(app.staticTexts["Delete live data"].exists)
        XCTAssertTrue(app.anything(containing: "Synthetic API key", "the command gets the key").exists)
        XCTAssertTrue(app.anything(containing: "not limited to these 3 hosts").exists)
        XCTAssertTrue(app.anything(containing: "do not limit where it can send it").exists)
        attach(app, "iphone-access-risk")
    }

    /// A weaker declaration: the change, the reason, and the loss of saved answers are above the
    /// answers without a scroll, and the card says them too.
    func testDeclarationShowsTheLossBeforeTheAnswers() {
        let app = launch(["-ApassyPreviewDecisions", "declaration"])
        let card = app.button(
            containing: "Less protection", "Production", "Development", "The token is only for", "Answers you saved")
        app.stepDown(to: card)
        XCTAssertTrue(card.waitForExistence(timeout: 10))
        card.tap()
        let approve = app.buttons["declaration.approve"]
        XCTAssertTrue(approve.waitForExistence(timeout: 5))
        XCTAssertTrue(approve.isHittable, "The facts of this request fit above the answers")
        XCTAssertTrue(app.staticTexts["Less protection"].exists)
        for fact in ["from Production to Development", "Answers you saved for this credential are removed.", "The token is only for"] {
            let text = app.anything(containing: fact)
            XCTAssertTrue(text.exists, fact)
            XCTAssertLessThanOrEqual(text.frame.maxY, approve.frame.minY, fact)
        }
        XCTAssertEqual(app.buttons["declaration.deny"].frame.size, approve.frame.size)
        attach(app, "iphone-declaration")
    }

    func testConnectAndCredentialRequestsOfTheFixtures() {
        var app = launch(["-ApassyPreviewDecisions", "connect"])
        let connect = app.button(containing: "Grok Bot wants to connect", "K7Q-4MD", "Returns to grok.example")
        app.stepDown(to: connect)
        XCTAssertTrue(connect.waitForExistence(timeout: 10))
        attach(app, "iphone-connect-card")
        app = launch(["-ApassyPreviewDecisions", "credential"])
        let credential = app.button(containing: "Synthetic OAuth client", "Asks you for this credential")
        app.stepDown(to: credential)
        credential.tap()
        XCTAssertTrue(app.buttons["credential.save"].waitForExistence(timeout: 5))
        XCTAssertFalse(app.buttons["credential.save"].isEnabled)
        XCTAssertTrue(app.buttons["credential.dismiss"].isEnabled)
    }

    private func attach(_ app: XCUIApplication, _ name: String) { keepScreenshot(app, name) }

    /// A row of the history, by its credential.
    private func historyRow(_ app: XCUIApplication, _ title: String) -> XCUIElement {
        app.buttons.matching(NSPredicate(format: "label CONTAINS %@", title)).firstMatch
    }

    /// Choose an entry of the one options menu.
    private func choose(_ app: XCUIApplication, _ entry: String) {
        app.buttons["Request options"].tap()
        let button = app.buttons[entry]
        XCTAssertTrue(button.waitForExistence(timeout: 5), entry)
        button.tap()
    }

    /// The search field, with the keyboard.
    private func openSearch(_ app: XCUIApplication) -> XCUIElement {
        choose(app, "Search Requests")
        let field = app.librarySearchField
        XCTAssertTrue(field.waitForExistence(timeout: 5))
        field.tap()
        return field
    }
}
