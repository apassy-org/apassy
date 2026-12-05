import XCTest

/// Decisions on screen: the countdown, the answers, Return, More Answers, and the
/// floating question window with its own owner check.
final class DecisionsUITests: UITestCase {
    private var countdown: XCUIElement {
        text(in: mainWindow.splitGroups.firstMatch, "ENDSWITH", "seconds left")
    }

    private func decision(_ title: String) -> XCUIElement {
        mainWindow.descendants(matching: .any)["decision.\(title)"].firstMatch
    }

    func testCountdownReturnMoreAnswersAndDeny() {
        launch(["-ApassyDemoPlace", "decisions"])
        let stripe = decision("Stripe live")
        XCTAssertTrue(stripe.waitForExistence(timeout: 5), "the production question waits")
        stripe.click()
        XCTAssertTrue(countdown.waitForExistence(timeout: 3), "the detail counts down")
        let first = countdown.value as? String
        XCTAssertNotNil(first)
        sleep(2)
        XCTAssertNotEqual(countdown.value as? String, first, "the countdown ticks")
        shot("decisions: production question")

        // Return is not an allow of a production action.
        app.typeKey(.return, modifierFlags: [])
        sleep(1)
        XCTAssertFalse(ownerCheckField(in: mainWindow).exists, "Return does not start an allow of a production action")
        XCTAssertTrue(stripe.exists)

        let more = mainWindow.menuButtons["More Answers"].firstMatch
        XCTAssertTrue(more.waitForExistence(timeout: 3))
        more.click()
        XCTAssertTrue(contextItem("Never for Claude Code").waitForExistence(timeout: 3), "More Answers opens")
        XCTAssertTrue(contextItem("Disconnect Claude Code…").exists)
        shot("decisions: more answers")
        app.typeKey(.escape, modifierFlags: [])

        mainWindow.buttons["Deny"].firstMatch.click()
        XCTAssertTrue(stripe.waitForNonExistence(timeout: 3), "Deny answers the question")
    }

    func testAllowOnceGoesThroughTheOwnerCheck() {
        launch(["-ApassyDemoPlace", "decisions"])
        let github = decision("GitHub deploy bot")
        XCTAssertTrue(github.waitForExistence(timeout: 5))
        github.click()
        let allow = mainWindow.buttons["Allow Once"].firstMatch
        XCTAssertTrue(allow.waitForExistence(timeout: 3))
        allow.click()
        passOwnerCheck(in: mainWindow)
        XCTAssertTrue(github.waitForNonExistence(timeout: 3), "Allow Once answers after the check")
    }

    func testFloatingQuestionWindowAndItsCheck() {
        launch(["-ApassyDemoQuestion"])
        XCTAssertTrue(questionWindow.waitForExistence(timeout: 5), "the question window opens")
        shot("question window")
        // It stays in front of the main window when the main window is clicked.
        mainWindow.click()
        XCTAssertTrue(questionWindow.isHittable, "the question window floats above the main window")

        // No field takes the focus at first; Add Comment opens one and focuses it.
        XCTAssertFalse(questionWindow.textFields.firstMatch.exists, "no comment field at first")
        questionWindow.links["Add Comment…"].click()
        let comment = questionWindow.textFields.firstMatch
        XCTAssertTrue(comment.waitForExistence(timeout: 3), "Add Comment opens the field")
        until("the comment field has the focus") { hasFocus(comment) }
        shot("question window: comment")

        questionWindow.buttons["Allow Once"].firstMatch.click()
        let field = questionWindow.secureTextFields.firstMatch
        XCTAssertTrue(field.waitForExistence(timeout: 3), "the check shows in the question window")
        XCTAssertFalse(ownerCheckField(in: mainWindow).exists, "not on the main window")
        until("the passphrase field has the focus") { hasFocus(field) }
        app.typeText("wrong\r")
        XCTAssertTrue(text(in: questionWindow, "BEGINSWITH", "The passphrase is wrong").waitForExistence(timeout: 3),
                      "a wrong passphrase says so")
        shot("question window: wrong passphrase")
        app.typeText("demo-passphrase\r")
        XCTAssertTrue(field.waitForNonExistence(timeout: 3), "the right one answers")
        shot("question window: next question")

        // Escape is Deny, as "Don't Allow" of a permission prompt: the last question goes.
        XCTAssertTrue(questionWindow.buttons["Allow Once"].firstMatch.waitForExistence(timeout: 3))
        app.typeKey(.escape, modifierFlags: [])
        XCTAssertTrue(questionWindow.waitForNonExistence(timeout: 5), "Escape denies the question, and the window closes")
    }

    func testContextMenuDenies() {
        launch(["-ApassyDemoPlace", "decisions"])
        let github = decision("GitHub deploy bot")
        XCTAssertTrue(github.waitForExistence(timeout: 5))
        github.rightClick()
        XCTAssertTrue(contextItem("Show Activity of Cursor").waitForExistence(timeout: 3))
        shot("decisions: row context menu")
        contextItem("Deny").click()
        XCTAssertTrue(github.waitForNonExistence(timeout: 3), "Deny in the context menu answers the question")
    }

    /// History: the list's Filter menu stays over the list, without a dead More Answers,
    /// and has History's filters.
    func testHistoryKeepsTheToolbar() {
        launch(["-ApassyDemoPlace", "decisions"])
        let filter = mainWindow.menuButtons["Filter"].firstMatch
        XCTAssertTrue(filter.waitForExistence(timeout: 5))
        let frame = filter.frame
        segment("History", in: mainWindow).click()
        let past = mainWindow.descendants(matching: .any).matching(NSPredicate(format: "identifier BEGINSWITH 'past.'")).firstMatch
        XCTAssertTrue(past.waitForExistence(timeout: 5), "History lists past decisions")
        past.click()
        sleep(1)
        XCTAssertEqual(filter.frame, frame, "Filter stays put on a History item")
        XCTAssertFalse(mainWindow.menuButtons["More Answers"].exists, "no More Answers for a past decision")
        shot("decisions: history item")

        filter.click()
        let denied = contextItem("Denied")
        XCTAssertTrue(denied.waitForExistence(timeout: 3), "the Filter menu has History's filters")
        denied.click()
        let deniedRow = mainWindow.descendants(matching: .any)["past.102"].firstMatch
        XCTAssertTrue(deniedRow.waitForExistence(timeout: 3), "the denied decision stays")
        XCTAssertFalse(mainWindow.descendants(matching: .any)["past.101"].exists, "an allowed decision goes")
    }
}
