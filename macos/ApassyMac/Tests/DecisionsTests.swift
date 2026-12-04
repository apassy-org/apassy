import XCTest

/// Decisions: the answers to questions, connect requests, credential requests,
/// suggestions, and History.
final class DecisionsTests: ModelTestCase {
    override func setUp() async throws {
        try await super.setUp()
        try await openVault()
        app.place = .decisions
        await decisions.reload()
        try await until("the first decision is selected") { self.decisions.selection == "run:1" }
    }

    private func decision(_ id: String) throws -> Decision {
        try XCTUnwrap(decisions.openDecisions.first { $0.id == id }, "\(id) waits")
    }

    func testAllowOnceAsksTheCheckThenTheNextDecisionTakesTheSelection() async throws {
        XCTAssertEqual(decisions.badge, 5)
        await decisions.answer(try decision("run:1"), "once")
        let sent = await lastCall("decision_answer")
        XCTAssertEqual(sent?["answer"], "once")
        XCTAssertEqual(sent?["window"], .null)
        let check = try XCTUnwrap(app.state?.ownerCheck)
        XCTAssertFalse(check.question, "the main window shows the check")
        XCTAssertTrue(check.action.hasPrefix("Allow once"))
        XCTAssertNotNil(decisions.selectedDecision, "it waits until the check passes")

        await confirmOwnerCheck()
        try await until("the answer removes it") { !self.decisions.openDecisions.contains { $0.id == "run:1" } }
        XCTAssertEqual(decisions.selection, "run:2", "the next one takes its place")
        try await until("the badge") { self.decisions.badge == 4 }
    }

    func testDenyNeedsNoCheckAndSendsTheComment() async throws {
        await decisions.answer(try decision("run:2"), "deny", comment: "  not on main  ")
        let sent = await lastCall("decision_answer")
        XCTAssertEqual(sent?["comment"], "  not on main  ")
        XCTAssertNil(app.state?.ownerCheck)
        XCTAssertFalse(decisions.openDecisions.contains { $0.id == "run:2" })
        // An empty comment is not sent.
        await decisions.answer(try decision("run:1"), "deny", comment: "   ")
        let second = await lastCall("decision_answer")
        XCTAssertEqual(second?["comment"], .null)
    }

    func testStricterAnswersAndTheMainAnswer() async throws {
        let stripe = try decision("run:1")
        XCTAssertTrue(stripe.question?.answers.hasStricter == true)
        await decisions.answer(stripe, "never")
        XCTAssertNil(app.state?.ownerCheck, "a stricter answer needs no check")
        XCTAssertFalse(decisions.openDecisions.contains { $0.id == "run:1" })

        let github = try decision("run:2")
        let primary = try XCTUnwrap(github.question?.answers.primary)
        await decisions.answer(github, primary.answer)
        XCTAssertEqual(app.state?.ownerCheck?.action.contains("Allow Change in web-shop"), true)
        await app.runState("owner_check_cancel")
        XCTAssertTrue(decisions.openDecisions.contains { $0.id == "run:2" }, "a cancelled check answers nothing")
    }

    func testTheQuestionWindowAnswerShowsItsOwnCheck() async throws {
        await decisions.answer(try decision("run:2"), "once", window: true)
        let check = try XCTUnwrap(app.state?.ownerCheck)
        XCTAssertTrue(check.question)
        XCTAssertNil(app.windowOwnerCheck, "the main window does not show it")
        XCTAssertNotNil(decisions.windowCheck)
        XCTAssertFalse(app.mainWindowBusy == false && app.canLock == false, "Lock stays available")
        XCTAssertTrue(app.canLock)
        await confirmOwnerCheck()
        XCTAssertNil(app.state?.ownerCheck)
    }

    func testConnectRequestAllowAsksTheCheckDenyDoesNot() async throws {
        let connect = try decision("connect:demo-1")
        await decisions.connect(connect, allow: true)
        let sent = await lastCall("decision_connect")
        XCTAssertEqual(sent?["code"], "4F7-KQ2")
        XCTAssertNotNil(app.state?.ownerCheck)
        await app.runState("owner_check_cancel")
        await decisions.connect(connect, allow: false)
        XCTAssertFalse(decisions.openDecisions.contains { $0.id == connect.id })
    }

    func testCredentialRequestSaveWithAPasteAndWithFields() async throws {
        let resend = try decision("request:4")
        let detected = await decisions.detect("re_demo_not_a_real_key")
        XCTAssertEqual(detected?.count, 1)
        XCTAssertEqual(detected?.provider, "Resend")
        await decisions.answerRequest(resend, save: true, paste: "re_demo_not_a_real_key", folder: "work")
        var sent = await lastCall("decision_request")
        XCTAssertEqual(sent?["answer"], "save")
        XCTAssertEqual(sent?["paste"], "re_demo_not_a_real_key")
        XCTAssertEqual(sent?["values"], .null)
        XCTAssertEqual(sent?["folder"], "work")
        XCTAssertFalse(decisions.openDecisions.contains { $0.id == "request:4" })

        // A request with named fields sends the values in their order, no paste.
        let aws = try decision("request:6")
        await decisions.answerRequest(aws, save: true, values: ["AKIADEMO", "demo-secret"])
        sent = await lastCall("decision_request")
        XCTAssertEqual(sent?["values"], ["AKIADEMO", "demo-secret"])
        XCTAssertEqual(sent?["paste"], .null)
        XCTAssertEqual(sent?["folder"], .null)
    }

    func testCredentialRequestNotNowSendsNoValue() async throws {
        await decisions.answerRequest(try decision("request:4"), save: false, paste: "typed but not saved")
        let sent = await lastCall("decision_request")
        XCTAssertEqual(sent?["answer"], "not_now")
        XCTAssertEqual(sent?["paste"], .null)
    }

    func testSuggestionDevelopmentAsksTheCheck() async throws {
        let suggestion = try decision("suggestion:7")
        await decisions.suggestion(suggestion, "development")
        XCTAssertNotNil(app.state?.ownerCheck)
        await confirmOwnerCheck()
        try await until("answered") { !self.decisions.openDecisions.contains { $0.id == "suggestion:7" } }
    }

    func testHistorySwitchClearsTheSelectionAndShowsAPastDecision() async throws {
        XCTAssertNotNil(decisions.selection)
        decisions.mode = .history
        XCTAssertNil(decisions.selection, "the detail never shows a row of the other list")
        await decisions.reload()
        XCTAssertNil(decisions.selection, "History selects nothing by itself")

        decisions.selection = "past:102"
        try await until("the past decision") { self.decisions.past?.id == "102" }
        XCTAssertEqual(decisions.past?.denied, true)
        XCTAssertNil(decisions.selectedDecision)

        await decisions.setScope(filter: "denied")
        let scoped = await lastCall("decisions")
        XCTAssertEqual(scoped?["filter"], "denied")
        await decisions.setScope(agent: .some(nil))
        let all = await lastCall("decisions")
        XCTAssertEqual(all?["all_agents"], true)

        decisions.mode = .open
        XCTAssertNil(decisions.selection)
        XCTAssertNil(decisions.past)
        await decisions.reload()
        XCTAssertEqual(decisions.selection, "run:1", "Waiting selects its first decision again")
    }

    func testPastActionOpensTheCheck() async throws {
        decisions.mode = .history
        decisions.selection = "past:103"
        try await until("the past decision") { self.decisions.past?.past != nil }
        var opened = false
        await decisions.pastAct(row: 1, button: 0) { opened = true }
        XCTAssertNotNil(app.state?.ownerCheck)
        XCTAssertFalse(opened)
        XCTAssertNil(app.error)
        await app.runState("owner_check_cancel")
    }
}
