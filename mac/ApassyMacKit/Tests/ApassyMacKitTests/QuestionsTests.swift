import Foundation
import LocalAuthentication
import Testing
@testable import ApassyMacKit

private func fixture(
    id: UInt64? = nil, view: String? = nil, production: Bool = false, action: String? = nil,
    scopes: [String]? = nil
) throws -> Question {
    let response = try #require(loadS2Fixtures()["questions_in_project"]?["response"] as? [String: Any])
    let result = try #require(response["result"] as? [String: Any])
    let questions = try #require(result["questions"] as? [[String: Any]])
    var question = try #require(questions.first)
    if let id { question["id"] = id }
    if let view { question["view"] = view }
    if let action { question["action"] = action }
    question["production"] = production
    question["count"] = 3
    var answers = try #require(question["answers"] as? [String: Any])
    var inProject = try #require(answers["in_project"] as? [String: Any])
    inProject["production"] = production
    if let scopes { inProject["scopes"] = scopes }
    answers["in_project"] = inProject
    question["answers"] = answers
    return try JSONDecoder().decode(Question.self, from: JSONSerialization.data(withJSONObject: question))
}

private func check(
    _ overrides: [String: Any] = [:]
) throws -> OwnerCheck {
    let callback = try #require(loadS2Fixtures()["check"]?["callback"] as? [String: Any])
    let data = try JSONSerialization.data(withJSONObject: callback.merging(overrides) { _, value in value })
    guard case .check(let check) = try JSONDecoder().decode(OwnerCheckEvent.self, from: data) else {
        throw CoreError.invalidInput
    }
    return check
}

@Test func readsS2FixtureAndKeepsReturnOffForProductionAndDelete() throws {
    let question = try fixture()
    #expect(question.queueLabel == "1 of 3")
    #expect(question.allowsReturn)
    #expect(question.action == "change")
    #expect(question.reason == "Other")
    #expect(question.why.isEmpty)
    #expect(question.answers.inProject?.scopes == [.untilLock, .day, .always])
    #expect(try !fixture(production: true).allowsReturn)
    #expect(try !fixture(action: "delete").allowsReturn)
}

@Test func trayWaitsForCoreAfterTheCurrentTouchCheckPasses() throws {
    let question = try fixture()
    let check = try check()
    var tray = TrayMachine()
    tray.show(question)
    tray.begin(.once, automatic: true)
    tray.bind(check.attempt)
    let accepted = tray.handle(.check(check))
    #expect(accepted)
    #expect(tray.state == .answers)
    let stalePassAccepted = tray.finish("old-check", outcome: .passed)
    #expect(!stalePassAccepted)
    #expect(tray.check == check)
    let passAccepted = tray.finish(check.checkID, outcome: .passed)
    #expect(passAccepted)
    #expect(tray.state == .waitingCore)
    let duplicatePassAccepted = tray.finish(check.checkID, outcome: .passed)
    #expect(!duplicatePassAccepted)
    let foreignSuccessAccepted = tray.update(QuestionAttempt(id: 100, question: question.id, answer: .once, state: .success, message: nil))
    #expect(!foreignSuccessAccepted)
    #expect(tray.state == .waitingCore)
    let successAccepted = tray.update(QuestionAttempt(id: check.attempt, question: question.id, answer: .once, state: .success, message: nil))
    #expect(successAccepted)
    #expect(tray.state == .success(.once))
}

@Test func onlyAWaitingAutomaticTouchTakesThePlaceOfAllow() throws {
    let question = try fixture()
    let retry = try check(["check_id": "22222222222222222222222222222222", "error": "touch_id_failed"])
    let check = try check()
    let passphrase = OwnerCheck(
        checkID: "33333333333333333333333333333333", attempt: check.attempt, question: question.id,
        method: .passphrase, title: check.title, reason: check.reason, fresh: true,
        allowPassphrase: false, error: nil
    )
    var automatic = TrayMachine()
    automatic.show(question)
    automatic.begin(.once, automatic: true)
    automatic.bind(check.attempt)
    #expect(automatic.automaticTouch == nil)
    automatic.handle(.check(check))
    #expect(automatic.state == .answers)
    #expect(automatic.automaticTouch == check)
    automatic.finish(check.checkID, outcome: .passed)
    #expect(automatic.automaticTouch == nil)

    // A failed or cancelled automatic check gives Allow back.
    automatic.show(question)
    automatic.begin(.once, automatic: true)
    automatic.bind(check.attempt)
    automatic.handle(.check(check))
    automatic.finish(check.checkID, outcome: .cancelled)
    automatic.update(QuestionAttempt(id: check.attempt, question: question.id, answer: .once, state: .failed, message: nil))
    #expect(automatic.state == .answers)
    #expect(automatic.automaticTouch == nil)

    // A retry after a Touch ID error shows the owner check strip, not the answers.
    automatic.begin(.once, automatic: true)
    automatic.bind(retry.attempt)
    automatic.handle(.check(retry))
    #expect(automatic.state == .touch(retry))
    #expect(automatic.automaticTouch == nil)

    // An explicit Allow shows the strip.
    var explicit = TrayMachine()
    explicit.show(question)
    explicit.begin(.once, automatic: false)
    explicit.bind(check.attempt)
    explicit.handle(.check(check))
    #expect(explicit.state == .touch(check))
    #expect(explicit.automaticTouch == nil)

    // An automatic passphrase check is not a touch.
    var typed = TrayMachine()
    typed.show(question)
    typed.begin(.once, automatic: true)
    typed.bind(passphrase.attempt)
    typed.handle(.check(passphrase))
    #expect(typed.automaticTouch == nil)
}

@Test func requestPanelTakesKeyFocusOnceForTheShownAutomaticTouch() throws {
    let question = try fixture()
    let first = try check()
    let next = try check(["check_id": "22222222222222222222222222222222"])
    let retry = try check(["check_id": "33333333333333333333333333333333", "error": "touch_id_failed"])
    let passphrase = OwnerCheck(
        checkID: "44444444444444444444444444444444", attempt: first.attempt, question: question.id,
        method: .passphrase, title: first.title, reason: first.reason, fresh: true,
        allowPassphrase: false, error: nil
    )
    var focus = RequestPanelTouchFocus()

    // Keep the mutating call outside the #expect macro.
    func takesFocus(_ check: OwnerCheck?, visible: Bool = true, isKey: Bool = false) -> Bool {
        focus.shouldFocus(check, shown: question.id, current: question.id, visible: visible, isKey: isKey)
    }

    // No check, a hidden panel, or a check for another or a replaced request takes no focus.
    #expect(!takesFocus(nil))
    #expect(!takesFocus(first, visible: false))
    #expect(!takesFocus(passphrase))
    #expect(!takesFocus(retry))
    let other = question.id + 1
    let wrong = focus.shouldFocus(first, shown: other, current: other, visible: true, isKey: false)
    let stale = focus.shouldFocus(first, shown: question.id, current: other, visible: true, isKey: false)
    let hidden = focus.shouldFocus(first, shown: nil, current: question.id, visible: true, isKey: false)
    #expect(!wrong)
    #expect(!stale)
    #expect(!hidden)

    // Moving to another app must not cause the same check to take focus again.
    #expect(takesFocus(first))
    #expect(!takesFocus(first))

    // A panel that is already key needs no focus, and does not take it later for the same check.
    #expect(!takesFocus(next, isKey: true))
    #expect(!takesFocus(next))

    // After the controller stops, the same check can take focus again.
    focus.reset()
    #expect(takesFocus(next))
}

@Test func trayShowsTouchErrorThenPassphraseAndCancel() throws {
    let question = try fixture()
    let retry = try check(["check_id": "22222222222222222222222222222222", "error": "touch_id_failed"])
    let check = try check()
    var tray = TrayMachine()
    tray.show(question)
    tray.begin(.once, automatic: false)
    tray.bind(check.attempt)
    let accepted = tray.handle(.check(check))
    #expect(accepted)
    #expect(tray.state == .touch(check))
    let failureAccepted = tray.finish(check.checkID, outcome: .failed)
    #expect(failureAccepted)

    let retryAccepted = tray.handle(.check(retry))
    #expect(retryAccepted)
    #expect(tray.state == .touch(retry))
    let fallbackAccepted = tray.finish(retry.checkID, outcome: .usePassphrase)
    #expect(fallbackAccepted)

    let passphrase = OwnerCheck(
        checkID: "33333333333333333333333333333333", attempt: check.attempt, question: question.id,
        method: .passphrase, title: check.title, reason: check.reason, fresh: true,
        allowPassphrase: false, error: nil
    )
    let passphraseAccepted = tray.handle(.check(passphrase))
    #expect(passphraseAccepted)
    #expect(tray.state == .passphrase(passphrase))
    let cancelAccepted = tray.handle(.cancel(passphrase.checkID))
    #expect(cancelAccepted)
    let latePassphraseAccepted = tray.finish(passphrase.checkID, outcome: .passphrase)
    #expect(!latePassphraseAccepted)
    let failureSettled = tray.update(QuestionAttempt(id: check.attempt, question: question.id, answer: .once, state: .failed, message: nil))
    #expect(failureSettled)
    #expect(tray.state == .answers)
}

@Test func requestPanelUsesTheMenuBarOnThePointerScreen() {
    let main = RequestPanelPosition.Screen(
        frame: CGRect(x: 0, y: 0, width: 1440, height: 900), menuBarBottom: 876
    )
    let left = RequestPanelPosition.Screen(
        frame: CGRect(x: -1280, y: 60, width: 1280, height: 800), menuBarBottom: 836
    )
    let panel = CGSize(width: DS.panel, height: 160)
    #expect(RequestPanelPosition.origin(
        panel: panel, pointer: CGPoint(x: -10, y: 400), screens: [main, left], fallback: main
    ) == CGPoint(x: -890, y: 660))
    #expect(RequestPanelPosition.origin(
        panel: panel, pointer: CGPoint(x: -10, y: 0), screens: [main, left], fallback: main
    ) == CGPoint(x: 470, y: 700))
}

@MainActor
private final class FakeLAContext: LAContextProtocol {
    var touchIDAuthenticationAllowableReuseDuration: Double = 60
    var localizedFallbackTitle: String?
    var invalidations = 0
    var evaluations = 0
    var reply: (@Sendable (Bool, (any Error)?) -> Void)?

    func canEvaluatePolicy(_ policy: LAPolicy, error: NSErrorPointer) -> Bool {
        #expect(policy == .deviceOwnerAuthenticationWithBiometrics)
        return true
    }

    func evaluatePolicy(
        _ policy: LAPolicy, localizedReason: String, reply: @escaping @Sendable (Bool, (any Error)?) -> Void
    ) {
        evaluations += 1
        self.reply = reply
    }

    func invalidate() { invalidations += 1 }
}

@MainActor
private func until(_ condition: @MainActor () async -> Bool) async throws {
    let deadline = ContinuousClock.now.advanced(by: .seconds(2))
    while await !condition(), ContinuousClock.now < deadline {
        try await Task.sleep(for: .milliseconds(5))
    }
    let met = await condition()
    try #require(met)
}

@MainActor
private func model(_ transport: FakeTransport, inlineUnlock: Bool = false) async -> QuestionsModel {
    let model = QuestionsModel(core: MacCore(transport: transport), hasInlineTouchIDUnlock: inlineUnlock)
    model.start()
    await model.load()
    return model
}

@Test @MainActor func cancelEventInvalidatesTheContextAndIgnoresItsLateReply() async throws {
    let transport = FakeTransport(questions: .answers)
    let model = await model(transport)
    defer { model.stop() }
    await model.panelDidShow()
    try await until { model.tray.check != nil }
    let check = try #require(model.tray.check)
    let auth = FakeLAContext()
    let lease = TouchCheckLease(checkID: check.checkID, context: auth)
    #expect(model.attachTouch(lease, checkID: check.checkID))
    lease.start(reason: check.reason) { _, _ in Issue.record("A cancelled check returned a reply.") }
    #expect(auth.touchIDAuthenticationAllowableReuseDuration == 0)
    #expect(auth.localizedFallbackTitle == "")
    #expect(auth.evaluations == 1)

    model.handle(.cancel("old-check"))
    #expect(auth.invalidations == 0)
    model.handle(.cancel(check.checkID))
    #expect(auth.invalidations == 1)
    #expect(model.tray.state == .waitingCore)
    await transport.simulateClose(try #require(check.question))
    try await until { auth.invalidations == 1 }
    auth.reply?(true, nil)
    await Task.yield()
    await model.finishTouch(check.checkID, outcome: .passed)
    await model.load()
    if case .closed(let closed) = model.tray.state {
        #expect(closed.kind == .answeredElsewhere)
    } else {
        Issue.record("The request must show its closed state.")
    }
}

@Test @MainActor func laterKeepsTheQueueAndSummonSelectsTheRequestedRow() async throws {
    let transport = FakeTransport(questions: .queue)
    let model = await model(transport)
    defer { model.stop() }
    #expect(model.question?.queueLabel == "1 of 3")
    await model.panelDidShow()
    try await until { model.tray.check != nil }
    await model.later()
    #expect(model.question == nil)
    #expect(model.waiting.count == 3)
    await model.summon(id: 2)
    #expect(model.question?.queueLabel == "2 of 3")
    await model.panelDidShow()
    try await until { model.tray.check?.question == 2 }
}

@Test @MainActor func unlockKeepsTheQuestionThenStartsItsOwnerCheck() async throws {
    let transport = FakeTransport(questions: .locked)
    let model = await model(transport, inlineUnlock: true)
    defer { model.stop() }
    let id = try #require(model.question?.id)
    #expect(model.tray.state == .locked)
    await model.usePassphrase()
    #expect(model.tray.state == .unlockPassphrase)
    await model.cancel()
    #expect(model.tray.state == .locked)
    await model.usePassphrase()
    await model.submit(passphrase: VaultPassphrase("wrong"), questionID: id, checkID: nil)
    #expect(model.message == "The passphrase is incorrect.")
    await model.submit(passphrase: VaultPassphrase(FakeTransport.fixturePassphrase), questionID: id, checkID: nil)
    await model.panelDidShow()
    try await until { model.tray.check?.question == id }
    #expect(model.tray.state == .answers)
    #expect(model.question?.waitingForUnlock == false)
}

@Test @MainActor func projectMenuCancelsAutoAndStartsAFreshCheck() async throws {
    let transport = FakeTransport(questions: .answers)
    let model = await model(transport)
    defer { model.stop() }
    let question = try #require(model.question)
    await model.panelDidShow()
    try await until { model.tray.check != nil }
    let auto = try #require(model.tray.check)
    model.durationMenuDidOpen(for: question)
    #expect(model.tray.check == nil)
    #expect(model.scopes == [.untilLock, .day, .always])
    #expect(model.tray.state == .answers)

    await model.answer(.inProject, scope: .always)
    try await until { model.tray.check != nil }
    let fresh = try #require(model.tray.check)
    #expect(fresh.checkID != auto.checkID)
    #expect(fresh.fresh)
    await model.finishTouch(auto.checkID, outcome: .passed)
    #expect(model.tray.state == .touch(fresh))
    await model.finishTouch(fresh.checkID, outcome: .passed)
    #expect(model.tray.state == .success(.inProject))
}

@Test @MainActor func clickingDenyCancelsTheAutoCheck() async throws {
    let transport = FakeTransport(questions: .answers)
    let model = await model(transport)
    defer { model.stop() }
    await model.panelDidShow()
    try await until { model.tray.check != nil }
    let check = try #require(model.tray.check)
    await model.answer(.deny)
    #expect(model.tray.state == .success(.deny))
    await model.finishTouch(check.checkID, outcome: .passed)
    #expect(model.tray.state == .success(.deny))
}

@Test(arguments: [OwnerCheckOutcome.failed, .cancelled])
@MainActor func automaticTouchFailureRestoresAnswers(outcome: OwnerCheckOutcome) async throws {
    let transport = FakeTransport(questions: .answers)
    let model = await model(transport)
    defer { model.stop() }
    let question = try #require(model.question)
    await model.panelDidShow()
    try await until { model.tray.check != nil }
    let check = try #require(model.tray.check)

    await model.finishTouch(check.checkID, outcome: outcome)

    #expect(model.question?.id == question.id)
    #expect(model.waiting.map(\.id) == [question.id])
    #expect(model.tray.state == .answers)
    #expect(model.tray.attempt == nil)
    #expect(model.tray.check == nil)
}

@Test @MainActor func lockShowsTheLockResultWhenTheCoreClearsClosedRecords() async throws {
    let transport = FakeTransport(questions: .answers)
    let model = await model(transport)
    defer { model.stop() }
    let question = try #require(model.question)
    await model.panelDidShow()
    try await until { model.tray.check != nil }

    await transport.simulateAutoLock()
    await model.load()

    #expect(model.waiting.isEmpty)
    #expect(model.tray.state == .closed(ClosedQuestion(id: question.id, agent: question.agent, kind: .vaultLocked)))
    #expect(model.tray.check == nil)
}

@Test @MainActor func automaticCheckAcceptsAnExplicitPassphraseRequest() async throws {
    let transport = FakeTransport(questions: .answers)
    let model = await model(transport)
    defer { model.stop() }
    await model.panelDidShow()
    try await until { model.tray.check != nil }
    let automatic = try #require(model.tray.check)

    await model.usePassphrase(checkID: automatic.checkID)
    try await until { model.tray.check?.method == .passphrase }
    let passphrase = try #require(model.tray.check)

    #expect(passphrase.attempt == automatic.attempt)
    #expect(model.tray.state == .passphrase(passphrase))
    let questionID = try #require(passphrase.question)
    await model.submit(
        passphrase: VaultPassphrase(FakeTransport.fixturePassphrase), questionID: questionID, checkID: passphrase.checkID
    )
    #expect(model.tray.state == .success(.once))
}

@Test @MainActor func explicitProjectCheckOffersPassphraseAfterThreeFailures() async throws {
    let transport = FakeTransport(questions: .answers)
    let model = await model(transport)
    defer { model.stop() }
    await model.panelDidShow()
    try await until { model.tray.check != nil }
    let automatic = try #require(model.tray.check)
    await model.answer(.inProject, scope: .always)
    try await until {
        guard let check = model.tray.check else { return false }
        return check.checkID != automatic.checkID
    }
    var check = try #require(model.tray.check)
    let attempt = check.attempt
    #expect(attempt != automatic.attempt)
    var seenIDs = Set([automatic.checkID, check.checkID])

    for failure in 1...3 {
        #expect(model.tray.state == .touch(check))
        #expect(check.error == (failure == 1 ? nil : .touchIDFailed))
        await model.finishTouch(check.checkID, outcome: .failed)
        try await until { model.tray.check != nil }
        check = try #require(model.tray.check)
        let inserted = seenIDs.insert(check.checkID).inserted
        #expect(inserted)
        #expect(check.attempt == attempt)
    }

    #expect(model.tray.state == .passphrase(check))
    #expect(model.tray.answer == .inProject)
    #expect(check.error == .touchIDFailed)
    let questionID = try #require(check.question)
    await model.submit(
        passphrase: VaultPassphrase(FakeTransport.fixturePassphrase), questionID: questionID, checkID: check.checkID
    )
    #expect(model.tray.state == .success(.inProject))
}

@Test func unsignedQuestionAndAttemptIDsDecodeAndEncode() async throws {
    let question = try fixture(id: UInt64.max)
    let check = try check(["question": UInt64.max, "attempt": UInt64.max])
    let largeID = String(UInt64.max)
    let request = """
        {"op":"question_answer","id":\(largeID),"view":"\(question.view)","answer":"once"}
        """
    let transport = FixtureTransport(
        request: Data(request.utf8),
        response: """
            {"ok":true,"result":{"state":"checking","attempt":\(largeID)}}
            """
    )
    let reply = try await MacCore(transport: transport).questionAnswer(question, answer: .once)

    #expect(question.id == UInt64.max)
    #expect(reply.attempt == UInt64.max)
    #expect(check.question == UInt64.max)
    #expect(check.attempt == UInt64.max)
}

@Test func unknownOwnerCheckErrorKeepsTheCheck() throws {
    let question = try fixture()
    let check = try check(["error": "future_error"])
    var tray = TrayMachine()
    tray.show(question)
    tray.begin(.once, automatic: false)
    tray.bind(check.attempt)
    let accepted = tray.handle(.check(check))
    #expect(accepted)
    #expect(check.error == .unknown)
    #expect(tray.state == .touch(check))
}

private actor SettlementTransport: CoreTransport {
    nonisolated let events = AsyncStream<String> { $0.finish() }
    private var started = false
    private var closed = false
    private var succeeded = false
    private var cancelled = false
    private(set) var outcomes: [OwnerCheckOutcome] = []

    func settle() { succeeded = true }

    func call(_ request: CoreRequestBytes) async throws -> String {
        let request = try request.consume { try JSONDecoder().decode(CoreRequest.self, from: Data($0.dropLast())) }
        switch request.op {
        case "questions":
            if !closed {
                let response = try #require(loadS2Fixtures()["questions"]?["response"] as? [String: Any])
                var result = try #require(response["result"] as? [String: Any])
                if started {
                    result["attempt"] = [
                        "id": 1, "question": 42, "answer": "once",
                        "state": cancelled ? "failed" : "checking", "message": NSNull()
                    ]
                }
                let data = try JSONSerialization.data(withJSONObject: ["ok": true, "result": result])
                return String(decoding: data, as: UTF8.self)
            }
            let state = succeeded ? "success" : "checking"
            return """
            {"ok":true,"result":{"broker":true,"vault":"unlocked","questions":[],
            "closed":[{"id":42,"agent":"Test agent","kind":"answered_here","outcome":"allowed","at":1796370400}],
            "attempt":{"id":1,"question":42,"answer":"once","state":"\(state)","message":null}}}
            """
        case "question_answer":
            started = true
            return #"{"ok":true,"result":{"state":"checking","attempt":1}}"#
        case "owner_check_finish":
            if let outcome = request.outcome { outcomes.append(outcome) }
            guard request.outcome == .passed || request.outcome == .cancelled else { throw CoreError.notFound }
            closed = request.outcome == .passed
            cancelled = request.outcome == .cancelled
            return #"{"ok":true,"result":{}}"#
        default:
            throw CoreError.invalidInput
        }
    }
}

@Test @MainActor func closingTheQueueBeforeTheAttemptSettlesKeepsTheTrayWaiting() async throws {
    let transport = SettlementTransport()
    let model = QuestionsModel(core: MacCore(transport: transport))
    await model.load()
    await model.panelDidShow()
    let check = try check()
    model.handle(.check(check))
    await model.finishTouch(check.checkID, outcome: .passed)
    #expect(model.question?.id == check.question)
    #expect(model.waiting.isEmpty)
    #expect(model.tray.state == .waitingCore)
    await transport.settle()
    await model.load()
    #expect(model.tray.state == .success(.once))
    model.stop()
}

@Test(arguments: [false, true])
@MainActor func unsupportedCheckSendsCancellation(nullQuestion: Bool) async throws {
    let transport = SettlementTransport()
    let model = QuestionsModel(core: MacCore(transport: transport))
    defer { model.stop() }
    await model.load()
    await model.panelDidShow()
    let check = try check(nullQuestion ? ["question": NSNull()] : ["method": "future_method"])

    #expect(nullQuestion ? check.question == nil : check.method == .unknown)
    model.handle(.check(check))

    try await until { await transport.outcomes == [.cancelled] }
    #expect(model.tray.check == nil)
    if !nullQuestion {
        try await until { model.tray.state == .answers }
    }
}

@Test @MainActor func ignoresHistoryOwnerCheckAndPostsLater() async throws {
    let transport = try DelayedCheckTransport()
    let presence = PanelPresenceEvents()
    var events = presence.subscribe().makeAsyncIterator()
    let model = QuestionsModel(core: MacCore(transport: transport), presence: presence)
    await model.load()
    let history = try check(["subject": "history", "question": NSNull(), "item": 12])
    #expect(history.subject == "history")
    #expect(history.item == 12)

    model.handle(.check(history))
    await model.later()

    #expect(model.ownerCheck == nil)
    #expect(await transport.cancellationRequests.isEmpty)
    #expect(await transport.laterCalls == 1)
    #expect(await events.next() == .later)
}

/// Holds the callback until the test delivers it, even after the checking reply.
private actor DelayedCheckTransport: CoreTransport {
    nonisolated let events = AsyncStream<String> { $0.finish() }
    nonisolated let ownerChecks: AsyncStream<String>
    private let checks: AsyncStream<String>.Continuation
    private var questions: [Question]
    private var closed: [ClosedQuestion] = []
    private var attempt: QuestionAttempt?
    private var check: OwnerCheck?
    private var nextAttempt: UInt64 = 0
    private var isCancelling = false
    private var busyAfterCancel = 0
    private let automaticReplyGate: AsyncStream<Void>?
    private(set) var busyAnswers = 0
    private(set) var prematureAnswers = 0
    private(set) var answers: [CoreRequest] = []
    private(set) var cancellations: [String] = []
    private(set) var cancellationRequests: [String] = []
    private(set) var laterCalls = 0

    init(automaticReplyGate: AsyncStream<Void>? = nil, scopes: [String]? = nil) throws {
        (ownerChecks, checks) = AsyncStream<String>.makeStream()
        self.automaticReplyGate = automaticReplyGate
        questions = try [fixture(id: 12, scopes: scopes), fixture(id: 13)]
    }

    func currentCheck() throws -> OwnerCheck { try #require(check) }

    func deliverCheck() throws -> OwnerCheck {
        let check = try currentCheck()
        let event = try JSONEncoder().encode(OwnerCheckEvent.check(check))
        checks.yield(String(decoding: event, as: UTF8.self))
        return check
    }

    func changeView() throws {
        questions[0] = try fixture(id: questions[0].id, view: "updated-view")
    }

    func closeFirstQuestion() {
        let first = questions.removeFirst()
        closed = [ClosedQuestion(id: first.id, agent: first.agent, kind: .answeredElsewhere)]
    }

    func forgetAttempt() {
        attempt = nil
        check = nil
    }

    func call(_ bytes: CoreRequestBytes) async throws -> String {
        let request = try bytes.consume { try JSONDecoder().decode(CoreRequest.self, from: Data($0.dropLast())) }
        switch request.op {
        case "questions":
            return try success(QuestionSnapshot(
                broker: true, vault: .unlocked, questions: questions, closed: closed, attempt: attempt
            ))
        case "question_answer":
            answers.append(request)
            guard let question = questions.first(where: { $0.id == request.id?.question }) else {
                return failure("not_waiting")
            }
            guard request.view == question.view else { return failure("changed") }
            if isCancelling { prematureAnswers += 1 }
            if attempt != nil || busyAfterCancel > 0 {
                busyAnswers += 1
                if busyAfterCancel > 0 { busyAfterCancel -= 1 }
                return failure("busy")
            }
            let answer = try #require(request.answer)
            if answer == .deny {
                questions.removeAll { $0.id == question.id }
                return try success(QuestionAnswerReply(state: .done, outcome: "denied"))
            }
            nextAttempt += 1
            attempt = QuestionAttempt(id: nextAttempt, question: question.id, answer: answer, state: .checking, message: nil)
            check = OwnerCheck(
                checkID: String(format: "%032llx", nextAttempt), attempt: nextAttempt, question: question.id,
                method: .touchID, title: "Touch ID", reason: "Confirm the request.", fresh: answer == .inProject,
                allowPassphrase: true, error: nil
            )
            if request.auto == true, let automaticReplyGate {
                var iterator = automaticReplyGate.makeAsyncIterator()
                _ = await iterator.next()
            }
            return try success(QuestionAnswerReply(state: .checking, attempt: nextAttempt))
        case "owner_check_finish":
            if let id = request.checkID { cancellationRequests.append(id) }
            guard let check, request.checkID == check.checkID else { return failure("not_found") }
            #expect(request.outcome == .cancelled)
            cancellations.append(check.checkID)
            isCancelling = true
            try await Task.sleep(for: .milliseconds(50))
            forgetAttempt()
            isCancelling = false
            // The core worker can still report busy after it accepts cancellation.
            busyAfterCancel = 2
            return try success(EmptyResult())
        case "question_later":
            laterCalls += 1
            return try success(EmptyResult())
        default:
            return failure("invalid_input")
        }
    }

    private func success<T: Codable>(_ result: T) throws -> String {
        let data = try JSONEncoder().encode(CoreEnvelope(ok: true, result: result, error: nil))
        return String(decoding: data, as: UTF8.self)
    }

    private func failure(_ code: String) -> String {
        #"{"ok":false,"error":{"code":"\#(code)","message":"\#(code)"}}"#
    }
}

@MainActor
private func delayedModel(_ transport: DelayedCheckTransport, resultHold: Duration = .seconds(2)) async -> QuestionsModel {
    let model = QuestionsModel(core: MacCore(transport: transport), resultHold: resultHold)
    model.start()
    await model.load()
    return model
}

@Test(arguments: AnswerScope.allCases)
@MainActor func selectingAProjectMenuScopeSendsThatScope(scope: AnswerScope) async throws {
    let transport = try DelayedCheckTransport()
    let model = await delayedModel(transport)
    defer { model.stop() }
    let question = try #require(model.question)
    #expect(model.scopes.contains(scope))
    model.durationMenuDidOpen(for: question)
    await model.answer(.inProject, scope: scope, for: question)

    let requests = await transport.answers
    let request = try #require(requests.first)
    #expect(requests.count == 1)
    #expect(request.answer == .inProject)
    #expect(request.scope == scope)
    #expect(request.auto == false)
}

@Test @MainActor func projectMenuOffersOnlyKnownScopesInMenuOrder() async throws {
    let mixed = try DelayedCheckTransport(scopes: ["always", "future_scope", "until_lock", "always"])
    let mixedModel = await delayedModel(mixed)
    defer { mixedModel.stop() }
    #expect(mixedModel.question?.answers.inProject?.scopes == [.always, .untilLock, .always])
    #expect(mixedModel.scopes == [.untilLock, .always])
    await mixedModel.answer(.inProject, scope: .day)
    #expect(await mixed.answers.isEmpty)

    let unknown = try DelayedCheckTransport(scopes: ["future_scope"])
    let unknownModel = await delayedModel(unknown)
    defer { unknownModel.stop() }
    #expect(unknownModel.question != nil)
    #expect(unknownModel.scopes.isEmpty)
}

@Test(arguments: [QuestionAnswer.deny, .once, .inProject])
@MainActor func replacingAnAutomaticAttemptCancelsItsDelayedCallback(answer: QuestionAnswer) async throws {
    let transport = try DelayedCheckTransport()
    let model = await delayedModel(transport)
    defer { model.stop() }
    await model.panelDidShow()
    #expect(model.tray.attempt != nil)
    #expect(model.tray.check == nil)
    let manual = Task { await model.answer(answer, scope: answer == .inProject ? .always : nil) }
    try await until { await transport.busyAnswers > 0 }
    let old = try await transport.deliverCheck()
    await manual.value
    #expect(await transport.cancellations == [old.checkID])
    if answer == .deny {
        #expect(model.tray.state == .success(.deny))
    } else {
        let new = try await transport.deliverCheck()
        try await until { model.tray.state == .touch(new) }
        #expect(new.checkID != old.checkID)
        #expect(await transport.answers.last?.scope == (answer == .inProject ? .always : nil))
        #expect(await transport.answers.last?.auto == false)
    }
}

private enum QuestionChange: CaseIterable {
    case summon, view, later, windowClose, next
}

@Test(arguments: QuestionChange.allCases)
@MainActor private func nextQuestionStartsAfterDelayedCancellation(change: QuestionChange) async throws {
    let transport = try DelayedCheckTransport()
    let model = await delayedModel(transport, resultHold: .milliseconds(1))
    defer { model.stop() }
    await model.panelDidShow()
    let oldAttempt = try #require(model.tray.attempt)
    #expect(model.tray.check == nil)

    switch change {
    case .summon: await model.summon(id: 13)
    case .view:
        try await transport.changeView()
        await model.load()
        #expect(model.question?.view == "updated-view")
    case .later:
        await model.later()
        await model.summon(id: 13)
    case .windowClose:
        await model.panelClosed()
        await model.summon(id: 13)
    case .next:
        await transport.closeFirstQuestion()
        await model.load()
        try await until { model.question?.id == 13 }
    }

    let target = try #require(model.question)
    #expect(target.id == (change == .view ? 12 : 13))
    let automatic = Task { await model.panelDidShow(for: target) }
    try await until { await transport.busyAnswers > 0 }
    let old = try await transport.deliverCheck()
    #expect(old.attempt == oldAttempt)
    await automatic.value
    let new = try await transport.deliverCheck()
    try await until { model.tray.check == new }
    #expect(new.question == target.id)
    #expect(new.attempt != oldAttempt)
    #expect(await transport.cancellations == [old.checkID])
}

@Test @MainActor func newQuestionWaitsForCancellationAlreadyInProgress() async throws {
    let transport = try DelayedCheckTransport()
    let model = await delayedModel(transport)
    defer { model.stop() }
    await model.panelDidShow()
    let old = try await transport.deliverCheck()
    try await until { model.tray.check == old }

    let summon = Task { await model.summon(id: 13) }
    try await until { await transport.cancellations == [old.checkID] }
    #expect(model.question?.id == 13)
    await model.panelDidShow()
    await summon.value

    #expect(await transport.prematureAnswers == 0)
    #expect(await transport.busyAnswers == 2)
    let new = try await transport.deliverCheck()
    try await until { model.tray.check == new }
    #expect(new.question == 13)
}

@Test @MainActor func disappearedAttemptRestoresAnswersAndStartsTheFirstAutomaticCheck() async throws {
    let transport = try DelayedCheckTransport()
    let model = await delayedModel(transport)
    defer { model.stop() }
    await model.answer(.inProject, scope: .always)
    #expect(model.tray.state == .waitingCore)
    await model.panelDidShow()
    let manual = try #require(model.tray.attempt)

    await transport.forgetAttempt()
    await model.load()

    #expect(model.tray.state == .answers)
    try await until { await transport.answers.map(\.auto) == [false, true] }
    #expect(model.tray.attempt != manual)
    let check = try await transport.deliverCheck()
    try await until { model.tray.check == check }
}

@Test @MainActor func dismissingTheProjectMenuRestartsAutomaticTouchID() async throws {
    let transport = try DelayedCheckTransport()
    let model = await delayedModel(transport)
    defer { model.stop() }
    let question = try #require(model.question)
    await model.panelDidShow()
    let old = try await transport.deliverCheck()
    try await until { model.tray.check == old }

    model.durationMenuDidOpen(for: question)
    #expect(model.tray.check == nil)
    #expect(await transport.answers.count == 1)
    await model.durationMenuDidClose(for: question)

    let new = try await transport.deliverCheck()
    try await until { model.tray.check == new }
    #expect(model.tray.state == .answers)
    #expect(new.checkID != old.checkID)
    #expect(await transport.cancellations == [old.checkID])
}

@Test @MainActor func allowOnceReplacesTheActiveAutomaticCheck() async throws {
    let transport = try DelayedCheckTransport()
    let model = await delayedModel(transport)
    defer { model.stop() }
    await model.panelDidShow()
    let old = try await transport.deliverCheck()
    try await until { model.tray.check == old }
    let context = FakeLAContext()
    #expect(model.attachTouch(TouchCheckLease(checkID: old.checkID, context: context), checkID: old.checkID))

    await model.answer(.once)

    let explicit = try await transport.deliverCheck()
    try await until { model.tray.state == .touch(explicit) }
    #expect(context.invalidations == 1)
    #expect(explicit.attempt != old.attempt)
    #expect(await transport.answers.last?.auto == false)
    #expect(await transport.cancellations == [old.checkID])
}

@Test @MainActor func answersStayAvailableWhileTheAutomaticRequestReturns() async throws {
    let (gate, resume) = AsyncStream<Void>.makeStream()
    let transport = try DelayedCheckTransport(automaticReplyGate: gate)
    let model = await delayedModel(transport)
    defer { resume.finish(); model.stop() }
    let automatic = Task { await model.panelDidShow() }
    try await until { await transport.answers.count == 1 }

    #expect(!model.isSending)
    #expect(model.tray.state == .answers)
    #expect(model.tray.attempt == nil)
    let manual = Task { await model.answer(.once) }
    try await until { model.isSending }
    resume.finish()

    await automatic.value
    let old = try await transport.deliverCheck()
    await manual.value
    let explicit = try await transport.deliverCheck()
    try await until { model.tray.state == .touch(explicit) }
    #expect(await transport.cancellations == [old.checkID])
    #expect(await transport.answers.last?.auto == false)
}

@Test @MainActor func loadReturnsWhileAutomaticAnswerIsPending() async throws {
    let (gate, resume) = AsyncStream<Void>.makeStream()
    let transport = try DelayedCheckTransport(automaticReplyGate: gate)
    let model = await delayedModel(transport)
    defer { resume.finish(); model.stop() }
    await model.answer(.inProject, scope: .always)
    await model.panelDidShow()
    await transport.forgetAttempt()

    var loaded = false
    let load = Task {
        await model.load()
        loaded = true
    }
    try await until { loaded && model.tray.state == .answers }
    try await until { await transport.answers.last?.auto == true }
    #expect(model.tray.attempt == nil)
    resume.finish()
    await load.value
    try await until { model.tray.attempt != nil }
}

@Test @MainActor func replacingAnEarlyCheckCancelsItBeforeTheAnswerReply() async throws {
    let (gate, resume) = AsyncStream<Void>.makeStream()
    let transport = try DelayedCheckTransport(automaticReplyGate: gate)
    let model = await delayedModel(transport)
    defer { resume.finish(); model.stop() }
    let automatic = Task { await model.panelDidShow() }
    try await until { await transport.answers.count == 1 }

    let current = try await transport.currentCheck()
    let early = OwnerCheck(
        checkID: "superseded", attempt: current.attempt, question: current.question,
        method: current.method, title: current.title, reason: current.reason, fresh: current.fresh,
        allowPassphrase: current.allowPassphrase, error: nil
    )
    model.handle(.check(early))
    model.handle(.check(current))
    try await until { await transport.cancellationRequests == [early.checkID] }

    resume.finish()
    await automatic.value
    #expect(model.tray.check == current)
}

@Test(arguments: [false, true])
@MainActor func escapeHidesAnswersOrCancelsTheTouchStrip(touch: Bool) async throws {
    let transport = try DelayedCheckTransport()
    let model = await delayedModel(transport)
    defer { model.stop() }
    await model.panelDidShow()
    let automatic = try await transport.deliverCheck()
    try await until { model.tray.check == automatic }
    var expectedCancellations = [automatic.checkID]
    if touch {
        await model.answer(.once)
        let explicit = try await transport.deliverCheck()
        try await until { model.tray.state == .touch(explicit) }
        expectedCancellations.append(explicit.checkID)
    }

    await model.escape()

    #expect(await transport.cancellations == expectedCancellations)
    #expect(model.tray.state == .answers)
    if touch {
        #expect(model.question?.id == automatic.question)
        #expect(await transport.laterCalls == 0)
    } else {
        #expect(model.question == nil)
        #expect(await transport.laterCalls == 1)
    }
}

@Test(arguments: [false, true])
@MainActor func manualAnswerRefreshesAfterNotWaitingOrChanged(changed: Bool) async throws {
    let transport = try DelayedCheckTransport()
    let model = await delayedModel(transport)
    defer { model.stop() }
    let original = try #require(model.question)
    if changed {
        try await transport.changeView()
    } else {
        await transport.closeFirstQuestion()
    }

    await model.answer(.deny)

    #expect(await transport.answers.count == 1)
    #expect(await transport.answers.first?.view == original.view)
    #expect(model.message == nil)
    #expect(!model.isSending)
    if changed {
        #expect(model.question?.view == "updated-view")
        #expect(model.tray.state == .answers)
    } else if case .closed(let closed) = model.tray.state {
        #expect(closed.id == original.id)
        #expect(closed.kind == .answeredElsewhere)
    } else {
        Issue.record("The request must show its closed state.")
    }
}

@Test @MainActor func credentialSaveKeepsTheSuccessStripWithoutAnOwnerCheck() async throws {
    let transport = FakeTransport(state: .unlocked)
    await transport.installCredentialQuestions()
    let core = MacCore(transport: transport)
    let model = QuestionsModel(core: core, resultHold: .seconds(60))
    model.start()
    defer { model.stop() }
    await model.load()
    let question = try #require(model.question)
    await model.panelDidShow(for: question)
    #expect(model.ownerCheck == nil)
    #expect(try await core.questions().attempt == nil)

    await model.answerCredential(question, values: [SecretInput("test-id"), SecretInput("test-secret")])
    #expect(model.tray.state == .success(.save))
    #expect(model.waiting.isEmpty)
    #expect(model.ownerCheck == nil)
    #expect(try await core.questions().closed.first?.outcome == "saved")
}

@Test @MainActor func credentialLinkUsesItsOwnOwnerCheckAndCanRetry() async throws {
    let transport = FakeTransport(state: .unlocked)
    await transport.installCredentialQuestions()
    let model = QuestionsModel(core: MacCore(transport: transport), resultHold: .seconds(60))
    model.start()
    defer { model.stop() }
    await model.load()
    let question = try #require(model.question)
    let item = try #require(try await model.items(for: question, query: "staging").first)

    await model.useExisting(question, item: item.id)
    try await until { model.ownerCheck != nil }
    let check = try #require(model.ownerCheck)
    #expect(check.subject == "credential")
    #expect(check.item == item.id)
    #expect(check.question == question.id)
    #expect(model.tray.state == .touch(check))

    await model.finishTouch(check.checkID, outcome: .cancelled)
    #expect(model.tray.state == .answers)
    #expect(model.question?.id == question.id)
    #expect(model.message == "The owner check ended.")

    await model.useExisting(question, item: item.id)
    try await until { model.ownerCheck != nil }
    let retry = try #require(model.ownerCheck)
    #expect(retry.checkID != check.checkID)
    await model.usePassphrase(checkID: retry.checkID)
    try await until { model.ownerCheck?.method == .passphrase }
    let passphraseCheck = try #require(model.ownerCheck)
    await model.submitOwnerCheck(passphrase: VaultPassphrase(FakeTransport.fixturePassphrase), checkID: passphraseCheck.checkID)
    #expect(model.tray.state == .success(.useExisting))
    #expect(model.waiting.isEmpty)
}

@Test @MainActor func credentialLockClearsThePickerAttempt() async throws {
    let transport = FakeTransport(state: .unlocked)
    await transport.installCredentialQuestions()
    let core = MacCore(transport: transport)
    let model = QuestionsModel(core: core, resultHold: .seconds(60))
    model.start()
    defer { model.stop() }
    await model.load()
    let question = try #require(model.question)
    await model.useExisting(question, item: 12)
    try await until { model.ownerCheck != nil }
    _ = try await core.lock()
    await model.load()
    #expect(model.ownerCheck == nil)
    #expect(model.waiting.isEmpty)
    #expect(model.tray.state == .closed(ClosedQuestion(
        id: question.id, agent: question.agent, kind: .vaultLocked, questionKind: .credential
    )))
}

@Test func credentialSaveSendsHexBytesInFieldOrder() async throws {
    let fake = FakeTransport(state: .unlocked)
    await fake.installCredentialQuestions()
    let core = MacCore(transport: fake)
    let question = try #require(try await core.questions().questions.first)
    await fake.register(op: "question_answer") { fake, data in
        let request = try #require(JSONSerialization.jsonObject(with: data) as? [String: Any])
        #expect(request["view"] as? String == question.view)
        #expect(request["answer"] as? String == "save")
        // The text contains a quote and a multibyte character.
        #expect(request["values"] as? [String] == ["2231", "c3b36263"])
        return try fake.success(QuestionAnswerReply(state: .checking, attempt: 1))
    }
    let result = try await core.saveCredential(for: question, values: [SecretInput("\"1"), SecretInput("óbc")])
    #expect(result.attempt == 1)
}

@Test func remoteAccessCardKeepsItsDurationIndexesAndOrigin() throws {
    let json = """
    {
      "id": 19, "source": "access", "title": "Synthetic request",
      "facts": [], "seconds_left": 20, "can_allow": true, "read_only": false,
      "device": "Office Mac", "notification_key": 32, "choices": [
        {"label":"Allow Once", "detail":""},
        {"label":"Until Apassy Locks", "detail":""},
        {"label":"Today", "detail":"Until midnight on the requesting Mac"},
        {"label":"For 24 Hours", "detail":""},
        {"label":"Always", "detail":""}
      ]
    }
    """
    let card = try JSONDecoder().decode(CardRequest.self, from: Data(json.utf8))
    #expect(card.device == "Office Mac")
    #expect(card.canAllow && !card.readOnly && !card.autoStart)
    #expect(card.choices.map(\.label) == ["Allow Once", "Until Apassy Locks", "Today", "For 24 Hours", "Always"])
}
