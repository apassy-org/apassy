import Foundation
import LocalAuthentication
import Testing
@testable import ApassyMacKit

// The shared contract does not yet include s2.json. These fixtures follow the S2 wire spec.
private let snapshotJSON = """
{
  "broker":true,"vault":"unlocked",
  "questions":[{
    "id":12,"view":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "position":1,"count":3,"agent":"Codex","credentials":["Stripe test"],
    "title":"Codex requests Stripe test","project":{"label":"apassy"},"project_text":"apassy",
    "action":"Read","hosts":["api.stripe.com"],"reason":"First time in this project.",
    "why":null,"command":"npm test -- stripe","production":false,"cloud":false,"flags":[],
    "answers":{"once":true,"in_project":{"action":"Read","production":false,"scopes":["until_lock","24h","always"]}},
    "default_once":true,"fresh":false,"seconds_left":60,"waiting_for_unlock":false
  }],
  "closed":[{"id":11,"agent":"Codex","kind":"answered_elsewhere","device":"iPhone","outcome":"allowed","at":1796370400}],
  "attempt":{"id":3,"question":12,"answer":"once","state":"checking","message":null}
}
"""

private let checkJSON = """
{
  "type":"check","check_id":"11111111111111111111111111111111","attempt":3,"question":12,
  "method":"touch_id","title":"Touch ID to allow once","reason":"Confirm the request from Codex.",
  "fresh":false,"allow_passphrase":true,"error":null
}
"""

private func decode<T: Decodable>(_ type: T.Type, _ json: String) throws -> T {
    try JSONDecoder().decode(type, from: Data(json.utf8))
}

private func fixture() throws -> Question {
    try #require(decode(QuestionSnapshot.self, snapshotJSON).questions.first)
}

private func check() throws -> OwnerCheck {
    guard case .check(let check) = try decode(OwnerCheckEvent.self, checkJSON) else {
        throw CoreError.invalidInput
    }
    return check
}

@Test func readsS2FixtureAndKeepsReturnOffForProductionAndDelete() throws {
    let snapshot = try decode(QuestionSnapshot.self, snapshotJSON)
    let question = try #require(snapshot.questions.first)
    #expect(question.queueLabel == "1 of 3")
    #expect(question.allowsReturn)
    #expect(question.answers.inProject?.scopes == [.untilLock, .day, .always])
    #expect(question.secondsLeft == 60)
    #expect(snapshot.closed.first?.kind == .answeredElsewhere)
    #expect(snapshot.attempt?.state == .checking)
    let production = try decode(QuestionSnapshot.self, snapshotJSON.replacingOccurrences(
        of: #""production":false"#, with: #""production":true"#
    ))
    let deletion = try decode(QuestionSnapshot.self, snapshotJSON.replacingOccurrences(
        of: #""action":"Read""#, with: #""action":"Delete""#
    ))
    #expect(production.questions.first?.allowsReturn == false)
    #expect(deletion.questions.first?.allowsReturn == false)
    #expect(try decode(OwnerCheckEvent.self, """
    {"type":"cancel","check_id":"11111111111111111111111111111111"}
    """) == .cancel(try check().checkID))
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

@Test func trayShowsTouchErrorThenPassphraseAndCancel() throws {
    let question = try fixture()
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

    guard case .check(let retry) = try decode(OwnerCheckEvent.self, checkJSON.replacingOccurrences(
        of: #""error":null"#, with: #""error":"touch_id_failed""#
    ).replacingOccurrences(of: check.checkID, with: "22222222222222222222222222222222")) else {
        Issue.record("The fixture must contain a Touch ID retry.")
        return
    }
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
    let panel = CGSize(width: 440, height: 160)
    #expect(RequestPanelPosition.origin(
        panel: panel, pointer: CGPoint(x: -10, y: 400), screens: [main, left], fallback: main
    ) == CGPoint(x: -860, y: 660))
    #expect(RequestPanelPosition.origin(
        panel: panel, pointer: CGPoint(x: -10, y: 0), screens: [main, left], fallback: main
    ) == CGPoint(x: 500, y: 700))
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
private func until(_ condition: () -> Bool) async throws {
    let deadline = ContinuousClock.now.advanced(by: .seconds(2))
    while !condition(), ContinuousClock.now < deadline {
        try await Task.sleep(for: .milliseconds(5))
    }
    try #require(condition())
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
    await transport.simulateClose(check.question ?? -1)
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
    try await until { model.tray.check?.question == id }
    #expect(model.tray.state == .answers)
    #expect(model.question?.waitingForUnlock == false)
}

@Test @MainActor func projectMenuCancelsAutoAndFallsBackToAlways() async throws {
    let transport = FakeTransport(questions: .answers, answerScopes: [.always])
    let model = await model(transport)
    defer { model.stop() }
    let question = try #require(model.question)
    await model.panelDidShow()
    try await until { model.tray.check != nil }
    let auto = try #require(model.tray.check)
    model.cancelAutomaticTouch(for: question)
    #expect(model.tray.check == nil)
    await model.answer(.inProject, scope: .day)
    #expect(model.scopes == [.always])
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

private actor SettlementTransport: CoreTransport {
    nonisolated let events = AsyncStream<String> { $0.finish() }
    private var closed = false
    private var succeeded = false

    func settle() { succeeded = true }

    func call(_ request: CoreRequestBytes) async throws -> String {
        let request = try request.consume { try JSONDecoder().decode(CoreRequest.self, from: Data($0.dropLast())) }
        switch request.op {
        case "questions":
            if !closed { return #"{"ok":true,"result":\#(snapshotJSON)}"# }
            let state = succeeded ? "success" : "checking"
            return """
            {"ok":true,"result":{"broker":true,"vault":"unlocked","questions":[],
            "closed":[{"id":12,"agent":"Codex","kind":"answered_here","outcome":"allowed","at":1796370400}],
            "attempt":{"id":3,"question":12,"answer":"once","state":"\(state)","message":null}}}
            """
        case "question_answer":
            return #"{"ok":true,"result":{"state":"checking","attempt":3}}"#
        case "owner_check_finish":
            closed = true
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
    #expect(model.question?.id == 12)
    #expect(model.waiting.isEmpty)
    #expect(model.tray.state == .waitingCore)
    await transport.settle()
    await model.load()
    #expect(model.tray.state == .success(.once))
    model.stop()
}
