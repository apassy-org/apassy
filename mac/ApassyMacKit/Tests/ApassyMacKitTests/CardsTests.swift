import Foundation
import Testing
@testable import ApassyMacKit

@Suite struct CardsTests {
    @Test @MainActor func theDisplayedCardStaysWhenAQuestionArrives() async throws {
        let fake = FakeTransport(state: .unlocked)
        let model = QuestionsModel(core: MacCore(transport: fake))
        let card = CardRequest.fixture(.browser)
        await fake.showCards([card])
        await model.load()
        #expect(model.question?.id == card.id)

        let otherCore = MacCore(transport: FakeTransport(questions: .queue))
        let otherSnapshot = try await otherCore.questions()
        let runIDs = otherSnapshot.questions.map(\.id)
        let payload = String(decoding: try JSONEncoder().encode(otherSnapshot), as: UTF8.self)
        await fake.register(op: "questions") { _, _ in #"{"ok":true,"result":"# + payload + "}" }
        await model.load()

        #expect(model.waiting.map(\.id) == runIDs + [card.id])
        #expect(model.question?.id == card.id)
        #expect(model.question?.queueLabel == "\(runIDs.count + 1) of \(runIDs.count + 1)")

        await model.panelClosed()
        await model.summon()
        #expect(model.question?.id == runIDs.first)
    }

    @Test @MainActor func aSecondCardWaitsAndClosedCardDoesNotReturn() async throws {
        let fake = FakeTransport(state: .unlocked)
        let model = QuestionsModel(core: MacCore(transport: fake), resultHold: .milliseconds(5))
        let first = CardRequest.fixture(.cli)
        let second = CardRequest(
            id: first.id + 1, title: "Fill a credential", source: .browser, facts: [],
            secondsLeft: 120, readOnly: false, canAllow: true, device: nil, notificationKey: nil
        )
        await fake.showCards([first, second])
        await model.load()
        #expect(model.question?.id == first.id)
        await fake.showCards([second])
        await model.load()
        guard case .closed(let ended) = model.tray.state else {
            Issue.record("The first card did not close.")
            return
        }
        #expect(ended.id == first.id)
        let limit = ContinuousClock.now.advanced(by: .seconds(2))
        while model.question?.id != second.id, ContinuousClock.now < limit {
            try await Task.sleep(for: .milliseconds(5))
        }
        #expect(model.question?.id == second.id)
    }

    @Test @MainActor func anotherMacsRequestIsReadOnly() async {
        let fake = FakeTransport(state: .unlocked)
        let model = QuestionsModel(core: MacCore(transport: fake))
        let remote = CardRequest.fixture(.remote)
        await fake.showCards([remote])
        await fake.register(op: "card_answer") { _, _ in
            Issue.record("A read-only request sent an answer.")
            return #"{"ok":true,"result":{"state":"done"}}"#
        }
        await model.load()
        #expect(model.question?.card?.device == "Office Mac")
        await model.answer(.once)
        await model.answer(.deny)
        #expect(model.tray.state == .answers)
    }

    @Test @MainActor func activationFindsTheExactRemoteRequest() async throws {
        let fake = FakeTransport(state: .unlocked)
        let model = QuestionsModel(core: MacCore(transport: fake))
        let first = CardRequest.fixture(.cli)
        let remote = CardRequest(
            id: first.id + 1, title: "Access request", source: .remote, facts: [],
            secondsLeft: 120, readOnly: true, canAllow: false, device: "Office Mac", notificationKey: 1234
        )
        await fake.showCards([first, remote])
        await model.load()
        #expect(model.question?.id == first.id)

        let decoder = JSONDecoder()
        let live = try decoder.decode(RequestActivation.self, from: Data(#"{"kind":"remote","id":1234}"#.utf8))
        let ended = try decoder.decode(RequestActivation.self, from: Data(#"{"kind":"remote","id":9999}"#.utf8))
        let foundLive = await model.summon(activation: live)
        #expect(foundLive)
        #expect(model.question?.id == remote.id)
        let foundEnded = await model.summon(activation: ended)
        #expect(!foundEnded)
        #expect(model.question?.id == remote.id)
    }

    @Test(arguments: [false, true])
    @MainActor func onlyAnEligibleFrontCardStartsTouchID(automatic: Bool) async throws {
        let fake = FakeTransport(state: .unlocked)
        let model = QuestionsModel(core: MacCore(transport: fake))
        let card = CardRequest(
            id: 1 << 53, title: automatic ? "Fill a password" : "Confirm browser debugging",
            source: .browser, facts: [], secondsLeft: 120, readOnly: false, canAllow: true,
            device: nil, notificationKey: nil, autoStart: automatic
        )
        let attempt = QuestionAttempt(id: 1, question: card.id, answer: .once, state: .checking, message: nil)
        let check = OwnerCheck(
            checkID: "test-card-check", attempt: attempt.id, question: card.id,
            method: .touchID, title: card.title, reason: "", fresh: true,
            allowPassphrase: true, error: nil, subject: "card"
        )
        await fake.showCards([card])
        await fake.register(op: "card_answer") { transport, data in
            let request = try JSONDecoder().decode(CardAnswerRequest.self, from: data)
            #expect(request.auto == automatic)
            #expect(request.choice == nil)
            transport.register(op: "cards") { _, _ in
                let snapshot = try JSONEncoder().encode(CardSnapshot(questions: [card], attempt: attempt))
                return #"{"ok":true,"result":"# + String(decoding: snapshot, as: UTF8.self) + "}"
            }
            transport.emitOwnerCheck(.check(check))
            return #"{"ok":true,"result":{"state":"checking","attempt":1}}"#
        }
        model.start()
        defer { model.stop() }
        await model.load()
        #expect(model.ownerCheck == nil)
        await model.panelDidShow()
        if !automatic {
            #expect(model.tray.state == .answers)
            #expect(model.tray.attempt == nil)
            await model.answer(.once)
        }
        let limit = ContinuousClock.now.advanced(by: .seconds(2))
        while model.ownerCheck == nil, ContinuousClock.now < limit {
            try await Task.sleep(for: .milliseconds(5))
        }
        #expect(model.ownerCheck == check)
        #expect(model.tray.state == (automatic ? .answers : .touch(check)))
    }

    @Test @MainActor func choiceCardSendsOnlyAValidSelectedIndex() async {
        let fake = FakeTransport(state: .unlocked)
        let model = QuestionsModel(core: MacCore(transport: fake))
        let card = CardRequest.fixture(.browser, accounts: true)
        await fake.showCards([card])
        await fake.register(op: "card_answer") { _, data in
            let request = try JSONDecoder().decode(CardAnswerRequest.self, from: data)
            #expect(!request.auto)
            #expect(request.choice == 1)
            return #"{"ok":true,"result":{"state":"done"}}"#
        }
        await model.load()
        await model.panelDidShow()
        await model.answer(.once)
        await model.answer(.once, choice: 2)
        #expect(model.tray.state == .answers)
        await model.answer(.once, choice: 1)
        #expect(model.tray.state == .success(.once))
    }

    private struct CardAnswerRequest: Decodable {
        let auto: Bool
        let choice: Int?
    }

    @Test func trayAcceptsOnlyTheCardSubjectAndCurrentAttempt() {
        let request = Question(card: .fixture(.connect))
        var tray = TrayMachine()
        tray.show(request)
        tray.begin(.once, automatic: false)
        tray.bind(7)
        let wrongSubject = OwnerCheck(
            checkID: "test", attempt: 7, question: request.id, method: .touchID, title: "", reason: "",
            fresh: true, allowPassphrase: true, error: nil, subject: "question"
        )
        let correct = OwnerCheck(
            checkID: "test", attempt: 7, question: request.id, method: .touchID, title: "", reason: "",
            fresh: true, allowPassphrase: true, error: nil, subject: "card"
        )
        let acceptedWrongSubject = tray.handle(.check(wrongSubject))
        let acceptedCorrect = tray.handle(.check(correct))
        #expect(!acceptedWrongSubject)
        #expect(acceptedCorrect)
        #expect(tray.state == .touch(correct))
        let cancelledOther = tray.handle(.cancel("another-check"))
        let cancelledCurrent = tray.handle(.cancel(correct.checkID))
        #expect(!cancelledOther)
        #expect(cancelledCurrent)
        #expect(tray.state == .waitingCore)
    }
}
