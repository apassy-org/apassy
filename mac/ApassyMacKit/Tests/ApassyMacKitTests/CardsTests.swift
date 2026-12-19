import Foundation
import Testing
import Synchronization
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

    @Test @MainActor func aPriorityCardTakesThePlaceOfTheInterruptedRun() async throws {
        let fake = FakeTransport(questions: .queue)
        let model = QuestionsModel(core: MacCore(transport: fake))
        await model.load()
        let run = try #require(model.question)
        var card = CardRequest.fixture(.browser)
        card.priority = true
        let snapshot = CardSnapshot(questions: [card], attempt: nil, interruptedRun: run.id)
        let payload = String(decoding: try JSONEncoder().encode(snapshot), as: UTF8.self)
        await fake.register(op: "cards") { _, _ in #"{"ok":true,"result":"# + payload + "}" }
        await model.load()
        #expect(model.question?.id == card.id)
        #expect(model.waiting.map(\.id).contains(run.id))
    }

    @Test @MainActor func cardPostedBeforeAutomaticStartMovesInFront() async throws {
        let fake = FakeTransport(questions: .queue)
        let model = QuestionsModel(core: MacCore(transport: fake), automaticDelay: .zero)
        await model.load()
        let run = try #require(model.question)
        var card = CardRequest.fixture(.browser)
        card.autoStart = true
        await fake.showCards([card])
        await model.load()
        #expect(model.question?.id == run.id)

        card.priority = true
        let payload = String(decoding: try JSONEncoder().encode(
            CardSnapshot(questions: [card], attempt: nil, interruptedRun: run.id)
        ), as: UTF8.self)
        await fake.register(op: "question_answer") { transport, data in
            let request = try JSONDecoder().decode(CardAnswerRequest.self, from: data)
            #expect(request.auto)
            transport.register(op: "cards") { _, _ in #"{"ok":true,"result":"# + payload + "}" }
            return #"{"ok":false,"error":{"code":"not_offered","message":"The service card goes first."}}"#
        }
        let cardChecks = Mutex(0)
        await fake.register(op: "card_answer") { _, data in
            let request = try JSONDecoder().decode(CardAnswerRequest.self, from: data)
            #expect(request.auto)
            cardChecks.withLock { $0 += 1 }
            return #"{"ok":true,"result":{"state":"checking","attempt":1}}"#
        }

        await model.panelDidShow(for: run)
        #expect(model.question?.id == card.id)
        #expect(model.waiting.contains { $0.id == run.id })
        #expect(cardChecks.withLock { $0 } == 0)
        await model.panelDidShow()
        #expect(cardChecks.withLock { $0 } == 1)
    }

    @Test @MainActor func laterOnRunShowsTheFirstUnhiddenCard() async throws {
        let fake = FakeTransport(questions: .queue)
        let model = QuestionsModel(core: MacCore(transport: fake))
        await model.load()
        let run = try #require(model.question)
        let hidden = CardRequest.fixture(.cli)
        let next = CardRequest(
            id: hidden.id + 1, title: "Fill a credential", source: .browser, facts: [],
            secondsLeft: 120, readOnly: false, canAllow: true, device: nil, notificationKey: nil
        )
        await fake.showCards([hidden, next])
        await model.summon(id: hidden.id)
        await model.later()
        #expect(model.question?.id == run.id)
        await model.later()
        #expect(model.question?.id == next.id)
    }

    @Test(arguments: [false, true])
    @MainActor func interruptionNeverCancelsAClickedCheck(markerAlreadyRead: Bool) async throws {
        let fake = FakeTransport(questions: .queue)
        let model = QuestionsModel(core: MacCore(transport: fake))
        model.start()
        defer { model.stop() }
        await model.load()
        let run = try #require(model.question)
        var card = CardRequest.fixture(.browser)
        card.priority = true
        let payload = String(decoding: try JSONEncoder().encode(
            CardSnapshot(questions: [card], attempt: nil, interruptedRun: run.id)
        ), as: UTF8.self)
        if markerAlreadyRead {
            await fake.register(op: "cards") { _, _ in #"{"ok":true,"result":"# + payload + "}" }
            await model.load()
            #expect(model.question?.id == card.id)
            await model.summon(id: run.id)
            #expect(model.question?.id == run.id)
        }
        await model.answer(.once)
        try await waitFor { model.ownerCheck != nil }
        let check = try #require(model.ownerCheck)
        #expect(model.tray.state == .touch(check))

        if !markerAlreadyRead {
            await fake.register(op: "cards") { _, _ in #"{"ok":true,"result":"# + payload + "}" }
        }
        await model.load()
        await model.load()
        #expect(model.question?.id == run.id)
        #expect(model.ownerCheck == check)
        await model.finishTouch(check.checkID, outcome: .passed)
        #expect(model.tray.state == .success(.once))
    }

    @Test @MainActor func typingMarksThePassphraseCheckWithoutSendingText() async throws {
        let fake = FakeTransport(questions: .answers)
        let model = QuestionsModel(core: MacCore(transport: fake))
        model.start()
        defer { model.stop() }
        await model.load()
        await model.panelDidShow()
        try await waitFor { model.ownerCheck != nil }
        let touch = try #require(model.ownerCheck)
        await model.finishTouch(touch.checkID, outcome: .unavailable)
        try await waitFor { model.ownerCheck?.method == .passphrase }
        let passphrase = try #require(model.ownerCheck)
        let marks = Mutex(0)
        await fake.register(op: "owner_check_engaged") { _, data in
            let body = try #require(JSONSerialization.jsonObject(with: data) as? [String: String])
            #expect(body == ["op": "owner_check_engaged", "check_id": passphrase.checkID])
            marks.withLock { $0 += 1 }
            return #"{"ok":true,"result":{}}"#
        }
        model.engagePassphrase(checkID: touch.checkID)
        model.engagePassphrase(checkID: passphrase.checkID)
        model.engagePassphrase(checkID: passphrase.checkID)
        try await waitFor { marks.withLock { $0 } == 1 }
        #expect(model.tray.hasOwnerAnswer)
    }

    @Test @MainActor func theNextRunWaitsAfterAnOwnerCheck() async throws {
        let fake = FakeTransport(questions: .queue)
        let model = QuestionsModel(
            core: MacCore(transport: fake), resultHold: .milliseconds(5), automaticDelay: .milliseconds(150)
        )
        model.start()
        defer { model.stop() }
        await model.load()
        await model.panelDidShow()
        try await waitFor { model.ownerCheck != nil }
        let first = try #require(model.ownerCheck)
        await model.finishTouch(first.checkID, outcome: .passed)
        try await waitFor { model.question?.id != first.question }
        let next = try #require(model.question)
        let visible = Task { await model.panelDidShow(for: next) }
        try await Task.sleep(for: .milliseconds(25))
        #expect(model.tray.attempt == nil)
        #expect(model.ownerCheck == nil)
        await visible.value
        try await waitFor { model.ownerCheck?.question == next.id }
    }

    @Test @MainActor func aCardThatFollowsAnOwnerCheckWaits() async throws {
        let fake = FakeTransport(questions: .queue)
        let model = QuestionsModel(
            core: MacCore(transport: fake), resultHold: .milliseconds(5), automaticDelay: .milliseconds(400)
        )
        model.start()
        defer { model.stop() }
        await model.load()
        await model.panelDidShow()
        try await waitFor { model.ownerCheck != nil }
        let first = try #require(model.ownerCheck)
        var card = CardRequest.fixture(.browser)
        card.autoStart = true
        card.priority = true
        await fake.showCards([card])
        let answers = Mutex(0)
        await fake.register(op: "card_answer") { _, _ in
            answers.withLock { $0 += 1 }
            return #"{"ok":true,"result":{"state":"checking","attempt":1}}"#
        }
        await model.finishTouch(first.checkID, outcome: .passed)
        try await waitFor { model.question?.id == card.id }
        let next = try #require(model.question)
        let visible = Task { await model.panelDidShow(for: next) }
        try await Task.sleep(for: .milliseconds(40))
        #expect(answers.withLock { $0 } == 0)
        await visible.value
        #expect(answers.withLock { $0 } == 1)
    }

    @Test @MainActor func theFirstCheckAfterAVaultUnlockWaits() async throws {
        let fake = FakeTransport(state: .unlocked)
        let model = QuestionsModel(core: MacCore(transport: fake), automaticDelay: .milliseconds(400))
        var card = CardRequest.fixture(.browser)
        card.autoStart = true
        await fake.showCards([card])
        let vault = Mutex(Session.State.locked)
        await fake.register(op: "questions") { _, _ in
            let snapshot = QuestionSnapshot(
                broker: true, vault: vault.withLock { $0 }, questions: [], closed: [], attempt: nil
            )
            return #"{"ok":true,"result":"# + String(decoding: try JSONEncoder().encode(snapshot), as: UTF8.self) + "}"
        }
        let answers = Mutex(0)
        await fake.register(op: "card_answer") { _, _ in
            answers.withLock { $0 += 1 }
            return #"{"ok":true,"result":{"state":"checking","attempt":1}}"#
        }
        await model.load()
        #expect(model.question == nil)
        // A Touch ID unlock happened just now: the card waits like a request after a check.
        vault.withLock { $0 = .unlocked }
        await model.load()
        #expect(model.question?.id == card.id)
        let visible = Task { await model.panelDidShow() }
        try await Task.sleep(for: .milliseconds(40))
        #expect(answers.withLock { $0 } == 0)
        await visible.value
        #expect(answers.withLock { $0 } == 1)
    }

    @MainActor private func cardsReply(
        _ cards: [CardRequest], run: UInt64?, generation: UInt64?
    ) throws -> String {
        var snapshot = CardSnapshot(questions: cards, attempt: nil, interruptedRun: run)
        snapshot.interruption = generation
        return #"{"ok":true,"result":"# + String(decoding: try JSONEncoder().encode(snapshot), as: UTF8.self) + "}"
    }

    @Test @MainActor func hiddenTargetsHoldAllowButNotTheAutomaticCheck() async throws {
        let fake = FakeTransport(state: .unlocked)
        let model = QuestionsModel(core: MacCore(transport: fake), automaticDelay: .seconds(5))
        var card = CardRequest.fixture(.browser)
        card.autoStart = true
        await fake.showCards([card])
        let answers = Mutex<[CardAnswerRequest]>([])
        await fake.register(op: "card_answer") { _, data in
            let request = try JSONDecoder().decode(CardAnswerRequest.self, from: data)
            answers.withLock { $0.append(request) }
            // A busy automatic start leaves the answers in the tray.
            return request.auto
                ? #"{"ok":false,"error":{"code":"busy","message":"A check is active."}}"#
                : #"{"ok":true,"result":{"state":"checking","attempt":1}}"#
        }
        await model.load()
        #expect(model.question?.id == card.id)
        model.setTargetsSeen(false, for: card.id)
        #expect(model.unseenTargets == [card.id])
        let clock = ContinuousClock()
        let begin = clock.now
        await model.panelDidShow()
        // The first request has no pause, and the hidden target does not hold the check.
        #expect(clock.now - begin < .seconds(1))
        #expect(answers.withLock { $0.map(\.auto) } == [true])

        await model.answer(.once)
        #expect(answers.withLock { $0.count } == 1)
        model.setTargetsSeen(true, for: card.id)
        #expect(model.unseenTargets.isEmpty)
        await model.answer(.once)
        #expect(answers.withLock { $0.map(\.auto) } == [true, false])
    }

    @Test @MainActor func hiddenTargetsNeverHoldDeny() async throws {
        let fake = FakeTransport(state: .unlocked)
        let model = QuestionsModel(core: MacCore(transport: fake), automaticDelay: .seconds(5))
        let card = CardRequest.fixture(.browser)
        await fake.showCards([card])
        let answers = Mutex<[CardAnswerRequest]>([])
        await fake.register(op: "card_answer") { _, data in
            let request = try JSONDecoder().decode(CardAnswerRequest.self, from: data)
            answers.withLock { $0.append(request) }
            return #"{"ok":true,"result":{"state":"checking","attempt":1}}"#
        }
        await model.load()
        model.setTargetsSeen(false, for: card.id)
        #expect(model.unseenTargets == [card.id])
        await model.panelDidShow()
        await model.answer(.deny)
        try await waitFor { answers.withLock { $0.count } == 1 }
        #expect(answers.withLock { $0[0].auto } == false)
    }

    @Test @MainActor func aPriorityCardTakesThePlaceOfAnInterruptedRemoteCard() async throws {
        let fake = FakeTransport(state: .unlocked)
        let model = QuestionsModel(core: MacCore(transport: fake))
        var browser = CardRequest.fixture(.browser)
        let remote = CardRequest(
            id: browser.id + 1, title: "Test agent requests execution", source: .remote, facts: [],
            secondsLeft: 120, readOnly: false, canAllow: true, device: "Office Mac", notificationKey: 1234
        )
        await fake.showCards([remote])
        await model.load()
        #expect(model.question?.id == remote.id)
        // A browser fill ends the automatic check of the remote card (ADR 0030, 2026-12-18).
        browser.priority = true
        let reply = try cardsReply([remote, browser], run: remote.id, generation: 1)
        await fake.register(op: "cards") { _, _ in reply }
        await model.load()
        #expect(model.question?.id == browser.id)
        #expect(model.waiting.map(\.id).contains(remote.id))
    }

    @Test @MainActor func aCardThatFitsStartsItsCheckAtOnce() async throws {
        let fake = FakeTransport(state: .unlocked)
        let model = QuestionsModel(core: MacCore(transport: fake), automaticDelay: .zero)
        var card = CardRequest.fixture(.browser)
        card.autoStart = true
        await fake.showCards([card])
        let answers = Mutex(0)
        await fake.register(op: "card_answer") { _, _ in
            answers.withLock { $0 += 1 }
            return #"{"ok":true,"result":{"state":"checking","attempt":1}}"#
        }
        await model.load()
        model.setTargetsSeen(true, for: card.id)
        #expect(model.unseenTargets.isEmpty)
        await model.panelDidShow()
        #expect(answers.withLock { $0 } == 1)
    }

    @Test func targetRowsFormCountedGroups() {
        let rows = [
            CardRow(label: "Action", value: "Delete", kind: .delete),
            CardRow(label: "Destinations", value: "a.test", kind: .destinations),
            CardRow(label: "", value: "b.test", kind: .destinations),
            CardRow(label: "", value: "c.test", kind: .destinations),
            CardRow(label: "Credential", value: "Key", kind: .target),
            CardRow(label: "Folder", value: "/tmp", kind: .value),
            CardRow(label: "To", value: "a@example.test", kind: .recipient),
        ]
        #expect(CardRow.targetGroups(rows) == [
            .init(start: 1, count: 3, noun: "destinations"),
            .init(start: 4, count: 1, noun: "credentials"),
            .init(start: 6, count: 1, noun: "recipients"),
        ])
    }

    @Test @MainActor func aSecondInterruptionOfTheSameRunMovesToTheNewCard() async throws {
        let fake = FakeTransport(questions: .queue)
        let model = QuestionsModel(core: MacCore(transport: fake))
        model.start()
        defer { model.stop() }
        await model.load()
        let run = try #require(model.question)
        await model.answer(.once)
        try await waitFor { model.ownerCheck != nil }
        let check = try #require(model.ownerCheck)

        var first = CardRequest.fixture(.browser)
        first.priority = true
        let firstReply = try cardsReply([first], run: run.id, generation: 1)
        await fake.register(op: "cards") { _, _ in firstReply }
        await model.load()
        // A clicked check keeps the run; this interruption is used up.
        #expect(model.question?.id == run.id)
        await model.finishTouch(check.checkID, outcome: .cancelled)
        try await waitFor { model.tray.state == .answers }

        var second = CardRequest(
            id: first.id + 1, title: "Use a passkey", source: .autofill, facts: [],
            secondsLeft: 120, readOnly: false, canAllow: true, device: nil, notificationKey: nil
        )
        second.priority = true
        let secondReply = try cardsReply([second], run: run.id, generation: 2)
        await fake.register(op: "cards") { _, _ in secondReply }
        await model.load()
        #expect(model.question?.id == second.id)
    }

    @Test @MainActor func aRunThatTheOwnerOpensStaysOpen() async throws {
        let fake = FakeTransport(questions: .queue)
        let model = QuestionsModel(core: MacCore(transport: fake), automaticDelay: .zero)
        await model.load()
        let run = try #require(model.question)
        var card = CardRequest.fixture(.browser)
        card.priority = true
        let reply = try cardsReply([card], run: run.id, generation: 1)
        await fake.register(op: "cards") { _, _ in reply }
        await model.load()
        #expect(model.question?.id == card.id)

        let bumped = try cardsReply([card], run: run.id, generation: 2)
        await fake.register(op: "question_answer") { transport, _ in
            transport.register(op: "cards") { _, _ in bumped }
            return #"{"ok":false,"error":{"code":"not_offered","message":"The service card goes first."}}"#
        }
        await model.summon(id: run.id)
        #expect(model.question?.id == run.id)
        await model.panelDidShow(for: run)
        await model.load()
        #expect(model.question?.id == run.id)
    }

    @Test @MainActor func thePauseEndsWhenNoCheckFollowedIt() async throws {
        let fake = FakeTransport(questions: .queue)
        let model = QuestionsModel(
            core: MacCore(transport: fake), resultHold: .milliseconds(5), automaticDelay: .milliseconds(400)
        )
        model.start()
        defer { model.stop() }
        await model.load()
        await model.panelDidShow()
        try await waitFor { model.ownerCheck != nil }
        let first = try #require(model.ownerCheck)
        await model.finishTouch(first.checkID, outcome: .passed)
        try await waitFor { model.question?.id != first.question }
        let second = try #require(model.question)

        let starts = Mutex(0)
        await fake.register(op: "question_answer") { _, _ in
            starts.withLock { $0 += 1 }
            return #"{"ok":false,"error":{"code":"not_offered","message":"Not offered."}}"#
        }
        await model.panelDidShow(for: second)
        #expect(starts.withLock { $0 } == 1)
        await fake.simulateClose(second.id)
        await model.load()
        // The panel shows the closed request briefly, then the next one.
        try await waitFor { model.question != nil && model.question?.id != second.id }
        let third = try #require(model.question)
        let clock = ContinuousClock()
        let begin = clock.now
        await model.panelDidShow(for: third)
        #expect(starts.withLock { $0 } == 2)
        #expect(clock.now - begin < .milliseconds(300))
    }

    @MainActor private func waitFor(_ condition: () -> Bool) async throws {
        let deadline = ContinuousClock.now.advanced(by: .seconds(2))
        while !condition(), ContinuousClock.now < deadline {
            try await Task.sleep(for: .milliseconds(5))
        }
        try #require(condition())
    }

    @Test @MainActor func laterAndCloseHideOnlyTheCurrentCard() async {
        let fake = FakeTransport(state: .unlocked)
        let model = QuestionsModel(core: MacCore(transport: fake))
        let first = CardRequest.fixture(.remote)
        let second = CardRequest(
            id: first.id + 1, title: "Second card", source: .cli, facts: [],
            secondsLeft: 120, readOnly: false, canAllow: true, device: nil, notificationKey: nil
        )
        let third = CardRequest(
            id: first.id + 2, title: "Third card", source: .browser, facts: [],
            secondsLeft: 120, readOnly: false, canAllow: true, device: nil, notificationKey: nil
        )
        await fake.showCards([first, second, third])
        await model.load()
        #expect(model.question?.id == first.id)
        await model.later()
        #expect(model.question?.id == second.id)
        await model.panelClosed()
        #expect(model.question?.id == third.id)
        await model.later()
        #expect(model.question == nil)
    }

    @Test @MainActor func automaticCheckWaitsForThePanelAndDoesNotRetryWhenBusy() async throws {
        let calls = Mutex(0)
        let fake = FakeTransport(state: .unlocked)
        let model = QuestionsModel(core: MacCore(transport: fake), automaticDelay: .seconds(5))
        var card = CardRequest.fixture(.browser)
        card.autoStart = true
        await fake.showCards([card])
        await fake.register(op: "card_answer") { _, data in
            let answer = try JSONDecoder().decode(CardAnswerRequest.self, from: data)
            #expect(answer.auto == true)
            calls.withLock { $0 += 1 }
            return #"{"ok":false,"error":{"code":"busy","message":"A check is active."}}"#
        }
        await model.load()
        #expect(calls.withLock { $0 } == 0)
        let clock = ContinuousClock()
        let begin = clock.now
        await model.panelDidShow()
        #expect(clock.now - begin < .seconds(1))
        #expect(calls.withLock { $0 } == 1)
        await model.load()
        await model.panelDidShow()
        #expect(calls.withLock { $0 } == 1)
    }

    @Test func longMailKeepsAllowOffUntilTheEndWasVisible() {
        let mail = CardRequest.fixture(.mail, long: true)
        #expect(mail.rows.filter { $0.kind == .recipient }.count == 8)
        #expect(mail.mailBody?.hasSuffix("Line 140 of the body.") == true)
        var review = MailReviewProgress()
        review.observe(visibleBottom: 236, contentHeight: 2_500)
        #expect(!review.endWasVisible)
        review.observe(visibleBottom: 2_450, contentHeight: 2_500)
        #expect(!review.endWasVisible)
        review.observe(visibleBottom: 2_500, contentHeight: 2_500)
        #expect(review.endWasVisible)
    }

    @Test func anActivityIdIsNeverUsedAsADecisionId() throws {
        let decoder = JSONDecoder()
        let activity = try decoder.decode(RequestActivation.self, from: Data(#"{"kind":"history_activity","id":57}"#.utf8))
        let decision = try decoder.decode(RequestActivation.self, from: Data(#"{"kind":"history","id":12}"#.utf8))
        #expect(activity.id == 57)
        #expect(activity.historyFilter == nil)
        #expect(decision.historyFilter == "entry=12")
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
