import Foundation
import Testing
@testable import ApassyVaultKit

/// The run questions of the Apple Watch over the in-memory watch core (ADR 0051): one inbox with
/// the access requests, the second tap, Deny-only and Open-on-iPhone-only cards, the background,
/// the removal, and only a verified receipt as "Answered on". Synthetic data and in-memory keys only.
@MainActor
@Suite struct WatchRunModelTests {
    private let team = WatchPreview.team

    private var now: UInt64 { UInt64(Date.now.timeIntervalSince1970) }

    /// Records what Open on iPhone sent.
    private actor Handoffs {
        var locators: [WatchRunLocator] = []
        func add(_ locator: WatchRunLocator) { locators.append(locator) }
    }

    /// A connected, open watch with `runs` (and `requests`) in its inbox.
    private func connected(
        runs: [(run: WatchRun, card: QuestionCard)], requests: [RelayAccessRequest] = [],
        keys: MemoryWatchAnswerKeys = MemoryWatchAnswerKeys(), settles: Bool = true
    ) async throws -> (WatchAppModel, PreviewWatchService, MemoryWatchAnswerKeys) {
        if keys.publicKey(team: team) == nil { _ = try keys.create(team: team) }
        let service = PreviewWatchService(
            state: .ready, requests: requests, runs: runs.map { $0.run },
            runCards: Dictionary(uniqueKeysWithValues: runs.map { ($0.run.id, $0.card) }), settles: settles)
        let replica = MemoryWatchReplicaStore(WatchReplicaSecret(passphrase: "synthetic-passphrase-1", team: team))
        let model = WatchAppModel(
            service: service, keys: keys, replica: replica, deviceName: "Synthetic Apple Watch Series",
            pollInterval: .milliseconds(10), retryDelays: [.zero, .zero])
        await model.scenePhaseChanged(.active)
        #expect(model.screen == .requests)
        return (model, service, keys)
    }

    private func productionRun(number: Int = 1, expiresIn: Int64 = 290) -> (run: WatchRun, card: QuestionCard) {
        WatchPreview.run(
            number: number, command: ["kubectl", "rollout", "restart", "deployment/shop"], production: true,
            policy: WatchPreview.policy(flags: ["production", "secret_output"], production: true),
            created: now - 10, expires: UInt64(Int64(now) + expiresIn))
    }

    private func plainRun(number: Int = 2, policy: WatchRunPolicy? = WatchPreview.policy()) -> (run: WatchRun, card: QuestionCard) {
        WatchPreview.run(number: number, command: ["npm", "test"], policy: policy, created: now - 20, expires: now + 280)
    }

    // MARK: - The inbox

    @Test func aMixedListShowsRequestsAndRunsInOneInbox() async throws {
        let keys = MemoryWatchAnswerKeys()
        let key = try keys.create(team: team)
        let request = WatchPreview.request(answerKey: key, created: now - 30, expires: now + 300)
        let run = plainRun()
        let ended = WatchPreview.run(
            number: 3, policy: WatchPreview.policy(), state: "expired", created: now - 500, expires: now - 100)
        let unreadable = WatchPreview.run(
            number: 4, policy: nil, problem: "Connect this watch again to read this question.", created: now - 5, expires: now + 200)
        let (model, _, _) = try await connected(runs: [run, ended, unreadable], requests: [request], keys: keys)
        let requests = model.requests
        #expect(requests.rows.map(\.id) == [request.id])
        #expect(requests.runs.rows.count == 3)
        // The ones that wait first, each group by the latest expiry; the expired run last. The
        // unreadable run cannot be answered, so it is with the ended ones.
        #expect(requests.inbox.map(\.id) == [request.id, run.run.id, unreadable.run.id, ended.run.id])
        #expect(requests.expiries.count == 4)
        #expect(requests.runs.currentPhase(for: unreadable.run.id) == .problem("Connect this watch again to read this question."))
        #expect(WatchRunText.rowStatus(unreadable.run, at: .now) == "Can't read this question")
        #expect(WatchRunText.title(unreadable.run) == "A question from Studio Mac")
        #expect(requests.runs.currentPhase(for: ended.run.id) == .expired)
    }

    @Test func productionAndTheWarningsOfThePolicyShowOnTheRun() async throws {
        let run = productionRun()
        let (model, _, _) = try await connected(runs: [run])
        let row = try #require(model.requests.runs.run(run.run.id))
        #expect(row.production == true)
        #expect(row.policy?.warnings == ["The command targets production.", "The command could print the secret."])
        #expect(row.policy?.secondTap == true)
        #expect(WatchRunText.title(row) == "Claude Code asks to run a command")
        #expect(WatchRunText.rowAccessibility(row, at: .now).contains(", Production, until "))
        // No answer before the facts: the card opens first, with the command as its arguments.
        #expect(model.requests.runs.currentPhase(for: row.id) == .loading)
        await model.requests.runs.open(row.id)
        #expect(model.requests.runs.card(for: row.id)?.run.command == ["kubectl", "rollout", "restart", "deployment/shop"])
        #expect(model.requests.runs.currentPhase(for: row.id) == .decide(allowOnce: true, notes: []))
    }

    // MARK: - Deny only and Open on iPhone only

    @Test func aDenyOnlyCardOffersDenyAndNoAllowOnce() async throws {
        let run = WatchPreview.run(
            number: 5, command: ["rm", "-rf", "build"], policy: WatchPreview.policy(allowOnce: false, flags: ["data_loss"]),
            action: .delete, created: now - 10, expires: now + 290)
        let (model, service, keys) = try await connected(runs: [run], settles: false)
        let runs = model.requests.runs
        let id = run.run.id
        await runs.open(id)
        #expect(runs.currentPhase(for: id) == .decide(allowOnce: false, notes: [WatchRunText.denyOnly(run.run)]))
        runs.allowOnce(id)
        await runs.answerFinished()
        #expect(await service.runPreparationCount() == 0)
        #expect(keys.signatureCount == 0)
        runs.deny(id)
        await runs.answerFinished()
        let posts = await service.postedRunAnswers()
        #expect(posts.count == 1 && posts.first?.kind == .deny && posts.first?.signature == nil)
        #expect(keys.signatureCount == 0)
        // An uncertain delivery says only that it was sent.
        #expect(runs.currentPhase(for: id) == .sent)
        #expect(runs.phase(for: id, at: .now.addingTimeInterval(61)) == .notConfirmed)
    }

    @Test func aRunWithoutAPolicyOffersOpenOnIPhoneOnly() async throws {
        let run = plainRun(policy: nil)
        let (model, service, _) = try await connected(runs: [run])
        let runs = model.requests.runs
        let id = run.run.id
        #expect(runs.currentPhase(for: id) == .openOnIPhoneOnly(notes: [WatchRunText.noPolicy(run.run)]))
        await runs.open(id)
        #expect(runs.currentPhase(for: id) == .openOnIPhoneOnly(notes: [WatchRunText.noPolicy(run.run)]))
        runs.deny(id)
        runs.allowOnce(id)
        await runs.answerFinished()
        #expect(await service.runPreparationCount() == 0)
        #expect(await service.postedRunAnswers().isEmpty)
        // Open on iPhone sends the locator only: team, asker, qid and digest.
        let handoffs = Handoffs()
        runs.setHandoff { locator in
            await handoffs.add(locator)
            return .sent
        }
        await runs.openOnIPhone(id)
        #expect(runs.handoff[id] == .sent)
        let sent = await handoffs.locators
        let locator = try #require(sent.first)
        let digest = try #require(run.run.digest)
        #expect(locator == WatchRunLocator(team: team, asker: run.card.askerDevice, qid: run.run.qid, digest: digest))
        let fields = try #require(locator.message[WatchRunLocator.messageKey] as? [String: Any])
        #expect(Set(fields.keys) == ["team", "asker", "qid", "digest"])
        #expect(WatchRunLocator(message: locator.message) == locator)
    }

    @Test func anUnreachableIPhoneLeavesTheQuestionOpenOnTheMac() async throws {
        let run = plainRun()
        let (model, service, _) = try await connected(runs: [run])
        let runs = model.requests.runs
        let id = run.run.id
        await runs.open(id)
        runs.setHandoff { _ in .unreachable }
        await runs.openOnIPhone(id)
        #expect(runs.handoff[id] == .failed("Your iPhone can't be reached. The question stays open on Studio Mac."))
        #expect(await service.postedRunAnswers().isEmpty)
        #expect(runs.currentPhase(for: id) == .decide(allowOnce: true, notes: []))
    }

    // MARK: - The second tap

    @Test func allowOnceWithASecondTapConfirmsBeforeItSigns() async throws {
        let run = productionRun()
        let (model, service, keys) = try await connected(runs: [run])
        let runs = model.requests.runs
        let id = run.run.id
        await runs.open(id)
        runs.allowOnce(id)
        #expect(runs.currentPhase(for: id) == .confirm)
        // Nothing is prepared or signed before Confirm.
        #expect(await service.runPreparationCount() == 0)
        #expect(keys.signatureCount == 0)
        runs.confirmAllowOnce(id)
        await runs.answerFinished()
        #expect(keys.signatureCount == 1)
        let posts = await service.postedRunAnswers()
        #expect(posts.count == 1 && posts.first?.kind == .approve && posts.first?.signature != nil)
        guard case .result(let result) = runs.currentPhase(for: id) else {
            Issue.record("not a result: \(runs.currentPhase(for: id))")
            return
        }
        #expect(result.outcome == .allowedOnce && result.answeredOn == "This watch" && result.byThisWatch)
        #expect(runs.isConfirmedHere(id))
    }

    @Test func cancelOnTheConfirmationScreenSignsAndSendsNothing() async throws {
        let run = productionRun()
        let (model, service, keys) = try await connected(runs: [run])
        let runs = model.requests.runs
        let id = run.run.id
        await runs.open(id)
        runs.allowOnce(id)
        #expect(runs.currentPhase(for: id) == .confirm)
        runs.cancelConfirmation(id)
        #expect(runs.currentPhase(for: id) == .decide(allowOnce: true, notes: []))
        // A Confirm without a first tap does nothing.
        runs.confirmAllowOnce(id)
        await runs.answerFinished()
        #expect(keys.signatureCount == 0)
        #expect(await service.runPreparationCount() == 0)
        #expect(await service.postedRunAnswers().isEmpty)
    }

    @Test func allowOnceWithoutASecondTapSignsAtOnce() async throws {
        let run = plainRun()
        let (model, service, keys) = try await connected(runs: [run])
        let runs = model.requests.runs
        let id = run.run.id
        #expect(run.run.policy?.secondTap == false)
        await runs.open(id)
        runs.allowOnce(id)
        #expect(runs.currentPhase(for: id) != .confirm)
        await runs.answerFinished()
        #expect(keys.signatureCount == 1)
        #expect(await service.postedRunAnswers().first?.kind == .approve)
    }

    @Test func aRefusedWristCheckSendsNothingAndKeepsDeny() async throws {
        let keys = MemoryWatchAnswerKeys(refusesWrist: true)
        let run = plainRun()
        let (model, service, _) = try await connected(runs: [run], keys: keys)
        let runs = model.requests.runs
        let id = run.run.id
        await runs.open(id)
        runs.allowOnce(id)
        await runs.answerFinished()
        #expect(await service.postedRunAnswers().isEmpty)
        #expect(runs.currentPhase(for: id) == .decide(allowOnce: true, notes: [WatchRunText.notOnWrist]))
        #expect(await service.runCancelCount() > 0)
    }

    // MARK: - Cancellation

    @Test func theBackgroundCancelsTheWristCheckAndDropsThePreparation() async throws {
        let keys = MemoryWatchAnswerKeys(checkTime: .seconds(5))
        let run = plainRun()
        let (model, service, _) = try await connected(runs: [run], keys: keys)
        let runs = model.requests.runs
        let id = run.run.id
        await runs.open(id)
        runs.allowOnce(id)
        var waited = 0
        while await service.runPreparationCount() == 0, waited < 200 {
            try await Task.sleep(for: .milliseconds(5))
            waited += 1
        }
        #expect(runs.currentPhase(for: id) == .checkingWrist)
        let cancels = await service.runCancelCount()
        await model.scenePhaseChanged(.background)
        #expect(runs.rows.isEmpty && runs.cards.isEmpty)
        #expect(runs.progress[id] == nil)
        waited = 0
        while await service.runCancelCount() == cancels, waited < 200 {
            try await Task.sleep(for: .milliseconds(5))
            waited += 1
        }
        #expect(await service.runCancelCount() > cancels)
        #expect(await service.postedRunAnswers().isEmpty)
        #expect(keys.signatureCount == 0)
    }

    @Test func theBackgroundEndsTheConfirmationScreen() async throws {
        let run = productionRun()
        let (model, _, keys) = try await connected(runs: [run])
        let runs = model.requests.runs
        let id = run.run.id
        await runs.open(id)
        runs.allowOnce(id)
        #expect(runs.progress[id] == .confirming)
        await model.scenePhaseChanged(.background)
        #expect(runs.progress[id] == nil)
        await model.scenePhaseChanged(.active)
        await runs.open(id)
        runs.confirmAllowOnce(id)
        await runs.answerFinished()
        #expect(keys.signatureCount == 0)
        #expect(runs.currentPhase(for: id) == .decide(allowOnce: true, notes: []))
    }

    @Test func aRemovedWatchDropsItsRuns() async throws {
        let run = plainRun()
        let (model, service, _) = try await connected(runs: [run])
        #expect(model.requests.runs.rows.count == 1)
        await service.setState(.removed)
        await model.refreshRequests()
        #expect(model.screen == .removed)
        #expect(model.requests.runs.rows.isEmpty)
        #expect(model.requests.inbox.isEmpty)
    }

    // MARK: - Stale, expired, and spent

    @Test func aStalePreparationSendsNothing() async throws {
        let run = plainRun()
        let (model, service, _) = try await connected(runs: [run])
        let runs = model.requests.runs
        let id = run.run.id
        await runs.open(id)
        await service.failNextRunPrepare(VaultError(.staleAnswer, "This answer is too old to send. Answer again."))
        runs.deny(id)
        await runs.answerFinished()
        #expect(await service.postedRunAnswers().isEmpty)
        #expect(runs.currentPhase(for: id)
            == .decide(allowOnce: true, notes: ["Nothing was sent. This answer is too old to send. Answer again."]))
        // Another answer may be tried.
        runs.deny(id)
        await runs.answerFinished()
        #expect(await service.postedRunAnswers().count == 1)
    }

    @Test func aChangedRunIsOpenedAgainBeforeAnAnswer() async throws {
        let run = plainRun()
        let (model, service, _) = try await connected(runs: [run])
        let runs = model.requests.runs
        let id = run.run.id
        await runs.open(id)
        #expect(runs.card(for: id) != nil)
        // The Mac posted the run again with another digest.
        let changed = WatchPreview.run(number: 7, command: ["npm", "publish"], policy: WatchPreview.policy(), created: now - 5, expires: now + 280)
        let moved = WatchRun(
            vaultID: run.run.vaultID, qid: run.run.qid, state: "open", askerName: run.run.askerName,
            expiresAt: run.run.expiresAt, digest: changed.run.digest, agent: run.run.agent, action: run.run.action,
            production: false, policy: run.run.policy)
        await service.setRuns([moved], cards: [moved.id: changed.card])
        await runs.refresh()
        #expect(runs.card(for: id) == nil)
        #expect(runs.currentPhase(for: id) == .loading)
        runs.deny(id)
        await runs.answerFinished()
        #expect(await service.postedRunAnswers().isEmpty)
        await runs.open(id)
        #expect(runs.card(for: id)?.run.command == ["npm", "publish"])
    }

    @Test func anExpiredOrEndedRunHasNoControls() async throws {
        let expired = WatchPreview.run(
            number: 8, policy: WatchPreview.policy(), state: "expired", created: now - 400, expires: now - 100)
        let ended = WatchPreview.run(
            number: 9, policy: WatchPreview.policy(), state: "settled", created: now - 20, expires: now + 280)
        let late = WatchPreview.run(number: 10, policy: WatchPreview.policy(), created: now - 400, expires: now - 1)
        let (model, service, _) = try await connected(runs: [expired, ended, late])
        let runs = model.requests.runs
        for run in [expired, ended, late] {
            await runs.open(run.run.id)
            runs.deny(run.run.id)
            runs.allowOnce(run.run.id)
            await runs.answerFinished()
        }
        #expect(runs.currentPhase(for: expired.run.id) == .expired)
        #expect(runs.currentPhase(for: late.run.id) == .expired)
        // Settled without a verified receipt: no "Answered on", no control.
        #expect(runs.currentPhase(for: ended.run.id) == .ended)
        #expect(WatchRunText.rowStatus(ended.run, at: .now) == "Not confirmed")
        #expect(await service.runPreparationCount() == 0)
    }

    @Test func tooManyAnswersStopsTheAnswersOfThisWatch() async throws {
        let run = plainRun()
        let (model, service, _) = try await connected(runs: [run])
        let runs = model.requests.runs
        let id = run.run.id
        await runs.open(id)
        let message = "This watch answered this question three times. Answer on the Mac."
        await service.failNextRunPrepare(VaultError(.tooManyAnswers, message))
        runs.deny(id)
        await runs.answerFinished()
        #expect(runs.currentPhase(for: id) == .answerElsewhere(message))
        runs.deny(id)
        runs.allowOnce(id)
        await runs.answerFinished()
        #expect(await service.runPreparationCount() == 0)
        #expect(await service.postedRunAnswers().isEmpty)
    }

    @Test func aPostWithoutAnAnswerStaysNotConfirmed() async throws {
        let run = plainRun()
        let (model, service, _) = try await connected(runs: [run], settles: false)
        let runs = model.requests.runs
        let id = run.run.id
        await runs.open(id)
        for _ in 0..<3 { await service.failNextRunAnswer(VaultError(.relayUnreachable, "The relay can't be reached.")) }
        runs.deny(id)
        await runs.answerFinished()
        // Three posts of the same bytes, then "Not confirmed"; never a new answer by itself.
        #expect(await service.postedRunAnswers().count == 3)
        #expect(await service.runPreparationCount() == 1)
        #expect(runs.progress[id] == .uncertain(.deny))
        #expect(runs.currentPhase(for: id) == .notConfirmed)
        runs.deny(id)
        await runs.answerFinished()
        #expect(await service.postedRunAnswers().count == 3)
    }

    @Test func aStopAfterAPostThatMayHaveArrivedIsNotConfirmed() async throws {
        let run = plainRun()
        let (model, service, _) = try await connected(runs: [run], settles: false)
        let runs = model.requests.runs
        let id = run.run.id
        await runs.open(id)
        await service.failNextRunAnswer(VaultError(.relayUnreachable, "The relay can't be reached."))
        await service.failNextRunAnswer(
            VaultError(.historyStorageUnavailable, "This watch could not save its answer guard. Answer on the Mac."))
        runs.deny(id)
        await runs.answerFinished()
        // The first post may have arrived: "Not confirmed", never "Answer on the Mac", and
        // no claim that it was sent.
        #expect(runs.progress[id] == .uncertain(.deny))
        #expect(runs.currentPhase(for: id) == .notConfirmed)
    }

    // MARK: - The receipt

    @Test func onlyAVerifiedReceiptSaysAnsweredOn() async throws {
        let run = plainRun()
        let (model, service, _) = try await connected(runs: [run], settles: false)
        let runs = model.requests.runs
        let id = run.run.id
        await runs.open(id)
        runs.deny(id)
        await runs.answerFinished()
        #expect(runs.currentPhase(for: id) == .sent)
        #expect(!runs.isConfirmedHere(id))
        // The Mac settled it with a settle v2 that the core verified.
        await service.setRuns([WatchPreview.settled(run.run, kind: .deny, byWatch: true)])
        await runs.refresh()
        guard case .result(let result) = runs.currentPhase(for: id) else {
            Issue.record("not a result: \(runs.currentPhase(for: id))")
            return
        }
        #expect(result.outcome == .denied && result.answeredOn == "This watch")
        #expect(result.lines(mac: "Studio Mac") == ["Nothing ran.", "Answered on This watch"])
        #expect(runs.isConfirmedHere(id))
    }

    @Test func aReceiptOfAnotherDeviceNamesThatDevice() async throws {
        let run = plainRun()
        let settled = WatchPreview.settled(run.run, kind: .approve, byWatch: false)
        let (model, _, _) = try await connected(runs: [(settled, run.card)])
        let runs = model.requests.runs
        guard case .result(let result) = runs.currentPhase(for: settled.id) else {
            Issue.record("not a result")
            return
        }
        // An iPhone's approval is "Allowed": "Allowed once" is a watch's Allow Once only.
        #expect(result.outcome == .allowed && result.answeredOn == "Synthetic iPhone" && !result.byThisWatch)
        #expect(!runs.isConfirmedHere(settled.id))
    }
}
