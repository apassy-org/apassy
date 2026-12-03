import Foundation
import Testing
@testable import ApassyVaultKit

/// Explicit typed dispatch fixture; no Secure Enclave or biometric claim.
private final class WatchModelPQKeys: AccessOwnerApprovalKeys, @unchecked Sendable {
    static let publicBytes = Data(repeating: 9, count: 1952)
    let refusesWrist: Bool
    let checkTime: Duration
    init(refusesWrist: Bool = false, checkTime: Duration = .zero) {
        self.refusesWrist = refusesWrist; self.checkTime = checkTime
    }
    func publicKey(keyID: String) throws -> Data { Self.publicBytes }
    func attempt(keyID: String) throws -> any AccessOwnerApprovalAttempt { Attempt(keys: self) }
    private final class Attempt: AccessOwnerApprovalAttempt, @unchecked Sendable {
        let keys: WatchModelPQKeys
        let lock = NSLock()
        var cancelled = false
        init(keys: WatchModelPQKeys) { self.keys = keys }
        func cancel() { lock.withLock { cancelled = true } }
        func sign(request: RelayAccessRequest, prepared: PreparedAccessAnswer, reason: String) async throws -> Data {
            try prepared.validateApproval(for: request, choice: .allow_once)
            if keys.checkTime > .zero { try? await Task.sleep(for: keys.checkTime) }
            guard !lock.withLock({ cancelled }) else { throw WatchKeyError.cancelled }
            guard !keys.refusesWrist else { throw WatchKeyError.notOnWrist }
            return Data("APQ2".utf8) + Data(repeating: 3, count: 3309)
        }
    }
}

/// The models of the Apple Watch over the in-memory watch core (ADR 0039): the connection, the
/// answers, the background, and the removal. Synthetic data and in-memory keys only.
@MainActor
@Suite struct WatchModelTests {
    private let team = WatchPreview.team

    private func model(
        _ service: PreviewWatchService, keys: MemoryWatchAnswerKeys, replica: MemoryWatchReplicaStore,
        ownerKeys: any AccessOwnerApprovalKeys = WatchModelPQKeys()
    ) -> WatchAppModel {
        WatchAppModel(
            service: service, keys: keys, replica: replica, deviceName: "Synthetic Apple Watch Series",
            pollInterval: .milliseconds(10), retryDelays: [.zero, .zero], ownerKeys: ownerKeys)
    }

    /// A connected watch with one open request whose row holds the key of this watch.
    private func connected(
        keys: MemoryWatchAnswerKeys = MemoryWatchAnswerKeys(), state: WatchStatus.State = .ready,
        settles: Bool = true, registered: Data? = nil, refusesWrist: Bool = false, checkTime: Duration = .zero
    ) throws -> (WatchAppModel, PreviewWatchService, MemoryWatchAnswerKeys, String) {
        let key = try keys.create(team: team)
        let now = UInt64(Date.now.timeIntervalSince1970)
        let request = enrolled(WatchPreview.request(answerKey: key, created: now - 10, expires: now + 290),
            mismatched: registered != nil)
        let service = PreviewWatchService(state: state, requests: [request], settles: settles)
        let replica = MemoryWatchReplicaStore(WatchReplicaSecret(passphrase: "synthetic-passphrase-1", team: team))
        return (model(service, keys: keys, replica: replica,
            ownerKeys: WatchModelPQKeys(refusesWrist: refusesWrist, checkTime: checkTime)), service, keys, request.id)
    }

    private func enrolled(_ row: RelayAccessRequest, mismatched: Bool = false) -> RelayAccessRequest {
        let enrollment = AccessOwnerApproval(account: "questions-vault:\(row.card.vault_id)",
            team: row.card.team_id, vault: row.card.vault_id, device: "6f1c0e2a-3b4d-4e5f-8a9b-0c1d2e3f4a5b",
            relay_device_id: 3, epoch: 1, key_id: "00000000-0000-4000-8000-000000000001",
            public_key: Base64URL.encode(mismatched ? Data(repeating: 1, count: 1952) : WatchModelPQKeys.publicBytes), role: "watch")
        return RelayAccessRequest(vault_id: row.vault_id, card: row.card, digest: row.digest,
            state: row.state, receipt: row.receipt, answer_key: row.answer_key, owner_approval: enrollment)
    }

    @Test func aHistoricalWatchCannotGrantWithoutEnrollmentButCanDeny() async throws {
        let keys = MemoryWatchAnswerKeys()
        let key = try keys.create(team: team)
        let now = UInt64(Date.now.timeIntervalSince1970)
        let row = WatchPreview.request(answerKey: key, created: now - 10, expires: now + 290)
        let service = PreviewWatchService(state: .ready, requests: [row])
        let replica = MemoryWatchReplicaStore(WatchReplicaSecret(passphrase: "synthetic-passphrase-1", team: team))
        let model = model(service, keys: keys, replica: replica)
        await model.scenePhaseChanged(.active)
        #expect(model.requests.allowBlock(for: row)?.contains("Reconnect") == true)
        model.requests.answer(row.id, choice: .allow_once)
        await model.requests.answerFinished()
        #expect(await service.postedAnswers().isEmpty)
        #expect(keys.signatureCount == 0)
        model.requests.answer(row.id, choice: .deny)
        await model.requests.answerFinished()
        #expect(await service.postedAnswers().map { $0.choice } == [.deny])
    }

    // MARK: - Connect

    @Test func anUnpairedWatchTakesAConnectCodeAndConnects() async throws {
        let service = PreviewWatchService(state: .unpaired, connection: .attaches)
        let keys = MemoryWatchAnswerKeys()
        let replica = MemoryWatchReplicaStore()
        let model = model(service, keys: keys, replica: replica)
        #expect(model.connectionReport == nil)
        await model.scenePhaseChanged(.active)
        #expect(model.screen == .connect(nil))
        #expect(model.connectionReport == .notConnected)
        #expect(model.receiveLink("not a code") != nil)
        #expect(model.screen == .connect(nil))
        #expect(model.receiveLink(WatchPreview.link) == nil)
        #expect(model.screen == .connecting)
        await model.connectFinished()
        #expect(model.screen == .connected(vault: "Personal", macs: ["Studio Mac"]))
        #expect(model.connectionReport == .connected(vault: "Personal"))
        #expect(keys.publicKey(team: team) != nil)
        #expect(try replica.load()?.team == team)
        // A connected watch takes no other code.
        model.finishConnecting()
        #expect(model.screen == .requests)
        #expect(model.connectionReport == .connected(vault: "Personal"))
        #expect(model.receiveLink(WatchPreview.link) != nil)
    }

    /// The application context that the iPhone reads for Settings › Devices › Apple Watch.
    @Test func theConnectionReportSurvivesTheApplicationContext() {
        for report in [WatchConnectionReport.notConnected, .removed, .connected(vault: "Personal")] {
            #expect(WatchConnectionReport(context: report.context) == report)
        }
        #expect(WatchConnectionReport(context: [:]) == nil)
        #expect(WatchConnectionReport(context: [WatchConnectionReport.stateKey: "paired-later"]) == nil)
        #expect(WatchConnectionReport(context: [WatchConnectionReport.stateKey: "connected"]) == .connected(vault: ""))
    }

    @Test func aRefusedConnectionShowsTheReasonAndForgetsTheNewKeys() async throws {
        let service = PreviewWatchService(
            state: .unpaired, connection: .fails(VaultError(.joinRefused, "The Mac refused this watch.")))
        let keys = MemoryWatchAnswerKeys()
        let replica = MemoryWatchReplicaStore()
        let model = model(service, keys: keys, replica: replica)
        await model.scenePhaseChanged(.active)
        #expect(model.receiveLink(WatchPreview.link) == nil)
        await model.connectFinished()
        #expect(model.screen == .connect(.wordsDiffer))
        #expect(keys.publicKey(team: team) == nil)
        #expect(try replica.load() == nil)
    }

    @Test func anUnreachableRelayShowsWhatTheNetworkOfTheWatchSaid() async throws {
        let service = PreviewWatchService(
            state: .unpaired, connection: .fails(VaultError(.relayUnreachable, "The relay can't be reached.")))
        await service.setNetworkProblem("connect: URLError -1009, 0 bytes sent, 12 ms")
        let keys = MemoryWatchAnswerKeys()
        let replica = MemoryWatchReplicaStore()
        let model = model(service, keys: keys, replica: replica)
        await model.scenePhaseChanged(.active)
        #expect(model.receiveLink(WatchPreview.link) == nil)
        await model.connectFinished()
        #expect(model.screen == .connect(.relayUnreachable(detail: "connect: URLError -1009, 0 bytes sent, 12 ms")))
        #expect(keys.publicKey(team: team) == nil)
        #expect(try replica.load() == nil)
    }

    @Test func cancelOnTheWordsGoesBackWithoutAReason() async throws {
        let service = PreviewWatchService(state: .unpaired, connection: .waits)
        let keys = MemoryWatchAnswerKeys()
        let replica = MemoryWatchReplicaStore()
        let model = model(service, keys: keys, replica: replica)
        await model.scenePhaseChanged(.active)
        #expect(model.receiveLink(WatchPreview.link) == nil)
        for _ in 0..<100 where model.screen == .connecting { try await Task.sleep(for: .milliseconds(5)) }
        #expect(model.screen == .words(PreviewWatchService.words))
        model.cancelConnect()
        #expect(model.screen == .connect(nil))
        await model.connectFinished()
        #expect(try await service.status(answerKey: nil).state == .unpaired)
        #expect(keys.publicKey(team: team) == nil)
        #expect(try replica.load() == nil)
    }

    // MARK: - Answers

    @Test func denyNeedsNoKeyAndIsConfirmedHere() async throws {
        let (model, service, keys, id) = try connected()
        await model.scenePhaseChanged(.active)
        #expect(model.screen == .requests)
        #expect(model.requests.rows.map(\.id) == [id])
        #expect(model.requests.phase(for: id, at: .now) == .decide(allowOnce: true, notes: []))
        model.requests.answer(id, choice: .deny)
        await model.requests.answerFinished()
        let posts = await service.postedAnswers()
        #expect(posts.count == 1 && posts.first?.choice == .deny && posts.first?.signature == nil)
        #expect(keys.signatureCount == 0)
        guard case .result(let result) = model.requests.phase(for: id, at: .now) else {
            Issue.record("not a result")
            return
        }
        #expect(result.outcome == .denied && result.answeredOn == "This watch")
        #expect(model.requests.isConfirmedHere(id))
    }

    @Test func allowOnceSignsWithTheKeyOfThisWatch() async throws {
        let (model, service, keys, id) = try connected(state: .locked)
        await model.scenePhaseChanged(.active)
        #expect(model.screen == .requests)
        model.requests.answer(id, choice: .allow_once)
        #expect(model.requests.phase(for: id, at: .now) == .checkingWrist)
        await model.requests.answerFinished()
        let posts = await service.postedAnswers()
        #expect(posts.count == 1 && posts.first?.choice == .allow_once && posts.first?.signature != nil)
        #expect(keys.signatureCount == 0, "The legacy P256 signer must never authorize this grant")
        #expect(posts.first?.signature?.count == 3313)
        #expect(model.requests.isConfirmedHere(id))
    }

    @Test func allowOnceOffTheWristSendsNothingAndKeepsDeny() async throws {
        let (model, service, _, id) = try connected(refusesWrist: true)
        await model.scenePhaseChanged(.active)
        model.requests.answer(id, choice: .allow_once)
        await model.requests.answerFinished()
        #expect(await service.postedAnswers().isEmpty)
        #expect(model.requests.phase(for: id, at: .now)
            == .decide(allowOnce: true, notes: ["Allow once needs this watch unlocked on your wrist. Nothing was sent."]))
        model.requests.answer(id, choice: .deny)
        await model.requests.answerFinished()
        #expect(await service.postedAnswers().map { $0.choice } == [.deny])
    }

    @Test func allowOnceNeedsTheKeyThatTheMacRegistered() async throws {
        let other = Data([4] + [UInt8](repeating: 9, count: 64))
        let (model, service, keys, id) = try connected(registered: other)
        await model.scenePhaseChanged(.active)
        #expect(model.requests.phase(for: id, at: .now)
            == .decide(allowOnce: false, notes: ["Allow once is off: connect this watch again."]))
        model.requests.answer(id, choice: .allow_once)
        await model.requests.answerFinished()
        #expect(await service.postedAnswers().isEmpty)
        #expect(keys.signatureCount == 0)
    }

    @Test func aSentAnswerWithoutASettleWaitsForTheMac() async throws {
        let (model, _, _, id) = try connected(settles: false)
        await model.scenePhaseChanged(.active)
        model.requests.answer(id, choice: .deny)
        await model.requests.answerFinished()
        #expect(model.requests.phase(for: id, at: .now) == .sent)
        #expect(model.requests.phase(for: id, at: .now.addingTimeInterval(61)) == .notConfirmed)
        // No second answer, not even another choice.
        model.requests.answer(id, choice: .allow_once)
        #expect(model.requests.phase(for: id, at: .now) == .sent)
    }

    @Test func anUnreachableRelayPostsTheSameAnswerAtMostThreeTimes() async throws {
        let (model, service, _, id) = try connected(settles: false)
        for _ in 0..<3 { await service.failNextAnswer(VaultError(.relayUnreachable, "offline")) }
        await model.scenePhaseChanged(.active)
        model.requests.answer(id, choice: .deny)
        await model.requests.answerFinished()
        #expect(await service.postedAnswers().count == 3)
        #expect(model.requests.phase(for: id, at: .now) == .notConfirmed)
    }

    // MARK: - Background, removal

    @Test func theBackgroundCancelsTheWristCheckAndDropsTheRequests() async throws {
        let (model, service, keys, id) = try connected(checkTime: .milliseconds(200))
        await model.scenePhaseChanged(.active)
        model.path = [.request(id)]
        model.requests.answer(id, choice: .allow_once)
        try await Task.sleep(for: .milliseconds(20))
        await model.scenePhaseChanged(.background)
        #expect(model.requests.rows.isEmpty)
        #expect(model.path.isEmpty)
        #expect(model.requests.progress[id] == nil)
        await model.requests.answerFinished()
        #expect(await service.postedAnswers().isEmpty)
        #expect(keys.signatureCount == 0)
        // Active again: the replica opens and the request is back, unanswered.
        await model.scenePhaseChanged(.active)
        #expect(model.requests.rows.map(\.id) == [id])
    }

    @Test func aRemovalOnAMacShowsRemoved() async throws {
        let (model, service, _, _) = try connected()
        await model.scenePhaseChanged(.active)
        await service.setState(.removed)
        await model.refreshRequests()
        #expect(model.screen == .removed)
        #expect(model.connectionReport == .removed)
        #expect(model.requests.rows.isEmpty)
    }

    @Test func removeThisWatchDeletesItsKeysAndPassphrase() async throws {
        let (model, service, keys, _) = try connected()
        await model.scenePhaseChanged(.active)
        model.showsSettings = true
        model.forget()
        #expect(!model.showsSettings)
        await model.forgetFinished()
        #expect(model.screen == .connect(nil))
        #expect(keys.publicKey(team: team) == nil)
        #expect(try await service.status(answerKey: nil).state == .unpaired)
    }

    @Test func aRowWithoutTheAnswerKeyOfTheWatchTurnsAllowOnceOff() async throws {
        let (model, _, _, id) = try connected()
        await model.scenePhaseChanged(.active)
        model.requests.setAllowOffReason("Update Apassy on your Mac to connect this watch.")
        #expect(model.requests.phase(for: id, at: .now)
            == .decide(allowOnce: false, notes: ["Update Apassy on your Mac to connect this watch."]))
    }

    // MARK: - Review fixes

    /// The view computes the phase with the real time: an explicit timeline starts at its first
    /// entry, the future expiry, which reads as expired.
    @Test func anOpenRequestWithAFutureExpiryIsActionableAsTheViewEvaluatesIt() async throws {
        let (model, _, _, id) = try connected()
        await model.scenePhaseChanged(.active)
        #expect(model.requests.currentPhase(for: id) == .decide(allowOnce: true, notes: []))
        let firstEntry = try #require(model.requests.deadlines(for: id).first)
        #expect(firstEntry > .now)
        #expect(model.requests.phase(for: id, at: firstEntry) == .expired)
        let row = try #require(model.requests.request(id))
        #expect(WatchRequestText.rowStatus(row, at: .now).hasPrefix("Until "))
    }

    @Test func cancelDuringASlowStartCancelsTheJoin() async throws {
        let service = PreviewWatchService(state: .unpaired, connection: .waits, startDelay: .milliseconds(150))
        let keys = MemoryWatchAnswerKeys()
        let replica = MemoryWatchReplicaStore()
        let model = model(service, keys: keys, replica: replica)
        await model.scenePhaseChanged(.active)
        #expect(model.receiveLink(WatchPreview.link) == nil)
        try await Task.sleep(for: .milliseconds(20))
        model.cancelConnect()
        #expect(model.screen == .connect(nil))
        await model.connectFinished()
        // The cancel came after the start returned: no join stays in the core.
        #expect(try await service.status(answerKey: nil).state == .unpaired)
        #expect(model.screen == .connect(nil))
        #expect(keys.publicKey(team: team) == nil)
        #expect(try replica.load() == nil)
    }

    @Test func theAppReopensAfterBackgroundInactiveActive() async throws {
        let (model, service, _, id) = try connected()
        await model.scenePhaseChanged(.active)
        await model.scenePhaseChanged(.background)
        #expect(model.requests.rows.isEmpty)
        #expect(try await service.status(answerKey: nil).state == .locked)
        await model.scenePhaseChanged(.inactive)
        #expect(model.isLive)
        await model.scenePhaseChanged(.active)
        #expect(try await service.status(answerKey: nil).state == .ready)
        #expect(model.requests.rows.map(\.id) == [id])
    }

    @Test func theBackgroundDuringAnUnlockKeepsTheReplicaClosed() async throws {
        let keys = MemoryWatchAnswerKeys()
        let key = try keys.create(team: team)
        let now = UInt64(Date.now.timeIntervalSince1970)
        let request = WatchPreview.request(answerKey: key, created: now - 10, expires: now + 290)
        let service = PreviewWatchService(state: .locked, requests: [request], unlockDelay: .milliseconds(150))
        let replica = MemoryWatchReplicaStore(WatchReplicaSecret(passphrase: "synthetic-passphrase-1", team: team))
        let model = model(service, keys: keys, replica: replica)
        model.setScenePhase(.active)
        try await Task.sleep(for: .milliseconds(40))
        await model.scenePhaseChanged(.background)
        #expect(model.requests.rows.isEmpty)
        #expect(try await service.status(answerKey: nil).state == .locked)
        await model.scenePhaseChanged(.active)
        #expect(model.requests.rows.map(\.id) == [request.id])
    }

    @Test func wristDownKeepsTheLongPollWithoutRestartingIt() async throws {
        let (model, _, _, _) = try connected()
        await model.scenePhaseChanged(.active)
        #expect(model.isLive)
        model.setScenePhase(.inactive)
        #expect(model.isLive)
        model.setScenePhase(.background)
        #expect(!model.isLive)
    }

    @Test func denyOnAnotherRequestEndsAWristCheckThatRuns() async throws {
        let keys = MemoryWatchAnswerKeys(checkTime: .milliseconds(300))
        let key = try keys.create(team: team)
        let now = UInt64(Date.now.timeIntervalSince1970)
        let first = enrolled(WatchPreview.request(requestID: "81", answerKey: key, created: now - 10, expires: now + 290))
        let second = enrolled(WatchPreview.request(requestID: "82", answerKey: key, created: now - 5, expires: now + 290))
        let service = PreviewWatchService(state: .ready, requests: [first, second])
        let replica = MemoryWatchReplicaStore(WatchReplicaSecret(passphrase: "synthetic-passphrase-1", team: team))
        let model = model(service, keys: keys, replica: replica, ownerKeys: WatchModelPQKeys(checkTime: .milliseconds(300)))
        await model.scenePhaseChanged(.active)
        model.requests.answer(first.id, choice: .allow_once)
        #expect(model.requests.currentPhase(for: first.id) == .checkingWrist)
        try await Task.sleep(for: .milliseconds(20))
        model.requests.answer(second.id, choice: .deny)
        #expect(model.requests.progress[first.id] == nil)
        await model.requests.answerFinished()
        let posts = await service.postedAnswers()
        #expect(posts.map { $0.id } == [second.id])
        #expect(posts.first?.choice == .deny)
        #expect(keys.signatureCount == 0)
    }

    @Test func aWatchWithoutAPasscodeTurnsAllowOnceOff() async throws {
        let (model, _, _, id) = try connected(keys: MemoryWatchAnswerKeys(canSign: false))
        await model.scenePhaseChanged(.active)
        #expect(model.requests.currentPhase(for: id)
            == .decide(allowOnce: false, notes: ["Allow once needs this watch unlocked on your wrist."]))
    }

    @Test func everyPreviewStateBuilds() {
        for state in WatchPreviewState.allCases {
            let model = WatchPreview.model(state)
            #expect(model.screen == .starting, "\(state)")
        }
    }
}
