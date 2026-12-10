import Foundation
import Testing
@testable import ApassyVaultKit

private final class WatchPQFixture: AccessOwnerApprovalKeys, AccessOwnerApprovalAttempt, @unchecked Sendable {
    let publicBytes = Data(repeating: 9, count: 1952)
    let lock = NSLock()
    var count = 0
    let unavailable: Bool
    init(unavailable: Bool) { self.unavailable = unavailable }
    var calls: Int { lock.withLock { count } }
    func publicKey(keyID: String) throws -> Data {
        guard !unavailable else { throw WatchKeyError.noKey }
        return publicBytes
    }
    func attempt(keyID: String) throws -> any AccessOwnerApprovalAttempt { self }
    func cancel() {}
    func sign(request: RelayAccessRequest, prepared: PreparedAccessAnswer, reason: String) async throws -> Data {
        try prepared.validateApproval(for: request, choice: .allow_once)
        lock.withLock { count += 1 }
        return Data("APQ2".utf8) + Data(repeating: 3, count: 3309)
    }
}

@MainActor @Suite struct WatchOwnerApprovalTests {
    @Test func enrolledWatchDispatchesOnlyToItsPQSigner() async throws {
        let (service, legacy, pq, model, row) = try await fixture(unavailable: false)
        #expect(model.allowBlock(for: row) == nil)
        model.answer(row.id, choice: .allow_once)
        for _ in 0..<1000 {
            if !(await service.postedAnswers()).isEmpty { break }
            try await Task.sleep(for: .milliseconds(1))
        }
        #expect(pq.calls == 1)
        #expect(legacy.signatureCount == 0)
        #expect(await service.postedAnswers().first?.signature?.count == 3313)
    }

    @Test func missingEnrolledWatchKeyNeverOffersClassicalFallback() async throws {
        let (service, legacy, pq, model, row) = try await fixture(unavailable: true)
        #expect(model.allowBlock(for: row) != nil)
        model.answer(row.id, choice: .allow_once)
        #expect(pq.calls == 0 && legacy.signatureCount == 0)
        #expect(await service.postedAnswers().isEmpty)
    }

    private func fixture(unavailable: Bool) async throws -> (PreviewWatchService, MemoryWatchAnswerKeys, WatchPQFixture, WatchRequestsModel, RelayAccessRequest) {
        let legacy = MemoryWatchAnswerKeys()
        let key = try legacy.create(team: WatchPreview.team)
        let now = UInt64(Date.now.timeIntervalSince1970)
        let old = WatchPreview.request(answerKey: key, created: now - 10, expires: now + 290)
        let pq = WatchPQFixture(unavailable: unavailable)
        let enrolled = AccessOwnerApproval(account: "questions-vault:\(old.card.vault_id)",
            team: old.card.team_id, vault: old.card.vault_id, device: "fixture-watch", relay_device_id: 3,
            epoch: 1, key_id: UUID().uuidString, public_key: Base64URL.encode(pq.publicBytes), role: "watch")
        let row = RelayAccessRequest(vault_id: old.vault_id, card: old.card, digest: old.digest,
            state: old.state, receipt: nil, answer_key: old.answer_key, owner_approval: enrolled)
        let service = PreviewWatchService(state: .ready, requests: [row], settles: false)
        let model = WatchRequestsModel(service: service, keys: legacy, retryDelays: [.zero], ownerKeys: pq)
        _ = await model.refresh()
        return (service, legacy, pq, model, row)
    }
}
