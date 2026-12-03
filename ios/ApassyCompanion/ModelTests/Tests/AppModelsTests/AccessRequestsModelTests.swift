import ApassyCompanionKit
import ApassyVaultKit
import Foundation
import Synchronization
import Testing

@testable import AppModels

private final class AccessSigner: AnswerSigner, AccessOwnerApprovalKeys, AccessOwnerApprovalAttempt {
  struct State {
    var count = 0
    var ordinary = 0
    var renewals = 0
    var held = false
    var supported = true
    var failure: CompanionKeyError?
    var context: ApprovalAuthentication?
    var cancelled = false
    var legacyAccess = 0
  }
  let state = Mutex(State())
  var canSignAccess: Bool { state.withLock { $0.supported } }
  var count: Int { state.withLock { $0.count } }
  var invalidated: Bool { state.withLock { $0.cancelled } }
  let pqKey = Data(repeating: 6, count: 1952)
  func publicKey(keyID: String) throws -> Data {
    guard state.withLock({ $0.supported }) else { throw CompanionKeyError.invalidKey }
    return pqKey
  }
  func attempt(keyID: String) throws -> any AccessOwnerApprovalAttempt {
    state.withLock { $0.cancelled = false }
    return self
  }
  func cancel() { state.withLock { $0.cancelled = true } }
  func sign(request: RelayAccessRequest, prepared: PreparedAccessAnswer, reason: String) async throws -> Data {
    try prepared.validateApproval(for: request, choice: .allow_once)
    state.withLock { $0.count += 1 }
    while state.withLock({ $0.held }) { try await Task.sleep(for: .milliseconds(1)) }
    if let error = state.withLock({ $0.failure }) { throw error }
    return Data("APQ2".utf8) + Data(repeating: 2, count: 3309)
  }
  func publicKey() throws -> Data { Data([4] + [UInt8](repeating: 1, count: 64)) }
  func renew() throws -> Data {
    state.withLock { $0.renewals += 1 }
    return try publicKey()
  }
  func sign(_ message: Data, reason: String) async throws -> Data {
    state.withLock { $0.ordinary += 1 }
    return Data("ordinary".utf8)
  }
  func signAccess(_ message: Data, reason: String, authentication: ApprovalAuthentication)
    async throws -> Data
  {
    state.withLock {
      $0.legacyAccess += 1
      $0.context = authentication
    }
    // Deliberately return even after cancellation: the model must discard stale completion.
    while state.withLock({ $0.held }) { try await Task.sleep(for: .milliseconds(1)) }
    if let error = state.withLock({ $0.failure }) { throw error }
    return Data("fixture-signature".utf8)
  }
}

/// Dispatch fixture only; cryptographic verification is covered by the Rust receiver tests.
private final class PQAccessKeys: AccessOwnerApprovalKeys, AccessOwnerApprovalAttempt {
  struct State { var calls = 0; var available = true; var fail = false; var cancelled = false }
  let state = Mutex(State())
  let key = Data(repeating: 7, count: 1952)
  func publicKey(keyID: String) throws -> Data {
    guard state.withLock({ $0.available }) else { throw CompanionKeyError.invalidKey }
    return key
  }
  func attempt(keyID: String) throws -> any AccessOwnerApprovalAttempt { self }
  func cancel() { state.withLock { $0.cancelled = true } }
  func sign(request: RelayAccessRequest, prepared: PreparedAccessAnswer, reason: String) async throws -> Data {
    try prepared.validateApproval(for: request, choice: .allow_once)
    state.withLock { $0.calls += 1 }
    if state.withLock({ $0.fail }) { throw CompanionKeyError.biometryChanged }
    return Data("APQ2".utf8) + Data(repeating: 1, count: 3309)
  }
}

@MainActor
struct AccessRequestsModelTests {
  private func pqFixture() async -> (PreviewVaultService, AccessSigner, PQAccessKeys, AccessRequestsModel, RelayAccessRequest) {
    let service = PreviewVaultService()
    let classical = AccessSigner()
    let pq = PQAccessKeys()
    let old = PreviewVaultService.sampleAccessRequest()
    let enrollment = AccessOwnerApproval(account: "questions-vault:\(old.card.vault_id)",
      team: old.card.team_id, vault: old.card.vault_id, device: "fixture-phone",
      relay_device_id: 3, epoch: 1, key_id: UUID().uuidString,
      public_key: Base64URL.encode(pq.key), role: "phone")
    let row = RelayAccessRequest(vault_id: old.vault_id, card: old.card, digest: old.digest,
      state: old.state, receipt: nil, answer_key: old.answer_key, owner_approval: enrollment)
    await service.setAccessRequests([row])
    let model = AccessRequestsModel(service: service, signers: SharedAnswerSigners(signer: classical), ownerKeys: pq)
    await model.refresh()
    return (service, classical, pq, model, row)
  }

  @Test func enrolledAllowUsesOnlyThePostQuantumSigner() async {
    let (service, classical, pq, model, row) = await pqFixture()
    await model.answer(row, choice: .allow_once)
    #expect(pq.state.withLock { $0.calls } == 1)
    #expect(pq.state.withLock { $0.cancelled })
    #expect(classical.count == 0)
    #expect(await service.accessPosts().first?.signature?.count == 3313)
  }

  @Test func enrolledMissingOrFailedHardwareNeverFallsBackToClassical() async {
    for missing in [true, false] {
      let (service, classical, pq, model, row) = await pqFixture()
      pq.state.withLock { $0.available = !missing; $0.fail = !missing }
      await model.answer(row, choice: .allow_once)
      #expect(classical.count == 0)
      #expect(await service.accessPosts().isEmpty)
    }
  }

  @Test func strippingPreparedEnrollmentIsRejected() async throws {
    let (service, _, _, _, row) = await pqFixture()
    let prepared = try await service.accessRequestPrepare(row, choice: .allow_once)
    let stripped = PreparedAccessAnswer(bytes: prepared.bytes, time: prepared.time, digest: prepared.digest,
      needs_face_id: true, retry_before: prepared.retry_before)
    #expect(throws: VaultError.self) { try stripped.validateApproval(for: row, choice: .allow_once) }
  }
  private func enrolled(_ row: RelayAccessRequest, signer: AccessSigner) -> RelayAccessRequest {
    let enrollment = AccessOwnerApproval(account: "questions-vault:\(row.card.vault_id)",
      team: row.card.team_id, vault: row.card.vault_id, device: "6f1c0e2a-3b4d-4e5f-8a9b-0c1d2e3f4a5b",
      relay_device_id: 3, epoch: 1, key_id: "00000000-0000-4000-8000-000000000001",
      public_key: Base64URL.encode(signer.pqKey), role: "phone")
    return RelayAccessRequest(vault_id: row.vault_id, card: row.card, digest: row.digest,
      state: row.state, receipt: row.receipt, answer_key: row.answer_key, owner_approval: enrollment)
  }

  @Test func missingEnrollmentRefusesAllowWithoutInvokingEitherSigner() async {
    let service = PreviewVaultService()
    let signer = AccessSigner()
    let row = PreviewVaultService.sampleAccessRequest()
    await service.setAccessRequests([row])
    let model = AccessRequestsModel(service: service, signers: SharedAnswerSigners(signer: signer), ownerKeys: signer)
    await model.refresh()
    #expect(!model.canAllow(row))
    await model.answer(row, choice: .allow_once)
    #expect(signer.count == 0 && signer.state.withLock { $0.legacyAccess + $0.ordinary } == 0)
    #expect(await service.accessPosts().isEmpty)
    await model.answer(row, choice: .deny)
    #expect(await service.accessPosts().first?.choice == .deny)
  }

  private func fixture() async -> (
    PreviewVaultService, AccessSigner, AccessRequestsModel, RelayAccessRequest
  ) {
    let service = PreviewVaultService()
    let signer = AccessSigner()
    let row = enrolled(PreviewVaultService.sampleAccessRequest(), signer: signer)
    await service.setAccessRequests([row])
    let model = AccessRequestsModel(service: service, signers: SharedAnswerSigners(signer: signer), ownerKeys: signer)
    await model.refresh()
    return (service, signer, model, row)
  }
  private func started(_ signer: AccessSigner) async {
    for _ in 0..<1000 {
      if signer.count > 0 { return }
      try? await Task.sleep(for: .milliseconds(1))
    }
    Issue.record("The fixture signer did not start")
  }
  @Test func denyDoesNotUseBiometryOrTheAnswerSigner() async {
    let (service, signer, model, row) = await fixture()
    signer.state.withLock { $0.supported = false }
    await model.answer(row, choice: .deny)
    #expect(signer.count == 0)
    #expect(signer.state.withLock { $0.ordinary } == 0)
    let posts = await service.accessPosts()
    #expect(posts.count == 1 && posts[0].signature == nil && posts[0].choice == .deny)
    #expect(model.requests.first?.receipt?.outcome == "denied")
    #expect(model.history.first?.receipt?.outcome == "denied")
  }
  @Test func eachAllowNeedsItsOwnFreshSignerInvocation() async throws {
    let (service, signer, model, row) = await fixture()
    _ = try await signer.sign(Data("unlock".utf8), reason: "unlock")
    await model.answer(row, choice: .allow_once)
    #expect(signer.count == 1 && signer.invalidated)
    let next = enrolled(PreviewVaultService.sampleAccessRequest(requestID: "82"), signer: signer)
    await service.setAccessRequests([next])
    await model.refresh()
    await model.answer(next, choice: .allow_once)
    #expect(signer.count == 2 && signer.invalidated)
    #expect(await service.accessPosts().count == 2)
  }
  @Test func cancellationInvalidatesTheContextAndDiscardsLateCompletion() async {
    let (service, signer, model, row) = await fixture()
    signer.state.withLock { $0.held = true }
    let task = Task { await model.answer(row, choice: .allow_once) }
    await started(signer)
    model.cancel(clear: false)
    #expect(signer.invalidated)
    signer.state.withLock { $0.held = false }
    await task.value
    #expect(await service.accessPosts().isEmpty)
    await model.answer(row, choice: .deny)
    #expect(signer.count == 1)
    #expect(await service.accessPosts().first?.choice == .deny)
  }
  @Test func backgroundOrVaultSwitchNeverPostsALateSignature() async {
    let (service, signer, model, row) = await fixture()
    signer.state.withLock { $0.held = true }
    let task = Task { await model.answer(row, choice: .allow_once) }
    await started(signer)
    model.cancel()
    signer.state.withLock { $0.held = false }
    await task.value
    #expect(signer.invalidated && model.requests.isEmpty)
    #expect(await service.accessPosts().isEmpty)
  }
  @Test func doubleTapCannotStartAnotherMatchOrPost() async {
    let (service, signer, model, row) = await fixture()
    signer.state.withLock { $0.held = true }
    let task = Task { await model.answer(row, choice: .allow_once) }
    await started(signer)
    await model.answer(row, choice: .allow_once)
    #expect(signer.count == 1)
    signer.state.withLock { $0.held = false }
    await task.value
    #expect(await service.accessPosts().count == 1)
  }
  @Test func expiryInvalidatesPendingFaceIDBeforeTheSignerReturns() async {
    let (service, signer, model, _) = await fixture()
    let row = enrolled(PreviewVaultService.sampleAccessRequest(expiresIn: 2), signer: signer)
    await service.setAccessRequests([row])
    await model.refresh()
    signer.state.withLock { $0.held = true }
    let task = Task { await model.answer(row, choice: .allow_once) }
    await started(signer)
    try? await Task.sleep(for: .seconds(2.1))
    #expect(signer.invalidated)
    #expect(model.busy == nil)
    signer.state.withLock { $0.held = false }
    await task.value
    #expect(await service.accessPosts().isEmpty)
  }
  @Test func taskCancellationInvalidatesTheActualPendingContext() async {
    let (service, signer, model, row) = await fixture()
    signer.state.withLock { $0.held = true }
    let task = Task { await model.answer(row, choice: .allow_once) }
    await started(signer)
    task.cancel()
    #expect(signer.invalidated)
    signer.state.withLock { $0.held = false }
    await task.value
    #expect(await service.accessPosts().isEmpty)
  }
  @Test func unsupportedBiometryEnrollmentFailureAndExpiryFailClosed() async {
    let (service, signer, model, row) = await fixture()
    signer.state.withLock { $0.supported = false }
    await model.answer(row, choice: .allow_once)
    #expect(signer.count == 0 && !model.canAllow(row))
    signer.state.withLock {
      $0.supported = true
      $0.failure = .biometryChanged
    }
    await model.answer(row, choice: .allow_once)
    #expect(signer.invalidated && signer.state.withLock { $0.renewals } == 0)
    #expect(await service.accessPosts().isEmpty)
    let expired = PreviewVaultService.sampleAccessRequest(expiresIn: 0, requestID: "83")
    await service.setAccessRequests([expired])
    await model.refresh()
    #expect(!model.actionable(expired))
    await model.answer(expired, choice: .deny)
    #expect(await service.accessPosts().isEmpty)
  }
  @Test func uncertainTransportRetriesReuseOneSignatureAndNeverExceedThreePosts() async {
    let (service, signer, model, row) = await fixture()
    await service.failNextAccessAnswer(VaultError(.relayUnreachable, "synthetic lost reply"))
    await service.failNextAccessAnswer(VaultError(.relayUnreachable, "synthetic lost reply"))
    await model.answer(row, choice: .allow_once)
    let posts = await service.accessPosts()
    #expect(posts.count == 3 && signer.count == 1)
    #expect(posts.allSatisfy { $0.signature == posts.first?.signature && $0.identity == row.id })
    await model.answer(row, choice: .deny)
    #expect(await service.accessPosts().count == 3)
  }
  @Test func replacingTheExactRowInvalidatesPendingAuthentication() async {
    let (service, signer, model, row) = await fixture()
    signer.state.withLock { $0.held = true }
    let task = Task { await model.answer(row, choice: .allow_once) }
    await started(signer)
    await service.setAccessRequests([
      PreviewVaultService.sampleAccessRequest(requestID: "different")
    ])
    await model.refresh()
    #expect(signer.invalidated)
    signer.state.withLock { $0.held = false }
    await task.value
    #expect(await service.accessPosts().isEmpty)
  }

  @Test func unavailableTransportKeepsFactsReadOnlyAndOffersMacReview() async throws {
    let (service, signer, model, row) = await fixture()
    try await service.lock()
    await model.refresh()
    #expect(model.unavailable != nil)
    #expect(!model.canAllow(row) && !model.actionable(row))
    await model.answer(row, choice: .allow_once)
    #expect(signer.count == 0)
  }

  private func receipt(for row: RelayAccessRequest, outcome: String) -> AccessReceipt {
    AccessReceipt(
      vault_id: row.card.vault_id, team_id: row.card.team_id, qid: row.card.qid,
      request_id: row.card.request_id, asker: row.card.asker.device, digest: row.digest,
      outcome: outcome, answered_by: "another-device", device_name: "Other iPhone",
      device_kind: "iphone", kind: outcome == "denied" ? "deny" : nil,
      at: 100, expires_at: 200)
  }

  @Test func denialOnAnotherDeviceRemainsDeniedAfterTheRequestDeadline() async {
    let (service, signer, model, row) = await fixture()
    let denied = receipt(for: row, outcome: "denied")
    await service.setAccessRequests([
      RelayAccessRequest(
        vault_id: row.vault_id, card: row.card, digest: row.digest, state: "settled",
        receipt: denied, answer_key: row.answer_key)
    ])
    await model.refresh()
    #expect(model.history.first?.receipt?.device_name == "Other iPhone")
    #expect(AccessRequestPresentation.outcome(model.history.first?.receipt) == "Denied")
    let afterDeadline = Date(timeIntervalSince1970: Double(row.card.expires_at) + 1)
    #expect(!AccessRequestPresentation.showsExpiredAccess(denied, at: afterDeadline))
    let posts = await service.accessPosts()
    #expect(signer.count == 0 && posts.isEmpty)
  }

  @Test func deniedAndExpiredReceiptsHaveDifferentHistoryResults() {
    let row = PreviewVaultService.sampleAccessRequest()
    #expect(AccessRequestPresentation.outcome(receipt(for: row, outcome: "denied")) == "Denied")
    #expect(AccessRequestPresentation.outcome(receipt(for: row, outcome: "expired")) == "Access expired")
    #expect(AccessRequestPresentation.outcome(nil) == "Not confirmed")
  }

  @Test func onlyOneAttemptConsentShowsAccessExpiry() {
    let row = PreviewVaultService.sampleAccessRequest()
    let before = Date(timeIntervalSince1970: 199)
    let after = Date(timeIntervalSince1970: 200)
    let once = receipt(for: row, outcome: "allowed_once")
    #expect(!AccessRequestPresentation.showsExpiredAccess(once, at: before))
    #expect(AccessRequestPresentation.showsExpiredAccess(once, at: after))
    for outcome in ["granted_on_mac", "denied", "expired", "invalidated", "future_outcome"] {
      #expect(!AccessRequestPresentation.showsExpiredAccess(receipt(for: row, outcome: outcome), at: after))
    }
  }

  @Test func durableMacGrantsBelongInAllowedHistoryAndOutlastTheRequestDeadline() {
    let row = PreviewVaultService.sampleAccessRequest()
    let grant = receipt(for: row, outcome: "granted_on_mac")
    #expect(AccessRequestPresentation.isAllowed(grant))
    #expect(AccessRequestPresentation.isAllowed(receipt(for: row, outcome: "allowed_once")))
    #expect(AccessRequestPresentation.outcome(grant) == "Durable access granted on the Mac")
    let afterDeadline = Date(timeIntervalSince1970: Double(row.card.expires_at) + 1)
    #expect(!AccessRequestPresentation.showsExpiredAccess(grant, at: afterDeadline))
  }

  @Test func missingAndUnknownOutcomesStayNeutralWithoutAnswerAttribution() {
    let row = PreviewVaultService.sampleAccessRequest()
    let unknown = receipt(for: row, outcome: "future_outcome")
    #expect(AccessRequestPresentation.outcome(unknown) == "Outcome not reported")
    #expect(AccessRequestPresentation.outcome(nil) == "Not confirmed")
    #expect(!AccessRequestPresentation.isAllowed(unknown))
    #expect(!AccessRequestPresentation.isAllowed(nil))
    #expect(AccessRequestPresentation.answerDevice(unknown) == nil)
    #expect(AccessRequestPresentation.answerDevice(nil) == nil)
    #expect(AccessRequestPresentation.answerDevice(receipt(for: row, outcome: "denied")) == "Other iPhone")
  }

}
