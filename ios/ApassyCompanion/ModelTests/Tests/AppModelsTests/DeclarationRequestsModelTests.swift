import ApassyCompanionKit
import ApassyVaultKit
import Foundation
import Synchronization
import Testing

@testable import AppModels

/// The answer key of the fixture: counts each Face ID signature and the reason it shows.
private final class DeclarationSigner: AnswerSigner {
  struct State {
    var reasons: [String] = []
    var supported = true
    var failure: CompanionKeyError?
    var waits = false
  }
  let state = Mutex(State())
  var canSignAccess: Bool { state.withLock { $0.supported } }
  var count: Int { state.withLock { $0.reasons.count } }
  func publicKey() throws -> Data { Data([4] + [UInt8](repeating: 1, count: 64)) }
  func renew() throws -> Data { try publicKey() }
  func sign(_ message: Data, reason: String) async throws -> Data { Data("ordinary".utf8) }
  func signAccess(_ message: Data, reason: String, authentication: ApprovalAuthentication)
    async throws -> Data
  {
    state.withLock { $0.reasons.append(reason) }
    while state.withLock({ $0.waits }) && !authentication.isCancelled {
      try await Task.sleep(for: .milliseconds(5))
    }
    if authentication.isCancelled { throw CompanionKeyError.cancelled }
    if let error = state.withLock({ $0.failure }) { throw error }
    return Data("fixture-signature".utf8)
  }
}

/// Counts who asks for the window that lets an earlier Face ID answer again.
private final class WindowSigners: AnswerSigners {
  let signer: DeclarationSigner
  let windowReads = Mutex(0)
  init(_ signer: DeclarationSigner) { self.signer = signer }
  var faceIDWindow: FaceIDWindow? {
    windowReads.withLock { $0 += 1 }
    return nil
  }
  func joinKey(team: String?) throws -> Data { try signer.publicKey() }
  func signer(team: String?, registered: Data?) -> (any AnswerSigner)? { signer }
  func renew(team: String?) throws -> Data { try signer.renew() }
}

@MainActor
struct DeclarationRequestsModelTests {
  private func fixture(_ row: RelayDeclarationRequest = PreviewVaultService.sampleDeclarationRequest())
    async -> (
      PreviewVaultService, DeclarationSigner, DeclarationRequestsModel, RelayDeclarationRequest
    )
  {
    let service = PreviewVaultService()
    let signer = DeclarationSigner()
    await service.setDeclarationRequests([row])
    let model = DeclarationRequestsModel(
      service: service, signers: SharedAnswerSigners(signer: signer))
    await model.refresh()
    return (service, signer, model, row)
  }

  @Test func theFixtureCardDecodesWithEveryField() throws {
    var root = URL(fileURLWithPath: #filePath)
    for _ in 0..<6 { root.deleteLastPathComponent() }
    let body = try Data(
      contentsOf: root.appending(path: "tests/fixtures/declaration-request-v1/card-body.json"))
    let card = try JSONDecoder().decode(RelayDeclarationCard.self, from: body)
    #expect(card.item.name == "Synthetic API token" && card.item.revision == 3)
    #expect(card.before?.values.environment == "production")
    #expect(card.before?.sources.environment == "default")
    #expect(card.after.environment == "development" && card.found.risk == nil)
    let entry: [String: Any] = [
      "vault_id": "4f1c0a2b9d8e7f6a5b4c3d2e1f0a9b8c",
      "card": try JSONSerialization.jsonObject(with: body),
      "digest": String(repeating: "b", count: 64), "state": "open",
      "effects": [["weaker": true, "text": "The production checks no longer apply."]],
      "receipt": NSNull(), "answer_key": NSNull(),
    ]
    let list = try JSONSerialization.data(withJSONObject: [
      "protocol": "apassy-declaration-request", "version": 1, "requests": [entry],
    ])
    let snapshot = try JSONDecoder().decode(DeclarationRequestsSnapshot.self, from: list)
    #expect(snapshot.requests.first?.card == card)
    #expect(snapshot.requests.first?.effects.first?.weaker == true)
  }

  /// The owner sees every value that the approval stores, with its source and what Apassy found.
  @Test func theRowsShowEveryValueBeforeAndAfter() {
    let rows = DeclarationWords.rows(PreviewVaultService.sampleDeclarationRequest().card)
    #expect(rows.map(\.label) == ["Environment", "Risk", "Access", "Undo", "Project"])
    #expect(
      rows.map(\.before) == ["Production", "High", "Read and write", "Irreversible", "synthetic-shop"])
    #expect(
      rows.map(\.after) == ["Development", "Medium", "Read and write", "Reversible", "synthetic-shop"])
    #expect(rows.map(\.changes) == [true, true, false, true, false])
    #expect(
      rows.map(\.note) == [
        "Assumed, not confirmed", "Apassy found this · Apassy found high", "You set this",
        "From earlier use", nil,
      ])
    let new = DeclarationWords.rows(PreviewVaultService.sampleDeclarationRequest(declared: false).card)
    #expect(new.allSatisfy { $0.before == nil && $0.changes && $0.note == nil })
  }

  @Test func approveSignsOnceWithFaceIDAndShowsTheResultOfTheMac() async {
    let (service, signer, model, row) = await fixture()
    #expect(model.waiting().count == 1)
    await model.approve(row)
    #expect(signer.state.withLock { $0.reasons } == ["set Synthetic API token to development"])
    let posts = await service.declarationPosts()
    #expect(posts.count == 1 && posts[0].choice == .approve && posts[0].signature != nil)
    let settled = model.requests[0]
    #expect(model.statusText(settled, at: .now) == "Approved on Synthetic iPhone")
    #expect(!model.actionable(settled) && model.waiting().isEmpty)
    await model.approve(settled)
    await model.deny(settled)
    #expect(await service.declarationPosts().count == 1)
  }

  /// An approval never uses the time in which an earlier Face ID counts.
  @Test func everyApprovalAsksForANewFaceID() async {
    let service = PreviewVaultService()
    let row = PreviewVaultService.sampleDeclarationRequest()
    await service.setDeclarationRequests([row])
    let signers = WindowSigners(DeclarationSigner())
    let model = DeclarationRequestsModel(service: service, signers: signers)
    await model.refresh()
    await model.approve(row)
    #expect(signers.signer.count == 1)
    #expect(signers.windowReads.withLock { $0 } == 0)
  }

  @Test func denyUsesNoFaceID() async {
    let (service, signer, model, row) = await fixture()
    await model.deny(row)
    #expect(signer.count == 0)
    let posts = await service.declarationPosts()
    #expect(posts.count == 1 && posts[0].choice == .deny && posts[0].signature == nil)
    #expect(model.statusText(model.requests[0], at: .now) == "Denied on Synthetic iPhone")
  }

  @Test func anApprovalThatTheMacRefusedSaysThatNothingChanged() async {
    let (service, _, model, row) = await fixture()
    await service.settleDeclarations(as: "ended")
    await model.approve(row)
    #expect(model.statusText(model.requests[0], at: .now) == "Ended. This request changed nothing.")
  }

  @Test func sentIsNotApprovedUntilTheMacConfirms() async {
    let (service, _, model, row) = await fixture()
    await service.holdDeclarationSettle(true)
    await model.approve(row)
    #expect(model.statusText(row, at: .now) == "Approved · Waiting for Synthetic Mac mini to confirm")
    #expect(
      model.statusText(row, at: .now.addingTimeInterval(61))
        == "Not confirmed. You chose: Approve. Check on Synthetic Mac mini.")
    #expect(!model.actionable(row) && model.waiting().isEmpty)
  }

  @Test func aSentDenialIsNamed() async {
    let (service, _, model, row) = await fixture()
    await service.holdDeclarationSettle(true)
    await model.deny(row)
    #expect(model.statusText(row, at: .now) == "Denied · Waiting for Synthetic Mac mini to confirm")
  }

  /// The card and the page show the value now with the value after, and the loss of saved answers.
  @Test func theSummarySaysWhatTheChangeTakesAway() {
    let summary = DeclarationSummary(PreviewVaultService.sampleDeclarationRequest())
    #expect(summary.headline == "Less protection" && summary.isWeaker)
    #expect(summary.environment?.transition == "Production → Development")
    #expect(summary.environment?.note == "Assumed, not confirmed")
    #expect(
      summary.sentence
        == "Synthetic Codex agent in synthetic-shop asks to change how Apassy protects Synthetic API token.")
    #expect(summary.weaker.first == "The production checks no longer apply.")
    #expect(summary.effects.first == "Answers you saved for this credential are removed.")
    #expect(summary.reason == "The token is only for the synthetic test account.")
    #expect(summary.changed.map(\.label) == ["Environment", "Risk", "Undo"])
    #expect(summary.unchanged.map(\.label) == ["Access", "Project"])
  }

  @Test func aFirstDeclarationClaimsNoValueBefore() {
    let sample = PreviewVaultService.sampleDeclarationRequest(declared: false)
    #expect(DeclarationSummary(sample).environment?.transition == "Not set → Development")
    let harmless = RelayDeclarationRequest(
      vault_id: sample.vault_id, card: sample.card, digest: sample.digest, effects: [], state: "open",
      receipt: nil, answer_key: nil)
    #expect(DeclarationSummary(harmless).headline == "Set protection")
  }

  @Test func aFailedOrCancelledFaceIDSendsNothing() async {
    let (service, signer, model, row) = await fixture()
    signer.state.withLock { $0.failure = .cancelled }
    await model.approve(row)
    #expect(model.statusText(row, at: .now) == "Face ID did not finish. Nothing was sent.")
    #expect(model.actionable(row))
    // The background, a lock, or Cancel while Face ID waits.
    signer.state.withLock {
      $0.failure = nil
      $0.waits = true
    }
    let approval = Task { await model.approve(row) }
    while signer.count < 2 { await Task.yield() }
    model.cancel(clear: false)
    await approval.value
    #expect(model.busy == nil)
    #expect(model.statusText(row, at: .now) == "Nothing was sent.")
    #expect(await service.declarationPosts().isEmpty)
  }

  @Test func aCardThatEndsDuringFaceIDSendsNothing() async {
    let (service, signer, model, row) = await fixture()
    signer.state.withLock { $0.waits = true }
    let approval = Task { await model.approve(row) }
    while signer.count < 1 { await Task.yield() }
    await service.setDeclarationRequests([])
    await model.refresh()
    await approval.value
    #expect(await service.declarationPosts().isEmpty)
    #expect(model.requests.isEmpty && model.busy == nil)
  }

  @Test func aLostAnswerIsNotConfirmed() async {
    let (service, _, model, row) = await fixture()
    await service.failNextDeclarationAnswer(VaultError(.relayUnreachable, "The relay did not answer."))
    await model.approve(row)
    #expect(model.statusText(row, at: .now) == "Not confirmed. Check on Synthetic Mac mini.")
  }

  @Test func withoutFaceIDOnlyDenyWorks() async {
    let (service, signer, model, row) = await fixture()
    signer.state.withLock { $0.supported = false }
    await model.approve(row)
    #expect(signer.count == 0)
    #expect(await service.declarationPosts().isEmpty)
    #expect(model.statusText(row, at: .now) == "Approve needs Face ID on this iPhone.")
    await model.deny(row)
    #expect(await service.declarationPosts().map(\.choice) == [.deny])
  }

  @Test func anExpiredCardTakesNoAnswerAndALockForgetsAll() async throws {
    let expired = PreviewVaultService.sampleDeclarationRequest(expiresIn: 0)
    let (service, signer, model, _) = await fixture(expired)
    await model.approve(expired)
    await model.deny(expired)
    #expect(signer.count == 0)
    #expect(await service.declarationPosts().isEmpty)
    #expect(model.statusText(expired, at: .now) == "Expired. This request changed nothing.")
    try await service.lock()
    await model.refresh()
    #expect(model.requests.isEmpty)
  }

  @Test func theBadgeCountsOpenDeclarationRequests() async {
    let (_, _, model, _) = await fixture()
    #expect(
      Decisions.badge(
        questions: [], session: nil, declarationRequests: model.waiting().count, now: .now) == 1)
  }
}
