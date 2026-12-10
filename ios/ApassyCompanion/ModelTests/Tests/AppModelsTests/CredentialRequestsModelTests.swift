import ApassyCompanionKit
import ApassyVaultKit
import Foundation
import Synchronization
import Testing

@testable import AppModels

/// The answer key of the fixture: counts each Face ID signature and the reason it shows.
private final class CredentialSigner: AnswerSigner, AccessOwnerApprovalKeys, AccessOwnerApprovalAttempt {
  struct State {
    var count = 0
    var reasons: [String] = []
    var supported = true
    var failure: CompanionKeyError?
  }
  let state = Mutex(State())
  var canSignAccess: Bool { state.withLock { $0.supported } }
  var count: Int { state.withLock { $0.count } }
  func publicKey(keyID: String) throws -> Data {
    guard canSignAccess else { throw CompanionKeyError.biometryChanged }
    return Data(repeating: 6, count: 1952)
  }
  func attempt(keyID: String) throws -> any AccessOwnerApprovalAttempt { self }
  func cancel() {}
  func sign(request: RelayAccessRequest, prepared: PreparedAccessAnswer, reason: String) async throws -> Data {
    throw VaultError(.notAllowed, "Wrong protocol for credential fixture")
  }
  func signAuthority(enrollment: AccessOwnerApproval, purpose: String, message: Data,
                     expires: UInt64, reason: String) async throws -> Data {
    guard purpose == "credential-save" else { throw VaultError(.notAllowed, "Wrong fixture purpose") }
    state.withLock { $0.count += 1; $0.reasons.append(reason) }
    if let error = state.withLock({ $0.failure }) { throw error }
    return Data("synthetic-PQ-credential-proof".utf8)
  }
  func publicKey() throws -> Data { Data([4] + [UInt8](repeating: 1, count: 64)) }
  func renew() throws -> Data { try publicKey() }
  func sign(_ message: Data, reason: String) async throws -> Data { Data("ordinary".utf8) }
  func signAccess(_ message: Data, reason: String, authentication: ApprovalAuthentication)
    async throws -> Data
  {
    state.withLock {
      $0.count += 1
      $0.reasons.append(reason)
    }
    if let error = state.withLock({ $0.failure }) { throw error }
    return Data("fixture-signature".utf8)
  }
}

/// Synthetic provider exercises dispatch only; Rust tests verify the cryptography.
private final class CredentialPQKeys: AccessOwnerApprovalKeys, AccessOwnerApprovalAttempt, @unchecked Sendable {
  let publicKeyBytes = Data(repeating: 7, count: 1952)
  let purposes = Mutex<[String]>([])
  var count: Int { purposes.withLock { $0.count } }
  func publicKey(keyID: String) throws -> Data { publicKeyBytes }
  func attempt(keyID: String) throws -> any AccessOwnerApprovalAttempt { self }
  func cancel() {}
  func sign(request: RelayAccessRequest, prepared: PreparedAccessAnswer, reason: String) async throws -> Data {
    throw VaultError(.notAllowed, "Wrong protocol for credential fixture")
  }
  func signAuthority(enrollment: AccessOwnerApproval, purpose: String, message: Data,
                     expires: UInt64, reason: String) async throws -> Data {
    guard purpose == "credential-save", enrollment.role == "phone", !message.isEmpty else {
      throw VaultError(.notAllowed, "Wrong credential proof context")
    }
    purposes.withLock { $0.append(purpose) }
    return Data("synthetic-PQ-credential-proof".utf8)
  }
}

@MainActor
struct CredentialRequestsModelTests {
  private static let secret = "FAKE-client-secret-canary-7781"

  private func fixture(_ row: RelayCredentialRequest = PreviewVaultService.sampleCredentialRequest())
    async -> (PreviewVaultService, CredentialSigner, CredentialRequestsModel, RelayCredentialRequest)
  {
    let service = PreviewVaultService()
    let signer = CredentialSigner()
    let enrollment = AccessOwnerApproval(account: "questions-vault:\(row.card.vault_id)",
      team: row.card.team_id, vault: row.card.vault_id,
      device: "6f1c0e2a-3b4d-4e5f-8a9b-0c1d2e3f4a5b", relay_device_id: 3, epoch: 1,
      key_id: "00000000-0000-4000-8000-000000000001", public_key: Base64URL.encode(Data(repeating: 6, count: 1952)), role: "phone")
    let row = RelayCredentialRequest(vault_id: row.vault_id, card: row.card, digest: row.digest,
      state: row.state, receipt: row.receipt, answer_key: row.answer_key, owner_approval: enrollment)
    await service.setCredentialRequests([row])
    let model = CredentialRequestsModel(
      service: service, signers: SharedAnswerSigners(signer: signer), ownerKeys: signer)
    await model.refresh()
    return (service, signer, model, row)
  }

  private func fill(_ model: CredentialRequestsModel, _ row: RelayCredentialRequest) {
    model.setValue("synthetic-client-id-0001", for: row, at: 0)
    model.setValue(Self.secret, for: row, at: 1)
  }

  @Test func legacyRequestRemainsReadableButCannotSaveWithoutEnrollment() async {
    let row = PreviewVaultService.sampleCredentialRequest()
    let service = PreviewVaultService()
    let signer = CredentialSigner()
    await service.setCredentialRequests([row])
    let model = CredentialRequestsModel(service: service, signers: SharedAnswerSigners(signer: signer), ownerKeys: signer)
    await model.refresh()
    fill(model, row)
    #expect(model.waiting().count == 1)
    #expect(!model.canSave(row))
    await model.save(row)
    #expect(signer.count == 0)
    #expect(await service.credentialPosts().isEmpty)
    #expect(model.statusText(row, at: .now)?.contains("Reconnect") == true)
    await model.dismiss(row)
    #expect(await service.credentialPosts().count == 1)
  }

  @Test func enrolledCredentialUsesPQProviderAndNeverClassicalSigner() async {
    let old = PreviewVaultService.sampleCredentialRequest()
    let pq = CredentialPQKeys()
    let enrollment = AccessOwnerApproval(account: "questions-vault:\(old.card.vault_id)",
      team: old.card.team_id, vault: old.card.vault_id,
      device: "6f1c0e2a-3b4d-4e5f-8a9b-0c1d2e3f4a5b", relay_device_id: 3, epoch: 1,
      key_id: "00000000-0000-4000-8000-000000000001", public_key: Base64URL.encode(pq.publicKeyBytes), role: "phone")
    let row = RelayCredentialRequest(vault_id: old.vault_id, card: old.card, digest: old.digest,
      state: old.state, receipt: nil, answer_key: old.answer_key, owner_approval: enrollment)
    let service = PreviewVaultService()
    await service.setCredentialRequests([row])
    let legacy = CredentialSigner()
    let model = CredentialRequestsModel(service: service, signers: SharedAnswerSigners(signer: legacy), ownerKeys: pq)
    await model.refresh()
    fill(model, row)
    await model.save(row)
    #expect(pq.count == 1)
    #expect(legacy.count == 0)
    #expect(await service.credentialPosts().count == 1)
  }

  @Test func watchCredentialEnrollmentCannotFallBackToClassicalSigner() async {
    let old = PreviewVaultService.sampleCredentialRequest()
    let pq = CredentialPQKeys()
    let enrollment = AccessOwnerApproval(account: "questions-vault:\(old.card.vault_id)",
      team: old.card.team_id, vault: old.card.vault_id,
      device: "6f1c0e2a-3b4d-4e5f-8a9b-0c1d2e3f4a5b", relay_device_id: 3, epoch: 1,
      key_id: "00000000-0000-4000-8000-000000000001", public_key: Base64URL.encode(pq.publicKeyBytes), role: "watch")
    let row = RelayCredentialRequest(vault_id: old.vault_id, card: old.card, digest: old.digest,
      state: old.state, receipt: nil, answer_key: old.answer_key, owner_approval: enrollment)
    let service = PreviewVaultService()
    await service.setCredentialRequests([row])
    let legacy = CredentialSigner()
    let model = CredentialRequestsModel(service: service, signers: SharedAnswerSigners(signer: legacy), ownerKeys: pq)
    await model.refresh()
    fill(model, row)
    await model.save(row)
    #expect(!model.canSign(row))
    #expect(pq.count == 0 && legacy.count == 0)
    #expect(await service.credentialPosts().isEmpty)
  }

  @Test func theFixtureCardDecodesWithEveryField() throws {
    let root = URL(fileURLWithPath: #filePath)
      .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
      .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
    let body = try Data(
      contentsOf: root.appending(path: "tests/fixtures/credential-request-v1/card-body.json"))
    let card = try JSONDecoder().decode(RelayCredentialCard.self, from: body)
    #expect(card.name == "Synthetic OAuth client")
    #expect(card.where_domain == "example.test")
    #expect(card.fields.map(\.name) == ["Client ID", "Client secret", "Webhook secret"])
    #expect(card.fields.map(\.secret) == [false, true, true])
    #expect(card.fields.map(\.kind) == ["text", "secret", "secret"])
    #expect(card.fields[0].env_name == "SYNTH_CLIENT_ID")
    #expect(card.fields[2].env_name == nil)
    // The row of the core: the card with its digest, state, receipt, and answer key.
    let row = try JSONSerialization.jsonObject(with: body)
    let entry: [String: Any] = [
      "vault_id": "4f1c0a2b9d8e7f6a5b4c3d2e1f0a9b8c", "card": row,
      "digest": String(repeating: "b", count: 64), "state": "open",
      "receipt": NSNull(), "answer_key": NSNull(),
    ]
    let object: [String: Any] = [
      "protocol": "apassy-credential-request", "version": 1, "requests": [entry],
    ]
    let list = try JSONSerialization.data(withJSONObject: object)
    let snapshot = try JSONDecoder().decode(CredentialRequestsSnapshot.self, from: list)
    #expect(snapshot.requests.first?.card == card)
    #expect(snapshot.requests.first?.receipt == nil)
  }

  @Test func saveNeedsEveryField() async {
    let (service, signer, model, row) = await fixture()
    #expect(!model.canSave(row))
    model.setValue("synthetic-client-id-0001", for: row, at: 0)
    #expect(!model.canSave(row))
    model.setValue("   ", for: row, at: 1)
    #expect(!model.canSave(row))
    await model.save(row)
    #expect(signer.count == 0)
    #expect(await service.credentialPosts().isEmpty)
    model.setValue(Self.secret, for: row, at: 1)
    #expect(model.canSave(row))
  }

  @Test func saveGoesThroughFaceIDAndClearsTheValues() async {
    let (service, signer, model, row) = await fixture()
    fill(model, row)
    await model.save(row)
    #expect(signer.count == 1)
    let reason = signer.state.withLock { $0.reasons.first } ?? ""
    #expect(reason == "save Synthetic OAuth client for Synthetic Codex agent")
    #expect(!reason.contains(Self.secret))
    let posts = await service.credentialPosts()
    #expect(posts.count == 1 && posts[0].choice == .save && posts[0].signature != nil)
    #expect(posts[0].values.map(\.value) == ["synthetic-client-id-0001", Self.secret])
    #expect(model.value(row, at: 0).isEmpty && model.value(row, at: 1).isEmpty)
    #expect(model.forms.isEmpty)
    let settled = model.requests.first { $0.id == row.id }
    #expect(model.statusText(settled ?? row, at: .now) == "Saved on Synthetic iPhone")
    #expect(!model.actionable(settled ?? row))
  }

  @Test func sentShowsWaitingThenNotConfirmed() async {
    let (service, _, model, row) = await fixture()
    await service.holdCredentialSettle(true)
    fill(model, row)
    await model.save(row)
    #expect(model.statusText(row, at: .now) == "Sent. Waiting for Synthetic Mac mini to confirm.")
    #expect(model.statusText(row, at: .now.addingTimeInterval(61)) == "Not confirmed. Check on Synthetic Mac mini.")
    #expect(!model.actionable(row))
    #expect(model.waiting().isEmpty)
  }

  @Test func dismissUsesNoFaceIDAndClearsTheValues() async {
    let (service, signer, model, row) = await fixture()
    fill(model, row)
    await model.dismiss(row)
    #expect(signer.count == 0)
    let posts = await service.credentialPosts()
    #expect(posts.count == 1 && posts[0].choice == .dismiss)
    #expect(posts[0].signature == nil && posts[0].values.isEmpty)
    #expect(model.forms.isEmpty)
    let settled = model.requests.first { $0.id == row.id }
    #expect(model.statusText(settled ?? row, at: .now) == "Dismissed on Synthetic iPhone")
  }

  @Test func cancelBackgroundAndLockClearTheValues() async throws {
    let (service, _, model, row) = await fixture()
    fill(model, row)
    model.cancel(clear: false)
    #expect(model.forms.isEmpty && model.requests.count == 1)
    fill(model, row)
    model.cancel()
    #expect(model.forms.isEmpty && model.requests.isEmpty)
    await model.refresh()
    fill(model, row)
    try await service.lock()
    await model.refresh()
    #expect(model.forms.isEmpty && model.requests.isEmpty)
  }

  @Test func aRefreshThatDropsTheCardDropsItsValues() async {
    let (service, _, model, row) = await fixture()
    fill(model, row)
    await service.setCredentialRequests([])
    await model.refresh()
    #expect(model.forms.isEmpty)
    #expect(model.value(row, at: 1).isEmpty)
  }

  @Test func aValueTooLongForTheRelayShowsPasteOnTheMac() async {
    let (service, signer, model, row) = await fixture()
    model.setValue("synthetic-client-id-0001", for: row, at: 0)
    model.setValue(String(repeating: "x", count: 4097), for: row, at: 1)
    await model.save(row)
    #expect(signer.count == 0)
    #expect(await service.credentialPosts().isEmpty)
    #expect(
      model.statusText(row, at: .now)
        == "Too long to send from this iPhone. Paste it on Synthetic Mac mini.")
  }

  @Test func aShortSecretIsRefusedBeforeFaceID() async {
    let (service, signer, model, row) = await fixture()
    model.setValue("587", for: row, at: 0)
    model.setValue(" abc ", for: row, at: 1)
    await model.save(row)
    #expect(signer.count == 0)
    #expect(await service.credentialPosts().isEmpty)
    #expect(model.statusText(row, at: .now) == "A secret needs at least 4 characters.")
    // A short value of a field that is not secret is fine.
    model.setValue(Self.secret, for: row, at: 1)
    #expect(!model.hasShortSecret(row))
  }

  @Test func faceIDFailureSendsNothing() async {
    let (service, signer, model, row) = await fixture()
    signer.state.withLock { $0.failure = .cancelled }
    fill(model, row)
    await model.save(row)
    #expect(signer.count == 1)
    #expect(await service.credentialPosts().isEmpty)
    #expect(await service.hasPreparedCredential() == false)
    #expect(model.busy == nil)
    #expect(model.statusText(row, at: .now) == "Face ID did not finish. Nothing was sent.")
  }

  @Test func withoutFaceIDSaveIsNotOffered() async {
    let (service, signer, model, row) = await fixture()
    signer.state.withLock { $0.supported = false }
    fill(model, row)
    #expect(!model.canSave(row))
    await model.save(row)
    #expect(signer.count == 0)
    #expect(await service.credentialPosts().isEmpty)
  }

  @Test func expiredAndSettledCardsAreNotActionable() async {
    let expired = PreviewVaultService.sampleCredentialRequest(expiresIn: 0, requestID: "13")
    let (service, signer, model, _) = await fixture(expired)
    #expect(!model.actionable(expired))
    model.setValue("x", for: expired, at: 0)
    #expect(model.forms.isEmpty)
    await model.dismiss(expired)
    #expect(await service.credentialPosts().isEmpty)
    #expect(model.statusText(expired, at: .now) == "Expired. Paste it on Synthetic Mac mini.")

    let settled = PreviewVaultService.sampleCredentialRequest(requestID: "14", state: "settled")
    await service.setCredentialRequests([settled])
    await model.refresh()
    #expect(!model.actionable(settled) && !model.canSave(settled))
    await model.save(settled)
    await model.dismiss(settled)
    #expect(signer.count == 0)
    #expect(await service.credentialPosts().isEmpty)
    #expect(model.waiting().isEmpty)
  }

  @Test func theBadgeCountsOpenCredentialRequests() async {
    let (_, _, model, _) = await fixture()
    #expect(model.waiting().count == 1)
    #expect(
      Decisions.badge(questions: [], session: nil, credentialRequests: model.waiting().count, now: .now)
        == 1)
  }
}
