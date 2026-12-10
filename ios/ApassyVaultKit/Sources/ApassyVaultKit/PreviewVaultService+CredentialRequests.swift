import Foundation

/// In-memory UI/model fixtures of ADR 0049 credential requests. Production uses the
/// signature-verifying Rust core. Every value here is synthetic.
extension PreviewVaultService {
  public struct CredentialPost: Sendable {
    public let identity: String
    public let choice: CredentialChoice
    public let values: [CredentialValue]
    public let signature: Data?
  }
  public func setCredentialRequests(_ rows: [RelayCredentialRequest]) {
    credentialPreviewRows = rows
  }
  public func credentialPosts() -> [CredentialPost] { credentialPreviewPosts }
  public func failNextCredentialAnswer(_ error: VaultError) {
    credentialPreviewFailures.append(error)
  }
  /// Test support: a sent answer stays open, as before the settle of the asking Mac.
  public func holdCredentialSettle(_ hold: Bool) { credentialPreviewHoldsSettle = hold }
  /// Test support: whether the fixture core still holds prepared values.
  public func hasPreparedCredential() -> Bool { !credentialPreviewPrepared.isEmpty }

  public func credentialRequestsList() async throws -> CredentialRequestsSnapshot {
    guard unlocked else { throw VaultError(.locked, "Unlock the fixture vault.") }
    return CredentialRequestsSnapshot(
      protocolName: "apassy-credential-request", version: 1, requests: credentialPreviewRows)
  }

  public func credentialRequestPrepare(
    _ request: RelayCredentialRequest, choice: CredentialChoice, values: [CredentialValue]
  ) async throws -> CredentialPrepared {
    credentialPreviewPrepared[request.id] = nil
    guard unlocked,
      credentialPreviewRows.contains(where: { $0.id == request.id && $0.state == "open" }),
      (credentialPreviewAttempts[request.id] ?? 0) < 3
    else { throw VaultError(.credentialUnavailable, "Answer on the synthetic Mac.") }
    let now = UInt64(Date.now.timeIntervalSince1970)
    guard now < request.card.expires_at else {
      throw VaultError(.credentialUnavailable, "The fixture request expired.")
    }
    switch choice {
    case .dismiss:
      guard values.isEmpty else { throw VaultError(.invalidInput, "A dismissal has no values.") }
    case .save:
      guard values.map(\.name) == request.card.fields.map(\.name) else {
        throw VaultError(.invalidInput, "The request has no valid values.")
      }
      guard values.allSatisfy({ !$0.value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty })
      else { throw VaultError(.invalidInput, "Fill every field.") }
      guard values.allSatisfy({ $0.value.utf8.count <= 4096 }) else {
        throw VaultError(.credentialTooLong, "Too long to send from this iPhone. Paste it on the Mac.")
      }
    }
    credentialPreviewPrepared[request.id] = values
    return CredentialPrepared(
      bytes: Base64URL.encode(Data("synthetic:\(request.id):\(choice.rawValue):\(now)".utf8)),
      time: now, digest: request.digest, values_digest: String(repeating: "c", count: 64),
      needs_face_id: choice == .save, retry_before: min(now + 50, request.card.expires_at),
      owner_approval: choice == .save ? request.owner_approval : nil)
  }

  public func credentialRequestAnswer(
    _ request: RelayCredentialRequest, choice: CredentialChoice, prepared: CredentialPrepared,
    signature: Data?
  ) async throws -> SentCredentialAnswer {
    let values = credentialPreviewPrepared.removeValue(forKey: request.id)
    guard unlocked, let values,
      let index = credentialPreviewRows.firstIndex(where: {
        $0.id == request.id && $0.state == "open"
      }),
      (credentialPreviewAttempts[request.id] ?? 0) < 3, (choice == .save) == (signature != nil),
      prepared.digest == request.digest,
      UInt64(Date.now.timeIntervalSince1970) < prepared.retry_before
    else { throw VaultError(.credentialUnavailable, "The fixture answer is unavailable.") }
    credentialPreviewAttempts[request.id, default: 0] += 1
    credentialPreviewPosts.append(
      CredentialPost(identity: request.id, choice: choice, values: values, signature: signature))
    if !credentialPreviewFailures.isEmpty { throw credentialPreviewFailures.removeFirst() }
    guard !credentialPreviewHoldsSettle else { return SentCredentialAnswer(sent: true) }
    let c = request.card
    let receipt = CredentialReceipt(
      vault_id: c.vault_id, team_id: c.team_id, qid: c.qid, request_id: c.request_id,
      asker: c.asker.device, digest: request.digest,
      outcome: choice == .save ? "saved" : "dismissed",
      answered_by: "6f1c0e2a-3b4d-4e5f-8a9b-0c1d2e3f4a5b", device_name: "Synthetic iPhone",
      device_kind: "iphone", at: UInt64(Date.now.timeIntervalSince1970),
      expires_at: c.expires_at)
    credentialPreviewRows[index] = RelayCredentialRequest(
      vault_id: request.vault_id, card: c, digest: request.digest, state: "settled",
      receipt: receipt, answer_key: request.answer_key, owner_approval: request.owner_approval)
    return SentCredentialAnswer(sent: true)
  }

  public func credentialRequestCancelPrepared() async { credentialPreviewPrepared = [:] }

  /// One synthetic request: an OAuth client with a Client ID and a Client secret.
  public static func sampleCredentialRequest(
    answerKey: Data? = nil, expiresIn: UInt64 = 540, requestID: String = "12",
    state: String = "open"
  ) -> RelayCredentialRequest {
    let now = UInt64(Date.now.timeIntervalSince1970)
    let created = now + min(expiresIn, 540) - 540
    let c = RelayCredentialCard(
      vault_id: "d070dc14-a3ac-42c2-95aa-cc85d6d58900", team_id: "t_7k2m5q4x3c",
      qid: "sLGys7S1tre4ubq7vL2-vw", key_id: "630dcd2966c43366", to: "member",
      request_id: requestID,
      asker: .init(
        device: "0b7e5c3a-9d1f-4a2b-8c6d-4e0f1a2b3c4d", relay_device_id: 1,
        name: "Synthetic Mac mini"),
      vault_name: "Synthetic vault",
      agent: .init(id: "4", name: "Synthetic Codex agent"),
      name: "Synthetic OAuth client",
      purpose: "Sign in with the synthetic provider.",
      where_to_get: "https://console.example.test/credentials",
      where_domain: "example.test",
      project: "synthetic-project",
      fields: [
        CredentialField(
          name: "Client ID", env_name: "SYNTH_CLIENT_ID", secret: false, kind: "text"),
        CredentialField(
          name: "Client secret", env_name: "SYNTH_CLIENT_SECRET", secret: true, kind: "secret"),
      ],
      created_at: created, expires_at: now + expiresIn)
    return RelayCredentialRequest(
      vault_id: "4f1c0a2b9d8e7f6a5b4c3d2e1f0a9b8c", card: c,
      digest: String(repeating: "b", count: 64), state: state, receipt: nil,
      answer_key: Base64URL.encode(answerKey ?? Data([4] + [UInt8](repeating: 1, count: 64))))
  }
}
