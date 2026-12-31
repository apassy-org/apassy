import Foundation

/// In-memory UI/model fixtures of ADR 0053 declaration requests. Production uses the
/// signature-verifying Rust core. Every value here is synthetic.
public struct PreviewDeclarations: Sendable {
  public struct Post: Sendable {
    public let identity: String
    public let choice: DeclarationChoice
    public let signature: Data?
  }
  var rows: [RelayDeclarationRequest] = []
  var posts: [Post] = []
  var failures: [VaultError] = []
  var prepared: Set<String> = []
  var outcome: String?
  var holdsSettle = false
}

extension PreviewVaultService {
  public func setDeclarationRequests(_ rows: [RelayDeclarationRequest]) {
    declarationState.rows = rows
  }
  public func declarationPosts() -> [PreviewDeclarations.Post] { declarationState.posts }
  public func failNextDeclarationAnswer(_ error: VaultError) {
    declarationState.failures.append(error)
  }
  /// Test support: a sent answer stays open, as before the settle of the asking Mac.
  public func holdDeclarationSettle(_ hold: Bool) { declarationState.holdsSettle = hold }
  /// Test support: the Mac ends the request with this outcome whatever the answer.
  public func settleDeclarations(as outcome: String) { declarationState.outcome = outcome }
  public func hasPreparedDeclaration() -> Bool { !declarationState.prepared.isEmpty }

  public func declarationRequestsList() async throws -> DeclarationRequestsSnapshot {
    guard unlocked else { throw VaultError(.locked, "Unlock the fixture vault.") }
    return DeclarationRequestsSnapshot(
      protocolName: "apassy-declaration-request", version: 1, requests: declarationState.rows)
  }

  public func declarationRequestPrepare(
    _ request: RelayDeclarationRequest, choice: DeclarationChoice
  ) async throws -> DeclarationPrepared {
    let now = UInt64(Date.now.timeIntervalSince1970)
    guard unlocked, now < request.card.expires_at,
      declarationState.rows.contains(where: { $0.id == request.id && $0.state == "open" })
    else { throw VaultError(.declarationUnavailable, "The fixture request ended.") }
    declarationState.prepared.insert(request.id)
    return DeclarationPrepared(
      bytes: Base64URL.encode(Data("synthetic:\(request.id):\(choice.rawValue):\(now)".utf8)),
      time: now, digest: request.digest, needs_face_id: choice == .approve,
      retry_before: min(now + 50, request.card.expires_at))
  }

  public func declarationRequestAnswer(
    _ request: RelayDeclarationRequest, choice: DeclarationChoice, prepared: DeclarationPrepared,
    signature: Data?
  ) async throws {
    guard declarationState.prepared.remove(request.id) != nil, unlocked,
      let index = declarationState.rows.firstIndex(where: {
        $0.id == request.id && $0.state == "open"
      }), (choice == .approve) == (signature != nil), prepared.digest == request.digest,
      UInt64(Date.now.timeIntervalSince1970) < prepared.retry_before
    else { throw VaultError(.declarationUnavailable, "The fixture answer is unavailable.") }
    declarationState.posts.append(.init(identity: request.id, choice: choice, signature: signature))
    if !declarationState.failures.isEmpty { throw declarationState.failures.removeFirst() }
    guard !declarationState.holdsSettle else { return }
    let c = request.card
    let receipt = CredentialReceipt(
      vault_id: c.vault_id, team_id: c.team_id, qid: c.qid, request_id: c.request_id,
      asker: c.asker.device, digest: request.digest,
      outcome: declarationState.outcome ?? (choice == .approve ? "applied" : "denied"),
      answered_by: "6f1c0e2a-3b4d-4e5f-8a9b-0c1d2e3f4a5b", device_name: "Synthetic iPhone",
      device_kind: "iphone", at: UInt64(Date.now.timeIntervalSince1970), expires_at: c.expires_at)
    declarationState.rows[index] = RelayDeclarationRequest(
      vault_id: request.vault_id, card: c, digest: request.digest, effects: request.effects,
      state: "settled", receipt: receipt, answer_key: request.answer_key)
  }

  public func declarationRequestCancelPrepared() async { declarationState.prepared = [] }

  /// One synthetic request: a credential that counts as production by default becomes a
  /// development one. `declared: false`: it has no declaration before.
  public static func sampleDeclarationRequest(
    answerKey: Data? = nil, expiresIn: UInt64 = 300, requestID: String = "12",
    state: String = "open", declared: Bool = true
  ) -> RelayDeclarationRequest {
    let now = UInt64(Date.now.timeIntervalSince1970)
    let c = RelayDeclarationCard(
      vault_id: "d070dc14-a3ac-42c2-95aa-cc85d6d58900", team_id: "t_7k2m5q4x3c",
      qid: "sLGys7S1tre4ubq7vL2-vw", key_id: "630dcd2966c43366", to: "member",
      request_id: requestID,
      asker: .init(
        device: "0b7e5c3a-9d1f-4a2b-8c6d-4e0f1a2b3c4d", relay_device_id: 1,
        name: "Synthetic Mac mini"),
      vault_name: "Synthetic vault", agent: .init(id: "4", name: "Synthetic Codex agent"),
      project: "synthetic-shop", reason: "The token is only for the synthetic test account.",
      item: .init(
        uuid: "7f1c0e2a3b4d4e5f8a9b0c1d2e3f4a5b", revision: 3, event: 9, name: "Synthetic API token"),
      before: declared
        ? .init(
          values: .init(
            project: "synthetic-shop", provider: "", environment: "production", risk: "high",
            scope: "read-write", reversibility: "irreversible"),
          sources: .init(
            environment: "default", risk: "signal", scope: "owner", reversibility: "usage")) : nil,
      after: .init(
        project: "synthetic-shop", provider: "", environment: "development", risk: "medium",
        scope: "read-write", reversibility: "reversible"),
      found: .init(environment: nil, risk: declared ? "high" : nil, scope: nil, reversibility: nil),
      created_at: now + expiresIn - 300, expires_at: now + expiresIn)
    return RelayDeclarationRequest(
      vault_id: "4f1c0a2b9d8e7f6a5b4c3d2e1f0a9b8c", card: c,
      digest: String(repeating: "d", count: 64),
      effects: [
        .init(weaker: true, text: "The production checks no longer apply."),
        .init(weaker: true, text: "The bouncer can allow more uses without asking you."),
        .init(
          weaker: true,
          text: "Guessed values become confirmed, so the bouncer checks uses less strictly."),
        .init(weaker: false, text: "Answers you saved for this credential are removed."),
        .init(
          weaker: false,
          text: "This gives no permission to use the credential. Apassy still checks each use."),
      ], state: state, receipt: nil,
      answer_key: Base64URL.encode(answerKey ?? Data([4] + [UInt8](repeating: 1, count: 64))))
  }
}
