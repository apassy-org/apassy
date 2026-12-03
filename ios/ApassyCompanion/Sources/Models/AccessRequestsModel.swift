import ApassyCompanionKit
import ApassyVaultKit
import Foundation
import Observation

/// A receipt's decision stays authoritative after the original request deadline.
enum AccessRequestPresentation {
  static func outcome(_ receipt: AccessReceipt?) -> String {
    switch receipt?.outcome {
    case "allowed_once": "Allowed once"
    case "denied": "Denied"
    case "granted_on_mac": "Durable access granted on the Mac"
    case "expired": "Access expired"
    case "invalidated": "Access request invalidated"
    case .some: "Outcome not reported"
    case nil: "Not confirmed"
    }
  }

  static func isAllowed(_ receipt: AccessReceipt?) -> Bool {
    receipt?.outcome == "allowed_once" || receipt?.outcome == "granted_on_mac"
  }

  static func answerDevice(_ receipt: AccessReceipt?) -> String? {
    guard let receipt,
      ["allowed_once", "denied", "granted_on_mac"].contains(receipt.outcome)
    else { return nil }
    return receipt.device_name
  }

  static func showsExpiredAccess(_ receipt: AccessReceipt, at date: Date) -> Bool {
    receipt.outcome == "allowed_once"
      && date.timeIntervalSince1970 >= Double(receipt.expires_at)
  }
}

@MainActor @Observable
final class AccessRequestsModel {
  private(set) var history: [RelayAccessRequest] = []
  private(set) var requests: [RelayAccessRequest] = []
  private(set) var messages: [String: String] = [:]
  private(set) var busy: String?
  private(set) var unavailable: String?
  @ObservationIgnored private let service: any VaultService
  @ObservationIgnored private let signers: any AnswerSigners
  @ObservationIgnored private let ownerKeys: any AccessOwnerApprovalKeys
  @ObservationIgnored private var ownerAttempt: (any AccessOwnerApprovalAttempt)?
  @ObservationIgnored private var authentication: ApprovalAuthentication?
  @ObservationIgnored private var generation = 0
  @ObservationIgnored private var sent: Set<String> = []
  @ObservationIgnored private var submitted: Set<String> = []
  @ObservationIgnored private var sentDates: [String: Date] = [:]

  init(service: any VaultService, signers: any AnswerSigners, ownerKeys: any AccessOwnerApprovalKeys = EnclaveAccessOwnerApprovalKeys()) {
    self.service = service
    self.signers = signers
    self.ownerKeys = ownerKeys
  }
  func refresh() async {
    var current = generation
    do {
      let snapshot = try await service.accessRequestsList()
      guard current == generation else { return }
      guard snapshot.protocolName == "apassy-access-request", snapshot.version == 1 else {
        throw VaultError(.notAllowed, "Update Apassy to read access requests.")
      }
      let updated = snapshot.requests
      if let busy,
        !updated.contains(where: { $0.id == busy && $0.state == "open" && $0.receipt == nil })
      {
        cancel(clear: false)
        current = generation
      }
      requests = updated
      let saved = try? await service.accessRequestsHistory()
      guard current == generation else { return }
      if let saved { history = saved.requests }
      unavailable = nil
      for row in updated where row.receipt != nil { messages[row.id] = nil }
    } catch {
      guard current == generation else { return }
      cancel(clear: false)
      unavailable = "Review access on the Mac. \(error.localizedDescription)"
    }
  }
  func cancel(clear: Bool = true) {
    generation += 1
    ownerAttempt?.cancel()
    ownerAttempt = nil
    authentication?.cancel()
    authentication = nil
    if let busy {
      messages[busy] = submitted.contains(busy)
        ? "An answer may have been sent. Not confirmed; check on the Mac."
        : "The check was cancelled. Nothing was sent."
    }
    busy = nil
    if clear {
      requests = []
      history = []
      messages = [:]
    }
  }
  func canAllow(_ request: RelayAccessRequest) -> Bool {
    if let enrolled = request.owner_approval {
      guard unavailable == nil, request.card.valid_answers.contains(.allow_once), enrolled.v == 2,
            enrolled.role == "phone", let key = Base64URL.decode(enrolled.public_key),
            let own = try? ownerKeys.publicKey(keyID: enrolled.key_id) else { return false }
      return key == own
    }
    guard unavailable == nil, request.card.valid_answers.contains(.allow_once),
      let key = request.answer_key.flatMap(Base64URL.decode),
      let signer = signers.signer(team: request.card.team_id, registered: key)
    else { return false }
    return signer.canSignAccess
  }
  func actionable(_ request: RelayAccessRequest, at date: Date = .now) -> Bool {
    unavailable == nil
      && requests.contains { $0.id == request.id && $0.state == "open" && $0.receipt == nil }
      && date.timeIntervalSince1970 < Double(request.card.expires_at)
      && !sent.contains(request.id) && busy != request.id
  }
  func statusText(_ request: RelayAccessRequest, at date: Date) -> String? {
    if let sent = sentDates[request.id],
      date.timeIntervalSince(sent) >= 60
        || date.timeIntervalSince1970 >= Double(request.card.expires_at)
    {
      return "Not confirmed. Check on \(request.card.asker.name)."
    }
    return messages[request.id]
  }
  func answer(_ request: RelayAccessRequest, choice: AccessChoice) async {
    // Deny can cancel a pending match; it never uses the answer signer.
    if choice == .deny, busy != nil { cancel(clear: false) }
    guard busy == nil, actionable(request), request.card.valid_answers.contains(choice) else {
      return
    }
    if choice == .allow_once, !canAllow(request) {
      messages[request.id] = "Allow once needs Face ID on this iPhone. Deny or review on the Mac."
      return
    }
    generation += 1
    let current = generation
    busy = request.id
    messages[request.id] = choice == .allow_once ? "Preparing Face ID…" : "Sending Deny…"
    let auth = ApprovalAuthentication(window: signers.faceIDWindow)
    authentication = auth
    defer {
      auth.cancel()
      if current == generation {
        ownerAttempt?.cancel()
        ownerAttempt = nil
        busy = nil
        authentication = nil
      }
    }
    do {
      await service.accessRequestCancelPrepared()
      guard current == generation else { return }
      let prepared = try await service.accessRequestPrepare(request, choice: choice)
      guard current == generation, prepared.digest == request.digest,
        prepared.needs_face_id == (choice == .allow_once),
        let bytes = Base64URL.decode(prepared.bytes)
      else { return }
      try prepared.validateApproval(for: request, choice: choice)
      let started = ContinuousClock.now
      let wall = Date.now
      // End the OS prompt at the original deadline even if the signer has not
      // returned. Checking the time only after signing leaves an expired prompt live.
      let signingRemainder = min(50, Double(prepared.retry_before) - wall.timeIntervalSince1970,
        Double(request.card.expires_at) - wall.timeIntervalSince1970)
      guard signingRemainder > 0 else {
        throw VaultError(.expired, "The answer expired. Review on the Mac.")
      }
      let expiry = Task { [weak self] in
        do { try await Task.sleep(for: .seconds(signingRemainder)) } catch { return }
        guard let self, current == self.generation else { return }
        self.cancel(clear: false)
        self.messages[request.id] = "The signing attempt expired. Review on the Mac."
      }
      defer { expiry.cancel() }
      let signature: Data?
      if choice == .allow_once, let enrolled = request.owner_approval {
        let attempt = try ownerKeys.attempt(keyID: enrolled.key_id)
        ownerAttempt = attempt
        signature = try await withTaskCancellationHandler {
          try await attempt.sign(request: request, prepared: prepared,
            reason: "allow one scoped use attempt by \(ApprovalPrompt.shortName(request.card.agent.name))")
        } onCancel: { attempt.cancel() }
      } else if choice == .allow_once {
        guard let key = request.answer_key.flatMap(Base64URL.decode),
          let signer = signers.signer(team: request.card.team_id, registered: key),
          try signer.publicKey() == key
        else { throw CompanionKeyError.biometryChanged }
        messages[request.id] = "Face ID — allow one scoped use attempt"
        signature = try await withTaskCancellationHandler {
          try await signer.signAccess(
            bytes,
            reason:
              "allow one scoped use attempt by \(ApprovalPrompt.shortName(request.card.agent.name))",
            authentication: auth)
        } onCancel: {
          auth.cancel()
        }
      } else {
        signature = nil
      }
      expiry.cancel()
      // Cancelled/background/switched/expired/changed-card results can never POST.
      guard current == generation, !Task.isCancelled,
        requests.contains(where: { $0.id == request.id && $0.state == "open" && $0.receipt == nil })
      else { return }
      let elapsed = started.duration(to: .now)
      guard elapsed < .seconds(50),
        abs(Date.now.timeIntervalSince(wall) - Double(elapsed.components.seconds)) < 2
      else {
        throw VaultError(
          .notAllowed, "The signing time changed. Nothing was sent. Choose the answer again.")
      }
      for attempt in 0..<3 {
        guard current == generation, Date.now.timeIntervalSince1970 < Double(prepared.retry_before),
          Date.now.timeIntervalSince1970 < Double(request.card.expires_at)
        else { throw VaultError(.notAllowed, "The answer expired. Review on the Mac.") }
        do {
          submitted.insert(request.id)
          let result = try await service.accessRequestAnswer(
            request, choice: choice, prepared: prepared, signature: signature)
          guard current == generation, result.sent else { return }
          sent.insert(request.id)
          sentDates[request.id] = .now
          messages[request.id] = "Sent. Waiting for \(request.card.asker.name) to confirm."
          await refresh()
          return
        } catch let error as VaultError where error.code == .relayUnreachable && attempt < 2 {
          // Same bytes/signature only. Core reserves every uncertain POST durably.
          try await Task.sleep(for: .seconds(attempt == 0 ? 2 : 4))
        }
      }
    } catch {
      guard current == generation else { return }
      messages[request.id] =
        "Not confirmed. Check on \(request.card.asker.name). \(error.localizedDescription)"
    }
  }
}
