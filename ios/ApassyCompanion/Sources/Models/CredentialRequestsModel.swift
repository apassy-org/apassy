import ApassyCompanionKit
import ApassyVaultKit
import Foundation
import Observation

/// The credential requests of agents on the Macs (ADR 0049): an agent asks the owner to paste a
/// credential, the asking Mac posts a signed card, and this iPhone fills every field and saves it
/// with Face ID, or dismisses it. The values go to the Mac inside the sealed, signed answer.
///
/// The typed values live in `forms` only while the owner fills them: a send, a dismissal, a
/// cancel, a refresh that drops the card, the background, and a lock drop them. Swift strings
/// cannot be wiped reliably; the core keeps its copy in erasing buffers and drops it as well.
@MainActor @Observable
final class CredentialRequestsModel {
  static let tooLong = "Too long to send from this iPhone."
  static let tooShort = "A secret needs at least 4 characters."
  /// The shortest secret value: a run masks each secret in its output, which a shorter
  /// value would break.
  static let minimumSecretBytes = 4

  private(set) var requests: [RelayCredentialRequest] = []
  /// The typed values of each request, one per field of its card, in its order.
  private(set) var forms: [String: [String]] = [:]
  private(set) var messages: [String: String] = [:]
  private(set) var busy: String?
  @ObservationIgnored private let service: any VaultService
  @ObservationIgnored private let signers: any AnswerSigners
  @ObservationIgnored private let ownerKeys: any AccessOwnerApprovalKeys
  @ObservationIgnored private var ownerAttempt: (any AccessOwnerApprovalAttempt)?
  @ObservationIgnored private var authentication: ApprovalAuthentication?
  @ObservationIgnored private var generation = 0
  @ObservationIgnored private var sent: Set<String> = []
  /// The requests whose answer went to the relay: a cancel then cannot say "nothing was sent".
  @ObservationIgnored private var submitted: Set<String> = []
  @ObservationIgnored private var sentDates: [String: Date] = [:]

  init(service: any VaultService, signers: any AnswerSigners, ownerKeys: any AccessOwnerApprovalKeys = EnclaveAccessOwnerApprovalKeys()) {
    self.service = service
    self.signers = signers
    self.ownerKeys = ownerKeys
  }

  /// The open requests that wait for the owner: the badge of Requests.
  func waiting(at date: Date = .now) -> [RelayCredentialRequest] {
    requests.filter { isOpen($0, at: date) && !sent.contains($0.id) }
  }

  func refresh() async {
    let current = generation
    do {
      let snapshot = try await service.credentialRequestsList()
      guard current == generation else { return }
      guard snapshot.protocolName == "apassy-credential-request", snapshot.version == 1 else {
        throw VaultError(.notAllowed, "Update Apassy to read credential requests.")
      }
      let updated = snapshot.requests
      if let busy, !updated.contains(where: { $0.id == busy && isOpen($0, at: .now) }) {
        cancel(clear: false)
      }
      requests = updated
      // A card that left, or that ended, takes its typed values with it.
      for id in forms.keys where !updated.contains(where: { $0.id == id && isOpen($0, at: .now) }) {
        clearForm(id)
      }
      for row in updated where row.receipt != nil { messages[row.id] = nil }
    } catch let error as VaultError where error.code == .locked || error.code == .noVault {
      guard current == generation else { return }
      cancel(clear: true)
    } catch {
      // A relay that does not answer now: the cards and the typed values stay.
    }
  }

  /// Ends a Face ID that waits, and clears every typed value. `clear` also forgets the requests
  /// (the background, a lock, another vault).
  func cancel(clear: Bool = true) {
    generation += 1
    ownerAttempt?.cancel()
    ownerAttempt = nil
    authentication?.cancel()
    authentication = nil
    if let busy {
      let mac = requests.first { $0.id == busy }?.card.asker.name ?? "the Mac"
      messages[busy] = submitted.contains(busy) ? "Not confirmed. Check on \(mac)." : "Nothing was sent."
      // The core drops the values of the prepared answer too.
      let service = service
      Task { await service.credentialRequestCancelPrepared() }
    }
    busy = nil
    // Every typed value goes: the strings are dropped, not wiped (Swift cannot wipe them).
    forms = [:]
    if clear {
      requests = []
      messages = [:]
      sent = []
      submitted = []
      sentDates = [:]
    }
  }

  // MARK: The form

  func value(_ request: RelayCredentialRequest, at index: Int) -> String {
    guard let form = forms[request.id], form.indices.contains(index) else { return "" }
    return form[index]
  }

  func setValue(_ value: String, for request: RelayCredentialRequest, at index: Int) {
    guard request.card.fields.indices.contains(index), actionable(request) else { return }
    var form = forms[request.id] ?? Array(repeating: "", count: request.card.fields.count)
    form[index] = value
    forms[request.id] = form
  }

  /// Every field has a value that is not blank.
  func isFilled(_ request: RelayCredentialRequest) -> Bool {
    guard let form = forms[request.id], form.count == request.card.fields.count else { return false }
    return form.allSatisfy { !$0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
  }

  /// A secret field holds fewer than `minimumSecretBytes` bytes.
  func hasShortSecret(_ request: RelayCredentialRequest) -> Bool {
    guard let form = forms[request.id], form.count == request.card.fields.count else { return false }
    return zip(request.card.fields, form).contains { field, value in
      field.secret
        && value.trimmingCharacters(in: .whitespacesAndNewlines).utf8.count < Self.minimumSecretBytes
    }
  }

  /// The answer key of this iPhone for the team can sign a save with Face ID.
  func canSign(_ request: RelayCredentialRequest) -> Bool {
    if let enrolled = request.owner_approval {
      guard let publicKey = Base64URL.decode(enrolled.public_key) else { return false }
      return enrolled.role == "phone" && enrolled.team == request.card.team_id
        && enrolled.vault == request.card.vault_id
        && (try? ownerKeys.publicKey(keyID: enrolled.key_id)) == publicKey
    }
    guard let key = request.answer_key.flatMap(Base64URL.decode),
      let signer = signers.signer(team: request.card.team_id, registered: key)
    else { return false }
    return signer.canSignAccess
  }

  func actionable(_ request: RelayCredentialRequest, at date: Date = .now) -> Bool {
    requests.contains { $0.id == request.id && isOpen($0, at: date) }
      && !sent.contains(request.id) && busy != request.id
  }

  func canSave(_ request: RelayCredentialRequest, at date: Date = .now) -> Bool {
    busy == nil && actionable(request, at: date) && isFilled(request) && canSign(request)
  }

  func statusText(_ request: RelayCredentialRequest, at date: Date) -> String? {
    let mac = request.card.asker.name
    if let receipt = request.receipt {
      return receipt.outcome == "saved"
        ? "Saved on \(receipt.device_name)" : "Dismissed on \(receipt.device_name)"
    }
    if let sentAt = sentDates[request.id] {
      if date.timeIntervalSince(sentAt) >= 60
        || date.timeIntervalSince1970 >= Double(request.card.expires_at)
      {
        return "Not confirmed. Check on \(mac)."
      }
      return "Sent. Waiting for \(mac) to confirm."
    }
    if let message = messages[request.id] { return message }
    if request.state == "expired" || date.timeIntervalSince1970 >= Double(request.card.expires_at) {
      return "Expired. Paste it on \(mac)."
    }
    if request.state != "open" { return "Not confirmed. Check on \(mac)." }
    return nil
  }

  // MARK: The answers

  /// Save: the values go into the core, then Face ID signs the exact answer, then it is sent.
  func save(_ request: RelayCredentialRequest) async {
    guard busy == nil, actionable(request), isFilled(request) else { return }
    guard !hasShortSecret(request) else {
      messages[request.id] = Self.tooShort
      return
    }
    guard canSign(request) else {
      messages[request.id] = "Save needs Face ID on this iPhone. Paste it on \(request.card.asker.name)."
      return
    }
    await answer(request, choice: .save)
  }

  /// Dismiss: no value and no Face ID. It also ends a Face ID that waits.
  func dismiss(_ request: RelayCredentialRequest) async {
    if busy != nil { cancel(clear: false) }
    guard actionable(request) else { return }
    clearForm(request.id)
    await answer(request, choice: .dismiss)
  }

  private func answer(_ request: RelayCredentialRequest, choice: CredentialChoice) async {
    let card = request.card
    let values: [CredentialValue] =
      choice == .save
      ? zip(card.fields, forms[request.id] ?? []).map { pair in
        CredentialValue(name: pair.0.name, value: pair.1)
      } : []
    guard choice == .dismiss || values.count == card.fields.count else { return }
    generation += 1
    let current = generation
    busy = request.id
    messages[request.id] = choice == .save ? "Preparing Face ID…" : "Sending Dismiss…"
    let auth = ApprovalAuthentication(window: signers.faceIDWindow)
    authentication = auth
    defer {
      auth.cancel()
      if current == generation {
        busy = nil
        authentication = nil
        ownerAttempt?.cancel()
        ownerAttempt = nil
      }
    }
    var posting = false
    do {
      await service.credentialRequestCancelPrepared()
      guard current == generation else { return }
      let prepared = try await service.credentialRequestPrepare(request, choice: choice, values: values)
      guard current == generation, prepared.digest == request.digest,
        prepared.needs_face_id == (choice == .save),
        prepared.owner_approval == (choice == .save ? request.owner_approval : nil),
        let bytes = Base64URL.decode(prepared.bytes)
      else {
        // A newer answer owns the core's preparation once the generation moved on.
        if current == generation { await service.credentialRequestCancelPrepared() }
        return
      }
      let started = ContinuousClock.now
      let wall = Date.now
      // End the OS prompt at the deadline even if the signer has not returned.
      let remainder = min(
        50, Double(prepared.retry_before) - wall.timeIntervalSince1970,
        Double(card.expires_at) - wall.timeIntervalSince1970)
      guard remainder > 0 else { throw VaultError(.expired, "The request expired.") }
      let expiry = Task { [weak self] in
        do { try await Task.sleep(for: .seconds(remainder)) } catch { return }
        guard let self, current == self.generation else { return }
        self.cancel(clear: false)
        self.messages[request.id] = "Face ID took too long. Nothing was sent."
      }
      defer { expiry.cancel() }
      let signature: Data?
      if choice == .save, let enrolled = request.owner_approval {
        guard enrolled.role == "phone", enrolled.team == card.team_id,
          enrolled.vault == card.vault_id,
          try ownerKeys.publicKey(keyID: enrolled.key_id) == Base64URL.decode(enrolled.public_key)
        else { throw CompanionKeyError.biometryChanged }
        let attempt = try ownerKeys.attempt(keyID: enrolled.key_id)
        ownerAttempt = attempt
        defer { attempt.cancel() }
        messages[request.id] = "Face ID…"
        signature = try await withTaskCancellationHandler {
          try await attempt.signAuthority(enrollment: enrolled, purpose: "credential-save", message: bytes,
            expires: card.expires_at,
            reason: "save \(ApprovalPrompt.shortName(card.name)) for \(ApprovalPrompt.shortName(card.agent.name))")
        } onCancel: { attempt.cancel() }
      } else if choice == .save {
        guard let key = request.answer_key.flatMap(Base64URL.decode),
          let signer = signers.signer(team: card.team_id, registered: key),
          try signer.publicKey() == key
        else { throw CompanionKeyError.biometryChanged }
        messages[request.id] = "Face ID…"
        // The name of the credential and the agent: never a value.
        let reason =
          "save \(ApprovalPrompt.shortName(card.name)) for \(ApprovalPrompt.shortName(card.agent.name))"
        signature = try await withTaskCancellationHandler {
          try await signer.signAccess(bytes, reason: reason, authentication: auth)
        } onCancel: {
          auth.cancel()
        }
      } else {
        signature = nil
      }
      expiry.cancel()
      // A cancelled, backgrounded, expired, or changed card never sends.
      guard current == generation, !Task.isCancelled,
        requests.contains(where: { $0.id == request.id && $0.owner_approval == request.owner_approval && isOpen($0, at: .now) }),
        started.duration(to: .now) < .seconds(50),
        Date.now.timeIntervalSince1970 < Double(prepared.retry_before)
      else {
        // A newer answer owns the core's preparation once the generation moved on.
        if current == generation { await service.credentialRequestCancelPrepared() }
        return
      }
      do {
        posting = true
        submitted.insert(request.id)
        let result = try await service.credentialRequestAnswer(
          request, choice: choice, prepared: prepared, signature: signature)
        clearForm(request.id)
        guard current == generation, result.sent else { return }
        sent.insert(request.id)
        sentDates[request.id] = .now
        messages[request.id] = nil
        await refresh()
      } catch {
        // The core dropped the prepared answer: the values are gone there too.
        clearForm(request.id)
        throw error
      }
    } catch let error as VaultError where error.code == .credentialTooLong {
      guard current == generation else { return }
      await service.credentialRequestCancelPrepared()
      messages[request.id] = "\(Self.tooLong) Paste it on \(card.asker.name)."
    } catch is CompanionKeyError {
      guard current == generation else { return }
      await service.credentialRequestCancelPrepared()
      messages[request.id] = "Face ID did not finish. Nothing was sent."
    } catch {
      guard current == generation else { return }
      if !posting { await service.credentialRequestCancelPrepared() }
      messages[request.id] =
        posting
        ? "Not confirmed. Check on \(card.asker.name)."
        : "Not sent. \(error.localizedDescription)"
    }
  }

  // MARK: Helpers

  private func isOpen(_ request: RelayCredentialRequest, at date: Date) -> Bool {
    request.state == "open" && request.receipt == nil
      && date.timeIntervalSince1970 < Double(request.card.expires_at)
  }

  /// Forget the typed values of `id`: the strings are dropped, not wiped.
  private func clearForm(_ id: String) { forms[id] = nil }
}
