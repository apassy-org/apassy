import ApassyCompanionKit
import ApassyVaultKit
import Foundation
import Observation

/// The declaration requests of agents on the Macs (ADR 0053): an agent asks for one exact
/// classification of a credential, the asking Mac posts a signed card with the values before and
/// after, and this iPhone approves it with Face ID, or denies it. Only the Mac stores it.
///
/// Each approval asks for Face ID now, whatever Settings › Security › Ask for Face ID allows.
@MainActor @Observable
final class DeclarationRequestsModel {
  private(set) var requests: [RelayDeclarationRequest] = []
  private(set) var messages: [String: String] = [:]
  private(set) var busy: String?
  @ObservationIgnored private let service: any VaultService
  @ObservationIgnored private let signers: any AnswerSigners
  /// The questions team of a vault: its key answers for the queue of each Mac too.
  @ObservationIgnored var primaryTeam: @MainActor (_ vaultID: String) -> String? = { _ in nil }
  @ObservationIgnored private var authentication: ApprovalAuthentication?
  @ObservationIgnored private var generation = 0
  /// When each answer went to the relay: a cancel then cannot say "nothing was sent".
  @ObservationIgnored private var sentDates: [String: Date] = [:]
  /// The answer of each of them, for its receipt.
  @ObservationIgnored private var sentChoices: [String: DeclarationChoice] = [:]
  @ObservationIgnored private var submitted: Set<String> = []

  init(service: any VaultService, signers: any AnswerSigners) {
    self.service = service
    self.signers = signers
  }

  /// The open requests that wait for the owner: the badge of Requests.
  func waiting(at date: Date = .now) -> [RelayDeclarationRequest] {
    requests.filter { isOpen($0, at: date) && sentDates[$0.id] == nil }
  }

  func refresh() async {
    let current = generation
    do {
      let snapshot = try await service.declarationRequestsList()
      guard current == generation else { return }
      guard snapshot.protocolName == "apassy-declaration-request", snapshot.version == 1 else {
        throw VaultError(.notAllowed, "Update Apassy to read declaration requests.")
      }
      let updated = snapshot.requests
      if let busy, !updated.contains(where: { $0.id == busy && isOpen($0, at: .now) }) {
        cancel(clear: false)
      }
      requests = updated
      for row in updated where row.receipt != nil { messages[row.id] = nil }
    } catch let error as VaultError where error.code == .locked || error.code == .noVault {
      guard current == generation else { return }
      cancel(clear: true)
    } catch {
      // A relay that does not answer now: the cards stay until they expire.
    }
  }

  /// Ends a Face ID that waits. `clear` also forgets the requests (the background, a lock,
  /// another vault).
  func cancel(clear: Bool = true) {
    generation += 1
    authentication?.cancel()
    authentication = nil
    if let busy {
      let mac = requests.first { $0.id == busy }?.card.asker.name ?? "the Mac"
      messages[busy] = submitted.contains(busy) ? Self.notConfirmed(mac) : "Nothing was sent."
      let service = service
      Task { await service.declarationRequestCancelPrepared() }
    }
    busy = nil
    if clear {
      requests = []
      messages = [:]
      sentDates = [:]
      sentChoices = [:]
      submitted = []
    }
  }

  /// The signer whose key is exactly the one of the row. The queue of a Mac has no key of its own.
  private func answerSigner(_ request: RelayDeclarationRequest, registered key: Data) -> (any AnswerSigner)? {
    if let signer = signers.signer(team: request.card.team_id, registered: key) { return signer }
    guard request.queueTeam != nil, let team = primaryTeam(request.vault_id) else { return nil }
    return signers.signer(team: team, registered: key)
  }

  /// The answer key of this iPhone for the team can sign an approval with Face ID.
  func canSign(_ request: RelayDeclarationRequest) -> Bool {
    guard let key = request.answer_key.flatMap(Base64URL.decode),
      let signer = answerSigner(request, registered: key)
    else { return false }
    return signer.canSignAccess
  }

  func actionable(_ request: RelayDeclarationRequest, at date: Date = .now) -> Bool {
    requests.contains { $0.id == request.id && isOpen($0, at: date) }
      && sentDates[request.id] == nil && busy != request.id
  }

  func statusText(_ request: RelayDeclarationRequest, at date: Date) -> String? {
    let mac = request.card.asker.name
    let ended = date.timeIntervalSince1970 >= Double(request.card.expires_at)
    if let receipt = request.receipt {
      return switch receipt.outcome {
      case "applied": "Approved on \(receipt.device_name)"
      case "denied": "Denied on \(receipt.device_name)"
      default: "Ended. This request changed nothing."
      }
    }
    if let sentAt = sentDates[request.id] {
      let denied = sentChoices[request.id] == .deny
      return ended || date.timeIntervalSince(sentAt) >= 60
        ? "Not confirmed. You chose: \(denied ? "Deny" : "Approve"). Check on \(mac)."
        : "\(denied ? "Denied" : "Approved") · Waiting for \(mac) to confirm"
    }
    if let message = messages[request.id] { return message }
    if request.state == "expired" || (ended && request.state == "open") {
      return "Expired. This request changed nothing."
    }
    return request.state == "open" ? nil : Self.notConfirmed(mac)
  }

  /// Approve exactly the values of the card, after a new Face ID.
  func approve(_ request: RelayDeclarationRequest) async {
    guard busy == nil, actionable(request) else { return }
    guard canSign(request) else {
      messages[request.id] = "Approve needs Face ID on this iPhone."
      return
    }
    await answer(request, choice: .approve)
  }

  /// Deny: no Face ID. It also ends a Face ID that waits.
  func deny(_ request: RelayDeclarationRequest) async {
    if busy != nil { cancel(clear: false) }
    guard actionable(request) else { return }
    await answer(request, choice: .deny)
  }

  private func answer(_ request: RelayDeclarationRequest, choice: DeclarationChoice) async {
    let card = request.card
    generation += 1
    let current = generation
    busy = request.id
    messages[request.id] = choice == .approve ? "Preparing Face ID…" : "Sending Deny…"
    // No window: an earlier Face ID never approves a declaration.
    let auth = ApprovalAuthentication(window: nil)
    authentication = auth
    defer {
      auth.cancel()
      if current == generation {
        busy = nil
        authentication = nil
      }
    }
    var posting = false
    do {
      await service.declarationRequestCancelPrepared()
      guard current == generation else { return }
      let prepared = try await service.declarationRequestPrepare(request, choice: choice)
      guard current == generation else { return }
      guard prepared.digest == request.digest, prepared.needs_face_id == (choice == .approve),
        let bytes = Base64URL.decode(prepared.bytes)
      else { throw VaultError(.declarationUnavailable, "This request changed.") }
      let started = ContinuousClock.now
      let remainder = min(
        50, Double(min(prepared.retry_before, card.expires_at)) - Date.now.timeIntervalSince1970)
      guard remainder > 0 else { throw VaultError(.expired, "The request expired.") }
      // End the OS prompt at the deadline even if the signer has not returned.
      let expiry = Task { [weak self] in
        do { try await Task.sleep(for: .seconds(remainder)) } catch { return }
        guard let self, current == self.generation else { return }
        self.cancel(clear: false)
        self.messages[request.id] = "Face ID took too long. Nothing was sent."
      }
      defer { expiry.cancel() }
      var signature: Data?
      if choice == .approve {
        guard let key = request.answer_key.flatMap(Base64URL.decode),
          let signer = answerSigner(request, registered: key),
          try signer.publicKey() == key
        else { throw CompanionKeyError.biometryChanged }
        messages[request.id] = "Face ID…"
        let reason =
          "set \(ApprovalPrompt.shortName(card.item.name)) to \(DeclarationWords.value(card.after.environment).lowercased())"
        signature = try await withTaskCancellationHandler {
          try await signer.signAccess(bytes, reason: reason, authentication: auth)
        } onCancel: {
          auth.cancel()
        }
      }
      expiry.cancel()
      // A cancelled, backgrounded, expired, or changed card never sends.
      guard current == generation else { return }
      guard !Task.isCancelled,
        requests.contains(where: { $0.id == request.id && isOpen($0, at: .now) }),
        started.duration(to: .now) < .seconds(50),
        Date.now.timeIntervalSince1970 < Double(prepared.retry_before)
      else { throw VaultError(.declarationUnavailable, "This request ended.") }
      posting = true
      submitted.insert(request.id)
      try await service.declarationRequestAnswer(
        request, choice: choice, prepared: prepared, signature: signature)
      guard current == generation else { return }
      sentDates[request.id] = .now
      sentChoices[request.id] = choice
      messages[request.id] = nil
      await refresh()
    } catch {
      guard current == generation else { return }
      if !posting { await service.declarationRequestCancelPrepared() }
      guard current == generation else { return }
      messages[request.id] =
        posting
        ? Self.notConfirmed(card.asker.name)
        : error is CompanionKeyError
          ? "Face ID did not finish. Nothing was sent."
          : "Not sent. \(error.localizedDescription)"
    }
  }

  private static func notConfirmed(_ mac: String) -> String { "Not confirmed. Check on \(mac)." }

  private func isOpen(_ request: RelayDeclarationRequest, at date: Date) -> Bool {
    request.state == "open" && request.receipt == nil
      && date.timeIntervalSince1970 < Double(request.card.expires_at)
  }
}

/// One value of the change, for the owner.
struct DeclarationRow: Equatable, Identifiable {
  let label: String
  /// Nil: the credential has no declaration.
  let before: String?
  let after: String
  /// Where the value before came from, and what Apassy found when it is stricter.
  let note: String?
  var id: String { label }
  var changes: Bool { before != after }
  /// "Production → Development"; an unchanged value shows once.
  var transition: String { changes ? "\(before ?? "Not set") → \(after)" : after }
  /// The same for VoiceOver, without the name and the note.
  var spoken: String { changes ? "from \(before ?? "not set") to \(after)" : "\(after), no change" }
}

/// What the card and the page of a declaration request show first: both read it, so they never say
/// different things.
struct DeclarationSummary: Equatable {
  let headline: String
  /// The change takes protection away.
  let isWeaker: Bool
  /// Who asks for what.
  let sentence: String
  /// What gets weaker, in the words of the core.
  let weaker: [String]
  /// The other effects, such as the loss of saved answers.
  let effects: [String]
  /// The environment now and after the change. The value after is never shown alone.
  let environment: DeclarationRow?
  let changed: [DeclarationRow]
  let unchanged: [DeclarationRow]
  /// "Codex says".
  let reasonLabel: String
  let reason: String

  init(_ request: RelayDeclarationRequest, open: Bool = true) {
    let card = request.card
    let agent = AgentName.display(AccessText.escaped(card.agent.name))
    let asker = card.project.isEmpty ? agent : "\(agent) in \(AccessText.escaped(card.project))"
    weaker = request.effects.filter(\.weaker).map(\.text)
    effects = request.effects.filter { !$0.weaker }.map(\.text)
    isWeaker = !weaker.isEmpty
    headline = isWeaker ? "Less protection" : card.before == nil ? "Set protection" : "Change protection"
    sentence =
      "\(asker) \(open ? "asks" : "asked") to change how Apassy protects \(AccessText.escaped(card.item.name))."
    let rows = DeclarationWords.rows(card)
    environment = rows.first { $0.label == "Environment" }
    changed = rows.filter(\.changes)
    unchanged = rows.filter { !$0.changes }
    reasonLabel = "\(agent) says"
    reason = card.reason.isEmpty ? "No reason given." : AccessText.escaped(card.reason)
  }
}

/// The words of a declaration on the iPhone, as on the Mac.
enum DeclarationWords {
  static func value(_ word: String) -> String {
    switch word {
    case "read-only": "Read only"
    case "read-write": "Read and write"
    case "partial": "Partly reversible"
    default: word.prefix(1).uppercased() + word.dropFirst()
    }
  }

  private static func source(_ word: String) -> String {
    switch word {
    case "owner": "You set this"
    case "signal": "Apassy found this"
    case "usage": "From earlier use"
    default: "Assumed, not confirmed"
    }
  }

  private static let ranks = [
    ["local", "development", "staging", "production"], ["low", "medium", "high"],
    ["read-only", "read-write", "admin"], ["reversible", "partial", "irreversible"],
  ]

  /// `found` is stricter than `after`.
  private static func isBelow(_ after: String, _ found: String) -> Bool {
    ranks.contains { rank in
      guard let a = rank.firstIndex(of: after), let f = rank.firstIndex(of: found) else {
        return false
      }
      return a < f
    }
  }

  /// Every value of the card, changed or not: the owner approves all of them.
  static func rows(_ card: RelayDeclarationCard) -> [DeclarationRow] {
    let values = card.before?.values
    let sources = card.before?.sources
    func row(
      _ label: String, _ path: KeyPath<DeclarationValues, String>, _ source: String?,
      _ found: String?
    ) -> DeclarationRow {
      let after = card.after[keyPath: path]
      var notes = source.map { [Self.source($0)] } ?? []
      if let found, isBelow(after, found) { notes.append("Apassy found \(value(found).lowercased())") }
      return DeclarationRow(
        label: label, before: values.map { value($0[keyPath: path]) }, after: value(after),
        note: notes.isEmpty ? nil : notes.joined(separator: " · "))
    }
    let project = values.map { $0.project.isEmpty ? "None" : AccessText.escaped($0.project) }
    return [
      row("Environment", \.environment, sources?.environment, card.found.environment),
      row("Risk", \.risk, sources?.risk, card.found.risk),
      row("Access", \.scope, sources?.scope, card.found.scope),
      row("Undo", \.reversibility, sources?.reversibility, card.found.reversibility),
      DeclarationRow(
        label: "Project", before: project, after: AccessText.escaped(card.after.project), note: nil),
    ]
  }
}
