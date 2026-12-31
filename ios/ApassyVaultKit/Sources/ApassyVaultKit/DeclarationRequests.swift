import Foundation

/// The answer of the owner to a declaration request of an agent (ADR 0053).
public enum DeclarationChoice: String, Codable, Sendable { case approve, deny }

/// The values of a declaration, in the words of the core (`read-write`, `development`).
public struct DeclarationValues: Codable, Equatable, Sendable {
  public let project: String
  public let provider: String
  public let environment: String
  public let risk: String
  public let scope: String
  public let reversibility: String
  public init(
    project: String, provider: String, environment: String, risk: String, scope: String,
    reversibility: String
  ) {
    self.project = project
    self.provider = provider
    self.environment = environment
    self.risk = risk
    self.scope = scope
    self.reversibility = reversibility
  }
}

/// One text for each value of a declaration: where it came from, or what Apassy found.
public struct DeclarationSources: Codable, Equatable, Sendable {
  public let environment: String
  public let risk: String
  public let scope: String
  public let reversibility: String
  public init(environment: String, risk: String, scope: String, reversibility: String) {
    self.environment = environment
    self.risk = risk
    self.scope = scope
    self.reversibility = reversibility
  }
}

/// The verified card of a declaration request (contract relay-declaration-request-v1).
public struct RelayDeclarationCard: Codable, Equatable, Sendable {
  public struct Item: Codable, Equatable, Sendable {
    public let uuid: String
    public let revision: UInt64
    public let event: UInt64
    public let name: String
    public init(uuid: String, revision: UInt64, event: UInt64, name: String) {
      self.uuid = uuid
      self.revision = revision
      self.event = event
      self.name = name
    }
  }
  public struct Before: Codable, Equatable, Sendable {
    public let values: DeclarationValues
    /// `owner`, `signal`, `usage`, or `default` for each value.
    public let sources: DeclarationSources
    public init(values: DeclarationValues, sources: DeclarationSources) {
      self.values = values
      self.sources = sources
    }
  }
  public struct Found: Codable, Equatable, Sendable {
    public let environment: String?
    public let risk: String?
    public let scope: String?
    public let reversibility: String?
    public init(environment: String?, risk: String?, scope: String?, reversibility: String?) {
      self.environment = environment
      self.risk = risk
      self.scope = scope
      self.reversibility = reversibility
    }
  }
  public let vault_id: String
  public let team_id: String
  public let qid: String
  public let key_id: String
  public let to: String
  public let request_id: String
  public let asker: RelayCredentialCard.Asker
  public let vault_name: String
  public let agent: RelayCredentialCard.Agent
  /// The project where the agent works; empty when it has none.
  public let project: String
  /// Plain text of the agent.
  public let reason: String
  public let item: Item
  /// Nil: the credential has no declaration.
  public let before: Before?
  public let after: DeclarationValues
  public let found: Found
  public let created_at: UInt64
  public let expires_at: UInt64
  public init(
    vault_id: String, team_id: String, qid: String, key_id: String, to: String,
    request_id: String, asker: RelayCredentialCard.Asker, vault_name: String,
    agent: RelayCredentialCard.Agent, project: String, reason: String, item: Item,
    before: Before?, after: DeclarationValues, found: Found, created_at: UInt64,
    expires_at: UInt64
  ) {
    self.vault_id = vault_id
    self.team_id = team_id
    self.qid = qid
    self.key_id = key_id
    self.to = to
    self.request_id = request_id
    self.asker = asker
    self.vault_name = vault_name
    self.agent = agent
    self.project = project
    self.reason = reason
    self.item = item
    self.before = before
    self.after = after
    self.found = found
    self.created_at = created_at
    self.expires_at = expires_at
  }
}

/// What the change does. The core computes it from the values, never from the agent's text.
public struct DeclarationEffect: Codable, Equatable, Sendable {
  /// The change takes protection away.
  public let weaker: Bool
  public let text: String
  public init(weaker: Bool, text: String) {
    self.weaker = weaker
    self.text = text
  }
}

/// ApassyCore verifies the Mac signature and trust before it returns this projection.
public struct RelayDeclarationRequest: Codable, Equatable, Identifiable, Sendable {
  public let vault_id: String
  public let card: RelayDeclarationCard
  public let digest: String
  public let effects: [DeclarationEffect]
  /// `open`, `settled`, or `expired`.
  public let state: String
  /// The signed settle: its `outcome` is `applied`, `denied`, or `ended`.
  public let receipt: CredentialReceipt?
  public let answer_key: String?
  /// The card came through the own queue of a Mac, not through the team of its vault. Nil from an
  /// older core.
  public let own_queue: Bool?
  /// The team of the card when it is the own queue of a Mac.
  public var queueTeam: String? { own_queue == true ? card.team_id : nil }
  public var id: String {
    "\(vault_id):\(card.vault_id):\(card.asker.device):\(card.request_id):\(card.qid):\(digest)"
  }
  public init(
    vault_id: String, card: RelayDeclarationCard, digest: String, effects: [DeclarationEffect],
    state: String, receipt: CredentialReceipt?, answer_key: String?, own_queue: Bool? = nil
  ) {
    self.vault_id = vault_id
    self.card = card
    self.digest = digest
    self.effects = effects
    self.state = state
    self.receipt = receipt
    self.answer_key = answer_key
    self.own_queue = own_queue
  }
}

public struct DeclarationRequestsSnapshot: Decodable, Sendable {
  public let protocolName: String
  public let version: Int
  public let requests: [RelayDeclarationRequest]
  enum CodingKeys: String, CodingKey {
    case protocolName = "protocol"
    case version, requests
  }
  public init(protocolName: String, version: Int, requests: [RelayDeclarationRequest]) {
    self.protocolName = protocolName
    self.version = version
    self.requests = requests
  }
  /// What a service without declaration requests returns.
  public static let empty = DeclarationRequestsSnapshot(
    protocolName: "apassy-declaration-request", version: 1, requests: [])
}

/// The prepared answer: the exact bytes that the answer key signs for an approval.
public struct DeclarationPrepared: Decodable, Sendable {
  public let bytes: String
  public let time: UInt64
  public let digest: String
  public let needs_face_id: Bool
  public let retry_before: UInt64
  public init(
    bytes: String, time: UInt64, digest: String, needs_face_id: Bool, retry_before: UInt64
  ) {
    self.bytes = bytes
    self.time = time
    self.digest = digest
    self.needs_face_id = needs_face_id
    self.retry_before = retry_before
  }
}
