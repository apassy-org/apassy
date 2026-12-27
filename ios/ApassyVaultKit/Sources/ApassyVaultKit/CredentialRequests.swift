import Foundation

/// The answer of the owner to a credential request of an agent (ADR 0049).
public enum CredentialChoice: String, Codable, Sendable { case save, dismiss }

/// One field to fill, as the card of the asking Mac names it. No value.
public struct CredentialField: Codable, Equatable, Hashable, Sendable {
  public let name: String
  public let env_name: String?
  public let secret: Bool
  /// `text`, `secret`, `url`, or `username`.
  public let kind: String
  public init(name: String, env_name: String?, secret: Bool, kind: String) {
    self.name = name
    self.env_name = env_name
    self.secret = secret
    self.kind = kind
  }
}

/// The verified card of a credential request (contract relay-credential-request-v1).
public struct RelayCredentialCard: Codable, Equatable, Sendable {
  public struct Asker: Codable, Equatable, Sendable {
    public let device: String
    public let relay_device_id: UInt64
    public let name: String
    public init(device: String, relay_device_id: UInt64, name: String) {
      self.device = device
      self.relay_device_id = relay_device_id
      self.name = name
    }
  }
  public struct Agent: Codable, Equatable, Sendable {
    public let id: String
    public let name: String
    public init(id: String, name: String) {
      self.id = id
      self.name = name
    }
  }
  public let vault_id: String
  public let team_id: String
  public let qid: String
  public let key_id: String
  public let to: String
  public let request_id: String
  public let asker: Asker
  public let vault_name: String
  public let agent: Agent
  /// The name of the credential, and of the item that a save makes.
  public let name: String
  public let purpose: String
  /// Plain text of the agent: never a link.
  public let where_to_get: String
  public let where_domain: String?
  /// The project label; empty when the request has none.
  public let project: String
  public let fields: [CredentialField]
  public let created_at: UInt64
  public let expires_at: UInt64
  public init(
    vault_id: String, team_id: String, qid: String, key_id: String, to: String,
    request_id: String, asker: Asker, vault_name: String, agent: Agent, name: String,
    purpose: String, where_to_get: String, where_domain: String?, project: String,
    fields: [CredentialField], created_at: UInt64, expires_at: UInt64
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
    self.name = name
    self.purpose = purpose
    self.where_to_get = where_to_get
    self.where_domain = where_domain
    self.project = project
    self.fields = fields
    self.created_at = created_at
    self.expires_at = expires_at
  }
}

/// The signed settle of the asking Mac: how the request ended, and on which device.
public struct CredentialReceipt: Codable, Equatable, Sendable {
  public let vault_id: String
  public let team_id: String
  public let qid: String
  public let request_id: String
  public let asker: String
  public let digest: String
  /// `saved` or `dismissed`.
  public let outcome: String
  public let answered_by: String
  public let device_name: String
  /// `mac` or `iphone`.
  public let device_kind: String
  public let at: UInt64
  public let expires_at: UInt64
  public init(
    vault_id: String, team_id: String, qid: String, request_id: String, asker: String,
    digest: String, outcome: String, answered_by: String, device_name: String,
    device_kind: String, at: UInt64, expires_at: UInt64
  ) {
    self.vault_id = vault_id
    self.team_id = team_id
    self.qid = qid
    self.request_id = request_id
    self.asker = asker
    self.digest = digest
    self.outcome = outcome
    self.answered_by = answered_by
    self.device_name = device_name
    self.device_kind = device_kind
    self.at = at
    self.expires_at = expires_at
  }
}

/// ApassyCore verifies the Mac signature and trust before it returns this projection.
public struct RelayCredentialRequest: Codable, Equatable, Identifiable, Sendable {
  public let vault_id: String
  public let card: RelayCredentialCard
  public let digest: String
  /// `open`, `settled`, or `expired`.
  public let state: String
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
    vault_id: String, card: RelayCredentialCard, digest: String, state: String,
    receipt: CredentialReceipt?, answer_key: String?, own_queue: Bool? = nil
  ) {
    self.vault_id = vault_id
    self.card = card
    self.digest = digest
    self.state = state
    self.receipt = receipt
    self.answer_key = answer_key
    self.own_queue = own_queue
  }
}

public struct CredentialRequestsSnapshot: Decodable, Sendable {
  public let protocolName: String
  public let version: Int
  public let requests: [RelayCredentialRequest]
  enum CodingKeys: String, CodingKey {
    case protocolName = "protocol"
    case version, requests
  }
  public init(protocolName: String, version: Int, requests: [RelayCredentialRequest]) {
    self.protocolName = protocolName
    self.version = version
    self.requests = requests
  }
  /// What a service without credential requests returns.
  public static let empty = CredentialRequestsSnapshot(
    protocolName: "apassy-credential-request", version: 1, requests: [])
}

/// The value of one field, in the order of the card. Swift strings cannot be wiped: the caller
/// drops them right after the call.
public struct CredentialValue: Sendable {
  public let name: String
  public let value: String
  public init(name: String, value: String) {
    self.name = name
    self.value = value
  }
}

/// The prepared answer: the exact bytes that the answer key signs for a save. No value.
public struct CredentialPrepared: Decodable, Sendable {
  public let bytes: String
  public let time: UInt64
  public let digest: String
  public let values_digest: String
  public let needs_face_id: Bool
  public let retry_before: UInt64
  public init(
    bytes: String, time: UInt64, digest: String, values_digest: String, needs_face_id: Bool,
    retry_before: UInt64
  ) {
    self.bytes = bytes
    self.time = time
    self.digest = digest
    self.values_digest = values_digest
    self.needs_face_id = needs_face_id
    self.retry_before = retry_before
  }
}

public struct SentCredentialAnswer: Decodable, Sendable { public let sent: Bool }
