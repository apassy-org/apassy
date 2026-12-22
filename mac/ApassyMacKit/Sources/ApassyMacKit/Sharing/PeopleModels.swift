import Foundation

/// The people with synced access to the open vault. Apassy Connect shares whole vaults with people.
/// A link is something else: a copy of one item or folder from the time it was made.
public struct VaultPeople: Codable, Equatable, Sendable {
    public enum Scope: String, Codable, Sendable {
        /// The vault does not sync with the Connect account of this Mac.
        case none
        /// This account shares the vault.
        case own
        /// Another account shares the vault with this one.
        case joined
    }

    public let account: LinkAccount
    public let scope: Scope
    /// When this Mac last read the lists of the people. Nil: only what the account file holds.
    public let checkedAt: UInt64?
    public let refreshing: Bool
    /// Why the last read failed. The people are then those of the read before it.
    public let error: String?
    public let people: [VaultPerson]
    /// The people of the family or team without access. Nil until the first read.
    public let invite: [VaultInvitee]?
    public let offers: [VaultOffer]
    public let step: PeopleStep?

    public var others: [VaultPerson] { people.filter { !$0.you } }

    enum CodingKeys: String, CodingKey {
        case account, scope, refreshing, error, people, invite, offers, step
        case checkedAt = "checked_at"
    }
}

public struct VaultPerson: Codable, Equatable, Identifiable, Sendable {
    public enum Role: String, Codable, Sendable { case owner, member }

    public enum State: String, Codable, Sendable {
        case joined
        case notJoined = "not_joined"
        case notAccepted = "not_accepted"
        /// The person made the account again: both must compare new words.
        case reset
        case unknown

        public init(from decoder: any Decoder) throws {
            self = Self(rawValue: try decoder.singleValueContainer().decode(String.self)) ?? .unknown
        }
    }

    public let accountID: String
    /// The name that the person's signed device list gives. Empty before this Mac verified it.
    public let name: String
    /// The name at Connect. Connect does not prove it.
    public let hint: String
    public let you: Bool
    public let role: Role
    public let state: State
    public let canStop: Bool

    public var id: String { accountID }

    public var displayName: String {
        if !hint.isEmpty { return hint }
        if !name.isEmpty { return name }
        return you ? "You" : "A person of your family or team"
    }

    /// What the state adds to the source of the access. Nil when there is nothing to do.
    public var stateNote: String? {
        switch state {
        case .joined, .unknown: nil
        case .notJoined: "Has not joined yet"
        case .notAccepted: "Has not confirmed the words yet"
        case .reset: "Must compare words again"
        }
    }

    enum CodingKeys: String, CodingKey {
        case name, hint, you, role, state
        case accountID = "account_id"
        case canStop = "can_stop"
    }
}

public struct VaultInvitee: Codable, Equatable, Identifiable, Sendable {
    public let accountID: String
    public let name: String
    /// Both compared the words before, so an invitation needs no code.
    public let known: Bool

    public var id: String { accountID }

    enum CodingKeys: String, CodingKey {
        case name, known
        case accountID = "account_id"
    }
}

public struct VaultOffer: Codable, Equatable, Identifiable, Sendable {
    public let teamID: String
    public let owner: String
    public let ownerName: String
    public let vaultName: String?

    public var id: String { teamID }

    enum CodingKeys: String, CodingKey {
        case owner
        case teamID = "team_id"
        case ownerName = "owner_name"
        case vaultName = "vault_name"
    }
}

/// One invitation, end of access, or answer to a code. The core keeps the code itself.
public struct PeopleStep: Codable, Equatable, Sendable {
    public enum Action: String, Codable, Sendable { case share, stop, accept, join }
    public enum State: String, Codable, Sendable { case working, code, words, checking, sending, done, failed }

    public let attempt: UInt64
    public let action: Action
    public let person: String
    public let state: State
    public let expiresAt: UInt64?
    public let words: [String]?
    public let device: String?
    public let code: String?
    public let message: String?

    public var runs: Bool { state != .done && state != .failed }

    enum CodingKeys: String, CodingKey {
        case attempt, action, person, state, words, device, code, message
        case expiresAt = "expires_at"
    }
}
