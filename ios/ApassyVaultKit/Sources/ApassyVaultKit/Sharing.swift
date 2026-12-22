import Foundation

// Who can open a vault, a folder, or a credential, the end of a public link, and "Move" of one
// folder of a credential with a review (design R9, ADR 0047; core: `ios/ApassyCore/src/core/sharing.rs`).
//
// - People have whole vaults: another account syncs a vault with every folder and credential in it.
//   A share of one folder or credential with a person is not built, so no type here describes one.
// - A public link is a copy from the moment it was made. No later change and no move reaches it.
// - The iPhone makes neither: both need the owner check of a Mac. It lists them, and it ends a link.

/// What the owner looks at.
public enum SharingTarget: Hashable, Sendable {
    case vault
    /// A folder by its UUID, with its subfolders.
    case folder(String)
    case item(UInt64)
}

/// A folder with the names from the top level to it.
public struct SharingPlace: Codable, Sendable, Hashable, Identifiable {
    public var uuid: String
    public var path: [String]

    public var id: String { uuid }
    /// "Acme › Billing".
    public var label: String { path.joined(separator: " › ") }

    public init(uuid: String, path: [String]) {
        self.uuid = uuid
        self.path = path
    }
}

/// A public link of the vault. It has no key and no link text: they never leave the core.
public struct SharedLink: Codable, Sendable, Hashable, Identifiable {
    public enum Relation: String, Codable, Sendable {
        /// The link shows the target itself.
        case direct
        /// The link shows a folder that the target is in now. It holds the target only when the
        /// target was there when the link was made.
        case inherited
        /// The link shows something in the target.
        case inside
    }

    public enum State: String, Codable, Sendable {
        case live, expired
        /// A one-time link after its open.
        case opened
        /// Apassy Connect has it no more.
        case notListed = "not_listed"
    }

    public enum Root: String, Codable, Sendable { case item, folder }

    public var uuid: String
    public var root: Root
    /// The name when the link was made.
    public var name: String
    /// The folder of a folder link now; nil when it is gone, and for a credential.
    public var path: [String]?
    public var relation: Relation
    public var createdAt: Int64
    public var expiresAt: Int64
    public var oneTime: Bool
    /// The e-mail addresses that may open it; empty for "Anyone with the link".
    public var addresses: [String]
    /// The Connect account of this iPhone made it, so it can revoke it. nil: not known.
    public var mine: Bool?
    public var state: State
    /// How often it was opened; nil when Connect did not say.
    public var opens: Int?
    public var lastOpenedAt: Int64?

    public var id: String { uuid }

    /// The link can still show its copy to someone, as far as is known.
    public var isLive: Bool { state == .live }

    public init(
        uuid: String, root: Root, name: String, path: [String]? = nil, relation: Relation, createdAt: Int64,
        expiresAt: Int64, oneTime: Bool = false, addresses: [String] = [], mine: Bool? = nil, state: State = .live,
        opens: Int? = nil, lastOpenedAt: Int64? = nil
    ) {
        self.uuid = uuid
        self.root = root
        self.name = name
        self.path = path
        self.relation = relation
        self.createdAt = createdAt
        self.expiresAt = expiresAt
        self.oneTime = oneTime
        self.addresses = addresses
        self.mine = mine
        self.state = state
        self.opens = opens
        self.lastOpenedAt = lastOpenedAt
    }

    enum CodingKeys: String, CodingKey {
        case uuid, name, path, relation, addresses, mine, state, opens
        case root = "root_kind"
        case createdAt = "created_at"
        case expiresAt = "expires_at"
        case oneTime = "one_time"
        case lastOpenedAt = "last_opened_at"
    }
}

/// A person who has the vault through Apassy Connect.
public struct SharingPerson: Codable, Sendable, Hashable, Identifiable {
    public enum Role: String, Codable, Sendable { case owner, member }

    public var accountID: String
    /// What Apassy Connect calls the account: a hint, never an authority. Empty when not known.
    public var name: String
    /// Both roles read and change every credential of the vault.
    public var role: Role
    /// The account of this iPhone.
    public var isMe: Bool
    /// Connect counts the share as ended; a computer of the owner signs the end.
    public var ending: Bool
    /// The fingerprint of the account key that the signed list of this account pins.
    public var fingerprint: String?

    public var id: String { accountID }

    public init(
        accountID: String, name: String, role: Role, isMe: Bool = false, ending: Bool = false,
        fingerprint: String? = nil
    ) {
        self.accountID = accountID
        self.name = name
        self.role = role
        self.isMe = isMe
        self.ending = ending
        self.fingerprint = fingerprint
    }

    enum CodingKeys: String, CodingKey {
        case name, role, ending, fingerprint
        case accountID = "account_id"
        case isMe = "this"
    }
}

/// The people of the vault, as far as this iPhone can verify them.
public struct VaultShare: Codable, Sendable, Hashable {
    public enum State: String, Codable, Sendable {
        case notShared = "not_shared"
        /// The account of this iPhone shares the vault.
        case owner
        /// Another account shares it with the account of this iPhone.
        case member
        /// The signed list does not say who has it.
        case unverified

        /// A state of a newer core says nothing that this app knows.
        public init(from decoder: any Decoder) throws {
            self = State(rawValue: try decoder.singleValueContainer().decode(String.self)) ?? .unverified
        }
    }

    public var state: State
    public var people: [SharingPerson]
    /// False when there can be more people than `people`.
    public var complete: Bool

    public init(state: State, people: [SharingPerson] = [], complete: Bool = true) {
        self.state = state
        self.people = people
        self.complete = complete
    }
}

/// What Apassy Connect said about the people and the links.
public struct SharingConnect: Codable, Sendable, Hashable {
    public enum State: String, Codable, Sendable {
        case notAsked = "not_asked"
        /// This iPhone is on no account.
        case none
        case account
        case removed
        case joinAgain = "join_again"
        case offline
        case unavailable

        public init(from decoder: any Decoder) throws {
            self = State(rawValue: try decoder.singleValueContainer().decode(String.self)) ?? .unavailable
        }
    }

    public var state: State
    public var message: String?
    /// When Connect gave the state of the links of this account; nil when it did not.
    public var linksCheckedAt: Int64?
    /// Why there is no state of the links, although Connect answered.
    public var linksMessage: String?
    /// nil when Connect did not say.
    public var vault: VaultShare?

    public init(
        state: State, message: String? = nil, linksCheckedAt: Int64? = nil, linksMessage: String? = nil,
        vault: VaultShare? = nil
    ) {
        self.state = state
        self.message = message
        self.linksCheckedAt = linksCheckedAt
        self.linksMessage = linksMessage
        self.vault = vault
    }

    enum CodingKeys: String, CodingKey {
        case state, message, vault
        case linksCheckedAt = "links_checked_at"
        case linksMessage = "links_message"
    }
}

/// The access to a vault, a folder, or a credential.
public struct SharingInfo: Codable, Sendable, Hashable {
    public var vaultID: String
    public var vaultName: String
    /// The name of the target.
    public var name: String
    /// The credentials that are not archived: in the vault, or in the folder and below it.
    public var count: Int
    /// The folders of a credential; empty for another target, and at the top level.
    public var places: [SharingPlace]
    /// The links that reach the target, `direct` first.
    public var links: [SharedLink]
    public var connect: SharingConnect

    public init(
        vaultID: String, vaultName: String, name: String, count: Int, places: [SharingPlace] = [],
        links: [SharedLink] = [], connect: SharingConnect
    ) {
        self.vaultID = vaultID
        self.vaultName = vaultName
        self.name = name
        self.count = count
        self.places = places
        self.links = links
        self.connect = connect
    }

    enum CodingKeys: String, CodingKey {
        case name, count, places, links, connect
        case vaultID = "vault_id"
        case vaultName = "vault_name"
    }
}

/// A move of a credential inside its vault: `from` leaves, `to` takes its place, and the other
/// folders stay.
public struct ItemMove: Hashable, Sendable {
    public var vaultID: String
    public var itemID: UInt64
    /// The one folder that the credential leaves; nil only for a credential without a folder.
    public var from: String?
    /// nil: the credential only leaves `from`.
    public var to: String?

    public init(vaultID: String, itemID: UInt64, from: String?, to: String?) {
        self.vaultID = vaultID
        self.itemID = itemID
        self.from = from
        self.to = to
    }
}

/// A live link that shows the credential of a move, or a folder of the move. A link is a copy, so
/// the move changes none of them.
public struct MoveLink: Codable, Sendable, Hashable, Identifiable {
    public enum Relation: String, Codable, Sendable {
        /// The link shows the credential itself.
        case item
        /// The credential leaves the folder of the link.
        case leaves
        /// The credential comes into the folder of the link.
        case enters
        /// The credential is in the folder of the link before and after.
        case stays
    }

    public var uuid: String
    public var name: String
    public var relation: Relation
    public var createdAt: Int64
    public var expiresAt: Int64

    public var id: String { uuid }

    public init(uuid: String, name: String, relation: Relation, createdAt: Int64, expiresAt: Int64) {
        self.uuid = uuid
        self.name = name
        self.relation = relation
        self.createdAt = createdAt
        self.expiresAt = expiresAt
    }

    enum CodingKeys: String, CodingKey {
        case uuid, name, relation
        case createdAt = "created_at"
        case expiresAt = "expires_at"
    }
}

/// What a move does, before the owner confirms it.
public struct MoveReview: Codable, Sendable, Hashable {
    public var itemID: UInt64
    public var title: String
    public var vaultName: String
    public var from: SharingPlace?
    public var to: SharingPlace?
    /// The folders that the move does not touch.
    public var stays: [SharingPlace]
    /// The folders after the move; empty: no folder.
    public var after: [SharingPlace]
    /// The folders that the review saw. The move fails when they changed.
    public var expected: [String]
    public var links: [MoveLink]

    public init(
        itemID: UInt64, title: String, vaultName: String, from: SharingPlace?, to: SharingPlace?,
        stays: [SharingPlace], after: [SharingPlace], expected: [String], links: [MoveLink] = []
    ) {
        self.itemID = itemID
        self.title = title
        self.vaultName = vaultName
        self.from = from
        self.to = to
        self.stays = stays
        self.after = after
        self.expected = expected
        self.links = links
    }

    enum CodingKeys: String, CodingKey {
        case title, from, to, stays, after, expected, links
        case itemID = "id"
        case vaultName = "vault_name"
    }
}

/// The sharing calls of the core, beside `VaultService`: a service that does not have them (an
/// older one) is no `VaultSharingService`, and the screens say so. Every call names its vault, and
/// throws `wrongVault` when another one is open. The app only.
public protocol VaultSharingService: Sendable {
    /// With `connect` the core asks Apassy Connect for the people and the state of the links; a
    /// Connect that does not answer is a state of the answer, not an error.
    func sharing(vaultID: String, target: SharingTarget, connect: Bool) async throws -> SharingInfo
    /// End a public link at Connect, then in the vault. It needs no owner check: it takes access
    /// away. An error means that the link can still work.
    func revokeLink(vaultID: String, uuid: String) async throws
    /// What a move does. It changes nothing.
    func reviewMove(_ move: ItemMove) async throws -> MoveReview
    /// Do a reviewed move. `conflict` when the folders are not `expected` any more. The app syncs
    /// after it, as after `save`. Returns the folders of the credential.
    @discardableResult
    func applyMove(_ move: ItemMove, expected: [String]) async throws -> [String]
}
