import Foundation

public struct FolderFilter: Hashable, Sendable {
    public let uuid: String
    public let name: String

    public init(uuid: String, name: String) {
        self.uuid = uuid
        self.name = name
    }
}

public struct FolderRow: Codable, Equatable, Identifiable, Sendable {
    public let uuid: String
    public let parent: String?
    public let name: String
    public let position: Int
    public let count: Int
    public let link: Bool

    public var id: String { uuid }
    public var filter: FolderFilter { FolderFilter(uuid: uuid, name: name) }
}

public struct FolderTree: Codable, Equatable, Sendable {
    public let folders: [FolderRow]
    public let maxDepth: Int
    public let maxNameBytes: Int

    enum CodingKeys: String, CodingKey {
        case folders
        case maxDepth = "max_depth"
        case maxNameBytes = "max_name_bytes"
    }

    public func children(of parent: String?) -> [FolderRow] {
        folders.filter { $0.parent == parent }.sorted {
            if $0.position != $1.position { return $0.position < $1.position }
            return $0.uuid < $1.uuid
        }
    }

    public func path(to uuid: String) -> [FolderRow] {
        var path: [FolderRow] = []
        var seen = Set<String>()
        var current: String? = uuid
        while let id = current, seen.insert(id).inserted,
              let folder = folders.first(where: { $0.uuid == id }) {
            path.append(folder)
            current = folder.parent
        }
        return path.reversed()
    }

    public func depth(of uuid: String) -> Int { path(to: uuid).count }
}

struct FolderCreated: Codable, Sendable { let uuid: String }
struct FolderDeleted: Codable, Sendable { let moved: Int }

public struct ItemFolder: Codable, Equatable, Identifiable, Sendable {
    public let uuid: String
    public let path: [String]

    public var id: String { uuid }
}

struct ItemFolders: Codable, Sendable {
    let id: Int64
    let folders: [ItemFolder]
}

public enum FolderChange: Equatable, Sendable {
    case move(id: Int64, from: String?, to: String?)
    case add(id: Int64, to: String)
    case remove(id: Int64, from: String)
}

extension FolderChange: Encodable {
    private enum Keys: String, CodingKey { case id, move, add, remove, from, to }

    public func encode(to encoder: any Encoder) throws {
        var fields = encoder.container(keyedBy: Keys.self)
        switch self {
        case .move(let id, let from, let to):
            try fields.encode(id, forKey: .id)
            var movement = fields.nestedContainer(keyedBy: Keys.self, forKey: .move)
            try movement.encode(from, forKey: .from)
            try movement.encode(to, forKey: .to)
        case .add(let id, let to):
            try fields.encode(id, forKey: .id)
            try fields.encode(to, forKey: .add)
        case .remove(let id, let from):
            try fields.encode(id, forKey: .id)
            try fields.encode(from, forKey: .remove)
        }
    }
}

public struct FolderChanges: Codable, Sendable {
    public let changed: Int
    public let undo: UInt64?
}

public enum LinkTarget: Hashable, Sendable {
    case item(Int64)
    case folder(String)
}

extension LinkTarget: Codable {
    private enum Keys: String, CodingKey { case item, folder }

    public init(from decoder: any Decoder) throws {
        let fields = try decoder.container(keyedBy: Keys.self)
        if let item = try fields.decodeIfPresent(Int64.self, forKey: .item) {
            self = .item(item)
        } else {
            self = .folder(try fields.decode(String.self, forKey: .folder))
        }
    }

    public func encode(to encoder: any Encoder) throws {
        var fields = encoder.container(keyedBy: Keys.self)
        switch self {
        case .item(let id): try fields.encode(id, forKey: .item)
        case .folder(let uuid): try fields.encode(uuid, forKey: .folder)
        }
    }
}

public struct LinkOptions: Equatable, Sendable {
    public enum Expiry: Int, CaseIterable, Identifiable, Sendable {
        case tenMinutes = 600
        case hour = 3600
        case day = 86400
        case week = 604800
        case month = 2592000

        public var id: Self { self }

        public var label: String {
            switch self {
            case .tenMinutes: "10 minutes"
            case .hour: "1 hour"
            case .day: "1 day"
            case .week: "7 days"
            case .month: "30 days"
            }
        }
    }

    public var expiry: Expiry
    public var oneTime: Bool
    public var emails: [String]?

    public init(expiry: Expiry = .week, oneTime: Bool = false, emails: [String]? = nil) {
        self.expiry = expiry
        self.oneTime = oneTime
        self.emails = emails
    }
}

public enum LinkAccount: String, Codable, Sendable {
    case none, opening, signedOut = "signed_out", removed, open
}

public enum LinkState: String, Codable, Sendable {
    case live, opened, expired, notListed = "not_listed"
}

public enum LinkAccess: String, Codable, Sendable { case anyone, emails }

public struct LinkRow: Codable, Equatable, Identifiable, Sendable {
    public struct Root: Codable, Equatable, Sendable {
        public enum Kind: String, Codable, Sendable { case item, folder }

        public let kind: Kind
        public let uuid: String
    }

    public let uuid: String
    public let root: Root
    public let name: String
    public let createdAt: UInt64
    public let expiresAt: UInt64
    public let oneTime: Bool
    public let access: LinkAccess
    public let addresses: [String]
    public let mine: Bool
    public let state: LinkState
    public let opens: UInt64
    public let lastOpenedAt: UInt64?

    public var id: String { uuid }

    enum CodingKeys: String, CodingKey {
        case uuid, root, name, access, addresses, mine, state, opens
        case createdAt = "created_at"
        case expiresAt = "expires_at"
        case oneTime = "one_time"
        case lastOpenedAt = "last_opened_at"
    }
}

public struct UnknownLink: Codable, Identifiable, Sendable {
    public let linkID: String
    public let createdAt: UInt64
    public let expiresAt: UInt64
    public let oneTime: Bool
    public let access: LinkAccess
    public let addresses: UInt64
    public let state: LinkState
    public let opens: UInt64
    public let lastOpenedAt: UInt64?

    public var id: String { linkID }

    enum CodingKeys: String, CodingKey {
        case linkID = "link_id"
        case createdAt = "created_at"
        case expiresAt = "expires_at"
        case oneTime = "one_time"
        case access, addresses, state, opens
        case lastOpenedAt = "last_opened_at"
    }
}

public struct ConnectLinks: Codable, Sendable {
    public let live: UInt64
    public let limit: UInt64?
    public let mail: Bool
    public let noLinks: Bool
    public let askedAt: UInt64

    public var atLimit: Bool { limit.map { live >= $0 } ?? false }

    enum CodingKeys: String, CodingKey {
        case live, limit, mail
        case noLinks = "no_links"
        case askedAt = "asked_at"
    }
}

public struct LinksSnapshot: Codable, Sendable {
    public let account: LinkAccount
    public let connect: ConnectLinks?
    public let links: [LinkRow]
    public let unknown: [UnknownLink]
}

public struct LinkAttempt: Codable, Equatable, Sendable {
    public enum Action: String, Codable, Sendable { case create, revoke }
    public enum State: String, Codable, Sendable { case checking, sending, done, failed }
    public enum Outcome: String, Codable, Sendable { case created, revoked }

    public let attempt: UInt64
    public let action: Action
    public let state: State
    public let outcome: Outcome?
    public let link: String?
    public let retry: Bool
    public let code: String?
    public let message: String?

    public var runs: Bool { state == .checking || state == .sending }
}

struct LinksRefresh: Codable, Sendable { let state: LinkAttempt.State }

public struct LinkCopied: Codable, Sendable {
    public let clearIn: UInt64

    enum CodingKeys: String, CodingKey { case clearIn = "clear_in" }
}

public struct SharingFailure: LocalizedError, Equatable, Sendable {
    public let code: String
    public let message: String

    public var errorDescription: String? { message }
}
