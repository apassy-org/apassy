import Foundation

public struct CoreInfo: Codable, Equatable, Sendable {
    public let version: String
    public let commit: String
}

public struct VaultList: Codable, Equatable, Sendable {
    public let vaults: [VaultRef]
    public let touchID: Bool

    enum CodingKeys: String, CodingKey {
        case vaults
        case touchID = "touch_id"
    }
}

public struct VaultRef: Codable, Equatable, Identifiable, Sendable {
    public let name: String
    public let path: String
    public let current: Bool

    public var id: String { path }
}

public struct Session: Codable, Equatable, Sendable {
    public enum State: String, Codable, Sendable {
        case noVault = "no_vault"
        case locked
        case unlocked
        case unknown

        public init(from decoder: any Decoder) throws {
            let value = try decoder.singleValueContainer().decode(String.self)
            self = Self(rawValue: value) ?? .unknown
        }
    }

    public struct Vault: Codable, Equatable, Sendable {
        public let name: String
        public let path: String
    }

    public let state: State
    public let vault: Vault?
    public let touchIDUnlock: Bool

    enum CodingKeys: String, CodingKey {
        case state, vault
        case touchIDUnlock = "touch_id_unlock"
    }
}

public enum CredentialKind: String, Codable, CaseIterable, Sendable {
    case apiKey = "api_key"
    case login
    case sshKey = "ssh_key"
    case database
    case custom

    public init(from decoder: any Decoder) throws {
        let value = try decoder.singleValueContainer().decode(String.self)
        self = Self(rawValue: value) ?? .custom
    }

    public var title: String {
        switch self {
        case .apiKey: "API key"
        case .login: "Login"
        case .sshKey: "SSH key"
        case .database: "Database"
        case .custom: "Other"
        }
    }

    public var icon: String {
        switch self {
        case .apiKey: "key-round"
        case .login: "user-round"
        case .sshKey: "terminal"
        case .database: "database"
        case .custom: "sticky-note"
        }
    }
}

public struct ItemSummary: Codable, Equatable, Identifiable, Sendable {
    public let id: Int64
    public let name: String
    public let kind: CredentialKind
    public let service: String
    public let project: String
    public let revision: UInt64
}

public struct ItemDetails: Codable, Equatable, Identifiable, Sendable {
    public let id: Int64
    public let name: String
    public let kind: CredentialKind
    public let service: String
    public let project: String
    public let notes: String
    public let username: String
    public let website: String
    public let host: String
    public let revision: UInt64
    public let archived: Bool
    public let secretFields: [SecretField]
    public let details: [Detail]

    enum CodingKeys: String, CodingKey {
        case id, name, kind, service, project, notes, username, website, host, revision, archived, details
        case secretFields = "secret_fields"
    }

    var summary: ItemSummary {
        ItemSummary(id: id, name: name, kind: kind, service: service, project: project, revision: revision)
    }
}

public struct SecretField: Codable, Equatable, Identifiable, Sendable {
    public let name: String
    public let label: String

    public var id: String { name }
}

public struct Detail: Codable, Equatable, Identifiable, Sendable {
    public let name: String
    public let label: String
    public let value: String?
    public let hidden: Bool
    public let totp: Bool

    public var id: String { name }

    enum CodingKeys: String, CodingKey {
        case name, label, value, hidden, totp
    }

    init(name: String, label: String, value: String? = nil, hidden: Bool = false, totp: Bool = false) {
        self.name = name
        self.label = label
        self.value = hidden || totp ? nil : value
        self.hidden = hidden
        self.totp = totp
    }

    public init(from decoder: any Decoder) throws {
        let fields = try decoder.container(keyedBy: CodingKeys.self)
        name = try fields.decode(String.self, forKey: .name)
        label = try fields.decode(String.self, forKey: .label)
        hidden = try fields.decode(Bool.self, forKey: .hidden)
        totp = try fields.decode(Bool.self, forKey: .totp)
        value = hidden || totp ? nil : try fields.decodeIfPresent(String.self, forKey: .value)
    }
}
