public enum RemoteDomain {
    public static let readOperations: Set<String> = ["remote", "remote_visibility"]
    public static let startForInstalledApp = true
}

public struct RemoteSnapshot: Codable, Equatable, Sendable {
    public let available: Bool
    public let unlocked: Bool
    public let routeOn: Bool
    public let starting: Bool
    public let running: Bool
    public let loaded: Bool
    public let address: String?
    public let problem: Problem?
    public let agents: [Agent]
    public var identityPin: String? = nil
    public var identityMigrated: Bool? = nil

    public struct Agent: Codable, Equatable, Identifiable, Sendable {
        public let id: UInt64
        public let name: String
        public var lastUsedAt: UInt64? = nil

        enum CodingKeys: String, CodingKey {
            case id, name
            case lastUsedAt = "last_used_at"
        }
    }

    public struct Problem: Codable, Equatable, Sendable {
        public let kind: Kind
        public var message: String? = nil
        public var link: String? = nil
        public var port: UInt16? = nil
        public var alternative: UInt16? = nil

        public enum Kind: String, Codable, Sendable {
            case notInstalled = "not_installed"
            case notConnected = "not_connected"
            case policy
            case portTaken = "port_taken"
            case httpsPublic = "https_public"
            case failed
        }

        public var preventsEnable: Bool {
            kind == .notInstalled || kind == .notConnected || kind == .policy || kind == .portTaken
        }
    }

    enum CodingKeys: String, CodingKey {
        case available, unlocked, starting, running, loaded, address, problem, agents
        case routeOn = "route_on"
        case identityPin = "identity_pin"
        case identityMigrated = "identity_migrated"
    }
}

struct RemoteRequest: Codable, Sendable {
    let op: String
    var id: UInt64? = nil
    var port: UInt16? = nil
    var visible: Bool? = nil
    var pin: String? = nil
}

struct RemoteMutation: Decodable, Sendable {
    let restart: Bool?
    let identityPin: String?

    enum CodingKeys: String, CodingKey {
        case restart
        case identityPin = "identity_pin"
    }
}
