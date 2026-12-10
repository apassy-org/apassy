public struct SyncOptions: Codable, Equatable, Sendable {
    public let places: [SyncPlace]
    public let current: String?
    public let canChange: Bool
    public let shared: Bool

    enum CodingKeys: String, CodingKey {
        case places
        case current
        case canChange = "can_change"
        case shared
    }
}

public struct SyncPlace: Codable, Equatable, Sendable, Identifiable {
    public let id: String
    public let kind: String
    public let name: String
    public let available: Bool
    public let reason: String?
}

public struct SyncFlow: Codable, Equatable, Sendable {
    public let attempt: UInt64
    public let vault: String
    public let kind: String
    public let step: String
    public let text: String?
    public let error: AccountSyncError?
    public let lastDevice: Bool?
    public let waitingChange: Bool?
    public let canDelete: Bool?

    enum CodingKeys: String, CodingKey {
        case attempt
        case vault
        case kind
        case step
        case text
        case error
        case lastDevice = "last_device"
        case waitingChange = "waiting_change"
        case canDelete = "can_delete"
    }
}

public struct SyncChoice: Codable, Equatable, Sendable {
    public let kind: String
    public let device: String?
    public let at: UInt64?
    public let token: String
    public let options: [String]
}

public struct SyncConflicts: Codable, Equatable, Sendable {
    public let copies: [SyncConflict]
}

public struct SyncConflict: Codable, Equatable, Sendable, Identifiable {
    public let id: UInt64
    public let name: String
    public let original: SyncConflictOriginal?
}

public struct SyncConflictOriginal: Codable, Equatable, Sendable, Identifiable {
    public let id: UInt64
    public let name: String
}

public struct OpenVaultStatus: Codable, Equatable, Sendable {
    public let attempt: UInt64
    public let step: String
    public let places: [OpenVaultPlace]
    public let account: String
    public let text: String?
    public let error: AccountSyncError?
}

public struct OpenVaultPlace: Codable, Equatable, Sendable, Identifiable {
    public let id: String
    public let name: String
    public let place: String
    public let at: UInt64?
    public let state: String
}
