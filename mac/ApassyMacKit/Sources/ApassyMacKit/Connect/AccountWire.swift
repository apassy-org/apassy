public struct AccountSnapshot: Codable, Equatable, Sendable {
    public let state: String
    public let text: String?
    public let name: String?
    public let accountId: String?
    public let checkedAt: UInt64?
    public let plan: AccountPlan?
    public let devices: [AccountDevice]
    public let recovery: String
    public let group: String?
    public let sharedVaults: UInt64
    public let syncedVaults: UInt64
    public let onlyDevice: Bool
    public let canRecover: Bool
    public let flow: AccountFlow?

    enum CodingKeys: String, CodingKey {
        case state
        case text
        case name
        case accountId = "account_id"
        case checkedAt = "checked_at"
        case plan
        case devices
        case recovery
        case group
        case sharedVaults = "shared_vaults"
        case syncedVaults = "synced_vaults"
        case onlyDevice = "only_device"
        case canRecover = "can_recover"
        case flow
    }
}

public struct AccountPlan: Codable, Equatable, Sendable, Identifiable {
    public let id: String
    public let name: String
    public let status: String
    public let until: UInt64?
    public let text: String?
    public let canBuy: Bool
    public let canManage: Bool

    enum CodingKeys: String, CodingKey {
        case id
        case name
        case status
        case until
        case text
        case canBuy = "can_buy"
        case canManage = "can_manage"
    }
}

public struct AccountDevice: Codable, Equatable, Sendable, Identifiable {
    public let id: String
    public let name: String
    public let this: Bool
    public let addedAt: UInt64?
    public let seenAt: UInt64?
    public let removable: Bool

    enum CodingKeys: String, CodingKey {
        case id
        case name
        case this
        case addedAt = "added_at"
        case seenAt = "seen_at"
        case removable
    }
}

public struct AccountFlow: Codable, Equatable, Sendable {
    public let attempt: UInt64
    public let kind: String
    public let step: String
    public let words: [String]?
    public let join: AccountJoin?
    public let url: String?
    public let expiresAt: UInt64?
    public let plans: [AccountPlanOffer]?
    public let deletedCopies: UInt64?
    public let hasRemoteVaults: Bool?
    public let waitingChangeVault: String?
    public let waitingChangeCount: UInt64?
    public let error: AccountSyncError?

    enum CodingKeys: String, CodingKey {
        case attempt
        case kind
        case step
        case words
        case join
        case url
        case expiresAt = "expires_at"
        case plans
        case deletedCopies = "deleted_copies"
        case hasRemoteVaults = "has_remote_vaults"
        case waitingChangeVault = "waiting_change_vault"
        case waitingChangeCount = "waiting_change_count"
        case error
    }
}

public struct AccountJoin: Codable, Equatable, Sendable, Identifiable {
    public let id: String
    public let device: String
}

public struct AccountPlanOffer: Codable, Equatable, Sendable, Identifiable {
    public let id: String
    public let name: String
    public let interval: String
    public let price: String
}

public struct AccountSyncError: Codable, Equatable, Sendable {
    public let code: String
    public let text: String
}

public struct AccountSyncAttempt: Codable, Equatable, Sendable {
    public let attempt: UInt64
}
