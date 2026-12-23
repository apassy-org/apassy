import Foundation

/// One credential of one vault. An item number can repeat in another vault, so a view, a drag, or a
/// route that can cover more than one vault must use this ID and never the number alone.
public struct VaultItemID: Hashable, Codable, Sendable {
    /// The ID in the vault list. A rename does not change it.
    public let vault: String
    public let item: Int64

    public init(vault: String, item: Int64) {
        self.vault = vault
        self.item = item
    }
}

/// One folder of one vault. A restored copy of a vault has the same folder UUIDs.
public struct VaultFolderID: Hashable, Codable, Sendable {
    public let vault: String
    public let uuid: String

    public init(vault: String, uuid: String) {
        self.vault = vault
        self.uuid = uuid
    }
}

/// The identity of a row in a list with items and folders.
public enum VaultRecordID: Hashable, Sendable {
    case item(VaultItemID)
    case folder(VaultFolderID)

    public var vault: String {
        switch self {
        case .item(let id): id.vault
        case .folder(let id): id.vault
        }
    }
}

/// A vault of the vault list and its lock state.
public struct VaultStatus: Decodable, Equatable, Identifiable, Sendable {
    public let id: String
    public let name: String
    public let path: String
    /// Agents, owner checks, sync, and every action that changes or reveals a credential use the
    /// active vault only.
    public let isActive: Bool
    /// Names one unlock of this vault. Nil while it is locked.
    public let unlockID: String?

    public var isUnlocked: Bool { unlockID != nil }

    enum CodingKeys: String, CodingKey {
        case id, name, path
        case isActive = "active"
        case unlockID = "unlock_id"
    }

    var locked: Self { Self(id: id, name: name, path: path, isActive: isActive, unlockID: nil) }
}

public struct MultiVaultItem: Decodable, Equatable, Identifiable, Sendable {
    public let id: VaultItemID
    public let summary: ItemSummary
    /// The folders that hold the item itself. The first one is its oldest folder. Empty: the top level.
    public let folders: [VaultFolderID]

    private enum CodingKeys: String, CodingKey {
        case vault, folders
    }

    init(vault: String, summary: ItemSummary, folders: [String] = []) {
        id = VaultItemID(vault: vault, item: summary.id)
        self.summary = summary
        self.folders = folders.map { VaultFolderID(vault: vault, uuid: $0) }
    }

    public init(from decoder: any Decoder) throws {
        let fields = try decoder.container(keyedBy: CodingKeys.self)
        try self.init(
            vault: fields.decode(String.self, forKey: .vault),
            summary: ItemSummary(from: decoder),
            folders: fields.decode([String].self, forKey: .folders)
        )
    }
}

public struct MultiVaultFolder: Decodable, Equatable, Identifiable, Sendable {
    public let id: VaultFolderID
    public let parent: VaultFolderID?
    public let name: String
    public let position: Int
    /// The names from the top level to this folder.
    public let path: [String]
    /// The credentials here and in the subfolders. It does not depend on the search.
    public let count: Int

    private enum CodingKeys: String, CodingKey {
        case vault, uuid, parent, name, position, path, count
    }

    public init(from decoder: any Decoder) throws {
        let fields = try decoder.container(keyedBy: CodingKeys.self)
        let vault = try fields.decode(String.self, forKey: .vault)
        id = VaultFolderID(vault: vault, uuid: try fields.decode(String.self, forKey: .uuid))
        parent = try fields.decodeIfPresent(String.self, forKey: .parent)
            .map { VaultFolderID(vault: vault, uuid: $0) }
        name = try fields.decode(String.self, forKey: .name)
        position = try fields.decode(Int.self, forKey: .position)
        path = try fields.decode([String].self, forKey: .path)
        count = try fields.decode(Int.self, forKey: .count)
    }
}

/// An unlocked vault that the core could not read. Its credentials are missing from the list.
public struct MultiVaultFailure: Decodable, Equatable, Identifiable, Sendable {
    public let vault: String
    public let message: String

    public var id: String { vault }
}

struct MultiVaultStatus: Decodable, Sendable {
    let vaults: [VaultStatus]
}

struct MultiVaultSnapshot: Decodable, Sendable {
    let vaults: [VaultStatus]
    let items: [MultiVaultItem]
    let folders: [MultiVaultFolder]
    let failures: [MultiVaultFailure]
}

/// The details of a credential in an additional vault. They have no secret value, and no action of
/// the active vault can use them.
public struct MultiVaultItemDetails: Decodable, Equatable, Identifiable, Sendable {
    public let id: VaultItemID
    public let unlockID: String
    public let item: ItemDetails

    private enum CodingKeys: String, CodingKey {
        case vault
        case unlockID = "unlock_id"
    }

    public init(from decoder: any Decoder) throws {
        let fields = try decoder.container(keyedBy: CodingKeys.self)
        item = try ItemDetails(from: decoder)
        id = VaultItemID(vault: try fields.decode(String.self, forKey: .vault), item: item.id)
        unlockID = try fields.decode(String.self, forKey: .unlockID)
    }
}

/// What the combined list shows. A filter changes only the visible rows: it locks no vault.
public struct MultiVaultFilter: Equatable, Sendable {
    public var query = ""
    public var kind: CredentialKind?
    /// One vault. Nil: every unlocked vault. A change of the vault leaves the folder.
    public var vault: String? {
        didSet {
            if let folder, folder.vault != vault { self.folder = nil }
        }
    }
    /// One folder with its subfolders. It also selects the vault of the folder.
    public var folder: VaultFolderID? {
        didSet {
            if let folder, folder.vault != vault { vault = folder.vault }
        }
    }

    public init() {}
}
