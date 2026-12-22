import Foundation

/// The rows of the combined list. `R9LibraryID.vault` is the ID in the vault list.
extension R9LibraryID {
    public init(_ id: VaultItemID) {
        self.init(vault: id.vault, record: .item(id.item))
    }

    public init(_ id: VaultFolderID) {
        self.init(vault: id.vault, record: .folder(id.uuid))
    }

    public var vaultItem: VaultItemID? { item.map { VaultItemID(vault: vault, item: $0) } }
    public var vaultFolder: VaultFolderID? { folder.map { VaultFolderID(vault: vault, uuid: $0) } }
}

extension R9LibrarySource {
    /// One source for each unlocked vault. Links and conflicts are known only for the active vault, so
    /// `activeTree` and `conflicts` never apply to the records of another one.
    public static func all(
        vaults: [VaultStatus], items: [MultiVaultItem], folders: [MultiVaultFolder],
        activeTree: FolderTree?, conflicts: ConflictReview
    ) -> [R9LibrarySource] {
        let items = Dictionary(grouping: items, by: \.id.vault)
        let folders = Dictionary(grouping: folders, by: \.id.vault)
        return vaults.filter(\.isUnlocked).map { vault in
            let rows = folders[vault.id] ?? []
            let linked = vault.isActive
                ? Set((activeTree?.folders ?? []).filter(\.link).map(\.uuid)) : Set<String>()
            let paths = Dictionary(rows.map { ($0.id.uuid, $0.path) }, uniquingKeysWith: { first, _ in first })
            let found = items[vault.id] ?? []
            return R9LibrarySource(
                vault: vault.id, name: vault.name, items: found.map(\.summary),
                tree: FolderTree(
                    folders: rows.map {
                        FolderRow(
                            uuid: $0.id.uuid, parent: $0.parent?.uuid, name: $0.name, position: $0.position,
                            count: $0.count, link: linked.contains($0.id.uuid)
                        )
                    },
                    maxDepth: activeTree?.maxDepth ?? .max, maxNameBytes: activeTree?.maxNameBytes ?? .max
                ),
                // A folder without a path stays in the value: an empty value means "in no folder".
                memberships: Dictionary(
                    found.map { item in
                        (item.id.item, item.folders.map { ItemFolder(uuid: $0.uuid, path: paths[$0.uuid] ?? []) })
                    },
                    uniquingKeysWith: { first, _ in first }
                ),
                conflicts: vault.isActive ? conflicts : ConflictReview([])
            )
        }
    }
}

/// A dragged item. It names the vault and its unlock, so a drop after a lock or a switch does nothing.
public struct R9LibraryDrag: Hashable, Sendable {
    private static let prefix = "apassy-vault-item"

    public let id: VaultItemID
    public let unlockID: String

    /// Nil for an item that no folder action can use: one of an additional or a locked vault.
    public init?(item: Int64, in vault: VaultStatus) {
        guard vault.isActive, let unlockID = vault.unlockID else { return nil }
        id = VaultItemID(vault: vault.id, item: item)
        self.unlockID = unlockID
    }

    public init?(text: String) {
        let parts = text.split(separator: ":", maxSplits: 3, omittingEmptySubsequences: false)
        guard parts.count == 4, parts[0] == Self.prefix, let item = Int64(parts[1]),
              !parts[2].isEmpty, !parts[3].isEmpty else { return nil }
        id = VaultItemID(vault: String(parts[3]), item: item)
        unlockID = String(parts[2])
    }

    public var text: String { "\(Self.prefix):\(id.item):\(unlockID):\(id.vault)" }

    /// The items of a drop, each one time. Nil when one of them cannot go into a folder of `vault`.
    public static func items(_ texts: [String], for vault: VaultStatus) -> [Int64]? {
        guard vault.isActive, let unlockID = vault.unlockID, !texts.isEmpty else { return nil }
        var items = Set<Int64>()
        for text in texts {
            guard let drag = Self(text: text), drag.id.vault == vault.id, drag.unlockID == unlockID else {
                return nil
            }
            items.insert(drag.id.item)
        }
        return items.sorted()
    }
}

extension SessionModel {
    /// Whether the core still has `vault` as the active one, in the same unlock. A menu or a drop can
    /// be older than a switch, so ask before an action with an item number or a folder of its row.
    public func isCurrent(_ vault: VaultStatus) async -> Bool {
        guard vault.isActive, let unlockID = vault.unlockID, let path = vaultScope?.path,
              multiVault.activeVault?.id == vault.id else { return false }
        return await isCurrent(VaultScope(path: path, unlockID: unlockID))
    }
}
