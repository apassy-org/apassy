import Foundation

private struct MoveDestinationRequest: Encodable, Sendable {
    let op = "multi_vault_items"
    let vault: String
    let query = ""
}

extension MacCore {
    /// The folders of one unlocked vault, with the state of every vault. The list on the screen can have
    /// a filter, so it does not always know them. The request has no search generation: it must not end
    /// a search of that list.
    func moveDestination(_ vault: String) async throws -> MultiVaultSnapshot {
        try await send(MoveDestinationRequest(vault: vault))
    }
}

extension FolderTree {
    /// The folders of an additional vault, only to choose one of them.
    init(destination folders: [MultiVaultFolder]) {
        self.init(
            folders: folders.map {
                FolderRow(
                    uuid: $0.id.uuid, parent: $0.parent?.uuid, name: $0.name, position: $0.position,
                    count: $0.count, link: false
                )
            },
            maxDepth: .max, maxNameBytes: .max
        )
    }
}
