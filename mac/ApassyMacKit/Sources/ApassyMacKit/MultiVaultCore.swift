import Foundation

public enum MultiVaultDomain {
    /// Short operations for the interactive queue of the transport. `multi_vault_unlock` derives a
    /// key and `multi_vault_activate` can send sync changes, so they stay on the work queue.
    public static let readOperations: Set<String> = [
        "multi_vault_status", "multi_vault_items", "multi_vault_item", "multi_vault_lock",
    ]
}

private struct MultiVaultRequest: Encodable, Sendable {
    let op: String
    var vault: String?
    var id: Int64?
    var unlockID: String?
    var query: String?
    var kind: CredentialKind?
    var folder: String?
    var searchGeneration: UInt64?

    enum CodingKeys: String, CodingKey {
        case op, vault, id, query, kind, folder
        case unlockID = "unlock_id"
        case searchGeneration = "search_generation"
    }
}

extension MacCore {
    func multiVaultStatus() async throws -> MultiVaultStatus {
        try await send(MultiVaultRequest(op: "multi_vault_status"))
    }

    func multiVaultItems(_ filter: MultiVaultFilter, generation: UInt64) async throws -> MultiVaultSnapshot {
        try await CoreRequestBytes.$discardQueuedOnCancellation.withValue(true) {
            try await send(MultiVaultRequest(
                op: "multi_vault_items", vault: filter.vault, query: filter.query, kind: filter.kind,
                folder: filter.folder?.uuid, searchGeneration: generation
            ))
        }
    }

    /// `unlockID` comes from the list that has the item. The core refuses it after that vault locks.
    func multiVaultItem(_ id: VaultItemID, unlockID: String) async throws -> MultiVaultItemDetails {
        let details: MultiVaultItemDetails = try await send(MultiVaultRequest(
            op: "multi_vault_item", vault: id.vault, id: id.item, unlockID: unlockID
        ))
        guard details.id == id, details.unlockID == unlockID else {
            throw CoreError.internal("The core returned another credential.")
        }
        return details
    }

    func multiVaultUnlock(_ vault: String, passphrase: VaultPassphrase) async throws -> MultiVaultStatus {
        try await send(
            MultiVaultRequest(op: "multi_vault_unlock", vault: vault),
            passphrase: passphrase, changesSession: true, ownerCheck: false
        )
    }

    /// Make an additional vault the active one. `unlockID` comes from the list that the owner saw: the
    /// core refuses it after that vault locks. Returns the session of the new active vault.
    func multiVaultActivate(_ vault: String, unlockID: String) async throws -> Session {
        let _: MultiVaultStatus = try await send(
            MultiVaultRequest(op: "multi_vault_activate", vault: vault, unlockID: unlockID),
            passphrase: nil, changesSession: true, ownerCheck: false
        )
        // The change is done. Read its session also when the caller was cancelled.
        return try await Task { try await session() }.value
    }

    func multiVaultLock(_ vault: String) async throws -> MultiVaultStatus {
        try await send(
            MultiVaultRequest(op: "multi_vault_lock", vault: vault),
            passphrase: nil, changesSession: true, ownerCheck: false
        )
    }
}
