// Not built for watchOS: the Apple Watch uses WatchCoreService (ADR 0039).
#if !os(watchOS)
import ApassyVaultKit
import Foundation

/// Moving one item to another open vault, over the core (`vault_transfer_preview`,
/// `vault_transfer_commit`, `vault_transfer_cancel`; the values are those of
/// `docs/contracts/vault-transfer.md`). The app has the types of the answers and does the owner
/// check. The core refuses the AutoFill extension.
extension CoreVaultService {
    /// An error means that nothing changed. The answer can also hold a failure.
    public func vaultTransferPreview<Answer: Decodable & Sendable>(
        source: String, destination: String, itemID: UInt64, revision: UInt64, folder: String?
    ) async throws -> Answer {
        try await call(
            "vault_transfer_preview",
            [
                "source_vault": source, "destination_vault": destination, "item_id": itemID,
                "revision": revision, "folder": folder.map { $0 as Any } ?? NSNull(),
            ], as: Answer.self)
    }

    /// Call it only after the owner check for the preview with this digest.
    public func vaultTransferCommit<Answer: Decodable & Sendable>(digest: String) async throws -> Answer {
        try await call("vault_transfer_commit", ["digest": digest], as: Answer.self)
    }

    /// nil: any preview.
    public func vaultTransferCancel(digest: String?) async throws {
        try await call("vault_transfer_cancel", ["digest": digest.map { $0 as Any } ?? NSNull()])
    }
}
#endif
