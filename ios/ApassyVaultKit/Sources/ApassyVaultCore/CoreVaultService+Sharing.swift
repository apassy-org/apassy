// Not built for watchOS: the Apple Watch uses WatchCoreService (ADR 0039).
#if !os(watchOS)
import ApassyVaultKit
import Foundation

/// The people and the links of a vault, and the reviewed move, over the core (`sharing`,
/// `link_revoke`, `item_move_review`, `item_move_apply`). The core refuses the AutoFill extension.
extension CoreVaultService: VaultSharingService {
    private struct Revoked: Decodable, Sendable { var revoked: Bool }
    private struct Moved: Decodable, Sendable { var folders: [String] }

    private static func json(_ target: SharingTarget) -> [String: Any] {
        switch target {
        case .vault: ["kind": "vault"]
        case .folder(let uuid): ["kind": "folder", "uuid": uuid]
        case .item(let id): ["kind": "item", "id": id]
        }
    }

    private static func json(_ move: ItemMove) -> [String: Any] {
        [
            "vault_id": move.vaultID, "id": move.itemID,
            "from": move.from.map { $0 as Any } ?? NSNull(),
            "to": move.to.map { $0 as Any } ?? NSNull(),
        ]
    }

    public func sharing(vaultID: String, target: SharingTarget, connect: Bool) async throws -> SharingInfo {
        try await call("sharing", ["vault_id": vaultID, "target": Self.json(target), "connect": connect])
    }

    public func revokeLink(vaultID: String, uuid: String) async throws {
        let answer = try await call("link_revoke", ["vault_id": vaultID, "uuid": uuid], as: Revoked.self)
        guard answer.revoked else { throw VaultError(.internal, "The link was not revoked.") }
    }

    public func reviewMove(_ move: ItemMove) async throws -> MoveReview {
        try await call("item_move_review", Self.json(move))
    }

    @discardableResult
    public func applyMove(_ move: ItemMove, expected: [String]) async throws -> [String] {
        var params = Self.json(move)
        params["expected"] = expected
        return try await call("item_move_apply", params, as: Moved.self).folders
    }
}
#endif
