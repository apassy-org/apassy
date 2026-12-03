import ApassyCompanionKit
import ApassyVaultKit
import Foundation

struct PreparedOwnerApprovalEnrollment: Decodable, Sendable {
    let prepared: String
    let message: String
}

/// A new hardware key for a new owner-confirmed pairing. Never replaces an installed key.
@available(macOS 26.0, iOS 26.0, watchOS 26.0, *)
struct NativeOwnerApprovalEnrollment: Sendable {
    let id: UUID
    let key: SecureEnclaveOwnerApprovalV2
    static func create() async throws -> Self {
        try await Task.detached(priority: .userInitiated) {
            let id = UUID()
            return Self(id: id, key: try SecureEnclaveOwnerApprovalV2.create(identity: id))
        }.value
    }
    func sign(_ prepared: PreparedOwnerApprovalEnrollment) async throws -> Data {
        guard UUID(uuidString: prepared.prepared) != nil,
              let bytes = Base64URL.decode(prepared.message) else {
            throw VaultError(.notAllowed, "The enrollment request changed. Nothing was sent.")
        }
        let attempt = key.attempt()
        defer { attempt.cancel() }
        return try await withTaskCancellationHandler {
            try await attempt.signEnrollment(bytes: bytes, reason: "Connect this device for scoped access approvals")
        } onCancel: { attempt.cancel() }
    }
    /// Only before the final core call: after an uncertain submission retain the key for recovery.
    func discardUnsubmitted() { try? SecureEnclaveOwnerApprovalV2.delete(identity: id) }
}
