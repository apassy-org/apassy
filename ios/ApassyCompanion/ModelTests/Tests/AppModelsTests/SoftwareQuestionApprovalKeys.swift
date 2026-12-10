import ApassyCompanionKit
import ApassyVaultKit
import CryptoKit
import Foundation
import Synchronization

/// Software-only model fixture. Each vault independently enrolls a different ML-DSA key.
/// This exercises scoped proof bytes, not Secure Enclave or owner-confirmation behavior.
@available(macOS 26.0, *)
final class SoftwareQuestionApprovalKeys: AccessOwnerApprovalKeys {
    struct Scope {
        let vault: String
        let team: String
        let device: String
        let relayDeviceID: UInt64
    }

    private struct Key: Sendable {
        let enrollment: AccessOwnerApproval
        let privateKey: MLDSA65.PrivateKey
    }

    private final class Attempt: AccessOwnerApprovalAttempt {
        let key: Key
        init(key: Key) { self.key = key }
        func cancel() {}
        func sign(request: RelayAccessRequest, prepared: PreparedAccessAnswer, reason: String) async throws -> Data {
            throw CompanionKeyError.invalidKey
        }
        func signAuthority(
            enrollment: AccessOwnerApproval, purpose: String, message: Data, expires: UInt64, reason: String
        ) async throws -> Data {
            guard enrollment == key.enrollment else { throw CompanionKeyError.invalidKey }
            let context = try enrollment.context(purpose: purpose, message: message, expires: expires)
            let signature = try key.privateKey.signature(
                for: context.transcript(publicKey: key.privateKey.publicKey.rawRepresentation))
            return try OwnerApprovalV2.proof(signature: signature)
        }
    }

    private let keys: [String: Key]
    private let attempts = Mutex<[String]>([])
    var attemptedKeyIDs: [String] { attempts.withLock { $0 } }
    let enrollments: [String: AccessOwnerApproval]

    init(scopes: [Scope]) throws {
        var keys: [String: Key] = [:]
        var enrollments: [String: AccessOwnerApproval] = [:]
        for scope in scopes {
            let key = try MLDSA65.PrivateKey()
            let enrollment = AccessOwnerApproval(
                account: "questions-vault:\(scope.vault)", team: scope.team, vault: scope.vault,
                device: scope.device, relay_device_id: scope.relayDeviceID, epoch: 1,
                key_id: UUID().uuidString, public_key: Base64URL.encode(key.publicKey.rawRepresentation), role: "phone")
            keys[enrollment.key_id] = Key(enrollment: enrollment, privateKey: key)
            enrollments[scope.vault] = enrollment
        }
        self.keys = keys
        self.enrollments = enrollments
    }

    func publicKey(keyID: String) throws -> Data {
        guard let key = keys[keyID] else { throw CompanionKeyError.invalidKey }
        return key.privateKey.publicKey.rawRepresentation
    }

    func attempt(keyID: String) throws -> any AccessOwnerApprovalAttempt {
        guard let key = keys[keyID] else { throw CompanionKeyError.invalidKey }
        attempts.withLock { $0.append(keyID) }
        return Attempt(key: key)
    }
}
