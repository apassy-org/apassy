import CryptoKit
import Foundation
import LocalAuthentication
import Security

/// Hardware-only v2 provider. Separate identities preserve installed owners until explicit
/// re-enrollment. No caller switches to this provider merely because a v2 key exists locally.
@available(iOS 26.0, macOS 26.0, watchOS 26.0, *)
public struct SecureEnclaveOwnerApprovalV2: Sendable {
    private let blob: Data
    public let publicKey: Data
    private static let service = "com.wydrox.apassy.owner-approval.v2.mldsa65"

    private init(blob: Data) throws {
        guard SecureEnclave.isAvailable else { throw OwnerApprovalV2.Failure.unavailable }
        self.blob = blob
        publicKey = try SecureEnclave.MLDSA65.PrivateKey(dataRepresentation: blob).publicKey.rawRepresentation
        guard publicKey.count == OwnerApprovalV2.publicKeyBytes else { throw OwnerApprovalV2.Failure.invalidKey }
    }

    /// `identity` is a fresh enrollment identifier, not the legacy team/keychain account.
    /// Insert-only storage: retries cannot silently rotate an already enrolled key.
    public static func create(identity: UUID) throws -> Self {
        #if targetEnvironment(simulator)
        throw OwnerApprovalV2.Failure.unavailable
        #else
        guard SecureEnclave.isAvailable else { throw OwnerApprovalV2.Failure.unavailable }
        let context = LAContext()
        defer { context.invalidate() }
        #if os(watchOS)
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: nil) else {
            throw OwnerApprovalV2.Failure.unavailable
        }
        let protection = kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
        let flags: SecAccessControlCreateFlags = [.privateKeyUsage, .userPresence]
        #else
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil) else {
            throw OwnerApprovalV2.Failure.unavailable
        }
        #if os(iOS)
        guard context.biometryType == .faceID else { throw OwnerApprovalV2.Failure.unavailable }
        #endif
        let protection = CompanionKeyPolicy.approvalProtection
        let flags = CompanionKeyPolicy.approvalFlags
        #endif
        var error: Unmanaged<CFError>?
        guard let control = SecAccessControlCreateWithFlags(nil, protection, flags, &error) else {
            throw error?.takeRetainedValue() ?? CompanionKeyError.failed(code: 0)
        }
        let key = try SecureEnclave.MLDSA65.PrivateKey(accessControl: control)
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: identity.uuidString,
            kSecAttrSynchronizable as String: false,
            kSecAttrAccessible as String: protection,
            kSecValueData as String: key.dataRepresentation,
        ]
        #if os(iOS)
        query[kSecUseDataProtectionKeychain as String] = true
        #endif
        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else { throw CompanionStorageError(status: status) }
        return try Self(blob: key.dataRepresentation)
        #endif
    }

    public static func load(identity: UUID) throws -> Self? {
        #if targetEnvironment(simulator)
        throw OwnerApprovalV2.Failure.unavailable
        #else
        guard let blob = try KeychainItems.load(service: service, account: identity.uuidString) else { return nil }
        return try Self(blob: blob)
        #endif
    }

    /// Delete only an explicitly abandoned v2 identity; never a legacy key.
    public static func delete(identity: UUID) throws {
        try KeychainItems.delete(service: service, account: identity.uuidString)
    }

    /// Create a fresh cancellable attempt per approval; cancel on background or changed request.
    public func attempt() -> Attempt { Attempt(blob: blob, publicKey: publicKey) }

    public final class Attempt: @unchecked Sendable {
        private let blob: Data
        private let publicKey: Data
        private let context = LAContext()
        private let lock = NSLock()
        private var used = false
        private var ended = false

        fileprivate init(blob: Data, publicKey: Data) {
            self.blob = blob
            self.publicKey = publicKey
            #if !os(watchOS)
            context.touchIDAuthenticationAllowableReuseDuration = 0
            context.localizedFallbackTitle = ""
            #endif
        }

        public func cancel() {
            lock.withLock { ended = true }
            context.invalidate()
        }
        private var isEnded: Bool { lock.withLock { ended } }

        public func sign(_ expected: OwnerApprovalV2.Context, reason: String) async throws -> Data {
            #if os(watchOS)
            guard expected.role == .watch, expected.purpose == .accessAllow else {
                throw OwnerApprovalV2.Failure.invalidContext
            }
            #else
            guard expected.role == .phone else { throw OwnerApprovalV2.Failure.invalidContext }
            #endif
            let message = try expected.transcript(publicKey: publicKey)
            let signature = try await signMessage(message, reason: reason)
            return try OwnerApprovalV2.proof(signature: signature)
        }

        /// Proof of possession for the core's owner-confirmed pairing transcript. Raw ML-DSA.
        public func signEnrollment(bytes: Data, reason: String) async throws -> Data {
            guard bytes.starts(with: Data("apassy.owner-approval.enrollment.v2\0".utf8)), bytes.count <= 16_384 else {
                throw OwnerApprovalV2.Failure.invalidContext
            }
            return try await signMessage(bytes, reason: reason)
        }

        private func signMessage(_ message: Data, reason: String) async throws -> Data {
            guard lock.withLock({ if used || ended { return false }; used = true; return true }) else {
                throw OwnerApprovalV2.Failure.cancelled
            }
            defer { cancel() }
            #if targetEnvironment(simulator)
            throw OwnerApprovalV2.Failure.unavailable
            #else
            #if os(watchOS)
            let policy: LAPolicy = .deviceOwnerAuthenticationWithWristDetection
            #else
            let policy: LAPolicy = .deviceOwnerAuthenticationWithBiometrics
            #if os(iOS)
            guard context.canEvaluatePolicy(policy, error: nil), context.biometryType == .faceID else {
                throw OwnerApprovalV2.Failure.unavailable
            }
            #endif
            #endif
            guard try await context.evaluatePolicy(policy, localizedReason: reason), !isEnded else {
                throw OwnerApprovalV2.Failure.cancelled
            }
            // Reuse only this attempt's successful hardware authorization, with no second prompt.
            context.interactionNotAllowed = true
            return try await withCheckedThrowingContinuation { continuation in
                DispatchQueue.global(qos: .userInitiated).async { [self] in
                    do {
                        guard !isEnded else { throw OwnerApprovalV2.Failure.cancelled }
                        let key = try SecureEnclave.MLDSA65.PrivateKey(
                            dataRepresentation: blob, authenticationContext: context)
                        let proof = try key.signature(for: message)
                        guard !isEnded else { throw OwnerApprovalV2.Failure.cancelled }
                        continuation.resume(returning: proof)
                    } catch { continuation.resume(throwing: error) }
                }
            }
            #endif
        }
        deinit { context.invalidate() }
    }
}
