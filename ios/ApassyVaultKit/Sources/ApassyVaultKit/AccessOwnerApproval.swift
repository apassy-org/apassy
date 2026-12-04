import ApassyCompanionKit
import Foundation

/// Projection of the authenticated local registry; never inferred from an incoming signature.
public struct AccessOwnerApproval: Codable, Equatable, Sendable {
    public let v: UInt32
    public let account: String
    public let team: String
    public let vault: String
    public let device: String
    public let relay_device_id: UInt64
    public let epoch: UInt64
    public let key_id: String
    public let public_key: String
    public let role: String

    public init(v: UInt32 = 2, account: String, team: String, vault: String, device: String,
                relay_device_id: UInt64, epoch: UInt64, key_id: String, public_key: String, role: String) {
        self.v = v; self.account = account; self.team = team; self.vault = vault; self.device = device
        self.relay_device_id = relay_device_id; self.epoch = epoch; self.key_id = key_id
        self.public_key = public_key; self.role = role
    }

    @available(macOS 26.0, iOS 26.0, watchOS 26.0, *)
    func context(request: RelayAccessRequest, prepared: PreparedAccessAnswer) throws -> OwnerApprovalV2.Context {
        try prepared.validateApproval(for: request, choice: .allow_once)
        guard v == 2, team == request.card.team_id, vault == request.card.vault_id,
              account == "questions-vault:\(vault)", UUID(uuidString: key_id) != nil,
              let role = OwnerApprovalV2.Role(rawValue: role),
              let bytes = Base64URL.decode(prepared.bytes)
        else { throw VaultError(.notAllowed, "The enrolled approval identity is unavailable. Nothing was sent.") }
        return try OwnerApprovalV2.Context(account: account, team: team, vault: vault, device: device,
            role: role, purpose: .accessAllow, epoch: epoch, expires: request.card.expires_at, preparedMessage: bytes)
    }

    @available(macOS 26.0, iOS 26.0, watchOS 26.0, *)
    public func context(purpose: String, message: Data, expires: UInt64) throws -> OwnerApprovalV2.Context {
        guard v == 2, role == "phone", account == "questions-vault:\(vault)",
              UUID(uuidString: key_id) != nil,
              let purpose = OwnerApprovalV2.Purpose(rawValue: purpose), purpose != .accessAllow else {
            throw VaultError(.notAllowed, "The enrolled approval identity is unavailable. Nothing was sent.")
        }
        return try OwnerApprovalV2.Context(account: account, team: team, vault: vault, device: device,
            role: .phone, purpose: purpose, epoch: epoch, expires: expires, preparedMessage: message)
    }
}

/// Injectable boundary for normal-path tests. The default provider is hardware-only.
public protocol AccessOwnerApprovalKeys: Sendable {
    func publicKey(keyID: String) throws -> Data
    func attempt(keyID: String) throws -> any AccessOwnerApprovalAttempt
}

public protocol AccessOwnerApprovalAttempt: AnyObject, Sendable {
    func sign(request: RelayAccessRequest, prepared: PreparedAccessAnswer, reason: String) async throws -> Data
    func cancel()
    func signAuthority(enrollment: AccessOwnerApproval, purpose: String, message: Data, expires: UInt64, reason: String) async throws -> Data
}

extension AccessOwnerApprovalAttempt {
    public func signAuthority(enrollment: AccessOwnerApproval, purpose: String, message: Data, expires: UInt64, reason: String) async throws -> Data {
        throw VaultError(.notAllowed, "This signer cannot authorize this action. Nothing was sent.")
    }
}

public struct EnclaveAccessOwnerApprovalKeys: AccessOwnerApprovalKeys {
    public init() {}
    public func publicKey(keyID: String) throws -> Data {
        if #available(macOS 26.0, iOS 26.0, watchOS 26.0, *) { return try load(keyID).publicKey }
        throw unavailable()
    }
    public func attempt(keyID: String) throws -> any AccessOwnerApprovalAttempt {
        if #available(macOS 26.0, iOS 26.0, watchOS 26.0, *) {
            let key = try load(keyID)
            return HardwareAttempt(key: key)
        }
        throw unavailable()
    }
    private func unavailable() -> VaultError {
        VaultError(.notAllowed, "The enrolled hardware approval key is unavailable. Reconnect this device. Nothing was sent.")
    }
    @available(macOS 26.0, iOS 26.0, watchOS 26.0, *)
    private func load(_ keyID: String) throws -> SecureEnclaveOwnerApprovalV2 {
        guard let id = UUID(uuidString: keyID), let key = try SecureEnclaveOwnerApprovalV2.load(identity: id)
        else { throw unavailable() }
        return key
    }
}

@available(macOS 26.0, iOS 26.0, watchOS 26.0, *)
private final class HardwareAttempt: AccessOwnerApprovalAttempt, Sendable {
    let publicKey: Data
    let attempt: SecureEnclaveOwnerApprovalV2.Attempt
    init(key: SecureEnclaveOwnerApprovalV2) {
        publicKey = key.publicKey
        attempt = key.attempt()
    }
    func cancel() { attempt.cancel() }
    func sign(request: RelayAccessRequest, prepared: PreparedAccessAnswer, reason: String) async throws -> Data {
        guard let enrolled = request.owner_approval, Base64URL.decode(enrolled.public_key) == publicKey else {
            throw OwnerApprovalV2.Failure.invalidKey
        }
        let context = try enrolled.context(request: request, prepared: prepared)
        return try await attempt.sign(context, reason: reason)
    }
    func signAuthority(enrollment: AccessOwnerApproval, purpose: String, message: Data, expires: UInt64, reason: String) async throws -> Data {
        guard Base64URL.decode(enrollment.public_key) == publicKey else { throw OwnerApprovalV2.Failure.invalidKey }
        return try await attempt.sign(enrollment.context(purpose: purpose, message: message, expires: expires), reason: reason)
    }
}

/// Keeps the Watch model's existing expiry/background cancellation and retry lifecycle.
final class OwnerWatchSigningAttempt: WatchSigningAttempt, Sendable {
    let inner: any AccessOwnerApprovalAttempt
    let request: RelayAccessRequest
    let prepared: PreparedAccessAnswer
    init(inner: any AccessOwnerApprovalAttempt, request: RelayAccessRequest, prepared: PreparedAccessAnswer) {
        self.inner = inner; self.request = request; self.prepared = prepared
    }
    func cancel() { inner.cancel() }
    func sign(_ message: Data) async throws -> Data {
        guard Base64URL.decode(prepared.bytes) == message else {
            throw VaultError(.notAllowed, "The prepared approval changed. Nothing was sent.")
        }
        return try await inner.sign(request: request, prepared: prepared, reason: "Allow one scoped use attempt")
    }
}
