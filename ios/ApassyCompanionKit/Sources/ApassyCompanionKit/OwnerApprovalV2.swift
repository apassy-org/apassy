import CryptoKit
import Foundation

/// The proof contract for explicitly enrolled v2 access approvals. Never reinterpret a legacy answer_key as this key.
/// Enrollment must pin the full public key and epoch through owner-confirmed re-enrollment.
@available(iOS 26.0, macOS 26.0, watchOS 26.0, *)
public enum OwnerApprovalV2 {
    public enum Failure: Error, Equatable {
        case invalidContext, invalidKey, invalidProof, expired, unavailable, cancelled
    }

    public enum Role: String, Sendable { case phone, watch }
    public enum Purpose: String, Sendable {
        case question, accessAllow = "access-allow", connectAllow = "connect-allow"
        case credentialSave = "credential-save", feedRemove = "feed-remove"
    }
    public static let publicKeyBytes = 1952
    public static let signatureBytes = 3309
    public static let suite = "mldsa65-owner-v2"
    private static let proofMagic = Data([0x41, 0x50, 0x51, 0x32]) // APQ2

    /// Expected values come from the locally authenticated pending operation, never from a proof.
    /// `preparedMessage` is the exact existing Questions/access signing string, including action.
    public struct Context: Sendable {
        public let role: Role
        public let purpose: Purpose
        private let fields: [Data]
        public let epoch: UInt64
        public let expires: UInt64
        private let preparedMessage: Data

        public init(account: String, team: String, vault: String, device: String,
                    role: Role, purpose: Purpose, epoch: UInt64, expires: UInt64,
                    preparedMessage: Data) throws {
            let fields = [account, team, vault, device].map { Data($0.utf8) }
            guard fields.allSatisfy({ !$0.isEmpty && $0.count <= 256 }),
                  epoch > 0, expires > 0,
                  !preparedMessage.isEmpty, preparedMessage.count <= 65_536,
                  role != .watch || purpose == .accessAllow
            else { throw Failure.invalidContext }
            self.fields = fields
            self.role = role
            self.purpose = purpose
            self.epoch = epoch
            self.expires = expires
            self.preparedMessage = preparedMessage
        }

        /// Prefix-free binary encoding; integers are unsigned big endian, strings are UTF-8.
        public func transcript(publicKey: Data) throws -> Data {
            guard publicKey.count == publicKeyBytes else { throw Failure.invalidKey }
            var data = Data("apassy.owner-approval.v2\0".utf8)
            for field in [Data(suite.utf8), Data(role.rawValue.utf8), Data(purpose.rawValue.utf8)] + fields {
                var size = UInt32(field.count).bigEndian
                withUnsafeBytes(of: &size) { data.append(contentsOf: $0) }
                data.append(field)
            }
            for number in [epoch, expires] {
                var encoded = number.bigEndian
                withUnsafeBytes(of: &encoded) { data.append(contentsOf: $0) }
            }
            data.append(publicKey)
            var size = UInt32(preparedMessage.count).bigEndian
            withUnsafeBytes(of: &size) { data.append(contentsOf: $0) }
            data.append(preparedMessage)
            return data
        }
    }

    /// Fixed-size proof envelope. It cannot carry an attacker-selected key or suite.
    public static func proof(signature: Data) throws -> Data {
        guard signature.count == signatureBytes else { throw Failure.invalidProof }
        return proofMagic + signature
    }

    /// Cryptographic check only: the caller must atomically consume the pending request, enforce
    /// membership/revocation/current epoch, and grant the exact prepared action on success.
    public static func verify(_ proof: Data, publicKey: Data, expected: Context, now: UInt64) throws {
        guard now < expected.expires else { throw Failure.expired }
        guard proof.count == proofMagic.count + signatureBytes,
              proof.prefix(proofMagic.count) == proofMagic else { throw Failure.invalidProof }
        guard publicKey.count == publicKeyBytes,
              let key = try? MLDSA65.PublicKey(rawRepresentation: publicKey)
        else { throw Failure.invalidKey }
        guard key.isValidSignature(proof.dropFirst(proofMagic.count), for: try expected.transcript(publicKey: publicKey))
        else { throw Failure.invalidProof }
    }
}
