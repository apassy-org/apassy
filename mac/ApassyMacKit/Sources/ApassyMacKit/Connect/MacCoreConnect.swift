import Foundation

struct AccountRequest: Encodable, Sendable {
    let op: String
    var name: String?
    var device: String?
    var account_id: String?
    var attempt: UInt64?
    var kind: String?
    var plan: String?
    var interval: String?
    var join: String?

    func bytes(code: AccountCodeInput? = nil) throws -> CoreRequestBytes {
        let data = try JSONEncoder().encode(self)
        guard let code else { return CoreRequestBytes(Array(data) + [0]) }
        return try code.append(to: data)
    }
}

/// A copy of the protected field for a single call. Clear the field before sending it.
public struct AccountCodeInput: Sendable {
    private let storage: CoreRequestBytes

    public init(_ value: String) {
        storage = CoreRequestBytes(Array(value.utf8))
    }

    fileprivate func append(to request: Data) throws -> CoreRequestBytes {
        try storage.consume { value in
            var bytes = Array(request.dropLast())
            bytes.reserveCapacity(request.count + 10 + value.count * 6)
            bytes.append(contentsOf: #","code":""#.utf8)
            for byte in value {
                switch byte {
                case 34, 92:
                    bytes.append(contentsOf: [92, byte])
                case 0...31:
                    let digits = SecretInput.hexDigits
                    bytes.append(contentsOf: [92, 117, 48, 48, digits[Int(byte >> 4)], digits[Int(byte & 15)]])
                default:
                    bytes.append(byte)
                }
            }
            bytes.append(contentsOf: [34, 125, 0])
            return CoreRequestBytes(bytes)
        }
    }
}

extension MacCore {
    func account<Result: Decodable & Sendable>(
        _ request: AccountRequest, code: AccountCodeInput? = nil
    ) async throws -> Result {
        let bytes = try request.bytes(code: code)
        let json = try await CoreRequestBytes.$discardQueuedOnCancellation.withValue(true) {
            try await call(raw: bytes)
        }
        let envelope = try JSONDecoder().decode(CoreEnvelope<Result>.self, from: Data(json.utf8))
        guard envelope.ok, let result = envelope.result else {
            // Swift decides by the code. The core's text is kept for a code that Swift does not know:
            // the sheets show only that one, as one line of plain text (`AccountFailure`).
            throw AccountSyncError(code: envelope.error?.code ?? "internal", text: envelope.error?.message ?? "")
        }
        return result
    }

    /// The session state with the optional `unlock_id`, which changes at each unlock.
    func sessionMark() async throws -> SessionMark {
        try await account(AccountRequest(op: "session"))
    }

    func accountSecret(_ attempt: UInt64, kind: AccountSecretKind) async throws -> SecretReply {
        try await callSecret(AccountRequest(op: "account_secret", attempt: attempt, kind: kind.rawValue).bytes())
    }
}

extension AccountSyncError: Error {}

private struct AccountCodeResult: Decodable {
    let code: String
}

public extension AccountSecretKind {
    /// Decode the one-use reply inside the sheet that requested it.
    func takeCode(from reply: SecretReply) throws -> String {
        try reply.consume { bytes in
            guard let start = bytes.baseAddress else { throw CoreError.invalidInput }
            let data = Data(bytesNoCopy: UnsafeMutableRawPointer(mutating: start), count: bytes.count, deallocator: .none)
            let response = try JSONDecoder().decode(CoreEnvelope<AccountCodeResult>.self, from: data)
            guard response.ok, let result = response.result, !result.code.isEmpty else { throw CoreError.unavailable }
            return result.code
        }
    }
}

struct SessionMark: Decodable, Sendable {
    struct Vault: Decodable, Sendable {
        let path: String
    }

    let state: String
    let vault: Vault?
    let unlockID: String?

    enum CodingKeys: String, CodingKey {
        case state, vault
        case unlockID = "unlock_id"
    }
}
