import Foundation
import Security

/// Device-local protected records for standalone sync writers. Each opaque account
/// binds one origin/team/writer/classical identity; the Rust store authenticates the
/// claims and its public log. No key is created by a read, copied from a vault, put
/// in iCloud Keychain, or made available through an AutoFill access group.
public final class KeychainStandaloneKeyStore: Sendable {
    public enum ReadResult: Equatable, Sendable { case value(Data), missing, unavailable }
    public struct Backend: Sendable {
        public let read: @Sendable (String) -> ReadResult
        /// Atomically replace one protected record, or add it if absent. Never delete
        /// the earlier record before a replacement has succeeded.
        public let write: @Sendable (String, Data) -> Bool
        public let delete: @Sendable (String) -> Bool?
        public init(read: @escaping @Sendable (String) -> ReadResult,
                    write: @escaping @Sendable (String, Data) -> Bool,
                    delete: @escaping @Sendable (String) -> Bool?) {
            self.read = read; self.write = write; self.delete = delete
        }
    }
    public static let service = "com.wydrox.apassy.standalone-writer-v1"
    public static let capacity = 3900
    public static let accountLength = 57
    private let backend: Backend
    public init(backend: Backend? = nil) { self.backend = backend ?? Self.keychainBackend }

    /// Only the canonical Rust-generated namespace is accepted. No arbitrary
    /// Keychain account, path, account key slot or normalization is permitted.
    public static func isValidAccount(_ account: String) -> Bool {
        guard account.utf8.count == accountLength, account.hasPrefix("standalone-v1.") else { return false }
        let suffix = String(account.dropFirst("standalone-v1.".count))
        guard let decoded = Base64URL.decode(suffix), decoded.count == 32 else { return false }
        return Base64URL.encode(decoded) == suffix
    }
    public func read(account: String) -> ReadResult {
        guard Self.isValidAccount(account) else { return .unavailable }
        switch backend.read(account) {
        case .value(let data) where (1...Self.capacity).contains(data.count): return .value(data)
        case .value: return .unavailable
        case let other: return other
        }
    }
    public func write(account: String, data: Data) -> Bool {
        guard Self.isValidAccount(account), (1...Self.capacity).contains(data.count) else { return false }
        return backend.write(account, data)
    }
    public func delete(account: String) -> Bool? {
        guard Self.isValidAccount(account) else { return nil }
        return backend.delete(account)
    }

    static func query(account: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: service,
         kSecAttrAccount as String: account,
         kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
         kSecAttrSynchronizable as String: false,
         kSecUseDataProtectionKeychain as String: true]
    }
    private static var keychainBackend: Backend {
        Backend(read: { account in
            var request = query(account: account)
            request[kSecReturnData as String] = true
            request[kSecMatchLimit as String] = kSecMatchLimitOne
            var result: CFTypeRef?
            switch SecItemCopyMatching(request as CFDictionary, &result) {
            case errSecSuccess: return (result as? Data).map(ReadResult.value) ?? .unavailable
            case errSecItemNotFound: return .missing
            default: return .unavailable
            }
        }, write: { account, data in
            let itemQuery = query(account: account)
            let update = SecItemUpdate(itemQuery as CFDictionary, [kSecValueData as String: data] as CFDictionary)
            if update == errSecSuccess { return true }
            guard update == errSecItemNotFound else { return false }
            var item = itemQuery
            item[kSecValueData as String] = data
            // A racing duplicate does not authorize overwriting the winner. The
            // Rust scoped-operation lock serializes normal authenticated updates.
            return SecItemAdd(item as CFDictionary, nil) == errSecSuccess
        }, delete: { account in
            switch SecItemDelete(query(account: account) as CFDictionary) {
            case errSecSuccess: return true
            case errSecItemNotFound: return false
            default: return nil
            }
        })
    }
}
