import Foundation
import Security

/// A local journal key independent of the vault's rotating question key.
/// There is deliberately no update operation: unreadable keys must not silently
/// replace the key that protects an existing journal. Only the Apple Watch deletes its
/// keys, on `watch_forget`, after the core deleted the guards and the history they protect.
public final class KeychainHistoryKeyStore: Sendable {
    public enum ReadResult: Equatable, Sendable {
        case value(Data)
        case missing
        case unavailable
    }

    public enum AddResult: Equatable, Sendable {
        case added
        case duplicate
        case unavailable
    }

    public enum KeyResult: Equatable, Sendable {
        case key(Data)
        case missing
        case unavailable
    }

    /// All operations must be thread-safe. Tests inject an in-memory backend;
    /// constructing a store does not read or write Keychain.
    public struct Backend: Sendable {
        public let read: @Sendable (String) -> ReadResult
        public let add: @Sendable (String, Data) -> AddResult
        public let randomKey: @Sendable () -> Data?
        /// Deletes every key of the store. Nil: the store never deletes (the iPhone).
        public let deleteAll: (@Sendable () -> Void)?

        public init(read: @escaping @Sendable (String) -> ReadResult,
                    add: @escaping @Sendable (String, Data) -> AddResult,
                    randomKey: @escaping @Sendable () -> Data?,
                    deleteAll: (@Sendable () -> Void)? = nil) {
            self.read = read
            self.add = add
            self.randomKey = randomKey
            self.deleteAll = deleteAll
        }
    }

    private let backend: Backend

    public init(backend: Backend? = nil) {
        self.backend = backend ?? Self.keychainBackend(watch: false)
    }

    /// The keys of the Apple Watch (ADR 0039, ADR 0051): the guards of its access and run
    /// answers. In the first keychain access group of the watch app, this device only, and only
    /// while a passcode is set (`WatchKeychain.protection`), as its replica passphrase.
    public static func forThisWatch() -> KeychainHistoryKeyStore {
        KeychainHistoryKeyStore(backend: keychainBackend(watch: true))
    }

    /// Deletes every key of a store that may delete (the watch, on `watch_forget`).
    public func deleteAll() { backend.deleteAll?() }

    public static func isValidVaultID(_ vaultID: String) -> Bool {
        (16...64).contains(vaultID.utf8.count) && vaultID.utf8.allSatisfy {
            $0 == 45 || (48...57).contains($0) || (97...102).contains($0)
        }
    }

    public func key(vaultID: String, mayCreate: Bool) -> KeyResult {
        guard Self.isValidVaultID(vaultID) else { return .unavailable }
        switch backend.read(vaultID) {
        case .value(let key):
            return key.count == 32 ? .key(key) : .unavailable
        case .unavailable:
            return .unavailable
        case .missing:
            guard mayCreate else { return .missing }
        }

        guard let candidate = backend.randomKey(), candidate.count == 32 else { return .unavailable }
        switch backend.add(vaultID, candidate) {
        case .added:
            return .key(candidate)
        case .unavailable:
            return .unavailable
        case .duplicate:
            // A concurrent caller won. Only its persisted key can encrypt data.
            guard case .value(let existing) = backend.read(vaultID), existing.count == 32 else {
                return .unavailable
            }
            return .key(existing)
        }
    }

    private static func query(vaultID: String?) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "com.wydrox.apassy.request-history-key",
            kSecAttrSynchronizable as String: false,
            kSecUseDataProtectionKeychain as String: true,
        ]
        if let vaultID { query[kSecAttrAccount as String] = vaultID }
        return query
    }

    private static func keychainBackend(watch: Bool) -> Backend {
        // Every account of the service: the watch holds the keys of its one replica only.
        let deleteAll: (@Sendable () -> Void)? =
            watch ? { @Sendable in _ = SecItemDelete(query(vaultID: nil) as CFDictionary) } : nil
        return Backend(read: { vaultID in
            var request = query(vaultID: vaultID)
            request[kSecReturnData as String] = true
            request[kSecMatchLimit as String] = kSecMatchLimitOne
            var result: CFTypeRef?
            switch SecItemCopyMatching(request as CFDictionary, &result) {
            case errSecSuccess:
                guard let data = result as? Data else { return .unavailable }
                return .value(data)
            case errSecItemNotFound:
                return .missing
            default:
                return .unavailable
            }
        }, add: { vaultID, key in
            var request = query(vaultID: vaultID)
            request[kSecAttrAccessible as String] =
                watch ? WatchKeychain.protection : kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            request[kSecValueData as String] = key
            switch SecItemAdd(request as CFDictionary, nil) {
            case errSecSuccess: return .added
            case errSecDuplicateItem: return .duplicate
            default: return .unavailable
            }
        }, randomKey: {
            var key = Data(count: 32)
            let status = key.withUnsafeMutableBytes { bytes in
                guard let base = bytes.baseAddress else { return errSecParam }
                return SecRandomCopyBytes(kSecRandomDefault, bytes.count, base)
            }
            return status == errSecSuccess ? key : nil
        }, deleteAll: deleteAll)
    }
}
