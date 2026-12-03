import ApassyCoreFFI
import ApassyVaultKit
import Darwin
import Foundation
import Synchronization

/// Process-lived callback context: standalone stores can outlive an individual
/// CoreVaultService. Installation is once, for one private app support root.
enum StandaloneKeyStoreBridge {
    private struct Registration: Sendable { let path: String; let store: KeychainStandaloneKeyStore }
    private static let registered = Mutex<Registration?>(nil)
    private static let deviceStore = KeychainStandaloneKeyStore()

    static func install(dataDirectory: URL) throws {
        let directory = dataDirectory.appending(path: "standalone-authority", directoryHint: .isDirectory)
        try registered.withLock { registration in
            if let registration {
                guard registration.path == directory.path(percentEncoded: false) else { throw StorageFailure.registrationConflict }
                return
            }
            try prepare(directory)
            let success = directory.path(percentEncoded: false).withCString {
                apassy_core_register_standalone_key_store($0, read, write, delete,
                    Unmanaged.passUnretained(deviceStore).toOpaque())
            }
            guard success else { throw StorageFailure.registrationConflict }
            registration = Registration(path: directory.path(percentEncoded: false), store: deviceStore)
        }
    }

    enum StorageFailure: Error { case unavailable, registrationConflict }
    static func prepare(_ location: URL) throws {
        var directory = location
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: 0o700])
        let resource = try directory.resourceValues(forKeys: [.isSymbolicLinkKey, .isDirectoryKey])
        let attributes = try FileManager.default.attributesOfItem(atPath: directory.path(percentEncoded: false))
        guard resource.isSymbolicLink != true, resource.isDirectory == true,
            let permissions = attributes[.posixPermissions] as? NSNumber, permissions.intValue & 0o777 == 0o700,
            let owner = attributes[.ownerAccountID] as? NSNumber, owner.uint32Value == getuid()
        else { throw StorageFailure.unavailable }
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try directory.setResourceValues(values)
        guard try directory.resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup == true
        else { throw StorageFailure.unavailable }
    }

    /// Bounds the read before decoding/looking up an account. No path or free-form
    /// Keychain account reaches Security, even from a malformed native caller.
    static func account(_ pointer: UnsafePointer<CChar>) -> String? {
        var bytes: [UInt8] = []
        for index in 0...KeychainStandaloneKeyStore.accountLength {
            let byte = UInt8(bitPattern: pointer[index])
            if byte == 0 {
                let account = String(decoding: bytes, as: UTF8.self)
                return KeychainStandaloneKeyStore.isValidAccount(account) ? account : nil
            }
            guard index < KeychainStandaloneKeyStore.accountLength,
                (48...57).contains(byte) || (65...90).contains(byte) || (97...122).contains(byte)
                    || byte == 45 || byte == 46 || byte == 95 else { return nil }
            bytes.append(byte)
        }
        return nil
    }

    static let read: apassy_scoped_key_read = { context, identifier, output, capacity, length in
        length.pointee = 0
        guard let context, let account = account(identifier) else { return 2 }
        let store = Unmanaged<KeychainStandaloneKeyStore>.fromOpaque(context).takeUnretainedValue()
        switch store.read(account: account) {
        case .value(let data):
            guard data.count <= capacity else { return 2 }
            data.copyBytes(to: output, count: data.count)
            length.pointee = data.count
            return 0
        case .missing: return 1
        case .unavailable: return 2
        }
    }
    static let write: apassy_scoped_key_write = { context, identifier, bytes, length in
        guard let context, let account = account(identifier), (1...KeychainStandaloneKeyStore.capacity).contains(length)
        else { return 2 }
        let store = Unmanaged<KeychainStandaloneKeyStore>.fromOpaque(context).takeUnretainedValue()
        return store.write(account: account, data: Data(bytes: bytes, count: length)) ? 0 : 2
    }
    static let delete: apassy_scoped_key_delete = { context, identifier in
        guard let context, let account = account(identifier) else { return 2 }
        let store = Unmanaged<KeychainStandaloneKeyStore>.fromOpaque(context).takeUnretainedValue()
        switch store.delete(account: account) {
        case true: return 0
        case false: return 1
        case nil: return 2
        }
    }
}
