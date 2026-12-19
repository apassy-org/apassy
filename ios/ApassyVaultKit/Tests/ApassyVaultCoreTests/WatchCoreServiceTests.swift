import ApassyVaultKit
import Foundation
import Testing

@testable import ApassyVaultCore

/// The watch core over the real core (macOS slice), as the watch app starts it (ios-core-v1
/// section 5.13, "Config"). The relay flows of the guards are in the core's own tests
/// (`ios/ApassyCore/tests/watch_flow.rs`); here the storage and the keys that the Swift side gives.
@Suite struct WatchCoreServiceTests {
    @Test func theGuardStorageIsPrivateAndOutOfBackups() async throws {
        let dir = FileManager.default.temporaryDirectory.appending(path: "apassy-watch-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let keys = CoreTestHistoryKeys()
        let watch = try WatchCoreService(dataDirectory: dir, deviceName: "Test Watch", historyKeyStore: keys.store)

        // Without this folder and the keys, every access and run answer of a real watch failed
        // with `history_storage_unavailable`.
        #expect(watch.guardStorageReady)
        let folder = dir.appending(path: "request-history", directoryHint: .isDirectory)
        let attributes = try FileManager.default.attributesOfItem(atPath: folder.path(percentEncoded: false))
        #expect(attributes[.type] as? FileAttributeType == .typeDirectory)
        #expect((attributes[.posixPermissions] as? NSNumber)?.intValue == 0o700)
        #expect(try folder.resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup == true)

        // The calls of an unpaired watch run; forgetting deletes the keys of the guards.
        #expect(try await watch.accessRequestsList().requests.isEmpty)
        try await watch.forget()
        #expect(keys.snapshot.deleteAllCount == 1)
    }

    @Test func aSymlinkIsNoGuardStorage() async throws {
        let dir = FileManager.default.temporaryDirectory.appending(path: "apassy-watch-\(UUID().uuidString)")
        let elsewhere = FileManager.default.temporaryDirectory.appending(path: "apassy-elsewhere-\(UUID().uuidString)")
        defer {
            try? FileManager.default.removeItem(at: dir)
            try? FileManager.default.removeItem(at: elsewhere)
        }
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: elsewhere, withIntermediateDirectories: true)
        try FileManager.default.createSymbolicLink(
            at: dir.appending(path: "request-history"), withDestinationURL: elsewhere)

        let keys = CoreTestHistoryKeys()
        let watch = try WatchCoreService(dataDirectory: dir, deviceName: "Test Watch", historyKeyStore: keys.store)
        // The core starts, but keeps no guard: each answer fails with
        // `history_storage_unavailable`, and nothing is sent.
        #expect(!watch.guardStorageReady)
        #expect(keys.snapshot.createdVaultIDs.isEmpty)
    }
}
