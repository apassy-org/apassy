import ApassyVaultKit
import Foundation
import Testing
@testable import ApassyVaultCore

/// The first iCloud file of a vault that this iPhone made. Local folders and synthetic vaults.
@Suite struct ICloudFirstCopyTests {
    private let passphrase = "synthetic-first-copy-pass"

    private func root() throws -> URL {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("apassy-first-copy-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: url.appendingPathComponent("cloud"), withIntermediateDirectories: true)
        return url
    }

    private func service(_ root: URL, _ name: String, files: LocalICloudFiles = LocalICloudFiles()) throws -> CoreVaultService {
        try CoreVaultService(dataDirectory: root.appendingPathComponent(name), deviceName: "Synthetic \(name)",
            role: .app, iCloudFiles: files, historyKeyStore: CoreTestHistoryKeys().store)
    }

    private func add(_ title: String, to core: CoreVaultService) async throws {
        _ = try await core.save(id: nil, revision: nil, draft: ItemDraft(title: title, kind: .login,
            notes: "", tags: [], fields: [.named("username", "synthetic", secret: false),
                                       .named("password", "synthetic-secret", secret: true)]))
    }

    private func files(in folder: URL) throws -> [String] {
        try FileManager.default.contentsOfDirectory(atPath: folder.path).sorted()
    }

    @Test func exclusivePublishNeverReplaces() throws {
        let root = try root()
        defer { try? FileManager.default.removeItem(at: root) }
        let cloud = root.appendingPathComponent("cloud")
        let source = root.appendingPathComponent("source")
        try Data("synthetic encrypted vault".utf8).write(to: source)
        let hash = try CoordinatedICloudFileAccess.hash(source)
        let access = CoordinatedICloudFileAccess(items: FakeICloud())
        func publish(_ name: String, hash: String, before: @escaping @Sendable () throws -> Void = {}) throws -> Bool {
            try access.publishNew(from: source, named: name, in: cloud, outputHash: hash) { operation in
                try before()
                try operation()
            }
        }
        func text(_ name: String) throws -> String {
            String(decoding: try Data(contentsOf: cloud.appendingPathComponent(name)), as: UTF8.self)
        }

        #expect(try publish("new.apassy", hash: hash))
        #expect(try text("new.apassy") == "synthetic encrypted vault")
        #expect(try !publish("new.apassy", hash: hash))

        let other = cloud.appendingPathComponent("other.apassy")
        try Data("somebody else".utf8).write(to: other)
        #expect(try !publish("other.apassy", hash: hash))
        #expect(try text("other.apassy") == "somebody else")

        // The name is taken after the check and before the write.
        let raced = cloud.appendingPathComponent("raced.apassy")
        #expect(try !publish("raced.apassy", hash: hash) { try Data("first".utf8).write(to: raced) })
        #expect(try text("raced.apassy") == "first")

        // A link, also a broken one, is a taken name: nothing is written through it.
        let outside = root.appendingPathComponent("outside")
        try FileManager.default.createSymbolicLink(at: cloud.appendingPathComponent("link.apassy"),
                                                   withDestinationURL: outside)
        #expect(try !publish("link.apassy", hash: hash))
        #expect(!FileManager.default.fileExists(atPath: outside.path))

        // A lock before the write, or a source that changed: no file.
        #expect(throws: VaultError.self) {
            _ = try publish("locked.apassy", hash: hash) { throw VaultError(.cancelled, "The vault session changed.") }
        }
        #expect(throws: VaultError.self) { _ = try publish("damaged.apassy", hash: "0") }
        #expect(throws: VaultError.self) {
            // The source changes after its check: the half-made file goes, and only that one.
            _ = try publish("changed.apassy", hash: hash) { try Data("changed".utf8).write(to: source) }
        }
        #expect(try files(in: cloud) == ["link.apassy", "new.apassy", "other.apassy", "raced.apassy"])
    }

    @Test func resumePublicationAfterCrash() async throws {
        let root = try root()
        defer { try? FileManager.default.removeItem(at: root) }
        let cloud = root.appendingPathComponent("cloud")
        let vaultID: String
        do {
            let files = LocalICloudFiles()
            files.afterNewFile = { throw VaultError(.io, "The app ended.") }
            let phone = try service(root, "phone", files: files)
            vaultID = try await phone.createLocalVault(name: "Personal", passphrase: passphrase).id
            try await add("First", to: phone)
            #expect(await !phone.hasUnfinishedICloudSave(vaultID: vaultID))
            await #expect(throws: VaultError.self) {
                _ = try await phone.saveToICloudDrive(vaultID: vaultID, folder: cloud, passphrase: passphrase)
            }
            // The file is there, and the vault is still a local one, whole and open.
            #expect(try self.files(in: cloud) == ["Personal.apassy"])
            #expect(try await phone.info().selectedVault?.isOnlyCopy == true)
            #expect(try await phone.syncStatus().state == .off)
            try await add("After the crash", to: phone)
            try await phone.lock()
        }

        let phone = try service(root, "phone")
        #expect(await phone.hasUnfinishedICloudSave(vaultID: vaultID))
        try await phone.unlock(passphrase: passphrase, keep: false)
        // No folder: the one of the first try.
        let status = try await phone.saveToICloudDrive(vaultID: vaultID, folder: nil, passphrase: passphrase)
        #expect(status.state == .ok)
        #expect(status.message == "Saved to the iCloud file.")
        #expect(try files(in: cloud) == ["Personal.apassy"])
        #expect(try await phone.info().selectedVault?.isICloud == true)
        #expect(await !phone.hasUnfinishedICloudSave(vaultID: vaultID))
        #expect(try await phone.sync().state == .ok)

        // Another device opens the file: the same vault, with the change after the crash.
        let mac = try service(root, "mac")
        let opened = try await mac.openICloudVault(url: cloud.appendingPathComponent("Personal.apassy"),
            name: "Personal", passphrase: passphrase)
        #expect(opened.id == vaultID)
        #expect(Set(try await mac.items(archived: .no).map(\.title)) == ["First", "After the crash"])
        // Both directions from here on, with the bookmark of the first save.
        try await add("From the Mac", to: mac)
        #expect(try await mac.sync().state == .ok)
        #expect(try await phone.sync().state == .ok)
        #expect(try await phone.items(archived: .no).map(\.title).contains("From the Mac"))
    }

    @Test func aTakenNameGoesToTheNextOneAndEveryOtherFileStays() async throws {
        let root = try root()
        defer { try? FileManager.default.removeItem(at: root) }
        let cloud = root.appendingPathComponent("cloud")
        // Another vault with the same name and passphrase, and a file that is no vault.
        let other = try service(root, "other")
        let otherID = try await other.createLocalVault(name: "Personal", passphrase: passphrase).id
        _ = try await other.saveToICloudDrive(vaultID: otherID, folder: cloud, passphrase: passphrase)
        try Data("not a vault".utf8).write(to: cloud.appendingPathComponent("Personal 2.apassy"))
        let before = try ["Personal.apassy", "Personal 2.apassy"].map {
            try CoordinatedICloudFileAccess.hash(cloud.appendingPathComponent($0))
        }

        let phone = try service(root, "phone")
        let vaultID = try await phone.createLocalVault(name: "Personal", passphrase: passphrase).id
        await #expect(throws: VaultError.self) {
            _ = try await phone.saveToICloudDrive(vaultID: vaultID, folder: cloud, passphrase: "synthetic-wrong-pass")
        }
        await #expect(throws: VaultError.self) {
            _ = try await phone.saveToICloudDrive(vaultID: otherID, folder: cloud, passphrase: passphrase)
        }
        #expect(try await phone.info().selectedVault?.isOnlyCopy == true)
        _ = try await phone.saveToICloudDrive(vaultID: vaultID, folder: cloud, passphrase: passphrase)
        #expect(try files(in: cloud) == ["Personal 2.apassy", "Personal 3.apassy", "Personal.apassy"])
        #expect(try ["Personal.apassy", "Personal 2.apassy"].map {
            try CoordinatedICloudFileAccess.hash(cloud.appendingPathComponent($0))
        } == before)
    }

    @Test func onlyTheExplicitCallDeletesTheOnlyCopy() async throws {
        let root = try root()
        defer { try? FileManager.default.removeItem(at: root) }
        let phone = try service(root, "phone")
        let id = try await phone.createLocalVault(name: "Personal", passphrase: passphrase).id
        for force in [false, true] {
            do {
                _ = try await phone.removeVault(id: id, force: force)
                Issue.record("removed the only copy")
            } catch let error as VaultError { #expect(error.code == .onlyCopy) }
        }
        #expect(try await phone.info().unlocked)
        try await phone.deleteOnlyCopy(id: id)
        #expect(try await phone.info().vaults.isEmpty)
    }

    @Test func theNameOfAFileComesFromTheNameOfTheVault() {
        #expect(ICloudVaultTransfer.fileName("Personal", attempt: 1) == "Personal.apassy")
        #expect(ICloudVaultTransfer.fileName("Work/Home: a\\b", attempt: 2) == "Work-Home- a-b 2.apassy")
        #expect(ICloudVaultTransfer.fileName("..", attempt: 1) == "Vault.apassy")
    }
}
