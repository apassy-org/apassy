import ApassyVaultKit
import Foundation
import Testing

@testable import ApassyVaultCore

/// Several open vaults over the real core (macOS slice). The rules are in the core's own tests
/// (`ios/ApassyCore/tests/multi_vault_flow.rs`); here the wire of the Swift side. Synthetic values
/// only.
@Suite struct CoreMultiVaultTests {
    private static let homePass = "synthetic-home-pass"
    private static let workPass = "synthetic-work-pass"

    private static func draft(_ title: String) -> ItemDraft {
        ItemDraft(
            title: title, kind: .login, notes: "", tags: [],
            fields: [
                .named("username", "synthetic-user", secret: false),
                .named("password", "synthetic-\(title)", secret: true),
            ])
    }

    /// Run `body` on a core with "Home" (selected, unlocked) and "Work" (closed), one login each.
    private func withTwoVaults(
        _ body: (_ core: CoreVaultService, _ home: String, _ work: String) async throws -> Void
    ) async throws {
        let dir = FileManager.default.temporaryDirectory.appending(path: "apassy-core-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let core = try CoreVaultService(dataDirectory: dir, deviceName: "Test iPhone", role: .app,
            historyKeyStore: CoreTestHistoryKeys().store)
        let home = try await core.createLocalVault(name: "Home", passphrase: Self.homePass).id
        _ = try await core.save(id: nil, revision: nil, draft: Self.draft("Home mail"))
        let work = try await core.createLocalVault(name: "Work", passphrase: Self.workPass).id
        _ = try await core.save(id: nil, revision: nil, draft: Self.draft("Work mail"))
        try await core.select(vaultID: home)
        try await core.unlock(passphrase: Self.homePass, keep: true)
        try await body(core, home, work)
        try await core.lock()
    }

    private func code(_ work: () async throws -> Void) async -> VaultError.Code? {
        do {
            try await work()
            return nil
        } catch {
            return (error as? VaultError)?.code
        }
    }

    @Test func aBoundServiceStaysWithItsVaultAfterASwitch() async throws {
        try await withTwoVaults { core, home, work in
            try await core.openAdditionalVault(id: work, passphrase: Self.workPass)
            #expect(try await core.openVaults() == OpenVaults(home: home, active: home, open: [home, work].sorted()))
            let atHome = core.bound(to: home)
            let atWork = core.bound(to: work)
            #expect(try await atWork.items(archived: .all).map(\.title) == ["Work mail"])

            try await core.activateVault(id: work)
            #expect(try await core.openVaults().active == work)
            #expect(try await core.items(archived: .all).map(\.title) == ["Work mail"])
            #expect(try await atHome.items(archived: .all).map(\.title) == ["Home mail"])
            let id = try #require(try await atHome.items(archived: .all).first?.id)
            #expect(try await atHome.reveal(id: id, field: "password") == "synthetic-Home mail")
            // The sync is of the active vault: the service of another one is refused.
            #expect(await code { _ = try await atHome.syncStatus() } == .wrongVault)
            #expect(await code { _ = try await atWork.syncStatus() } == nil)
        }
    }

    @Test func aSuspendClosesAllAndAResumeOpensHome() async throws {
        try await withTwoVaults { core, home, work in
            try await core.openAdditionalVault(id: work, passphrase: Self.workPass)
            try await core.activateVault(id: work)
            try await core.suspend()
            #expect(try await core.openVaults().open.isEmpty)
            #expect(try await core.resume())
            #expect(try await core.openVaults() == OpenVaults(home: home, active: home, open: [home]))
            let atWork = core.bound(to: work)
            #expect(await code { _ = try await atWork.items(archived: .all) } == .locked)
        }
    }

    @Test func oneVaultClosesAloneAndALocalOneDoesNotSync() async throws {
        try await withTwoVaults { core, home, work in
            #expect(await code { try await core.openAdditionalVault(id: work, passphrase: Self.homePass) }
                == .wrongPassphrase)
            try await core.openAdditionalVault(id: work, passphrase: Self.workPass)
            #expect(try await core.syncOpenVault(id: work) == OpenVaultSync(synced: false, changed: false))
            try await core.closeAdditionalVaults(id: work)
            #expect(try await core.openVaults().open == [home])
            #expect(try await core.items(archived: .all).map(\.title) == ["Home mail"])
        }
    }

    @Test func theServiceOfAVaultKeepsTheCore() async throws {
        let dir = FileManager.default.temporaryDirectory.appending(path: "apassy-core-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        func bound() async throws -> any VaultService {
            let core = try CoreVaultService(dataDirectory: dir, deviceName: "Test iPhone", role: .app,
                historyKeyStore: CoreTestHistoryKeys().store)
            let vault = try await core.createLocalVault(name: "Home", passphrase: Self.homePass)
            return core.bound(to: vault.id).bound(to: vault.id)
        }
        let service = try await bound()
        #expect(try await service.items(archived: .all).isEmpty)
    }
}
