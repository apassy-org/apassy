import ApassyVaultKit
import Foundation
import Testing

@testable import AppModels

/// "Recently used" and "Last used" follow a copy, a show, and AutoFill, without a restart.
@MainActor
@Suite("Last use")
struct LastUseTests {
    private static let openAI: UInt64 = 102

    private func opened() async -> (VaultModel, SpyVaultService) {
        let settings = makeSettings()
        settings.lockAfter = .fiveMinutes
        let spy = SpyVaultService(inner: PreviewVaultService(empty: false, unlocked: false))
        let (vault, _) = makeVault(service: spy, settings: settings)
        await vault.start()
        await vault.unlock(passphrase: PreviewVaultService.passphrase)
        return (vault, spy)
    }

    private func firstUsed(_ vault: VaultModel) -> LibraryID? { SearchRecents(vault.openLibrary).used.first?.entry.id }

    @Test("a shown secret is the last used one at once, and the screens do not load again")
    func shown() async throws {
        let (vault, _) = await opened()
        defer { vault.stopSync() }
        let detail = ItemDetailModel(id: Self.openAI, vault: vault)
        await detail.load()
        #expect(detail.usedAt == nil)
        #expect(firstUsed(vault) != .item(Self.openAI, in: previewVaultID))
        let version = vault.itemsVersion

        #expect(await vault.releaseSecret(itemID: Self.openAI, field: "token", reason: "Show") != nil)
        #expect(await waitUntil { vault.item(Self.openAI)?.usedAt != nil })
        #expect(firstUsed(vault) == .item(Self.openAI, in: previewVaultID))
        #expect(detail.usedAt == vault.item(Self.openAI)?.usedAt)
        #expect(vault.itemsVersion == version)
    }

    @Test("a lock during the read brings nothing back")
    func lockDuringTheRead() async {
        let (vault, spy) = await opened()
        let gate = VaultCallGate()
        await spy.setReadHook(.item) { await gate.wait() }
        #expect(await vault.releaseSecret(itemID: Self.openAI, field: "token", reason: "Show") != nil)
        #expect(await waitUntil { gate.isWaiting })
        await vault.lock()
        gate.release()
        try? await Task.sleep(for: .milliseconds(50))
        #expect(vault.items.isEmpty && vault.others.isEmpty)
        #expect(SearchRecents(vault.openLibrary).used.isEmpty)
    }

    @Test("AutoFill in its own process shows after the return")
    func autoFill() async throws {
        let (vault, spy) = await opened()
        defer { vault.stopSync() }
        await vault.didEnterBackground()
        // The other process opens the vault for itself.
        #expect(try await spy.resume())
        _ = try await spy.autofillCredential(id: Self.openAI)
        try await spy.suspend()

        await vault.didBecomeActive()
        #expect(await waitUntil { self.firstUsed(vault) == .item(Self.openAI, in: previewVaultID) })
    }
}
