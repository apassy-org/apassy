import Foundation
import Testing
@testable import ApassyMacKit

private let personal = "fake-Personal"
private let work = "fake-Work"

private func fixturePassphrase() -> VaultPassphrase { VaultPassphrase(FakeTransport.fixturePassphrase) }

private func filter(vault: String? = nil, folder: VaultFolderID? = nil, query: String = "") -> MultiVaultFilter {
    var filter = MultiVaultFilter()
    filter.vault = vault
    if let folder { filter.folder = folder }
    filter.query = query
    return filter
}

private struct Activate: Encodable, Sendable {
    let op = "multi_vault_activate"
    let vault: String
    var unlock_id: String?
    var passphrase: String?
}

private struct Call: Encodable, Sendable {
    let op: String
    var id: Int64?
    var revision: UInt64?
    var attempt: UInt64?
    var name: String?
    var field: String?
    var changes: [Change]?

    struct Change: Encodable, Sendable {
        let id: Int64
        let add: String
    }
}

private extension MacCore {
    func activate(_ vault: String, unlockID: String?) async throws -> MultiVaultStatus {
        try await send(Activate(vault: vault, unlock_id: unlockID))
    }

    /// Activate a vault with the unlock that the list has now.
    @discardableResult
    func activateNow(_ vault: String) async throws -> MultiVaultStatus {
        try await activate(vault, unlockID: unlockID(of: vault))
    }

    func unlockID(of vault: String) async throws -> String? {
        try await multiVaultStatus().vaults.first { $0.id == vault }?.unlockID
    }
}

@Test func theDefaultFakeKeepsItsVaultsAndListsOnlyTheActiveOne() async throws {
    let core = MacCore(transport: FakeTransport(state: .unlocked))
    let status = try await core.multiVaultStatus()
    #expect(status.vaults.map(\.name) == ["Personal", "Family"])
    #expect(status.vaults.map(\.isActive) == [true, false])
    #expect(status.vaults.map(\.isUnlocked) == [true, false])

    let list = try await core.multiVaultItems(MultiVaultFilter(), generation: 1)
    #expect(Set(list.items.map(\.id.vault)) == [personal])
    #expect(Set(list.items.map(\.id.item)) == [12, 13, 14, 15, 16, 17])
    #expect(list.folders.isEmpty && list.failures.isEmpty)
}

@Test func theFakeRefusesACombinedListWithoutAnUnlockedVault() async throws {
    let locked = MacCore(transport: FakeTransport(state: .locked))
    #expect(try await locked.multiVaultStatus().vaults.allSatisfy { !$0.isUnlocked })
    await #expect(throws: CoreError.locked) {
        try await locked.multiVaultItems(MultiVaultFilter(), generation: 1)
    }
    await #expect(throws: CoreError.locked) {
        try await locked.multiVaultUnlock("fake-Family", passphrase: fixturePassphrase())
    }
    let empty = MacCore(transport: FakeTransport())
    #expect(try await empty.multiVaultStatus().vaults.isEmpty)
    await #expect(throws: CoreError.noVault) {
        try await empty.multiVaultItems(MultiVaultFilter(), generation: 1)
    }
}

@Test func theFakeKeepsEqualItemIDsAndFolderNamesOfTwoVaultsApart() async throws {
    let core = MacCore(transport: await FakeMultiVault.transport(.unlocked))
    let list = try await core.multiVaultItems(filter(query: "github"), generation: 1)
    #expect(list.items.map(\.id) == [
        VaultItemID(vault: personal, item: 14), VaultItemID(vault: work, item: 14),
    ])
    let shared = list.folders.filter { $0.name == "Shared" }
    #expect(shared.map(\.id.vault) == [personal, work])
    #expect(list.items.map(\.folders) == shared.map { [$0.id] })
    // The count of a folder includes its subfolders and ignores the search.
    #expect(shared.map(\.count) == [1, 2])
    #expect(list.folders.first { $0.name == "Databases" }?.path == ["Shared", "Databases"])

    let folder = try #require(shared.last)
    let inFolder = try await core.multiVaultItems(filter(folder: folder.id), generation: 2)
    #expect(inFolder.items.map(\.id.item) == [14, 21])
    await #expect(throws: CoreError.notFound) {
        try await core.multiVaultItems(
            filter(folder: VaultFolderID(vault: personal, uuid: folder.id.uuid)), generation: 3
        )
    }
    await #expect(throws: CoreError.cancelled) {
        try await core.multiVaultItems(MultiVaultFilter(), generation: 1)
    }
}

@Test func aFakeDetailReadNeedsTheUnlockOfItsOwnVault() async throws {
    let core = MacCore(transport: await FakeMultiVault.transport(.unlocked))
    let vaults = try await core.multiVaultStatus().vaults
    let active = try #require(vaults.first { $0.id == personal }?.unlockID)
    let additional = try #require(vaults.first { $0.id == work }?.unlockID)
    // The menu and the combined list name the unlock of the active vault with the same text.
    #expect(try await core.vaultScope()?.unlockID == active)

    let item = VaultItemID(vault: work, item: 14)
    #expect(try await core.multiVaultItem(item, unlockID: additional).item.username == "work@example.com")
    await #expect(throws: CoreError.changed) { try await core.multiVaultItem(item, unlockID: active) }

    _ = try await core.multiVaultLock(work)
    _ = try await core.multiVaultUnlock(work, passphrase: fixturePassphrase())
    await #expect(throws: CoreError.changed) { try await core.multiVaultItem(item, unlockID: additional) }
}

@Test func theFakeChecksAnAdditionalUnlock() async throws {
    let core = MacCore(transport: await FakeMultiVault.transport(.locked))
    await #expect(throws: CoreError.wrongPassphrase) {
        try await core.multiVaultUnlock(work, passphrase: VaultPassphrase("wrong"))
    }
    await #expect(throws: CoreError.notFound) {
        try await core.multiVaultUnlock("unknown", passphrase: fixturePassphrase())
    }
    await #expect(throws: CoreError.changed) {
        try await core.multiVaultUnlock(personal, passphrase: fixturePassphrase())
    }
    let status = try await core.multiVaultUnlock(work, passphrase: fixturePassphrase())
    #expect(status.vaults.filter(\.isUnlocked).map(\.id) == [personal, work])
    #expect(status.vaults.filter(\.isActive).map(\.id) == [personal])
    await #expect(throws: CoreError.changed) {
        try await core.multiVaultUnlock(work, passphrase: fixturePassphrase())
    }
}

@Test func everyEndOfTheFakeSessionLocksTheAdditionalVaults() async throws {
    let transport = await FakeMultiVault.transport(.unlocked)
    let core = MacCore(transport: transport)
    func unlocked() async throws -> [String] {
        try await core.multiVaultStatus().vaults.filter(\.isUnlocked).map(\.id)
    }

    await transport.simulateAutoLock()
    #expect(try await unlocked().isEmpty)
    _ = try await core.unlock(passphrase: fixturePassphrase())
    #expect(try await unlocked() == [personal])

    // The core locks them before it opens the file, so also when the file is missing.
    _ = try await core.multiVaultUnlock(work, passphrase: fixturePassphrase())
    await #expect(throws: CoreError.notFound) { try await core.vaultOpen(path: "/fake/missing.apassy") }
    #expect(try await unlocked() == [personal])
}

@Test func theFakeNamesAVaultThatItCannotRead() async throws {
    let core = MacCore(transport: await FakeMultiVault.transport(.unreadable))
    let list = try await core.multiVaultItems(MultiVaultFilter(), generation: 1)
    #expect(list.failures.map(\.vault) == [work])
    #expect(Set(list.items.map(\.id.vault)) == [personal])
}

@MainActor
@Test func theFakeFoldersFollowAVaultThatBecomesActive() async throws {
    let core = MacCore(transport: await FakeMultiVault.transport(.unlocked))
    let model = SessionModel(core: core)
    await model.load()
    let list = model.multiVault
    await list.start()
    let item = VaultItemID(vault: work, item: 14)
    await list.select(item)
    guard case .additional = list.detail else {
        Issue.record("Expected the details of the additional vault")
        return
    }
    let before = list.folders.filter { $0.id.vault == work }

    // `vault_open` locks every vault, unlike `multi_vault_activate`.
    await model.open(path: "/fake/Work.apassy")
    #expect(model.session?.state == .locked)
    await model.unlock(passphrase: fixturePassphrase())
    #expect(list.activeVault?.id == work)
    #expect(list.additionalVaults.isEmpty)
    #expect(list.folders == before)
    #expect(list.selection == item)
    guard case .active(_, let details) = list.detail else {
        Issue.record("Expected the details of the active vault")
        return
    }
    #expect(details.username == "work@example.com")
}

@Test func theFakeMakesAnUnlockedVaultActiveWithoutAPassphraseAndGoesBack() async throws {
    let core = MacCore(transport: await FakeMultiVault.transport(.unlocked))
    let first = try #require(try await core.unlockID(of: personal))
    let promoted = try #require(try await core.unlockID(of: work))
    #expect(try await core.item(id: 14).username == "owner@example.com")

    let status = try await core.activate(work, unlockID: promoted)
    #expect(status.vaults.filter(\.isActive).map(\.id) == [work])
    #expect(status.vaults.filter(\.isUnlocked).map(\.id) == [personal, work])
    #expect(try await core.session().state == .unlocked)
    #expect(try await core.session().vault?.name == "Work")
    #expect(try await core.item(id: 14).username == "work@example.com")

    // The new active vault keeps its unlock ID, and the menu names the same one.
    #expect(status.vaults.first { $0.id == work }?.unlockID == promoted)
    #expect(try await core.vaultScope()?.unlockID == promoted)
    let released = try #require(status.vaults.first { $0.id == personal }?.unlockID)
    #expect(released != first && released != promoted)
    let item = VaultItemID(vault: personal, item: 14)
    #expect(try await core.multiVaultItem(item, unlockID: released).item.username == "owner@example.com")
    await #expect(throws: CoreError.changed) { try await core.multiVaultItem(item, unlockID: first) }

    let back = try await core.activate(personal, unlockID: released)
    #expect(back.vaults.filter(\.isActive).map(\.id) == [personal])
    #expect(back.vaults.first { $0.id == personal }?.unlockID == released)
    #expect(![first, promoted, released].contains(back.vaults.first { $0.id == work }?.unlockID))
    #expect(try await core.item(id: 14).username == "owner@example.com")
}

@MainActor
@Test func theModelMakesAnUnlockedFakeVaultActiveWithoutTheUnlockScreen() async throws {
    let core = MacCore(transport: await FakeMultiVault.transport(.unlocked))
    let model = SessionModel(core: core)
    await model.load()
    let list = model.multiVault
    await list.start()

    await list.makeActive(work)
    #expect(model.error == nil)
    #expect(model.session?.state == .unlocked)
    #expect(model.session?.vault?.name == "Work")
    #expect(list.activeVault?.id == work)
    #expect(list.additionalVaults.map(\.id) == [personal])
}

@Test func theFakeRefusesAStalePromotionAndChangesNothing() async throws {
    let core = MacCore(transport: await FakeMultiVault.transport(.unlocked))
    let active = try await core.unlockID(of: personal)
    let stale = try await core.unlockID(of: work)
    _ = try await core.multiVaultLock(work)
    await #expect(throws: CoreError.changed) { try await core.activate(work, unlockID: stale) }
    _ = try await core.multiVaultUnlock(work, passphrase: fixturePassphrase())
    let current = try await core.unlockID(of: work)
    #expect(current != stale)

    await #expect(throws: CoreError.changed) { try await core.activate(work, unlockID: stale) }
    await #expect(throws: CoreError.changed) { try await core.activate(personal, unlockID: active) }
    await #expect(throws: CoreError.changed) { try await core.activate("unknown", unlockID: current) }
    await #expect(throws: CoreError.invalidInput) { try await core.activate(work, unlockID: nil) }
    await #expect(throws: CoreError.invalidInput) {
        let _: MultiVaultStatus = try await core.send(Activate(vault: work, unlock_id: current, passphrase: "extra"))
    }
    #expect(try await core.unlockID(of: personal) == active)
    #expect(try await core.unlockID(of: work) == current)
    #expect(try await core.session().vault?.name == "Personal")
}

@Test func theFakeRefusesToActivateAVaultThatItCannotRead() async throws {
    let core = MacCore(transport: await FakeMultiVault.transport(.unreadable))
    await #expect(throws: CoreError.internal("Apassy could not read the folders of this vault.")) {
        try await core.activateNow(work)
    }
    #expect(try await core.session().vault?.name == "Personal")
}

@Test func oneLockEndsEveryFakeVaultAfterAPromotion() async throws {
    let core = MacCore(transport: await FakeMultiVault.transport(.unlocked))
    _ = try await core.multiVaultUnlock("fake-Family", passphrase: fixturePassphrase())
    let status = try await core.activateNow(work)
    // The other additional vault stays open too.
    #expect(status.vaults.allSatisfy { $0.isUnlocked })
    let released = status.vaults.first { $0.id == personal }?.unlockID
    let promoted = status.vaults.first { $0.id == work }?.unlockID

    _ = try await core.lock()
    #expect(try await core.multiVaultStatus().vaults.allSatisfy { !$0.isUnlocked })
    await #expect(throws: CoreError.locked) { try await core.activate(personal, unlockID: released) }

    _ = try await core.unlock(passphrase: fixturePassphrase())
    let after = try await core.multiVaultStatus().vaults
    #expect(after.filter(\.isUnlocked).map(\.id) == [work])
    #expect(after.first { $0.id == work }?.unlockID != promoted)
    await #expect(throws: CoreError.changed) { try await core.activate(personal, unlockID: released) }
}

@Test func aFakeChangeAfterAPromotionStaysInItsVault() async throws {
    let core = MacCore(transport: await FakeMultiVault.transport(.unlocked))
    let before = try await core.multiVaultItems(filter(vault: personal), generation: 1)
    try await core.activateNow(work)

    // Both vaults have item 14 and a folder "Shared".
    let folder: FolderCreated = try await core.send(Call(op: "folder_create", name: "Only at work"))
    let _: FolderChanges = try await core.send(
        Call(op: "folder_items_change", changes: [.init(id: 14, add: folder.uuid)])
    )
    let _: EmptyResult = try await core.send(Call(op: "item_archive", id: 14, revision: 3))
    #expect(try await core.item(id: 14).archived)

    // Personal is an additional vault here, and the active one after the second change.
    for generation in [UInt64(2), 3] {
        let list = try await core.multiVaultItems(filter(vault: personal), generation: generation)
        #expect(list.items == before.items)
        #expect(list.folders == before.folders)
        let changed = try await core.multiVaultItems(filter(vault: work), generation: generation)
        #expect(changed.folders.contains { $0.name == "Only at work" })
        #expect(changed.items.first { $0.id.item == 14 }?.folders.count == 2)
        if generation == 2 { try await core.activateNow(personal) }
    }
    #expect(try await core.item(id: 14).archived == false)
}

@Test func theFakeKeepsTheFixturesOfTheHomeVaultOutOfAnotherActiveVault() async throws {
    let transport = await FakeMultiVault.transport(.unlocked)
    await transport.configureAgents(.list)
    let core = MacCore(transport: transport)
    let agents: AgentList = try await core.send(Call(op: "agents"))
    let agent = try #require(agents.agents.first)
    let actions: ItemActions = try await core.send(Call(op: "item_actions", id: 12))
    #expect(!actions.answers.isEmpty)

    try await core.activateNow(work)
    let empty: AgentList = try await core.send(Call(op: "agents"))
    #expect(empty.agents.isEmpty)
    await #expect(throws: CoreError.unavailable) {
        let _: AgentRemoval = try await core.send(Call(op: "agent_remove", id: Int64(agent.id)))
    }
    // Item 12 is another credential here.
    let other: ItemActions = try await core.send(Call(op: "item_actions", id: 12))
    #expect(other.answers.isEmpty)

    try await core.activateNow(personal)
    let again: AgentList = try await core.send(Call(op: "agents"))
    #expect(again.agents.map(\.id) == agents.agents.map(\.id))
}

@Test func aFakePromotionEndsTheItemActionOfTheEarlierVault() async throws {
    let core = MacCore(transport: await FakeMultiVault.transport(.unlocked))
    let started: ItemStarted = try await core.send(Call(op: "item_reveal", id: 14))
    try await core.activateNow(work)
    await #expect(throws: CoreError.notFound) {
        let _: ItemAttempt = try await core.send(Call(op: "item_attempt", attempt: started.attempt))
    }
    try await core.activateNow(personal)
    let ended: ItemAttempt = try await core.send(Call(op: "item_attempt", attempt: started.attempt))
    #expect(ended.state == .failed)
}

@Test func theFakeHasNoTransferBetweenVaults() async throws {
    let core = MacCore(transport: await FakeMultiVault.transport(.unlocked))
    await #expect(throws: CoreError.invalidInput) {
        let _: EmptyResult = try await core.send(Call(op: "multi_vault_transfer_prepare"))
    }
}
