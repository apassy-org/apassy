import ApassyVaultKit
import Foundation
import Synchronization
import Testing

@testable import AppModels

/// The vaults of the fake core: "Home", "Work", and "Side" sync through a relay, "Cloud" through
/// iCloud Drive. The rows of all four have the same IDs.
private final class FakeCore: Sendable {
    struct State {
        var vaults = [
            FakeCore.entry("home", "Home"), FakeCore.entry("work", "Work"),
            FakeCore.entry("cloud", "Cloud", iCloud: true), FakeCore.entry("side", "Side"),
        ]
        /// The vault of `phone.json`, the active one, and the open ones.
        var home = "home"
        var active = "home"
        var open: Set<String> = []
        var rows: [String: [ItemRow]] = [:]
        /// The calls that a test looks at, in order.
        var log: [String] = []
        /// The vaults whose sync fails.
        var offline: Set<String> = []
        var hooks: [String: @Sendable () async -> Void] = [:]
    }

    let state = Mutex(State())

    init() {
        state.withLock { state in
            for vault in state.vaults {
                state.rows[vault.id] = [makeRow(1, "\(vault.name) mail"), makeRow(2, "\(vault.name) bank")]
            }
        }
    }

    static func entry(_ id: String, _ name: String, iCloud: Bool = false) -> VaultEntry {
        VaultEntry(
            id: id, name: name, relayURL: iCloud ? nil : "https://relay.example", teamID: nil, deviceID: nil,
            addedAt: 0, syncSource: iCloud ? "icloud" : nil)
    }

    /// The passphrase of a vault.
    static func passphrase(_ id: String) -> String { "synthetic \(id) passphrase" }

    var open: Set<String> { state.withLock { $0.open } }
    var log: [String] { state.withLock { $0.log } }
    func clearLog() { state.withLock { $0.log = [] } }
    func setOffline(_ ids: Set<String>) { state.withLock { $0.offline = ids } }
    func rows(_ id: String) -> [ItemRow] { state.withLock { $0.rows[id] ?? [] } }

    /// Run `hook` in the call `name` once, before it answers.
    func hold(_ name: String, _ hook: @escaping @Sendable () async -> Void) {
        state.withLock { $0.hooks[name] = hook }
    }

    func reach(_ name: String) async {
        let hook = state.withLock { state in
            state.log.append(name)
            return state.hooks.removeValue(forKey: name)
        }
        await hook?()
    }
}

/// A service with several open vaults, for one vault or for the active one. The calls that these
/// tests do not need answer `unsupported`.
private struct FakeVaultService: VaultService {
    let core: FakeCore
    var vaultID: String?

    private var missing: VaultError { VaultError(.unsupported, "Not in this fake.") }

    /// The vault of an item call: open, or `locked`.
    private func target() throws -> String {
        try core.state.withLock { state in
            let id = vaultID ?? state.active
            guard state.open.contains(id) else { throw VaultError(.locked, "The vault is locked.") }
            return id
        }
    }

    /// The vault of a call for the active one.
    private func activeTarget() throws -> String {
        let id = try target()
        guard core.state.withLock({ $0.active }) == id else {
            throw VaultError(.wrongVault, "Another vault is active now.")
        }
        return id
    }

    private func close(_ state: inout FakeCore.State) {
        state.open = []
        state.active = state.home
    }

    // Several open vaults
    func openVaults() async throws -> OpenVaults {
        core.state.withLock { OpenVaults(home: $0.home, active: $0.active, open: $0.open.sorted()) }
    }
    func openAdditionalVault(id: String, passphrase: String) async throws {
        await core.reach("open:\(id)")
        try core.state.withLock { state in
            guard !state.open.isEmpty else { throw VaultError(.locked, "The vault is locked.") }
            guard passphrase == FakeCore.passphrase(id) else {
                throw VaultError(.wrongPassphrase, "The passphrase does not open this vault.")
            }
            state.open.insert(id)
        }
    }
    func activateVault(id: String) async throws {
        await core.reach("activate:\(id)")
        try core.state.withLock { state in
            guard state.open.contains(id) else { throw VaultError(.locked, "The vault is locked.") }
            state.active = id
        }
    }
    func closeAdditionalVaults(id: String?) async throws {
        core.state.withLock { state in
            state.log.append("close:\(id ?? "all")")
            if id == nil || id == state.active { state.active = state.home }
            state.open = state.open.filter { $0 == state.home || (id != nil && $0 != id) }
        }
    }
    func syncOpenVault(id: String) async throws -> OpenVaultSync {
        if id == "cloud" { return OpenVaultSync(synced: false, changed: false) }
        try await push(id)
        return OpenVaultSync(synced: true, changed: false)
    }
    func bound(to vaultID: String) -> any VaultService { FakeVaultService(core: core, vaultID: vaultID) }

    // 5.1
    func info() async throws -> CoreInfo {
        core.state.withLock { state in
            CoreInfo(
                vaults: state.vaults, selected: state.active, unlocked: state.open.contains(state.active), join: nil,
                schema: 1, version: "test")
        }
    }
    func select(vaultID: String) async throws {
        core.state.withLock { state in
            state.home = vaultID
            close(&state)
        }
    }
    func unlock(passphrase: String, keep: Bool) async throws {
        try core.state.withLock { state in
            close(&state)
            guard passphrase == FakeCore.passphrase(state.home) else {
                throw VaultError(.wrongPassphrase, "The passphrase does not open this vault.")
            }
            state.open = [state.home]
        }
    }
    func lock() async throws { core.state.withLock { close(&$0) } }
    func suspend() async throws { core.state.withLock { close(&$0) } }
    func resume() async throws -> Bool {
        core.state.withLock { $0.open = [$0.home] }
        return true
    }
    func checkPassphrase(_ passphrase: String) async throws -> Bool { false }
    func createLocalVault(name: String, passphrase: String) async throws -> VaultEntry { throw missing }
    func removeVault(id: String, force: Bool) async throws -> Bool { throw missing }

    // 5.3
    func items(archived: ArchiveFilter) async throws -> [ItemRow] {
        let id = try target()
        let rows = core.rows(id)
        await core.reach("items:\(id)")
        return rows
    }
    func archive(id: UInt64, archived: Bool) async throws {
        let vault = try target()
        await core.reach("archive:\(vault)")
        core.state.withLock { state in
            state.rows[vault] = state.rows[vault]?.map { row in
                var row = row
                if row.id == id { row.archived = archived }
                return row
            }
        }
    }
    func reveal(id: UInt64, field: String) async throws -> String {
        let vault = try target()
        await core.reach("reveal:\(vault)")
        core.state.withLock { state in
            state.rows[vault] = state.rows[vault]?.map { row in
                var row = row
                if row.id == id { row.usedAt = 100 }
                return row
            }
        }
        return "synthetic-\(vault)-value"
    }
    func folders() async throws -> [Folder] {
        let id = try target()
        return [Folder(uuid: "top", parent: nil, name: "\(id) folder", position: 0, count: 0)]
    }
    func watchtower() async throws -> WatchtowerReport {
        _ = try target()
        return WatchtowerReport(weak: [], reused: [], old: [], conflicts: [], checked: 0)
    }
    func identitySet() async throws -> IdentitySet {
        _ = try target()
        return IdentitySet(passwords: [], passkeys: [])
    }

    // 5.5
    private func push(_ id: String) async throws {
        await core.reach("sync:\(id)")
        if core.state.withLock({ $0.offline.contains(id) }) {
            throw VaultError(.relayUnreachable, "The relay does not answer.")
        }
    }
    func sync() async throws -> SyncStatus {
        try await push(try activeTarget())
        return try await syncStatus()
    }
    func syncStatus() async throws -> SyncStatus {
        _ = try activeTarget()
        return SyncStatus(
            enabled: true, state: .ok, message: "Up to date.", version: 1, lastSyncAt: 1, pushed: false, merged: nil)
    }
    func syncWait(timeout: Int) async throws -> Bool {
        _ = try activeTarget()
        try? await Task.sleep(for: .milliseconds(20))
        return false
    }

    func item(id: UInt64) async throws -> ItemDetail {
        let vault = try target()
        guard let row = core.rows(vault).first(where: { $0.id == id }) else { throw missing }
        await core.reach("item:\(vault)")
        return ItemDetail(row: row, notes: "", fields: [])
    }

    // Not needed here.
    func totp(id: UInt64, field: String) async throws -> TotpCode { throw missing }
    func history(id: UInt64) async throws -> [ItemEvent] { throw missing }
    func save(id: UInt64?, revision: UInt64?, draft: ItemDraft) async throws -> SavedItem { throw missing }
    func delete(id: UInt64, revision: UInt64) async throws { throw missing }
    func generate(_ options: GeneratorOptions) async throws -> GeneratedPassword { throw missing }
    func strength(_ value: String) async throws -> Strength { throw missing }
    func takeNewPassphrase(_ passphrase: String) async throws -> PassphraseChange { throw missing }
    func useRelayCopy() async throws -> SyncStatus { throw missing }
    func devices() async throws -> [RelayDevice] { throw missing }
    func joinStart(link: String, deviceName: String, answerKey: Data?) async throws -> JoinInfo { throw missing }
    func joinPoll() async throws -> JoinInfo { throw missing }
    func joinCancel() async throws { throw missing }
    func joinFinish(passphrase: String) async throws -> VaultEntry { throw missing }
    func autofillList(domains: [String]) async throws -> AutofillList { throw missing }
    func autofillCredential(id: UInt64) async throws -> FillCredential { throw missing }
    func credentialIdentities() async throws -> [CredentialIdentity] { throw missing }
}

@MainActor
@Suite("Several open vaults")
struct MultiVaultModelTests {
    private let core = FakeCore()
    private let store = MemoryPassphraseStore()
    private let settings = makeSettings()

    /// A model with "Home" unlocked, and the vaults of `also` open beside it.
    private func opened(
        _ also: [String] = []
    ) async -> (VaultModel, VaultRecorder) {
        settings.lockAfter = .fiveMinutes
        let service = FakeVaultService(core: core)
        let recorder = VaultRecorder()
        var hooks = VaultModel.Hooks()
        hooks.replaceIdentities = { [recorder] _, vaultID in recorder.replacedIdentities.append(vaultID) }
        var timing = VaultModel.Timing()
        timing.waitTimeout = 1
        timing.firstBackoff = .milliseconds(10)
        timing.maxBackoff = .milliseconds(40)
        timing.saveDebounce = .milliseconds(30)
        let vault = VaultModel(
            service: service, settings: settings, gate: OwnerGate(check: ScriptedOwnerCheck(), service: service),
            passphraseStore: store, hooks: hooks, timing: timing)
        await vault.start()
        await vault.unlock(passphrase: FakeCore.passphrase("home"))
        for id in also {
            #expect(await vault.openVault(id, passphrase: FakeCore.passphrase(id)) == .opened)
        }
        return (vault, recorder)
    }

    /// Wait until `condition` holds; the caller checks the state after it.
    private func wait(until condition: () -> Bool) async {
        for _ in 0..<400 where !condition() { try? await Task.sleep(for: .milliseconds(5)) }
    }

    // MARK: Open and list

    @Test("another vault opens beside the active one; rows with the same ID keep their vault")
    func open() async {
        let (vault, recorder) = await opened(["work"])
        #expect(vault.openVaults.map(\.id) == ["home", "work"])
        #expect(vault.vault?.id == "home")
        #expect(vault.item(.item(1, in: "home"))?.title == "Home mail")
        #expect(vault.item(.item(1, in: "work"))?.title == "Work mail")
        #expect(vault.openVaults.last?.folders.map(\.name) == ["work folder"])
        #expect(Set(recorder.replacedIdentities) == ["home"])
        #expect(vault.canCloseVault("work") && !vault.canCloseVault("home"))
    }

    @Test("the filter changes what shows, and nothing else")
    func filter() async {
        let (vault, _) = await opened(["work"])
        vault.vaultFilter = .vault("work")
        #expect(vault.visibleVaults.map(\.id) == ["work"])
        #expect(vault.openVaults.count == 2)
        #expect(vault.vault?.id == "home")
        await vault.closeVault("work")
        #expect(vault.vaultFilter == .all)
    }

    @Test("a wrong passphrase opens nothing, and without Face ID the vault asks for one")
    func wrongPassphrase() async {
        let (vault, _) = await opened()
        #expect(await vault.openVault("work") == .needsPassphrase)
        #expect(await vault.openVault("work", passphrase: "") == .failed("Type the passphrase."))
        #expect(
            await vault.openVault("work", passphrase: "wrong") == .failed("The passphrase does not open this vault."))
        #expect(vault.openVaults.map(\.id) == ["home"])
        #expect(core.open == ["home"])
    }

    @Test("Face ID opens a vault with its stored passphrase; an old one is replaced by the typed one")
    func faceID() async throws {
        settings.setFaceIDUnlock(true, vaultID: "work")
        try store.save("an old passphrase", vaultID: "work")
        let (vault, _) = await opened()
        #expect(await vault.openVault("work") == .needsPassphrase)
        #expect(await vault.openVault("work", passphrase: FakeCore.passphrase("work")) == .opened)
        #expect(store.stored(vaultID: "work") == FakeCore.passphrase("work"))
        await vault.closeVault("work")
        #expect(await vault.openVault("work") == .opened)
        #expect(store.prompts.count == 2)
    }

    // MARK: The active vault

    @Test("a switch changes places; the home vault stays that of the lock screen and of AutoFill")
    func activate() async throws {
        let (vault, recorder) = await opened(["work"])
        let session = try #require(vault.currentSession)
        let atHome = vault.service
        #expect(await vault.activateVault("work"))
        #expect(vault.vault?.id == "work")
        #expect(vault.homeVaultID == "home")
        #expect(vault.items.map(\.title) == ["Work mail", "Work bank"])
        #expect(vault.others["home"]?.items.first?.title == "Home mail")
        #expect(!vault.isOpen(session))
        #expect(try await atHome.items(archived: .all).first?.title == "Home mail")
        await vault.reloadAndPublish()
        #expect(Set(recorder.replacedIdentities) == ["home"])
        #expect(await !vault.activateVault("cloud"))
        #expect(vault.vault?.id == "work")
    }

    @Test("a change names its vault: the same ID in the active vault stays")
    func changeInAnotherVault() async throws {
        let (vault, _) = await opened(["work"])
        let row = try #require(vault.item(.item(1, in: "work")))
        await vault.setArchived(row, true, in: "work")
        #expect(core.rows("work").first?.archived == true)
        #expect(core.rows("home").first?.archived == false)
        #expect(vault.item(.item(1, in: "work"))?.archived == true)
        #expect(vault.item(1)?.archived == false)
        await vault.setArchived(row, true, in: "cloud")
        #expect(vault.alert != nil)
        #expect(vault.isUnlocked)
    }

    @Test("only a change that its vault shows is called archived or restored")
    func archiveNote() async throws {
        let (vault, _) = await opened(["work"])
        let row = try #require(vault.item(.item(1, in: "work")))
        // A vault that is not open refuses: there is an alert, and no note.
        #expect(await vault.archiveNote(row, archived: true, in: "cloud") == nil)
        #expect(vault.alert != nil)
        let archived = await vault.archiveNote(row, archived: true, in: "work")
        #expect(archived?.hasPrefix("“Work mail” archived in ") == true)
        #expect(archived?.hasSuffix(". Find it in Folders and tools.") == true)
        #expect(vault.item(1)?.archived == false)
        // Nothing changed: nothing to say.
        #expect(await vault.archiveNote(row, archived: true, in: "work") == nil)
        #expect(await vault.archiveNote(row, archived: false, in: "work")?.hasPrefix("“Work mail” restored in ") == true)
        #expect(vault.item(.item(1, in: "work"))?.archived == false)
    }

    @Test("a change that ends after a switch reloads the vault that it was made in")
    func changeDuringASwitch() async throws {
        let (vault, _) = await opened(["work"])
        let row = try #require(vault.item(1))
        let gate = VaultCallGate()
        core.hold("archive:home") { await gate.wait() }
        let change = Task { await vault.setArchived(row, true) }
        await wait { gate.isWaiting }
        #expect(await vault.activateVault("work"))
        gate.release()
        await change.value
        #expect(core.rows("work").first?.archived == false)
        #expect(vault.items.map(\.title) == ["Work mail", "Work bank"])
        #expect(vault.item(.item(1, in: "home"))?.archived == true)
    }

    @Test("a secret that arrives after a switch never shows")
    func secretDuringASwitch() async {
        let (vault, _) = await opened(["work"])
        let gate = VaultCallGate()
        core.hold("reveal:home") { await gate.wait() }
        let reveal = Task { await vault.releaseSecret(itemID: 1, field: "password", reason: "Show it") }
        await wait { gate.isWaiting }
        #expect(await vault.activateVault("work"))
        gate.release()
        #expect(await reveal.value == nil)
    }

    @Test("the use of a secret stays with its vault, also after a switch")
    func lastUseAfterASwitch() async {
        let (vault, _) = await opened(["work"])
        let gate = VaultCallGate()
        core.hold("item:home") { await gate.wait() }
        #expect(await vault.releaseSecret(itemID: 1, field: "password", reason: "Show it") != nil)
        await wait { gate.isWaiting }
        #expect(await vault.activateVault("work"))
        gate.release()
        await wait { vault.item(.item(1, in: "home"))?.usedAt == 100 }
        #expect(SearchRecents(vault.openLibrary).used.map(\.entry.id) == [.item(1, in: "home")])
    }

    @Test("a vault that closes during the read of the last use does not come back")
    func lastUseOfAClosedVault() async {
        let (vault, _) = await opened(["work"])
        #expect(await vault.activateVault("work"))
        let gate = VaultCallGate()
        core.hold("item:work") { await gate.wait() }
        #expect(await vault.releaseSecret(itemID: 1, field: "password", reason: "Show it") != nil)
        await wait { gate.isWaiting }
        await vault.closeVault("work")
        gate.release()
        try? await Task.sleep(for: .milliseconds(50))
        #expect(vault.openVaults.map(\.id) == ["home"])
        #expect(SearchRecents(vault.openLibrary).used.isEmpty)
    }

    @Test("a switch that the core refuses leaves the active vault")
    func refusedSwitch() async {
        let (vault, _) = await opened(["work"])
        // The core lost the vault: nothing may show as active that is not.
        core.state.withLock { $0.open = ["home"] }
        #expect(await !vault.activateVault("work"))
        #expect(vault.vault?.id == "home")
        #expect(!vault.isActivating)
    }

    // MARK: Everything closes

    @Test("a lock closes every vault and shows the lock screen of the home vault")
    func lock() async {
        let (vault, _) = await opened(["work"])
        await vault.activateVault("work")
        vault.vaultFilter = .vault("work")
        await vault.lock()
        #expect(!vault.isUnlocked)
        #expect(vault.vault?.id == "home")
        #expect(vault.openVaults.isEmpty && vault.others.isEmpty && vault.items.isEmpty)
        #expect(vault.vaultFilter == .all)
        #expect(core.open.isEmpty)
    }

    @Test("the background drops the other vaults at once, and the return opens the home vault only")
    func background() async {
        let (vault, _) = await opened(["work"])
        await vault.activateVault("work")
        vault.enterBackground()
        #expect(vault.vault?.id == "home")
        #expect(vault.others.isEmpty && vault.items.isEmpty)
        await vault.settle()
        #expect(core.open.isEmpty)
        await vault.didBecomeActive()
        #expect(vault.isUnlocked)
        #expect(vault.openVaults.map(\.id) == ["home"])
        #expect(vault.items.first?.title == "Home mail")
    }

    @Test("a return before the background closed anything closes the other vaults all the same")
    func quickReturn() async {
        let (vault, _) = await opened(["work"])
        await vault.activateVault("work")
        vault.enterBackground()
        vault.enterForeground()
        await vault.settle()
        #expect(core.open == ["home"])
        #expect(vault.isUnlocked)
        #expect(vault.openVaults.map(\.id) == ["home"])
        #expect(vault.items.first?.title == "Home mail")
    }

    @Test("a vault that opens while the app leaves does not show")
    func opensWhileAway() async {
        let (vault, _) = await opened()
        let gate = VaultCallGate()
        core.hold("items:work") { await gate.wait() }
        let opening = Task { await vault.openVault("work", passphrase: FakeCore.passphrase("work")) }
        await wait { gate.isWaiting }
        await vault.didEnterBackground()
        gate.release()
        #expect(await opening.value == .cancelled)
        #expect(vault.others.isEmpty)
        #expect(core.open.isEmpty)
    }

    @Test("one vault closes alone; the home vault is active after it")
    func closeOne() async {
        let (vault, _) = await opened(["work"])
        await vault.activateVault("work")
        await vault.closeVault("home")
        #expect(vault.openVaults.count == 2)
        await vault.closeVault("work")
        #expect(vault.vault?.id == "home")
        #expect(vault.openVaults.map(\.id) == ["home"])
        #expect(core.open == ["home"])
    }

    // MARK: The sync around a transfer

    @Test("no automatic sync runs in the pause, and every open vault syncs after it")
    func pause() async throws {
        let (vault, _) = await opened(["work"])
        try await vault.beginTransferSyncPause()
        core.clearLog()
        await vault.syncNow()
        await vault.refreshOpenVaults()
        vault.scheduleSync()
        try await Task.sleep(for: .milliseconds(80))
        #expect(!core.log.contains { $0.hasPrefix("sync:") })
        #expect(await !vault.activateVault("work"))
        await #expect(throws: VaultError.self) { try await vault.beginTransferSyncPause() }

        try await vault.syncForTransfer("work")
        try await vault.syncForTransfer("home")
        #expect(core.log.filter { $0.hasPrefix("sync:") } == ["sync:work", "sync:home"])
        core.clearLog()
        vault.endTransferSyncPause()
        #expect(!vault.isSyncPaused)
        await wait { core.log.contains("sync:home") && core.log.contains("sync:work") }
        #expect(core.log.contains("sync:home") && core.log.contains("sync:work"))
    }

    private func syncs(_ id: String) -> Int { core.log.filter { $0 == "sync:\(id)" }.count }

    /// A move from "Home" to "Work" that is saved here while "Work" is offline, after its pause.
    private func moveOffline(_ vault: VaultModel) async throws {
        try await vault.beginTransferSyncPause()
        _ = try vault.holdTransferSource("home", until: "work")
        core.setOffline(["work"])
        core.clearLog()
        await #expect(throws: VaultError.self) { try await vault.syncForTransfer("work") }
        vault.endTransferSyncPause()
    }

    @Test("the source stays held while the destination is offline; the other vaults sync")
    func offlineDestination() async throws {
        let (vault, _) = await opened(["work", "side"])
        try await vault.beginTransferSyncPause()
        _ = try vault.holdTransferSource("home", until: "work")
        core.setOffline(["work"])
        core.clearLog()
        #expect(vault.transferSyncFailure == nil)
        do {
            try await vault.syncForTransfer("work")
            Issue.record("an offline vault synced")
        } catch let error as VaultError {
            #expect(error.code == .relayUnreachable)
            #expect(error.message.contains("“Work” is not synced yet. The relay does not answer."))
        }
        await #expect(throws: VaultError.self) { try await vault.syncForTransfer("home") }
        #expect(core.log.filter { $0.hasPrefix("sync:") } == ["sync:work"])

        vault.endTransferSyncPause()
        await wait { syncs("side") > 0 && syncs("work") > 1 }
        #expect(syncs("side") > 0)
        // No path of a normal sync sends the source.
        vault.startSync()
        vault.scheduleSync()
        await vault.syncNow()
        await vault.refreshOpenVaults()
        try await Task.sleep(for: .milliseconds(80))
        #expect(await vault.activateVault("side"))
        await vault.refreshOpenVaults()
        #expect(syncs("home") == 0)
        #expect(vault.transferSyncFailure?.vaultID == "work")
        #expect(vault.transferSyncFailure?.waitingVaultName == "Home")

        core.setOffline([])
        await vault.retryTransferSync()
        #expect(vault.transferSyncFailure == nil)
        #expect(!vault.isSyncHeld("home"))
        await wait { syncs("home") > 0 }
        #expect(syncs("home") > 0)
    }

    @Test("a destination that does not answer holds the source only")
    func silentDestination() async throws {
        let (vault, _) = await opened(["work", "side"])
        try await vault.beginTransferSyncPause()
        _ = try vault.holdTransferSource("home", until: "work")
        core.setOffline(["work"])
        await #expect(throws: VaultError.self) { try await vault.syncForTransfer("work") }
        let gate = VaultCallGate()
        core.hold("sync:work") { await gate.wait() }
        core.clearLog()
        vault.endTransferSyncPause()
        #expect(!vault.isSyncPaused)
        await wait { gate.isWaiting && syncs("side") > 0 }
        #expect(gate.isWaiting)
        #expect(syncs("side") > 0)
        #expect(syncs("home") == 0)
        gate.release()
    }

    @Test("a lock and the background keep the hold; the source follows once the destination synced")
    func holdThroughALock() async throws {
        let (vault, _) = await opened(["work"])
        try await moveOffline(vault)
        await vault.lock()
        #expect(vault.transferSyncFailure == nil)
        core.setOffline([])
        core.clearLog()
        await vault.unlock(passphrase: FakeCore.passphrase("home"))
        #expect(vault.transferSyncFailure?.needsUnlock == true)
        await vault.didEnterBackground()
        await vault.didBecomeActive()
        await vault.syncNow()
        try await Task.sleep(for: .milliseconds(80))
        #expect(syncs("home") == 0)
        #expect(vault.isSyncHeld("home"))

        #expect(await vault.openVault("work", passphrase: FakeCore.passphrase("work")) == .opened)
        await wait { syncs("home") > 0 }
        #expect(core.log.filter { $0.hasPrefix("sync:") }.prefix(2) == ["sync:work", "sync:home"])
        #expect(vault.transferSyncFailure == nil)
    }

    @Test("a move that changed nothing leaves no hold")
    func droppedHold() async throws {
        let (vault, _) = await opened(["work"])
        try await vault.beginTransferSyncPause()
        let drop = try vault.holdTransferSource("home", until: "work")
        #expect(vault.isSyncHeld("home"))
        drop()
        #expect(!vault.isSyncHeld("home"))
        core.clearLog()
        vault.endTransferSyncPause()
        await wait { syncs("home") > 0 }
        #expect(syncs("home") > 0)
        #expect(vault.transferSyncFailure == nil)
    }

    @Test("two vaults never wait for each other, and the same move can be finished")
    func oppositeMove() async throws {
        let (vault, _) = await opened(["work", "side"])
        try await moveOffline(vault)
        try await vault.beginTransferSyncPause()
        #expect(throws: VaultError.self) { _ = try vault.holdTransferSource("work", until: "home") }
        #expect(throws: VaultError.self) { _ = try vault.holdTransferSource("work", until: "side") }
        #expect(throws: VaultError.self) { _ = try vault.holdTransferSource("side", until: "home") }
        let drop = try vault.holdTransferSource("home", until: "work")
        drop()
        // The hold of the first move is still there.
        #expect(vault.isSyncHeld("home"))
        vault.endTransferSyncPause()
    }

    @Test("a held source takes no new passphrase, and the unsynced copy cannot be thrown away")
    func ownerActionsDuringAHold() async throws {
        let (vault, _) = await opened(["work"])
        try await moveOffline(vault)
        await expectBusy { try await vault.takeNewPassphrase("synthetic") }
        await expectBusy { try await vault.useRelayCopy() }
        #expect(await vault.activateVault("work"))
        await expectBusy { try await vault.useRelayCopy() }
        await expectBusy { try await vault.removeVault(force: true) }
        #expect(vault.isUnlocked)
    }

    private func expectBusy(_ work: () async throws -> Void) async {
        do {
            try await work()
            Issue.record("a hold did not stop it")
        } catch {
            #expect((error as? VaultError)?.code == .busy)
        }
    }

    @Test("a vault in iCloud Drive that is not active cannot sync for a transfer, and says so")
    func iCloudDestination() async throws {
        let (vault, _) = await opened(["cloud"])
        #expect(!vault.canSyncForTransfer("cloud"))
        #expect(vault.canSyncForTransfer("home"))
        try await vault.beginTransferSyncPause()
        await #expect(throws: VaultError.self) { try await vault.syncForTransfer("cloud") }
        #expect(vault.transferSyncFailure?.vaultName == "Cloud")
        vault.endTransferSyncPause()
    }

    @Test("a lock ends the right of a transfer to sync, also after a new unlock")
    func lockInThePause() async throws {
        let (vault, _) = await opened(["work"])
        try await vault.beginTransferSyncPause()
        await vault.lock()
        await vault.unlock(passphrase: FakeCore.passphrase("home"))
        core.clearLog()
        await #expect(throws: VaultError.self) { try await vault.syncForTransfer("home") }
        #expect(!core.log.contains("sync:home"))
        vault.endTransferSyncPause()
        await wait { core.log.contains("sync:home") }
        #expect(core.log.contains("sync:home"))
    }
}
