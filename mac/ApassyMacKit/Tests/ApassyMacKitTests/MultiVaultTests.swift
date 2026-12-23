import Foundation
import Testing
@testable import ApassyMacKit

private let personalItem = VaultItemID(vault: "personal-id", item: 1)
private let workItem = VaultItemID(vault: "work-id", item: 1)

@MainActor
@Test func theCombinedListReadsNothingBeforeItsStart() async {
    let transport = TwoVaultTransport(third: false)
    let model = SessionModel(core: MacCore(transport: transport))
    await model.load()
    #expect(model.selection == 1)
    #expect(model.multiVault.items.isEmpty)
    #expect(await transport.operations.allSatisfy { !$0.hasPrefix("multi_vault") })
}

@MainActor
@Test func equalItemNumbersSelectTheItemOfTheirOwnVault() async throws {
    let (model, transport) = await startedModel()
    let list = model.multiVault
    #expect(list.items.map(\.id) == [personalItem])
    #expect(list.selection == personalItem)

    #expect(await list.unlock("work-id", passphrase: VaultPassphrase("work passphrase")))
    #expect(list.items.map(\.id) == [personalItem, workItem])
    #expect(list.additionalVaults.map(\.name) == ["Work"])
    #expect(list.selection == personalItem)

    await transport.forgetOperations()
    await list.select(workItem)
    guard case .additional(let details) = list.detail else {
        Issue.record("Expected the details of the additional vault")
        return
    }
    #expect(details.id == workItem)
    #expect(details.item.username == "work")
    // No action of the active vault has an item now, and the active vault got no read.
    #expect(model.selection == nil)
    #expect(model.selectedItem == nil)
    #expect(!model.canInteractWithDetail)
    #expect(await transport.operations == ["multi_vault_item"])

    // A reload of the active list does not select an item behind the combined list.
    await model.receiveEvent(#"{"topics":["items"]}"#)?.value
    #expect(list.selection == workItem)
    #expect(model.selection == nil)

    await list.select(personalItem)
    guard case .active(let id, let item) = list.detail else {
        Issue.record("Expected the details of the active vault")
        return
    }
    #expect(id == personalItem)
    #expect(item.username == "personal")
    #expect(model.selection == 1)
    #expect(model.canInteractWithDetail)
}

@MainActor
@Test func aCallerThatKnowsOnlyTheNumberSelectsTheActiveVault() async {
    let (model, _) = await startedModel()
    await model.multiVault.unlock("work-id", passphrase: VaultPassphrase("work passphrase"))
    await model.multiVault.select(workItem)
    await model.select(1)
    #expect(model.multiVault.selection == personalItem)
    #expect(model.selection == 1)
}

@MainActor
@Test func aLockClearsEveryVaultAndTheUnlockRestoresTheSelection() async {
    let (model, _) = await startedModel()
    let list = model.multiVault
    await list.unlock("work-id", passphrase: VaultPassphrase("work passphrase"))
    list.filter.vault = "personal-id"
    await list.filterTask?.value

    await model.lock()
    #expect(list.items.isEmpty)
    #expect(list.vaults.isEmpty)
    #expect(list.selection == nil)
    #expect(list.detail == .none)
    #expect(list.filter == MultiVaultFilter())
    await list.reload()
    #expect(list.items.isEmpty)

    await model.unlock(passphrase: VaultPassphrase("personal passphrase"))
    #expect(list.selection == personalItem)
    #expect(list.additionalVaults.isEmpty)
}

@MainActor
@Test func anUnlockThatEndsAfterALockChangesNothing() async {
    let (model, transport) = await startedModel()
    let list = model.multiVault
    await transport.holdUnlock()
    let unlock = Task { await list.unlock("work-id", passphrase: VaultPassphrase("work passphrase")) }
    await transport.waitForUnlock()
    #expect(list.unlocking == "work-id")

    await model.lock()
    #expect(list.unlocking == nil)
    await transport.releaseUnlock()
    #expect(await unlock.value == false)
    #expect(list.vaults.isEmpty)
    #expect(list.items.isEmpty)
    #expect(list.unlockError == nil)
}

@MainActor
@Test func aCancelledUnlockLeavesTheVaultLocked() async {
    let (model, transport) = await startedModel()
    let list = model.multiVault
    await transport.holdUnlock()
    let unlock = Task { await list.unlock("work-id", passphrase: VaultPassphrase("work passphrase")) }
    await transport.waitForUnlock()

    // The cancel reaches the core before the unlock, which then succeeds.
    await list.cancelUnlock()
    await transport.releaseUnlock()
    #expect(await unlock.value == false)
    #expect(list.additionalVaults.isEmpty)
    #expect(list.items.map(\.id) == [personalItem])
}

@MainActor
@Test func aWrongPassphraseStaysWithTheUnlock() async {
    let (model, _) = await startedModel()
    #expect(await model.multiVault.unlock("work-id", passphrase: VaultPassphrase("wrong")) == false)
    #expect(model.multiVault.unlockError == .wrongPassphrase)
    #expect(model.multiVault.unlocking == nil)
    #expect(model.error == nil)
    #expect(model.session?.state == .unlocked)
}

@MainActor
@Test func oneVaultLocksWithoutTheOthers() async {
    let (model, _) = await startedModel()
    let list = model.multiVault
    await list.unlock("work-id", passphrase: VaultPassphrase("work passphrase"))
    await list.select(workItem)
    list.filter.vault = "work-id"
    await list.filterTask?.value

    await list.lock("work-id")
    await list.filterTask?.value
    #expect(list.filter.vault == nil)
    #expect(list.items.map(\.id) == [personalItem])
    #expect(list.selection == personalItem)
    #expect(model.session?.state == .unlocked)
}

@MainActor
@Test func anUnlockedVaultBecomesActiveWithoutALock() async {
    let (model, transport) = await startedModel()
    let list = model.multiVault
    await list.unlock("work-id", passphrase: VaultPassphrase("work passphrase"))
    await list.select(workItem)
    let earlier = list.activeVault?.unlockID

    await transport.forgetOperations()
    await list.makeActive("work-id")
    let operations = await transport.operations
    #expect(operations.first == "multi_vault_activate")
    #expect(!operations.contains { ["lock", "vault_open", "unlock"].contains($0) })
    #expect(model.session?.state == .unlocked)
    #expect(model.session?.vault?.path == "/work")
    #expect(model.error == nil)
    #expect(list.vaults.filter(\.isActive).map(\.id) == ["work-id"])
    #expect(list.additionalVaults.map(\.id) == ["personal-id"])
    #expect(list.vault("personal-id")?.unlockID != earlier)

    // Both vaults have an item 1. The actions get the one that the owner switched for.
    #expect(list.selection == workItem)
    guard case .active(let id, let item) = list.detail else {
        Issue.record("Expected the details of the active vault")
        return
    }
    #expect(id == workItem)
    #expect(item.username == "work")
    #expect(model.selection == 1)
    #expect(model.canInteractWithDetail)

    await list.select(personalItem)
    guard case .additional(let details) = list.detail else {
        Issue.record("Expected the details of the earlier vault")
        return
    }
    #expect(details.item.username == "personal")
    #expect(model.selectedItem == nil)
}

@MainActor
@Test func aSwitchKeepsOnlyTheVaultOfTheFilter() async {
    let (model, _) = await startedModel()
    let list = model.multiVault
    await list.unlock("work-id", passphrase: VaultPassphrase("work passphrase"))
    var filter = MultiVaultFilter()
    filter.vault = "work-id"
    filter.kind = .login
    filter.query = "git"
    list.filter = filter
    await list.filterTask?.value
    await list.select(workItem)

    await list.makeActive("work-id")
    await list.filterTask?.value
    var expected = MultiVaultFilter()
    expected.vault = "work-id"
    #expect(list.filter == expected)
    #expect(list.items.map(\.id) == [workItem])
    #expect(list.selection == workItem)
}

@MainActor
@Test func aSwitchWithAnOldUnlockChangesNothing() async {
    let (model, transport) = await startedModel()
    let list = model.multiVault
    await list.unlock("work-id", passphrase: VaultPassphrase("work passphrase"))
    // The vault locked, but this list does not know it yet.
    await transport.lockWork()

    await list.makeActive("work-id")
    #expect(model.error == .changed)
    #expect(model.session?.state == .unlocked)
    #expect(model.session?.vault?.path == "/personal")
    #expect(!model.isWorking)
    #expect(list.activeVault?.id == "personal-id")
    #expect(list.additionalVaults.isEmpty)
    #expect(list.items.map(\.id) == [personalItem])
    #expect(list.selection == personalItem)
}

@MainActor
@Test func aLockedVaultBecomesActiveOnlyThroughItsUnlock() async {
    let (model, transport) = await startedModel()
    await transport.forgetOperations()
    await model.multiVault.makeActive("work-id")
    let operations = await transport.operations
    #expect(operations.first == "vault_open")
    #expect(!operations.contains("multi_vault_activate"))
    #expect(model.session?.state == .locked)
    #expect(model.session?.vault?.path == "/work")
    #expect(model.multiVault.vaults.isEmpty)
}

@MainActor
@Test(arguments: [true, false]) func aLockDuringASwitchAlwaysLocks(switches: Bool) async {
    let (model, transport) = await startedModel()
    let list = model.multiVault
    await list.unlock("work-id", passphrase: VaultPassphrase("work passphrase"))
    await transport.holdActivation(failing: !switches)
    let change = Task { await list.makeActive("work-id") }
    await transport.waitForActivation()
    #expect(model.isWorking)

    // The data hides before the switch ends.
    await model.lock()
    #expect(model.isLocking)
    #expect(model.session?.state == .locked)
    #expect(model.items.isEmpty)
    #expect(list.items.isEmpty && list.vaults.isEmpty)

    await transport.releaseActivation()
    await change.value
    #expect(await transport.operations.contains("lock"))
    #expect(model.session?.state == .locked)
    #expect(model.session?.vault?.path == (switches ? "/work" : "/personal"))
    #expect(!model.isWorking && !model.isLocking)
    #expect(list.items.isEmpty && list.vaults.isEmpty)
    #expect(list.detail == .none)
}

@MainActor
@Test func aLockAlsoRunsWhenTheSwitchWasCancelled() async {
    let (model, transport) = await startedModel()
    await model.multiVault.unlock("work-id", passphrase: VaultPassphrase("work passphrase"))
    await transport.holdActivation()
    let change = Task { await model.multiVault.makeActive("work-id") }
    await transport.waitForActivation()
    await model.lock()
    change.cancel()
    await transport.releaseActivation()
    await change.value
    #expect(await transport.isLocked)
    #expect(model.session?.state == .locked)
}

@MainActor
@Test func anUnlockThatRunsDuringASwitchChangesNothing() async {
    let (model, transport) = await startedModel(third: true)
    let list = model.multiVault
    await list.unlock("work-id", passphrase: VaultPassphrase("work passphrase"))
    await transport.holdUnlock()
    let unlock = Task { await list.unlock("third-id", passphrase: VaultPassphrase("work passphrase")) }
    await transport.waitForUnlock()

    await list.makeActive("work-id")
    #expect(list.unlocking == nil)
    await transport.releaseUnlock()
    #expect(await unlock.value == false)
    #expect(list.unlockError == nil)
    #expect(list.unlockedVaults.map(\.id) == ["personal-id", "work-id"])
}

@Test func aFolderFilterAlwaysHasItsVault() {
    var filter = MultiVaultFilter()
    filter.folder = VaultFolderID(vault: "work-id", uuid: "shared")
    #expect(filter.vault == "work-id")
    filter.vault = "personal-id"
    #expect(filter.folder == nil)
    filter.folder = VaultFolderID(vault: "work-id", uuid: "shared")
    filter.folder = nil
    #expect(filter.vault == "work-id")
}

@MainActor
private func startedModel(third: Bool = false) async -> (SessionModel, TwoVaultTransport) {
    let transport = TwoVaultTransport(third: third)
    let model = SessionModel(core: MacCore(transport: transport))
    await model.load()
    await model.multiVault.start()
    return (model, transport)
}

/// "Personal" is active at the start. Every vault has an item with the number 1 and the same name.
private actor TwoVaultTransport: CoreTransport {
    private struct Request: Decodable {
        let op: String
        let vault: String?
        let id: Int64?
        let unlock_id: String?
        let passphrase: String?
        let path: String?
    }

    /// A call that waits in the core until the test releases it.
    private struct Hold {
        private let started = AsyncStream<Void>.makeStream()
        private let resume = AsyncStream<Void>.makeStream()

        func begin() async {
            started.continuation.yield(())
            var waiting = resume.stream.makeAsyncIterator()
            _ = await waiting.next()
        }

        func waitForBegin() async {
            var waiting = started.stream.makeAsyncIterator()
            _ = await waiting.next()
        }

        func release() { resume.continuation.finish() }
    }

    nonisolated let events = AsyncStream<String> { $0.finish() }
    private(set) var operations: [String] = []
    /// In the order of the vault list.
    private let vaults: [String]
    private var active = "personal"
    /// The unlocked vaults with the number of their unlock.
    private var unlocks = ["personal": 1]
    private var lastUnlock = 1
    /// Changes when the active session ends. The core then refuses an unlock that still runs.
    private var generation = 0
    private let unlock = Hold()
    private let activation = Hold()
    private var holdsUnlock = false
    private var holdsActivation = false
    private var failsActivation = false

    init(third: Bool) {
        vaults = ["personal", "work"] + (third ? ["third"] : [])
    }

    var isLocked: Bool { unlocks.isEmpty }

    func forgetOperations() { operations = [] }
    func holdUnlock() { holdsUnlock = true }
    func waitForUnlock() async { await unlock.waitForBegin() }
    func releaseUnlock() { unlock.release() }
    func waitForActivation() async { await activation.waitForBegin() }
    func releaseActivation() { activation.release() }
    func lockWork() { unlocks["work"] = nil }

    func holdActivation(failing: Bool = false) {
        holdsActivation = true
        failsActivation = failing
    }

    func call(_ bytes: CoreRequestBytes) async throws -> String {
        let json = try bytes.consume { Data($0.dropLast()) }
        let request = try JSONDecoder().decode(Request.self, from: json)
        operations.append(request.op)
        let isUnlocked = unlocks[active] != nil
        let vault = request.vault.map { String($0.dropLast(3)) }
        switch request.op {
        case "session":
            return ok(session)
        case "lock":
            lockAll()
            return ok(session)
        case "vault_open":
            guard let name = request.path.map({ String($0.dropFirst()) }), vaults.contains(name) else {
                return failure("not_found")
            }
            lockAll()
            active = name
            return ok(session)
        case "unlock":
            open(active)
            return ok(session)
        case "vaults":
            let rows = vaults.map {
                #"{"name":"\#($0.capitalized)","path":"/\#($0)","current":\#($0 == active)}"#
            }
            return ok(#"{"vaults":[\#(rows.joined(separator: ","))],"touch_id":false}"#)
        case "items":
            return isUnlocked ? ok(#"{"items":[\#(row)]}"#) : failure("locked")
        case "item":
            return isUnlocked ? ok("{\(details(active))}") : failure("locked")
        case "multi_vault_status":
            return ok("{\(status)}")
        case "multi_vault_items":
            guard isUnlocked else { return failure("locked") }
            let shown = vaults.filter { unlocks[$0] != nil && (vault == nil || vault == $0) }
            guard !shown.isEmpty else { return failure("changed") }
            let rows = shown.map { vault in
                String(row.dropLast()) + #","vault":"\#(vault)-id","folders":["shared"]}"#
            }
            return ok(#"{\#(status),"items":[\#(rows.joined(separator: ","))],"folders":[],"failures":[]}"#)
        case "multi_vault_item":
            guard isUnlocked, let vault, vault != active, request.id == 1,
                  let unlock = unlockID(vault), request.unlock_id == unlock else { return failure("changed") }
            return ok(#"{\#(details(vault)),"vault":"\#(vault)-id","unlock_id":"\#(unlock)"}"#)
        case "multi_vault_unlock":
            let started = generation
            if holdsUnlock { await unlock.begin() }
            guard let vault, request.passphrase == "work passphrase" else { return failure("wrong_passphrase") }
            guard unlocks[active] != nil, started == generation else { return failure("cancelled") }
            open(vault)
            return ok("{\(status)}")
        case "multi_vault_activate":
            if holdsActivation { await activation.begin() }
            guard !failsActivation, let vault, vault != active, unlocks[active] != nil,
                  let unlock = unlockID(vault), request.unlock_id == unlock else { return failure("changed") }
            generation += 1
            // The earlier vault goes on in a new unlock.
            open(active)
            active = vault
            return ok("{\(status)}")
        case "multi_vault_lock":
            if let vault { unlocks[vault] = nil }
            return ok("{\(status)}")
        default:
            return failure("invalid_input")
        }
    }

    private func open(_ vault: String) {
        lastUnlock += 1
        unlocks[vault] = lastUnlock
    }

    private func lockAll() {
        generation += 1
        unlocks = [:]
    }

    private func unlockID(_ vault: String) -> String? { unlocks[vault].map { "\(vault)-\($0)" } }

    private var session: String {
        #"{"state":"\#(isLocked ? "locked" : "unlocked")","#
            + #""vault":{"name":"\#(active.capitalized)","path":"/\#(active)"},"touch_id_unlock":false}"#
    }

    private var status: String {
        let rows = vaults.map { vault in
            let unlock = unlockID(vault).map { "\"\($0)\"" } ?? "null"
            return #"{"id":"\#(vault)-id","name":"\#(vault.capitalized)","path":"/\#(vault)","#
                + #""active":\#(vault == active),"unlock_id":\#(unlock)}"#
        }
        return #""vaults":[\#(rows.joined(separator: ","))]"#
    }

    private let row = #"{"id":1,"name":"GitHub","kind":"login","service":"","project":"","revision":1}"#

    private func details(_ username: String) -> String {
        #""id":1,"name":"GitHub","kind":"login","service":"","project":"","notes":"","username":"\#(username)","#
            + #""website":"","host":"","revision":1,"archived":false,"secret_fields":[],"details":[]"#
    }

    private func ok(_ result: String) -> String { #"{"ok":true,"result":\#(result)}"# }

    private func failure(_ code: String) -> String {
        #"{"ok":false,"error":{"code":"\#(code)","message":""}}"#
    }
}
