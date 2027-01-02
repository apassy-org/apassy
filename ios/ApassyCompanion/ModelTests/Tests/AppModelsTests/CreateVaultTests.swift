import ApassyVaultDemo
import ApassyVaultKit
import Foundation
import Testing

@testable import AppModels

/// A vault that this iPhone makes: the flow, its first iCloud file, and its deletion.
@MainActor
@Suite("Create a vault")
struct CreateVaultTests {
    static let passphrase = PreviewVaultService.passphrase

    @MainActor
    final class Fixture {
        let service: SpyVaultService
        let store = MemoryPassphraseStore()
        let settings = makeSettings()
        var finished: [VaultEntry] = []
        var cancelled = 0
        var model: ICloudVaultModel!

        init(biometry: Biometry = .faceID, service: SpyVaultService? = nil) {
            self.service = service ?? SpyVaultService(inner: PreviewVaultService(empty: true))
            model = ICloudVaultModel(
                origin: .new, service: self.service, passphraseStore: store, settings: settings, biometry: biometry,
                onFinished: { [unowned self] in finished.append($0) },
                onCancel: { [unowned self] in cancelled += 1 })
        }

        func create() async {
            await model.create(name: "Personal", passphrase: passphrase, repeated: passphrase)
        }

        func vaults() async throws -> [VaultEntry] { try await service.info().vaults }
    }

    @Test func eachMistakeBelongsToItsField() {
        let long = Self.passphrase
        func field(_ name: String, _ first: String, _ second: String) -> ICloudVaultModel.Field? {
            ICloudVaultModel.problemField(name: name, passphrase: first, repeated: second)
        }
        #expect(field(" ", "short", "other") == .name)
        #expect(field("Personal", "short", "short") == .passphrase)
        #expect(field("Personal", "short", "other") == .passphrase)
        #expect(field("Personal", long, long + "x") == .repeated)
        #expect(field("Personal", long, long) == nil)
    }

    @Test func theFormHasTheRulesOfTheCore() async throws {
        let long = Self.passphrase
        func problem(_ name: String, _ first: String, _ second: String) -> Bool {
            ICloudVaultModel.problem(name: name, passphrase: first, repeated: second) != nil
        }
        #expect(problem("  ", long, long))
        #expect(problem(String(repeating: "x", count: 41), long, long))
        #expect(problem("a\nb", long, long))
        #expect(problem("Personal", "short", "short"))
        #expect(problem("Personal", long, long + "x"))
        #expect(!problem(" " + String(repeating: "ż", count: 40) + " ", long, long))
        // The rule counts bytes: six letters of two bytes are twelve.
        #expect(!problem("Personal", "żżżżżż", "żżżżżż"))
        #expect(problem("Personal", "żżżżż", "żżżżż"))

        let f = Fixture()
        await f.model.create(name: "Personal", passphrase: long, repeated: "something else")
        #expect(f.model.step == .create)
        #expect(f.model.message != nil)
        #expect(f.service.creations.isEmpty)
    }

    @Test func createLifecycle() async throws {
        let f = Fixture()
        await f.create()
        guard case .faceID(let entry) = f.model.step else {
            Issue.record("No Face ID offer")
            return
        }
        #expect(entry.isOnlyCopy)
        #expect(!f.model.canCancelSetup)
        // A new vault never goes with a cancel.
        await f.model.cancel()
        #expect(try await f.vaults().map(\.id) == [entry.id])
        #expect(f.cancelled == 0)

        // The background drops the passphrase and closes the vault.
        f.model.enterBackground()
        #expect(f.model.step == .done(entry))
        for _ in 0..<50 where try await f.service.coreUnlocked() {
            try await Task.sleep(for: .milliseconds(5))
        }
        #expect(try await !f.service.coreUnlocked())
        f.model.enterForeground()
        f.model.turnOnFaceID()
        #expect(f.store.stored(vaultID: entry.id) == nil)

        // The copy: a failure keeps the vault local, and the typed passphrase opens it again.
        f.model.complete()
        #expect(f.finished.isEmpty)
        let copy = try #require(f.model.copy)
        let folder = URL(fileURLWithPath: "/iCloud/Apassy")
        f.service.saveError = VaultError(.io, "iCloud is not available.")
        await copy.save(folder: folder, passphrase: Self.passphrase)
        #expect(!copy.isSaved && copy.canContinue)
        #expect(copy.message == "iCloud is not available.")
        #expect(try await f.vaults().first?.isOnlyCopy == true)
        f.service.saveError = nil
        await copy.save(folder: nil, passphrase: Self.passphrase)
        #expect(copy.isSaved)
        #expect(f.service.savedFolders == [folder, nil])
        #expect(try await f.vaults().first?.isICloud == true)
        f.model.finishCopy()
        f.model.finishCopy()
        #expect(f.finished.map(\.id) == [entry.id])
    }

    @Test func faceIDStoresThePassphraseOnlyAfterTheChoice() async throws {
        let f = Fixture()
        await f.create()
        guard case .faceID(let entry) = f.model.step else {
            Issue.record("No Face ID offer")
            return
        }
        #expect(f.store.stored(vaultID: entry.id) == nil)
        f.model.turnOnFaceID()
        #expect(f.store.stored(vaultID: entry.id) == Self.passphrase)
    }

    @Test func cancelAndBackgroundDuringTheCreation() async throws {
        // The lock of the cancel ends the creation in the core: no vault.
        var f = Fixture()
        f.service.createDelay = .milliseconds(80)
        f.service.createError = VaultError(.cancelled, "The vault selection or lock state changed.")
        var creation = Task { [f] in await f.create() }
        #expect(await waitUntil { f.model.isWorking })
        await f.model.cancel()
        await creation.value
        #expect(f.cancelled == 1)
        #expect(f.model.step == .cancelled)
        #expect(try await f.vaults().isEmpty)

        // The vault was in the list already: it stays, closed, and the flow goes on.
        f = Fixture()
        f.service.createDelay = .milliseconds(80)
        creation = Task { [f] in await f.create() }
        #expect(await waitUntil { f.model.isWorking })
        await f.model.cancel()
        await creation.value
        #expect(f.cancelled == 0)
        #expect(try await f.vaults().count == 1)
        guard case .done = f.model.step else {
            Issue.record("The vault is on this iPhone, but the flow does not say so")
            return
        }

        f = Fixture()
        f.service.createDelay = .milliseconds(80)
        creation = Task { [f] in await f.create() }
        #expect(await waitUntil { f.model.isWorking })
        f.model.enterBackground()
        f.model.enterForeground()
        await creation.value
        #expect(try await !f.service.coreUnlocked())
        f.model.turnOnFaceID()
        #expect(try await f.vaults().allSatisfy { f.store.stored(vaultID: $0.id) == nil })
    }

    // MARK: The deletion

    private func openLocal(_ check: ScriptedOwnerCheck) async throws -> (VaultModel, SpyVaultService, VaultEntry, VaultRecorder) {
        let service = SpyVaultService(inner: PreviewVaultService(empty: true))
        let entry = try await service.createLocalVault(name: "Personal", passphrase: Self.passphrase)
        let (vault, recorder) = makeVault(service: service, check: check)
        await vault.start()
        return (vault, service, entry, recorder)
    }

    private func code(_ work: () async throws -> Void) async -> VaultError.Code? {
        do { try await work() } catch { return (error as? VaultError)?.code }
        return nil
    }

    @Test func deleteRequiresFreshOwner() async throws {
        let check = ScriptedOwnerCheck(answer: true)
        let (vault, service, entry, recorder) = try await openLocal(check)
        #expect(vault.removalLoss == .onlyCopy)
        #expect(vault.removalLoss.message(name: "Personal").contains("Nobody can restore it"))
        // Without the consent for this loss, not even a question. `force` does not count.
        for force in [false, true] {
            #expect(await code { try await vault.removeVault(force: force) } == .onlyCopy)
            #expect(await code { try await vault.removeVault(force: force, accepting: .newestChanges) } == .onlyCopy)
        }
        #expect(check.calls == 0)

        // The owner refuses Face ID and cancels the passphrase.
        check.answer = false
        let refused = Task { await code { try await vault.removeVault(force: false, accepting: .onlyCopy) } }
        #expect(await waitUntil { vault.gate.prompt != nil })
        vault.gate.cancel()
        #expect(await refused.value == .cancelled)
        #expect(service.deletedOnlyCopies.isEmpty)
        #expect(vault.isUnlocked)

        // The right passphrase, but the session ended meanwhile.
        let late = Task { await code { try await vault.removeVault(force: false, accepting: .onlyCopy) } }
        #expect(await waitUntil { vault.gate.prompt != nil })
        let prompt = Task { await vault.gate.submit(Self.passphrase) }
        await vault.lock()
        await prompt.value
        vault.gate.cancel()
        #expect(await late.value == .cancelled)
        #expect(service.deletedOnlyCopies.isEmpty)

        await vault.unlock(passphrase: Self.passphrase)
        check.answer = true
        let calls = check.calls
        try await vault.removeVault(force: false, accepting: .onlyCopy)
        #expect(check.calls == calls + 1)
        // An earlier Face ID does not count: its window ended before this check.
        #expect(recorder.faceIDWindowEnds.last == calls)
        #expect(check.reasons.last == "Delete the only copy of “Personal”")
        #expect(service.deletedOnlyCopies == [entry.id])
        #expect(!vault.hasVault)
    }

    @Test func anICloudVaultWithUnsentChangesAsksToo() async throws {
        let check = ScriptedOwnerCheck(answer: true)
        let (vault, _, _, recorder) = try await openLocal(check)
        try await vault.saveToICloudDrive(folder: URL(fileURLWithPath: "/iCloud"), passphrase: Self.passphrase)
        vault.stopSync()
        #expect(vault.vault?.isICloud == true)
        #expect(vault.removalLoss == .nothing)
        // A change that no sync has sent.
        vault.scheduleSync()
        #expect(vault.removalLoss == .newestChanges)
        #expect(await code { try await vault.removeVault(force: false) } == .onlyCopy)
        #expect(check.calls == 0)
        try await vault.removeVault(force: false, accepting: .newestChanges)
        #expect(check.calls == 1)
        #expect(recorder.faceIDWindowEnds.last == 0)
        #expect(!vault.hasVault)
    }

    // MARK: The whole way without a Mac

    @Test func standaloneOnboarding() async throws {
        let f = Fixture()
        await f.create()
        f.model.notNow()
        f.model.complete()
        f.model.finishCopy()
        let entry = try #require(f.finished.first)

        // As the root after the flow: the vault is open, local, and useful without a sync.
        let (vault, _) = makeVault(service: f.service, store: f.store, settings: f.settings)
        await vault.didJoin()
        #expect(vault.hasVault && vault.isUnlocked)
        #expect(vault.vault == entry)
        #expect(vault.activeItems.isEmpty)
        #expect(!vault.isSyncLoopRunning)
        let draft = ItemDraft(
            title: "Example", kind: .login, notes: "", tags: [],
            fields: [.named("username", "synthetic", secret: false), .named("password", "synthetic", secret: true)])
        _ = try await vault.service.save(id: nil, revision: nil, draft: draft)
        #expect(try await vault.service.items(archived: .no).map(\.title) == ["Example"])

        // The demo stays its own vault in memory.
        let demo = await DemoSession.open(confirm: { _ in true }).service
        let shown = try await demo.info()
        #expect(shown.vaults.count == 1)
        #expect(shown.selectedVault?.name == DemoVault.name)
        #expect(shown.unlocked)
        #expect(shown.vaults.allSatisfy { $0.id != entry.id })
    }
}
