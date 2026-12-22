import ApassyVaultKit
import AuthenticationServices
import CryptoKit
import Foundation
import Testing

@testable import AppModels

// Races between the lifecycle of the app (a lock, the background, an inactive moment, a removal)
// and work that awaits: a secret or a code on its way to the pasteboard, the credential exchange,
// and the AutoFill identities. Each test holds a call with a hook or a gate, changes the app while
// it waits, and lets it go on. The values are synthetic.

/// An owner check that runs `during` while the owner looks at the prompt, then says yes.
private final class DuringOwnerCheck: OwnerCheck {
    let during: @MainActor @Sendable () async -> Void

    init(_ during: @escaping @MainActor @Sendable () async -> Void) {
        self.during = during
    }

    var biometry: Biometry { .faceID }

    func confirm(reason: String) async -> Bool {
        await during()
        return true
    }
}

/// True the first time only: a hook that must change the app once.
@MainActor
private final class Once {
    private var used = false

    func first() -> Bool {
        defer { used = true }
        return !used
    }
}

/// What the model asked the app to do, in order.
@MainActor
private final class RaceLog {
    var copies: [VaultRecorder.Copy] = []
    /// `replace:<vault>` and `removeAll`, in the order of the hooks.
    var identities: [String] = []
}

/// A vault model over `service` with hooks that log in order.
@MainActor
private func raceVault(
    service: SpyVaultService, check: any OwnerCheck = ScriptedOwnerCheck(), settings: VaultSettings = makeSettings()
) -> (VaultModel, RaceLog) {
    let log = RaceLog()
    var hooks = VaultModel.Hooks()
    hooks.copy = { [log] value, secret in log.copies.append(VaultRecorder.Copy(value: value, secret: secret)) }
    hooks.replaceIdentities = { [log] _, vaultID in log.identities.append("replace:\(vaultID)") }
    hooks.removeAllIdentities = { [log] in log.identities.append("removeAll") }
    var timing = VaultModel.Timing()
    timing.waitTimeout = 1
    timing.firstBackoff = .milliseconds(10)
    timing.maxBackoff = .milliseconds(40)
    timing.saveDebounce = .milliseconds(30)
    let now = ContinuousClock.now
    timing.now = { now }
    let gate = OwnerGate(check: check, service: service)
    let model = VaultModel(
        service: service, settings: settings, gate: gate, passphraseStore: MemoryPassphraseStore(), hooks: hooks,
        timing: timing)
    return (model, log)
}

/// The owner locks the vault and unlocks it again while a write of an import runs. The hook of the
/// write runs in the task of the import, which the lock cancels. The owner's own actions run in
/// another task, as in the app: in the cancelled one the unlock of the preview would fail.
@MainActor
private func lockAndUnlockByOwner(_ vault: VaultModel) async {
    await Task {
        await vault.lock()
        await vault.unlock(passphrase: PreviewVaultService.passphrase)
    }.value
}

/// A field of the preview vault.
private func previewField(_ id: UInt64, _ name: String) async throws -> FieldView {
    let detail = try await PreviewVaultService(unlocked: true).item(id: id)
    return try #require(detail.fields.first { $0.name == name })
}

// MARK: Secrets on the way to the pasteboard

@MainActor
@Suite("Lifecycle races: copies")
struct CopyRaceTests {
    private func opened(check: any OwnerCheck = ScriptedOwnerCheck()) async -> (VaultModel, RaceLog, SpyVaultService) {
        let spy = SpyVaultService()
        let (vault, log) = raceVault(service: spy, check: check)
        await vault.start()
        vault.stopSync()
        return (vault, log, spy)
    }

    @Test("a secret whose read ends after the app went to the background is not copied")
    func copyAfterBackground() async throws {
        let (vault, log, spy) = await opened()
        await spy.setReadHook(.reveal) { await MainActor.run { vault.enterBackground() } }
        await vault.copy(try await previewField(100, "password"), of: "GitHub", itemID: 100)
        await vault.settle()
        #expect(log.copies.isEmpty)
    }

    @Test("a secret whose read ends after a lock is not copied")
    func copyAfterLock() async throws {
        let (vault, log, spy) = await opened()
        await spy.setReadHook(.reveal) { await vault.lock() }
        await vault.copy(try await previewField(100, "password"), of: "GitHub", itemID: 100)
        #expect(log.copies.isEmpty)
        #expect(!vault.isUnlocked)
    }

    @Test("a secret whose owner check ends after the app went to the background is not read or copied")
    func copyAfterBackgroundDuringCheck() async throws {
        var vault: VaultModel?
        let check = DuringOwnerCheck { vault?.enterBackground() }
        let (opened, log, _) = await opened(check: check)
        vault = opened
        await opened.copy(try await previewField(100, "password"), of: "GitHub", itemID: 100)
        await opened.settle()
        #expect(log.copies.isEmpty)
    }

    @Test("an inactive moment that is not a prompt of the app drops a secret on its way")
    func copyAfterInactive() async throws {
        let (vault, log, spy) = await opened()
        await spy.setReadHook(.reveal) { await MainActor.run { vault.enterInactive(appPrompt: false) } }
        await vault.copy(try await previewField(100, "password"), of: "GitHub", itemID: 100)
        #expect(log.copies.isEmpty)
        // The session goes on: only revealed values went.
        #expect(vault.currentSession != nil)
    }

    @Test("the Face ID prompt of the app keeps the copy")
    func copyThroughAppPrompt() async throws {
        let (vault, log, spy) = await opened()
        await spy.setReadHook(.reveal) { await MainActor.run { vault.enterInactive(appPrompt: true) } }
        await vault.copy(try await previewField(100, "password"), of: "GitHub", itemID: 100)
        #expect(log.copies == [.init(value: "synthetic-Pw-7Hq2!kLm9x", secret: true)])
    }

    @Test("the main secret of a row whose item read ends after the background is not copied")
    func mainSecretAfterBackground() async throws {
        let (vault, log, spy) = await opened()
        let row = try #require(vault.item(101))
        await spy.setReadHook(.item) { await MainActor.run { vault.enterBackground() } }
        await vault.copyMainSecret(row)
        await vault.settle()
        #expect(log.copies.isEmpty)
    }

    @Test("a closed vault releases no secret")
    func noSessionNoSecret() async throws {
        let (vault, log, _) = await opened()
        await vault.lock()
        #expect(await vault.releaseSecret(itemID: 100, field: "password", reason: "Show") == nil)
        await vault.copy(try await previewField(100, "password"), of: "GitHub", itemID: 100)
        #expect(log.copies.isEmpty)
    }

    @Test("a one-time password whose code arrives after the background is not copied")
    func codeAfterBackground() async throws {
        let (vault, log, spy) = await opened()
        let detail = ItemDetailModel(id: 100, vault: vault)
        await detail.load()
        let field = try #require(detail.detail?.field(.totp))
        await spy.setReadHook(.totp) { await MainActor.run { vault.enterBackground() } }
        await detail.copyCode(field)
        await vault.settle()
        #expect(log.copies.isEmpty)
    }

    @Test("a one-time password whose owner check ends after a lock is not copied")
    func codeAfterLockDuringCheck() async throws {
        var vault: VaultModel?
        let check = DuringOwnerCheck { await vault?.lock() }
        let (opened, log, _) = await opened(check: check)
        vault = opened
        let detail = ItemDetailModel(id: 100, vault: opened)
        await detail.load()
        let field = try #require(detail.detail?.field(.totp))
        await detail.copyCode(field)
        #expect(log.copies.isEmpty)
    }

    @Test("a one-time password is copied, marked secret, while the session holds")
    func codeCopied() async throws {
        let (vault, log, _) = await opened()
        let detail = ItemDetailModel(id: 100, vault: vault)
        await detail.load()
        let field = try #require(detail.detail?.field(.totp))
        await detail.copyCode(field)
        #expect(log.copies.count == 1 && log.copies.first?.secret == true)
    }
}

// MARK: The inactive moment

@MainActor
@Suite("Lifecycle races: inactive")
struct InactiveRaceTests {
    @Test("revealed values go when the cover shows, and a prompt of the app keeps them")
    func policy() {
        #expect(CoverPolicy.dropsRevealed(phase: .inactive, systemPromptDepth: 0))
        #expect(!CoverPolicy.dropsRevealed(phase: .inactive, systemPromptDepth: 1))
        #expect(CoverPolicy.dropsRevealed(phase: .background, systemPromptDepth: 1))
        #expect(!CoverPolicy.dropsRevealed(phase: .active, systemPromptDepth: 0))
    }

    @Test("an inactive moment drops revealed values but keeps the session, and a prompt of the app changes nothing")
    func inactiveKeepsSession() async throws {
        let (vault, _) = raceVault(service: SpyVaultService())
        await vault.start()
        vault.stopSync()
        let session = try #require(vault.currentSession)
        vault.enterInactive(appPrompt: true)
        #expect(vault.holdsSecret(session))
        vault.enterInactive(appPrompt: false)
        #expect(vault.isOpen(session))
        #expect(!vault.holdsSecret(session))
        #expect(vault.revealEpoch == session.reveal + 1)
    }

    @Test("a secret that is revealed across an inactive moment is not kept on the screen")
    func revealAcrossInactive() async throws {
        let check = ScriptedOwnerCheck(answer: false)
        let (vault, _) = makeVault(service: PreviewVaultService(empty: false, unlocked: true), check: check)
        await vault.start()
        vault.stopSync()
        let detail = ItemDetailModel(id: 100, vault: vault, revealLifetime: .seconds(30))
        await detail.load()
        let field = try #require(detail.detail?.fields.first { $0.name == "password" })
        let revealing = Task { await detail.reveal(field) }
        #expect(await waitUntil { vault.gate.prompt != nil })
        vault.enterInactive(appPrompt: false)
        await vault.gate.submit(PreviewVaultService.passphrase)
        await revealing.value
        #expect(detail.revealed.isEmpty)
    }

    @Test("the paste of New Credential goes with an inactive moment")
    func pasteAcrossInactive() async throws {
        let (vault, _) = makeVault(service: PreviewVaultService(empty: false, unlocked: true))
        await vault.start()
        vault.stopSync()
        let model = NewCredentialModel(service: vault.service, folder: nil, debounce: .seconds(60))
        model.follow(revealEpoch: vault.revealEpoch)
        model.text = "STRIPE_SECRET_KEY=sk_test_synthetic"
        vault.enterInactive(appPrompt: true)
        model.follow(revealEpoch: vault.revealEpoch)
        #expect(!model.text.isEmpty)
        vault.enterInactive(appPrompt: false)
        model.follow(revealEpoch: vault.revealEpoch)
        #expect(model.text.isEmpty)
    }
}

// MARK: The AutoFill identities of the vault model

@MainActor
@Suite("Lifecycle races: identities of the vault")
struct VaultIdentityRaceTests {
    @Test("a publish whose read ends after the removal of the vault publishes nothing after the removal")
    func publishAfterRemoval() async throws {
        let spy = SpyVaultService()
        let (vault, log) = raceVault(service: spy)
        await vault.start()
        vault.stopSync()
        log.identities = []
        let held = VaultCallGate()
        await spy.setReadHook(.identitySet) { await held.wait() }
        let publishing = Task { await vault.reloadAndPublish() }
        #expect(await waitUntil { held.isWaiting })
        try await vault.removeVault(force: true)
        held.release()
        await publishing.value
        await spy.setReadHook(.identitySet, nil)
        #expect(log.identities == ["removeAll"])
    }

    @Test("a publish whose read ends after a lock publishes nothing")
    func publishAfterLock() async throws {
        let spy = SpyVaultService()
        let (vault, log) = raceVault(service: spy)
        await vault.start()
        vault.stopSync()
        log.identities = []
        await spy.setReadHook(.identitySet) { await vault.lock() }
        await vault.reloadAndPublish()
        #expect(log.identities.isEmpty)
    }
}

// MARK: The credential exchange

/// The system side of the exchange, in memory.
@available(macOS 26.0, *)
@MainActor
private final class RaceExchange {
    var data: ASExportedCredentialData?
    var duringImport: (@MainActor () async -> Void)?
    var duringRequest: (@MainActor () async -> Void)?
    var exported: [ASExportedCredentialData] = []

    var system: CredentialExchangeModel.System {
        CredentialExchangeModel.System(
            importCredentials: { [self] _ in
                await duringImport?()
                return data!
            },
            requestExport: { [self] in
                await duringRequest?()
                return .v1
            },
            exportCredentials: { [self] data in exported.append(data) })
    }
}

@available(macOS 26.0, *)
@MainActor
private struct ExchangeRaceCases {
    func setUp(settings: VaultSettings = makeSettings()) async -> (CredentialExchangeModel, VaultModel, SpyVaultService, RaceExchange) {
        let spy = SpyVaultService()
        let (vault, _) = raceVault(service: spy, settings: settings)
        await vault.start()
        vault.stopSync()
        let fake = RaceExchange()
        return (CredentialExchangeModel(vault: vault, system: fake.system), vault, spy, fake)
    }

    /// Two logins from another app.
    static func twoLogins() -> ASExportedCredentialData {
        func login(_ id: UInt8, _ user: String) -> ASImportableItem {
            ASImportableItem(
                id: Data([id]), created: Date(), lastModified: Date(), title: "Example \(id)",
                credentials: [
                    .basicAuthentication(.init(
                        userName: ASImportableEditableField(id: nil, fieldType: .string, value: user),
                        password: ASImportableEditableField(id: nil, fieldType: .concealedString, value: "synthetic-\(id)")))
                ])
        }
        return ASExportedCredentialData(
            accounts: [
                ASImportableAccount(id: Data([1]), userName: "", email: "", collections: [], items: [login(1, "ada"), login(2, "bob")])
            ],
            formatVersion: .v1, exporterRelyingPartyIdentifier: "exporter.example", exporterDisplayName: "Exporter",
            timestamp: Date())
    }

    func exportReadOvertakenByBackground() async throws {
        let (model, vault, spy, fake) = await setUp()
        await spy.setReadHook(.credentialExport) { await MainActor.run { vault.enterBackground() } }
        await model.export()
        await vault.settle()
        #expect(model.state == .exportPaused)
        #expect(fake.exported.isEmpty)
    }

    func exportReadOvertakenByLockAndUnlock() async throws {
        let (model, vault, spy, fake) = await setUp()
        // The same vault is open again when the read ends, but it is another session.
        await spy.setReadHook(.credentialExport) {
            await vault.lock()
            await vault.unlock(passphrase: PreviewVaultService.passphrase)
        }
        await model.export()
        #expect(vault.isUnlocked)
        #expect(model.state == .exportPaused)
        #expect(fake.exported.isEmpty)
    }

    func exportThroughAPickAway() async throws {
        let settings = makeSettings()
        settings.lockAfter = .fiveMinutes
        let (model, vault, _, fake) = await setUp(settings: settings)
        // An unlock with the passphrase, so the core keeps it for the return.
        await vault.lock()
        await vault.unlock(passphrase: PreviewVaultService.passphrase)
        vault.stopSync()
        // The sheet of the system sends the app away and back; the vault opens again.
        fake.duringRequest = {
            await vault.didEnterBackground()
            await vault.didBecomeActive()
        }
        await model.export()
        #expect(vault.isUnlocked && !vault.isSuspended)
        guard case .finished = model.state else {
            Issue.record("The export did not finish: \(model.state)")
            return
        }
        #expect(fake.exported.count == 1)
    }

    func importReadOvertakenByBackground() async throws {
        let (model, vault, spy, fake) = await setUp()
        fake.data = Self.twoLogins()
        fake.duringImport = { vault.enterBackground() }
        model.receive(token: UUID())
        await model.importNow()
        await vault.settle()
        #expect(model.state == .failed(CredentialExchangeModel.importClosed))
        #expect(await spy.saveCalls.isEmpty)
    }

    func importWritesStopOnBackground() async throws {
        let (model, vault, spy, fake) = await setUp()
        fake.data = Self.twoLogins()
        await spy.setSaveHook {
            await MainActor.run {
                model.enterBackground()
                vault.enterBackground()
            }
        }
        model.receive(token: UUID())
        await model.importNow()
        await vault.settle()
        // The first write was in the core already; the second one never started.
        #expect(await spy.saveCalls.count == 1)
        guard case .failed(let message) = model.state else {
            Issue.record("The import did not stop: \(model.state)")
            return
        }
        #expect(message.hasPrefix(CredentialExchangeModel.importClosed))
    }

    func importReadOvertakenByLockAndUnlock() async throws {
        let (model, vault, spy, fake) = await setUp()
        fake.data = Self.twoLogins()
        // The same vault is open again when the data arrives, but in another session.
        fake.duringImport = {
            await vault.lock()
            await vault.unlock(passphrase: PreviewVaultService.passphrase)
        }
        model.receive(token: UUID())
        await model.importNow()
        #expect(vault.isUnlocked)
        #expect(model.state == .failed(CredentialExchangeModel.importClosed))
        #expect(await spy.saveCalls.isEmpty)
    }

    func importWritesStopOnLockAndUnlock() async throws {
        let (model, vault, spy, fake) = await setUp()
        fake.data = Self.twoLogins()
        let once = Once()
        // In the foreground: no background event, a lock and an unlock during the first write.
        await spy.setSaveHook {
            guard await once.first() else { return }
            await lockAndUnlockByOwner(vault)
        }
        model.receive(token: UUID())
        await model.importNow()
        #expect(vault.isUnlocked)
        // The first write was in the core already; the second one, in the new session, never started.
        #expect(await spy.saveCalls.count == 1)
        guard case .failed(let message) = model.state else {
            Issue.record("The import did not stop: \(model.state)")
            return
        }
        #expect(message.hasPrefix(CredentialExchangeModel.importClosed))
    }

    func importWritesStopOnRemoval() async throws {
        let (model, vault, spy, fake) = await setUp()
        fake.data = Self.twoLogins()
        let once = Once()
        await spy.setSaveHook {
            guard await once.first() else { return }
            try? await vault.removeVault(force: true)
        }
        model.receive(token: UUID())
        await model.importNow()
        #expect(await spy.saveCalls.count == 1)
        guard case .failed(let message) = model.state else {
            Issue.record("The import did not stop: \(model.state)")
            return
        }
        #expect(message.hasPrefix(CredentialExchangeModel.importClosed))
    }

    /// One login with a password and a passkey: its passkey import is followed by more calls of
    /// the same entry (the read of the new login, then the save of its password).
    static func loginWithPasskey() -> ASExportedCredentialData {
        let item = ASImportableItem(
            id: Data([7]), created: Date(), lastModified: Date(), title: "Race",
            credentials: [
                .basicAuthentication(.init(
                    userName: ASImportableEditableField(id: nil, fieldType: .string, value: "ada"),
                    password: ASImportableEditableField(id: nil, fieldType: .concealedString, value: "synthetic-race"))),
                .passkey(.init(
                    credentialID: Data([9, 8, 7]), relyingPartyIdentifier: "race.example", userName: "ada",
                    userDisplayName: "Ada", userHandle: Data([4]), key: P256.Signing.PrivateKey().derRepresentation)),
            ])
        return ASExportedCredentialData(
            accounts: [ASImportableAccount(id: Data([1]), userName: "", email: "", collections: [], items: [item])],
            formatVersion: .v1, exporterRelyingPartyIdentifier: "exporter.example", exporterDisplayName: "Exporter",
            timestamp: Date())
    }

    func importEntryWithPasskeyFinishes() async throws {
        let (model, _, spy, fake) = await setUp()
        fake.data = Self.loginWithPasskey()
        model.receive(token: UUID())
        await model.importNow()
        guard case .finished = model.state else {
            Issue.record("The import did not finish: \(model.state)")
            return
        }
        // The passkey makes the login; the password is a second write of the same entry.
        #expect(await spy.passkeyImportCount == 1)
        #expect(await spy.saveCalls.count == 1)
    }

    func importStopsInsideAnEntry() async throws {
        let (model, vault, spy, fake) = await setUp()
        fake.data = Self.loginWithPasskey()
        await spy.setPasskeyImportHook { await lockAndUnlockByOwner(vault) }
        model.receive(token: UUID())
        await model.importNow()
        #expect(vault.isUnlocked)
        #expect(await spy.passkeyImportCount == 1)
        // The rest of the entry belongs to the closed session: its save never started.
        #expect(await spy.saveCalls.isEmpty)
        guard case .failed(let message) = model.state else {
            Issue.record("The import did not stop: \(model.state)")
            return
        }
        #expect(message.hasPrefix(CredentialExchangeModel.importClosed))
    }

    func importFinishes() async throws {
        let (model, _, spy, fake) = await setUp()
        fake.data = Self.twoLogins()
        model.receive(token: UUID())
        await model.importNow()
        #expect(await spy.saveCalls.count == 2)
        guard case .finished = model.state else {
            Issue.record("The import did not finish: \(model.state)")
            return
        }
    }
}

@MainActor
@Suite("Lifecycle races: credential exchange")
struct ExchangeRaceTests {
    @Test("an export whose read ends after the background hands nothing over and waits")
    func exportReadOvertakenByBackground() async throws {
        guard #available(macOS 26.0, *) else { return }
        try await ExchangeRaceCases().exportReadOvertakenByBackground()
    }

    @Test("an export whose read ends in another session of the same vault hands nothing over")
    func exportReadOvertakenByLockAndUnlock() async throws {
        guard #available(macOS 26.0, *) else { return }
        try await ExchangeRaceCases().exportReadOvertakenByLockAndUnlock()
    }

    @Test("a pick of the other app that sends Apassy away and back still exports")
    func exportThroughAPickAway() async throws {
        guard #available(macOS 26.0, *) else { return }
        try await ExchangeRaceCases().exportThroughAPickAway()
    }

    @Test("an import whose data arrives after the background saves nothing")
    func importReadOvertakenByBackground() async throws {
        guard #available(macOS 26.0, *) else { return }
        try await ExchangeRaceCases().importReadOvertakenByBackground()
    }

    @Test("the writes of an import stop when the app goes to the background")
    func importWritesStopOnBackground() async throws {
        guard #available(macOS 26.0, *) else { return }
        try await ExchangeRaceCases().importWritesStopOnBackground()
    }

    @Test("an import whose data arrives in another session of the same vault saves nothing")
    func importReadOvertakenByLockAndUnlock() async throws {
        guard #available(macOS 26.0, *) else { return }
        try await ExchangeRaceCases().importReadOvertakenByLockAndUnlock()
    }

    @Test("a lock and an unlock in the foreground stop the writes of an import")
    func importWritesStopOnLockAndUnlock() async throws {
        guard #available(macOS 26.0, *) else { return }
        try await ExchangeRaceCases().importWritesStopOnLockAndUnlock()
    }

    @Test("a removal of the vault stops the writes of an import")
    func importWritesStopOnRemoval() async throws {
        guard #available(macOS 26.0, *) else { return }
        try await ExchangeRaceCases().importWritesStopOnRemoval()
    }

    @Test("a login with a passkey is imported with every write of its entry")
    func importEntryWithPasskeyFinishes() async throws {
        guard #available(macOS 26.0, *) else { return }
        try await ExchangeRaceCases().importEntryWithPasskeyFinishes()
    }

    @Test("a lock and an unlock during one entry stop the later writes of that entry")
    func importStopsInsideAnEntry() async throws {
        guard #available(macOS 26.0, *) else { return }
        try await ExchangeRaceCases().importStopsInsideAnEntry()
    }

    @Test("an import in the foreground saves every login")
    func importFinishes() async throws {
        guard #available(macOS 26.0, *) else { return }
        try await ExchangeRaceCases().importFinishes()
    }
}

// MARK: The identity publisher

/// Waits that end only when the test fires them, or when their task is cancelled.
@MainActor
private final class Pulse {
    private var waiting: [UUID: CheckedContinuation<Void, Never>] = [:]

    var count: Int { waiting.count }

    func wait() async {
        let id = UUID()
        await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                if Task.isCancelled { continuation.resume() } else { waiting[id] = continuation }
            }
        } onCancel: {
            Task { @MainActor in self.end(id) }
        }
    }

    func fire() {
        let all = waiting
        waiting = [:]
        for continuation in all.values { continuation.resume() }
    }

    private func end(_ id: UUID) {
        waiting.removeValue(forKey: id)?.resume()
    }
}

/// The identity store of iOS, in memory, with a script of answers.
@MainActor
private final class FakeIdentityStore {
    enum Step {
        case ok, busy, refuse
        case hold(VaultCallGate)
        /// Run the action while the call is in the store, then answer busy.
        case busyAfter(@MainActor () -> Void)
    }

    struct Busy: Error {}
    struct Refused: Error {}

    private(set) var calls: [String] = []
    /// The vault whose identities iOS holds after the last write that landed; nil when none.
    private(set) var holds: String?
    var steps: [Step] = []
    let timeouts = Pulse()

    private func next() async throws {
        let step = steps.isEmpty ? .ok : steps.removeFirst()
        switch step {
        case .ok: return
        case .busy: throw Busy()
        case .refuse: throw Refused()
        case .hold(let gate): await gate.wait()
        case .busyAfter(let action):
            action()
            throw Busy()
        }
    }

    func replace(_ vaultID: String) async throws {
        calls.append("replace:\(vaultID)")
        try await next()
        holds = vaultID
    }

    func removeAll() async throws {
        calls.append("removeAll")
        try await next()
        holds = nil
    }

    var store: AutoFillIdentityPublisher.Store {
        AutoFillIdentityPublisher.Store(
            replace: { [self] _, vaultID in try await replace(vaultID) },
            removeAll: { [self] in try await removeAll() },
            isBusy: { $0 is Busy },
            pause: { _ in await Task.yield() },
            timeout: { [timeouts] in await timeouts.wait() })
    }
}

private let noIdentities = IdentitySet(passwords: [], passkeys: [])

@MainActor
@Suite("Lifecycle races: identity publisher")
struct IdentityPublisherTests {
    @Test("a removal waits for the replacement that runs, and is written after it")
    func removalAfterRunningReplace() async {
        let fake = FakeIdentityStore()
        let held = VaultCallGate()
        fake.steps = [.hold(held)]
        let publisher = AutoFillIdentityPublisher(store: fake.store)
        publisher.replace(noIdentities, vaultID: "A")
        #expect(await waitUntil { held.isWaiting })
        let removal = Task { await publisher.removeAll() }
        #expect(await waitUntil { publisher.generation == 2 })
        #expect(fake.calls == ["replace:A"])
        held.release()
        #expect(await removal.value)
        #expect(fake.calls == ["replace:A", "removeAll"])
        #expect(fake.holds == nil)
        #expect(await waitUntil { publisher.isIdle })
    }

    @Test("replacements that a newer one overtook are never written")
    func newestReplacementWins() async {
        let fake = FakeIdentityStore()
        let held = VaultCallGate()
        fake.steps = [.hold(held)]
        let publisher = AutoFillIdentityPublisher(store: fake.store)
        publisher.replace(noIdentities, vaultID: "A")
        #expect(await waitUntil { held.isWaiting })
        publisher.replace(noIdentities, vaultID: "B")
        publisher.replace(noIdentities, vaultID: "C")
        held.release()
        #expect(await waitUntil { publisher.isIdle })
        #expect(fake.calls == ["replace:A", "replace:C"])
        #expect(fake.holds == "C")
    }

    @Test("a removal that a newer vault overtook answers once that vault is written")
    func removalOvertakenByNewerVault() async {
        let fake = FakeIdentityStore()
        let held = VaultCallGate()
        fake.steps = [.hold(held)]
        let publisher = AutoFillIdentityPublisher(store: fake.store)
        publisher.replace(noIdentities, vaultID: "A")
        #expect(await waitUntil { held.isWaiting })
        let removal = Task { await publisher.removeAll() }
        #expect(await waitUntil { publisher.generation == 2 })
        publisher.replace(noIdentities, vaultID: "B")
        held.release()
        #expect(await removal.value)
        #expect(fake.calls == ["replace:A", "replace:B"])
        #expect(fake.holds == "B")
    }

    @Test("a busy store is tried again until the removal is written")
    func busyRemovalRetried() async {
        let fake = FakeIdentityStore()
        fake.steps = [.busy, .busy, .ok]
        let publisher = AutoFillIdentityPublisher(store: fake.store)
        #expect(await publisher.removeAll())
        #expect(fake.calls == ["removeAll", "removeAll", "removeAll"])
        #expect(fake.holds == nil)
    }

    @Test("a store that stays busy answers false, and the removal goes on until it is written")
    func busyRemovalKeepsTrying() async {
        let fake = FakeIdentityStore()
        fake.steps = Array(repeating: .busy, count: AutoFillIdentityPublisher.quickTries) + [.ok]
        let publisher = AutoFillIdentityPublisher(store: fake.store)
        publisher.replace(noIdentities, vaultID: "A")
        #expect(await waitUntil { publisher.isIdle })
        fake.steps = Array(repeating: .busy, count: AutoFillIdentityPublisher.quickTries) + [.ok]
        #expect(await !publisher.removeAll())
        #expect(await waitUntil { publisher.isIdle })
        #expect(fake.holds == nil)
        #expect(fake.calls.filter { $0 == "removeAll" }.count == AutoFillIdentityPublisher.quickTries + 1)
    }

    @Test("a replacement that stays busy is given up; the next request writes again")
    func busyReplacementGivenUp() async {
        let fake = FakeIdentityStore()
        fake.steps = Array(repeating: .busy, count: AutoFillIdentityPublisher.quickTries)
        let publisher = AutoFillIdentityPublisher(store: fake.store)
        publisher.replace(noIdentities, vaultID: "A")
        #expect(await waitUntil { publisher.isIdle })
        #expect(fake.calls.count == AutoFillIdentityPublisher.quickTries)
        #expect(fake.holds == nil)
        publisher.replace(noIdentities, vaultID: "A")
        #expect(await waitUntil { publisher.isIdle })
        #expect(fake.holds == "A")
    }

    @Test("a removal that the store keeps refusing answers false, and goes on until it is written")
    func refusedRemoval() async {
        let fake = FakeIdentityStore()
        let publisher = AutoFillIdentityPublisher(store: fake.store)
        publisher.replace(noIdentities, vaultID: "A")
        #expect(await waitUntil { publisher.isIdle })
        fake.steps = Array(repeating: .refuse, count: AutoFillIdentityPublisher.quickTries + 2)
        #expect(await !publisher.removeAll())
        #expect(await waitUntil { publisher.isIdle })
        #expect(!publisher.isClearPending)
        #expect(fake.holds == nil)
        #expect(fake.calls.filter { $0 == "removeAll" }.count == AutoFillIdentityPublisher.quickTries + 3)
    }

    @Test("a write without an answer stops holding up the removal, and when it lands late the removal is written again")
    func lateWriteReconciled() async {
        let fake = FakeIdentityStore()
        let held = VaultCallGate()
        fake.steps = [.hold(held)]
        let publisher = AutoFillIdentityPublisher(store: fake.store)
        publisher.replace(noIdentities, vaultID: "A")
        #expect(await waitUntil { held.isWaiting })
        let removal = Task { await publisher.removeAll() }
        #expect(await waitUntil { publisher.generation == 2 && fake.timeouts.count == 2 })
        // Both the write of A and the wait of the removal run out of time.
        fake.timeouts.fire()
        #expect(await !removal.value)
        #expect(await waitUntil { fake.calls == ["replace:A", "removeAll"] })
        #expect(!publisher.isIdle)
        // A lands after the removal: the removal is written again.
        held.release()
        #expect(await waitUntil { publisher.isIdle })
        #expect(fake.calls == ["replace:A", "removeAll", "removeAll"])
        #expect(fake.holds == nil)
    }

    @Test("a replacement that overtakes a removal and stays busy falls back to the removal")
    func busyReplacementAfterRemoval() async {
        let fake = FakeIdentityStore()
        let publisher = AutoFillIdentityPublisher(store: fake.store)
        publisher.replace(noIdentities, vaultID: "A")
        #expect(await waitUntil { publisher.isIdle })
        #expect(fake.holds == "A")
        // The removal is busy; while it waits to try again, the vault B asks for its identities,
        // and the store stays busy for B.
        let overtake: FakeIdentityStore.Step = .busyAfter { publisher.replace(noIdentities, vaultID: "B") }
        let stillBusy = [FakeIdentityStore.Step](repeating: .busy, count: AutoFillIdentityPublisher.quickTries)
        fake.steps = [overtake] + stillBusy
        #expect(await publisher.removeAll())
        #expect(await waitUntil { publisher.isIdle })
        #expect(!publisher.isClearPending)
        // The removal was written before B was tried once more; A never stayed.
        #expect(
            fake.calls == ["replace:A", "removeAll"]
                + Array(repeating: "replace:B", count: AutoFillIdentityPublisher.quickTries)
                + ["removeAll", "replace:B"])
        #expect(fake.holds == "B")
    }

    @Test("a replacement that overtakes a removal and gets no answer falls back to the removal; late answers are written over")
    func silentReplacementAfterRemoval() async {
        let fake = FakeIdentityStore()
        let publisher = AutoFillIdentityPublisher(store: fake.store)
        publisher.replace(noIdentities, vaultID: "A")
        #expect(await waitUntil { publisher.isIdle })
        let removalHeld = VaultCallGate()
        let replacementHeld = VaultCallGate()
        fake.steps = [.hold(removalHeld), .hold(replacementHeld)]
        let removal = Task { await publisher.removeAll() }
        #expect(await waitUntil { removalHeld.isWaiting && fake.timeouts.count == 2 })
        publisher.replace(noIdentities, vaultID: "B")
        // The removal does not answer in time, and the caller hears it.
        fake.timeouts.fire()
        #expect(await !removal.value)
        // B does not answer either: the removal is written again, then B.
        #expect(await waitUntil { replacementHeld.isWaiting && fake.timeouts.count == 1 })
        fake.timeouts.fire()
        #expect(await waitUntil { fake.calls.count == 5 && fake.holds == "B" && !publisher.isClearPending })
        #expect(fake.calls == ["replace:A", "removeAll", "replace:B", "removeAll", "replace:B"])
        #expect(!publisher.isIdle)
        // The late answers land; the newest state is written over each.
        replacementHeld.release()
        removalHeld.release()
        #expect(await waitUntil { publisher.isIdle })
        #expect(fake.holds == "B")
        #expect(!publisher.isClearPending)
    }

    @Test("a replacement that overtakes a removal and is refused falls back to the removal")
    func refusedReplacementAfterRemoval() async {
        let fake = FakeIdentityStore()
        let publisher = AutoFillIdentityPublisher(store: fake.store)
        publisher.replace(noIdentities, vaultID: "A")
        #expect(await waitUntil { publisher.isIdle })
        let overtake: FakeIdentityStore.Step = .busyAfter { publisher.replace(noIdentities, vaultID: "B") }
        fake.steps = [overtake, .refuse]
        #expect(await publisher.removeAll())
        #expect(await waitUntil { publisher.isIdle })
        #expect(!publisher.isClearPending)
        #expect(fake.calls == ["replace:A", "removeAll", "replace:B", "removeAll", "replace:B"])
        #expect(fake.holds == "B")
    }

    @Test("a refused replacement without a removal owed is given up")
    func refusedReplacementGivenUp() async {
        let fake = FakeIdentityStore()
        fake.steps = [.refuse]
        let publisher = AutoFillIdentityPublisher(store: fake.store)
        publisher.replace(noIdentities, vaultID: "A")
        #expect(await waitUntil { publisher.isIdle })
        #expect(fake.calls == ["replace:A"])
        #expect(fake.holds == nil)
    }

    @Test("a store that never answers does not gather calls")
    func silentStoreGathersNoCalls() async {
        let fake = FakeIdentityStore()
        let held = VaultCallGate()
        fake.steps = Array(repeating: .hold(held), count: 2 * AutoFillIdentityPublisher.maxStrays)
        let publisher = AutoFillIdentityPublisher(store: fake.store)
        let removal = Task { await publisher.removeAll() }
        for round in 1...AutoFillIdentityPublisher.maxStrays {
            // The first round also waits for the deadline of the removal.
            #expect(await waitUntil { fake.calls.count == round && fake.timeouts.count == (round == 1 ? 2 : 1) })
            fake.timeouts.fire()
        }
        #expect(await !removal.value)
        // No call starts while as many wait without an answer.
        #expect(await !waitUntil(seconds: 0.2) { fake.calls.count > AutoFillIdentityPublisher.maxStrays })
        #expect(publisher.isClearPending)
        held.release()
        #expect(await waitUntil { publisher.isIdle })
        #expect(!publisher.isClearPending)
        #expect(fake.holds == nil)
    }
}
