import Foundation
import Testing
@testable import ApassyMacKit

@MainActor
struct OpenVaultTests {
    @Test func aSyncedCopyRoutesToTheSheetWithItsFile() async throws {
        let fake = FakeTransport(state: .noVault)
        try await registerFixture(fake, op: "open_status", key: "open_status_idle")
        try await registerFixture(fake, op: "vault_open", key: "error_synced_copy")
        await fake.register(op: "open_begin") { _, data in
            let request = try JSONDecoder().decode(DevicesRequest.self, from: data)
            #expect(request.file == "/private/tmp/fake-vault.db")
            return #"{"ok":true,"result":{"attempt":1}}"#
        }
        let core = MacCore(transport: fake)
        let session = SessionModel(core: core)
        let model = OpenVaultModel(core: core)
        await model.probe()
        var shown = 0
        model.showMain = { shown += 1 }
        let url = URL(fileURLWithPath: "/private/tmp/fake-vault.db")
        #expect(await !model.openFile(url, session: session))
        #expect(session.error == nil)
        #expect(shown == 1)
        let request = try #require(model.presentation)
        #expect(request.file == url)
        await model.begin(request)
        #expect(model.fileName == "fake-vault")
        model.close()
    }

    @Test func anOrdinaryVaultFileOpensThroughTheSession() async throws {
        let fake = FakeTransport(state: .locked)
        try await registerFixture(fake, op: "open_status", key: "open_status_idle")
        let core = MacCore(transport: fake)
        let session = SessionModel(core: core)
        await session.load()
        let other = try #require(session.vaults.first { !$0.current })
        let model = OpenVaultModel(core: core)
        await model.probe()
        #expect(await model.openFile(URL(fileURLWithPath: other.path), session: session))
        #expect(session.vaults.first { $0.current }?.path == other.path)
        #expect(session.error == nil)
        #expect(model.presentation == nil)
    }

    @Test func anotherErrorAsksTheCoreOnlyWhenItCanBeASyncedCopy() async throws {
        let fake = FakeTransport(state: .locked)
        let count = OpenCount()
        try await registerFixture(fake, op: "open_status", key: "open_status_idle")
        await fake.register(op: "vault_open") { fake, _ in
            count.value += 1
            return try fake.failure("not_found", "Vault not found.")
        }
        let core = MacCore(transport: fake)
        let session = SessionModel(core: core)
        let model = OpenVaultModel(core: core)
        await model.probe()
        #expect(await !model.openFile(URL(fileURLWithPath: "/private/tmp/missing.db"), session: session))
        #expect(count.value == 1)
        #expect(session.error == .notFound)
        #expect(model.presentation == nil)
    }

    @Test func anotherErrorOpensOnceAndStays() async throws {
        let fake = FakeTransport(state: .locked)
        let count = OpenCount()
        try await registerFixture(fake, op: "open_status", key: "open_status_idle")
        await fake.register(op: "vault_open") { fake, _ in
            count.value += 1
            return try fake.failure("io_error", "The disk was busy.")
        }
        let core = MacCore(transport: fake)
        let session = SessionModel(core: core)
        let model = OpenVaultModel(core: core)
        await model.probe()
        #expect(await !model.openFile(URL(fileURLWithPath: "/private/tmp/fake.db"), session: session))
        // The core names a synced copy by its own code; no second `vault_open` asks for it.
        #expect(count.value == 1)
        #expect(session.error?.userMessage == "The disk was busy.")
        #expect(model.presentation == nil)
    }

    @Test func theSyncedCopyCodeHasItsOwnKind() throws {
        let envelope = try JSONDecoder().decode(
            CoreEnvelope<EmptyResult>.self,
            from: Data(#"{"ok":false,"error":{"code":"synced_copy","message":"Use a Vault from Another Mac to open this synced copy."}}"#.utf8)
        )
        let error = try #require(envelope.error).error
        #expect(error == .syncedCopy)
        #expect(error.userMessage == "Use a Vault from Another Mac to open this synced copy.")
    }

    @Test func aRequestShowsTheMainWindowAndReplacesOneThatNoWindowShows() async throws {
        let fake = FakeTransport(state: .unlocked)
        try await registerFixture(fake, op: "open_status", key: "open_status_idle")
        let model = OpenVaultModel(core: MacCore(transport: fake))
        await model.probe()
        var shown = 0
        model.showMain = { shown += 1 }
        model.presentOpenVault(file: nil)
        let first = try #require(model.presentation)
        #expect(shown == 1)
        let url = URL(fileURLWithPath: "/private/tmp/fake-vault.db")
        model.presentOpenVault(file: url)
        let second = try #require(model.presentation)
        #expect(second != first && second.file == url)
        #expect(shown == 2)
        model.markDisplayed(second)
        model.presentOpenVault(file: nil)
        #expect(model.presentation == second)
        // A refusal by the window closes the request: the next one is shown again.
        model.close()
        #expect(model.presentation == nil)
        model.presentOpenVault(file: nil)
        #expect(model.presentation != nil)
        #expect(shown == 3)
        model.close()
    }

    @Test func incorrectPassphraseKeepsTheSheetAndInvalidatesItsField() async throws {
        let fake = FakeTransport(state: .noVault)
        let model = try await passphraseModel(fake)
        let before = model.secretRevision
        await fake.register(op: "open_passphrase") { fake, _ in
            try fake.failure("wrong_passphrase", "The passphrase is incorrect.")
        }
        let request = model.presentation
        await model.submit(VaultPassphrase("synthetic passphrase"), revision: before)
        #expect(model.status?.step == "passphrase")
        #expect(model.presentation == request)
        #expect(model.failure?.code == "wrong_passphrase")
        #expect(model.secretRevision > before)
        let afterError = model.secretRevision
        await model.submit(VaultPassphrase("old synthetic passphrase"), revision: before)
        #expect(model.secretRevision == afterError)
        model.close()
        #expect(model.secretRevision > afterError)
        #expect(model.presentation == nil)
        #expect(model.status == nil)
    }

    @Test func aLockRemovesTheOpenSheetAndInvalidatesTheField() async throws {
        let fake = FakeTransport(state: .unlocked)
        let model = try await passphraseModel(fake)
        let before = model.secretRevision
        _ = try await MacCore(transport: fake).lock()
        model.receive(.init(topics: ["session"]))
        #expect(model.secretRevision > before)
        for _ in 0..<50 {
            if model.presentation == nil { break }
            try await Task.sleep(for: .milliseconds(10))
        }
        #expect(model.presentation == nil)
        #expect(model.status == nil)
    }

    @Test func anActiveSheetOrUnsavedChangesBlockPresentation() {
        #expect(OpenVaultModel.refusal(otherSheet: true, unsavedEdits: false, sessionBusy: false) == .otherSheet)
        #expect(OpenVaultModel.refusal(otherSheet: false, unsavedEdits: true, sessionBusy: false) == .unsavedEdits)
        #expect(OpenVaultModel.refusal(otherSheet: false, unsavedEdits: false, sessionBusy: true) == .sessionBusy)
        #expect(OpenVaultModel.refusal(otherSheet: false, unsavedEdits: false, sessionBusy: false) == nil)
    }

    @Test func anUnavailableCoreHidesTheEntry() async {
        let fake = FakeTransport(state: .locked)
        await fake.register(op: "open_status") { fake, _ in
            try fake.failure("unavailable", "This operation is not available.")
        }
        let model = OpenVaultModel(core: MacCore(transport: fake))
        await model.probe()
        model.presentOpenVault(file: nil)
        #expect(!model.isAvailable)
        #expect(model.presentation == nil)
    }

    private func passphraseModel(_ fake: FakeTransport) async throws -> OpenVaultModel {
        try await registerFixture(fake, op: "open_begin", key: "open_begin")
        try await registerFixture(fake, op: "open_status", key: "open_status_passphrase")
        try await registerFixture(fake, op: "open_cancel", key: "open_cancel")
        let model = OpenVaultModel(core: MacCore(transport: fake))
        await model.probe()
        model.presentOpenVault(file: nil)
        let request = try #require(model.presentation)
        await model.begin(request)
        #expect(model.status?.step == "passphrase")
        return model
    }
}

/// Read and written only inside the fake core's isolation and after it returns.
private final class OpenCount: @unchecked Sendable {
    var value = 0
}
