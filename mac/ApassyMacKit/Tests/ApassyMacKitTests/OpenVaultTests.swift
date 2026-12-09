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
        let model = OpenVaultModel(core: MacCore(transport: fake))
        await model.probe()
        let url = URL(fileURLWithPath: "/private/tmp/fake-vault.db")
        #expect(try await !model.openLocalFile(url))
        let request = try #require(model.presentation)
        #expect(request.file == url)
        await model.begin(request)
        #expect(model.fileName == "fake-vault")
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
        #expect(!OpenVaultModel.canPresent(otherSheet: true, unsavedEdits: false, sessionBusy: false))
        #expect(!OpenVaultModel.canPresent(otherSheet: false, unsavedEdits: true, sessionBusy: false))
        #expect(!OpenVaultModel.canPresent(otherSheet: false, unsavedEdits: false, sessionBusy: true))
        #expect(OpenVaultModel.canPresent(otherSheet: false, unsavedEdits: false, sessionBusy: false))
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
