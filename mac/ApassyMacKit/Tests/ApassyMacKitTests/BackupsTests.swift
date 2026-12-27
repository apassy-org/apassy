import Foundation
import Synchronization
import Testing
@testable import ApassyMacKit

/// The core side of the backups: the test sets the next snapshot, and the script keeps what was asked.
private final class BackupScript: Sendable {
    struct Call: Equatable, Sendable {
        let op: String
        let attempt: UInt64?
        let passphrase: String?
    }

    private struct Request: Decodable {
        let op: String
        let attempt: UInt64?
        let passphrase: String?
    }

    private struct State {
        var snapshot = BackupSnapshot(state: "ready", load: nil, restore: nil)
        var next: UInt64 = 0
        var calls: [Call] = []
        var vaults: [BackupVault] = []
        var history: BackupHistory?
        var loadError: AccountSyncError?
        var restoredBeforeCancel: RestoredVault.Reference?
    }

    private let state = Mutex(State())
    let transport = FakeTransport(state: .unlocked)

    var calls: [Call] { state.withLock { $0.calls } }

    init(vaults: [BackupVault], history: BackupHistory? = nil, loadError: AccountSyncError? = nil) {
        state.withLock {
            $0.vaults = vaults
            $0.history = history
            $0.loadError = loadError
        }
    }

    func install() async {
        for op in ["backups", "backup_vaults", "backup_versions", "backup_restore", "backup_open", "backup_cancel"] {
            await transport.register(op: op) { [self] _, data in
                let request = try JSONDecoder().decode(Request.self, from: data)
                return try state.withLock { state in
                    if op != "backups" {
                        state.calls.append(Call(op: op, attempt: request.attempt, passphrase: request.passphrase))
                    }
                    switch op {
                    case "backups": return try Self.reply(state.snapshot)
                    case "backup_vaults", "backup_versions":
                        state.next += 1
                        let isList = op == "backup_vaults"
                        state.snapshot = BackupSnapshot(
                            state: "ready",
                            load: .init(
                                attempt: state.next, step: state.loadError == nil ? "done" : "failed",
                                vaults: isList && state.loadError == nil ? state.vaults : nil,
                                history: isList ? nil : state.history, error: state.loadError
                            ),
                            restore: nil
                        )
                        return try Self.reply(AccountSyncAttempt(attempt: state.next))
                    case "backup_restore":
                        state.next += 1
                        state.snapshot = Self.restore(state.next, "downloading")
                        return try Self.reply(AccountSyncAttempt(attempt: state.next))
                    case "backup_cancel":
                        return try Self.reply(BackupCancelled(restored: state.restoredBeforeCancel))
                    default:
                        state.snapshot = Self.restore(request.attempt ?? 0, "opening")
                        return try Self.reply(EmptyResult())
                    }
                }
            }
        }
    }

    private static func reply<Result: Encodable>(_ result: Result) throws -> String {
        String(decoding: try JSONEncoder().encode(CoreEnvelope(ok: true, result: result, error: nil)), as: UTF8.self)
    }

    static func restore(
        _ attempt: UInt64, _ step: String, restored: RestoredVault.Reference? = nil, error: String? = nil
    ) -> BackupSnapshot {
        BackupSnapshot(state: "ready", load: nil, restore: .init(
            attempt: attempt, vaultID: "vault-1", backupID: "bak_bbbbbbbbbb", step: step, restored: restored,
            error: error.map { AccountSyncError(code: $0, text: "Core text.") }
        ))
    }

    func set(_ snapshot: BackupSnapshot) { state.withLock { $0.snapshot = snapshot } }
    func finishBeforeCancel(_ vault: RestoredVault.Reference) { state.withLock { $0.restoredBeforeCancel = vault } }
    func count(_ op: String) -> Int { calls.filter { $0.op == op }.count }
}

@MainActor
@Suite struct BackupsTests {
    private static let vault = BackupVault(
        vaultID: "vault-1", name: "Personal", versions: 2, bytes: 2048, newestAt: 1_790_000_102
    )
    private static let other = BackupVault(
        vaultID: "vault-2", name: "Work", versions: 1, bytes: 1024, newestAt: 1_790_000_000
    )
    private static let history = BackupHistory(vaultID: "vault-1", versions: [
        BackupVersion(backupID: "bak_bbbbbbbbbb", name: "Personal", size: 1024, pushedAt: 1_790_000_102),
        BackupVersion(backupID: "bak_aaaaaaaaaa", name: "Personal", size: 1024, pushedAt: 1_790_000_101),
    ], refused: 1)

    private func opened(_ script: BackupScript) async -> BackupsModel {
        await script.install()
        let model = BackupsModel(core: MacCore(transport: script.transport))
        await model.open()
        return model
    }

    /// The model at the passphrase step, with the attempt of its restore.
    private func downloaded(_ script: BackupScript) async throws -> (BackupsModel, UInt64) {
        let model = await opened(script)
        await model.download()
        #expect(model.step == .downloading)
        // The two lists took the attempts 1 and 2.
        script.set(BackupScript.restore(3, "passphrase"))
        await model.reload()
        try #require(model.step == .passphrase)
        return (model, 3)
    }

    private func eventually(_ condition: () -> Bool) async throws {
        for _ in 0..<200 {
            if condition() { return }
            try await Task.sleep(for: .milliseconds(5))
        }
        try #require(condition())
    }

    @Test func oneVaultOpensItsHistoryWithTheNewestBackupChosen() async {
        let model = await opened(BackupScript(vaults: [Self.vault], history: Self.history))
        #expect(model.step == .versions)
        #expect(!model.hasVaultChoice)
        #expect(!model.isLoading)
        #expect(model.version?.id == "bak_bbbbbbbbbb")
        #expect(model.history?.refused == 1)
        #expect(BackupText.refused(1) == "1 backup failed a check and is not shown.")
        #expect(BackupText.refused(0) == nil)
    }

    @Test func severalVaultsWaitForAChoiceAndGoBack() async {
        let model = await opened(BackupScript(vaults: [Self.vault, Self.other], history: Self.history))
        #expect(model.step == .vaults)
        await model.show(Self.vault)
        #expect(model.step == .versions)
        #expect(model.history == Self.history)
        model.backToVaults()
        #expect(model.step == .vaults)
        #expect(model.vaults?.count == 2)
        #expect(model.history == nil)
    }

    @Test func noBackupsIsNoFailure() async {
        let model = await opened(BackupScript(vaults: []))
        #expect(model.step == .vaults)
        #expect(model.vaults?.isEmpty == true)
        #expect(model.failure == nil)
    }

    @Test(arguments: [("not_supported", true), ("plan_required", true), ("network", false)])
    func aListThatFailsSaysWhy(_ code: String, _ isFinal: Bool) async throws {
        let script = BackupScript(vaults: [Self.vault], loadError: .init(code: code, text: "Core text."))
        let model = await opened(script)
        let failure = try #require(model.failure)
        #expect(failure.code == code)
        #expect(BackupText.isFinal(failure) == isFinal)
        #expect(!model.isLoading)
        #expect(model.vaults == nil)
    }

    @Test func aWrongPassphraseAsksAgainWithoutANewDownload() async throws {
        let script = BackupScript(vaults: [Self.vault], history: Self.history)
        let (model, attempt) = try await downloaded(script)
        await model.submit(VaultPassphrase("synthetic wrong pass"))
        #expect(model.step == .opening)
        script.set(BackupScript.restore(attempt, "passphrase", error: "wrong_passphrase"))
        await model.reload()
        #expect(model.step == .passphrase)
        #expect(model.failure?.code == "wrong_passphrase")

        await model.submit(VaultPassphrase("synthetic \"old\" pass"))
        #expect(model.failure == nil)
        let vault = RestoredVault.Reference(id: "new", name: "Personal (restored)")
        script.set(BackupScript.restore(attempt, "done", restored: vault))
        await model.reload()
        #expect(model.step == .restored)
        #expect(model.restored == vault)
        #expect(script.count("backup_restore") == 1)
        #expect(script.calls.filter { $0.op == "backup_open" }.map(\.passphrase) ==
            ["synthetic wrong pass", "synthetic \"old\" pass"])
        // The restore is done: closing the sheet cancels nothing.
        model.close()
        #expect(script.count("backup_cancel") == 0)
    }

    @Test func aDamagedBackupGoesBackToTheHistory() async throws {
        let script = BackupScript(vaults: [Self.vault], history: Self.history)
        let model = await opened(script)
        await model.download()
        script.set(BackupScript.restore(3, "failed", error: "damaged"))
        await model.reload()
        #expect(model.step == .versions)
        #expect(model.failure?.code == "damaged")
        #expect(model.history == Self.history)
    }

    @Test func cancelGoesBackAndShowsAVaultThatWasDoneAlready() async throws {
        let script = BackupScript(vaults: [Self.vault], history: Self.history)
        let (model, attempt) = try await downloaded(script)
        await model.cancelRestore()
        #expect(model.step == .versions)
        #expect(script.calls.last == BackupScript.Call(op: "backup_cancel", attempt: attempt, passphrase: nil))

        await model.download()
        script.set(BackupScript.restore(4, "opening"))
        await model.reload()
        let vault = RestoredVault.Reference(id: "new", name: "Personal (restored)")
        script.finishBeforeCancel(vault)
        await model.cancelRestore()
        #expect(model.step == .restored)
        #expect(model.restored == vault)
    }

    @Test func aStartThatReturnsAfterTheCancelIsCancelledInTheCore() async throws {
        let script = BackupScript(vaults: [Self.vault], history: Self.history)
        let model = await opened(script)
        await script.transport.registerCallGate(op: "backup_restore") { _, _ in
            try await Task.sleep(for: .milliseconds(80))
            return nil
        }
        let start = Task { await model.download() }
        try await eventually { model.step == .downloading }
        await model.cancelRestore()
        #expect(model.step == .versions)
        await start.value
        #expect(model.step == .versions)
        try await eventually { script.calls.contains(.init(op: "backup_cancel", attempt: 3, passphrase: nil)) }
    }

    @Test func aLockClosesTheSheetStateAndCancels() async throws {
        let script = BackupScript(vaults: [Self.vault], history: Self.history)
        let (model, attempt) = try await downloaded(script)
        model.setLocking(true)
        #expect(!model.isOpen)
        #expect(model.history == nil)
        try await eventually {
            script.calls.contains(.init(op: "backup_cancel", attempt: attempt, passphrase: nil))
        }
        await model.open()
        #expect(!model.isOpen, "Nothing starts while Apassy locks.")
        model.setLocking(false)
        await model.open()
        #expect(model.isOpen)
    }

    @Test func anAttemptThatTheCoreEndedDropsTheOldLists() async throws {
        let script = BackupScript(vaults: [Self.vault], history: Self.history)
        let (model, _) = try await downloaded(script)
        script.set(BackupSnapshot(state: "signed_out", load: nil, restore: nil))
        await model.reload()
        #expect(model.step == .vaults)
        #expect(model.vaults == nil)
        #expect(model.history == nil)
        #expect(model.failure?.code == "signed_out")
    }

    @Test func everyCodeHasItsOwnSentence() {
        let generic = BackupText.text(.init(code: "internal", text: ""))
        for code in [
            "not_supported", "gone", "busy", "plan_required", "unreadable", "damaged", "wrong_passphrase",
            "newer_app", "already_exists", "cancelled", "local", "io", "vaults_full", "network", "limit",
            "locked", "changed", "not_found", "removed", "signed_out",
        ] {
            let text = BackupText.text(.init(code: code, text: "Core text."))
            #expect(text != generic && text != "Core text.", "\(code)")
        }
        #expect(BackupText.text(.init(code: "future", text: "New\nreason.")) == "New reason.")
    }
}
