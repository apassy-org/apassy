import ApassyVaultKit
import AuthenticationServices
import Foundation
import Observation

/// Moving logins, one-time passwords, passkeys, and the other items (cards, Wi-Fi networks,
/// documents, notes, keys) between Apassy and another app with Apple's credential exchange
/// (iOS 26). The export takes logins only. The system shows its own screens, and the data goes from app to
/// app in memory: Apassy writes no file. Each import and each export starts with its own owner
/// check, before Apassy reads what the other app sent or reads keys out of the vault.
@available(iOS 26.0, macOS 26.0, *)
@MainActor
@Observable
final class CredentialExchangeModel {
    /// The system side, so the tests can pass their own.
    struct System {
        /// Read what another app sent (`ASCredentialImportManager.importCredentials(token:)`).
        var importCredentials: @MainActor (UUID) async throws -> ASExportedCredentialData
        /// Show the export sheet of the system; answers the format that the other app takes.
        var requestExport: @MainActor () async throws -> ASExportedCredentialData.FormatVersion
        /// Hand the data to the other app (`ASCredentialExportManager.exportCredentials`).
        var exportCredentials: @MainActor (ASExportedCredentialData) async throws -> Void
    }

    enum State: Equatable {
        case idle
        /// Another app sent its data; the owner imports it once the vault is open.
        case importWaiting
        case working(String)
        /// The owner picked the other app, then the vault locked (the sheet of the system can
        /// send Apassy to the background). Nothing was read from the vault. The owner unlocks
        /// it and continues; Apassy asks again before it reads the keys.
        case exportPaused
        case finished(String)
        case failed(String)
    }

    private(set) var state: State = .idle
    /// The token of the import that waits. It names the data in the system, not the data itself.
    @ObservationIgnored private var token: UUID?
    /// An export that waits for the unlock, bound to the vault that the owner chose it in. The
    /// owner picked the other app for this vault only: no other vault may take its place.
    private struct PendingExport: Equatable {
        var format: ASExportedCredentialData.FormatVersion
        var vaultID: String
    }

    @ObservationIgnored private var pending: PendingExport?
    /// The duplicate groups of the vault after an import finished (0 before, after an export, and
    /// when the core cannot tell): the screen then offers "Review duplicates".
    private(set) var duplicateGroups = 0
    /// The vault of the import and the export; the duplicates screen opens on it.
    @ObservationIgnored let vault: VaultModel
    @ObservationIgnored private let system: System
    /// The writes of an import into the vault. The end of its vault session (a lock, the
    /// background, a removal) cancels it, and each call to the vault checks the session first, so
    /// no call starts after the vault starts to close, even when it opens again at once.
    @ObservationIgnored private var importWork: Task<CredentialExchangeImport.Report, Never>?

    init(vault: VaultModel, system: System) {
        self.vault = vault
        self.system = system
    }

    var isWorking: Bool {
        if case .working = state { return true }
        return false
    }

    // MARK: Import

    /// iOS opened Apassy with `ASCredentialExchangeActivity` and its token.
    func receive(token: UUID) {
        guard !isWorking else { return }
        self.token = token
        duplicateGroups = 0
        state = .importWaiting
    }

    /// The import that waits, after the owner check: read the other app's data, save the logins,
    /// one-time passwords, passkeys, and other items, and say what happened in counts.
    ///
    /// The import belongs to the vault session that the owner confirmed it in. A lock, the
    /// background, a removal, or another vault before the read ends it with nothing saved. After
    /// the read, the end of the session cancels the writes (`VaultModel.whenSessionEnds`), and
    /// each call to the vault checks the session just before it starts: no call starts after the
    /// vault starts to close, also when the vault opens again in a new session. A write that was
    /// in the core when the vault started to close may end; the owner hears what was saved.
    func importNow() async {
        guard let token, !isWorking else { return }
        guard let session = vault.currentSession else {
            state = .failed("Unlock the vault first.")
            return
        }
        guard await vault.gate.confirm(reason: "Import passwords, passkeys, and other items from another app"),
            vault.isOpen(session), self.token == token
        else { return }
        state = .working("Importing…")
        let data: ASExportedCredentialData
        do {
            data = try await system.importCredentials(token)
        } catch {
            self.token = nil
            state = Self.isCancel(error) ? .idle : .failed("Apassy could not read what the other app sent. Start the export there again.")
            return
        }
        self.token = nil
        // The last check before the first write.
        guard vault.isOpen(session) else {
            state = .failed(Self.importClosed)
            return
        }
        let plan = CredentialExchangeImport.plan(data)
        let vault = self.vault
        let service = vault.service
        // On the main actor, like the vault: the check of the session and the start of each call
        // run with no await between them.
        let work = Task { @MainActor in
            await CredentialExchangeImport.run(plan, service: service, mayGoOn: { vault.isOpen(session) })
        }
        importWork = work
        let binding = vault.whenSessionEnds(session) { work.cancel() }
        let report = await withTaskCancellationHandler {
            await work.value
        } onCancel: {
            work.cancel()
        }
        vault.endSessionWork(binding)
        if importWork == work { importWork = nil }
        guard !work.isCancelled, !report.stopped, vault.isOpen(session) else {
            state = .failed(Self.importClosed + " " + report.summary)
            return
        }
        await vault.didImport()
        await checkDuplicates()
        state = .finished(report.summary)
    }

    static let importClosed = "The import stopped: the vault closed."

    /// The app goes to the background: the writes of an import stop at once (the vault's own
    /// `enterBackground` ends the session, too, which cancels them as well). An export waits in
    /// the sheet of the system, which can send Apassy to the background: it is not cancelled, and
    /// it checks the vault itself before it reads and before it hands over.
    func enterBackground() {
        importWork?.cancel()
    }

    /// Count the duplicate groups after an import: an import often brings items that the vault had.
    /// An error leaves no offer; the duplicates screen says it itself.
    func checkDuplicates() async {
        guard vault.isUnlocked else {
            duplicateGroups = 0
            return
        }
        duplicateGroups = (try? await vault.service.duplicates().count) ?? 0
    }

    /// Count again when the owner comes back from the duplicates screen. Only an import's offer
    /// changes: an export makes none.
    func refreshDuplicates() async {
        guard duplicateGroups > 0, case .finished = state else { return }
        await checkDuplicates()
    }

    func cancelImport() {
        guard !isWorking else { return }
        token = nil
        state = .idle
    }

    // MARK: Export

    /// Hand every login, one-time password, and passkey to another app that the owner picks in
    /// the sheet of the system. The keys leave the vault only after the owner check and the pick,
    /// straight into the system call. When the vault locked during the pick, the export waits
    /// (`exportPaused`) and nothing is read. The same happens when another vault is open after the
    /// pick: the export belongs to the vault that the owner started it in.
    func export() async {
        guard !isWorking, let session = vault.currentSession else { return }
        let vaultID = session.vaultID
        guard await vault.gate.confirm(reason: "Export your logins and passkeys to another app"), vault.isOpen(session)
        else { return }
        pending = nil
        duplicateGroups = 0
        state = .working("Waiting for the other app…")
        do {
            let format = try await system.requestExport()
            await handOver(format: format, vaultID: vaultID)
        } catch {
            fail(error)
        }
    }

    /// Whether the vault that is open now, in the foreground, is the one that the paused export
    /// belongs to. A time away during the pick of the other app counts as open when the vault is
    /// open again on return: the owner check was made, and nothing was read yet.
    private func isExportVaultOpen(_ vaultID: String) -> Bool {
        vault.currentSession?.vaultID == vaultID && !Task.isCancelled
    }

    /// Whether `resumeExport` can run now: the vault of the export is open again. Another vault
    /// does not count.
    var canResumeExport: Bool {
        guard state == .exportPaused, let pending else { return false }
        return isExportVaultOpen(pending.vaultID)
    }

    /// The export waits, and a vault other than its own is selected. The owner opens the first
    /// vault again to go on, or cancels.
    var exportWaitsForAnotherVault: Bool {
        guard state == .exportPaused, let pending else { return false }
        return vault.vault?.id != pending.vaultID
    }

    /// Go on with the export that waited for the unlock. The owner check runs again before Apassy
    /// reads the keys, and the other app and the vault stay the ones the owner picked.
    func resumeExport() async {
        guard canResumeExport, let waiting = pending else { return }
        guard await vault.gate.confirm(reason: "Continue the export of your logins and passkeys") else { return }
        // The check took time. The vault and the export must be the same when it ends.
        guard state == .exportPaused, pending == waiting, isExportVaultOpen(waiting.vaultID) else { return }
        state = .working("Exporting…")
        await handOver(format: waiting.format, vaultID: waiting.vaultID)
    }

    /// Stop the export that waits.
    func cancelPausedExport() {
        guard state == .exportPaused else { return }
        pending = nil
        state = .idle
    }

    /// Read the data out of the vault and give it to the other app at once. Only the vault that
    /// the export belongs to can give data: before the read and after it, another vault ends in a
    /// pause, and the data that was read goes nowhere.
    ///
    /// From the read on, the export belongs to one vault session: a lock, the background, or a
    /// cancel during the read drops what was read, and the export waits.
    private func handOver(format: ASExportedCredentialData.FormatVersion, vaultID: String) async {
        guard isExportVaultOpen(vaultID), let session = vault.currentSession else {
            pause(format, vaultID: vaultID)
            return
        }
        state = .working("Exporting…")
        do {
            let export = try await vault.service.credentialExport()
            guard vault.isOpen(session) else {
                pause(format, vaultID: vaultID)
                return
            }
            let data = CredentialExchangeExport.data(export, vaultID: vaultID, formatVersion: format)
            let count = data.accounts.reduce(0) { $0 + $1.items.count }
            let withheld = CredentialExchangeExport.withheldPasskeys(export)
            // The last check before the keys leave the vault.
            guard vault.isOpen(session) else {
                pause(format, vaultID: vaultID)
                return
            }
            try await system.exportCredentials(data)
            pending = nil
            var message = "Exported \(count) \(count == 1 ? "login" : "logins")."
            if export.skipped > 0 {
                message += " \(export.skipped) other \(export.skipped == 1 ? "item stays" : "items stay") in Apassy only: the transfer takes logins."
            }
            if withheld > 0 {
                message += " \(withheld) \(withheld == 1 ? "passkey stays" : "passkeys stay") in Apassy only: \(withheld == 1 ? "it has" : "they have") PRF or large blob data, which this version of iOS cannot transfer. Update to iOS 26.4 or later to move \(withheld == 1 ? "it" : "them")."
            }
            state = .finished(message)
        } catch let error as VaultError where error.code == .locked {
            pause(format, vaultID: vaultID)
        } catch {
            fail(error)
        }
    }

    private func pause(_ format: ASExportedCredentialData.FormatVersion, vaultID: String) {
        pending = PendingExport(format: format, vaultID: vaultID)
        state = .exportPaused
    }

    private func fail(_ error: any Error) {
        pending = nil
        if Self.isCancel(error) {
            state = .idle
        } else {
            state = .failed((error as? VaultError)?.message ?? "The export did not finish. Nothing was changed in Apassy.")
        }
    }

    func dismiss() {
        guard !isWorking, state != .exportPaused else { return }
        duplicateGroups = 0
        state = token == nil ? .idle : .importWaiting
    }

    /// The owner closed the sheet of the system.
    static func isCancel(_ error: any Error) -> Bool {
        if error is CancellationError { return true }
        if let error = error as? ASAuthorizationError, error.code == .canceled { return true }
        let ns = error as NSError
        return ns.domain == ASAuthorizationError.errorDomain && ns.code == ASAuthorizationError.Code.canceled.rawValue
    }
}
