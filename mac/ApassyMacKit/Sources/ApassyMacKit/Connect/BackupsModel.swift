import Foundation
import Observation

/// The backup history of the account and the restore of one backup as a new vault on this Mac.
///
/// The core does the work and ends it at a lock, a switch of the vault, and a sign-out. This model
/// follows only the attempts that it started: `generation` changes at each step of the owner, so a late
/// reply of an earlier step changes nothing, and an attempt that nobody waits for is cancelled.
@MainActor @Observable
public final class BackupsModel {
    public enum Step: Equatable, Sendable {
        case vaults, versions, downloading, passphrase, opening, restored
    }

    public private(set) var isOpen = false
    public private(set) var step: Step = .vaults
    public private(set) var isLoading = false
    /// `nil` until the list arrived.
    public private(set) var vaults: [BackupVault]?
    public private(set) var vault: BackupVault?
    public private(set) var history: BackupHistory?
    /// The backup that the owner chose, `nil` without a history.
    public var selection: BackupVersion.ID?
    public private(set) var restored: RestoredVault.Reference?
    public private(set) var failure: AccountSyncError?

    public var version: BackupVersion? { history?.versions.first { $0.id == selection } }

    /// With one vault the list of vaults is skipped, so there is nothing to go back to.
    public var hasVaultChoice: Bool { (vaults?.count ?? 0) > 1 }

    @ObservationIgnored private let core: MacCore
    @ObservationIgnored private let eventReload = CoreEventReload()
    @ObservationIgnored private var loadAttempt: UInt64?
    @ObservationIgnored private var restoreAttempt: UInt64?
    @ObservationIgnored private var generation = 0
    @ObservationIgnored private var read = 0
    @ObservationIgnored private var isLocking = false

    public init(core: MacCore) {
        self.core = core
    }

    // MARK: Lifetime

    public func open() async {
        guard !isLocking, !isOpen else { return }
        isOpen = true
        await loadVaults()
    }

    /// End everything: the sheet closed. A restore that is not done yet leaves nothing on this Mac.
    public func close() {
        guard isOpen else { return }
        let attempts = [loadAttempt, restoreAttempt].compactMap(\.self)
        generation += 1
        isOpen = false
        step = .vaults
        clearLists()
        restored = nil
        failure = nil
        for attempt in attempts { cancel(attempt) }
    }

    public func stop() {
        eventReload.cancel()
        close()
    }

    /// From the click on Lock until the reply, nothing new starts.
    public func setLocking(_ locking: Bool) {
        isLocking = locking
        if locking { close() }
    }

    @discardableResult
    public func receive(_ event: CoreEvent) -> Task<Void, Never>? {
        guard isOpen, event.topics.contains("connect") || event.topics.contains("session") else { return nil }
        return eventReload.schedule(event) { [weak self] _ in await self?.reload() }
    }

    // MARK: Lists

    public func loadVaults() async {
        guard isOpen else { return }
        step = .vaults
        clearLists()
        await load(BackupRequest(op: "backup_vaults"))
    }

    public func show(_ vault: BackupVault) async {
        guard isOpen, step == .vaults || step == .versions else { return }
        step = .versions
        self.vault = vault
        history = nil
        selection = nil
        await load(BackupRequest(op: "backup_versions", vaultID: vault.id))
    }

    /// Load the list again that failed.
    public func retry() async {
        if step == .versions, let vault { await show(vault) } else { await loadVaults() }
    }

    public func backToVaults() {
        guard step == .versions, hasVaultChoice else { return }
        generation += 1
        if let loadAttempt { cancel(loadAttempt) }
        loadAttempt = nil
        isLoading = false
        step = .vaults
        vault = nil
        history = nil
        selection = nil
        failure = nil
    }

    // MARK: Restore

    /// Download the chosen backup. The passphrase comes after it, so a wrong one needs no new download.
    public func download() async {
        guard step == .versions, !isLoading, let vault, let version else { return }
        step = .downloading
        guard let attempt = await begin(
            BackupRequest(op: "backup_restore", vaultID: vault.id, backupID: version.id)
        ) else { return }
        restoreAttempt = attempt
        await reload()
    }

    /// Open the downloaded backup with the passphrase that the vault had at that time.
    public func submit(_ passphrase: VaultPassphrase) async {
        guard step == .passphrase, let attempt = restoreAttempt else { return }
        // A read that started before this step still says "passphrase".
        generation += 1
        let before = generation
        failure = nil
        step = .opening
        do {
            let _: EmptyResult = try await core.backup(
                BackupRequest(op: "backup_open", attempt: attempt), passphrase: passphrase
            )
        } catch {
            guard before == generation else { return }
            fail(error)
            return
        }
        guard before == generation else { return }
        await reload()
    }

    /// Stop the restore and go back to the history. When the vault was there already, show it.
    public func cancelRestore() async {
        guard [.downloading, .passphrase, .opening].contains(step) else { return }
        generation += 1
        let before = generation
        failure = nil
        step = .versions
        // Without an attempt the start is still on its way: `begin` cancels it.
        guard let attempt = restoreAttempt else { return }
        restoreAttempt = nil
        let reply: BackupCancelled? = try? await core.backup(BackupRequest(op: "backup_cancel", attempt: attempt))
        guard before == generation, let vault = reply?.restored else { return }
        restored = vault
        step = .restored
    }

    // MARK: Core

    private func load(_ request: BackupRequest) async {
        if let loadAttempt { cancel(loadAttempt) }
        loadAttempt = nil
        isLoading = true
        guard let attempt = await begin(request) else { return }
        loadAttempt = attempt
        await reload()
    }

    /// `nil` after a failure, which is shown, and when the owner went on meanwhile.
    private func begin(_ request: BackupRequest) async -> UInt64? {
        generation += 1
        let before = generation
        failure = nil
        do {
            let started: AccountSyncAttempt = try await core.backup(request)
            guard before == generation else {
                cancel(started.attempt)
                return nil
            }
            return started.attempt
        } catch {
            if before == generation { fail(error) }
            return nil
        }
    }

    private func cancel(_ attempt: UInt64) {
        // A task of its own: the sheet that asked can be gone.
        Task { [core] in
            let _: BackupCancelled? = try? await core.backup(BackupRequest(op: "backup_cancel", attempt: attempt))
        }
    }

    func reload() async {
        guard isOpen, loadAttempt != nil || restoreAttempt != nil else { return }
        read += 1
        let request = read
        let before = generation
        do {
            let snapshot: BackupSnapshot = try await core.backup(BackupRequest(op: "backups"))
            guard request == read, before == generation else { return }
            await apply(snapshot)
        } catch {
            guard request == read, before == generation else { return }
            fail(error)
        }
    }

    private func apply(_ snapshot: BackupSnapshot) async {
        if let restoreAttempt {
            guard let restore = snapshot.restore, restore.attempt == restoreAttempt else {
                return end(state: snapshot.state)
            }
            apply(restore)
        }
        guard let loadAttempt else { return }
        guard let load = snapshot.load, load.attempt == loadAttempt else {
            return end(state: snapshot.state)
        }
        guard load.step != "working" else { return }
        self.loadAttempt = nil
        isLoading = false
        if let error = load.error {
            failure = error
        } else if let vaults = load.vaults {
            self.vaults = vaults
            if vaults.count == 1 { await show(vaults[0]) }
        } else if let history = load.history, history.vaultID == vault?.id {
            self.history = history
            selection = history.versions.first?.id
        }
    }

    private func apply(_ restore: BackupRestore) {
        switch restore.step {
        case "downloading": step = .downloading
        case "passphrase":
            step = .passphrase
            failure = restore.error
        case "opening": step = .opening
        case "done":
            restoreAttempt = nil
            restored = restore.restored
            step = .restored
        default:
            restoreAttempt = nil
            step = .versions
            failure = restore.error ?? AccountSyncError(code: "internal", text: "")
        }
    }

    /// The core ended the attempt: a lock, another vault, or another account. The lists can be old too.
    private func end(state: String) {
        clearLists()
        step = .vaults
        failure = AccountSyncError(code: state == "ready" ? "changed" : state, text: "")
    }

    private func fail(_ error: any Error) {
        let failure = AccountSyncError(code: ConnectModel.code(for: error), text: ConnectModel.text(for: error) ?? "")
        if step == .opening, ["not_found", "changed", "locked", "signed_out"].contains(failure.code) {
            // The core has no copy any more.
            clearLists()
            step = .vaults
        } else if step == .opening {
            step = .passphrase
        } else if step == .downloading {
            if let restoreAttempt { cancel(restoreAttempt) }
            restoreAttempt = nil
            step = .versions
        }
        loadAttempt = nil
        isLoading = false
        self.failure = failure
    }

    private func clearLists() {
        loadAttempt = nil
        restoreAttempt = nil
        isLoading = false
        vaults = nil
        vault = nil
        history = nil
        selection = nil
    }
}
