import Foundation
import Observation

/// The combined list of all unlocked vaults, and the selection in it.
///
/// `SessionModel` owns this model and clears it in the same step as its own list, so no row outlives
/// a lock. The core reads nothing for it before `start()`. After that, this model owns the
/// selection: `SessionModel.selection` is the same item when it is in the active vault, and nil when
/// it is in an additional vault. An action of the active vault therefore never gets the item number
/// of another vault.
@MainActor @Observable
public final class MultiVaultModel {
    /// What the detail column can show for the selection.
    public enum Detail: Equatable, Sendable {
        case none
        case loading(VaultItemID)
        /// The item is `SessionModel.selectedItem`. Every item action can use it.
        case active(VaultItemID, ItemDetails)
        /// Read only. Reveal, copy, edit, move, and share need `makeActive(_:)` first.
        case additional(MultiVaultItemDetails)
    }

    /// Every vault of the vault list, also the locked ones.
    public private(set) var vaults: [VaultStatus] = []
    /// The rows of the filter, by name. Equal names are next to each other.
    public private(set) var items: [MultiVaultItem] = []
    /// The folders of the vaults that the filter covers, also the empty ones.
    public private(set) var folders: [MultiVaultFolder] = []
    /// Tell the owner about these vaults: the list is not complete.
    public private(set) var failures: [MultiVaultFailure] = []
    public private(set) var selection: VaultItemID?
    public private(set) var isStarted = false
    public private(set) var isLoading = false
    /// The vault whose unlock is running.
    public private(set) var unlocking: String?
    /// Why the last unlock failed. Show it beside the passphrase field.
    public private(set) var unlockError: CoreError?
    /// Why the list or the details could not be read.
    public private(set) var error: CoreError?

    public var filter = MultiVaultFilter() {
        didSet {
            if filter != oldValue { filterChanged() }
        }
    }

    private var additional: MultiVaultItemDetails?

    @ObservationIgnored weak var session: SessionModel?
    @ObservationIgnored private let core: MacCore
    // Each counter invalidates older replies from the same type of read.
    @ObservationIgnored private var listRead = 0
    @ObservationIgnored private var detailRead = 0
    /// Changes when the vault session ends. A reply from an earlier session changes nothing.
    @ObservationIgnored private var scope = 0
    @ObservationIgnored private var generation: UInt64 = 0
    @ObservationIgnored private var unlockCancelled = false
    /// The vaults that the core is locking. No list is read until it replies, so no row comes back.
    @ObservationIgnored private var locking: Set<String> = []
    @ObservationIgnored private(set) var filterTask: Task<Void, Never>?
    /// The selection before a lock or a switch. The next list selects it again if it is there.
    @ObservationIgnored private var resume: VaultItemID?

    init(core: MacCore) {
        self.core = core
    }

    public var activeVault: VaultStatus? { vaults.first(where: \.isActive) }

    public var unlockedVaults: [VaultStatus] { vaults.filter(\.isUnlocked) }

    /// The vaults that lock together with the active one.
    public var additionalVaults: [VaultStatus] { vaults.filter { $0.isUnlocked && !$0.isActive } }

    public func vault(_ id: String) -> VaultStatus? { vaults.first { $0.id == id } }

    public func folder(_ id: VaultFolderID) -> MultiVaultFolder? { folders.first { $0.id == id } }

    public var detail: Detail {
        guard let selection, let vault = self.vault(selection.vault), vault.isUnlocked else { return .none }
        if vault.isActive {
            guard let session, session.selection == selection.item,
                  let item = session.selectedItem, item.id == selection.item else { return .loading(selection) }
            return .active(selection, item)
        }
        guard let additional, additional.id == selection, additional.unlockID == vault.unlockID else {
            return .loading(selection)
        }
        return .additional(additional)
    }

    /// Start the combined list. Call it when the view that shows it appears.
    public func start() async {
        guard !isStarted else { return }
        isStarted = true
        await reload()
    }

    public func reload() async {
        guard isStarted, let session, session.session?.state == .unlocked, !session.isWorking,
              locking.isEmpty, !Task.isCancelled else { return }
        listRead += 1
        let read = listRead
        let filter = filter
        generation = max(generation + 1, DispatchTime.now().uptimeNanoseconds)
        isLoading = true
        defer {
            if read == listRead { isLoading = false }
        }
        do {
            let snapshot = try await core.multiVaultItems(filter, generation: generation)
            guard read == listRead, filter == self.filter, !Task.isCancelled else { return }
            error = nil
            if vaults != snapshot.vaults { vaults = snapshot.vaults }
            if folders != snapshot.folders { folders = snapshot.folders }
            if failures != snapshot.failures { failures = snapshot.failures }
            if items != snapshot.items { items = snapshot.items }
            await settleSelection()
        } catch {
            guard read == listRead, filter == self.filter, !Task.isCancelled else { return }
            switch error {
            case CoreError.changed where filter.vault != nil:
                // The vault of the filter locked.
                self.filter.vault = nil
            case CoreError.notFound where filter.folder != nil:
                self.filter.folder = nil
            default:
                receive(error)
            }
        }
    }

    /// Select an item of any unlocked vault. The details come from the vault of the item.
    public func select(_ id: VaultItemID?) async {
        guard let session, session.session?.state == .unlocked, !session.isWorking else { return }
        resume = nil
        detailRead += 1
        let read = detailRead
        guard let id, let vault = self.vault(id.vault), let unlockID = vault.unlockID else {
            selection = nil
            additional = nil
            await session.selectItem(nil)
            return
        }
        selection = id
        if vault.isActive {
            additional = nil
            await session.selectItem(id.item)
            return
        }
        if additional?.id != id { additional = nil }
        await session.selectItem(nil)
        do {
            let details = try await core.multiVaultItem(id, unlockID: unlockID)
            guard read == detailRead, !Task.isCancelled else { return }
            additional = details
        } catch {
            guard read == detailRead, !Task.isCancelled else { return }
            additional = nil
            if case CoreError.changed = error {
                // This vault locked after the list was read.
                await reload()
            } else {
                receive(error)
            }
        }
    }

    /// Unlock one more vault for reading. The active vault and its agents do not change. The core
    /// opens the file with the passphrase and keeps no copy of it.
    @discardableResult
    public func unlock(_ vault: String, passphrase: VaultPassphrase) async -> Bool {
        guard isStarted, unlocking == nil, let session, session.session?.state == .unlocked,
              !session.isWorking else { return false }
        unlocking = vault
        unlockError = nil
        unlockCancelled = false
        let scope = scope
        let result: Result<MultiVaultStatus, any Error>
        do {
            result = .success(try await core.multiVaultUnlock(vault, passphrase: passphrase))
        } catch {
            result = .failure(error)
        }
        // A lock already cleared this state, and the core refused or locked the vault.
        guard scope == self.scope else { return false }
        unlocking = nil
        switch result {
        case .success(let status):
            if unlockCancelled {
                // The unlock finished before the cancel reached the core.
                await lockInCore(vault)
                return false
            }
            vaults = status.vaults
            await refresh()
            return self.vault(vault)?.isUnlocked == true
        case .failure(let error):
            let failure = error as? CoreError ?? .internal("The core operation failed.")
            if failure != .cancelled { unlockError = failure }
            // The vault state in this list was old.
            if failure == .changed { await refresh() }
            return false
        }
    }

    /// Stop the unlock that is running. Its vault stays locked.
    public func cancelUnlock() async {
        guard let vault = unlocking, !unlockCancelled else { return }
        unlockCancelled = true
        _ = try? await core.multiVaultLock(vault)
    }

    public func clearUnlockError() {
        unlockError = nil
    }

    public func clearError() {
        error = nil
    }

    /// Lock one additional vault. `SessionModel.lock()` locks the active vault and all others.
    public func lock(_ id: String) async {
        guard let vault = self.vault(id), vault.isUnlocked, !vault.isActive else { return }
        // Hide the data before the core replies.
        listRead += 1
        isLoading = false
        vaults = vaults.map { $0.id == id ? $0.locked : $0 }
        items.removeAll { $0.id.vault == id }
        folders.removeAll { $0.id.vault == id }
        failures.removeAll { $0.vault == id }
        if selection?.vault == id {
            detailRead += 1
            selection = nil
            additional = nil
        }
        await lockInCore(id)
    }

    /// Make a vault the active one, for the actions that change or reveal a credential. The waiting
    /// requests and the temporary access of the earlier vault end, and agents use only the new one.
    ///
    /// An unlocked vault needs no passphrase again, and all other vaults stay unlocked. For a locked
    /// vault, every vault locks, and the unlock screen of the chosen vault shows. In both cases the
    /// selection comes back. `SessionModel.error` says why a switch failed.
    public func makeActive(_ id: String) async {
        guard let vault = self.vault(id), !vault.isActive, let session, !session.isWorking else { return }
        if let unlockID = vault.unlockID {
            await session.activate(id, unlockID: unlockID)
        } else {
            await session.open(path: vault.path)
        }
    }

    // MARK: - Session model

    /// Select an item of the active vault, for the callers that know only its number.
    func selectActive(_ item: Int64?) async {
        guard let item else {
            await select(nil)
            return
        }
        guard let activeVault else {
            // The first list is not here yet. `settleSelection` takes this selection over.
            await session?.selectItem(item)
            return
        }
        await select(VaultItemID(vault: activeVault.id, item: item))
    }

    /// Discard the replies that are still in flight and the open details. Keep the rows.
    func invalidateReads() {
        filterTask?.cancel()
        filterTask = nil
        listRead += 1
        detailRead += 1
        isLoading = false
        additional = nil
    }

    /// The active vault locked or changed. The next list has the vaults that are still unlocked.
    ///
    /// After a switch between two unlocked vaults, the vault filter stays. The search, the kind, and
    /// the folder go, so that nothing hides the item that the owner switched for.
    func reset(keepsVaultFilter: Bool = false) {
        invalidateReads()
        scope += 1
        resume = selection ?? resume
        selection = nil
        vaults = []
        items = []
        folders = []
        failures = []
        unlocking = nil
        unlockCancelled = false
        unlockError = nil
        error = nil
        var next = MultiVaultFilter()
        if keepsVaultFilter { next.vault = filter.vault }
        filter = next
    }

    // MARK: - Private

    private func filterChanged() {
        // Invalidate a read as soon as the filter changes, also when it changes back later.
        listRead += 1
        isLoading = false
        filterTask?.cancel()
        filterTask = nil
        guard isStarted, session?.session?.state == .unlocked else { return }
        filterTask = Task { [weak self] in
            guard let self, !Task.isCancelled else { return }
            await self.reload()
            if !Task.isCancelled { self.filterTask = nil }
        }
    }

    /// Keep the selection when the list still has it. Otherwise select the first row.
    private func settleSelection() async {
        var wanted = resume ?? selection
        if wanted == nil, let activeVault, let item = session?.selection {
            wanted = VaultItemID(vault: activeVault.id, item: item)
        }
        resume = nil
        let current = items.first { $0.id == wanted } ?? items.first
        guard let current else {
            if selection != nil || session?.selection != nil { await select(nil) }
            return
        }
        let shown: Bool = switch detail {
        case .active(let id, let item): id == current.id && item.revision == current.summary.revision
        case .additional(let details):
            details.id == current.id && details.item.revision == current.summary.revision
        case .none, .loading: false
        }
        if !shown || selection != current.id { await select(current.id) }
    }

    private func lockInCore(_ vault: String) async {
        let scope = scope
        locking.insert(vault)
        let failure: (any Error)?
        do {
            _ = try await core.multiVaultLock(vault)
            failure = nil
        } catch {
            failure = error
        }
        locking.remove(vault)
        guard scope == self.scope else {
            // A switch can end while this lock runs. Its list had to wait for the reply.
            await refresh()
            return
        }
        if filter.vault == vault { filter.vault = nil }
        // The list has the real state, also after a failure.
        await refresh()
        if let failure { receive(failure) }
    }

    /// Complete the refresh after a change even if its caller was cancelled.
    private func refresh() async {
        await Task { await reload() }.value
    }

    private func receive(_ error: any Error) {
        switch error as? CoreError {
        case .cancelled:
            break
        case .locked, .noVault:
            // The active vault locked. The `session` event updates `SessionModel`.
            reset()
        case let coreError:
            self.error = coreError ?? .internal("The core operation failed.")
        }
    }
}
