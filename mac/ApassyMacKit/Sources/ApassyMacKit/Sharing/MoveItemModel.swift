import Foundation
import Observation

/// What the owner sees before a move inside a vault.
public struct MovePreview: Equatable, Sendable {
    public let changes: [AccessChange]
    /// Consequences other than access, in full sentences.
    public let notes: [String]

    public init(changes: [AccessChange], notes: [String] = []) {
        self.changes = changes
        self.notes = notes
    }
}

/// The steps of the Move dialog: a destination, the consequences, and the move.
///
/// Inside a vault it changes only the chosen membership. The other folders of the item stay. To another
/// vault it moves the whole item, which leaves all its folders. `VaultTransferService` does that move.
@MainActor @Observable
public final class MoveItemModel {
    public enum Step: Equatable, Sendable {
        case choose, review
        /// The item is in the other vault on this Mac. `sync` says what the other devices have.
        case moved
        /// Apassy cannot tell where the item is. The owner must look before another try.
        case unconfirmed
    }

    public enum Destination: Hashable, Sendable {
        case noFolder
        case folder(String)

        var uuid: String? {
            if case .folder(let uuid) = self { return uuid }
            return nil
        }
    }

    public struct Choice: Equatable, Identifiable, Sendable {
        public let destination: Destination
        public let title: String
        public let isCurrent: Bool

        public var id: Destination { destination }
    }

    public private(set) var step = Step.choose
    public private(set) var item: ItemDetails?
    public private(set) var memberships: [ItemFolder] = []
    public private(set) var vaults: [VaultStatus] = []
    /// The vault that holds the item.
    public private(set) var home: VaultStatus?
    /// The other vault that the owner chose. Nil: the vault of the item.
    public private(set) var otherVault: VaultStatus?
    /// The review of a move inside the vault.
    public private(set) var preview: MovePreview?
    /// The review of a move to another vault. It works once, until it expires.
    public private(set) var transferPreview: VaultTransferPreview?
    /// The copy is in the other vault, and the item is still in its old one too.
    public private(set) var sourceRemains = false
    /// Where the item is after a move to another vault, with the vault.
    public private(set) var movedPath: String?
    public private(set) var isWorking = false
    /// The move runs, or the owner check for it is open. The dialog must stay.
    public private(set) var isCommitting = false
    public private(set) var error: String?
    /// Why the last step of a move to another vault did not finish.
    public private(set) var transferError: VaultTransferError?
    /// The membership that a move inside the vault changes. Nil: the item is in no folder, or the owner
    /// must choose one of several.
    public var source: String? {
        didSet { if source != oldValue { resetChoice() } }
    }
    public var destination: Destination?
    /// Shows the owner check of a move to another vault.
    public let transfer: VaultTransferService

    private var otherTree: FolderTree?
    /// The last attempt of this dialog that changed a vault, or can have changed one.
    private var committed: UInt64?
    @ObservationIgnored private let sharing: SharingModel
    @ObservationIgnored private let id: Int64
    @ObservationIgnored private let requestedSource: String?
    @ObservationIgnored private let expectedVault: VaultStatus?
    @ObservationIgnored private var read = 0
    @ObservationIgnored private var expiry: Task<Void, Never>?

    /// `vault` is the active vault of the list that showed the item. In another unlock the same number can
    /// name another item, so the dialog then does not open it.
    public init(sharing: SharingModel, item: Int64, source: String? = nil, vault: VaultStatus? = nil) {
        self.sharing = sharing
        transfer = sharing.transfer
        id = item
        requestedSource = source
        expectedVault = vault
    }

    /// The sync after a move to another vault. Nil until this dialog changed a vault. A later move can replace
    /// its report, and then nothing is known.
    public var sync: VaultTransferSyncState? {
        guard let committed else { return nil }
        guard let last = transfer.syncs.last, last.attempt == committed else { return .unknown }
        return last.sync
    }

    private var tree: FolderTree? { otherVault == nil ? sharing.tree : otherTree }

    public var vaultName: String { home?.name ?? sharing.vaultName ?? "This vault" }

    /// The item is in several folders, and the owner did not say which one it leaves.
    public var needsSource: Bool { otherVault == nil && source == nil && !memberships.isEmpty }

    /// "No folder" first, then every folder by its full path.
    public var choices: [Choice] {
        guard let tree else { return [] }
        let held = otherVault == nil ? Set(memberships.map(\.uuid)) : []
        let folders = tree.folders
            .map { folder in
                Choice(
                    destination: .folder(folder.uuid),
                    title: tree.path(to: folder.uuid).map(\.name).joined(separator: " / "),
                    isCurrent: held.contains(folder.uuid)
                )
            }
            .sorted {
                let order = $0.title.localizedStandardCompare($1.title)
                return order == .orderedSame
                    ? ($0.destination.uuid ?? "") < ($1.destination.uuid ?? "") : order == .orderedAscending
            }
        let top = Choice(
            destination: .noFolder, title: "No folder", isCurrent: otherVault == nil && memberships.isEmpty
        )
        return [top] + folders
    }

    public var canReview: Bool {
        guard item != nil, !isWorking, !needsSource, step == .choose || step == .review, let destination else { return false }
        return choices.contains { $0.destination == destination && !$0.isCurrent }
    }

    public var canGoBack: Bool { step == .review && !isWorking && !sourceRemains }

    /// The full path before the move, with the vault.
    public var sourcePath: String {
        path(vaultName, folder: memberships.first { $0.uuid == source }?.path)
    }

    public var destinationPath: String {
        let folder = destination?.uuid.flatMap { uuid in tree?.path(to: uuid).map(\.name) }
        return path(otherVault?.name ?? vaultName, folder: folder)
    }

    /// The folders that a move inside the vault does not change.
    public var remaining: [String] {
        guard otherVault == nil else { return [] }
        return memberships.filter { $0.uuid != source }.map { $0.path.joined(separator: " / ") }
    }

    // MARK: - Choose

    public func load() async {
        let current = begin()
        defer { end(current) }
        do {
            let list = try await sharing.vaultStatuses()
            guard let active = list.first(where: \.isActive), let unlockID = active.unlockID,
                  expectedVault.map({ $0.id == active.id && $0.unlockID == unlockID }) ?? true else {
                throw Self.vaultChanged
            }
            let details = try await sharing.itemDetails(
                VaultItemID(vault: active.id, item: id), unlockID: unlockID
            )
            let folders = try await sharing.memberships(of: id)
            if sharing.tree == nil { await sharing.reloadFolders() }
            guard current == read else { return }
            home = active
            vaults = list
            memberships = folders
            source = Self.source(requestedSource, of: folders)
            item = details
        } catch {
            guard current == read else { return }
            show(error)
        }
    }

    /// Choose the vault of the destination. A locked vault cannot take the item.
    public func choose(vault: VaultStatus) async {
        guard let home, step == .choose, !isWorking, vault.isUnlocked,
              vault.id != (otherVault ?? home).id else { return }
        resetChoice()
        otherTree = nil
        guard vault.id != home.id else {
            otherVault = nil
            return
        }
        otherVault = vault
        let current = begin()
        defer { end(current) }
        do {
            try await readDestination(vault.id, current)
            if current == read { destination = .noFolder }
        } catch {
            guard current == read else { return }
            otherVault = nil
            show(error)
        }
    }

    private func readDestination(_ vault: String, _ current: Int) async throws {
        let found = try await sharing.moveDestination(vault)
        guard current == read else { return }
        if let failure = found.failures.first(where: { $0.vault == vault }) {
            throw SharingFailure(code: "unavailable", message: failure.message)
        }
        guard let status = found.vaults.first(where: { $0.id == vault }), status.isUnlocked else {
            throw Self.destinationLocked
        }
        vaults = found.vaults
        otherVault = status
        otherTree = FolderTree(destination: found.folders)
    }

    /// The vault list changed. A review is good only for one unlock of the other vault.
    public func vaultsChanged(_ list: [VaultStatus]) {
        guard item != nil, !isCommitting, step == .choose || step == .review else { return }
        vaults = list
        guard let otherVault, list.first(where: { $0.id == otherVault.id })?.unlockID != otherVault.unlockID else {
            return
        }
        stopReading()
        if sourceRemains {
            dropPreview()
        } else {
            resetChoice()
            self.otherVault = nil
            otherTree = nil
        }
        error = nil
        transferError = Self.destinationLocked
    }

    // MARK: - Review

    /// Read who has access now, and show what the move changes for each person.
    public func review() async {
        guard canReview else { return }
        let current = begin()
        defer { end(current) }
        if otherVault != nil {
            await prepareTransfer(current)
            return
        }
        do {
            let next = try await makePreview()
            guard current == read else { return }
            preview = next
            step = .review
        } catch {
            guard current == read else { return }
            show(error)
        }
    }

    public func back() {
        guard canGoBack else { return }
        step = .choose
        dropPreview()
        error = nil
        transferError = nil
    }

    /// The dialog closed, or the vault locked: ignore every answer that is still on its way, and stop a
    /// transfer that did not start to write.
    public func cancel() {
        stopReading()
        dropPreview()
    }

    private func prepareTransfer(_ current: Int) async {
        // `prepare` itself replaces an earlier preview. A separate cancel could end the new one.
        expiry?.cancel()
        expiry = nil
        transferPreview = nil
        do {
            let request = try await transferRequest(current)
            guard current == read else { return }
            let next = try await transfer.prepare(request, for: self)
            guard current == read else { return }
            transferPreview = next
            step = .review
            endPreview(next.digest, at: transfer.expiresAt)
        } catch {
            guard current == read else { return }
            await showTransfer(error, current)
        }
    }

    /// Each preview uses the unlocks and the revision of this moment. The core refuses all others.
    private func transferRequest(_ current: Int) async throws -> VaultTransferRequest {
        let list = try await sharing.vaultStatuses()
        guard let home, let from = VaultTransferRequest.Place(home),
              list.first(where: { $0.id == home.id })?.unlockID == from.unlockID else { throw Self.vaultChanged }
        guard let other = list.first(where: { $0.id == otherVault?.id }),
              let to = VaultTransferRequest.Place(other) else { throw Self.destinationLocked }
        let details = try await sharing.itemDetails(
            VaultItemID(vault: home.id, item: id), unlockID: from.unlockID
        )
        if current == read {
            vaults = list
            otherVault = other
            item = details
            transfer.syncs.remember(list)
        }
        return VaultTransferRequest(
            source: from, destination: to, item: id, revision: details.revision, folder: destination?.uuid
        )
    }

    private func endPreview(_ digest: String, at end: Date?) {
        guard let end else { return }
        expiry = Task { [weak self] in
            let left = end.timeIntervalSinceNow
            if left > 0 { try? await Task.sleep(for: .seconds(left)) }
            guard let self, !Task.isCancelled, !self.isCommitting,
                  self.transferPreview?.digest == digest else { return }
            self.dropPreview()
            self.transferError = .expired
        }
    }

    // MARK: - Move

    /// Move the item. Returns false when the owner must look again. After a move to another vault the step is
    /// `moved`: keep the dialog open, because the other vault can still wait to sync.
    public func commit(undoManager: UndoManager?) async -> Bool {
        guard step == .review, !isWorking else { return false }
        if let transferPreview { return await commitTransfer(transferPreview) }
        guard let preview, let destination else { return false }
        let current = begin()
        isCommitting = true
        defer {
            isCommitting = false
            end(current)
        }
        do {
            let next = try await makePreview()
            guard current == read else { return false }
            guard next == preview else {
                self.preview = next
                error = "The access changed. Check it again before you move the item."
                return false
            }
            try await sharing.applyFolderChanges(
                [change(to: destination.uuid)], undoManager: undoManager, in: home?.unlockID
            )
            return true
        } catch {
            guard current == read else { return false }
            show(error)
            return false
        }
    }

    /// Stop a move to another vault that waits for the owner or reads the people. `commit` returns after
    /// the core confirmed that. It comes too late when the move already writes.
    public func stopTransfer() async {
        guard isCommitting else { return }
        await transfer.stop(for: self)?.value
    }

    private func commitTransfer(_ confirmed: VaultTransferPreview) async -> Bool {
        expiry?.cancel()
        let current = begin()
        isCommitting = true
        defer {
            isCommitting = false
            end(current)
        }
        let outcome: VaultTransferOutcome
        do throws(VaultTransferError) {
            outcome = try await transfer.confirm(digest: confirmed.digest)
        } catch {
            let isUnknown = error.mayHaveChangedVaults
            if isUnknown {
                committed = transfer.syncs.last?.attempt
                await sharing.reloadLists()
            }
            guard current == read else {
                // A lock closed the dialog. The owner must still learn about this.
                if isUnknown { report(error.localizedDescription) }
                return false
            }
            transferPreview = nil
            if isUnknown {
                step = .unconfirmed
                transferError = error
            } else {
                await showTransfer(error, current)
            }
            return false
        }
        committed = transfer.syncs.last?.attempt
        await sharing.reloadLists()
        switch outcome.state {
        case .moved:
            // After a lock the dialog is gone. The main window still shows a sync that waits.
            guard current == read else { return true }
            // A move that finishes an earlier one leaves the copy in its folder.
            movedPath = path(
                otherVault?.name ?? "",
                folder: confirmed.folderPath.isEmpty ? nil : confirmed.folderPath
            )
            transferPreview = nil
            sourceRemains = false
            step = .moved
            return true
        case .sourceRemains:
            guard current == read else {
                report("The copy is in the other vault, but the item is also still in its old vault. "
                    + "Move it to the same vault again to finish.")
                return false
            }
            sourceRemains = true
            // Nothing runs now. The owner can close the dialog and finish later.
            isCommitting = false
            await prepareTransfer(current)
            return false
        }
    }

    /// `move` without a source empties every folder of the item. An item without a folder gets the
    /// new one with `add`, so a folder that another device added meanwhile stays.
    private func change(to folder: String?) throws -> FolderChange {
        if let source { return .move(id: id, from: source, to: folder) }
        guard let folder, memberships.isEmpty else {
            throw SharingFailure(code: "invalid_input", message: "Choose the folder that the item leaves.")
        }
        return .add(id: id, to: folder)
    }

    private func makePreview() async throws -> MovePreview {
        let folders = try await sharing.memberships(of: id)
        guard folders == memberships else {
            memberships = folders
            source = Self.source(source, of: folders)
            step = .choose
            preview = nil
            throw SharingFailure(code: "conflict", message: "The folders of this item changed. Choose again.")
        }
        let grants = try await sharing.vaultGrants()
        var notes: [String] = []
        if try await sharing.hasLiveLinks(item: id, folders: folders.map(\.uuid) + [destination?.uuid].compactMap(\.self)) {
            notes.append("Links are copies from the time they were made. This move does not change them.")
        }
        // The whole vault is shared, so the access of a person does not depend on a folder.
        return MovePreview(changes: AccessChange.between(grants, grants), notes: notes)
    }

    // MARK: - State

    /// Each step invalidates the answers of the one before it.
    private func begin() -> Int {
        read += 1
        isWorking = true
        error = nil
        transferError = nil
        return read
    }

    private func end(_ current: Int) {
        if current == read { isWorking = false }
    }

    /// Also stops a transfer whose preview is still being made. `stop` acts at once and only on the attempt
    /// of this dialog, so `dropPreview` after it sends no second cancel.
    private func stopReading() {
        read += 1
        isWorking = false
        if otherVault != nil { transfer.stop(for: self) }
    }

    private func dropPreview() {
        preview = nil
        expiry?.cancel()
        expiry = nil
        guard transferPreview != nil else { return }
        transferPreview = nil
        if !isCommitting { transfer.stop(for: self) }
    }

    private func resetChoice() {
        destination = nil
        dropPreview()
        step = .choose
        error = nil
        transferError = nil
    }

    /// The folder to leave. In several folders without a request the owner chooses.
    private static func source(_ requested: String?, of folders: [ItemFolder]) -> String? {
        if let requested, folders.contains(where: { $0.uuid == requested }) { return requested }
        return folders.count == 1 ? folders[0].uuid : nil
    }

    private static let vaultChanged = SharingFailure(
        code: "changed", message: "The vault locked or changed. Close this window and start the move again."
    )

    private static let destinationLocked = VaultTransferError.failed(VaultTransferFailure(
        reason: .locked(.destination), message: "the destination vault is locked"
    ))

    private func path(_ vault: String, folder: [String]?) -> String {
        ([vault] + (folder ?? ["No folder"])).joined(separator: " / ")
    }

    private func report(_ message: String) {
        sharing.reportFolderError(SharingFailure(code: "transfer", message: message))
    }

    private func showTransfer(_ error: any Error, _ current: Int) async {
        show(error)
        guard case .failed(let failure) = transferError, failure.reason == .folderGone,
              !sourceRemains, let otherVault else { return }
        step = .choose
        destination = nil
        try? await readDestination(otherVault.id, current)
    }

    private func show(_ error: any Error) {
        switch error {
        case let error as VaultTransferError: transferError = error
        case let error as CoreError:
            if error != .cancelled { self.error = error.userMessage }
        default: self.error = error.localizedDescription
        }
    }
}
