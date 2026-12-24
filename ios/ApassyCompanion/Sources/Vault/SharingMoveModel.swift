import ApassyVaultKit
import Foundation
import Observation

/// "Move item" inside the vault: the folder that the item leaves, the destination, a review with the
/// consequences, and the move. One folder changes and the others stay, so an item in several folders
/// needs a choice of the folder that it leaves. The move runs only on the folders that the review
/// showed.
@MainActor
@Observable
final class SharingMoveModel {
    enum Step: Equatable {
        case choose
        case review(MoveReview)
        /// The item moved as reviewed.
        case moved(MoveReview)
        /// The item is gone.
        case gone
    }

    enum Destination: Hashable, Sendable {
        case folder(String)
        /// The item only leaves its folder.
        case noFolder

        var folder: String? {
            switch self {
            case .folder(let uuid): uuid
            case .noFolder: nil
            }
        }
    }

    struct Choice: Identifiable, Equatable, Sendable {
        let destination: Destination
        /// "Acme / Billing", or what "no folder" means for this item.
        let title: String
        /// The item is there now, so it is no destination.
        let isCurrent: Bool

        var id: Destination { destination }
    }

    private(set) var step: Step = .choose
    /// A review or a move runs.
    private(set) var isWorking = false
    /// Why the last review or move did not happen.
    private(set) var message: String?
    /// The folder that the item leaves; nil without a folder, and until the owner chose one.
    private(set) var source: String?
    private(set) var destination: Destination?
    /// The people of the vault, for the review. They do not decide it: a move inside the vault
    /// changes nobody's access.
    private(set) var people: SharingPeople = .checking

    let itemID: UInt64
    @ObservationIgnored let vault: VaultModel
    @ObservationIgnored private let vaultID: String?
    @ObservationIgnored private var sessionWork: Int?

    static let changedMessage = "The folders of this item changed. Review the move again."

    /// `from` is the folder on the screen that opened the move; nil when it shows no folder.
    init(vault: VaultModel, item: UInt64, from: String?) {
        self.vault = vault
        itemID = item
        vaultID = vault.vault?.id
        source = Self.source(from, of: Self.current(item, in: vault))
    }

    private var service: (any VaultSharingService)? { vault.service as? any VaultSharingService }
    var isSupported: Bool { service != nil }

    var row: ItemRow? { vault.vault?.id == vaultID ? vault.item(itemID) : nil }

    // MARK: The choice

    private static func current(_ item: UInt64, in vault: VaultModel) -> [String] {
        vault.item(item).map { vault.folderTree.folders(of: $0) } ?? []
    }

    /// The folder to leave. In several folders without `from` there is none: the owner chooses.
    private static func source(_ from: String?, of current: [String]) -> String? {
        if let from, current.contains(from) { return from }
        return current.count == 1 ? current[0] : nil
    }

    private var current: [String] { row == nil ? [] : Self.current(itemID, in: vault) }

    /// The folders of the item; empty at the top level.
    var sources: [FolderPlace] {
        current.map { FolderPlace(folder: $0, title: vault.folderTree.pathLabel($0)) }
    }

    /// The item is in several folders, and the owner did not say which one it leaves.
    var needsSource: Bool { source == nil && !current.isEmpty }

    /// The path of the folder that the item leaves.
    var sourceTitle: String { needsSource ? "Choose a folder" : vault.folderTree.pathLabel(source) }

    /// The top level first, then each folder with its full path.
    var choices: [Choice] {
        let tree = vault.folderTree
        let current = self.current
        let none = current.count > 1 ? "Leave without a new folder" : FolderTree.noFolder
        return [Choice(destination: .noFolder, title: none, isCurrent: current.isEmpty)]
            + tree.choices().map {
                Choice(
                    destination: .folder($0.folder.uuid), title: tree.pathLabel($0.folder.uuid),
                    isCurrent: current.contains($0.folder.uuid))
            }
    }

    func choose(source uuid: String) {
        guard step == .choose, !isWorking, current.contains(uuid) else { return }
        source = uuid
        message = nil
    }

    func choose(_ destination: Destination) {
        guard step == .choose, !isWorking, isOpen(destination) else { return }
        self.destination = destination
        message = nil
    }

    private func isOpen(_ destination: Destination) -> Bool {
        choices.contains { $0.destination == destination && !$0.isCurrent }
    }

    private var move: ItemMove? {
        guard let vaultID, row != nil, !needsSource, let destination, isOpen(destination) else { return nil }
        return ItemMove(vaultID: vaultID, itemID: itemID, from: source, to: destination.folder)
    }

    var canReview: Bool { step == .choose && !isWorking && isSupported && move != nil }

    // MARK: Review and move

    private var openSession: VaultModel.Session? {
        guard let session = vault.currentSession, session.vaultID == vaultID else { return nil }
        return session
    }

    /// Ask the core what the move does. It changes nothing.
    func review() async {
        guard canReview, let move, let service, let session = openSession else { return }
        isWorking = true
        defer { isWorking = false }
        message = nil
        do {
            let review = try await service.reviewMove(move)
            guard vault.isOpen(session), self.move == move else { return }
            step = .review(review)
            // A review belongs to the session: after a lock or the background the owner reads a new one.
            vault.endSessionWork(sessionWork)
            sessionWork = vault.whenSessionEnds(session) { [weak self] in self?.endReview() }
        } catch {
            await failed(error, in: session)
        }
    }

    /// Read the people of the vault for the review. Without an answer the review speaks of everyone
    /// who has the vault.
    func loadPeople() async {
        guard people == .checking, let service, let vaultID, let session = openSession else { return }
        let info = try? await service.sharing(vaultID: vaultID, target: .item(itemID), connect: true)
        guard let info, vault.isOpen(session) else { return }
        people = SharingPeople(info.connect)
    }

    /// Back to the choice, which stays as it was.
    func back() {
        guard !isWorking else { return }
        dropReview()
    }

    /// The session ended: the names go with the review.
    private func endReview() {
        people = .checking
        dropReview()
    }

    private func dropReview() {
        if case .review = step { step = .choose }
    }

    /// Do the reviewed move, then reload and sync. True when the item moved.
    @discardableResult
    func confirm() async -> Bool {
        guard case .review(let review) = step, !isWorking, let move, let service, let session = openSession
        else { return false }
        isWorking = true
        defer { isWorking = false }
        message = nil
        do {
            try await service.applyMove(move, expected: review.expected)
        } catch {
            await failed(error, in: session)
            return false
        }
        step = .moved(review)
        guard vault.isOpen(session) else { return true }
        await vault.reloadAndPublish()
        vault.scheduleSync()
        return true
    }

    /// Nothing moved. When the item or a folder changed, the owner chooses and reviews again: the
    /// button of an old review never confirms a new one.
    private func failed(_ error: any Error, in session: VaultModel.Session) async {
        let code = (error as? VaultError)?.code
        if code == .locked {
            vault.report(error)
            return
        }
        guard vault.isOpen(session) else { return }
        message = error.localizedDescription
        guard code == .conflict || code == .notFound || code == .invalidInput else { return }
        dropReview()
        await vault.reload()
        refresh()
    }

    /// The items were read again, for example after a sync. A review of other folders ends.
    func vaultDidChange() {
        guard !isWorking else { return }
        refresh()
    }

    private func refresh() {
        if case .moved = step { return }
        guard vault.isUnlocked, !vault.isSuspended else { return }
        guard row != nil else {
            step = .gone
            return
        }
        source = Self.source(source, of: current)
        if case .review(let review) = step, Set(current) != Set(review.expected) {
            step = .choose
            message = Self.changedMessage
        }
        if let destination, !isOpen(destination) {
            self.destination = nil
            dropReview()
        }
    }
}
