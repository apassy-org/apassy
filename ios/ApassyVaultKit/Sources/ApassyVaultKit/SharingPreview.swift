import Foundation

/// The people and the public links of the preview vault. By default nothing is shared and this
/// iPhone is on no Connect account, so the demo claims no person and no link. A test and a
/// `#Preview` seed synthetic ones with `setSharing`. No value is real, and nothing leaves the process.
struct PreviewSharing: Sendable {
    /// `relation` is set when the links are read.
    var links: [PreviewLink] = []
    /// What Connect answers; nil: the state of `connectState`.
    var connect: SharingConnect?
    var revokeError: VaultError?
    var revoked: [String] = []
    /// The reviewed moves that were done, in order.
    var moves: [ItemMove] = []
    /// The next `applyMove` runs after another device moved the credential to these folders.
    var foldersBeforeApply: [String]?
}

/// A synthetic link and what it shows.
public struct PreviewLink: Sendable {
    public var link: SharedLink
    /// `.item` or `.folder`.
    public var root: SharingTarget

    public init(link: SharedLink, root: SharingTarget) {
        self.link = link
        self.root = root
    }
}

extension PreviewVaultService: VaultSharingService {
    private func requireVault(_ vaultID: String) throws {
        try requireUnlocked()
        guard selected == vaultID else {
            throw VaultError(.wrongVault, "Another vault is open now. Nothing was changed.")
        }
    }

    private func sharingPlace(_ uuid: String) -> SharingPlace {
        SharingPlace(uuid: uuid, path: organizeState.folders.path(to: uuid))
    }

    /// `uuid` and every folder above it.
    private func chain(_ uuid: String) -> Set<String> {
        var found: Set<String> = []
        var at: String? = uuid
        while let current = at, !found.contains(current),
            let folder = organizeState.folders.first(where: { $0.uuid == current })
        {
            found.insert(current)
            at = folder.parent
        }
        return found
    }

    private func chains(_ folders: [String]) -> Set<String> {
        folders.reduce(into: []) { $0.formUnion(chain($1)) }
    }

    /// The rule of the core (`relation` in `sharing.rs`).
    private func relation(of root: SharingTarget, to target: SharingTarget) -> SharedLink.Relation? {
        switch (target, root) {
        case (.vault, _):
            return .inside
        case (.item(let id), .item(let linked)):
            return id == linked ? .direct : nil
        case (.item(let id), .folder(let linked)):
            return chains(items[id]?.row.folders ?? []).contains(linked) ? .inherited : nil
        case (.folder(let uuid), .folder(let linked)):
            if uuid == linked { return .direct }
            if chain(uuid).contains(linked) { return .inherited }
            return chain(linked).contains(uuid) ? .inside : nil
        case (.folder(let uuid), .item(let linked)):
            return chains(items[linked]?.row.folders ?? []).contains(uuid) ? .inside : nil
        case (_, .vault):
            return nil
        }
    }

    public func sharing(vaultID: String, target: SharingTarget, connect: Bool) async throws -> SharingInfo {
        try requireVault(vaultID)
        let vaultName = vaults.first { $0.id == vaultID }?.name ?? ""
        let name: String
        let count: Int
        var places: [SharingPlace] = []
        let active = items.values.filter { !$0.row.archived }
        switch target {
        case .vault:
            name = vaultName
            count = active.count
        case .folder(let uuid):
            try requireFolder(uuid)
            name = organizeState.folders.first { $0.uuid == uuid }?.name ?? ""
            let inside = subtree(uuid)
            count = active.filter { !inside.isDisjoint(with: $0.row.folders) }.count
        case .item(let id):
            let row = try stored(id).row
            name = row.title
            count = 1
            places = row.folders.map(sharingPlace)
        }
        let answer = connect ? connectAnswer() : SharingConnect(state: .notAsked)
        let order: [SharedLink.Relation] = [.direct, .inherited, .inside]
        let links = organizeState.sharing.links.compactMap { one -> SharedLink? in
            guard let relation = self.relation(of: one.root, to: target) else { return nil }
            var link = one.link
            link.relation = relation
            // As the core: only Connect says who made a link and how often it was opened.
            if answer.state != .account {
                link.mine = nil
                link.opens = nil
                link.lastOpenedAt = nil
            }
            return link
        }
        return SharingInfo(
            vaultID: vaultID, vaultName: vaultName, name: name, count: count, places: places,
            links: order.flatMap { relation in links.filter { $0.relation == relation } }, connect: answer)
    }

    private func connectAnswer() -> SharingConnect {
        if let scripted = organizeState.sharing.connect { return scripted }
        guard connectState.accountID != nil else { return SharingConnect(state: .none) }
        if connectState.joinAgain { return SharingConnect(state: .joinAgain) }
        if connectState.removed { return SharingConnect(state: .removed) }
        return SharingConnect(
            state: .account, linksCheckedAt: Int64(Date().timeIntervalSince1970), vault: VaultShare(state: .notShared))
    }

    public func revokeLink(vaultID: String, uuid: String) async throws {
        try requireVault(vaultID)
        guard let index = organizeState.sharing.links.firstIndex(where: { $0.link.uuid == uuid }) else {
            // A second revoke of the same link is over already, as in the core.
            if organizeState.sharing.revoked.contains(uuid) { return }
            throw VaultError(.notFound, "This link is not in the vault any more. Another device may have revoked it.")
        }
        if let error = organizeState.sharing.revokeError {
            organizeState.sharing.revokeError = nil
            throw error
        }
        guard connectAnswer().state == .account, organizeState.sharing.links[index].link.mine == true else {
            throw VaultError(.notAllowed, "Another account made this link. Only that account can revoke it.")
        }
        organizeState.sharing.links.remove(at: index)
        organizeState.sharing.revoked.append(uuid)
    }

    // MARK: The move

    /// The folders after `move`, by the rule of the core (`plan` in `sharing.rs`).
    private func plannedFolders(_ move: ItemMove) throws -> [String] {
        let before = try stored(move.itemID).row.folders
        for folder in [move.from, move.to].compactMap({ $0 }) { try requireFolder(folder) }
        if let to = move.to, before.contains(to) {
            throw VaultError(.invalidInput, "The item is in this folder already.")
        }
        guard let from = move.from else {
            guard let to = move.to else {
                throw VaultError(.invalidInput, "Choose the folder that the item leaves and the folder that it goes to.")
            }
            guard before.isEmpty else { throw Self.reviewAgain }
            return [to]
        }
        guard before.contains(from) else {
            throw VaultError(
                .conflict, "The credential is not in this folder any more. Another device may have moved it.")
        }
        return before.compactMap { $0 == from ? move.to : $0 }
    }

    private static let reviewAgain = VaultError(
        .conflict, "The folders of this item changed on another device. Review the move again.")

    public func reviewMove(_ move: ItemMove) async throws -> MoveReview {
        try requireVault(move.vaultID)
        let row = try stored(move.itemID).row
        let after = try plannedFolders(move)
        let (had, has) = (chains(row.folders), chains(after))
        let links = organizeState.sharing.links.compactMap { one -> MoveLink? in
            guard one.link.isLive else { return nil }
            let relation: MoveLink.Relation
            switch one.root {
            case .item(let id) where id == move.itemID: relation = .item
            case .folder(let uuid) where had.contains(uuid) && has.contains(uuid): relation = .stays
            case .folder(let uuid) where had.contains(uuid): relation = .leaves
            case .folder(let uuid) where has.contains(uuid): relation = .enters
            default: return nil
            }
            return MoveLink(
                uuid: one.link.uuid, name: one.link.name, relation: relation, createdAt: one.link.createdAt,
                expiresAt: one.link.expiresAt)
        }
        return MoveReview(
            itemID: move.itemID, title: row.title,
            vaultName: vaults.first { $0.id == move.vaultID }?.name ?? "",
            from: move.from.map(sharingPlace), to: move.to.map(sharingPlace),
            stays: row.folders.filter { $0 != move.from }.map(sharingPlace), after: after.map(sharingPlace),
            expected: row.folders, links: links)
    }

    @discardableResult
    public func applyMove(_ move: ItemMove, expected: [String]) async throws -> [String] {
        try requireVault(move.vaultID)
        if let folders = organizeState.sharing.foldersBeforeApply {
            organizeState.sharing.foldersBeforeApply = nil
            placeItem(move.itemID, in: folders)
        }
        guard Set(try stored(move.itemID).row.folders) == Set(expected) else { throw Self.reviewAgain }
        let after = try plannedFolders(move)
        placeItem(move.itemID, in: after)
        organizeState.sharing.moves.append(move)
        return after
    }

    // MARK: Test support

    /// The links of the vault, and what Connect answers (nil: by `setConnectAccount`).
    public func setSharing(links: [PreviewLink], connect: SharingConnect? = nil) {
        organizeState.sharing.links = links
        organizeState.sharing.connect = connect
    }

    /// The next `revokeLink` fails with `error`.
    public func failNextRevoke(_ error: VaultError) { organizeState.sharing.revokeError = error }

    /// Another device moves the credential right before the next `applyMove`.
    public func moveBeforeNextApply(to folders: [String]) { organizeState.sharing.foldersBeforeApply = folders }

    /// The UUIDs of the revoked links, in order.
    public func revokedLinks() -> [String] { organizeState.sharing.revoked }

    /// The reviewed moves that were done, in order.
    public func reviewedMoves() -> [ItemMove] { organizeState.sharing.moves }
}
