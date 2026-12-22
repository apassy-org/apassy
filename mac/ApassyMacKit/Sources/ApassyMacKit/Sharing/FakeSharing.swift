import Foundation
import Synchronization

extension FakeTransport {
    static var sharingHandlers: [String: Handler] { FakeSharing().handlers }
}

private final class FakeSharing: Sendable {
    private struct Vault: Sendable {
        var folders: [FolderRow] = []
        var placements: [Int64: [String]] = [:]
        var undo: [UInt64: [Int64: [String]]] = [:]
        var links: [LinkTarget: [LinkRow]] = [:]
    }

    private struct State: Sendable {
        var vaults: [String: Vault] = [:]
        var next: UInt64 = 0
        var path: String?
        var check: OwnerCheck?
        var pending: Request?
        var attempt: LinkAttempt?
    }

    private struct Request: Decodable, Sendable {
        struct Change: Decodable, Sendable {
            struct Move: Decodable, Sendable { let from: String?; let to: String? }
            let id: Int64
            let move: Move?
            let add: String?
            let remove: String?
        }
        let op: String
        let uuid: String?
        let parent: String?
        let name: String?
        let id: Int64?
        let changes: [Change]?
        let undo: UInt64?
        let target: LinkTarget?
        let expiresIn: UInt64?
        let oneTime: Bool?
        let emails: [String]?
        let attempt: UInt64?
    }

    private let state = Mutex(State())

    var handlers: [String: FakeTransport.Handler] {
        let ops = [
            "items", "folders", "folder_create", "folder_rename", "folder_move", "folder_delete",
            "item_folders", "folder_items_change", "folder_undo", "links", "links_refresh",
            "link_create", "link_retry", "link_cancel", "link_revoke", "link_attempt", "link_copy",
            "people", "people_refresh", "people_share", "people_stop", "people_accept", "people_join",
            "people_confirm", "people_cancel", "people_code_copy",
        ]
        let handle: FakeTransport.Handler = { [self] fake, data in try respond(fake, data) }
        return Dictionary(uniqueKeysWithValues: ops.map { ($0, handle) })
    }

    private func respond(_ fake: isolated FakeTransport, _ data: Data) throws -> String {
        guard let path = fake.session.vault?.path else { return try fake.failure("no_vault", "Open a vault first.") }
        guard fake.session.state == .unlocked else {
            state.withLock {
                $0.vaults[path]?.undo = [:]
                $0.check = nil
                $0.attempt = nil
                $0.pending = nil
            }
            return try fake.failure("locked", "Unlock the vault first.")
        }
        let request = try JSONDecoder().decode(Request.self, from: data)
        if request.op == "link_create" {
            fake.registerOwnerCheckFinish(subject: "sharing") { [self] fake, data in try finish(fake, data) }
        }
        return try state.withLock { state in
            if state.path != path {
                state.path = path
                state.check = nil
                state.attempt = nil
                state.pending = nil
            }
            var vault = state.vaults[path, default: Vault()]
            defer { state.vaults[path] = vault }
            switch request.op {
            case "items":
                let search = try JSONDecoder().decode(FolderItemsRequest.self, from: data)
                let tree = FolderTree(folders: vault.folders, maxDepth: 4, maxNameBytes: 64)
                let items = fake.activeItems.filter { item in
                    (search.kind == nil || search.kind == item.kind)
                        && (search.query.isEmpty || [item.name, item.service, item.project, item.username].contains {
                            $0.localizedCaseInsensitiveContains(search.query)
                        })
                        && (search.folder == nil || (vault.placements[item.id] ?? []).contains { uuid in
                            tree.path(to: uuid).contains { $0.uuid == search.folder }
                        })
                }
                return try fake.success(ItemList(items: items.map(\.summary)))
            case "folders":
                let tree = FolderTree(folders: vault.folders, maxDepth: 4, maxNameBytes: 64)
                let rows = vault.folders.map { folder in
                    let count = vault.placements.values.filter { placements in
                        placements.contains { tree.path(to: $0).contains { $0.uuid == folder.uuid } }
                    }.count
                    return FolderRow(
                        uuid: folder.uuid, parent: folder.parent, name: folder.name, position: folder.position,
                        count: count, link: vault.links[.folder(folder.uuid)]?.contains { $0.state == .live } == true
                    )
                }
                return try fake.success(FolderTree(folders: rows, maxDepth: 4, maxNameBytes: 64))
            case "folder_create", "folder_rename", "folder_move", "folder_delete":
                let reply = try changeTree(fake, request, &vault)
                fake.emit(topics: ["items"])
                return reply
            case "item_folders":
                guard let id = request.id else { return try fake.failure("invalid_input", "Select a credential.") }
                let tree = FolderTree(folders: vault.folders, maxDepth: 4, maxNameBytes: 64)
                let folders = (vault.placements[id] ?? []).map { ItemFolder(uuid: $0, path: tree.path(to: $0).map(\.name)) }
                return try fake.success(ItemFolders(id: id, folders: folders))
            case "folder_items_change":
                let before = vault.placements
                var next = before
                var changed = 0
                for change in request.changes ?? [] {
                    let original = next[change.id] ?? []
                    var folders = original
                    if let move = change.move {
                        if let from = move.from {
                            guard folders.contains(from) else { return try fake.failure("conflict", "The folders changed elsewhere.") }
                            folders.removeAll { $0 == from }
                        } else { folders = [] }
                        if let to = move.to, !folders.contains(to) { folders.append(to) }
                    } else if let add = change.add, !folders.contains(add) {
                        folders.append(add)
                    } else if let remove = change.remove {
                        folders.removeAll { $0 == remove }
                    }
                    if original != folders {
                        next[change.id] = folders
                        changed += 1
                    }
                }
                if changed == 0 { return try fake.success(FolderChanges(changed: 0, undo: nil)) }
                state.next += 1
                vault.undo[state.next] = before
                vault.placements = next
                fake.emit(topics: ["items"])
                return try fake.success(FolderChanges(changed: changed, undo: state.next))
            case "folder_undo":
                guard let id = request.undo, let previous = vault.undo.removeValue(forKey: id) else {
                    return try fake.failure("not_found", "This folder change is gone.")
                }
                vault.placements = previous
                fake.emit(topics: ["items"])
                return try fake.success(EmptyResult())
            case "links":
                let links = request.target.map { vault.links[$0] ?? [] } ?? vault.links.values.flatMap { $0 }
                return try fake.success(LinksSnapshot(
                    account: .open,
                    connect: ConnectLinks(live: UInt64(vault.links.values.flatMap { $0 }.count), limit: 25, mail: true, noLinks: false, askedAt: Self.now),
                    links: links, unknown: []
                ))
            case "links_refresh":
                return try fake.success(LinksRefresh(state: .checking))
            case "link_create":
                guard let target = request.target else { return try fake.failure("invalid_input", "Select what to share.") }
                guard state.check == nil else { return try fake.failure("busy", "An owner check is active.") }
                state.next += 1
                let item: UInt64? = if case .item(let id) = target { UInt64(exactly: id) } else { nil }
                let check = OwnerCheck(
                    checkID: UUID().uuidString, attempt: state.next, question: nil, method: .passphrase,
                    title: "Make a public link", reason: "Confirm with your Apassy passphrase.",
                    fresh: true, allowPassphrase: true, error: nil, subject: "sharing", item: item
                )
                let attempt = makeAttempt(check.attempt, .create, .checking)
                state.pending = request
                state.check = check
                state.attempt = attempt
                fake.emitOwnerCheck(.check(check))
                return try fake.success(attempt)
            case "link_attempt":
                guard let attempt = state.attempt, attempt.attempt == request.attempt else {
                    return try fake.failure("not_found", "This link step is gone.")
                }
                return try fake.success(attempt)
            case "link_cancel":
                if let check = state.check, check.attempt == request.attempt {
                    state.check = nil
                    state.pending = nil
                    state.attempt = makeAttempt(check.attempt, .create, .failed, code: "cancelled")
                    fake.emitOwnerCheck(.cancel(check.checkID))
                    fake.emit(topics: ["items"])
                }
                return try fake.success(EmptyResult())
            case "link_revoke":
                for target in Array(vault.links.keys) {
                    vault.links[target]?.removeAll { $0.uuid == request.uuid }
                }
                state.next += 1
                let attempt = makeAttempt(state.next, .revoke, .done, outcome: .revoked)
                state.attempt = attempt
                fake.emit(topics: ["items"])
                return try fake.success(attempt)
            case "link_copy":
                guard vault.links.values.joined().contains(where: { $0.uuid == request.uuid }) else {
                    return try fake.failure("not_found", "This link is gone.")
                }
                return try fake.success(LinkCopied(clearIn: 120))
            case "people":
                // The fixture vault has no other people. A preview or a test registers its own reply.
                return try fake.success(VaultPeople(
                    account: .open, scope: .own, checkedAt: Self.now, refreshing: false, error: nil,
                    people: [VaultPerson(
                        accountID: "you", name: "You", hint: "", you: true, role: .owner, state: .joined, canStop: false
                    )],
                    invite: [], offers: [], step: nil
                ))
            case "people_refresh":
                return try fake.success(EmptyResult())
            default: return try fake.failure("not_found", "This link step is gone.")
            }
        }
    }

    private func changeTree(_ fake: isolated FakeTransport, _ request: Request, _ vault: inout Vault) throws -> String {
        let original = vault.folders.first { $0.uuid == request.uuid }
        let name = request.name?.trimmingCharacters(in: .whitespacesAndNewlines) ?? original?.name ?? ""
        let parent = request.op == "folder_rename" ? original?.parent : request.parent
        let tree = FolderTree(folders: vault.folders, maxDepth: 4, maxNameBytes: 64)
        guard request.op == "folder_create" || original != nil else {
            return try fake.failure("not_found", "This folder is gone.")
        }
        if request.op == "folder_delete", let original {
            vault.folders = vault.folders.compactMap { folder in
                if folder.id == original.id { return nil }
                return folder.parent == original.id ? modified(folder, parent: original.parent, name: folder.name) : folder
            }
            var moved = 0
            for id in Array(vault.placements.keys) {
                guard var folders = vault.placements[id], folders.contains(original.id) else { continue }
                folders.removeAll { $0 == original.id }
                if let parent = original.parent, !folders.contains(parent) { folders.append(parent) }
                vault.placements[id] = folders
                moved += 1
            }
            return try fake.success(FolderDeleted(moved: moved))
        }
        let parents = parent.map { tree.path(to: $0) } ?? []
        guard !name.isEmpty, name.utf8.count <= tree.maxNameBytes, parents.count < tree.maxDepth,
              !parents.contains(where: { $0.uuid == request.uuid }) else {
            return try fake.failure("invalid_input", "Check the folder name and location.")
        }
        guard !vault.folders.contains(where: { $0.uuid != request.uuid && $0.parent == parent && $0.name == name }) else {
            return try fake.failure("exists", "That name is already in this folder.")
        }
        if let original {
            vault.folders = vault.folders.map { $0.uuid == original.uuid ? modified($0, parent: parent, name: name) : $0 }
            return try fake.success(EmptyResult())
        }
        let uuid = UUID().uuidString.lowercased()
        vault.folders.append(FolderRow(uuid: uuid, parent: parent, name: name, position: vault.folders.count, count: 0, link: false))
        return try fake.success(FolderCreated(uuid: uuid))
    }

    private func modified(_ folder: FolderRow, parent: String?, name: String) -> FolderRow {
        FolderRow(uuid: folder.uuid, parent: parent, name: name, position: folder.position, count: folder.count, link: folder.link)
    }

    private func finish(_ fake: isolated FakeTransport, _ data: Data) throws -> String {
        let response = try JSONDecoder().decode(CoreRequest.self, from: data)
        return try state.withLock { state in
            guard let check = state.check, check.checkID == response.checkID,
                  let request = state.pending, let target = request.target,
                  let path = fake.session.vault?.path, state.path == path, fake.session.state == .unlocked else {
                return try fake.failure("not_found", "The owner check ended.")
            }
            state.check = nil
            state.pending = nil
            if response.outcome == .passed || (response.outcome == .passphrase && response.passphrase == FakeTransport.fixturePassphrase) {
                let root: LinkRow.Root
                let name: String
                switch target {
                case .item(let id):
                    root = .init(kind: .item, uuid: String(id))
                    name = fake.activeItems.first { $0.id == id }?.name ?? "Credential"
                case .folder(let id):
                    root = .init(kind: .folder, uuid: id)
                    name = state.vaults[path]?.folders.first { $0.uuid == id }?.name ?? "Folder"
                }
                let uuid = UUID().uuidString.lowercased()
                let now = Self.now
                let row = LinkRow(
                    uuid: uuid, root: root, name: name, createdAt: now, expiresAt: now + (request.expiresIn ?? 604800),
                    oneTime: request.oneTime ?? false, access: request.emails == nil ? .anyone : .emails,
                    addresses: request.emails ?? [], mine: true, state: .live, opens: 0, lastOpenedAt: nil
                )
                state.vaults[path, default: Vault()].links[target, default: []].append(row)
                state.attempt = makeAttempt(check.attempt, .create, .done, outcome: .created, link: uuid)
            } else {
                state.attempt = makeAttempt(check.attempt, .create, .failed, code: "cancelled")
            }
            fake.emit(topics: ["items"])
            return try fake.success(EmptyResult())
        }
    }

    private func makeAttempt(
        _ number: UInt64, _ action: LinkAttempt.Action, _ state: LinkAttempt.State,
        outcome: LinkAttempt.Outcome? = nil, link: String? = nil, code: String? = nil
    ) -> LinkAttempt {
        LinkAttempt(attempt: number, action: action, state: state, outcome: outcome, link: link, retry: false, code: code, message: nil)
    }

    private static var now: UInt64 { UInt64(Date().timeIntervalSince1970) }
}
