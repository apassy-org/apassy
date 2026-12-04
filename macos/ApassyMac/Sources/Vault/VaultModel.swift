import Foundation
import Observation

/// The credentials: the list, the folders, the selection, and the detail.
@MainActor
@Observable
final class VaultModel {
    struct Group: Identifiable {
        var id: String
        var title: String
        var items: [ItemRow]
    }

    @ObservationIgnored unowned let app: AppModel
    private(set) var listing = Listing(folders: [], items: [])
    private(set) var detail: ItemDetail?
    var selection: UInt64? {
        didSet { if selection != oldValue { Task { await loadDetail() } } }
    }
    var search = ""
    var showingNew = false

    init(app: AppModel) {
        self.app = app
    }

    func clear() {
        listing = Listing(folders: [], items: [])
        detail = nil
        selection = nil
        search = ""
        showingNew = false
    }

    func stateChanged(_ state: BackendState) async {
        await reload()
    }

    func reload() async {
        if let listing: Listing = await app.run("items") { self.listing = listing }
        if app.isDemo, selection == nil, CommandLine.arguments.contains("-ApassyDemoUnlocked") { selection = 8 }
        await loadDetail()
    }

    func add(kind: String, name: String, username: String, website: String, secret: String) async -> Bool {
        var fields: [String: JSONValue] = [
            "kind": .string(kind), "name": .string(name), "username": .string(username),
            "website": .string(website), "secret": .string(secret),
        ]
        if case .folder(let uuid) = app.place { fields["folder"] = .string(uuid) }
        guard let added: Added = await app.run("add", fields) else { return false }
        await reload()
        selection = added.id
        return true
    }

    private func loadDetail() async {
        guard let id = selection else {
            detail = nil
            return
        }
        detail = await app.run("item", ["id": JSONValue(id)])
    }

    // MARK: What the views show

    var folderTree: [FolderNode] {
        func children(of parent: String?) -> [FolderNode] {
            listing.folders
                .filter { $0.parent == parent }
                .sorted { ($0.position, $0.name) < ($1.position, $1.name) }
                .map { folder in
                    let below = children(of: folder.uuid)
                    return FolderNode(id: folder.uuid, name: folder.name, children: below.isEmpty ? nil : below)
                }
        }
        return children(of: nil)
    }

    /// "Work › Acme" for a folder.
    func path(of uuid: String) -> String {
        var names: [String] = []
        var current: String? = uuid
        while let id = current, let folder = listing.folders.first(where: { $0.uuid == id }), names.count < 64 {
            names.insert(folder.name, at: 0)
            current = folder.parent
        }
        return names.joined(separator: " › ")
    }

    /// The folder and every folder under it.
    private func subtree(of uuid: String) -> Set<String> {
        var found: Set<String> = [uuid]
        var frontier = [uuid]
        while let next = frontier.popLast() {
            for child in listing.folders where child.parent == next && !found.contains(child.uuid) {
                found.insert(child.uuid)
                frontier.append(child.uuid)
            }
        }
        return found
    }

    func count(in place: AppModel.Place) -> Int {
        items(in: place).count
    }

    private func items(in place: AppModel.Place) -> [ItemRow] {
        let active = listing.items.filter { !$0.archived }
        switch place {
        case .folder(let uuid):
            let folders = subtree(of: uuid)
            return active.filter { !folders.isDisjoint(with: $0.folders) }
        default:
            return active
        }
    }

    var groups: [Group] {
        let query = search.trimmingCharacters(in: .whitespaces).lowercased()
        let shown = items(in: app.place ?? .allCredentials).filter { item in
            query.isEmpty || [item.name, item.service, item.kindLabel].contains { $0.lowercased().contains(query) }
        }
        let byFolder = Dictionary(grouping: shown) { $0.folders.first.map(path(of:)) ?? "" }
        return byFolder.keys.sorted { lhs, rhs in
            // Credentials without a folder come last.
            lhs.isEmpty != rhs.isEmpty ? !lhs.isEmpty : lhs.localizedStandardCompare(rhs) == .orderedAscending
        }.map { key in
            Group(
                id: key,
                title: key.isEmpty ? "No Folder" : key,
                items: byFolder[key, default: []].sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
            )
        }
    }

    var placeTitle: String {
        switch app.place ?? .allCredentials {
        case .folder(let uuid): listing.folders.first { $0.uuid == uuid }?.name ?? "Folder"
        default: "All Credentials"
        }
    }

    var shownCount: Int { groups.reduce(0) { $0 + $1.items.count } }
}
