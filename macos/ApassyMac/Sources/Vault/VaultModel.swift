import AppKit
import Foundation
import Observation

/// The credentials: the list, the folders, the selection, the detail, and the actions on
/// one credential or on the selected ones.
@MainActor
@Observable
final class VaultModel {
    struct Group: Identifiable {
        var id: String
        var title: String
        var items: [ItemRow]
    }

    /// Which credentials the list shows. Archived ones hide unless the owner searches.
    enum Filter: String, CaseIterable, Identifiable {
        case all, archived, conflicts, duplicates
        var id: String { rawValue }
    }

    /// Where a search looks from a folder.
    enum SearchScope: Hashable {
        case folder, all
    }

    /// "Move to Folder…" or "Add to Folder…" for these credentials.
    struct FolderAction: Identifiable {
        enum Mode { case move, add }
        var mode: Mode
        var ids: [UInt64]
        var id: String { "\(mode)-\(ids)" }
    }

    @ObservationIgnored unowned let app: AppModel
    private(set) var listing = Listing.empty
    private(set) var detail: ItemDetail?
    var selection: Set<UInt64> = [] {
        didSet { if selection != oldValue { Task { await loadDetail() } } }
    }
    var search = ""
    var searchScope = SearchScope.folder
    /// The ids that the backend's search found, or nil without a search.
    private(set) var hits: Set<UInt64>?
    var filter = Filter.all {
        didSet { if filter != oldValue { keepVisibleSelection() } }
    }
    var showingNew = false
    var editing: EditForm?
    var folderAction: FolderAction?
    var confirmingDelete: ItemDetail?
    var confirmingArchive: ItemDetail?
    var confirmingPasskey: ItemDetail?
    /// "Show History" of the ⋯ menu, for the selected credential.
    var showingHistory = false
    // Organizing (NewCredential*, Folder*, Import*, Duplicates*, HostsAndRisk* files).
    var newRoute = NewCredentialRoute.paste
    var folderSheet: FolderSheet?
    var deletingFolder: String?
    var showingImport = false
    var showingDuplicates = false
    var hostsSheet: HostsSheet?
    var duplicateGroups: [DuplicateGroup] = []
    /// The Share sheet (`ShareSheet`) of a credential or a folder.
    var sharing: ShareTarget?
    /// Find (⌘F): the search field of the list takes the focus.
    var searchFocused = false
    /// The main window's undo manager (`MainView`). Each folder change registers its Undo
    /// there, whatever started it: a sheet's own manager goes away with the sheet.
    @ObservationIgnored weak var undoManager: UndoManager?
    @ObservationIgnored private var summary: JSONValue?
    @ObservationIgnored private var demoStarted = false

    init(app: AppModel) {
        self.app = app
    }

    func clear() {
        listing = .empty
        detail = nil
        selection = []
        search = ""
        hits = nil
        filter = .all
        showingNew = false
        editing = nil
        folderAction = nil
        confirmingDelete = nil
        confirmingArchive = nil
        confirmingPasskey = nil
        showingHistory = false
        folderSheet = nil
        deletingFolder = nil
        showingImport = false
        showingDuplicates = false
        hostsSheet = nil
        duplicateGroups = []
        sharing = nil
        summary = nil
    }

    /// Reload after a change of the vault, or when a revealed value hid itself.
    func stateChanged(_ state: BackendState) async {
        let new = state.areas["vault"]
        if summary != nil, new == summary { return }
        summary = new
        await reload()
    }

    func reload() async {
        if let listing: Listing = await app.run("items") { self.listing = listing }
        await loadDuplicates()
        // An emptied search (a saved credential clears it) shows every row again.
        await runSearch()
        selection = selection.filter { id in listing.items.contains { $0.id == id } }
        if app.isDemo, !demoStarted { await startDemo() }
        await loadDetail()
    }

    func loadDetail() async {
        guard selection.count == 1, let id = selection.first else {
            detail = nil
            return
        }
        let loaded: ItemDetail? = await app.run("item", ["id": JSONValue(id), "history": .bool(showingHistory)])
        // A newer selection may have come while the call ran.
        if selection == [id] { detail = loaded }
    }

    func runSearch() async {
        let query = search.trimmingCharacters(in: .whitespaces)
        guard !query.isEmpty else {
            hits = nil
            return
        }
        if let found: SearchResult = await app.run("search", ["query": .string(query)]) {
            hits = Set(found.ids)
            // A credential the search hides leaves the detail too, as in Mail.
            keepVisibleSelection()
        }
    }

    // MARK: Actions on one credential

    /// A call that answers `state`: a guarded one opens the owner check, and the change
    /// comes back with the next `state`.
    private func act(_ method: String, _ fields: [String: JSONValue]) async {
        if await app.runState(method, fields) { await reload() }
    }

    func toggleReveal(_ detail: ItemDetail) async {
        if detail.revealed || detail.codeShown {
            await act("hide", ["id": JSONValue(detail.id)])
        } else {
            await act("reveal", ["id": JSONValue(detail.id)])
        }
    }

    func copy(_ detail: ItemDetail, field: String) async {
        await act("copy_field", ["id": JSONValue(detail.id), "field": .string(field), "revision": JSONValue(detail.revision)])
    }

    /// The first secret of a row, from the list: the backend names the field.
    func copySecret(of id: UInt64) async {
        await act("copy_field", ["id": JSONValue(id)])
    }

    func showCode(_ detail: ItemDetail, field: String) async {
        await act("show_code", ["id": JSONValue(detail.id), "field": .string(field)])
    }

    func hideCode(_ detail: ItemDetail, field: String) async {
        await act("hide_code", ["id": JSONValue(detail.id), "field": .string(field)])
    }

    func copyCode(_ detail: ItemDetail, field: String) async {
        await act("copy_code", ["id": JSONValue(detail.id), "field": .string(field)])
    }

    /// A username is no secret: the system clipboard takes it, and nothing clears it.
    func copyUsername(_ username: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(username, forType: .string)
    }

    func archive(_ detail: ItemDetail) async {
        await act("archive", ["id": JSONValue(detail.id)])
    }

    func unarchive(_ id: UInt64) async {
        await act("unarchive", ["id": JSONValue(id)])
    }

    func delete(_ detail: ItemDetail) async {
        await act("delete", ["id": JSONValue(detail.id), "revision": JSONValue(detail.revision)])
    }

    func removePasskey(_ detail: ItemDetail) async {
        await act("remove_passkey", ["id": JSONValue(detail.id), "revision": JSONValue(detail.revision)])
    }

    func confirmReview(_ id: UInt64) async {
        await act("confirm_review", ["id": JSONValue(id)])
    }

    func setAlwaysAsk(_ detail: ItemDetail, on: Bool) async {
        await act("set_always_ask", ["id": JSONValue(detail.id), "on": .bool(on)])
    }

    func setEnvironment(_ detail: ItemDetail, _ environment: String) async {
        // Without a declaration the owner sees and saves each value in its sheet.
        if detail.access?.canChooseEnvironment == false {
            hostsSheet = .declaration(detail.id, environment: environment)
            return
        }
        await act("set_environment", ["id": JSONValue(detail.id), "environment": .string(environment)])
    }

    func removeRule(_ detail: ItemDetail, at index: Int) async {
        await act("remove_rule", ["id": JSONValue(detail.id), "index": .number(Double(index))])
    }

    func removeScope(_ scope: ItemDetail.Scope) async {
        await act("remove_scope", ["scope": JSONValue(scope.id)])
    }

    func toggleHistory() async {
        showingHistory.toggle()
        await loadDetail()
    }

    /// Open the edit sheet with the stored values; with `addDetail`, one new empty
    /// custom detail.
    func openEdit(_ id: UInt64, addDetail: Bool = false) async {
        guard var form: EditForm = await app.run("edit_form", ["id": JSONValue(id)]) else { return }
        if addDetail, form.details.count < form.maxDetails {
            form.details.append(.init(label: "", value: "", hidden: false, stored: nil, locked: false))
        }
        editing = form
    }

    /// Save the edit sheet. Throws for the sheet to show the message under its form.
    func save(_ fields: [String: JSONValue]) async throws {
        _ = try await app.call("update", fields, as: UpdateResult.self)
        editing = nil
        await reload()
    }

    // MARK: Folders of the selected credentials

    /// The folder of the list for a folder change: a move replaces the folder through
    /// which each credential is in this list.
    private var placeFolder: JSONValue {
        if case .folder(let uuid) = app.place { return .string(uuid) }
        return .null
    }

    func changeFolders(_ action: FolderAction, to folder: String?) async {
        let method = action.mode == .move ? "move_items" : "add_to_folder"
        await changeFolders(method, ids: action.ids, folder: folder)
    }

    func removeFromThisFolder(_ ids: [UInt64]) async {
        guard case .folder(let uuid) = app.place else { return }
        await changeFolders("remove_from_folder", ids: ids, folder: uuid)
    }

    /// Drop of credentials on a folder of the sidebar: a move, as "Move to Folder…" does.
    func drop(_ payload: [String], on folder: String) async {
        let ids = payload.flatMap { $0.split(separator: ",") }.compactMap { UInt64($0) }
        guard !ids.isEmpty else { return }
        await changeFolders("move_items", ids: ids, folder: folder)
    }

    private func changeFolders(_ method: String, ids: [UInt64], folder: String?) async {
        let fields: [String: JSONValue] = [
            "ids": .array(ids.map { JSONValue($0) }), "folder": JSONValue(folder), "place": placeFolder,
        ]
        guard let result: FolderChangeResult = await app.run(method, fields) else { return }
        if let state = result.state { app.apply(state) } else { await app.refreshState() }
        if let undo = result.undo, let undoManager {
            // One Undo in the backend: the last folder change, while nothing moved since.
            undoManager.registerUndo(withTarget: self) { model in
                Task { @MainActor in await model.undoMove() }
            }
            undoManager.setActionName(String(undo.dropFirst("Undo ".count)))
        }
        await reload()
    }

    func undoMove() async {
        await act("undo_move", [:])
    }

    func setOrder(_ order: String) async {
        guard order != listing.order else { return }
        listing.order = order
        _ = await app.run("set_order", ["order": .string(order)], as: Empty.self)
    }

    /// A credential that the list no longer shows (another place or filter) is no longer
    /// selected: the detail never shows a credential that is not in the list.
    func keepVisibleSelection() {
        let visible = Set(groups.flatMap { $0.items.map(\.id) })
        if !selection.isSubset(of: visible) { selection.formIntersection(visible) }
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

    /// Every folder with its path, in tree order: the choices of a folder sheet.
    var folderChoices: [(uuid: String, path: String)] {
        func walk(_ nodes: [FolderNode]) -> [(String, String)] {
            nodes.flatMap { [($0.id, path(of: $0.id))] + walk($0.children ?? []) }
        }
        return walk(folderTree)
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
        items(in: place).filter { !$0.archived }.count
    }

    private func items(in place: AppModel.Place) -> [ItemRow] {
        switch place {
        case .folder(let uuid):
            let folders = subtree(of: uuid)
            return listing.items.filter { !folders.isDisjoint(with: $0.folders) }
        default:
            return listing.items
        }
    }

    private var place: AppModel.Place { app.place ?? .allCredentials }

    var isFolderPlace: Bool {
        if case .folder = place { return true }
        return false
    }

    /// The folder under which a row groups in this list: the folder of the list (or the
    /// first one below it), else its first folder (`FolderTree::group_folder`).
    private func groupFolder(_ item: ItemRow) -> String? {
        if case .folder(let uuid) = place {
            if item.folders.contains(uuid) { return uuid }
            let below = subtree(of: uuid)
            if let inside = item.folders.first(where: below.contains) { return inside }
        }
        return item.folders.first
    }

    /// The rows of the list after the search, the filter, and the order.
    private var shown: [ItemRow] {
        let searching = hits != nil
        var rows = searching && searchScope == .all ? listing.items : items(in: place)
        if let hits { rows = rows.filter { hits.contains($0.id) } }
        rows = rows.filter { item in
            switch filter {
            case .conflicts: item.archived && item.conflict
            case .archived: item.archived && !item.conflict
            case .duplicates: duplicateIDs.contains(item.id)
            case .all: !item.archived || searching
            }
        }
        if listing.order == "name" {
            return rows.sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
        }
        return rows.sorted { lhs, rhs in
            // Newest add first; without an add time after the dated ones; newest id first.
            switch (lhs.createdAt, rhs.createdAt) {
            case let (l?, r?) where l != r: l > r
            case (.some, nil): true
            case (nil, .some): false
            default: lhs.id > rhs.id
            }
        }
    }

    var groups: [Group] {
        let rows = shown
        if filter == .conflicts {
            return rows.isEmpty ? [] : [Group(id: "conflicts", title: "Conflicting Changes (\(rows.count))", items: rows)]
        }
        if filter == .duplicates { return duplicateSections(rows) }
        // The top level first, then each folder by its path.
        var order: [String] = []
        var byFolder: [String: [ItemRow]] = [:]
        for row in rows {
            let key = groupFolder(row).map(path(of:)) ?? ""
            if byFolder[key] == nil { order.append(key) }
            byFolder[key, default: []].append(row)
        }
        return order.sorted { lhs, rhs in
            lhs.isEmpty != rhs.isEmpty ? lhs.isEmpty : lhs.localizedStandardCompare(rhs) == .orderedAscending
        }.map { Group(id: $0, title: $0.isEmpty ? "No Folder" : $0, items: byFolder[$0, default: []]) }
    }

    /// Archived credentials of this place that the list hides.
    var hiddenArchived: Int {
        guard filter == .all, hits == nil else { return 0 }
        return items(in: place).filter { $0.archived && !$0.conflict }.count
    }

    var conflictCount: Int { listing.items.filter { $0.archived && $0.conflict }.count }

    var placeTitle: String {
        switch place {
        case .folder(let uuid): listing.folders.first { $0.uuid == uuid }?.name ?? "Folder"
        default: "All Credentials"
        }
    }

    var shownCount: Int { groups.reduce(0) { $0 + $1.items.count } }

    func row(_ id: UInt64) -> ItemRow? { listing.items.first { $0.id == id } }

    /// Every chosen credential is in the folder of the list itself: "Remove from This
    /// Folder" applies.
    func canRemoveFromThisFolder(_ ids: Set<UInt64>) -> Bool {
        guard case .folder(let uuid) = place, !ids.isEmpty else { return false }
        return ids.allSatisfy { row($0)?.folders.contains(uuid) == true }
    }

    /// The drag payload of a row: the selection when the row is in it.
    func dragPayload(for id: UInt64) -> String {
        let ids = selection.contains(id) && selection.count > 1 ? selection.sorted() : [id]
        return ids.map(String.init).joined(separator: ",")
    }

    // MARK: Demo screenshots

    /// `-ApassyDemoSelect <id>`, `-ApassyDemoSelectMany`, `-ApassyDemoFolder <uuid>`,
    /// `-ApassyDemoEdit`, `-ApassyDemoReveal`, `-ApassyDemoHistory`, `-ApassyDemoFilter
    /// archived|conflicts`, `-ApassyDemoShare`: open the window in one state, for the
    /// snapshot tool.
    private func startDemo() async {
        demoStarted = true
        let arguments = CommandLine.arguments
        func value(_ name: String) -> String? {
            arguments.firstIndex(of: name).flatMap { $0 + 1 < arguments.count ? arguments[$0 + 1] : nil }
        }
        if let folder = value("-ApassyDemoFolder") { app.place = .folder(folder) }
        showingHistory = arguments.contains("-ApassyDemoHistory")
        if arguments.contains("-ApassyDemoSelectMany") {
            selection = [2, 3, 10]
        } else if let id = value("-ApassyDemoSelect").flatMap(UInt64.init) {
            selection = [id]
        } else if arguments.contains("-ApassyDemoUnlocked"), value("-ApassyDemoFolder") == nil, !listing.items.isEmpty {
            selection = [1]
        }
        // After the selection: a filter that hides it clears it, as on screen.
        if let raw = value("-ApassyDemoFilter"), let chosen = Filter(rawValue: raw) { filter = chosen }
        await loadDetail()
        guard let id = selection.first else { return await startOrganizeDemo() }
        if arguments.contains("-ApassyDemoEdit") { await openEdit(id) }
        if arguments.contains("-ApassyDemoReveal"), let detail { await toggleReveal(detail) }
        await startOrganizeDemo()
        if arguments.contains("-ApassyDemoShare") { sharing = .item(id) }
    }
}
