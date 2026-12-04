import AppKit
import Observation

@MainActor
@Observable
final class AppModel {
    enum Place: Hashable {
        case all
        case folder(String)
    }

    struct Group: Identifiable {
        var id: String
        var title: String
        var items: [ItemRow]
    }

    /// The bundle of the egui app. Both apps run the same backend on the same data folder,
    /// so the preview starts only while that one is closed.
    static let eguiBundleID = "com.wydrox.apassy"

    private(set) var state: BackendState?
    private(set) var listing = Listing(folders: [], items: [])
    private(set) var detail: ItemDetail?
    private(set) var otherAppRunning = false
    private(set) var startFailed = false
    var place: Place? = .all
    var selection: UInt64? {
        didSet { Task { await loadDetail() } }
    }
    var search = ""
    var error: BackendError?
    var showingNew = false

    private var client: Client?
    private var polling: Task<Void, Never>?
    let isDemo: Bool

    init(demo: Bool) {
        isDemo = demo
    }

    // MARK: Start and stop

    func start() {
        guard client == nil else { return }
        if !isDemo, !NSRunningApplication.runningApplications(withBundleIdentifier: Self.eguiBundleID).isEmpty {
            otherAppRunning = true
            return
        }
        otherAppRunning = false
        guard let backend = Self.makeBackend(demo: isDemo) else {
            startFailed = true
            return
        }
        client = Client(backend: backend)
        // shortcut: the backend has no push to the window yet; read its state each second.
        polling = Task { [weak self] in
            while !Task.isCancelled {
                await self?.refreshState()
                try? await Task.sleep(for: .seconds(1))
            }
        }
    }

    func stop() {
        polling?.cancel()
        client?.backend.stop()
        client = nil
    }

    func quitOtherApp() {
        for app in NSRunningApplication.runningApplications(withBundleIdentifier: Self.eguiBundleID) {
            app.terminate()
        }
        Task {
            try? await Task.sleep(for: .seconds(2))
            start()
        }
    }

    private static func makeBackend(demo: Bool) -> (any Backend)? {
        #if APASSY_FFI
        if !demo { return FFIBackend() }
        #endif
        return DemoBackend(locked: !CommandLine.arguments.contains("-ApassyDemoUnlocked"))
    }

    // MARK: Calls

    func refreshState() async {
        guard let state: BackendState = await run(Request("state")) else { return }
        let wasOpen = self.state.map { $0.hasVault && !$0.locked } ?? false
        let isOpen = state.hasVault && !state.locked
        self.state = state
        if isOpen, !wasOpen {
            await loadItems()
        } else if !isOpen, wasOpen {
            // A lock from anywhere (auto-lock, the command line) clears the window.
            listing = Listing(folders: [], items: [])
            detail = nil
            selection = nil
        }
    }

    func unlock(passphrase: String) async {
        var request = Request("unlock")
        request.passphrase = passphrase
        if let state: BackendState = await run(request) { await apply(state) }
    }

    func create(name: String, passphrase: String) async {
        var request = Request("create")
        request.name = name
        request.passphrase = passphrase
        if let state: BackendState = await run(request) { await apply(state) }
    }

    func lock() async {
        if let state: BackendState = await run(Request("lock")) { await apply(state) }
    }

    func add(kind: String, name: String, username: String, website: String, secret: String) async -> Bool {
        var request = Request("add")
        request.kind = kind
        request.name = name
        request.username = username
        request.website = website
        request.secret = secret
        if case .folder(let uuid) = place { request.folder = uuid }
        guard let added: Added = await run(request) else { return false }
        await loadItems()
        selection = added.id
        return true
    }

    private func apply(_ state: BackendState) async {
        let wasOpen = self.state.map { $0.hasVault && !$0.locked } ?? false
        self.state = state
        if state.hasVault, !state.locked, !wasOpen { await loadItems() }
        if state.locked {
            listing = Listing(folders: [], items: [])
            detail = nil
        }
    }

    private func loadItems() async {
        if let listing: Listing = await run(Request("items")) { self.listing = listing }
        // The demo screenshots open on a credential.
        if isDemo, selection == nil, CommandLine.arguments.contains("-ApassyDemoUnlocked") { selection = 8 }
    }

    private func loadDetail() async {
        guard let id = selection else {
            detail = nil
            return
        }
        var request = Request("item")
        request.id = id
        detail = await run(request)
    }

    private func run<T: Decodable>(_ request: Request) async -> T? {
        guard let client else { return nil }
        do {
            return try await client.call(request)
        } catch let failure as BackendError {
            error = failure
        } catch {
            self.error = BackendError(code: "internal", message: "Apassy gave an answer that this window cannot read.")
        }
        return nil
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

    func count(in place: Place) -> Int {
        items(in: place).count
    }

    private func items(in place: Place) -> [ItemRow] {
        let active = listing.items.filter { !$0.archived }
        switch place {
        case .all:
            return active
        case .folder(let uuid):
            let folders = subtree(of: uuid)
            return active.filter { !folders.isDisjoint(with: $0.folders) }
        }
    }

    var groups: [Group] {
        let query = search.trimmingCharacters(in: .whitespaces).lowercased()
        let shown = items(in: place ?? .all).filter { item in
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
        switch place ?? .all {
        case .all: "All Credentials"
        case .folder(let uuid): listing.folders.first { $0.uuid == uuid }?.name ?? "Folder"
        }
    }

    var shownCount: Int { groups.reduce(0) { $0 + $1.items.count } }
}
