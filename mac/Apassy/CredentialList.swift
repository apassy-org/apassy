import ApassyMacKit
import SwiftUI

/// The vault page: the search, the filters, and one list of the folders and items of all unlocked
/// vaults. An item shows its details in its own row.
///
/// `MultiVaultModel.filter` has the query, the kind, the vault, and the folder. The filters of
/// `SessionModel` stay empty here.
struct CredentialList: View {
    let model: SessionModel

    @Environment(DevicesModel.self) private var devices: DevicesModel?
    @Environment(SharingModel.self) private var sharing: SharingModel?
    @Environment(SharingPresentation.self) private var presentation: SharingPresentation?
    @Environment(R9WindowNavigation.self) private var navigation: R9WindowNavigation?
    @AppStorage("r9.vault.showsFolders") private var showsFolders = true
    @AppStorage("r9.vault.expandsFolders") private var expandsFolders = false

    @State private var library = R9Library()
    @State private var reviewsConflicts: Bool
    @State private var chosenFilter = R9LibraryFilter.all
    @State private var sort = R9LibrarySort()
    @State private var openFolders: Set<R9LibraryID> = []
    /// The current row. The keyboard moves it.
    @State private var cursor: R9LibraryID?
    /// The item that shows its details.
    @State private var opened: R9LibraryID?
    @State private var trail: [Place] = []
    /// The vault filter from before a folder opened. The filter of a folder also selects its vault.
    @State private var folderBase: String?
    /// Asks which vault gets a new folder.
    @State private var asksFolderVault = false
    /// The row to go to when the list shows it.
    @State private var returning: R9LibraryID?
    @State private var scrollTarget: R9LibraryID?
    /// The selections of this view that did not end. Other changes come from outside.
    @State private var runningSelections = 0
    @State private var didSetFocus = false
    @FocusState private var focus: R9LibraryFocus?

    /// A page that Back returns to.
    private struct Place {
        let folder: VaultFolderID?
        let row: R9LibraryID?
    }

    /// `reviewing` starts in the conflict filter. Previews and renders use it.
    init(model: SessionModel, reviewing: Bool = false) {
        self.model = model
        _reviewsConflicts = State(initialValue: reviewing)
    }

    var body: some View {
        observedPage
            .task { await list.start() }
            .confirmationDialog("Which vault gets the new folder?", isPresented: $asksFolderVault) {
                if let active = list.activeVault {
                    Button(active.name) { createFolder(in: active) }
                }
                ForEach(list.additionalVaults) { vault in
                    Button("Switch to \(vault.name)…") {
                        Task {
                            guard canAct, list.vault(vault.id)?.unlockID == vault.unlockID else { return }
                            await list.makeActive(vault.id)
                            guard let active = list.activeVault, active.id == vault.id,
                                  active.unlockID == vault.unlockID else { return }
                            createFolder(in: active)
                        }
                    }
                }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("Switching ends waiting requests in the active vault. Agents will use the vault you choose.")
            }
    }

    /// The page with the reactions to the list, the session, and the window.
    private var observedPage: some View {
        let input = self.input
        return page(input)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(R9.bg)
            .onChange(of: input, initial: true) { _, input in
                let next = R9Library(input)
                library = next
                settle(next)
            }
            .onChange(of: visibleVault) { reset() }
            .onChange(of: list.selection) { _, id in followSelection(id) }
            .onChange(of: list.unlockedVaults.map(\.id)) { _, vaults in
                openFolders = openFolders.filter { vaults.contains($0.vault) }
            }
            .onChange(of: conflicts.count) { _, count in if count == 0 { reviewsConflicts = false } }
            .onChange(of: isFiltered) { _, filtered in if filtered { reviewsConflicts = false } }
            .onChange(of: showsFolders) { _, shows in
                if !shows {
                    if chosenFilter == .folders { chosenFilter = .all }
                    leaveFolder()
                }
            }
            .onChange(of: expandsFolders) { _, expands in if expands { leaveFolder() } }
            .onChange(of: navigation?.itemToOpen, initial: true) { openRequestedItem(in: library) }
            .onChange(of: navigation?.wantsVaultSearch, initial: true) { setRequestedFocus() }
    }

    // MARK: Data

    private var list: MultiVaultModel { model.multiVault }

    /// The last metadata stays visible while the state is unknown. A lock removes it at once.
    private var visibleVault: Session.Vault? {
        switch model.session?.state {
        case .unlocked, .unknown: model.session?.vault
        case .locked, .noVault, nil: nil
        }
    }

    private var canAct: Bool { model.session?.state == .unlocked && !model.isWorking }
    private var hasFolders: Bool { !list.folders.isEmpty }

    /// Sync reports the conflicts of the active vault only.
    private var conflicts: ConflictReview {
        guard let active = list.activeVault, list.filter.vault == nil || list.filter.vault == active.id else {
            return ConflictReview([])
        }
        return devices?.syncControls.conflicts ?? ConflictReview([])
    }

    /// Another part of the app can clear the kind, for example to show an item of a notification.
    private var filter: R9LibraryFilter { chosenFilter.kind == list.filter.kind ? chosenFilter : .all }

    private var isFiltered: Bool { !list.filter.query.isEmpty || filter != .all || list.filter.folder != nil }

    private var input: R9LibraryInput {
        guard visibleVault != nil else { return R9LibraryInput() }
        var input = R9LibraryInput(sources: R9LibrarySource.all(
            vaults: list.vaults, items: list.items, folders: list.folders,
            activeTree: sharing?.tree, conflicts: conflicts
        ))
        input.query = list.filter.query
        input.filter = filter
        input.scope = list.filter.folder.map { R9LibraryID($0) }
        input.showsFolders = showsFolders
        input.expandsFolders = expandsFolders
        input.expanded = openFolders
        input.sort = sort
        input.reviewsConflicts = reviewsConflicts && conflicts.count > 0
        return input
    }

    private var query: Binding<String> {
        Binding { list.filter.query } set: { query in
            guard canAct, query != list.filter.query else { return }
            returning = nil
            list.filter.query = query
        }
    }

    /// The name of one vault, or of all unlocked vaults together.
    private func title(of vault: String?) -> String {
        if let vault { return list.vault(vault)?.name ?? "Vault" }
        return list.unlockedVaults.count > 1 ? "All Vaults" : visibleVault?.name ?? "Vault"
    }

    private var problem: String? {
        if let error = list.error { return error.userMessage }
        let names = list.failures.map { title(of: $0.vault) }
        if names.isEmpty { return nil }
        return "Apassy could not read \(names.formatted(.list(type: .and))). The list is not complete."
    }

    // MARK: Page

    @ViewBuilder private func page(_ input: R9LibraryInput) -> some View {
        if visibleVault != nil {
            VStack(spacing: 0) {
                R9LibrarySearchField(
                    query: query, scope: title(of: list.filter.vault), focus: $focus,
                    move: { _ = press(.move($0)) },
                    submit: { _ = press(.activate) }
                )
                .disabled(!canAct)
                R9LibraryDivider()
                R9LibraryFilterBar(
                    filters: R9LibraryFilter.available.filter {
                        $0 != .folders || (showsFolders && hasFolders) || filter == .folders
                    },
                    selection: input.reviewsConflicts ? nil : filter,
                    showsFolders: $showsFolders, expandsFolders: $expandsFolders,
                    choose: {
                        returning = nil
                        choose($0)
                    }
                )
                .disabled(!canAct)
                if conflicts.count > 0 {
                    R9LibraryConflictNotice(
                        count: conflicts.count, isReviewing: input.reviewsConflicts, toggle: toggleReview
                    )
                    .disabled(!canAct)
                }
                if let problem {
                    R9LibraryProblemNotice(message: problem) { Task { await list.reload() } }
                        .disabled(!canAct)
                }
                if let folder = list.filter.folder {
                    R9LibraryPath(
                        root: title(of: folderBase),
                        vault: folderBase == nil && list.unlockedVaults.count > 1 ? title(of: folder.vault) : nil,
                        path: path(to: folder), back: back,
                        open: { row in
                            jump(to: row.map { VaultFolderID(vault: folder.vault, uuid: $0.uuid) })
                        }
                    )
                    .disabled(!canAct)
                    R9LibraryDivider()
                }
                if library.rows.isEmpty {
                    empty.frame(maxWidth: .infinity, maxHeight: .infinity)
                } else {
                    R9LibraryTable(
                        library: library, sources: input.sources, session: model,
                        sort: input.reviewsConflicts ? nil : sort, cursor: cursor, opened: opened,
                        scope: list.filter.folder, scrollTarget: $scrollTarget, focus: $focus,
                        chooseSort: { sort.choose($0) },
                        activate: { row in
                            focus = .list
                            activate(row)
                        },
                        press: press
                    )
                }
                R9LibraryDivider()
                R9LibraryFooter(
                    summary: library.summary, isEnabled: canAct, canCreateFolder: canCreateFolder,
                    newFolder: newFolderAction
                )
            }
            .defaultFocus($focus, .list)
        }
    }

    @ViewBuilder private var empty: some View {
        if list.isLoading || (list.vaults.isEmpty && list.error == nil) {
            ProgressView()
        } else if list.vaults.isEmpty {
            // The notice above has the reason.
            Color.clear
        } else if !list.filter.query.isEmpty || filter != .all {
            ContentUnavailableView {
                Label { Text("No matches") } icon: { Icon(name: "search", size: 28) }
            } description: {
                Text("Nothing in \(list.filter.folder.flatMap { list.folder($0)?.name } ?? title(of: list.filter.vault)) matches.")
            } actions: {
                Button("Clear Filters", action: clearFilters)
                    .buttonStyle(R9SecondaryButtonStyle())
                    .disabled(!canAct)
            }
        } else if let folder = list.filter.folder {
            ContentUnavailableView {
                Label { Text("This folder is empty") } icon: { Icon(name: "folder-open", size: 28) }
            } description: {
                Text(folder.vault == list.activeVault?.id
                     ? "To add an item, use Add to Folder in its menu."
                     : "To add an item, first switch to \(title(of: folder.vault)).")
            }
        } else {
            EmptyVaultView(filtered: false)
        }
    }

    private func path(to folder: VaultFolderID) -> [FolderRow] {
        input.sources.first { $0.vault == folder.vault }?.tree?.path(to: folder.uuid) ?? []
    }

    // MARK: New folder

    /// The folder on the page, when it can hold a new folder now.
    private var activeFolder: VaultFolderID? {
        list.filter.folder.flatMap { $0.vault == list.activeVault?.id ? $0 : nil }
    }

    private var canCreateFolder: Bool {
        guard let activeFolder, let tree = sharing?.tree else { return true }
        return tree.depth(of: activeFolder.uuid) < tree.maxDepth
    }

    /// Nil hides the command. Through `? nil : newFolder` the compiler loses the actor of the method.
    private var newFolderAction: (() -> Void)? {
        guard presentation != nil, sharing?.tree != nil else { return nil }
        return { newFolder() }
    }

    private func newFolder() {
        guard canAct, let active = list.activeVault else { return }
        if list.unlockedVaults.count == 1 || list.filter.vault == active.id {
            createFolder(in: active)
        } else {
            asksFolderVault = true
        }
    }

    private func createFolder(in vault: VaultStatus) {
        let parent = activeFolder?.uuid
        Task {
            guard await model.isCurrent(vault) else { return }
            presentation?.sheet = .folder(.create(parent: parent))
        }
    }

    // MARK: Current row

    private func hasDetails(_ item: VaultItemID) -> Bool {
        switch list.detail {
        case .active(let id, _): id == item
        case .additional(let details): details.id == item
        case .none, .loading: false
        }
    }

    /// Makes a row current. Another row closes the open details, which hides their secrets.
    private func point(at id: R9LibraryID?, scrolls: Bool = true) {
        if opened != id { opened = nil }
        cursor = id
        if scrolls { scrollTarget = id }
        guard let item = id?.vaultItem, item != list.selection || !hasDetails(item) else { return }
        runningSelections += 1
        Task {
            await list.select(item)
            runningSelections -= 1
        }
    }

    private func show(_ id: R9LibraryID) {
        point(at: id)
        opened = id
    }

    /// Puts the current row and the open item right after the rows changed.
    private func settle(_ library: R9Library) {
        if library[opened] == nil { opened = nil }
        openRequestedItem(in: library)
        if let target = returning, library[target] != nil {
            returning = nil
            point(at: target)
            return
        }
        guard library[cursor] == nil else { return }
        let selected = list.selection.map { R9LibraryID($0) }
        point(at: list.filter.query.isEmpty && library[selected] != nil ? selected : library.rows.first?.id)
    }

    /// Another part of the app can select an item, such as one that it just saved.
    private func followSelection(_ id: VaultItemID?) {
        guard runningSelections == 0, let id else { return }
        let row = R9LibraryID(id)
        guard row != cursor else { return }
        if library[row] != nil {
            if list.filter.query.isEmpty { point(at: row) }
        } else if !list.items.contains(where: { $0.id == id }) {
            // A filter hides the item, or the list is older than the item. The next rows show it.
            returning = row
            let before = list.filter
            goTo(nil)
            if let vault = list.filter.vault, vault != id.vault { list.filter.vault = nil }
            if list.filter == before { Task { await list.reload() } }
        }
    }

    // MARK: Requests of the window

    private func openRequestedItem(in library: R9Library) {
        // A route names an item of the active vault.
        guard let id = navigation?.itemToOpen, let active = list.activeVault else { return }
        let item = VaultItemID(vault: active.id, item: id)
        let row = R9LibraryID(item)
        if filter != .all || reviewsConflicts { choose(.all) }
        if library[row] != nil {
            show(row)
            focus = .list
            navigation?.didOpenItem(id)
        } else if list.items.contains(where: { $0.id == item }) {
            // The item is behind a folder. The next rows show it.
            leaveFolder()
            let source = input.sources.first { $0.vault == active.id }
            openFolders.formUnion(source?.foldersToReveal(id) ?? [])
        }
    }

    private func setRequestedFocus() {
        if navigation?.takeVaultSearch() == true {
            focus = .search
        } else if !didSetFocus {
            focus = .list
        }
        didSetFocus = true
    }

    /// An action of the owner is newer than a request that did not find its item.
    private func dropRequest() {
        returning = nil
        if let id = navigation?.itemToOpen { navigation?.didOpenItem(id) }
    }

    // MARK: Actions

    private func activate(_ row: R9LibraryRow) {
        guard canAct else { return }
        dropRequest()
        if let folder = row.id.vaultFolder {
            open(folder, row)
        } else if opened == row.id {
            opened = nil
            point(at: row.id)
        } else {
            show(row.id)
        }
    }

    private func open(_ folder: VaultFolderID, _ row: R9LibraryRow) {
        if row.isOpen != nil {
            if openFolders.remove(row.id) == nil { openFolders.insert(row.id) }
            point(at: row.id)
        } else if showsFolders, expandsFolders {
            // A search result opens at its place in the whole list.
            openFolders.formUnion(path(to: folder).map {
                R9LibraryID(vault: folder.vault, record: .folder($0.uuid))
            })
            trail = []
            goTo(nil)
            returning = row.id
        } else {
            // The folder can also close from outside, for example when another device deletes it.
            let current = list.filter.folder
            if current == nil {
                trail = []
                folderBase = list.filter.vault
            }
            trail.append(Place(folder: current, row: row.id))
            goTo(folder)
            point(at: nil)
        }
    }

    private func back() {
        guard canAct, let folder = list.filter.folder else { return }
        dropRequest()
        if let place = trail.popLast() {
            goTo(place.folder)
            returning = place.row
        } else {
            let parent = path(to: folder).dropLast().last
            goTo(parent.map { VaultFolderID(vault: folder.vault, uuid: $0.uuid) })
            returning = R9LibraryID(folder)
        }
        focus = .list
    }

    private func jump(to folder: VaultFolderID?) {
        guard canAct else { return }
        dropRequest()
        returning = list.filter.folder.map { R9LibraryID($0) }
        trail = []
        goTo(folder)
        focus = .list
    }

    /// Opens a folder, or the list that the folders opened from, without a search and a type.
    private func goTo(_ folder: VaultFolderID?) {
        var next = MultiVaultFilter()
        next.vault = list.filter.folder == nil ? list.filter.vault : folderBase
        if let folder { next.folder = folder }
        reviewsConflicts = false
        chosenFilter = .all
        // One change starts one read.
        if next != list.filter { list.filter = next }
    }

    private func leaveFolder() {
        trail = []
        guard list.filter.folder != nil else { return }
        var next = list.filter
        next.folder = nil
        next.vault = folderBase
        list.filter = next
    }

    /// Keeps the vault and the folder.
    private func clearFilters() {
        choose(.all)
        if !list.filter.query.isEmpty { list.filter.query = "" }
    }

    /// The list starts a search when its filter changes.
    private func choose(_ filter: R9LibraryFilter) {
        reviewsConflicts = false
        chosenFilter = filter
        if list.filter.kind != filter.kind { list.filter.kind = filter.kind }
    }

    private func toggleReview() {
        dropRequest()
        if reviewsConflicts {
            reviewsConflicts = false
        } else {
            trail = []
            goTo(nil)
            reviewsConflicts = true
        }
    }

    private func press(_ key: R9LibraryKey) -> Bool {
        guard canAct else { return false }
        let row = library[cursor]
        switch key {
        case .move(let offset):
            dropRequest()
            point(at: library.neighbor(of: cursor, by: offset))
        case .first:
            dropRequest()
            point(at: library.rows.first?.id)
        case .last:
            dropRequest()
            point(at: library.rows.last?.id)
        case .activate:
            guard let row else { return false }
            activate(row)
        case .expand:
            guard let row, row.isOpen != true, opened != row.id else { return false }
            activate(row)
        case .collapse:
            if let row, row.isOpen == true || opened == row.id {
                activate(row)
            } else if let parent = row?.parent {
                point(at: parent)
            } else if list.filter.folder != nil {
                back()
            } else {
                return false
            }
        case .cancel:
            if opened != nil {
                opened = nil
            } else if list.filter.folder != nil {
                back()
            } else {
                return false
            }
        }
        return true
    }

    /// Nothing of the vault stays in this view after a lock or a change of the vault.
    private func reset() {
        asksFolderVault = false
        folderBase = nil
        reviewsConflicts = false
        chosenFilter = .all
        openFolders = []
        trail = []
        returning = nil
        opened = nil
        cursor = nil
        scrollTarget = nil
        if visibleVault != nil { settle(library) }
    }
}

#if DEBUG
private struct CredentialListPreview: View {
    var body: some View {
        SharingPreview { session, _ in CredentialList(model: session) }
            .frame(width: 960, height: 560)
    }
}

#Preview("Credential list · Light") {
    CredentialListPreview().preferredColorScheme(.light)
}

#Preview("Credential list · Dark") {
    CredentialListPreview().preferredColorScheme(.dark)
}

#Preview("Credential list · Narrow") {
    SharingPreview { session, _ in CredentialList(model: session) }
        .frame(width: 520, height: 560)
}
#endif
