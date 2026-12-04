import SwiftUI

/// The list column: the credentials of the place, grouped by folder, with search, the
/// filter and order menu, multi-selection, context menus, drag to a folder, ⌘C and ⌫.
struct ItemListView: View {
    @Environment(AppModel.self) private var app
    @Environment(VaultModel.self) private var model
    @Environment(\.undoManager) private var undoManager

    var body: some View {
        @Bindable var model = model
        let groups = model.groups
        List(selection: $model.selection) {
            ForEach(groups) { group in
                Section {
                    ForEach(group.items) { item in
                        ItemRowView(item: item)
                            .tag(item.id)
                            .draggable(model.dragPayload(for: item.id))
                    }
                } header: {
                    if groups.count > 1 || model.filter == .conflicts || model.filter == .duplicates { Text(group.title) }
                }
            }
            if model.hiddenArchived > 0 {
                Section {
                    Button(model.hiddenArchived == 1 ? "Show 1 Archived Credential" : "Show \(model.hiddenArchived) Archived Credentials") {
                        model.filter = .archived
                    }
                    .buttonStyle(.link)
                    .font(.callout)
                }
            }
        }
        .listStyle(.inset)
        .environment(\.defaultMinListRowHeight, 44)
        .contextMenu(forSelectionType: UInt64.self) { ids in
            ItemContextMenu(ids: ids)
        }
        .onCopyCommand(perform: copySelection)
        .onDeleteCommand {
            if model.selection.count == 1, let detail = model.detail { model.confirmingDelete = detail }
        }
        .overlay { emptyState }
        .safeAreaInset(edge: .top, spacing: 0) { filterBar }
        .searchable(text: $model.search, isPresented: $model.searchFocused, placement: .toolbar, prompt: "Search")
        .searchScopes($model.searchScope, activation: .onSearchPresentation) {
            if model.isFolderPlace {
                Text("This Folder").tag(VaultModel.SearchScope.folder)
                Text("All Credentials").tag(VaultModel.SearchScope.all)
            }
        }
        .task(id: model.search) {
            // A short pause, so a fast typist starts one search.
            try? await Task.sleep(for: .milliseconds(150))
            guard !Task.isCancelled else { return }
            await model.runSearch()
        }
        .onChange(of: app.place) {
            // A credential that is not in the new place is no longer selected.
            let visible = Set(model.groups.flatMap { $0.items.map(\.id) })
            model.selection.formIntersection(visible)
        }
        .navigationTitle(model.placeTitle)
        .navigationSubtitle(model.shownCount == 1 ? "1 credential" : "\(model.shownCount) credentials")
        .toolbar {
            ToolbarItemGroup(placement: .primaryAction) {
                Menu {
                    Picker("Show", selection: $model.filter) {
                        Text("All Credentials").tag(VaultModel.Filter.all)
                        Text("Archived").tag(VaultModel.Filter.archived)
                        if model.conflictCount > 0 {
                            Text("Conflicting Changes (\(model.conflictCount))").tag(VaultModel.Filter.conflicts)
                        }
                        if model.duplicateCount > 0 || model.filter == .duplicates {
                            Text("Possible Duplicates (\(model.duplicateCount))").tag(VaultModel.Filter.duplicates)
                        }
                    }
                    .pickerStyle(.inline)
                    Picker("Sort By", selection: Binding(get: { model.listing.order }, set: { order in
                        Task { await model.setOrder(order) }
                    })) {
                        Text("Newest First").tag("newest")
                        Text("Name").tag("name")
                    }
                    .pickerStyle(.inline)
                } label: {
                    Label("View Options", systemImage: "line.3.horizontal.decrease.circle")
                }
                .help("Filter and sort the credentials")
                Menu {
                    FolderMenuItems(uuid: nil)
                    if let folder = model.placeFolderID {
                        FolderMenuItems(uuid: folder, long: true)
                    }
                    Divider()
                    Button("Import from 1Password…") { model.importFromOnePassword() }
                    Button("Find Duplicates…") { model.findDuplicates() }
                } label: {
                    Label("Folder and Import", systemImage: "folder.badge.gearshape")
                }
                .help("New folder, folder actions, import, and duplicates")
                Button { model.newCredential() } label: {
                    Label("New Credential", systemImage: "plus")
                }
                .help("New credential (⌘N)")
            }
        }
        .sheet(item: $model.folderAction) { action in
            FolderPickerSheet(action: action)
        }
        .sheet(item: $model.sharing) { target in
            ShareSheet(target: target)
        }
        .confirmationDialog(
            "Delete “\(model.confirmingDelete?.name ?? "")”?",
            isPresented: Binding(get: { model.confirmingDelete != nil }, set: { if !$0 { model.confirmingDelete = nil } }),
            presenting: model.confirmingDelete
        ) { detail in
            Button("Delete", role: .destructive) { Task { await model.delete(detail) } }
        } message: { _ in
            Text("Apassy removes the credential and its agent settings from the vault. You can’t undo this.")
        }
        .confirmationDialog(
            "Archive “\(model.confirmingArchive?.name ?? "")”?",
            isPresented: Binding(get: { model.confirmingArchive != nil }, set: { if !$0 { model.confirmingArchive = nil } }),
            presenting: model.confirmingArchive
        ) { detail in
            Button("Archive") { Task { await model.archive(detail) } }
        } message: { _ in
            Text("Agents can’t use an archived credential. It stays in the vault with its history, and a search finds it. Restoring it asks for your passphrase.")
        }
    }

    /// The filter of the list when it is not "All Credentials", with the way back.
    @ViewBuilder private var filterBar: some View {
        if model.filter != .all {
            HStack {
                Label(model.filter == .archived ? "Archived" : model.filter == .duplicates ? "Possible Duplicates" : "Conflicting Changes",
                      systemImage: model.filter == .archived ? "archivebox" : model.filter == .duplicates ? "square.on.square" : "exclamationmark.triangle")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                Spacer()
                if model.filter == .duplicates, !model.duplicateGroups.isEmpty {
                    Button("Merge…") { model.findDuplicates() }
                        .buttonStyle(.link)
                        .font(.callout)
                }
                Button("Show All") { model.filter = .all }
                    .buttonStyle(.link)
                    .font(.callout)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 6)
            .background(.bar)
        }
    }

    @ViewBuilder private var emptyState: some View {
        if model.groups.isEmpty, model.hiddenArchived == 0 {
            if !model.search.isEmpty {
                ContentUnavailableView.search(text: model.search)
            } else if model.filter == .archived {
                ContentUnavailableView("No Archived Credentials", systemImage: "archivebox")
            } else if model.filter == .duplicates {
                ContentUnavailableView("No Possible Duplicates", systemImage: "checkmark.circle")
            } else if model.filter == .conflicts {
                ContentUnavailableView("No Conflicting Changes", systemImage: "checkmark.circle",
                                       description: Text("No archived conflict copy needs review."))
            } else if model.isFolderPlace {
                ContentUnavailableView {
                    Label("No Credentials in This Folder", systemImage: "folder")
                } description: {
                    Text("Drag credentials here, or add a new one.")
                } actions: {
                    Button("New Credential") { model.newCredential() }
                }
            } else {
                FirstStepsView()
            }
        }
    }

    /// ⌘C: the username of the selected credential. Never a secret: "Copy Password…"
    /// (⇧⌘C) asks for the owner check and goes through Apassy's clipboard.
    private func copySelection() -> [NSItemProvider] {
        guard model.selection.count == 1, let id = model.selection.first, let row = model.row(id),
              !row.username.isEmpty else { return [] }
        return [NSItemProvider(object: row.username as NSString)]
    }
}

/// The context menu of one row, or of the selected rows.
private struct ItemContextMenu: View {
    @Environment(VaultModel.self) private var model
    @Environment(\.undoManager) private var undoManager
    let ids: Set<UInt64>

    var body: some View {
        let rows = ids.compactMap(model.row)
        if rows.count == 1, let row = rows.first {
            if !row.username.isEmpty {
                Button("Copy Username") { model.copyUsername(row.username) }
            }
            Button("Copy \(row.secretLabel)…") { Task { await model.copySecret(of: row.id) } }
            Button("Share…") { model.sharing = .item(row.id) }
            Divider()
        }
        if !rows.isEmpty {
            Button("Move to Folder…") { model.folderAction = .init(mode: .move, ids: rows.map(\.id)) }
            if !model.listing.folders.isEmpty {
                Button("Add to Folder…") { model.folderAction = .init(mode: .add, ids: rows.map(\.id)) }
            }
            if model.canRemoveFromThisFolder(ids) {
                Button("Remove from This Folder") {
                    Task { await model.removeFromThisFolder(rows.map(\.id), undoManager: undoManager) }
                }
            }
        }
        if rows.count == 1, let row = rows.first {
            Divider()
            if row.archived {
                Button("Restore from Archive…") { Task { await model.unarchive(row.id) } }
            } else {
                Button("Archive…") { Task { await confirm(row.id) { model.confirmingArchive = $0 } } }
            }
            Button("Delete…", role: .destructive) { Task { await confirm(row.id) { model.confirmingDelete = $0 } } }
        }
    }

    /// The dialogs name the credential at the revision the owner saw: select it first.
    private func confirm(_ id: UInt64, _ open: (ItemDetail) -> Void) async {
        model.selection = [id]
        await model.loadDetail()
        if let detail = model.detail, detail.id == id { open(detail) }
    }
}

private struct ItemRowView: View {
    let item: ItemRow

    var body: some View {
        HStack(spacing: 10) {
            ProviderTile(name: item.name, service: item.service, kind: item.kind, size: 28)
            VStack(alignment: .leading, spacing: 1) {
                Text(item.name).lineLimit(1)
                Text(item.subtitle)
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            Spacer(minLength: 4)
            if item.archived {
                Text(item.conflict ? "Conflict Copy" : "Archived")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            if item.production {
                Image(systemName: "circle.fill")
                    .font(.system(size: 7))
                    .foregroundStyle(.red)
                    .help("Production")
                    .accessibilityLabel("Production")
            }
        }
        .frame(minHeight: 40)
        .accessibilityElement(children: .combine)
    }
}

/// "Move to Folder…" and "Add to Folder…": the folders with their paths. A move offers
/// the top level ("No Folder") too.
private struct FolderPickerSheet: View {
    @Environment(VaultModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @Environment(\.undoManager) private var undoManager
    let action: VaultModel.FolderAction

    /// The chosen folder; "" is the top level.
    @State private var chosen: String?

    var body: some View {
        let noun = action.ids.count == 1 ? (model.row(action.ids[0])?.name).map { "“\($0)”" } ?? "1 credential"
            : "\(action.ids.count) credentials"
        VStack(alignment: .leading, spacing: 12) {
            Text(action.mode == .move ? "Move \(noun) to a Folder" : "Add \(noun) to a Folder")
                .font(.headline)
            Text(action.mode == .move ? "Sharing, rules, and history don’t change." :
                 action.ids.count == 1 ? "Its other folders stay." : "Their other folders stay.")
                .foregroundStyle(.secondary)
            List(selection: $chosen) {
                if action.mode == .move {
                    Label("No Folder", systemImage: "tray").tag("")
                }
                ForEach(model.folderChoices, id: \.uuid) { choice in
                    Label(choice.path, systemImage: "folder").tag(choice.uuid)
                }
            }
            .listStyle(.bordered)
            .frame(minHeight: 180)
            HStack {
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Button(action.mode == .move ? "Move" : "Add") {
                    let folder = chosen.flatMap { $0.isEmpty ? nil : $0 }
                    dismiss()
                    Task { await model.changeFolders(action, to: folder, undoManager: undoManager) }
                }
                .keyboardShortcut(.defaultAction)
                .disabled(chosen == nil)
            }
        }
        .padding(20)
        .frame(width: 400, height: 380)
    }
}
