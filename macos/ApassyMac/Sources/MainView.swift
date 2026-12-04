import SwiftUI

/// Sidebar, list, detail: the layout of ADR 0026 §1, with the system's own split view,
/// toolbar, search field, lists, and grouped form.
struct MainView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        @Bindable var model = model
        NavigationSplitView {
            SidebarView()
                .navigationSplitViewColumnWidth(min: 190, ideal: 220, max: 300)
        } content: {
            ItemListView()
                .navigationSplitViewColumnWidth(min: 260, ideal: 320, max: 420)
        } detail: {
            ItemDetailView()
        }
        .sheet(isPresented: $model.showingNew) {
            NewCredentialView()
        }
    }
}

private struct SidebarView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        @Bindable var model = model
        List(selection: $model.place) {
            Section("Personal") {
                Label("All Credentials", systemImage: "key")
                    .badge(model.count(in: .all))
                    .tag(AppModel.Place.all)
                OutlineGroup(model.folderTree, children: \.children) { node in
                    Label(node.name, systemImage: "folder")
                        .badge(model.count(in: .folder(node.id)))
                        .tag(AppModel.Place.folder(node.id))
                }
            }
        }
        .listStyle(.sidebar)
        .safeAreaInset(edge: .bottom) {
            HStack(spacing: 8) {
                Image(systemName: "person.crop.circle.fill")
                    .font(.title2)
                    .foregroundStyle(.orange)
                VStack(alignment: .leading, spacing: 0) {
                    Text(model.state?.vaultName ?? "Vault").font(.callout.weight(.medium))
                    Text("On this Mac").font(.caption).foregroundStyle(.secondary)
                }
                Spacer()
                Button {
                    Task { await model.lock() }
                } label: {
                    Image(systemName: "lock")
                }
                .buttonStyle(.borderless)
                .help("Lock the vault (⌃⌘L)")
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 10)
        }
    }
}

private struct ItemListView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        @Bindable var model = model
        List(selection: $model.selection) {
            ForEach(model.groups) { group in
                Section(group.title) {
                    ForEach(group.items) { item in
                        ItemRowView(item: item).tag(item.id)
                    }
                }
            }
        }
        .overlay {
            if model.groups.isEmpty {
                if model.search.isEmpty {
                    ContentUnavailableView {
                        Label("No Credentials", systemImage: "key")
                    } description: {
                        Text("Add a login or an API key. Agents use it without seeing the value.")
                    } actions: {
                        Button("New Credential") { model.showingNew = true }
                    }
                } else {
                    ContentUnavailableView.search(text: model.search)
                }
            }
        }
        .listStyle(.inset)
        .environment(\.defaultMinListRowHeight, 44)
        .searchable(text: $model.search, placement: .toolbar, prompt: "Search")
        .navigationTitle(model.placeTitle)
        .navigationSubtitle(model.shownCount == 1 ? "1 credential" : "\(model.shownCount) credentials")
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                Button { model.showingNew = true } label: {
                    Label("New Credential", systemImage: "plus")
                }
                .help("New credential (⌘N)")
            }
        }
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
        }
        .frame(minHeight: 40)
    }
}

private struct ItemDetailView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        if let detail = model.detail, model.selection == detail.id {
            Form {
                Section {
                    LabeledField("Username", detail.username)
                    LabeledField("Website", detail.website)
                    LabeledField("Host", detail.host)
                    LabeledField("Database", detail.databaseName)
                    LabeledField("Service", detail.service)
                    LabeledField("Project", detail.project)
                    ForEach(detail.secrets, id: \.self) { secret in
                        LabeledContent(secret.label) {
                            Text(verbatim: "••••••••••••")
                                .foregroundStyle(.secondary)
                                .accessibilityLabel("Hidden")
                        }
                    }
                } header: {
                    DetailHeader(detail: detail)
                }
                let visible = detail.details.filter { !$0.hidden }
                if !visible.isEmpty {
                    Section("Details") {
                        ForEach(visible, id: \.self) { line in
                            LabeledField(line.label, line.value ?? "")
                        }
                    }
                }
                if !detail.notes.isEmpty {
                    Section("Notes") {
                        Text(detail.notes).textSelection(.enabled)
                    }
                }
            }
            .formStyle(.grouped)
        } else {
            ContentUnavailableView("No Credential Selected", systemImage: "key",
                                   description: Text("Select a credential in the list."))
        }
    }
}

private struct DetailHeader: View {
    let detail: ItemDetail

    var body: some View {
        HStack(spacing: 14) {
            ProviderTile(name: detail.name, service: detail.service, kind: detail.kind, size: 52)
            VStack(alignment: .leading, spacing: 2) {
                Text(detail.name)
                    .font(.title2.weight(.semibold))
                    .foregroundStyle(.primary)
                Text([detail.service, detail.kindLabel].filter { !$0.isEmpty }.joined(separator: " · "))
                    .foregroundStyle(.secondary)
            }
            Spacer()
            if detail.archived {
                Text("Archived")
                    .font(.caption.weight(.medium))
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(.quaternary, in: Capsule())
            }
        }
        .textCase(nil)
        .padding(.bottom, 8)
    }
}

/// A row with a value the owner can select; no row for an empty value.
private struct LabeledField: View {
    let label: String
    let value: String

    init(_ label: String, _ value: String) {
        self.label = label
        self.value = value
    }

    var body: some View {
        if !value.isEmpty {
            LabeledContent(label) {
                Text(value).textSelection(.enabled)
            }
        }
    }
}
