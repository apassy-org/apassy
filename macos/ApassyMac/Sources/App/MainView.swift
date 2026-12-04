import SwiftUI

/// Sidebar, list, detail (ADR 0026 §1), with the system's split view. The sidebar picks
/// the place; each area draws its own list and detail column.
struct MainView: View {
    @Environment(AppModel.self) private var model
    @Environment(VaultModel.self) private var vault

    var body: some View {
        @Bindable var vault = vault
        NavigationSplitView {
            SidebarView()
                .navigationSplitViewColumnWidth(min: 190, ideal: 220, max: 300)
        } content: {
            Group {
                switch model.place ?? .allCredentials {
                case .allCredentials, .folder: ItemListView()
                case .decisions: DecisionsListView()
                case .agents: AgentsListView()
                }
            }
            .navigationSplitViewColumnWidth(min: 260, ideal: 320, max: 440)
        } detail: {
            switch model.place ?? .allCredentials {
            case .allCredentials, .folder: ItemDetailView()
            case .decisions: DecisionDetailView()
            case .agents: AgentDetailView()
            }
        }
        .sheet(isPresented: $vault.showingNew) {
            NewCredentialView()
        }
    }
}

private struct SidebarView: View {
    @Environment(AppModel.self) private var model
    @Environment(VaultModel.self) private var vault
    @Environment(\.undoManager) private var undoManager
    @Environment(DecisionsModel.self) private var decisions

    var body: some View {
        @Bindable var model = model
        List(selection: $model.place) {
            Section("Personal") {
                Label("All Credentials", systemImage: "key")
                    .badge(vault.count(in: .allCredentials))
                    .tag(AppModel.Place.allCredentials)
                OutlineGroup(vault.folderTree, children: \.children) { node in
                    Label(node.name, systemImage: "folder")
                        .badge(vault.count(in: .folder(node.id)))
                        .tag(AppModel.Place.folder(node.id))
                        .dropDestination(for: String.self) { ids, _ in
                            Task { await vault.drop(ids, on: node.id, undoManager: undoManager) }
                            return true
                        }
                }
            }
            Section("Agents") {
                Label("Decisions", systemImage: "checkmark.shield")
                    .badge(decisions.badge)
                    .tag(AppModel.Place.decisions)
                Label("Agents", systemImage: "cpu")
                    .tag(AppModel.Place.agents)
            }
        }
        .listStyle(.sidebar)
        .safeAreaInset(edge: .bottom) {
            HStack(spacing: 8) {
                Image(systemName: "person.crop.circle.fill")
                    .font(.title2)
                    .foregroundStyle(.orange)
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 0) {
                    Text(model.state?.vaultName ?? "Vault").font(.callout.weight(.medium))
                    Text("On this Mac").font(.caption).foregroundStyle(.secondary)
                }
                Spacer()
                SettingsLink {
                    Image(systemName: "gearshape")
                }
                .buttonStyle(.borderless)
                .help("Settings (⌘,)")
                Button {
                    Task { await model.runState("lock") }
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

/// The commands of the credentials.
struct VaultCommands: Commands {
    let model: AppModel

    var body: some Commands {
        CommandGroup(after: .newItem) {
            Button("New Credential…") {
                if case .decisions = model.place { model.place = .allCredentials }
                if case .agents = model.place { model.place = .allCredentials }
                model.vault.showingNew = true
            }
            .keyboardShortcut("n")
            .disabled(!model.isOpen)
        }
    }
}
