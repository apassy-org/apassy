import ApassyMacKit
import SwiftUI

struct Sidebar: View {
    let model: SessionModel
    @Binding var route: SidebarRoute
    @Environment(SharingModel.self) private var sharing: SharingModel?
    @Environment(QuestionsModel.self) private var questions: QuestionsModel?
    @Environment(ReviewModel.self) private var review: ReviewModel?
    @State private var showVaults = false
    @State private var showNewVault = false

    private static let categories: [CredentialKind] = [.login, .apiKey, .sshKey, .database, .custom]

    static func categoryTitle(_ kind: CredentialKind?) -> String {
        switch kind {
        case nil: "All credentials"
        case .login: "Logins"
        case .apiKey: "API keys"
        case .sshKey: "SSH keys"
        case .database: "Databases"
        case .custom: "Other"
        }
    }

    private var selection: Binding<String?> {
        Binding {
            guard route == .credentials else { return route.rawValue }
            if let folder = model.folder { return "folder:\(folder.uuid)" }
            return model.kind?.rawValue ?? route.rawValue
        } set: { value in
            guard model.session?.state == .unlocked else { return }
            if let value, value.hasPrefix("folder:"),
               let folder = sharing?.tree?.folders.first(where: { $0.uuid == value.dropFirst("folder:".count) }) {
                model.kind = nil
                model.folder = folder.filter
                route = .credentials
                return
            }
            let nextRoute = value.flatMap(SidebarRoute.init(rawValue:)) ?? .credentials
            if nextRoute == .credentials {
                model.folder = nil
                model.kind = value.flatMap(CredentialKind.init(rawValue:))
            }
            route = nextRoute
        }
    }

    var body: some View {
        List(selection: selection) {
            if let session = model.session, let vault = session.vault {
                Button { showVaults.toggle() } label: {
                    VaultHeader(name: vault.name, state: session.state)
                }
                .buttonStyle(.plain)
                .help("Switch vault")
                .disabled(model.isWorking || session.state == .unknown)
                .popover(isPresented: $showVaults) {
                    VaultSwitcher(
                        vaults: model.vaults, session: session,
                        newVault: {
                            showVaults = false
                            model.clearError()
                            showNewVault = true
                        },
                        openFile: { path in
                            showVaults = false
                            await model.open(path: path)
                        },
                        waiting: questions?.waiting.count ?? 0
                    ) { path in
                        showVaults = false
                        Task { await model.open(path: path) }
                    }
                }
            }
            Group {
                HStack {
                    categoryLabel(nil)
                    if !reviewItems.isEmpty {
                        Spacer()
                        Icon(name: "circle-alert")
                            .foregroundStyle(Color.warningText)
                            .help(reviewCountLabel)
                            .accessibilityRepresentation { Text(reviewCountLabel) }
                    }
                }
                .tag(SidebarRoute.credentials.rawValue)
                ForEach(Self.categories, id: \.self) { kind in
                    categoryLabel(kind).tag(kind.rawValue)
                }
                if AgentsRoot.isAvailable {
                    sidebarLabel("Agents", icon: "bot").tag(SidebarRoute.agents.rawValue)
                }
                if HistoryRoot.isAvailable {
                    sidebarLabel("History", icon: "history").tag(SidebarRoute.history.rawValue)
                }
                if SharingRoot.isAvailable {
                    sidebarLabel("Sharing", icon: "folder").tag(SidebarRoute.sharing.rawValue)
                }
            }
            .disabled(model.session?.state != .unlocked || model.isWorking)
            if !reviewItems.isEmpty {
                Section("Needs review") {
                    ForEach(reviewItems) { item in
                        Button {
                            route = .credentials
                            model.kind = nil
                            model.folder = nil
                            model.setSearchQuery("")
                            Task { await model.select(item.id) }
                        } label: {
                            Text(item.name).lineLimit(1)
                        }
                        .buttonStyle(.plain)
                        .disabled(model.isWorking)
                    }
                }
            }
            FolderSidebarSection(model: model)
                .disabled(model.session?.state != .unlocked || model.isWorking)
        }
        .listStyle(.sidebar)
        .sheet(isPresented: $showNewVault) {
            CreateVaultSheet(model: model, cancel: { showNewVault = false })
                .onChange(of: model.session?.vault?.path) { _, _ in
                    showNewVault = false
                }
        }
    }

    private var reviewItems: [ReviewItem] {
        model.session?.state == .unlocked ? review?.items ?? [] : []
    }

    private var reviewCountLabel: String {
        reviewItems.count == 1 ? "1 credential needs review" : "\(reviewItems.count) credentials need review"
    }

    private func categoryLabel(_ kind: CredentialKind?) -> some View {
        sidebarLabel(Self.categoryTitle(kind), icon: kind?.icon ?? "layout-grid")
    }

    private func sidebarLabel(_ title: String, icon: String) -> some View {
        Label {
            Text(title)
        } icon: {
            Icon(name: icon)
        }
    }
}

struct VaultHeader: View {
    let name: String
    let state: Session.State

    private var status: String {
        switch state {
        case .locked: "Locked"
        case .unlocked: "Unlocked"
        case .unknown, .noVault: "Status unavailable"
        }
    }

    var body: some View {
        HStack(spacing: DS.s2) {
            Tile(icon: "shield-check", size: DS.s6)
            VStack(alignment: .leading, spacing: 0) {
                Text(name).font(.system(size: 13, weight: .semibold)).lineLimit(1)
                Text(status).font(.callout).foregroundStyle(.secondary)
            }
            Spacer()
            Icon(name: "chevrons-up-down", size: DS.signifier).foregroundStyle(.secondary)
        }
        .opacity(state == .locked ? 0.55 : 1)
        .padding(.vertical, DS.s0_5)
        .contentShape(Rectangle())
        .accessibilityElement(children: .combine)
    }
}

#if DEBUG
#Preview("Sidebar · Light") {
    FixturePreview { Sidebar(model: $0, route: .constant(.credentials)) }
        .frame(width: DS.sidebar, height: 300)
        .preferredColorScheme(.light)
}

#Preview("Sidebar · Dark") {
    FixturePreview { Sidebar(model: $0, route: .constant(.credentials)) }
        .frame(width: DS.sidebar, height: 300)
        .preferredColorScheme(.dark)
}

#Preview("Vault header · Light") {
    FixturePreview { model in
        if let vault = model.session?.vault { VaultHeader(name: vault.name, state: .unlocked) }
    }
    .frame(width: DS.sidebar)
    .padding()
    .preferredColorScheme(.light)
}

#Preview("Vault header · Dark") {
    FixturePreview(state: .locked) { model in
        if let vault = model.session?.vault { VaultHeader(name: vault.name, state: .locked) }
    }
    .frame(width: DS.sidebar)
    .padding()
    .preferredColorScheme(.dark)
}
#endif
