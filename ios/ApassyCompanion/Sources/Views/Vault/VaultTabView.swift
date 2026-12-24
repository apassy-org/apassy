import ApassyVaultKit
import SwiftUI

/// Daily destinations: credentials, requests through the relay and companion, the agents, and
/// Search. Agent Access is also available through Settings and credential context.
struct VaultTabView: View {
    @Environment(VaultModel.self) private var vault
    @Environment(RootModel.self) private var root
    @State private var ui = VaultUI()
    /// Keep an incoming credential exchange queued until the current sheet finishes dismissal.
    @State private var presentedSheetID: String?

    init() { R9TabBar.applyLook() }

    var body: some View {
        @Bindable var ui = ui
        TabView(selection: $ui.tab) {
            Tab("Vault", image: "icon-vault", value: VaultTab.vault) {
                VaultRootView()
            }
            Tab("Requests", image: "icon-requests", value: VaultTab.decisions) {
                ApprovalsHub(
                    questions: root.questions, companion: root.companion,
                    onSettings: { ui.sheet = .settings },
                    isPresented: ui.tab == .decisions && ui.sheet == nil && presentedSheetID == nil
                        && vault.alert == nil)
            }
            .badge(waitingCount)
            Tab("Agents", image: "icon-agents", value: VaultTab.agents) {
                AgentsView(
                    model: root.agents, questions: root.questions, companion: root.companion, showsTitle: false)
            }
            Tab(value: VaultTab.search, role: .search) {
                SearchView()
            }
        }
        // Always the full bar: it shows how many requests wait, and the end of a refresh counts as a scroll.
        .tabBarMinimizeBehavior(.never)
        .tint(R9.link)
        .folderPrompts()
        .environment(ui)
        .onAppear {
            if !root.isDemo { ui.libraryOptions = LibraryOptions(from: UserDefaults.standard) }
        }
        .onChange(of: ui.libraryOptions) { _, options in
            // The demo writes nothing on this iPhone.
            if !root.isDemo { options.save(to: UserDefaults.standard) }
        }
        .sheet(
            item: $ui.sheet,
            onDismiss: {
                // Swiping away the import is the same deferral as Not Now, not a new offer.
                if presentedSheetID == VaultSheet.exchange.id, root.exchange?.state == .importWaiting {
                    root.exchange?.cancelImport()
                }
                presentedSheetID = nil
                presentWaitingImport()
            }
        ) { sheet in
            Group {
                switch sheet {
                case .settings:
                    SettingsView()
                case .agentAccess:
                    SettingsView(initialPage: .agents)
                case .syncSettings:
                    SettingsView(initialPage: .devices)
                case .new(let kind):
                    ItemEditorView(model: ItemEditorModel(kind: kind), onSaved: showSaved)
                case .edit(let detail):
                    ItemEditorView(model: ItemEditorModel(detail: detail), onSaved: showSaved)
                case .generator:
                    GeneratorView(model: GeneratorModel(service: vault.service), onUse: nil)
                case .exchange:
                    if let exchange = root.exchange {
                        R9VaultDestination(title: "Import", vaultID: vault.library.onlyVaultID) {
                            NavigationStack { CredentialExchangeView(model: exchange, mode: .importing) }
                        }
                    }
                case .newCredential(let folder, let home):
                    R9VaultDestination(title: "New Credential", vaultID: home) {
                        NewCredentialView(folder: folder, onSaved: showSaved)
                    }
                case .moveItem(let item, let from):
                    R9MoveDestinationView(vault: vault, item: item.id, from: from)
                case .addItemToFolder(let item):
                    FolderAddPicker(item: item.id, choices: vault.folderTree.choices())
                case .moveFolder(let folder):
                    FolderPicker(
                        title: "Move “\(folder.name)”", selected: [folder.parent],
                        choices: vault.folderTree.moveTargets(for: folder.uuid), topLabel: "Top level"
                    ) { parent in
                        await vault.moveFolder(folder, to: parent)
                    }
                case .libraryOptions:
                    R9LibraryOptionsView()
                case .vaults:
                    R9VaultPicker()
                case .sharing(let target):
                    R9SharingView(vault: vault, target: target)
                }
            }
            .demoBanner(root)
            .environment(vault)
            .environment(ui)
            .environment(root)
            .r9Sheet()
            .onAppear { presentedSheetID = sheet.id }
        }
        .alert(
            "Apassy could not finish",
            isPresented: Binding(get: { vault.alert != nil }, set: { if !$0 { vault.alert = nil } })
        ) {
            Button("OK", role: .cancel) {}
        } message: {
            Text(vault.alert ?? "")
        }
        // A choice of a vault is for the Vault tab: Search always looks in every open vault.
        .onChange(of: vault.vaultFilter) {
            if ui.tab == .search { ui.tab = .vault }
        }
        .companionPolling(root.companion)
        .questionsPolling(root.questions)
        // The owner opened the notification of a question.
        .onChange(of: root.questionsRequested, initial: true) { _, requested in
            guard requested else { return }
            // A Settings destination must not cover the refreshed request list.
            // Creation and edit sheets keep their drafts until the owner dismisses them.
            switch ui.sheet {
            case .settings?, .syncSettings?, .agentAccess?, .libraryOptions?, .vaults?, .sharing?: ui.sheet = nil
            default: break
            }
            ui.tab = .decisions
            root.questionsRequested = false
        }
        // Retain the exchange token in its model while an editor or another sheet is open.
        // A dirty draft or an in-flight save must never be replaced by an incoming import.
        .onChange(of: root.exchange?.state, initial: true) { _, _ in
            presentWaitingImport()
        }
        // `-ApassyOpen`: in the Simulator, and in the demo of every build (screenshots).
        .task { if LaunchRoutes.enabled(isDemo: root.isDemo) { openFromLaunchArgument() } }
        // On the tabs, not on Decisions: Agents and Settings share the seeded state.
        #if DEBUG && targetEnvironment(simulator)
            .decisionsPreviewSeed(root.questions)
        #endif
    }

    private func presentWaitingImport() {
        guard root.exchange?.state == .importWaiting,
            ui.sheet == nil, presentedSheetID == nil
        else { return }
        ui.sheet = .exchange
    }

    private func showSaved(_ items: [(id: UInt64, title: String)], folder: String?) {
        guard !items.isEmpty else { return }
        // The sheet saved into the active vault. The filter may list another one.
        let home = vault.vault?.id
        ui.sheet = nil
        ui.tab = .vault
        ui.libraryRevealEpoch += 1
        if items.count == 1, let item = items.first {
            ui.homePath = [.item(item.id, vault: home)]
        } else {
            ui.homePath = folder.map { [.folder($0, vault: home)] } ?? []
        }
        let destination =
            folder.map { vault.folderTree.folder($0) == nil ? "the selected folder" : vault.folderTree.pathLabel($0) }
            ?? FolderTree.noFolder
        let description = items.count == 1 ? "“\(items[0].title)”" : "\(items.count) credentials"
        let place = vault.openVaults.count > 1 ? "\(vault.vault?.name ?? "") · \(destination)" : destination
        Toast.shared.show("\(description) saved in \(place).")
    }

    /// The rows of Decisions, as it lists them: a run that a question shows counts once.
    private var waitingCount: Int {
        var session: SessionModel?
        if case .paired(let paired) = root.companion.phase { session = paired }
        let now = Date()
        return Decisions.badge(
            questions: root.questions?.questions ?? [], session: session,
            credentialRequests: root.questions?.credentials.waiting(at: now).count ?? 0, now: now)
    }

    /// A development aid of the Simulator, and of the demo in every build (screenshots), to reach
    /// a screen without taps:
    /// `-ApassyOpen vault|items|all|watchtower|folder:<uuid or name>|decisions|approvals|questions|access:<request id>|agents|settings[:<group>]|generator|search:<text>|new:<kind>|newcredential|edit:<id>|item:<id>[:reveal|:large|:options]`.
    /// `items` (`all`), `watchtower`, and `folder` open on the Vault tab, where they are now;
    /// `approvals` is the old name of `decisions`. `:reveal`, `:large`, and `:options` work in the
    /// Simulator only.
    private func openFromLaunchArgument() {
        guard let route = UserDefaults.standard.string(forKey: "ApassyOpen") else { return }
        let parts = route.split(separator: ":").map(String.init)
        switch parts.first {
        case "vault": ui.tab = .vault
        case "items", "all":
            ui.tab = .vault
            ui.homePath = [.allCredentials]
        case "watchtower":
            ui.tab = .vault
            ui.homePath = [.watchtower()]
        case "folder":
            ui.tab = .vault
            let wanted = parts.dropFirst().joined(separator: ":")
            Task { await openFolder(wanted) }
        case "newcredential": ui.sheet = .newCredential(folder: nil, vault: vault.library.onlyVaultID)
        case "decisions", "approvals": ui.tab = .decisions
        case "questions": ui.tab = .decisions
        // The detail itself is opened by Requests (`DecisionsView`).
        case "access": ui.tab = .decisions
        case "agents": ui.tab = .agents
        case "settings": ui.sheet = .settings
        case "generator": ui.sheet = .generator
        case "search":
            ui.tab = .search
            ui.searchText = parts.dropFirst().joined(separator: ":")
        case "new":
            ui.sheet = .new(ItemKind(rawValue: parts.count > 1 ? parts[1] : "login") ?? .login)
        case "item":
            guard parts.count > 1, let id = UInt64(parts[1]) else { return }
            #if targetEnvironment(simulator)
                ui.demoReveal = parts.count > 2 && parts[2] == "reveal"
                ui.demoLargeType = parts.count > 2 && parts[2] == "large"
                ui.demoOptions = parts.count > 2 && parts[2] == "options"
            #endif
            ui.homePath = [.item(id, vault: vault.vault?.id)]
        case "edit":
            guard parts.count > 1, let id = UInt64(parts[1]) else { return }
            Task {
                if let detail = try? await vault.service.item(id: id) { ui.sheet = .edit(detail) }
            }
        default: break
        }
    }

    /// Push the folders from the top level down to a folder, by its UUID or its name, once the
    /// folders are read.
    private func openFolder(_ wanted: String) async {
        for _ in 0..<50 where vault.folders.isEmpty {
            try? await Task.sleep(for: .milliseconds(100))
        }
        let tree = vault.folderTree
        guard
            let target = tree.folder(wanted)
                ?? tree.folders.first(where: { $0.name.caseInsensitiveCompare(wanted) == .orderedSame })
        else { return }
        var chain: [VaultRoute] = []
        var at: Folder? = target
        while let folder = at, chain.count <= Folder.maxDepth {
            chain.insert(.folder(folder.uuid, vault: vault.vault?.id), at: 0)
            at = tree.folder(folder.parent)
        }
        ui.homePath = chain
    }
}

/// Where `-ApassyOpen` works: in the Simulator, and in the demo of any build. A store build with
/// real vaults ignores it.
enum LaunchRoutes {
    static func enabled(isDemo: Bool) -> Bool {
        #if targetEnvironment(simulator)
            return true
        #else
            return isDemo
        #endif
    }
}

// MARK: - Items

/// The library: folders and credentials in one list, with a type filter, an order, and the view
/// options. "All credentials" (`isRoot` false) lists the credentials alone, whatever the options.
struct ItemsView: View {
    @Environment(VaultModel.self) private var vault
    @Environment(VaultUI.self) private var ui
    var isRoot = false

    var body: some View {
        content
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                if isRoot { R9VaultBar(title: vault.libraryTitle, count: vault.library.vaults.count) }
                R9LibraryActions(vaultID: vault.library.onlyVaultID)
            }
    }

    @ViewBuilder
    private var content: some View {
        if isRoot {
            R9LibraryList(library: vault.library, showsSyncProblem: showsSyncProblem)
                // The selector stands in its place in the bar; Back of a pushed screen shows it.
                .navigationTitle(vault.libraryTitle)
        } else {
            let count = vault.library.activeCount
            R9LibraryList(library: vault.library, offersFolders: false)
                .navigationTitle("All credentials")
                .navigationSubtitle(count == 1 ? "1 item" : "\(count) items")
        }
    }

    private var showsSyncProblem: Bool {
        // The status is that of the active vault: it shows with the items of that vault.
        guard let active = vault.vault, active.syncs, vault.library.vaults.contains(where: { $0.id == active.id })
        else { return false }
        return SyncStatusLook.of(vault.syncStatus?.state).isProblem
    }
}

extension VaultModel {
    /// What the library lists: "All unlocked", or the name of the one vault.
    var libraryTitle: String {
        let listed = library.vaults
        return listed.count == 1 ? listed[0].name : listed.isEmpty ? vault?.name ?? "" : "All unlocked"
    }
}

/// Settings and the vaults, in the bar of the library and of Search.
private struct R9VaultBar: ToolbarContent {
    let title: String
    let count: Int
    @Environment(VaultUI.self) private var ui

    var body: some ToolbarContent {
        ToolbarItem(placement: .principal) { VaultSelector(title: title, count: count) }
        ToolbarItem(placement: .topBarLeading) {
            Button {
                ui.sheet = .settings
            } label: {
                Label("Settings", systemImage: "gearshape")
            }
            .tint(R9.fg)
        }
    }
}

/// Refresh without a surface of its own, then New Credential in a circle. A bar gives its buttons the
/// tint of the tabs, whatever their foreground style, so each button of the screens sets a neutral one.
private struct R9LibraryActions: ToolbarContent {
    let vaultID: String?

    var body: some ToolbarContent {
        ToolbarItem(placement: .topBarTrailing) { R9LibraryRefreshButton().tint(R9.mut) }
            .sharedBackgroundVisibility(.hidden)
        ToolbarSpacer(.fixed, placement: .topBarTrailing)
        ToolbarItem(placement: .topBarTrailing) {
            NewCredentialButton(folder: nil, vaultID: vaultID).tint(R9.fg)
        }
    }
}

/// What the library lists, as the title of the root. It opens the vaults: the filter, Unlock, Lock.
private struct VaultSelector: View {
    let title: String
    let count: Int
    @Environment(VaultUI.self) private var ui
    @ScaledMetric(relativeTo: .headline) private var size: CGFloat = 16

    var body: some View {
        Button {
            ui.sheet = .vaults
        } label: {
            HStack(spacing: 6) {
                Text(title)
                    .font(.system(size: size, weight: .medium))
                    .lineLimit(1)
                    .truncationMode(.tail)
                if count > 1 {
                    Text(count, format: .number)
                        .font(.caption)
                        .monospacedDigit()
                        .foregroundStyle(R9.mut)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 1)
                        .overlay { RoundedRectangle(cornerRadius: 6).strokeBorder(R9.edge, lineWidth: 1) }
                }
                Image(systemName: "chevron.down")
                    .font(.system(size: 8.5, weight: .semibold))
                    .foregroundStyle(R9.mut)
                    .accessibilityHidden(true)
            }
            .foregroundStyle(R9.fg)
            // Fill the native inline title host without extending beyond its hit region.
            .frame(minWidth: 36, minHeight: 36)
            .contentShape(.rect)
        }
        .buttonStyle(.plain)
        .accessibilityLabel(count > 1 ? "\(title), \(count) vaults" : title)
        .accessibilityHint("Filters, unlocks, or locks vaults")
        .accessibilityIdentifier("vault.selector")
    }
}

/// The colors of the tab bar that SwiftUI has no modifier for.
@MainActor
enum R9TabBar {
    static func applyLook() { _ = look }

    private static let look: Void = {
        let appearance = UITabBarAppearance()
        appearance.configureWithDefaultBackground()
        appearance.selectionIndicatorTintColor = UIColor(R9.selection)
        for item in [appearance.stackedLayoutAppearance, appearance.inlineLayoutAppearance, appearance.compactInlineLayoutAppearance] {
            item.normal.badgeBackgroundColor = UIColor(R9.blue)
            item.selected.badgeBackgroundColor = UIColor(R9.blue)
            item.selected.iconColor = UIColor(R9.link)
            item.selected.titleTextAttributes = [.foregroundColor: UIColor(R9.link)]
        }
        UITabBar.appearance().standardAppearance = appearance
        UITabBar.appearance().scrollEdgeAppearance = appearance
        UITabBarItem.appearance().badgeColor = UIColor(R9.blue)
    }()
}

// MARK: - Search

/// The library of every open vault, whatever the vault filter, with the search field always there.
/// It searches by name, username, tag, website, type, and folder path. Archived credentials have
/// their own group. The tab opens without the keyboard; "Done" goes back to the Vault tab.
struct SearchView: View {
    @Environment(VaultModel.self) private var vault
    @Environment(VaultUI.self) private var ui

    var body: some View {
        @Bindable var ui = ui
        let library = vault.openLibrary
        let title = library.vaults.count > 1 ? "All unlocked" : vault.vault?.name ?? ""
        NavigationStack(path: $ui.searchPath) {
            R9LibraryList(
                library: library,
                search: .init(text: $ui.searchText) { ui.tab = .vault }
            )
            .navigationTitle(title)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                R9VaultBar(title: title, count: library.vaults.count)
                R9LibraryActions(vaultID: library.onlyVaultID)
            }
            .vaultDestinations()
        }
    }
}
