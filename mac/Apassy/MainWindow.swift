import ApassyMacKit
import SwiftUI

enum SidebarRoute: String {
    case credentials = "all"
    case history, agents, sharing
}

extension EnvironmentValues {
    @Entry var mainWindowContentHeight: CGFloat = .infinity
}

struct MainWindow: View {
    private static let minimumContentHeight: CGFloat = 450
    private static let minimumDomainWidth = DS.listMin + DS.detailMin + 1

    @Bindable var model: SessionModel
    var usesTemporaryData = false
    @Environment(AppRouter.self) private var router: AppRouter?
    @State private var historyFilter: String?
    @State private var historyRouteSequence: UInt64 = 0
    @State private var showCreateVault = false
    @State private var route: SidebarRoute = .credentials
    @State private var columnVisibility: NavigationSplitViewVisibility = .all
    @State private var contentSize = CGSize(width: 960, height: MainWindow.minimumContentHeight)
    @FocusState private var credentialListFocused: Bool
    @State private var didFocusCredentialList = false

    private struct CredentialFilter: Equatable {
        let kind: CredentialKind?
        let folder: FolderFilter?
    }

    var body: some View {
        columns
        .defaultFocus($credentialListFocused, true)
        .frame(minWidth: DS.sidebarMin + DS.listMin + DS.detailMin + 2, minHeight: Self.minimumContentHeight)
        .onGeometryChange(for: CGSize.self) { $0.size } action: { contentSize = $0 }
        .onChange(of: CredentialFilter(kind: model.kind, folder: model.folder)) {
            Task { await model.search() }
        }
        .onChange(of: model.session?.state, initial: true) { _, state in
            showCreateVault = state == .noVault
            if state != .unlocked { route = .credentials }
        }
        .onChange(of: router?.route, initial: true) { _, destination in
            guard let destination else { return }
            switch destination {
            case .item(let id):
                guard let id = Int64(exactly: id), model.session?.state == .unlocked else {
                    router?.didHandle(destination)
                    return
                }
                route = .credentials
                Task { await model.select(id) }
            case .history(let filter):
                guard HistoryRoot.isAvailable, model.session?.state == .unlocked else {
                    router?.didHandle(destination)
                    return
                }
                historyFilter = filter
                historyRouteSequence &+= 1
                route = .history
            case .settings:
                return
            }
            router?.didHandle(destination)
        }
        .sheet(isPresented: $showCreateVault) {
            CreateVaultSheet(model: model)
                .interactiveDismissDisabled()
        }
        .modifier(SharingSheets(session: model))
        .alert("Apassy", isPresented: showError) {
            Button("Dismiss", role: .cancel) { model.clearError() }
        } message: {
            Text(model.error?.userMessage ?? "")
        }
        .environment(\.mainWindowContentHeight, contentSize.height)
    }

    @ViewBuilder private var columns: some View {
        switch route {
        case .credentials:
            if model.session?.state == .locked {
                domainColumns(LockedView(model: model), minDetailWidth: DS.detailMin)
            } else {
                credentialColumns
                    .searchable(
                        text: Binding(get: { model.query }, set: { query in
                            if route == .credentials, model.session?.state == .unlocked, !model.isWorking {
                                model.setSearchQuery(query)
                            }
                        }),
                        placement: .toolbar, prompt: "Search \(model.session?.vault?.name ?? "Personal")"
                    )
                    .toolbar(removing: model.session?.state == .unlocked ? nil : .search)
            }
        case .history:
            domainColumns(HistoryRoot(session: model, filter: historyFilter, routeSequence: historyRouteSequence))
        case .agents:
            domainColumns(AgentsRoot(session: model))
        case .sharing:
            domainColumns(SharingRoot(session: model))
        }
    }

    private var credentialColumns: some View {
        NavigationSplitView(columnVisibility: $columnVisibility) {
            sidebar()
        } content: {
            credentials
                .navigationTitle(model.folder?.name ?? Sidebar.categoryTitle(model.kind))
                #if DEBUG
                .navigationSubtitle(usesTemporaryData ? "Temporary data" : "")
                #endif
                .navigationSplitViewColumnWidth(min: DS.listMin, ideal: DS.list, max: DS.listMax)
                .toolbarBackgroundVisibility(hideToolbarBackground ? .hidden : .automatic, for: .windowToolbar)
        } detail: {
            if let item = model.selectedItem {
                let canInteract = model.canInteractWithDetail
                // Not `.disabled`: it would dim the buttons for a moment on
                // every selection change.
                DetailView(item: item, session: model)
                    .allowsHitTesting(canInteract)
                    .accessibilityHidden(!canInteract)
            } else {
                Color.clear
            }
        }
    }

    private func sidebar(maxWidth: CGFloat = DS.sidebarMax) -> some View {
        Sidebar(model: model, route: $route)
            .navigationSplitViewColumnWidth(min: DS.sidebarMin, ideal: min(DS.sidebar, maxWidth), max: maxWidth)
    }

    private func domainColumns(_ root: some View, minDetailWidth: CGFloat = MainWindow.minimumDomainWidth) -> some View {
        let sidebarMax = max(DS.sidebarMin, min(DS.sidebarMax, contentSize.width - minDetailWidth - 1))
        return NavigationSplitView(columnVisibility: $columnVisibility) {
            sidebar(maxWidth: sidebarMax)
        } detail: {
            root.navigationSplitViewColumnWidth(min: minDetailWidth, ideal: minDetailWidth)
        }
    }

    private var hideToolbarBackground: Bool {
        model.session?.state != .unlocked || (model.items.isEmpty && model.query.isEmpty && model.kind == nil && model.folder == nil)
    }

    private var showError: Binding<Bool> {
        Binding {
            model.error != nil && model.session?.state == .unlocked
        } set: { showing in
            if !showing { model.clearError() }
        }
    }

    @ViewBuilder private var credentials: some View {
        switch model.session?.state {
        case .locked, .noVault:
            Color.clear
        case .unlocked:
            if model.items.isEmpty && model.isLoadingItems {
                ProgressView()
            } else if model.items.isEmpty {
                EmptyVaultView(filtered: !model.query.isEmpty || model.kind != nil || model.folder != nil)
                    .modifier(NewCredentialControl(session: model))
            } else {
                CredentialList(model: model)
                    .modifier(NewCredentialControl(session: model))
                    .focused($credentialListFocused)
                    .onAppear {
                        guard !didFocusCredentialList, model.query.isEmpty, model.kind == nil, model.folder == nil else { return }
                        credentialListFocused = true
                        didFocusCredentialList = true
                    }
            }
        case .unknown:
            VStack(spacing: DS.s2) {
                Label("Apassy could not read the vault status.", systemImage: "exclamationmark.triangle")
                    .font(.callout)
                    .padding(DS.s3)
                if !model.items.isEmpty {
                    CredentialList(model: model)
                }
            }
        case nil:
            if let error = model.error {
                ContentUnavailableView {
                    Label { Text("Vault unavailable") } icon: { Icon(name: "circle-alert", size: 28) }
                } description: {
                    Text(error.userMessage)
                }
            } else {
                ProgressView()
            }
        }
    }
}

#if DEBUG
#Preview("Main window · Light") {
    FixturePreview { MainWindow(model: $0) }
        .frame(width: 960, height: 620)
        .preferredColorScheme(.light)
}

#Preview("Main window · Dark") {
    FixturePreview { MainWindow(model: $0) }
        .frame(width: 960, height: 620)
        .preferredColorScheme(.dark)
}
#endif
