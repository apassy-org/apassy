import AppKit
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
    private static let idealDetailWidth = 960 - DS.sidebar - DS.list - 2

    @Bindable var model: SessionModel
    var usesTemporaryData = false
    @Environment(AppRouter.self) private var router: AppRouter?
    @State private var historyFilter: String?
    @State private var historyRouteSequence: UInt64 = 0
    @State private var showCreateVault = false
    @State private var route: SidebarRoute = .credentials
    @State private var columnVisibility: NavigationSplitViewVisibility = .all
    @State private var contentSize = CGSize(width: 960, height: MainWindow.minimumContentHeight)
    @Environment(UpdatesModel.self) private var updates: UpdatesModel?
    @Environment(NoticesModel.self) private var notices: NoticesModel?
    @FocusState private var credentialListFocused: Bool
    @State private var didFocusCredentialList = false
    @Environment(\.appearsActive) private var appearsActive
    @State private var automaticUnlock = AutomaticUnlock()

    private struct CredentialFilter: Equatable {
        let kind: CredentialKind?
        let folder: FolderFilter?
    }

    private struct SessionMark: Equatable {
        let state: Session.State?
        let vault: String?
    }

    private var sessionMark: SessionMark {
        SessionMark(state: model.session?.state, vault: model.session?.vault?.path)
    }

    var body: some View {
        // The bands sit under the toolbar in the titlebar, so they move the columns down.
        columns
            .background(WindowBands(bands: bands))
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
        .onChange(of: sessionMark, initial: true) { _, mark in
            automaticUnlock.observe(mark.state, vault: mark.vault)
        }
        .onChange(of: model.isLocking) { _, locking in
            if locking { automaticUnlock.ownerLocked() }
        }
        .onChange(of: appearsActive, initial: true) { _, active in
            let requested = active && router?.takeMainRequest() == true
            automaticUnlock.windowActive(active, busy: model.isWorking, requested: requested)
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
        .modifier(OpenVaultPresentation(session: model))
        .modifier(SharingSheets(session: model))
        .modifier(AgentSetupPresentation())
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
                domainColumns(
                    LockedView(model: model, automaticUnlock: $automaticUnlock)
                        .navigationSubtitle(temporaryDataSubtitle),
                    minDetailWidth: DS.detailMin
                )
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

    private var bands: some View {
        VStack(spacing: 0) {
            UpdatesBanner()
            if model.session?.state == .unlocked { NoticesRoot() }
        }
        .environment(updates)
        .environment(notices)
        .environment(router)
    }

    private var temporaryDataSubtitle: String { usesTemporaryData ? "Temporary data" : "" }

    private var credentialColumns: some View {
        NavigationSplitView(columnVisibility: $columnVisibility) {
            sidebar()
        } content: {
            credentials
                .navigationTitle(model.folder?.name ?? Sidebar.categoryTitle(model.kind))
                .navigationSubtitle(temporaryDataSubtitle)
                .navigationSplitViewColumnWidth(min: DS.listMin, ideal: DS.list, max: DS.listMax)
                .toolbarBackgroundVisibility(hideToolbarBackground ? .hidden : .automatic, for: .windowToolbar)
        } detail: {
            Group {
                if let item = model.selectedItem {
                    let canInteract = model.canInteractWithDetail
                    // Keep the buttons bright during selection changes.
                    DetailView(item: item, session: model)
                        .allowsHitTesting(canInteract)
                        .accessibilityHidden(!canInteract)
                } else {
                    Color.clear
                }
            }
            .frame(minWidth: DS.detailMin, maxWidth: .infinity)
            .navigationSplitViewColumnWidth(min: DS.detailMin, ideal: Self.idealDetailWidth)
        }
        .navigationSplitViewStyle(.balanced)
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
            root.navigationSplitViewColumnWidth(min: minDetailWidth, ideal: Self.idealDetailWidth + DS.list + 1)
        }
        .navigationSplitViewStyle(.balanced)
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

struct DomainListDetail<ListContent: View, Detail: View>: View {
    @ViewBuilder let list: ListContent
    @ViewBuilder let detail: Detail

    var body: some View {
        HSplitView {
            list
                .frame(minWidth: DS.listMin, idealWidth: DS.list, maxWidth: DS.listMax)
                .background(SplitDefaults())
            detail
                .frame(minWidth: DS.detailMin, maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    private struct SplitDefaults: NSViewRepresentable {
        func makeNSView(context: Context) -> Anchor { Anchor() }
        func updateNSView(_ view: Anchor, context: Context) { view.applyDefaults() }
    }

    private final class Anchor: NSView {
        private weak var configuredList: NSSplitViewItem?

        override func layout() {
            super.layout()
            applyDefaults()
        }

        func applyDefaults() {
            var ancestor = superview
            while let view = ancestor, !(view is NSSplitView) {
                ancestor = view.superview
            }
            guard let split = ancestor as? NSSplitView, split.bounds.width >= DS.listMin + DS.detailMin,
                  let controller = split.delegate as? NSSplitViewController, controller.splitView === split,
                  controller.splitViewItems.count == 2 else { return }
            let list = controller.splitViewItems[0]
            let detail = controller.splitViewItems[1]
            guard list !== configuredList || list.holdingPriority <= detail.holdingPriority else { return }
            // Moving the divider changes the split's layout. Do it after this layout pass.
            DispatchQueue.main.async { [weak self, weak controller, weak list, weak detail] in
                guard let self, let controller, let list, let detail, self.window != nil,
                      controller.splitViewItems.first === list else { return }
                let split = controller.splitView
                guard self.isDescendant(of: split) else { return }
                let needsDefault = self.configuredList !== list || list.holdingPriority <= detail.holdingPriority
                guard needsDefault else { return }
                self.configuredList = list
                list.holdingPriority = NSLayoutConstraint.Priority(detail.holdingPriority.rawValue + 5)
                let leadingInset = split.safeAreaInsets.left
                let available = split.bounds.width - leadingInset - split.dividerThickness - DS.detailMin
                let width = max(DS.listMin, min(DS.list, available))
                split.setPosition(leadingInset + width, ofDividerAt: 0)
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
