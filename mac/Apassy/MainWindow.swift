import AppKit
import ApassyMacKit
import SwiftUI

extension EnvironmentValues {
    @Entry var mainWindowContentHeight: CGFloat = .infinity
}

struct MainWindow: View {
    private static let minimumContentWidth: CGFloat = 760
    private static let minimumContentHeight: CGFloat = 450

    let model: SessionModel
    var usesTemporaryData = false
    @Environment(AppRouter.self) private var router: AppRouter?
    @Environment(SharingModel.self) private var sharing: SharingModel?
    @Environment(UpdatesModel.self) private var updates: UpdatesModel?
    @Environment(NoticesModel.self) private var notices: NoticesModel?
    @Environment(SetupCodeInbox.self) private var setupCodes: SetupCodeInbox?
    @Environment(\.appearsActive) private var appearsActive
    @State private var navigation = R9WindowNavigation()
    @State private var showCreateVault = false
    @State private var contentHeight = MainWindow.minimumContentHeight
    @State private var vaultWithContent: SessionMark?
    @State private var didFocusCredentialList = false
    @State private var automaticUnlock = AutomaticUnlock()
    @FocusState private var credentialListFocused: Bool

    private struct CredentialFilter: Equatable {
        let kind: CredentialKind?
        let folder: FolderFilter?
    }

    private struct SessionMark: Equatable {
        let state: Session.State?
        let vault: String?
    }

    private struct ContentMark: Equatable {
        let session: SessionMark
        let hasContent: Bool
    }

    private var sessionMark: SessionMark {
        SessionMark(state: model.session?.state, vault: model.session?.vault?.path)
    }

    var body: some View {
        observedPage
            .modifier(R9WindowToolbar(model: model, navigation: navigation, usesTemporaryData: usesTemporaryData))
            .focusedSceneValue(\.r9WindowNavigation, canNavigate ? navigation : nil)
            .sheet(isPresented: $showCreateVault) {
                CreateVaultSheet(model: model)
                    .interactiveDismissDisabled()
            }
            .modifier(OpenVaultPresentation(session: model))
            .modifier(SharingSheets(session: model))
            .modifier(SetupCodePresentation(session: model, navigation: navigation))
            .modifier(AgentSetupPresentation(vault: model.session?.vault?.path))
            .alert("Apassy", isPresented: showError) {
                Button("Dismiss", role: .cancel) { model.clearError() }
            } message: {
                Text(model.error?.userMessage ?? "")
            }
            .environment(navigation)
            .environment(\.mainWindowContentHeight, contentHeight)
    }

    /// The page with the reactions to the session, the window, and the router.
    private var observedPage: some View {
        // The bands sit under the toolbar in the titlebar, so they move the page down.
        page
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(R9.bg)
            .background(WindowBands(bands: bands))
            .defaultFocus($credentialListFocused, true)
            .frame(minWidth: Self.minimumContentWidth, minHeight: Self.minimumContentHeight)
            .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { contentHeight = $0 }
            // The combined list reads nothing while the vault is locked. Each unlock fills it again.
            .task { await model.multiVault.start() }
            .onChange(of: CredentialFilter(kind: model.kind, folder: model.folder)) {
                Task { await model.search() }
            }
            .onChange(of: ContentMark(session: sessionMark, hasContent: hasContent), initial: true) { _, mark in
                if mark.hasContent { vaultWithContent = mark.session }
            }
            .onChange(of: model.session?.state, initial: true) { _, state in
                showCreateVault = state == .noVault
            }
            .onChange(of: sessionMark, initial: true) { old, mark in
                // Two merged session events can go from one unlocked vault to another.
                if mark.state != .unlocked || mark.vault != old.vault { navigation.reset() }
                automaticUnlock.observe(mark.state, vault: mark.vault)
            }
            .onChange(of: model.isLocking) { _, locking in
                if locking { automaticUnlock.ownerLocked() }
            }
            .onChange(of: setupCodes?.sequence, initial: true) {
                if setupCodes?.isWaiting == true { automaticUnlock.linkArrived() }
            }
            .onChange(of: appearsActive, initial: true) { _, active in
                let requested = active && router?.takeMainRequest() == true
                automaticUnlock.windowActive(active, busy: model.isWorking, requested: requested)
            }
            .onChange(of: router?.request, initial: true) { _, request in
                guard let request else { return }
                // The Settings window handles its own routes.
                if case .settings = request.route { return }
                navigation.open(request, in: model)
                router?.didHandle(request)
            }
    }

    private var canNavigate: Bool { model.session?.state == .unlocked && !model.isWorking }

    @ViewBuilder private var page: some View {
        switch navigation.tab {
        case .vault:
            vault
        case .requests:
            HistoryRoot(
                session: model, filter: navigation.requestsFilter, routeSequence: navigation.requestsSequence
            )
        case .agents:
            AgentsRoot(session: model)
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

    private var showError: Binding<Bool> {
        Binding {
            model.error != nil && model.session?.state == .unlocked
        } set: { showing in
            if !showing { model.clearError() }
        }
    }

    /// Something that the vault list can show, or a filter that the owner must be able to clear.
    private var hasContent: Bool {
        let list = model.multiVault
        return !model.items.isEmpty || !list.items.isEmpty || !list.folders.isEmpty
            || !list.additionalVaults.isEmpty || list.filter != MultiVaultFilter()
            || sharing?.tree?.folders.isEmpty == false
    }

    @ViewBuilder private var vault: some View {
        switch model.session?.state {
        case .locked:
            LockedView(model: model, automaticUnlock: $automaticUnlock)
        case .noVault:
            Color.clear
        case .unlocked:
            unlockedVault
                .modifier(NewCredentialControl(session: model))
                .modifier(R9VaultActionsControl(session: model))
        case .unknown:
            VStack(spacing: DS.s2) {
                Label("Apassy could not read the vault status.", systemImage: "exclamationmark.triangle")
                    .font(.callout)
                    .padding(DS.s3)
                if !model.multiVault.items.isEmpty {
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

    /// The list holds the search field, so it stays mounted while a search has no results and while
    /// the query clears. Only a vault that had nothing to show since it opened gets the first steps.
    @ViewBuilder private var unlockedVault: some View {
        if hasContent || vaultWithContent == sessionMark {
            CredentialList(model: model)
                .focused($credentialListFocused)
                .onAppear {
                    guard !didFocusCredentialList, !navigation.wantsVaultSearch else { return }
                    credentialListFocused = true
                    didFocusCredentialList = true
                }
        } else if model.isLoadingItems || model.isWorking {
            ProgressView()
        } else {
            EmptyVaultView(filtered: false, showsVaultActions: true)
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
        .frame(width: 1080, height: 690)
        .preferredColorScheme(.light)
}

#Preview("Main window · Dark") {
    FixturePreview { MainWindow(model: $0) }
        .frame(width: 1080, height: 690)
        .preferredColorScheme(.dark)
}
#endif
