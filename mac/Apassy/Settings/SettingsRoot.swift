import AppKit
import ApassyMacKit
import SwiftUI

struct SettingsRoot: View, AppDomain {
    static let isAvailable = true
    private static var model: SettingsModel?
    private static var devicesModel: DevicesModel?

    let session: SessionModel

    @Environment(SettingsModel.self) private var settings: SettingsModel?
    @Environment(SettingsRestoreModel.self) private var restoreRequests: SettingsRestoreModel?
    @Environment(AppRouter.self) private var router
    @SceneStorage("settings-section") private var section = SettingsSection.security
    @State private var search = ""
    @State private var sheet: SettingsSheet?

    static func start(_ context: DomainContext) {
        guard model == nil else { return }
        let model = SettingsModel(core: context.core)
        self.model = model
        model.start()
        let devices = DevicesModel(core: context.core)
        self.devicesModel = devices
        devices.start()
    }

    static func stop() {
        model?.stop()
        model = nil
        devicesModel?.stop()
        devicesModel = nil
    }

    static func receive(_ event: CoreEvent) async {
        devicesModel?.receive(event)
        model?.receive(event)
    }

    static func inject(_ context: DomainContext) -> some ViewModifier {
        start(context)
        return SettingsEnvironment(model: model, devices: devicesModel)
    }

    private var activeSection: SettingsSection { section.availableOrSecurity }

    var body: some View {
        if let settings {
            NavigationSplitView {
                List(selection: Binding<SettingsSection?>(
                    get: { activeSection },
                    set: { if let value = $0 { section = value } }
                )) {
                    ForEach(SettingsGroup.allCases) { group in
                        let sections = group.sections(matching: search)
                        if !sections.isEmpty {
                            Section {
                                ForEach(sections) { SettingsSidebarRow(section: $0).tag($0) }
                            } header: {
                                if let title = group.title { Text(title) }
                            }
                        }
                    }
                }
                .overlay {
                    if SettingsGroup.allCases.allSatisfy({ $0.sections(matching: search).isEmpty }) {
                        Text("No results").foregroundStyle(R9.mut)
                    }
                }
                .navigationSplitViewColumnWidth(200)
                // A Settings window shows its toolbar in a separate row below the title.
                // Without the sidebar button that row stays away.
                .toolbar(removing: .sidebarToggle)
                .disabled(settings.action != nil)
            } detail: {
                VStack(spacing: 0) {
                    pane(activeSection, settings)
                    if shownSheet.wrappedValue == nil {
                        SettingsFeedback(model: settings)
                            .padding(.horizontal, R9.inset)
                    }
                }
                // The panes are native grouped forms; they share this background.
                .scrollContentBackground(.hidden)
                .background(R9.bg)
                .navigationTitle(activeSection.pageTitle)
            }
            .tint(R9.blue)
            .searchable(text: $search, placement: .sidebar)
            .frame(minWidth: 680, minHeight: 470)
            .task { await settings.show() }
            .onDisappear { Task { await settings.hide() } }
            .onChange(of: router.route, initial: true) { _, _ in applyRoute(settings) }
            .onChange(of: settings.action) { _, _ in
                applyRoute(settings)
                presentRestoreRequest(settings)
            }
            .onChange(of: session.isLocking) { _, locking in
                guard locking else {
                    // A CLI Restore that waited during the lock shows now.
                    presentRestoreRequest(settings)
                    return
                }
                // A running backup keeps its progress sheet; every sheet that can hold a passphrase closes.
                if case .backup = sheet, settings.action == .backup, settings.ownerCheck == nil {} else { sheet = nil }
                // The CLI Restore sheet holds the backup passphrase: it closes too. The CLI only queued the
                // path and waits for no answer; the request goes back to the queue and shows after the lock.
                restoreRequests?.withdraw(started: settings.action == .restore)
                Self.devicesModel?.prepareToLock()
            }
            .onChange(of: settings.ownerCheck?.checkID) { _, check in
                // An owner check that arrives after the Lock click must not show a passphrase field.
                if check != nil, session.isLocking, case .backup = sheet { sheet = nil }
            }
            // A Restore that the CLI asked for. The window shows it, not the Vault pane,
            // so a session event that reloads the panes does not close it.
            .onChange(of: restoreRequests?.pending, initial: true) { _, _ in presentRestoreRequest(settings) }
            .onChange(of: sheet == nil) { _, _ in presentRestoreRequest(settings) }
            .sheet(item: shownSheet, onDismiss: { presentRestoreRequest(settings) }) { sheet in
                switch sheet {
                case .enableTouchID:
                    TouchIDSetupSheet(model: settings)
                case .changePassphrase:
                    ChangePassphraseSheet(model: settings)
                case .backup(let path):
                    BackupSheet(model: settings, session: session, path: path)
                case .restore:
                    RestoreSheet(model: settings, session: session, vaultName: session.session?.vault?.name)
                case .restoreRequest(let request):
                    RestoreSheet(
                        model: settings, session: session, vaultName: session.session?.vault?.name,
                        initialPath: request.path
                    )
                }
            }
        }
    }

    /// The sheet of this window, or the Restore that the CLI asked for.
    private var shownSheet: Binding<SettingsSheet?> {
        Binding(
            get: { sheet ?? restoreRequests?.presented.map { SettingsSheet.restoreRequest($0) } },
            set: { value in
                if case .restoreRequest? = value { return }
                if value == nil, sheet == nil {
                    restoreRequests?.dismiss()
                } else {
                    sheet = value
                }
            }
        )
    }

    private func presentRestoreRequest(_ settings: SettingsModel) {
        // Nothing with a passphrase field opens between the Lock click and the reply.
        guard sheet == nil, settings.action == nil, !session.isLocking,
              restoreRequests?.presentPending() == true else { return }
        settings.clearFeedback()
    }

    private func applyRoute(_ settings: SettingsModel) {
        guard settings.action == nil, case .settings(let value) = router.route else { return }
        let target = SettingsSection(routerValue: value, last: section)
        search = ""
        section = target.availableOrSecurity
        router.didHandle(.settings(value))
    }

    @ViewBuilder
    private func pane(_ section: SettingsSection, _ model: SettingsModel) -> some View {
        if section == .devices {
            // It has its own state and needs no settings. A session event clears the settings for a
            // moment; the pane, and the sheet of a step that waits for the owner, stay.
            DevicesPane()
        } else if let settings = model.snapshot {
            switch section {
            case .general:
                GeneralPane(notifications: settings.notifications, model: model)
            case .security:
                SecurityPane(security: settings.security, model: model, session: session) {
                    model.clearFeedback()
                    sheet = $0
                }
            case .approvals:
                ApprovalsPane(approvals: settings.approvals, model: model)
            case .devices:
                EmptyView() // Above.
            case .updates:
                UpdatesRoot()
            case .tools:
                ToolsRoot()
            case .connect:
                ConnectRoot()
                    .environment(\.accountOpenVaultPresenter, Self.devicesModel?.openVault)
            case .vault:
                VaultPane(vault: settings.vault, model: model) {
                    model.clearFeedback()
                    sheet = $0
                }
            }
        } else if model.failure == nil {
            ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
        } else {
            ContentUnavailableView {
                Text("Settings are unavailable.")
            } actions: {
                Button("Try Again") { Task { await model.load() } }
            }
        }
    }
}

/// The groups of the sidebar. The account comes first, so it is the first thing to find.
private enum SettingsGroup: CaseIterable, Identifiable {
    case account, thisMac, advanced

    var id: Self { self }

    var title: String? {
        switch self {
        case .account: nil
        case .thisMac: "This Mac"
        case .advanced: "Advanced"
        }
    }

    func sections(matching query: String) -> [SettingsSection] {
        SettingsSection.allCases.filter { $0.group == self && $0.isAvailable && $0.isFound(by: query) }
    }
}

private extension SettingsSection {
    var group: SettingsGroup {
        switch self {
        case .connect: .account
        case .general, .security, .approvals, .devices, .vault: .thisMac
        case .updates, .tools: .advanced
        }
    }

    /// The name in the sidebar and the title of the page. The account goes by the name of its service.
    var pageTitle: String { self == .connect ? "Apassy Connect" : title }

    var sidebarIcon: String {
        switch self {
        case .approvals: "shield-check"
        case .updates: "download"
        default: icon
        }
    }

    func isFound(by query: String) -> Bool {
        if matches(query) { return true }
        guard self == .connect else { return false }
        let text = query.trimmingCharacters(in: .whitespacesAndNewlines)
        return "\(pageTitle) join sign out recovery code billing devices delete"
            .localizedCaseInsensitiveContains(text)
    }
}

private struct SettingsSidebarRow: View {
    let section: SettingsSection

    var body: some View {
        Label {
            Text(section.pageTitle)
        } icon: {
            if section == .connect {
                Image(nsImage: NSApplication.shared.applicationIconImage)
                    .resizable()
                    .frame(width: DS.iconLead, height: DS.iconLead)
                    .accessibilityHidden(true)
            } else {
                Icon(name: section.sidebarIcon)
            }
        }
    }
}

private struct SettingsEnvironment: ViewModifier {
    let model: SettingsModel?

    let devices: DevicesModel?

    func body(content: Content) -> some View { content.environment(model).environment(devices) }
}

enum SettingsSheet: Identifiable {
    case enableTouchID, changePassphrase, backup(String), restore
    case restoreRequest(SettingsRestoreModel.Request)

    var id: String {
        switch self {
        case .enableTouchID: "touch-id"
        case .changePassphrase: "passphrase"
        case .backup: "backup"
        case .restore: "restore"
        case .restoreRequest(let request): "restore-\(request.id)"
        }
    }
}

struct SettingsFeedback: View {
    let model: SettingsModel

    var body: some View {
        if let text = model.failure?.message ?? model.message {
            Text(text)
                .font(.callout)
                .foregroundStyle(model.failure == nil ? R9.mut : R9.bad)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.vertical, DS.s2)
                .onAppear { AccessibilityNotification.Announcement(text).post() }
                .id(text)
        }
    }
}

struct SettingsOwnerCheck: View {
    let check: OwnerCheck
    let model: SettingsModel

    private var simulated: Bool {
        #if DEBUG
        let arguments = ProcessInfo.processInfo.arguments
        if let flag = arguments.firstIndex(of: "-ApassyFakeCore") {
            return arguments.dropFirst(flag + 1).first == "YES"
        }
        #endif
        return false
    }

    var body: some View {
        switch check.method {
        case .touchID:
            HStack(spacing: DS.s3) {
                TouchIDGlyph(check: check, model: model, label: check.title, simulated: simulated)
                OwnerCheckStrip(check: check, model: model, title: check.title)
            }
        case .passphrase:
            PassphraseRow(action: "Confirm", check: check, model: model).id(check.checkID)
        case .unknown:
            Button("Cancel", role: .cancel) { Task { await model.cancel(checkID: check.checkID) } }
        }
    }
}
