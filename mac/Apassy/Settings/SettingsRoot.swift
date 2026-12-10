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
                    ForEach(SettingsSection.allCases.filter { $0.isAvailable && $0.matches(search) }) { section in
                        Label { Text(section.title) } icon: { Icon(name: section.icon) }
                            .tag(section)
                    }
                }
                .navigationSplitViewColumnWidth(190)
                // A Settings window shows its toolbar in a separate row below the title.
                // Without the sidebar button that row stays away.
                .toolbar(removing: .sidebarToggle)
                .disabled(settings.action != nil)
            } detail: {
                VStack(spacing: 0) {
                    pane(activeSection, settings)
                    if shownSheet.wrappedValue == nil {
                        SettingsFeedback(model: settings)
                            .padding(.horizontal, DS.s5)
                    }
                }
                .navigationTitle(activeSection.title)
            }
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
        if let settings = model.snapshot {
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
                DevicesPane()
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
                .foregroundStyle(model.failure == nil ? Color.secondary : Color.productionText)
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
