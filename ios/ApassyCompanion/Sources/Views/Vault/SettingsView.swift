import ApassyVaultKit
import SwiftUI

/// Settings: one row for each thing that the owner looks for, with its state now. Each row opens a page
/// of its own. The fault that matters most shows above the list and leads to the page that solves it.
struct SettingsView: View {
    enum Page: String, Hashable {
        case security
        case autofill
        case notifications
        /// Sync and backup of the vault.
        case sync
        /// The devices, and how the requests reach this iPhone.
        case devices
        case export
        /// The vault itself: switch, add, who has access, duplicates, remove.
        case manage
        /// The Apassy Connect account of this iPhone: join, plan, and leave.
        case connect
        case help
        /// No row on the root: "All agents" of a credential opens it.
        case agents
        /// Devices and requests > Add device: Apassy Connect or Self-hosted.
        case addDevice
        /// Add device > Self-hosted > Apple Watch (ADR 0039).
        case addAppleWatch

        /// The page of a launch route. `general` and `advanced` are the names of earlier versions.
        static func named(_ name: String) -> Page? {
            switch name {
            case "general": .manage
            case "advanced": .help
            default: Page(rawValue: name)
            }
        }
    }

    @Environment(RootModel.self) private var root
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var scenePhase
    /// Not there on the screens without a vault.
    @Environment(VaultUI.self) private var ui: VaultUI?
    @State private var path: [Page] = []
    @State private var autoFillOn: Bool?
    @State private var connect: ConnectStatus?
    @State private var connectFailed = false

    /// The tabs pass `.devices` for a sync problem only (`VaultSheet.syncSettings`), and the sync has its
    /// own page now.
    init(initialPage: Page? = nil) {
        _path = State(initialValue: initialPage.map { [$0 == .devices ? .sync : $0] } ?? [])
    }

    var body: some View {
        NavigationStack(path: $path) {
            R9Form {
                if let fault { Section { SettingsFaultRow(fault: fault) } }
                Section {
                    row(.security, "Security", vault.map { SettingsStatus.lock($0.settings.lockAfter) }, "lock")
                    row(.autofill, "AutoFill", autoFill, "rectangle.and.pencil.and.ellipsis")
                    row(.notifications, "Notifications", notifications?.value ?? "Unavailable", "bell")
                    row(.sync, "Sync and backup", sync, "arrow.triangle.2.circlepath")
                    row(
                        .devices, "Devices and requests",
                        root.isDemo ? "Sample data" : SettingsStatus.requestsRoot(.init(root)), "laptopcomputer.and.iphone")
                    row(
                        .export, "Export to another app", root.exchange == nil ? "Unavailable" : vault?.vault?.name,
                        "square.and.arrow.up")
                    row(.manage, "Manage vault", vault?.vault?.name ?? "Add a vault", "key")
                    row(
                        .connect, "Apassy Connect",
                        root.isDemo ? "Not connected" : SettingsStatus.connect(connect, failed: connectFailed),
                        "person.crop.circle")
                    row(.help, "Help and about", AppVersion.short, "questionmark.circle")
                }
                if let ui, vault != nil {
                    Section {
                        Button {
                            ui.tab = .vault
                            ui.homePath = [.folders]
                            dismiss()
                        } label: {
                            R9LinkLabel { SettingsRowLabel(title: "Folders and tools", value: nil, symbol: "folder") }
                                .contentShape(.rect)
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel("Folders and tools")
                        .accessibilityIdentifier("settings.folders")
                    }
                }
            }
            .navigationTitle("Settings")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
            .navigationDestination(for: Page.self) { page in
                switch page {
                case .security: SecuritySettingsView(close: dismiss)
                case .autofill: AutoFillSettingsView()
                case .notifications: NotificationsSettingsView()
                case .sync: SyncSettingsView(close: dismiss)
                case .devices: DevicesSettingsView(close: dismiss)
                case .export: ExportSettingsView(close: dismiss)
                case .manage: ManageVaultView(close: dismiss)
                case .connect: ConnectSettingsView(close: dismiss)
                case .help: AdvancedSettingsView()
                case .agents:
                    AgentsView(
                        model: root.agents, questions: root.questions, companion: root.companion,
                        embedded: true, close: { dismiss() })
                case .addDevice: AddDeviceView(close: dismiss)
                case .addAppleWatch: AddAppleWatchView()
                }
            }
        }
        .tint(R9.link)
        // Own the feed for the whole access flow, including a pushed agent detail.
        .task(id: path.contains(.agents) && CoverPolicy.polls(in: AppPhase(scenePhase))) {
            if path.contains(.agents), CoverPolicy.polls(in: AppPhase(scenePhase)),
                let agents = root.agents
            {
                await agents.watch()
            }
        }
        // The states of the rows, again after each page and after a return from the Settings of iOS.
        .task(id: RowsReading(showsRoot: path.isEmpty, phase: scenePhase)) { await readRows() }
        .task { if LaunchRoutes.enabled(isDemo: root.isDemo) { openFromLaunchArgument() } }
    }

    private struct RowsReading: Equatable {
        let showsRoot: Bool
        let phase: ScenePhase
    }

    private func row(_ page: Page, _ title: String, _ value: String?, _ symbol: String) -> some View {
        NavigationLink(value: page) { SettingsRowLabel(title: title, value: value, symbol: symbol) }
            .accessibilityIdentifier("settings.\(page.rawValue)")
    }

    /// The open vault; nil on the screens without one.
    private var vault: VaultModel? {
        root.vault.flatMap { $0.hasVault && $0.isUnlocked ? $0 : nil }
    }

    private var autoFill: String { root.isDemo ? "Unavailable" : SettingsStatus.autoFill(autoFillOn) }

    private var notifications: NotificationsLook? {
        root.isDemo ? nil : root.questions.map { .of($0.notificationStatus) }
    }

    private var sync: String {
        guard let vault, let entry = vault.vault else { return "No vault" }
        return SettingsStatus.sync(entry, status: vault.syncStatus, isSyncing: vault.isSyncing)
    }

    private var fault: SettingsFault? {
        guard !root.isDemo else { return nil }
        let syncs = vault?.vault?.syncs == true && vault?.isSyncing == false
        return .first(
            sync: syncs ? vault?.syncStatus?.state : nil, connect: connect,
            notifications: root.questions?.notificationStatus)
    }

    private func readRows() async {
        guard path.isEmpty, !root.isDemo else { return }
        autoFillOn = await AutoFillSettingsView.isOn()
        await root.questions?.refreshNotificationStatus()
        await root.connectRequests?.load()
        guard let service = root.vault?.service else {
            connect = ConnectStatus(state: .none)
            return
        }
        do {
            connect = try await service.connectStatus()
            connectFailed = false
        } catch {
            connectFailed = true
        }
    }

    /// `-ApassyOpen settings:<page>`: a page of Settings (the Simulator, and the demo of any build).
    private func openFromLaunchArgument() {
        guard let route = UserDefaults.standard.string(forKey: "ApassyOpen"),
            route.hasPrefix("settings:"),
            let page = Page.named(String(route.dropFirst("settings:".count)))
        else { return }
        path = [page]
    }
}

/// A row of the Settings root: its symbol, its name, and its state now. One line where both fit, else
/// the state goes below the name, and nothing is cut.
private struct SettingsRowLabel: View {
    let title: String
    let value: String?
    let symbol: String

    var body: some View {
        HStack(spacing: 12) {
            R9RowIcon(symbol)
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 8) {
                    Text(title).foregroundStyle(R9.fg)
                    Spacer(minLength: 8)
                    if let value { Text(value).foregroundStyle(R9.mut) }
                }
                .lineLimit(1)
                VStack(alignment: .leading, spacing: 2) {
                    Text(title).foregroundStyle(R9.fg)
                    if let value { Text(value).font(.subheadline).foregroundStyle(R9.mut) }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        .accessibilityElement(children: .combine)
    }
}

/// "Sync failed · Review": the way to the page that solves the fault.
private struct SettingsFaultRow: View {
    let fault: SettingsFault

    var body: some View {
        NavigationLink(value: page) {
            HStack(spacing: 12) {
                R9RowIcon("exclamationmark.triangle.fill", color: R9.warn)
                Text("\(fault.text) · Review").foregroundStyle(R9.fg)
            }
            .accessibilityElement(children: .combine)
        }
        .listRowBackground(R9.warningBg)
        .accessibilityIdentifier("settings.fault")
    }

    private var page: SettingsView.Page {
        switch fault {
        case .sync: .sync
        case .connect: .connect
        case .notifications: .notifications
        }
    }
}

extension SettingsStatus.Requests {
    @MainActor init(_ root: RootModel) {
        let questions = root.questions
        self.init(
            phase: questions?.phase,
            routes: questions?.phase == .ready ? questions?.questionRoutes.map(\.route) ?? [] : [],
            relayEnded: questions?.relayEnded == true, isUnreachable: questions?.unreachableNodes.isEmpty == false,
            isAsking: root.connectRequests?.state?.asked == true, wifiPaired: root.companionIsPaired,
            managed: root.isManaged)
    }
}

/// The vault that the page is about, above its rows. With several vaults it is the choice of the home
/// vault: another one locks this one.
struct SettingsVaultRow: View {
    let vault: VaultModel
    /// Closes the Settings sheet.
    let close: DismissAction

    var body: some View {
        if vault.vaults.count > 1 {
            Picker(
                "Vault",
                selection: Binding(
                    get: { vault.vault?.id ?? "" },
                    set: { id in
                        close()
                        Task { await vault.select(vaultID: id) }
                    })
            ) {
                ForEach(vault.vaults) { entry in
                    Text(vault.isVaultOpen(entry.id) ? entry.name : "\(entry.name) · Locked").tag(entry.id)
                }
            }
            SettingsNote("Another vault locks this one.")
        } else {
            LabeledContent("Vault", value: vault.vault?.name ?? "")
        }
    }
}

/// One quiet line under the row that it explains.
struct SettingsNote: View {
    private let text: String
    private let color: Color

    init(_ text: String, color: Color = R9.mut) {
        self.text = text
        self.color = color
    }

    var body: some View {
        Text(verbatim: text)
            .font(.footnote)
            .foregroundStyle(color)
            .fixedSize(horizontal: false, vertical: true)
    }
}

/// Settings > Apassy Connect: the account of this iPhone in one place. It joins the account of the
/// Mac with a code, shows the plan as text (`ConnectPlanSection`), and leaves the
/// account (`ConnectAccountSection`). An iPhone never creates an account and never leads to a
/// purchase (plan s7 section 6): both stay in Apassy on the Mac.
struct ConnectSettingsView: View {
    /// Closes the Settings sheet (`dismiss` here would only go back to the root).
    let close: DismissAction
    @Environment(RootModel.self) private var root
    @State private var status: ConnectStatus?
    @State private var failed = false

    var body: some View {
        R9Form {
            Section {
                R9Identity(symbol: "person.crop.circle", title: title, subtitle: subtitle)
                if canJoin {
                    Button("Join with a Code from Your Mac", systemImage: "qrcode.viewfinder") { join() }
                        .accessibilityIdentifier("connect.join")
                }
                if status == nil, failed {
                    Button("Try Again", systemImage: "arrow.clockwise") { Task { await load() } }
                }
            }
            if isMember {
                ConnectPlanSection(status: status, failed: failed)
            }
            Section {
                NavigationLink(value: SettingsView.Page.devices) {
                    Text("Devices and requests")
                }
                .accessibilityIdentifier("connect.devices")
            }
            if ConnectDevicesText.shows(status) {
                ConnectAccountSection(status: status, header: "Leave the account") { await load() }
            }
        }
        .navigationTitle("Apassy Connect")
        .navigationBarTitleDisplayMode(.inline)
        .task { await load() }
        .refreshable { await load() }
    }

    /// This iPhone is a device of the account now: not removed, and with no old account file.
    private var isMember: Bool {
        status.map { $0.state == .account && !$0.removed && !$0.joinAgain } ?? false
    }

    /// A join works only without an account file; after a removal the owner forgets the account first.
    private var canJoin: Bool { status?.state == ConnectStatus.State.none }

    private var title: String {
        if isMember { return "Connected on this iPhone" }
        if canJoin { return "Not connected" }
        if status != nil { return "Join the account again" }
        return failed ? "Not available" : "Checking your account"
    }

    private var subtitle: String {
        if isMember { return status?.deviceName.map { "Listed as “\($0)”. Connect keeps only encrypted copies." } ?? "" }
        if canJoin { return "Encrypted copies on all your devices." }
        if status != nil { return "Forget this iPhone below, then use a new code from your Mac." }
        return failed ? "Apassy could not read the account of this iPhone." : ""
    }

    /// The one join flow of the app: it reads the code, and the six words confirm the account.
    private func join() {
        guard !root.isDemo else { return root.showNotAvailableInDemo() }
        close()
        root.addVault()
        root.joinTeam(purpose: .account)
    }

    private func load() async {
        // The demo has no account: the page says so and asks nothing.
        guard !root.isDemo, let service = root.vault?.service else {
            status = ConnectStatus(state: .none)
            return
        }
        do {
            status = try await service.connectStatus()
            failed = false
        } catch {
            failed = true
        }
    }
}

/// The devices of the relay team of the vault.
struct DevicesView: View {
    let vault: VaultModel
    @State private var devices: [RelayDevice]?
    @State private var error: String?

    var body: some View {
        Group {
            if let devices {
                List(devices) { device in
                    HStack(spacing: 12) {
                        Image(systemName: device.this ? "iphone" : "desktopcomputer")
                            .foregroundStyle(R9.link)
                            .frame(width: 28)
                            .accessibilityHidden(true)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(device.name)
                            if device.this {
                                Text("This iPhone")
                                    .font(.footnote)
                                    .foregroundStyle(R9.mut)
                            } else if let date = VaultText.date(device.lastSeenAt) {
                                Text("Seen \(date, format: .relative(presentation: .named))")
                                    .font(.footnote)
                                    .foregroundStyle(R9.mut)
                            }
                        }
                    }
                    .accessibilityElement(children: .combine)
                    .r9SurfaceRow()
                }
                .listStyle(.plain)
                .scrollContentBackground(.hidden)
                .environment(\.defaultMinListRowHeight, R9.rowHeight)
            } else if let error {
                ContentUnavailableView {
                    Label(
                        vault.vault?.isConnect == true ? "Apassy Connect did not answer" : "The relay did not answer",
                        systemImage: "wifi.exclamationmark")
                } description: {
                    Text(error)
                } actions: {
                    Button("Try again") { Task { await load() } }
                        .buttonStyle(R9SmallButtonStyle())
                }
            } else {
                ProgressView()
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .r9SurfaceBackground()
        .navigationTitle("Team devices")
        .navigationBarTitleDisplayMode(.inline)
        .task { await load() }
        .refreshable { await load() }
    }

    private func load() async {
        do {
            devices = try await vault.devices()
            error = nil
        } catch {
            self.error = error.localizedDescription
        }
    }
}
