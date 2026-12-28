import ApassyVaultKit
import SwiftUI
import SafariServices

/// Settings: Apassy Connect first, then the groups of the Mac Settings window (ADR 0026 §3 and §8).
/// Each group is a page of its own; the root shows the groups and the state of the connections.
struct SettingsView: View {
    /// A group page of Settings.
    enum Page: String, Hashable {
        /// The Apassy Connect account of this iPhone: join, plan, devices, and leave.
        case connect
        case general
        case agents
        case devices
        case security
        case advanced
        /// Devices > Add Apple Watch (ADR 0039).
        case addAppleWatch
    }

    @Environment(RootModel.self) private var root
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var scenePhase
    /// Not there on the screens without a vault.
    @Environment(VaultUI.self) private var ui: VaultUI?
    @State private var path: [Page] = []
    @State private var supportChatOpen = false

    init(initialPage: Page? = nil) {
        _path = State(initialValue: initialPage.map { [$0] } ?? [])
    }

    var body: some View {
        NavigationStack(path: $path) {
            R9Form {
                Section {
                    NavigationLink(value: Page.connect) {
                        SettingsGroupRow(
                            title: "Apassy Connect", detail: "Account, plan, and devices",
                            symbol: "person.crop.circle", ink: R9.link, fill: R9.selection)
                    }
                    .accessibilityIdentifier("settings.connect")
                    if let ui, let vault = root.vault, vault.isUnlocked {
                        Button {
                            ui.tab = .vault
                            ui.homePath = [.folders]
                            dismiss()
                        } label: {
                            HStack(spacing: 8) {
                                SettingsGroupRow(
                                    title: "Folders and tools", detail: "Folders, favorites, archive, Watchtower",
                                    symbol: "folder")
                                Spacer(minLength: 4)
                                Image(systemName: "chevron.forward")
                                    .font(.footnote.weight(.semibold))
                                    .foregroundStyle(R9.mut)
                                    .accessibilityHidden(true)
                            }
                            .contentShape(.rect)
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel("Folders and tools")
                        .accessibilityIdentifier("settings.folders")
                    }
                }
                Section("Support") {
                    Button { supportChatOpen = true } label: {
                        SettingsGroupRow(title: "Support chat", detail: "General questions and help from our team", symbol: "bubble.left.and.bubble.right")
                    }
                    Text("AI helps with general questions. Other requests go to our team. Never share credentials or vault contents.")
                        .font(.caption).foregroundStyle(.secondary)
                }
                Section {
                    NavigationLink(value: Page.general) {
                        SettingsGroupRow(
                            title: "General", detail: "Notifications, vault, AutoFill", symbol: "gearshape")
                    }
                    NavigationLink(value: Page.security) {
                        SettingsGroupRow(
                            title: "Security", detail: "Face ID, auto-lock, clipboard", symbol: "lock",
                            ink: R9.ok, fill: R9.successBg)
                    }
                    NavigationLink(value: Page.devices) {
                        SettingsGroupRow(
                            title: "Devices", detail: "Sync, approvals, Apple Watch", symbol: "laptopcomputer.and.iphone")
                    }
                    NavigationLink(value: Page.agents) {
                        SettingsGroupRow(
                            title: "Agent Access", detail: "Permissions and exceptions", symbol: "cpu")
                    }
                    NavigationLink(value: Page.advanced) {
                        SettingsGroupRow(
                            title: "Advanced", detail: "Version, licenses, demo", symbol: "slider.horizontal.3")
                    }
                }
                Section {
                    if let vault = root.vault, vault.hasVault, vault.isUnlocked, vault.vault?.syncs == true {
                        LabeledContent("Sync") {
                            Text(vault.syncStatus?.message ?? "Not synced yet")
                                .multilineTextAlignment(.trailing)
                        }
                    }
                    MacPairingRow()
                    QuestionsStateRow()
                } header: {
                    R9SectionHeader("Status")
                }
            }
            .sheet(isPresented: $supportChatOpen) {
                if let url = supportChatURL { SupportChatSafari(url: url) }
            }
            .navigationTitle("Settings")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
            .navigationDestination(for: Page.self) { group in
                switch group {
                case .connect: ConnectSettingsView(close: dismiss)
                case .general: GeneralSettingsView(close: dismiss)
                case .agents:
                    AgentsView(
                        model: root.agents, questions: root.questions, companion: root.companion,
                        embedded: true, close: { dismiss() })
                case .devices: DevicesSettingsView(close: dismiss)
                case .security: SecuritySettingsView(close: dismiss)
                case .advanced: AdvancedSettingsView()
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
        .task { if LaunchRoutes.enabled(isDemo: root.isDemo) { openFromLaunchArgument() } }
    }

    /// `-ApassyOpen settings:connect|general|devices|security|advanced`: a group page of Settings (the
    /// Simulator, and the demo of any build).
    private func openFromLaunchArgument() {
        guard let route = UserDefaults.standard.string(forKey: "ApassyOpen"),
            route.hasPrefix("settings:"),
            let group = Page(rawValue: String(route.dropFirst("settings:".count)))
        else { return }
        path = [group]
    }
}

/// Settings > Apassy Connect: the account of this iPhone in one place. It joins the account of the
/// Mac with a code, shows the plan as text (`ConnectPlanSection`), names the devices, and leaves the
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
            } footer: {
                Text(
                    canJoin
                        ? "\(JoinModel.accountPlace)."
                        : "Apassy Connect keeps only encrypted copies of your vaults.")
            }
            if isMember {
                ConnectPlanSection(status: status, failed: failed)
            }
            Section {
                ForEach(verifiedDevices, id: \.deviceID) { device in
                    LabeledContent {
                        if device.isThisDevice { Text("This iPhone") }
                    } label: {
                        Label(device.name, systemImage: Self.symbol(device.platform))
                    }
                }
                NavigationLink(value: SettingsView.Page.devices) {
                    Label("Sync and Approvals", systemImage: "arrow.triangle.2.circlepath")
                }
            } header: {
                R9SectionHeader("Devices")
            } footer: {
                if isMember { Text("To remove another device, use Apassy on your Mac.") }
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

    /// Only the devices of the signed list. `ConnectAccountSection` counts the others and names none.
    private var verifiedDevices: [ConnectDevice] {
        isMember ? (status?.devices ?? []).filter(\.verified) : []
    }

    private var title: String {
        if isMember { return "Connected on this iPhone" }
        if canJoin { return "Not connected" }
        if status != nil { return "Join the account again" }
        return failed ? "Not available" : "Checking your account"
    }

    private var subtitle: String {
        if isMember { return status?.deviceName.map { "Listed as “\($0)”" } ?? "" }
        if canJoin { return "Needed to reach your Mac without Tailscale." }
        if status != nil { return "Forget this iPhone below, then use a new code from your Mac." }
        return failed ? "Apassy could not read the account of this iPhone." : ""
    }

    private static func symbol(_ platform: String) -> String {
        switch platform {
        case "iphone": "iphone"
        case "mac": "laptopcomputer"
        default: "desktopcomputer"
        }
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

/// A group on the Settings root: its symbol in a quiet tile, its name, and what it holds.
private struct SettingsGroupRow: View {
    let title: String
    let detail: String
    let symbol: String
    var ink = R9.fg
    var fill = R9.raised
    @ScaledMetric(relativeTo: .body) private var side: CGFloat = 36

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: symbol)
                .font(.system(size: side * 0.5, weight: .medium))
                .foregroundStyle(ink)
                .frame(width: side, height: side)
                .background(fill, in: .rect(cornerRadius: side / 4, style: .continuous))
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(title).foregroundStyle(R9.fg)
                Text(detail)
                    .font(.subheadline)
                    .foregroundStyle(R9.mut)
            }
        }
        .frame(minHeight: R9.rowHeight)
        .accessibilityElement(children: .combine)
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
                    Label("The relay did not answer", systemImage: "wifi.exclamationmark")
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

private struct SupportChatSafari: UIViewControllerRepresentable {
    let url: URL
    func makeUIViewController(context: Context) -> SFSafariViewController { SFSafariViewController(url: url) }
    func updateUIViewController(_ controller: SFSafariViewController, context: Context) {}
}

private var supportChatURL: URL? {
    // Public website routing identifier for the anonymous Chatwoot chat. No account data or history token is added.
    var components = URLComponents(string: "https://support.wyderka.cc/widget")
    components?.queryItems = [URLQueryItem(name: "website_token", value: "1G77JQjoyawaWRbaym4AmqwY")]
    return components?.url
}
