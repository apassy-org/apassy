import ApassyVaultDemo
import ApassyVaultKit
import SwiftUI

/// Settings > Devices and requests: this iPhone, the other devices, the Apple Watch, and how the
/// requests reach this iPhone. The account is in Settings > Apassy Connect (`ConnectSettingsView`).
///
/// Each route uses the words of `docs/design/devices-settings-mockup.html`: "via your Mac" for a
/// node on the tailnet (a pinned relay), "via Apassy Connect" or "via your own server", and "Wi-Fi".
struct DevicesSettingsView: View {
    /// Closes the Settings sheet (`dismiss` here would only go back to the root).
    let close: DismissAction
    @Environment(RootModel.self) private var root
    @Environment(VaultUI.self) private var ui: VaultUI?
    @State private var connect: ConnectStatus?

    var body: some View {
        R9Form {
            if root.isDemo { Section { DemoWatchSwitch() } } else { DeviceListSection(connect: connect) }
            Section {
                QuestionsStateRow()
                if !root.isManaged { MacReachRow(connect: connect) }
                MacPairingRow()
                if let ui {
                    Button("Open Requests") {
                        ui.tab = .decisions
                        close()
                    }
                }
            } header: {
                R9SectionHeader("Requests")
            } footer: {
                if root.isDemo {
                    Text("Samples from “\(DemoVault.macName)”, a Mac that does not exist. Pairing is not available in the demo.")
                } else if isOff {
                    Text("Turn them on with Add device.")
                }
            }
        }
        .navigationTitle("Devices and requests")
        .navigationBarTitleDisplayMode(.inline)
        .task { if !root.isDemo { AppleWatchLink.shared.activate() } }
        .task {
            // The Connect route shows only when the core reports its dial (plan s7 unit I2).
            guard !root.isDemo else { return }
            connect = try? await root.vault?.service.connectStatus()
        }
    }

    /// A vault of the account has its own switch above.
    private var isOff: Bool { !root.isManaged && SettingsStatus.requests(.init(root)) == "Off" }
}

/// Leaving Apassy Connect (plan s7 unit I3), in Settings > Apassy Connect. It shows only while this
/// iPhone is a device of an account (also one that removed it, or one whose account file is from an earlier version of Apassy,
/// which this iPhone must join again): the line of that state, one quiet line for the devices that
/// this iPhone could not verify (or, when the signed device list itself did not verify, the line that
/// says so and that nothing was changed), and the one control of the account, "Forget This iPhone…"
/// with a confirmation, which calls `connect_forget`. Leaving an account is no purchase action (plan
/// section 6): no price, no plan choice, and no link here. The footer says that this does not delete
/// the account, and where the owner deletes it. After it, this iPhone can join an account again.
struct ConnectAccountSection: View {
    let status: ConnectStatus?
    var header = ConnectDevicesText.header
    /// Reads `connect_status` again.
    let reload: () async -> Void
    @Environment(RootModel.self) private var root
    @State private var confirming = false
    @State private var working = false
    @State private var failure: String?

    var body: some View {
        Section {
            // A removal, or an account file of an earlier version: what happened, as one quiet line.
            if let line = ConnectDevicesText.stateLine(status) {
                Text(verbatim: line)
                    .font(.footnote)
                    .foregroundStyle(R9.mut)
                    .accessibilityIdentifier("devices.connectState")
            }
            // One line: the devices that are not verified, or the device list that did not verify.
            if let line = ConnectDevicesText.notVerifiedLine(status) {
                Text(verbatim: line)
                    .font(.footnote)
                    .foregroundStyle(R9.mut)
                    .accessibilityIdentifier("devices.connectNotVerified")
            }
            Button(ConnectDevicesText.forgetButton, role: .destructive) { confirming = true }
                .disabled(working)
                .accessibilityIdentifier("devices.connectForget")
            if let failure {
                Text(verbatim: failure).font(.footnote).foregroundStyle(R9.bad)
            }
        } header: {
            Text(verbatim: header)
        } footer: {
            VStack(alignment: .leading, spacing: 8) {
                Text(verbatim: ConnectDevicesText.footer)
                if let line = ConnectDevicesText.deletionLine(status) {
                    Text(verbatim: line).accessibilityIdentifier("devices.connectDeletion")
                }
            }
        }
        .alert(ConnectDevicesText.confirmTitle, isPresented: $confirming) {
            Button(ConnectDevicesText.confirmButton, role: .destructive) { forget() }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text(verbatim: ConnectDevicesText.confirmMessage(status))
        }
    }

    private func forget() {
        guard let service = root.vault?.service else { return }
        working = true
        Task {
            defer { working = false }
            do {
                // An ask or a switch that runs belongs to the account that ends now.
                root.endRequestsWork()
                _ = try await service.connectForget()
                root.endRequestsWork()
                failure = nil
            } catch {
                failure = ConnectDevicesText.forgetFailed
            }
            await reload()
        }
    }
}

/// "Mac connection: Tailscale, Apassy Connect, Wi-Fi" (plan s7 unit I1): the routes that reach a Mac
/// now. Apassy Connect shows only when the core reports that it dials through it.
struct MacReachRow: View {
    /// The Connect status of this iPhone (`connect_status`), nil until it is known.
    let connect: ConnectStatus?
    @Environment(RootModel.self) private var root

    var body: some View {
        let questionRoutes = root.questions?.phase == .ready ? (root.questions?.questionRoutes ?? []) : []
        let routes = MacReach.routes(
            vaults: root.vault?.vaults ?? [], questionRoutes: questionRoutes.map(\.route),
            wifiPaired: root.companionIsPaired, connect: connect)
        if let line = MacReach.line(routes) {
            LabeledContent("Mac connection", value: line)
                .accessibilityIdentifier("devices.macReach")
        }
        // A quiet state of the dial: no error, no hint (section 5.15).
        if let line = MacReach.dialLine(connect) {
            Text(verbatim: line)
                .font(.footnote)
                .foregroundStyle(R9.mut)
                .accessibilityIdentifier("devices.macReachDial")
        }
    }
}

/// The requests of the vaults: connected or not, and their route. "via your Mac" for a team on a
/// node (the relay inside the Mac app, over Tailscale), with the node's name; "via Apassy relay"
/// else. A node that does not answer adds one quiet line.
struct QuestionsStateRow: View {
    @Environment(RootModel.self) private var root

    var body: some View {
        let routes = root.questions?.phase == .ready ? (root.questions?.questionRoutes ?? []) : []
        let ended = root.questions?.relayEnded == true
        if routes.isEmpty, ended {
            LabeledContent("Requests", value: RelayEndedNotice.value)
        } else if routes.isEmpty || root.isManaged {
            LabeledContent("Requests", value: SettingsStatus.requests(.init(root)))
                .accessibilityIdentifier("devices.requestsState")
        } else if routes.count == 1, let only = routes.first {
            route(title: "Requests", only.route, words: only.nodeWordsLine)
        } else {
            ForEach(routes) { item in
                route(title: "Requests of “\(item.vault.vaultName)”", item.route, words: item.nodeWordsLine)
            }
        }
        if let line = root.questions?.unreachableLine {
            Text(line)
                .font(.footnote)
                .foregroundStyle(R9.mut)
                .accessibilityIdentifier("devices.tailscaleOff")
        }
        // ADR 0037 D14: the free approvals through the hosted relay end. Text only (3.1). A team
        // on a node is not on the hosted relay.
        if !root.isManaged, routes.contains(where: { $0.route == .viaServer(hosted: true) }) {
            Text(FreeRelayNotice.questions)
                .font(.footnote)
                .foregroundStyle(R9.mut)
        }
        // Plan s7 R3: the hosted relay ended them. One calm line: no price, no link (3.1).
        if ended {
            Text(verbatim: RelayEndedNotice.line)
                .font(.footnote)
                .foregroundStyle(R9.mut)
                .accessibilityIdentifier("devices.relayEnded")
        }
    }

    private func route(title: String, _ route: DeviceRoute, words: String? = nil) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            LabeledContent(title, value: route.text)
            if let detail = route.detail {
                Text(detail)
                    .font(.footnote)
                    .foregroundStyle(R9.mut)
            }
            if let words {
                Text(words)
                    .font(.footnote)
                    .foregroundStyle(R9.mut)
            }
        }
        .accessibilityElement(children: .combine)
        .accessibilityIdentifier("devices.questionsRoute")
    }
}

/// The paired Apple Watch (ADR 0039): whether Apassy is on it and connected, what it needs when
/// it is not. Add Device adds it.
struct AppleWatchRow: View {
    private var watch: AppleWatchLink { .shared }

    var body: some View {
        if watch.isSupported {
            LabeledContent {
                Text(verbatim: state)
            } label: {
                Label("Apple Watch", systemImage: "applewatch")
            }
            if watch.isPaired, !watch.isWatchAppInstalled {
                Text(verbatim: AppleWatchLink.installHint)
                    .font(.footnote)
                    .foregroundStyle(R9.mut)
            }
        }
    }

    private var state: String {
        guard watch.isActivated else { return "Checking" }
        guard watch.isPaired else { return "Not paired" }
        guard watch.isWatchAppInstalled else { return "Apassy not installed" }
        switch watch.report {
        case .connected(let vault)?: return vault.isEmpty ? "Connected" : "Connected to “\(vault)”"
        case .removed?: return "Removed by a Mac"
        case .notConnected?, nil: return "Not connected"
        }
    }
}

/// The Mac that this iPhone approves runs for on the local network (the companion): "<Mac> on
/// Wi-Fi" with its state. This is the only place that shows the Wi-Fi state (ADR 0028 stage 1).
struct MacPairingRow: View {
    @Environment(RootModel.self) private var root

    var body: some View {
        switch root.companion.phase {
        case .paired(let session):
            VStack(alignment: .leading, spacing: 4) {
                LabeledContent("\(session.macName) on Wi-Fi", value: session.state.wifiText)
                if session.state != .connected, let fetchedAt = session.fetchedAt {
                    Text("Last updated \(fetchedAt.formatted(date: .omitted, time: .shortened))")
                        .font(.footnote).foregroundStyle(R9.mut)
                }
            }
            .accessibilityElement(children: .combine)
            .accessibilityIdentifier("devices.macOnWiFi")
            if session.state != .connected {
                Button("Retry \(session.macName) on Wi-Fi") { Task { await session.refresh() } }
                    .frame(minHeight: 44)
            }
        default:
            // The Mac makes no new Wi-Fi pairing codes (ADR 0028): nothing to show or start here.
            EmptyView()
        }
    }
}
