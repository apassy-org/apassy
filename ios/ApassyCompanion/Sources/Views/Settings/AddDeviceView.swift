import ApassyVaultKit
import SwiftUI

/// The one device list of Settings › Devices: this iPhone with its Requests switch, the verified
/// devices of the account, the paired Apple Watch, and the one Add Device.
struct DeviceListSection: View {
    /// The account of this iPhone, nil until it is known.
    let connect: ConnectStatus?
    @Environment(RootModel.self) private var root

    var body: some View {
        Section {
            Label {
                VStack(alignment: .leading, spacing: 2) {
                    Text(verbatim: ownName)
                    Text("This iPhone").font(.footnote).foregroundStyle(R9.mut)
                }
            } icon: {
                Image(systemName: "iphone")
            }
            .accessibilityElement(children: .combine)
            if let fingerprint = connect?.keyFingerprint { AccountKeyRow(fingerprint: fingerprint) }
            if let model = root.connectRequests, model.state != nil || model.problem != nil {
                RequestsSwitchRows(model: model)
            }
            ForEach(others, id: \.deviceID) { device in
                Label(device.name, systemImage: Self.symbol(device.platform))
            }
            AppleWatchRow()
            NavigationLink(value: SettingsView.Page.addDevice) {
                Label("Add Device", systemImage: "plus")
            }
            .accessibilityIdentifier("devices.add")
        } header: {
            R9SectionHeader("Devices")
        } footer: {
            if !others.isEmpty { Text("To remove another device, use Apassy on your Mac.") }
        }
        // The allowance of a Mac comes with a sync: read again after each one, and in a new session.
        .task(id: Reading(session: root.vault?.requestsSession, syncedAt: root.vault?.syncStatus?.lastSyncAt, account: connect?.accountID)) {
            await root.connectRequests?.load()
        }
    }

    private struct Reading: Equatable {
        let session: RequestsSession?
        let syncedAt: Int64?
        let account: String?
    }

    /// Only the devices of the signed list. `ConnectAccountSection` counts the others.
    private var others: [ConnectDevice] {
        guard let connect, connect.state == .account, !connect.removed, !connect.joinAgain else { return [] }
        return connect.devices.filter { $0.verified && !$0.isThisDevice }
    }

    private var ownName: String { connect?.deviceName ?? root.settings.deviceName ?? DeviceName.current() }

    private static func symbol(_ platform: String) -> String {
        switch platform {
        case "iphone": "iphone"
        case "mac": "laptopcomputer"
        default: "desktopcomputer"
        }
    }
}

/// The key of this iPhone in the account. The Mac shows the same one before it allows requests.
private struct AccountKeyRow: View {
    let fingerprint: String

    var body: some View {
        LabeledContent("Account key") {
            Text(verbatim: fingerprint).monospaced()
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("Account key")
        .accessibilityValue(Text(verbatim: fingerprint.map(String.init).joined(separator: " ")))
        .accessibilityIdentifier("devices.accountKey")
    }
}

/// Requests on this iPhone: the switch once a Mac allowed it, else the ask.
private struct RequestsSwitchRows: View {
    let model: ConnectRequestsModel

    var body: some View {
        if let state = model.state {
            if state.paired {
                Toggle(
                    "Requests",
                    isOn: Binding(get: { state.state == .on }, set: { on in Task { await model.setOn(on) } })
                )
                .disabled(model.isWorking || state.state == .waiting || state.state == .removed)
                .accessibilityIdentifier("devices.requests")
                if state.state == .off {
                    Text("You can turn requests on again with Face ID. If you lose this iPhone, remove it on your Mac.")
                        .font(.footnote)
                        .foregroundStyle(R9.mut)
                }
            }
            if state.state == .waiting, state.waitingFor == .sync {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Allowed on your Mac")
                    Text("Requests turn on with the next sync.").font(.footnote).foregroundStyle(R9.mut)
                }
                .accessibilityElement(children: .combine)
                .accessibilityIdentifier("devices.requestsSync")
            } else if state.asked {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Waiting for your Mac")
                    Text(model.waitsForSync ? "Sent with the next sync." : "On your Mac, open Settings › Devices and choose Allow… The account keys must match.")
                        .font(.footnote)
                        .foregroundStyle(R9.mut)
                }
                .accessibilityElement(children: .combine)
                if state.canCancelAsk {
                    Button("Cancel Request", role: .cancel) { Task { await model.cancelAsk() } }
                        .disabled(model.isWorking)
                }
            } else if state.movable {
                Button("Move Requests to Apassy Connect") { Task { await model.ask() } }
                    .disabled(model.isWorking)
            } else if !state.paired, state.state == .off || state.state == .removed {
                Button("Turn On Requests") { Task { await model.ask() } }
                    .disabled(model.isWorking)
                    .accessibilityIdentifier("devices.requestsAsk")
            }
        }
        if let problem = model.problem {
            Text(verbatim: problem).font(.footnote).foregroundStyle(R9.bad)
        }
    }
}

/// Settings › Devices › Add Device: Apassy Connect or Self-hosted, as on the Mac. Each side shows only
/// its own devices and words.
struct AddDeviceView: View {
    enum Setup: String, CaseIterable, Identifiable {
        case connect = "Apassy Connect"
        case selfHosted = "Self-hosted"
        var id: Self { self }
    }

    /// Closes the Settings sheet.
    let close: DismissAction
    @Environment(RootModel.self) private var root
    @Environment(VaultUI.self) private var ui: VaultUI?
    @State private var setup = Setup.connect
    @State private var connect: ConnectStatus?
    @State private var showsConnect = false

    var body: some View {
        R9Form {
            Section {
                Picker("Setup", selection: $setup) {
                    ForEach(Setup.allCases) { Text($0.rawValue).tag($0) }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .accessibilityLabel("Setup")
            } footer: {
                Text(setup == .connect ? "Your account connects your devices." : "You run the connection to your Mac.")
            }
            switch setup {
            case .connect: connectRows
            case .selfHosted: selfHostedRows
            }
        }
        .navigationTitle("Add Device")
        .navigationBarTitleDisplayMode(.inline)
        .task { connect = try? await root.vault?.service.connectStatus() }
        .task { AppleWatchLink.shared.activate() }
        .sheet(
            isPresented: $showsConnect,
            onDismiss: {
                if root.connectSheetDismissed() {
                    ui?.tab = .decisions
                    close()
                }
            }
        ) {
            if let questions = root.questions { ConnectQuestionsView(model: questions) }
        }
    }

    private var isMember: Bool {
        connect.map { $0.state == .account && !$0.removed && !$0.joinAgain } ?? false
    }

    @ViewBuilder private var connectRows: some View {
        Section {
            if connect?.state == ConnectStatus.State.none {
                Button("This iPhone", systemImage: "iphone") {
                    close()
                    root.addVault()
                    root.joinTeam(purpose: .account)
                }
                .accessibilityIdentifier("addDevice.connect.iphone")
            }
            if isMember, AppleWatchLink.shared.canAddWatch {
                NavigationLink(value: SettingsView.Page.addConnectWatch) {
                    Label("Apple Watch", systemImage: "applewatch")
                }
                .accessibilityIdentifier("addDevice.connect.watch")
            }
        } footer: {
            Text("To add another iPhone or a computer, open Apassy on your Mac › Settings › Devices › Add Device…")
        }
    }

    @ViewBuilder private var selfHostedRows: some View {
        Section {
            if root.questions?.canConnect == true {
                Button("This iPhone", systemImage: "iphone") { showsConnect = true }
                    .accessibilityIdentifier("devices.connect")
            }
            if AppleWatchLink.shared.canAddWatch {
                NavigationLink(value: SettingsView.Page.addAppleWatch) {
                    Label("Apple Watch", systemImage: "applewatch")
                }
            }
        } footer: {
            Text("Scan the code that your Mac shows for Self-hosted.")
        }
    }
}

/// Add Device › Apassy Connect › Apple Watch: this iPhone asks a Mac for its watch. No code: the owner
/// allows the watch on the Mac, by the account key of this iPhone.
struct AddConnectWatchView: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(RootModel.self) private var root
    @State private var connect: ConnectStatus?

    private var watch: AppleWatchLink { .shared }

    var body: some View {
        R9Form {
            if let setup = root.watchRequests { content(setup) }
        }
        .navigationTitle("Apple Watch")
        .navigationBarTitleDisplayMode(.inline)
        .task { watch.activate() }
        .task { connect = try? await root.vault?.service.connectStatus() }
        .task { await root.connectRequests?.load() }
    }

    @ViewBuilder private func content(_ setup: WatchRequestsSetup) -> some View {
        switch setup.step {
        case .waiting(let sent):
            Section {
                Text(sent ? "Waiting for your Mac" : "The request waits for the next sync.")
                if let fingerprint = connect?.keyFingerprint { AccountKeyRow(fingerprint: fingerprint) }
            } footer: {
                Text("On your Mac, open Settings › Devices and choose Allow… The account keys must match. Keep Apassy open here and on your watch.")
            }
            Section { Button("Done") { dismiss() } }
        case .delivered:
            Section {
                Label("Allowed on your Mac. Check your watch.", systemImage: "checkmark.circle.fill")
                Button("Done") { dismiss() }
            }
        case .ready, .asking, .cancelled, .notPending, .failed:
            Section {
                if case .cancelled = setup.step { Text("Request cancelled on your watch") }
                Button("Turn On Requests on Your Watch", systemImage: "applewatch") { Task { await setup.ask() } }
                    .disabled(setup.step == .asking || problem != nil)
                    .accessibilityIdentifier("addWatch.ask")
                if setup.step == .asking { ProgressView() }
            } footer: {
                if setup.step == .notPending {
                    Text("Your watch stopped, but no request was open. If your Mac allowed the watch, remove it there.")
                } else if let problem {
                    Text(verbatim: problem)
                } else if case .failed(let message) = setup.step {
                    Text(verbatim: message).foregroundStyle(R9.bad)
                } else if setup.step == .cancelled(sent: false) {
                    Text("Your Mac learns it with the next sync.")
                } else {
                    Text("Your watch can only allow a request once or deny it. Keep Apassy open on this iPhone to get requests on your watch.")
                }
            }
        }
    }

    /// Why this iPhone cannot ask now.
    private var problem: String? {
        if !watch.isPaired { return "Pair an Apple Watch with this iPhone first." }
        if !watch.isWatchAppInstalled { return AppleWatchLink.installHint }
        if root.vault?.requestsSession == nil { return "Unlock the vault first." }
        // The watch goes through the requests of this iPhone.
        if root.connectRequests?.state?.state != .on { return "Turn on requests on this iPhone first." }
        if !watch.isReachable { return "Open Apassy on your Apple Watch, then try again." }
        return nil
    }
}
