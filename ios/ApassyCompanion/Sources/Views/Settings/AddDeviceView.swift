import ApassyVaultKit
import SwiftUI

/// The one device list of Settings › Devices and requests: this iPhone with its Requests switch, the verified
/// devices of the account, the paired Apple Watch, and the one Add device.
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
            if let model = root.watchSwitch { WatchSwitchRows(model: model) } else { AppleWatchRow() }
            NavigationLink(value: SettingsView.Page.addDevice) {
                Label("Add device", systemImage: "plus")
            }
            .accessibilityIdentifier("devices.add")
        } footer: {
            if !others.isEmpty { Text("To remove another device, use Apassy on your Mac.") }
        }
        // The allowance of a Mac comes with a sync: read again after each one, and in a new session.
        .task(id: Reading(session: root.vault?.requestsSession, syncedAt: root.vault?.syncStatus?.lastSyncAt, account: connect?.accountID)) {
            await root.connectRequests?.load()
            await root.watchSwitch?.load()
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

/// The Apple Watch of this iPhone: the switch, or the step between off and on, and how the requests
/// reach the watch. One line for each thing.
struct WatchSwitchRows: View {
    let model: WatchSwitchModel
    @State private var confirming = false
    @State private var other: WatchSwitchState.Other?

    var body: some View {
        rows
        // By place: two watches that are being removed can have one name, and no key here.
        ForEach(Array(model.others.enumerated()), id: \.offset) { _, watch in
            line(model.line(of: watch))
            if watch.key != nil, model.elsewhere == nil {
                Button("Turn Off", role: .destructive) { other = watch }
                    .disabled(!model.canTurnOff(watch))
                    .accessibilityLabel("Turn Off \(watch.name)")
                    .accessibilityIdentifier("devices.otherWatchOff")
                    .modifier(
                        TurnOffWatch(
                            model: model, other: watch,
                            confirming: Binding(get: { other == watch }, set: { if !$0 { other = nil } })))
            }
        }
        line(model.elsewhere)
        if let problem = model.problem {
            Text(verbatim: problem).font(.footnote).foregroundStyle(R9.bad)
        }
    }

    @ViewBuilder private var rows: some View {
        if model.isBetween {
            Label {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Apple Watch")
                    line(model.line)
                }
            } icon: {
                Image(systemName: "applewatch")
            }
            .accessibilityElement(children: .combine)
            .accessibilityIdentifier("devices.watchState")
            if model.state?.state != .removing, model.elsewhere == nil {
                Button("Turn Off", role: .destructive) { confirming = true }
                    .disabled(!model.canTurnOff)
                    .accessibilityIdentifier("devices.watchOff")
                    .modifier(TurnOffWatch(model: model, confirming: $confirming))
            }
        } else {
            // A closure, not `set: change`: Swift 6.3 (Xcode 26.6) crashes on the method itself.
            Toggle(isOn: Binding(get: { model.isOn }, set: { change($0) })) {
                Label("Apple Watch", systemImage: "applewatch")
            }
            .disabled(model.isOn ? !model.canTurnOff : !model.canTurnOn)
            .accessibilityIdentifier("devices.watch")
            .modifier(TurnOffWatch(model: model, confirming: $confirming))
            line(model.reason ?? model.line)
            if let route = model.route {
                line(route.needs)
                LabeledContent("Last contact") {
                    if let date = route.lastContact {
                        Text(date, format: .relative(presentation: .named))
                    } else {
                        Text(verbatim: WatchSwitchModel.notCheckedText)
                    }
                }
                .accessibilityIdentifier("devices.watchContact")
            }
        }
    }

    private func change(_ on: Bool) {
        if on { Task { await model.turnOn() } } else { confirming = true }
    }

    @ViewBuilder private func line(_ text: String?) -> some View {
        if let text { Text(verbatim: text).font(.footnote).foregroundStyle(R9.mut) }
    }
}

/// Off needs a confirmation, and no Face ID: it only takes authority away.
private struct TurnOffWatch: ViewModifier {
    let model: WatchSwitchModel
    /// Nil: the watch of the switch.
    var other: WatchSwitchState.Other?
    @Binding var confirming: Bool

    func body(content: Content) -> some View {
        content.alert(
            other.map { "Turn off requests on “\($0.name)”?" } ?? "Turn off requests on your Apple Watch?",
            isPresented: $confirming
        ) {
            Button("Turn Off", role: .destructive) { Task { await model.turnOff(other) } }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("To use it again, turn it on with Face ID.")
        }
    }
}

/// The switch in the demo. It changes nothing but itself.
struct DemoWatchSwitch: View {
    @State private var isOn = false

    var body: some View {
        Toggle(isOn: $isOn) { Label("Apple Watch", systemImage: "applewatch") }
            .accessibilityIdentifier("devices.demoWatch")
        Text("Sample only. No watch is connected.").font(.footnote).foregroundStyle(R9.mut)
    }
}

/// Devices and requests › Add device: Apassy Connect or Self-hosted, as on the Mac. Each side shows only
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
                Text("To add another phone or a computer, use your Mac: Settings › Devices › Add Device…")
            }
            Section {
                Picker("Setup", selection: $setup) {
                    ForEach(Setup.allCases) { Text($0.rawValue).tag($0) }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .accessibilityLabel("Setup")
            } header: {
                R9SectionHeader("Connect with")
            } footer: {
                Text(
                    setup == .connect
                        ? "Apassy runs the connection, through your account." : "You run the connection to your Mac.")
            }
            switch setup {
            case .connect: connectRows
            case .selfHosted: selfHostedRows
            }
        }
        .navigationTitle("Add device")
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

    @ViewBuilder private var connectRows: some View {
        Section {
            if connect?.state == ConnectStatus.State.none {
                Button("This iPhone", systemImage: "iphone") {
                    close()
                    root.addVault()
                    root.joinTeam(purpose: .account)
                }
                .accessibilityIdentifier("addDevice.connect.iphone")
            } else if connect?.state == .account {
                Text("This iPhone is on an account. See Apassy Connect in Settings.").foregroundStyle(R9.mut)
            }
        } footer: {
            Text("Your Apple Watch has its own row in Devices and requests.")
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
