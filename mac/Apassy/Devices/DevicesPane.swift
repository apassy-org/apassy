import ApassyMacKit
import SwiftUI

struct DevicesPane: View {
    static let isAvailable = true

    @Environment(DevicesModel.self) private var model: DevicesModel?
    @Environment(\.devicesAccount) private var account
    @Environment(AppRouter.self) private var router: AppRouter?
    @State private var accountSheet: AccountDeviceSheetKind?
    @State private var removal: DeviceRemoval?
    @State private var isAdding = false
    /// What the Add Device sheet chose. It starts after that sheet closed.
    @State private var addition: AddDeviceChoice?

    /// Nil: the account is not read yet.
    private var accountState: String? { account == nil ? "unsupported" : account?.snapshot?.state }
    private var setup: DeviceSetup { .current(account: accountState) }

    var body: some View {
        if let model {
            let showsPairing = model.pairing != nil && !model.isClosingPairing
            content(model)
                .task { await model.showDevices() }
                .onDisappear {
                    removal = nil
                    accountSheet = nil
                    isAdding = false
                    Task { await model.hideDevices() }
                }
                .sheet(isPresented: Binding(
                    get: { showsPairing },
                    set: { if !$0 { Task { await model.closePairing() } } }
                )) {
                    PairSheet(model: model) { router?.openSettings(section: "connect") }
                }
                .sheet(item: Binding(
                    get: { model.requests.sheet },
                    set: { if $0 == nil { model.requests.dismiss() } }
                )) { step in
                    RequestsSheet(step: step, model: model.requests) { router?.openSettings(section: "connect") }
                }
                .sheet(isPresented: $isAdding, onDismiss: { startAddition(model) }) {
                    AddDeviceSheet(devices: model.devices, account: account?.snapshot, accountState: accountState) {
                        addition = $0
                    }
                }
                .onChange(of: model.syncControls.sessionRevision) {
                    removal = nil
                    accountSheet = nil
                    addition = nil
                    isAdding = false
                }
                .sheet(item: $accountSheet) { kind in
                    if let account {
                        AccountDeviceSheet(kind: kind, account: account) { accountSheet = nil }
                    }
                }
                .sheet(item: $removal) { removal in
                    RemoveDeviceSheet(removal: removal, setup: setup) { watches in
                        self.removal = nil
                        Task { await model.remove(removal.rows, watches: watches) }
                    }
                }
        }
    }

    @ViewBuilder
    private func content(_ model: DevicesModel) -> some View {
        if let snapshot = model.devices {
            let rows = snapshot.listed
            let removable = rows.filter { $0.canRemove }
            let requests = model.requests
            Form {
                if let asks = snapshot.asks, !asks.isEmpty {
                    Section {
                        ForEach(asks) { askRow($0, rows: rows, requests: requests) }
                    } header: {
                        R9SectionHeader("Wants requests")
                    }
                }
                Section {
                    if let account, account.snapshot != nil {
                        ForEach(AccountDeviceModel.rows(snapshot.devices, asks: snapshot.asks ?? [], account: account)) { row in
                            if row.isAccountOnly, let device = row.account {
                                accountRow(device, hostRow: row.existing, account: account)
                            } else if let device = row.existing {
                                requestRow(device, linked: row.account, removable: removable, model: model)
                            }
                        }
                    } else {
                        ForEach(rows.sorted { first, second in
                            first.state != .thisMac && second.state == .thisMac
                        }) { row in
                            requestRow(row, linked: nil, removable: removable, model: model)
                        }
                    }
                } header: {
                    R9SectionHeader("Devices")
                } footer: {
                    Text("The first answer wins.").help("A request shows on every device with requests on.")
                }
                if let failure = requests.listFailure {
                    Section { DeviceFeedback(text: RequestsText.failure(failure)) }
                }
                if let move = snapshot.move {
                    Section { moveRow(move, requests: requests) }
                }
                if let problem = RequestsText.problem(snapshot, setup: setup) {
                    Section {
                        LabeledContent {
                            HStack(spacing: DS.s2) {
                                if setup == .connect, snapshot.problemFailure?.requestsRecovery == .account {
                                    Button("Go to Account") { router?.openSettings(section: "connect") }
                                }
                                Button("Try Again") { Task { await model.retryThisMac() } }
                            }
                            .fixedSize()
                        } label: {
                            DeviceFeedback(text: problem)
                                .help("Keep this Mac awake and online.")
                        }
                    }
                }
                Section {
                    LabeledContent {
                        Button("Add Device…") { isAdding = true }.disabled(model.removing)
                    } label: {
                        Text("Another iPhone, Apple Watch, or computer")
                    }
                }
                Section {
                    let onlyThisMac = rows.allSatisfy {
                        $0.state == .thisMac || $0.canRemove || $0.state == .removing
                    }
                    LabeledContent {
                        Button("Remove All…", role: .destructive) {
                            removal = DeviceRemoval(rows: removable, watches: [], all: true, onlyThisMac: onlyThisMac)
                        }
                        .disabled(removable.isEmpty || model.removing)
                    } label: {
                        Text(onlyThisMac ? "Remove all devices" : "Remove all removable devices")
                        Text(onlyThisMac ? "Only this Mac can answer afterwards." : "These devices stop answering requests.")
                    }
                }
                if let failure = model.devicesFailure {
                    Section { DeviceFeedback(text: RequestsText.list(failure, setup: setup)) }
                }
            }
            .formStyle(.grouped)
            .scrollContentBackground(.hidden)
            .background(R9.bg)
        } else if let failure = model.devicesFailure {
            ContentUnavailableView {
                Text(failure.message)
            } actions: {
                Button("Try Again") {
                    model.clearDevicesFeedback()
                    Task { await model.loadDevices() }
                }
                .buttonStyle(R9SecondaryButtonStyle())
            }
            .background(R9.bg)
        } else {
            ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity).background(R9.bg)
        }
    }

    private func startAddition(_ model: DevicesModel) {
        guard let choice = addition else { return }
        addition = nil
        switch choice {
        case .account(let target): accountSheet = .add(target)
        case .pair(let kind): Task { await model.startPairing(kind) }
        case .openAccount: router?.openSettings(section: "connect")
        }
    }

    private func askRow(_ ask: DeviceAsk, rows: [DeviceRow], requests: DeviceRequestsModel) -> some View {
        let name = deviceDisplayText(ask.name)
        // The ask is the only row of this device, so it also offers what its account row did.
        let device = account.flatMap { AccountDeviceModel.device(of: ask, in: rows, account: $0) }
        return LabeledContent {
            HStack(spacing: DS.s2) {
                Button("Refuse") { Task { await requests.refuse(ask) } }
                    .accessibilityLabel("Refuse \(name)")
                Button("Allow…") { requests.present(.allow(ask)) }
                    .accessibilityLabel("Allow \(name)")
                if let device, device.removable, !device.this {
                    Menu {
                        Button("Remove from Account…", role: .destructive) { accountSheet = .remove(device) }
                    } label: {
                        Icon(name: "ellipsis").frame(width: DS.iconButton, height: DS.iconButton)
                            .contentShape(Rectangle())
                    }
                    .menuStyle(.button).buttonStyle(.plain).menuIndicator(.hidden).fixedSize()
                    .foregroundStyle(R9.mut)
                    .accessibilityLabel("More for \(name)")
                    .disabled(account?.snapshot?.state != "open")
                }
            }
            .disabled(requests.isRunning || requests.pending.contains(ask.id))
        } label: {
            HStack(spacing: DS.s3) {
                Tile(icon: ask.kind.settingsIcon, size: 28, tint: R9.mut)
                VStack(alignment: .leading, spacing: DS.s0_5) {
                    Text(name)
                    Text("Key \(deviceDisplayText(ask.fingerprint))")
                        .font(.callout.monospaced()).foregroundStyle(R9.mut)
                        .help(ask.kind == .watch
                            ? "The account key of the iPhone that asks for this watch."
                            : "The account key of this device. Its name is only a label.")
                    if ask.existing { Text("Paired already").font(.callout).foregroundStyle(R9.mut) }
                }
            }
        }
    }

    private func moveRow(_ move: DeviceMove, requests: DeviceRequestsModel) -> some View {
        LabeledContent {
            Button("Move…") { requests.present(.move(move)) }
                .disabled(!move.ready || requests.isRunning)
        } label: {
            Text("Move requests to Apassy Connect")
            Text(RequestsText.missing(move) ?? "Your paired devices use another connection now.")
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    /// `linked`: the account device that the core joined with this row. It has no row of its own.
    private func requestRow(
        _ row: DeviceRow, linked: AccountDevice?, removable: [DeviceRow], model: DevicesModel
    ) -> some View {
        var removeAccount: (() -> Void)?
        if let linked, linked.removable, !linked.this, account?.snapshot?.state == "open" {
            removeAccount = { accountSheet = .remove(linked) }
        }
        return SettingsDeviceRow(
            row: row, disabled: model.removing, requests: model.requests,
            setUpAccount: { router?.openSettings(section: "connect") }, removeAccount: removeAccount
        ) {
            let watches = removable.filter {
                $0.kind == .watch && $0.parent == row.id && $0.state != .notRemoved
            }
            removal = DeviceRemoval(rows: [row], watches: watches, all: false, onlyThisMac: false)
        }
    }

    private func accountRow(_ device: AccountDevice, hostRow: DeviceRow?, account: any AccountDevices) -> some View {
        LabeledContent {
            if device.this {
                Tag(text: "This Mac")
            } else if device.removable {
                Menu {
                    Button("Remove…", role: .destructive) { accountSheet = .remove(device) }
                } label: {
                    Icon(name: "ellipsis").frame(width: DS.iconButton, height: DS.iconButton)
                        .contentShape(Rectangle())
                }
                .menuStyle(.button).buttonStyle(.plain).menuIndicator(.hidden).fixedSize()
                .foregroundStyle(R9.mut)
                .accessibilityLabel("More for \(deviceDisplayText(device.name))")
                .disabled(account.snapshot?.state != "open")
            }
        } label: {
            HStack(spacing: DS.s3) {
                Tile(icon: (hostRow?.kind ?? .mac).settingsIcon, size: 28, tint: R9.mut)
                VStack(alignment: .leading, spacing: DS.s0_5) {
                    Text(deviceDisplayText(device.name))
                    Text("In your account").font(.callout).foregroundStyle(R9.mut)
                }
            }
        }
    }

}

private struct SettingsDeviceRow: View {
    let row: DeviceRow
    let disabled: Bool
    let requests: DeviceRequestsModel
    let setUpAccount: () -> Void
    /// Removes the device from the Connect account. Nil: the row is of no such device.
    let removeAccount: (() -> Void)?
    let remove: () -> Void

    private var name: String { deviceDisplayText(row.name) }

    private var tag: String {
        switch row.state {
        case .ready: "Ready"
        case .offline: "Offline"
        case .thisMac: "This Mac"
        case .removing: "Removal in progress"
        case .notRemoved: "Removal failed"
        }
    }

    private var removeTitle: String {
        if row.state == .notRemoved { return "Retry Removal…" }
        return removeAccount == nil ? "Remove…" : "Remove from Requests…"
    }

    private var tone: Tone {
        switch row.state {
        case .ready: .success
        case .notRemoved: .warning
        default: .neutral
        }
    }

    private var detail: String {
        if row.state == .thisMac { return RequestsText.here(requests.here) ?? "" }
        // A Linux node and an account device say themselves what they do.
        if row.requests == nil, row.kind == .linux { return row.answers }
        return RequestsText.status(row)
    }

    @ViewBuilder private var hereAction: some View {
        switch requests.here?.state {
        case .noAccount: Button("Set Up Account…", action: setUpAccount)
        case .off: Button("Get Requests…") { requests.present(.askHere) }
        case .removed: Button("Ask Again…") { requests.present(.askHere) }
        case .waiting where requests.here?.canStopAsking == true:
            Button("Stop Asking") { Task { await requests.cancelAsk() } }
                .help("If your other Mac allowed this Mac already, the requests still come here.")
        default: EmptyView()
        }
    }

    var body: some View {
        LabeledContent {
            HStack(spacing: DS.s1_5) {
                if row.state == .thisMac {
                    hereAction.disabled(requests.isRunning || requests.pending.contains(row.id))
                }
                if row.requests != .off || row.state == .notRemoved { Tag(text: tag, tone: tone) }
                if row.requests == .on || row.requests == .off {
                    Toggle("Requests on \(name)", isOn: Binding(
                        get: { row.requests == .on },
                        set: { on in
                            if on { requests.present(.turnOn(row)) } else { Task { await requests.turnOff(row) } }
                        }
                    ))
                    .toggleStyle(.switch)
                    .controlSize(.small)
                    .labelsHidden()
                    .help(RequestsText.switchHelp(row.kind))
                    .disabled(disabled || requests.isRunning || requests.pending.contains(row.id))
                }
                if row.canRemove || removeAccount != nil {
                    Menu {
                        if row.canRemove {
                            Button(removeTitle, role: .destructive, action: remove)
                        }
                        if let removeAccount {
                            Button("Remove from Account…", role: .destructive, action: removeAccount)
                        }
                    } label: {
                        Icon(name: "ellipsis").frame(width: DS.iconButton, height: DS.iconButton)
                            .contentShape(Rectangle())
                    }
                    // Below a `tint`, the borderless styles draw the icon black, also in dark mode.
                    .menuStyle(.button)
                    .buttonStyle(.plain)
                    .foregroundStyle(R9.mut)
                    .menuIndicator(.hidden)
                    .fixedSize()
                    .frame(width: DS.iconButton, height: DS.iconButton)
                    .disabled(disabled)
                    .accessibilityLabel("More for \(deviceDisplayText(row.name))")
                    .help("More for \(deviceDisplayText(row.name))")
                } else {
                    Color.clear.frame(width: DS.iconButton, height: DS.iconButton).accessibilityHidden(true)
                }
            }
        } label: {
            HStack(spacing: DS.s3) {
                Tile(icon: row.kind.settingsIcon, size: 28, tint: R9.mut)
                VStack(alignment: .leading, spacing: DS.s0_5) {
                    Text(name)
                    if !detail.isEmpty {
                        Text(deviceDisplayText(detail)).font(.callout).foregroundStyle(R9.mut)
                    }
                }
            }
        }
    }
}

private extension DeviceRow {
    var canRemove: Bool { removable && state != .thisMac && state != .removing }
}

struct DeviceFeedback: View {
    let text: String

    var body: some View {
        HStack(alignment: .top, spacing: DS.s1_5) {
            Icon(name: "circle-alert", size: DS.signifier)
            Text(text).fixedSize(horizontal: false, vertical: true)
        }
        .font(.callout)
        .foregroundStyle(R9.bad)
        .accessibilityElement(children: .combine)
        .onAppear { AccessibilityNotification.Announcement(text).post() }
        .id(text)
    }
}

private struct DeviceRemoval: Identifiable {
    let id = UUID()
    let rows: [DeviceRow]
    let watches: [DeviceRow]
    let all: Bool
    let onlyThisMac: Bool

    var title: String {
        all ? "Remove all these devices?" : "Remove \(deviceDisplayText(rows.first?.name ?? "this device"))?"
    }

    var icon: String { all ? "trash-2" : (rows.first?.kind.settingsIcon ?? "trash-2") }

    var consequence: String {
        if onlyThisMac { return "Only this Mac can answer afterwards." }
        return all ? "These devices can no longer answer requests." : "This device can no longer answer requests."
    }
}

private struct RemoveDeviceSheet: View {
    let removal: DeviceRemoval
    let setup: DeviceSetup
    let remove: ([DeviceRow]) -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var selected: Set<String> = []

    var body: some View {
        DeviceFlowSheet(title: removal.title, icon: removal.icon) {
            Text(removal.consequence)
            if setup == .connect {
                Text("Other Macs can still accept answers until they sync this vault. If the lost device is on your Connect account, remove it there too.")
                    .font(.callout).foregroundStyle(R9.mut)
            }
            ForEach(removal.watches) { watch in
                Toggle("Also remove \(deviceDisplayText(watch.name))", isOn: Binding(
                    get: { selected.contains(watch.id) },
                    set: { if $0 { selected.insert(watch.id) } else { selected.remove(watch.id) } }
                ))
            }
        } tray: {
            HStack(spacing: DS.s2) {
                Button("Cancel", role: .cancel) { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Button(removal.all ? "Remove All" : "Remove", role: .destructive) {
                    remove(removal.watches.filter { selected.contains($0.id) })
                }
                .buttonStyle(R9PrimaryButtonStyle())
            }
        }
    }
}

#if DEBUG
#Preview("Devices · Light") {
    DevicesPane().environment(DevicesModel.preview()).frame(width: 490, height: 470)
        .preferredColorScheme(.light)
}

#Preview("Devices · Asks") {
    DevicesPane().environment(DevicesModel.preview(.asks)).frame(width: 490, height: 600)
}

#Preview("Devices · Second Mac") {
    DevicesPane().environment(DevicesModel.preview(.secondMacAllowed)).frame(width: 490, height: 470)
}

#Preview("Devices · Dark") {
    DevicesPane().environment(DevicesModel.preview()).frame(width: 490, height: 470)
        .preferredColorScheme(.dark)
}

extension DevicesModel {
    static func preview(_ devices: FakeDevices.State = .both) -> DevicesModel {
        DevicesModel(core: MacCore(transport: FakeTransport(state: .unlocked, devices: devices)))
    }
}
#endif
