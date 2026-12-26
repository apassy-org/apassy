import ApassyMacKit
import SwiftUI

struct DevicesPane: View {
    static let isAvailable = true

    @Environment(DevicesModel.self) private var model: DevicesModel?
    @Environment(\.devicesAccount) private var account
    @Environment(AppRouter.self) private var router: AppRouter?
    @State private var accountSheet: AccountDeviceSheetKind?
    @State private var removal: DeviceRemoval?

    var body: some View {
        if let model {
            let showsPairing = model.pairing != nil && !model.isClosingPairing
            content(model)
                .task { await model.showDevices() }
                .onDisappear {
                    removal = nil
                    accountSheet = nil
                    Task { await model.hideDevices() }
                }
                .sheet(isPresented: Binding(
                    get: { showsPairing },
                    set: { if !$0 { Task { await model.closePairing() } } }
                )) {
                    PairSheet(model: model) { router?.openSettings(section: "connect") }
                }
                .onChange(of: model.syncControls.sessionRevision) { accountSheet = nil }
                .sheet(item: $accountSheet) { kind in
                    if let account {
                        AccountDeviceSheet(kind: kind, account: account) { accountSheet = nil }
                    }
                }
                .sheet(item: $removal) { removal in
                    RemoveDeviceSheet(removal: removal) { watches in
                        self.removal = nil
                        Task { await model.remove(removal.rows, watches: watches) }
                    }
                }
        }
    }

    @ViewBuilder
    private func content(_ model: DevicesModel) -> some View {
        if let snapshot = model.devices {
            let removable = snapshot.devices.filter { $0.canRemove }
            let choices = snapshot.choices
            Form {
                Section {
                    if let account, account.snapshot != nil {
                        ForEach(AccountDeviceModel.rows(snapshot.devices, account: account)) { row in
                            if row.isAccountOnly, let device = row.account {
                                accountRow(device, hostRow: row.existing, account: account)
                            } else if let device = row.existing {
                                requestRow(device, removable: removable, model: model,
                                           accountDevice: row.account)
                            }
                        }
                    } else {
                        ForEach(snapshot.devices.sorted { first, second in
                            first.state != .thisMac && second.state == .thisMac
                        }) { row in
                            requestRow(row, removable: removable, model: model)
                        }
                    }
                } header: {
                    R9SectionHeader(account?.snapshot == nil ? "Devices that can answer" : "Devices")
                } footer: {
                    Text("Requests reach every connected device. The first answer wins.")
                }
                if let problem = snapshot.problem {
                    Section {
                        LabeledContent {
                            Button("Try Again") { Task { await model.retryThisMac() } }
                        } label: {
                            DeviceFeedback(text: problem).help("Your paired devices cannot reach this Mac now.")
                        }
                    }
                }
                Section {
                    LabeledContent {
                        Menu {
                            Section("Requests") { requestButtons(choices, model: model) }
                            if let state = account?.snapshot?.state {
                                Section("Apassy Connect Account") { accountButtons(state) }
                            }
                        } label: {
                            Text("Add Device…")
                        }
                        .menuStyle(.borderedButton)
                        .fixedSize()
                        .disabled(model.removing || (choices.routes.isEmpty && account?.snapshot?.state != "open"
                            && account?.snapshot?.state != "none"))
                    } label: {
                        Text(account?.snapshot == nil ? "Another iPhone or Apple Watch" : "What do you want to add?")
                        if let note = snapshot.addNote {
                            Text(deviceDisplayText(note))
                        } else if let note = choices.macRouteNote {
                            Text(note).help(PairChoices.macRouteHelp)
                        }
                    }
                }
                Section {
                    let onlyThisMac = snapshot.devices.allSatisfy {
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
                    Section { DeviceFeedback(text: failure.message) }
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

    /// A code for requests. It adds no device to the Connect account.
    @ViewBuilder private func requestButtons(_ choices: PairChoices, model: DevicesModel) -> some View {
        Button("iPhone for Requests") { Task { await model.startPairing(.iphone) } }
            .help(choices.text ?? "The iPhone answers requests of this vault.")
            .disabled(choices.routes.isEmpty)
        Button("Apple Watch for Requests") { Task { await model.startPairing(.watch) } }
            .help(watchHelp(choices))
            .disabled(!choices.watch)
    }

    private func watchHelp(_ choices: PairChoices) -> String {
        if choices.watch { return "The watch shows requests. It needs the Apassy relay." }
        let needsRelay = "Pair an iPhone through the Apassy relay first."
        return choices.routes.isEmpty ? choices.text ?? needsRelay : needsRelay
    }

    /// A code for the Connect account. It pairs nothing for requests.
    @ViewBuilder private func accountButtons(_ state: String) -> some View {
        Button("iPhone for Connect") { addToAccount(.iphone, state: state) }
            .help("The iPhone joins your account. For requests, it also needs the code of iPhone for Requests.")
            .disabled(state != "open" && state != "none")
        // Released iPhone apps name this item.
        Button("Mac or Linux Computer") { addToAccount(.computer, state: state) }
            .help("The computer joins your account and gets your synced vaults.")
            .disabled(state != "open" && state != "none")
    }

    private func addToAccount(_ target: AccountDeviceTarget, state: String) {
        if state == "none" { router?.openSettings(section: "connect") } else { accountSheet = .add(target) }
    }

    private func requestRow(
        _ row: DeviceRow, removable: [DeviceRow], model: DevicesModel, accountDevice: AccountDevice? = nil
    ) -> some View {
        let detail = accountDevice != nil ? "Answers requests · Syncs vaults" :
            (account?.snapshot != nil && !row.id.hasPrefix("linux:") ? "Answers requests" : nil)
        return SettingsDeviceRow(row: row, disabled: model.removing, additionalDetail: detail) {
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
                    Text("Syncs vaults").font(.callout).foregroundStyle(R9.mut)
                }
            }
        }
    }

}

private struct SettingsDeviceRow: View {
    let row: DeviceRow
    let disabled: Bool
    var additionalDetail: String? = nil
    let remove: () -> Void

    private var tag: String {
        switch row.state {
        case .ready: "Ready"
        case .offline: "Offline"
        case .thisMac: "This Mac"
        case .removing: "Removal in progress"
        case .notRemoved: "Removal failed"
        }
    }

    private var tone: Tone {
        switch row.state {
        case .ready: .success
        case .notRemoved: .warning
        default: .neutral
        }
    }

    private var detail: String {
        if let additionalDetail { return additionalDetail }
        if row.removable, row.state == .offline, let lastSeen = row.lastSeen {
            let relative = Date(timeIntervalSince1970: Double(lastSeen)).formatted(.relative(presentation: .named))
            return "Last seen \(relative)."
        }
        return row.state == .thisMac ? "" : row.answers
    }

    var body: some View {
        LabeledContent {
            HStack(spacing: DS.s1_5) {
                Tag(text: tag, tone: tone)
                if row.canRemove {
                    Menu {
                        Button(row.state == .notRemoved ? "Retry Removal…" : "Remove…", role: .destructive, action: remove)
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
                    Text(deviceDisplayText(row.name))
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

private extension DeviceKind {
    var settingsIcon: String {
        switch self {
        case .iphone: "smartphone"
        case .watch: "watch"
        case .mac: "laptop"
        case .linux: "hard-drive"
        }
    }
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
    let remove: ([DeviceRow]) -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var selected: Set<String> = []

    var body: some View {
        DeviceFlowSheet(title: removal.title, icon: removal.icon) {
            Text(removal.consequence)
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
