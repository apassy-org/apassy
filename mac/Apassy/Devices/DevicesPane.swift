import ApassyMacKit
import SwiftUI

struct DevicesPane: View {
    static let isAvailable = true

    @Environment(DevicesModel.self) private var model: DevicesModel?
    @State private var removal: DeviceRemoval?

    var body: some View {
        if let model {
            let showsPairing = model.pairing != nil
            content(model)
                .task { await model.showDevices() }
                .onDisappear {
                    removal = nil
                    Task { await model.hideDevices() }
                }
                .sheet(isPresented: Binding(
                    get: { showsPairing },
                    set: { if !$0 { Task { await model.closePairing() } } }
                )) {
                    PairSheet(model: model)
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
            Form {
                Section {
                    ForEach(snapshot.devices.sorted { first, second in
                        first.state != .thisMac && second.state == .thisMac
                    }) { row in
                        SettingsDeviceRow(row: row, disabled: model.removing) {
                            let watches = removable.filter {
                                $0.kind == .watch && $0.parent == row.id && $0.state != .notRemoved
                            }
                            removal = DeviceRemoval(rows: [row], watches: watches, all: false, onlyThisMac: false)
                        }
                    }
                } header: {
                    Text("Devices that can answer")
                } footer: {
                    Text("Requests reach every connected device. The first answer wins.")
                }
                Section {
                    LabeledContent {
                        Menu {
                            Button("iPhone") { Task { await model.startPairing(.iphone) } }
                            Button("Apple Watch") { Task { await model.startPairing(.watch) } }
                        } label: {
                            Text("Add Device…")
                        }
                        .menuStyle(.borderedButton)
                        .fixedSize()
                        .disabled(!snapshot.canAdd || model.removing)
                    } label: {
                        Text("Another iPhone or Apple Watch")
                        if let note = snapshot.addNote { Text(note) }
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
        } else if let failure = model.devicesFailure {
            ContentUnavailableView {
                Text(failure.message)
            } actions: {
                Button("Try Again") {
                    model.clearDevicesFeedback()
                    Task { await model.loadDevices() }
                }
            }
        } else {
            ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }
}

private struct SettingsDeviceRow: View {
    let row: DeviceRow
    let disabled: Bool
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
        if row.id.hasPrefix("linux:") { return "Disconnect this node in Vault Sync in the other Apassy app." }
        if row.id.hasPrefix("account:") { return "Remove this device from Apassy Connect in the other Apassy app." }
        if row.state == .offline, let lastSeen = row.lastSeen {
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
                    }
                    .menuStyle(.borderlessButton)
                    .menuIndicator(.hidden)
                    .fixedSize()
                    .frame(width: DS.iconButton, height: DS.iconButton)
                    .disabled(disabled)
                    .accessibilityLabel("More for \(row.name)")
                    .help("More for \(row.name)")
                } else {
                    Color.clear.frame(width: DS.iconButton, height: DS.iconButton).accessibilityHidden(true)
                }
            }
        } label: {
            HStack(spacing: DS.s3) {
                Tile(icon: row.kind.settingsIcon, size: DS.s6)
                VStack(alignment: .leading, spacing: DS.s0_5) {
                    Text(row.name)
                    if !detail.isEmpty {
                        Text(detail).font(.callout).foregroundStyle(.secondary)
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
        Text(text)
            .font(.callout)
            .foregroundStyle(Color.productionText)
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
        all ? "Remove all these devices?" : "Remove \(rows.first?.name ?? "this device")?"
    }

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
        VStack(alignment: .leading, spacing: DS.s3) {
            Text(removal.title).font(.headline)
            Text(removal.consequence)
            ForEach(removal.watches) { watch in
                Toggle("Also remove \(watch.name)", isOn: Binding(
                    get: { selected.contains(watch.id) },
                    set: { if $0 { selected.insert(watch.id) } else { selected.remove(watch.id) } }
                ))
            }
            HStack {
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Button(removal.all ? "Remove All" : "Remove", role: .destructive) {
                    remove(removal.watches.filter { selected.contains($0.id) })
                }
                .buttonStyle(.bordered)
            }
        }
        .padding(DS.s5)
        .frame(width: DS.sheet)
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
    static func preview() -> DevicesModel {
        DevicesModel(core: MacCore(transport: FakeTransport(state: .unlocked)))
    }
}
#endif
