import AppKit
import SwiftUI

/// Settings › Devices (`ui::devices`, `ui::sync::relay`, `ui::sync::questions`,
/// `ui::companion`): this Mac, the iPhones and Apple Watches, the other Macs, relay sync of
/// the open vault with the requests to every device, and how devices connect. Each flow
/// (adding a device, relay sync, a removal) is a sheet that the backend drives.
struct DevicesSettingsView: View {
    @Environment(AppModel.self) private var app
    @Environment(SettingsModel.self) private var settings
    @State private var model: DevicesModel?

    var body: some View {
        Group {
            if let model, let data = model.data {
                DevicesForm(model: model, data: data)
            } else if let failure = model?.failure {
                ContentUnavailableView("Devices Did Not Load", systemImage: "exclamationmark.triangle",
                                       description: Text(failure.message))
            } else {
                ProgressView()
            }
        }
        .task {
            if model == nil { model = DevicesModel(app: app, settings: settings) }
            await model?.reload()
        }
        // Each change of the backend (a device asks, a relay call ends) reads again.
        .onChange(of: app.state) { Task { await model?.reload() } }
    }
}

private struct DevicesForm: View {
    @Environment(AppModel.self) private var app
    let model: DevicesModel
    let data: DevicesData

    // Demo screenshots of "How Devices Connect": `-ApassyDemoDevices direct`.
    @State private var advanced = CommandLine.arguments.split(separator: "-ApassyDemoDevices").dropFirst().first?.first == "direct"
    @State private var resetting = false
    @State private var removingWifi: DevicesData.Wifi.Device?

    var body: some View {
        Form {
            if let legacy = data.legacy, legacy.blocks {
                Section { legacyRow(legacy) }
            }
            thisMac
            iphones
            if let wifi = data.wifi { wifiSection(wifi) }
            otherMacs
            relay
            Section("How Devices Connect", isExpanded: $advanced) {
                direct
            }
            if advanced {
                if let server = data.ownServer, server.host != nil || server.canSetUp { ownServer(server) }
                approvals
            }
            // Apassy Connect, when it moves here, is a section of its own after these.
        }
        .formStyle(.grouped)
        .sheet(isPresented: Binding(
            // The owner check is a sheet of its own: the flow's sheet comes back after it.
            get: { data.sheet != nil && app.state?.ownerCheck == nil },
            set: { _ in }
        )) {
            DevicesSheetView(model: model).scrollContentBackground(.hidden)
        }
        .confirmationDialog("Reset Pairing?", isPresented: $resetting) {
            Button("Reset Pairing", role: .destructive) { Task { await model.act("devices_wifi", ["action": "reset"]) } }
        } message: {
            Text("Apassy removes every paired iPhone and makes a new certificate. Each iPhone must pair again, and an iPhone that pinned the old certificate cannot connect.")
        }
        .confirmationDialog("Remove \(removingWifi?.name ?? "the iPhone")?", isPresented: Binding(
            get: { removingWifi != nil }, set: { if !$0 { removingWifi = nil } }
        ), presenting: removingWifi) { device in
            Button("Remove Device", role: .destructive) {
                Task { await model.act("devices_wifi", ["action": "remove", "id": .string(device.id), "name": .string(device.name)]) }
            }
        } message: { _ in
            Text("It can no longer see or answer requests.")
        }
    }

    // MARK: Devices

    private var thisMac: some View {
        Section("This Mac") {
            if let row = data.devices.first(where: \.thisMac) {
                DeviceRow(device: row) {}
            }
            notifications(data.thisMac.notifications)
        }
    }

    private func notifications(_ notes: DevicesData.Notifications) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            LabeledContent("Notifications") {
                HStack {
                    StatusLabel(text: notes.value, tone: notes.working ? "good" : "warning")
                    if notes.allow {
                        Button("Allow…") { Task { await model.act("devices_notifications", ["action": "allow"]) } }
                            .help("macOS asks for “Apassy” at the top right of the screen. Choose Allow.")
                    }
                    if notes.openSettings {
                        Button("Open System Settings…") { Task { await model.act("devices_notifications", ["action": "open_settings"]) } }
                            .help("System Settings › Notifications › Apassy: turn on Allow Notifications and choose Banners.")
                    }
                    if notes.check {
                        Button("Check Again") { Task { await model.act("devices_notifications", ["action": "check"]) } }
                    }
                }
            }
            if let note = notes.note {
                Text(note).font(.callout).foregroundStyle(.secondary)
            }
            if let failed = notes.failed {
                Label(failed, systemImage: "exclamationmark.octagon.fill").font(.callout).foregroundStyle(.red)
            }
        }
    }

    private var iphones: some View {
        Section {
            if data.iphones.isEmpty {
                Text("No iPhone or Apple Watch yet.").foregroundStyle(.secondary)
            }
            ForEach(data.iphones) { device in
                DeviceRow(device: device) { Task { await model.action("remove", ["index": .number(Double(device.index))]) } }
            }
        } header: {
            Text("iPhone and Apple Watch")
        }
    }

    private var otherMacs: some View {
        Section {
            if data.otherMacs.isEmpty {
                Text("No other Mac yet.").foregroundStyle(.secondary)
            }
            ForEach(data.otherMacs) { device in
                DeviceRow(device: device) { Task { await model.action("remove", ["index": .number(Double(device.index))]) } }
            }
            ForEach(data.notes, id: \.self) { note in
                Label(note.text, systemImage: DevicesData.symbol(note.tone))
                    .font(.callout)
                    .foregroundStyle(DevicesData.color(note.tone))
            }
        } header: {
            Text("Other Macs")
        } footer: {
            // The one way to add an iPhone, an Apple Watch, or a Mac (Apassy Connect's
            // devices included): Apassy picks the route.
            HStack {
                Spacer()
                Button("Add a Device…") { Task { await model.action("add") } }
            }
        }
    }

    private func wifiSection(_ wifi: DevicesData.Wifi) -> some View {
        Section {
            Label(wifi.end, systemImage: "exclamationmark.triangle.fill")
                .foregroundStyle(.orange)
                .help(wifi.help)
            Toggle(isOn: Binding(get: { wifi.listening }, set: { on in
                Task { await model.act("devices_wifi", ["action": "listen", "on": .bool(on)]) }
            })) {
                Text("Listen on this network")
                if wifi.starting { Text("Starting") }
            }
            if let failed = wifi.failed {
                HStack {
                    Label(failed, systemImage: "exclamationmark.octagon.fill").foregroundStyle(.red)
                    Spacer()
                    Button("Try Again") { Task { await model.act("devices_wifi", ["action": "retry"]) } }
                }
            }
            ForEach(wifi.devices) { device in
                HStack(spacing: 10) {
                    Image(systemName: "iphone").font(.title3).foregroundStyle(.secondary).frame(width: 24)
                    Text(device.name).help(device.paired)
                    Spacer()
                    if let contact = device.lastContact {
                        Text(contact).font(.callout).foregroundStyle(.secondary)
                    }
                    Button("Remove…") { removingWifi = device }
                        .help("Remove \(device.name)")
                }
            }
        } header: {
            Text("Wi-Fi Pairing")
        } footer: {
            HStack {
                Spacer()
                Button("Reset Pairing…", role: .destructive) { resetting = true }
                    .foregroundStyle(.red)
                    .help("Removes every iPhone and makes a new certificate, so an iPhone that pinned the old one cannot connect.")
            }
        }
    }

    // MARK: Relay

    @ViewBuilder
    private var relay: some View {
        if data.relay != nil || data.requests != nil {
            Section {
                if let relay = data.relay { relaySync(relay) }
                if let requests = data.requests { requestRows(requests) }
            } header: {
                Text("Relay")
            } footer: {
                if let relay = data.relay, !relay.on, let folder = relay.folder {
                    Text("“\(relay.vault)” syncs with \(folder) now. The relay takes its place once it is on.")
                }
            }
        }
    }

    private func relaySync(_ relay: DevicesData.Relay) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            LabeledContent {
                HStack {
                    if relay.syncing { ProgressView().controlSize(.small) }
                    if let tag = relay.tag {
                        StatusLabel(text: tag.text, tone: tag.tone)
                    } else {
                        StatusLabel(text: relay.on ? relay.label : "Off", tone: "neutral")
                    }
                }
            } label: {
                Text("Sync “\(relay.vault)”")
                if relay.on, relay.tag != nil { Text(relay.label) }
            }
            if let line = relay.line {
                Text(line).font(.callout).foregroundStyle(.secondary)
            }
            ForEach(relay.progress, id: \.self) { progress in
                Label { Text(progress) } icon: { ProgressView().controlSize(.small) }
                    .font(.callout).foregroundStyle(.secondary)
            }
            HStack {
                Spacer()
                if relay.on {
                    Button("Sync Now") { Task { await model.relay("sync_now") } }
                        .disabled(relay.syncing || relay.removed)
                    // The rare relay actions, as the "⋯" of a vault in Settings › Vault.
                    Menu {
                        if !relay.connect && !relay.removed {
                            Button("Add a Device to Sync…") { Task { await model.relay("add") } }
                                .help("A link for another Mac, or a code for the iPhone app, to sync this vault.")
                            Button("Macs That Sync…") { Task { await model.relay("devices") } }
                            Divider()
                        }
                        Button("Turn Off Relay Sync…") { Task { await model.relay("turn_off_sheet") } }
                    } label: {
                        Label("More Relay Actions", systemImage: "ellipsis.circle")
                    }
                    .labelStyle(.iconOnly)
                    .menuStyle(.borderlessButton)
                    .menuIndicator(.hidden)
                    .fixedSize()
                    .help("More Relay Actions")
                } else {
                    Button("Turn On…") { Task { await model.relay("setup") } }
                        .disabled(!relay.progress.isEmpty)
                }
            }
        }
    }

    @ViewBuilder
    private func requestRows(_ requests: DevicesData.Requests) -> some View {
        Toggle(isOn: Binding(get: { requests.on }, set: { on in
            Task { await model.action("requests", ["on": .bool(on)]) }
        })) {
            Text("Send requests to my devices")
            Text(requests.note ?? requests.help)
        }
        .disabled(!requests.enabled)
        .help(requests.help)
        if let fix = requests.fix {
            Text(fix).font(.callout).foregroundStyle(.secondary)
        }
        if let shown = requests.showAgents {
            Toggle(isOn: Binding(get: { shown }, set: { on in
                Task { await model.action("show_agents", ["on": .bool(on)]) }
            })) {
                Text("Show agents on my other devices")
                Text("Only this Mac changes them.")
            }
            .help(requests.showAgentsHelp)
        }
    }

    // MARK: How devices connect

    @ViewBuilder
    private var direct: some View {
        let direct = data.direct
        Toggle(isOn: Binding(get: { direct.on }, set: { on in
            Task { await model.action("route", ["on": .bool(on)]) }
        })) {
            Text("Direct connection (Tailscale)")
            Text(direct.note ?? direct.help)
        }
        .disabled(!direct.enabled)
        .help(direct.help)
        if direct.starting, direct.problem == nil {
            LabeledContent("Address") {
                HStack {
                    Text("Starting…")
                    ProgressView().controlSize(.small)
                }
            }
        }
        if let address = direct.address {
            LabeledContent("Address") {
                HStack {
                    Text(address).font(.body.monospaced()).textSelection(.enabled)
                    Button("Copy") { Task { await model.action("copy_address") } }
                        .help("Copy the address of this Mac")
                }
            }
        }
        if let words = direct.words {
            LabeledContent("Safety words") {
                Text(words).font(.body.monospaced()).textSelection(.enabled)
            }
            .help(direct.wordsHelp)
        }
        if let problem = direct.problem {
            problemRow(problem) { action in
                if action == "get_tailscale" {
                    NSWorkspace.shared.open(URL(string: "https://tailscale.com/download")!)
                } else {
                    var fields: [String: JSONValue] = [:]
                    if let port = direct.port { fields["port"] = .number(Double(port)) }
                    Task { await model.action(action, fields) }
                }
            }
        }
    }

    private func ownServer(_ server: DevicesData.OwnServer) -> some View {
        Section {
            LabeledContent("Your own server") {
                if let host = server.host {
                    Text(host).font(.body.monospaced())
                } else if server.canSetUp {
                    Button("Set Up…") { Task { await model.action("own_server") } }
                        .help("Use Your Own Server")
                }
            }
        } footer: {
            Text("Requests of this vault can go through a server that you run.")
        }
    }

    @ViewBuilder
    private var approvals: some View {
        let approvals = data.approvals
        let legacy = data.legacy.flatMap { $0.blocks ? nil : $0 }
        if legacy != nil || approvals.moveHere || approvals.moveConnect || approvals.connectPending != nil || approvals.oldServerEntry != nil {
            Section("Approvals") {
                if let legacy { legacyRow(legacy) }
                if approvals.moveHere || approvals.moveConnect {
                    LabeledContent("Move approvals") {
                        HStack {
                            if approvals.moveHere {
                                Button("Move to This Mac…") { Task { await model.action("move_here") } }
                            }
                            if approvals.moveConnect {
                                Button("Move to Apassy Connect…") { Task { await model.action("move_connect") } }
                                    .help("Move Approvals to Apassy Connect")
                            }
                        }
                    }
                }
                if let note = approvals.connectPending {
                    LabeledContent {
                        Button("Undo") { Task { await model.action("undo_connect_move") } }
                    } label: {
                        Text("Moving to Apassy Connect")
                        Text(note)
                    }
                }
                if let help = approvals.oldServerEntry {
                    Label("Old devices still on the old server", systemImage: "exclamationmark.triangle.fill")
                        .foregroundStyle(.orange)
                        .help(help)
                }
            }
        }
    }

    private func legacyRow(_ legacy: DevicesData.Legacy) -> some View {
        HStack {
            Label(legacy.line, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.orange)
            Spacer()
            Button("Move to Apassy Connect…") { Task { await model.action("move_connect") } }
        }
    }

    private func problemRow(_ problem: DevicesData.Problem, run: @escaping (String) -> Void) -> some View {
        HStack {
            Label(problem.text, systemImage: DevicesData.symbol(problem.tone))
                .foregroundStyle(DevicesData.color(problem.tone))
            Spacer()
            if let action = problem.action, let label = problem.label {
                Button(label) { run(action) }
            }
        }
    }
}

/// One device: its kind as a symbol, the name, how it connects, the last contact, and
/// "Remove Device…" (none for this Mac, a spinner while the relay revokes it).
struct DeviceRow: View {
    let device: DevicesData.Device
    let remove: () -> Void

    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: device.symbol)
                .font(.title3)
                .foregroundStyle(.secondary)
                .frame(width: 24)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 1) {
                HStack(spacing: 6) {
                    Text(device.name).foregroundStyle(device.waiting ? .secondary : .primary)
                    if device.thisMac {
                        NameBadge("This Mac")
                    }
                }
                if let line = device.line {
                    Text(line).font(.callout).foregroundStyle(DevicesData.color(device.tone))
                }
            }
            .help(device.detail)
            .accessibilityElement(children: .combine)
            .accessibilityHint(device.detail)
            Spacer()
            if let contact = device.lastContact {
                Text(contact).font(.callout).foregroundStyle(.secondary)
            }
            if device.waiting {
                ProgressView().controlSize(.small)
            } else if let button = device.button {
                // "Remove…", the same word as the other device lists of Settings.
                Button(button.hasPrefix("Remove") ? "Remove…" : button, action: remove)
                    .help("Remove \(device.name)")
            }
        }
        .padding(.leading, device.under ? 34 : 0)
        // The row's action in its context menu too, as the device rows of Settings › Connect.
        .contextMenu {
            if !device.waiting, device.button != nil {
                Button("Remove \(device.name)…", action: remove)
            }
        }
    }
}
