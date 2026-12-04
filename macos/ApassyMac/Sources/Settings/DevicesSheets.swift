import CoreImage
import CoreImage.CIFilterBuiltins
import SwiftUI

/// The sheet of the flow that the backend has open (`DevicesData.sheet`): step 1 of "Add a
/// Device", the code and the safety words, a removal, your own server, the join of the
/// vault's team, and relay sync. Each button sends the owner's choice to the backend.
struct DevicesSheetView: View {
    let model: DevicesModel

    var body: some View {
        Group {
            if let sheet = model.data?.sheet {
                switch sheet.kind {
                case "choose": ChooseStep(model: model, sheet: sheet)
                case "starting", "setup": GuideNote(model: model, sheet: sheet)
                case "remove": RemoveSheet(model: model, sheet: sheet)
                case "wifi_notice": WifiNotice(model: model, sheet: sheet)
                case "add": AddDeviceSheet(model: model, sheet: sheet)
                case "team_server", "team_join": TeamSheet(model: model, sheet: sheet)
                case "relay_setup": RelaySetupSheet(model: model, sheet: sheet)
                case "relay_devices": RelayDevicesSheet(model: model, sheet: sheet)
                case "relay_turn_off": RelayTurnOffSheet(model: model, sheet: sheet)
                default: EmptyView()
                }
            }
        }
        .frame(width: 460)
        .fixedSize(horizontal: false, vertical: true)
        .interactiveDismissDisabled()
    }
}

// MARK: Shared parts

/// The title and the lead of a sheet.
private struct DeviceSheetHead: View {
    let title: String
    var text: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title).font(.title3.weight(.semibold))
            if let text {
                Text(text).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

/// The progress lines and the error of a sheet.
private struct SheetStatus: View {
    var progress: [String] = []
    var error: String?

    var body: some View {
        ForEach(progress, id: \.self) { line in
            Label { Text(line) } icon: { ProgressView().controlSize(.small) }
                .foregroundStyle(.secondary)
        }
        if let error {
            Label(error, systemImage: "exclamationmark.octagon.fill")
                .foregroundStyle(.red)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}

/// The safety words, large: both devices show them.
private struct DeviceSafetyWords: View {
    let words: String

    var body: some View {
        Text(words)
            .font(.title2.weight(.semibold).monospaced())
            .multilineTextAlignment(.center)
            .textSelection(.enabled)
            .frame(maxWidth: .infinity)
            .padding(.vertical, 12)
            .background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 10))
            .accessibilityLabel("Safety words: \(words)")
    }
}

/// A QR code of exactly the text of a link, black on white, drawn with Core Image.
struct QRCodeView: View {
    let text: String
    var side: CGFloat = 180

    var body: some View {
        if let image = Self.image(text) {
            Image(decorative: image, scale: 1)
                .interpolation(.none)
                .resizable()
                .frame(width: side, height: side)
                .padding(10)
                .background(.white, in: RoundedRectangle(cornerRadius: 8))
                .accessibilityLabel("Device link QR code")
        }
    }

    static func image(_ text: String) -> CGImage? {
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(text.utf8)
        filter.correctionLevel = "M"
        guard let output = filter.outputImage else { return nil }
        return CIContext().createCGImage(output, from: output.extent)
    }
}

/// "Expires in 9:41", or the expired state, by the second.
private struct Countdown<Content: View>: View {
    let expiresAt: Double?
    @ViewBuilder let content: (_ left: Int?) -> Content

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { context in
            content(expiresAt.map { max(0, Int($0 - context.date.timeIntervalSince1970)) })
        }
    }
}

// MARK: Step 1, the guide, the removal

private struct ChooseStep: View {
    let model: DevicesModel
    let sheet: DevicesSheet

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            DeviceSheetHead(title: sheet.title ?? "Add a Device", text: sheet.text)
            VStack(spacing: 0) {
                ForEach(sheet.kinds ?? [], id: \.self) { kind in
                    Button {
                        Task { await model.act("devices_add", ["kind": .string(kind.code)]) }
                    } label: {
                        HStack(spacing: 12) {
                            Image(systemName: symbol(kind.code)).font(.title2).frame(width: 28)
                            Text(kind.label)
                            Spacer()
                            Image(systemName: "chevron.right").foregroundStyle(.tertiary)
                        }
                        .padding(.vertical, 10).padding(.horizontal, 12)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    if kind != sheet.kinds?.last { Divider().padding(.leading, 52) }
                }
            }
            .background(.background.secondary, in: RoundedRectangle(cornerRadius: 8))
            HStack {
                Spacer()
                Button("Cancel", role: .cancel) { Task { await model.closeSheet() } }
                    .keyboardShortcut(.cancelAction)
            }
        }
        .padding(20)
    }

    private func symbol(_ code: String) -> String {
        switch code {
        case "iphone": "iphone"
        case "watch": "applewatch"
        default: "laptopcomputer"
        }
    }
}

/// Before a code: the node turns its Apassy Connect route on; or no route at all.
private struct GuideNote: View {
    let model: DevicesModel
    let sheet: DevicesSheet

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            if sheet.kind == "setup" {
                DeviceSheetHead(title: sheet.title ?? "", text: sheet.text)
                Text("Set up Apassy Connect in Settings › Connect, or use a server that you run.")
                    .foregroundStyle(.secondary)
            } else {
                DeviceSheetHead(title: sheet.title ?? "Add a Device")
                if sheet.failed == true {
                    Label(sheet.text ?? "", systemImage: "exclamationmark.octagon.fill").foregroundStyle(.red)
                } else {
                    Label { Text(sheet.text ?? "") } icon: { ProgressView().controlSize(.small) }
                }
            }
            HStack {
                Spacer()
                Button("Cancel", role: .cancel) { Task { await model.closeSheet() } }
                    .keyboardShortcut(.cancelAction)
                if sheet.kind == "setup" {
                    Button("Use Your Own Server…") {
                        Task {
                            await model.closeSheet()
                            await model.action("own_server")
                        }
                    }
                    .keyboardShortcut(.defaultAction)
                } else if sheet.failed == true {
                    Button("Try Again") { Task { await model.link("retry_guide") } }
                        .keyboardShortcut(.defaultAction)
                }
            }
        }
        .padding(20)
    }
}

/// "Remove <Device>?": what changes, the watches of an iPhone, and Remove Device. Cancel
/// is the default, so Return never removes.
private struct RemoveSheet: View {
    let model: DevicesModel
    let sheet: DevicesSheet
    @State private var watches: [DevicesSheet.Watch] = []

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            DeviceSheetHead(title: sheet.title ?? "Remove Device?", text: sheet.text)
            if !watches.isEmpty {
                VStack(alignment: .leading, spacing: 6) {
                    ForEach($watches, id: \.name) { $watch in
                        Toggle("Also remove \(watch.name)", isOn: $watch.remove)
                    }
                }
            }
            HStack {
                Spacer()
                Button("Remove Device", role: .destructive) {
                    Task { await model.act("devices_remove", ["watches": .array(watches.map { .bool($0.remove) })]) }
                }
                Button("Cancel", role: .cancel) { Task { await model.closeSheet() } }
                    .keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .onAppear { watches = sheet.watches ?? [] }
    }
}

/// Once, after the update, with a paired Wi-Fi iPhone.
private struct WifiNotice: View {
    let model: DevicesModel
    let sheet: DevicesSheet

    var body: some View {
        VStack(spacing: 12) {
            Image(systemName: "exclamationmark.triangle.fill").font(.largeTitle).foregroundStyle(.orange)
            Text(sheet.title ?? "").font(.title3.weight(.semibold))
            Text(sheet.text ?? "").foregroundStyle(.secondary).multilineTextAlignment(.center)
            Text(sheet.line ?? "").foregroundStyle(.secondary).multilineTextAlignment(.center)
            Button("OK") { Task { await model.closeSheet() } }
                .keyboardShortcut(.defaultAction)
                .padding(.top, 6)
        }
        .padding(24)
        .frame(maxWidth: .infinity)
    }
}

// MARK: Add a device

/// "Add a Device…": the code to scan or the link to paste with its countdown, the device
/// that asks with its safety words, and the end. Also the moves of the approvals.
private struct AddDeviceSheet: View {
    let model: DevicesModel
    let sheet: DevicesSheet

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            switch sheet.step {
            case "code": code
            case "words": words
            case "result": result
            case "move": move
            case "moved": moved
            case "old_entry": oldEntry
            case "finishing":
                DeviceSheetHead(title: sheet.title ?? "Add a Device")
                Label { Text(sheet.text ?? "Finishing…") } icon: { ProgressView().controlSize(.small) }
                SheetStatus(progress: sheet.progress ?? [], error: sheet.error)
            default: making
            }
        }
        .padding(20)
    }

    private var making: some View {
        Group {
            DeviceSheetHead(title: sheet.title ?? "Add a Device", text: sheet.text)
            if sheet.making ?? true, sheet.error == nil {
                Label { Text("Making the code…") } icon: { ProgressView().controlSize(.small) }
            }
            problems
            buttons(expired: false)
        }
    }

    private var code: some View {
        Countdown(expiresAt: sheet.expiresAt) { left in
            let expired = left == 0
            VStack(alignment: .leading, spacing: 16) {
                DeviceSheetHead(title: sheet.title ?? "", text: expired ? sheet.expiredText : sheet.text)
                if !expired {
                    if let qr = sheet.qr {
                        QRCodeView(text: qr).frame(maxWidth: .infinity)
                    }
                    VStack(spacing: 8) {
                        if let link = sheet.link {
                            HStack {
                                Text("Link")
                                Spacer()
                                Text(verbatim: link).font(.callout.monospaced()).lineLimit(1).truncationMode(.middle)
                                if sheet.copy == true {
                                    Button("Copy") { Task { await model.link("copy") } }
                                        .help("Copy the link. It works once, for 10 minutes.")
                                }
                            }
                            Divider()
                        }
                        if let left {
                            HStack {
                                Text("Expires In")
                                Spacer()
                                Text(String(format: "%d:%02d", left / 60, left % 60))
                                    .monospacedDigit()
                                    .foregroundStyle(.orange)
                            }
                        }
                    }
                    .frame(maxWidth: .infinity)
                    .padding(10)
                    .background(.background.secondary, in: RoundedRectangle(cornerRadius: 8))
                    if sheet.waiting == true, sheet.error == nil {
                        Label { Text("Waiting for the other device…") } icon: { ProgressView().controlSize(.small) }
                            .foregroundStyle(.secondary)
                    }
                }
                problems
                buttons(expired: expired)
            }
        }
    }

    private var words: some View {
        Group {
            DeviceSheetHead(title: sheet.title ?? "", text: sheet.text)
            if let words = sheet.asking?.words { DeviceSafetyWords(words: words) }
            if let line = sheet.asking?.watchLine {
                Label(line, systemImage: "applewatch").foregroundStyle(.secondary)
            }
            problems
            HStack {
                Button("Refuse", role: .destructive) {
                    if let id = sheet.asking?.id { Task { await model.link("refuse", ["id": .number(Double(id))]) } }
                }
                Spacer()
                Button("Cancel", role: .cancel) { Task { await model.closeSheet() } }
                    .keyboardShortcut(.cancelAction)
                Button("Confirm…") {
                    if let id = sheet.asking?.id { Task { await model.link("confirm", ["id": .number(Double(id))]) } }
                }
                .keyboardShortcut(.defaultAction)
            }
            .disabled(sheet.deciding == true)
        }
    }

    private var result: some View {
        Group {
            VStack(spacing: 8) {
                Image(systemName: sheet.good == false ? "exclamationmark.triangle.fill" : "checkmark.circle.fill")
                    .font(.system(size: 36))
                    .foregroundStyle(sheet.good == false ? .orange : .green)
                Text(sheet.title ?? "").font(.title3.weight(.semibold)).multilineTextAlignment(.center)
                ForEach(sheet.lines ?? [], id: \.self) { line in
                    Text(line).foregroundStyle(.secondary).multilineTextAlignment(.center)
                }
            }
            .frame(maxWidth: .infinity)
            again
            if let older = sheet.older {
                VStack(alignment: .leading, spacing: 8) {
                    Text("Also remove the older \(older.kind) “\(older.name)”?")
                    HStack {
                        Button("Remove…") { Task { await model.link("older", ["remove": true]) } }
                        Button("Keep") { Task { await model.link("older", ["remove": false]) } }
                    }
                }
            }
            HStack {
                Spacer()
                Button("Done") { Task { await model.closeSheet() } }
                    .keyboardShortcut(.defaultAction)
            }
        }
    }

    private var move: some View {
        Countdown(expiresAt: sheet.expiresAt) { left in
            let expired = left == 0
            VStack(alignment: .leading, spacing: 16) {
                DeviceSheetHead(title: sheet.title ?? "", text: sheet.text)
                VStack(alignment: .leading, spacing: 8) {
                    ForEach(Array((sheet.steps ?? []).enumerated()), id: \.offset) { number, step in
                        HStack(alignment: .top, spacing: 10) {
                            Image(systemName: step.state > 0 ? "checkmark.circle.fill" : "\(number + 1).circle\(step.state == 0 ? ".fill" : "")")
                                .foregroundStyle(step.state > 0 ? .green : step.state == 0 ? Color.accentColor : .secondary)
                                .font(.title3)
                            VStack(alignment: .leading, spacing: 1) {
                                Text(step.title).foregroundStyle(step.state < 0 ? .secondary : .primary)
                                if let line = step.line { Text(line).font(.callout).foregroundStyle(.secondary) }
                            }
                            if step.state == 0, number == 2 { ProgressView().controlSize(.small) }
                        }
                    }
                }
                if let qr = sheet.qr, !expired, sheet.cancel == true {
                    QRCodeView(text: qr, side: 140).frame(maxWidth: .infinity)
                }
                if expired, let text = sheet.expiredText { Text(text).foregroundStyle(.secondary) }
                problems
                if sheet.cancel == true { buttons(expired: expired) }
            }
        }
    }

    private var moved: some View {
        Group {
            VStack(spacing: 8) {
                Image(systemName: "checkmark.circle.fill").font(.system(size: 36)).foregroundStyle(.green)
                Text(sheet.title ?? "").font(.title3.weight(.semibold))
                ForEach(sheet.lines ?? [], id: \.self) { Text($0).foregroundStyle(.secondary) }
            }
            .frame(maxWidth: .infinity)
            VStack(alignment: .leading, spacing: 6) {
                ForEach((sheet.moved?.joined ?? []) + [sheet.moved?.removed].compactMap { $0 }, id: \.self) { name in
                    Label(name, systemImage: "checkmark.circle.fill").symbolRenderingMode(.multicolor)
                }
            }
            again
            HStack {
                Spacer()
                Button("Done") { Task { await model.closeSheet() } }.keyboardShortcut(.defaultAction)
            }
        }
    }

    private var oldEntry: some View {
        Group {
            VStack(spacing: 8) {
                Image(systemName: "exclamationmark.triangle.fill").font(.system(size: 36)).foregroundStyle(.orange)
                Text(sheet.title ?? "").font(.title3.weight(.semibold))
                ForEach(sheet.lines ?? [], id: \.self) { Text($0).foregroundStyle(.secondary).multilineTextAlignment(.center) }
            }
            .frame(maxWidth: .infinity)
            HStack {
                Spacer()
                Button("Later") { Task { await model.link("later") } }.keyboardShortcut(.defaultAction)
            }
        }
    }

    /// The watches that the owner adds again from the iPhone.
    private var again: some View {
        ForEach(sheet.again ?? [], id: \.self) { line in
            Label(line, systemImage: "info.circle").foregroundStyle(.tint)
        }
    }

    /// The progress, the error with Check Again, and the devices that ask with an older
    /// link.
    @ViewBuilder
    private var problems: some View {
        SheetStatus(progress: sheet.progress ?? [], error: sheet.error)
        if sheet.error != nil {
            HStack {
                Button("Check Again") { Task { await model.link("check") } }
                if sheet.canNewLink == true {
                    Button("New Code") { Task { await model.link("new") } }
                }
            }
        }
        ForEach(sheet.olderLinks ?? []) { older in
            HStack {
                Text("“\(older.name)” asks to join with an older link. Refuse it, and make a new code.")
                    .font(.callout)
                    .fixedSize(horizontal: false, vertical: true)
                Spacer()
                Button("Refuse") { Task { await model.link("refuse", ["id": .number(Double(older.id))]) } }
            }
        }
    }

    private func buttons(expired: Bool) -> some View {
        HStack {
            Spacer()
            Button("Cancel", role: .cancel) { Task { await model.closeSheet() } }
                .keyboardShortcut(.cancelAction)
            if expired {
                Button("New Code") { Task { await model.link("new") } }
                    .keyboardShortcut(.defaultAction)
            }
        }
    }
}

// MARK: The questions team

/// "Use Your Own Server", or the join of the vault's questions team with a link from a Mac
/// in it. Both ask the owner check before anything changes.
private struct TeamSheet: View {
    let model: DevicesModel
    let sheet: DevicesSheet
    @State private var url = ""
    @State private var name = ""
    @State private var link = ""

    private var joining: Bool { sheet.kind == "team_join" }
    private var busy: Bool { sheet.busy == true || sheet.joining == true }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            DeviceSheetHead(title: sheet.title ?? "", text: sheet.text)
            Form {
                if joining {
                    if sheet.joining != true {
                        TextField("Link", text: $link, prompt: Text(verbatim: "https://…/link#apassy_lnk_…"))
                            .font(.body.monospaced())
                    }
                } else {
                    TextField("Server Address", text: $url, prompt: Text(verbatim: "https://relay.example.com"))
                }
                TextField("Name of This Mac", text: $name, prompt: Text("MacBook Pro"))
            }
            .formStyle(.grouped)
            .scrollDisabled(true)
            .frame(height: 110)
            if let footer = sheet.footer { Text(footer).font(.callout).foregroundStyle(.secondary) }
            if let notice = sheet.notice { Text(notice).font(.callout).foregroundStyle(.secondary) }
            if let words = sheet.words {
                Text(sheet.wordsLead ?? "")
                DeviceSafetyWords(words: words)
                Text(sheet.wordsAfter ?? "").font(.callout).foregroundStyle(.secondary)
            } else if busy {
                Label { Text(joining ? "Apassy sends the link to the relay…" : "Connecting…") } icon: { ProgressView().controlSize(.small) }
            }
            SheetStatus(error: sheet.error)
            HStack {
                Spacer()
                Button("Cancel", role: .cancel) { Task { await model.closeSheet() } }
                    .keyboardShortcut(.cancelAction)
                Button(joining ? "Join…" : "Connect…") {
                    let fields: [String: JSONValue] = joining
                        ? ["action": "join", "link": .string(link), "device": .string(name)]
                        : ["action": "connect", "url": .string(url), "device": .string(name)]
                    link = ""
                    Task { await model.act("devices_team", fields) }
                }
                .keyboardShortcut(.defaultAction)
                .disabled(busy || (joining ? link.isEmpty && sheet.joining != true : url.trimmingCharacters(in: .whitespaces).isEmpty))
            }
        }
        .padding(20)
        .onAppear {
            url = sheet.url ?? ""
            name = sheet.deviceName ?? ""
        }
    }
}

// MARK: Relay sync

/// "Sync Through the Apassy Relay": a new relay copy, your own node, Apassy Connect, or the
/// join of a vault that is on the relay already; then the words and the passphrase of the
/// copy while this Mac joins.
private struct RelaySetupSheet: View {
    let model: DevicesModel
    let sheet: DevicesSheet

    enum Mode: String, CaseIterable, Identifiable {
        case connect, new, join, node
        var id: Self { self }
        var title: String {
            switch self {
            case .connect: "Apassy Connect"
            case .new: "New Relay Copy"
            case .join: "Join from Another Mac"
            case .node: "Your Own Node"
            }
        }
    }

    @State private var mode: Mode = .new
    @State private var url = ""
    @State private var name = ""
    @State private var withCode = false
    @State private var code = ""
    @State private var pair = ""
    @State private var link = ""
    @State private var passphrase = ""

    private var hosted: Bool {
        let typed = url.trimmingCharacters(in: .whitespaces).trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        return typed.isEmpty || typed == sheet.hostedUrl?.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
    }
    private var needsCode: Bool { withCode || !hosted }
    private var busy: Bool { !(sheet.progress ?? []).isEmpty }
    private var modes: [Mode] { sheet.connect == true ? Mode.allCases : [.new, .join, .node] }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            DeviceSheetHead(
                title: "Sync “\(sheet.vault ?? "")” Through \(mode == .connect && sheet.join == nil ? "Apassy Connect" : "the Apassy Relay")",
                text: sheet.texts?.lead
            )
            if let join = sheet.join {
                joinProgress(join)
            } else {
                Picker("Way", selection: $mode) {
                    ForEach(modes) { Text($0.title).tag($0) }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                fields
            }
            SheetStatus(progress: sheet.progress ?? [], error: sheet.error)
            HStack {
                Spacer()
                Button("Cancel", role: .cancel) { Task { await model.closeSheet() } }
                    .keyboardShortcut(.cancelAction)
                primary
            }
        }
        .padding(20)
        .onAppear {
            url = sheet.url ?? ""
            name = sheet.deviceName ?? ""
        }
        .onDisappear {
            code = ""
            pair = ""
            link = ""
            passphrase = ""
        }
    }

    @ViewBuilder
    private var fields: some View {
        let texts = sheet.texts
        switch mode {
        case .connect:
            Text(texts?.connect ?? "").font(.callout).foregroundStyle(.secondary)
        case .new:
            Form { Section {
                TextField("Relay Address", text: $url, prompt: Text(sheet.hostedUrl ?? ""))
                if hosted {
                    Toggle(isOn: $withCode) {
                        Text("Relay with a Team Code")
                        Text("For a team code from the operator of the relay.")
                    }
                }
                if needsCode {
                    SecureField("Team Code", text: $code, prompt: Text(verbatim: "apassy_tcd_…"))
                }
                TextField("Name of This Mac", text: $name, prompt: Text("MacBook Pro"))
            } footer: {
                Text(needsCode ? texts?.code ?? "" : texts?.codeless ?? "")
            } }
            .formStyle(.grouped)
            .scrollDisabled(true)
            .frame(height: needsCode ? 250 : 210)
        case .node:
            Form { Section {
                TextField("Pairing Link", text: $pair, prompt: Text(verbatim: "https://…/pair#apassy_tcd_…")).font(.body.monospaced())
                TextField("Name of This Mac", text: $name, prompt: Text("MacBook Pro"))
            } footer: {
                Text(texts?.node ?? "")
            } }
            .formStyle(.grouped)
            .scrollDisabled(true)
            .frame(height: 200)
        case .join:
            Form { Section {
                TextField("Relay Address", text: $url, prompt: Text(sheet.hostedUrl ?? ""))
                TextField("Link", text: $link, prompt: Text(verbatim: "https://…/link#apassy_lnk_…")).font(.body.monospaced())
                TextField("Name of This Mac", text: $name, prompt: Text("MacBook Pro"))
            } footer: {
                Text(texts?.join ?? "")
            } }
            .formStyle(.grouped)
            .scrollDisabled(true)
            .frame(height: 200)
        }
    }

    @ViewBuilder
    private func joinProgress(_ join: DevicesSheet.Join) -> some View {
        switch join.step {
        case "waiting":
            Text(join.text)
            if let words = join.words { DeviceSafetyWords(words: words) }
            if let after = join.after { Text(after).font(.callout).foregroundStyle(.secondary) }
        case "passphrase":
            Label(join.text, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.orange)
            Text(sheet.texts?.merge ?? "").font(.callout).foregroundStyle(.secondary)
            SecureField("Passphrase of the Copy", text: $passphrase, prompt: Text("Required"))
                .onSubmit(merge)
        case "ready":
            Label(join.text, systemImage: "checkmark.circle.fill").foregroundStyle(.green)
        case "departed":
            Label(join.text, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.orange)
        default:
            Label { Text(join.text) } icon: { ProgressView().controlSize(.small) }
        }
    }

    @ViewBuilder
    private var primary: some View {
        if let join = sheet.join {
            if join.step == "passphrase" {
                Button("Merge", action: merge)
                    .keyboardShortcut(.defaultAction)
                    .disabled(busy || passphrase.isEmpty)
            }
        } else if mode == .join {
            Button("Send Link") {
                let fields: [String: JSONValue] = ["url": .string(url), "link": .string(link), "device": .string(name)]
                link = ""
                Task { await model.relay("join", fields) }
            }
            .keyboardShortcut(.defaultAction)
            .disabled(busy || link.isEmpty)
        } else {
            Button("Turn On") {
                var fields: [String: JSONValue] = [
                    "mode": .string(mode.rawValue), "url": .string(url), "device": .string(name), "with_code": .bool(withCode),
                ]
                if mode == .new, needsCode { fields["code"] = .string(code) }
                if mode == .node { fields["pair"] = .string(pair) }
                // A team code and a pairing link work once: the fields forget them.
                code = ""
                pair = ""
                Task { await model.relay("enable", fields) }
            }
            .keyboardShortcut(.defaultAction)
            .disabled(busy || (mode == .node && pair.isEmpty) || (mode == .new && needsCode && code.isEmpty))
        }
    }

    private func merge() {
        guard !passphrase.isEmpty else { return }
        let fields: [String: JSONValue] = ["passphrase": .string(passphrase)]
        passphrase = ""
        Task { await model.relay("merge", fields) }
    }
}

/// "Macs That Sync …": each device of the relay team, and Remove for each other one.
private struct RelayDevicesSheet: View {
    let model: DevicesModel
    let sheet: DevicesSheet
    @State private var removing: DevicesSheet.RelayDevice?

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            DeviceSheetHead(title: sheet.title ?? "", text: sheet.text)
            if sheet.loading == true {
                Label { Text("Apassy asks the relay for the Macs…") } icon: { ProgressView().controlSize(.small) }
            }
            if let list = sheet.list {
                Form {
                    ForEach(list) { device in
                        LabeledContent {
                            if !device.current, sheet.removed != true {
                                Button("Remove…", role: .destructive) { removing = device }
                                    .disabled(sheet.removing != nil)
                                    .help("Remove \(device.name)")
                            }
                        } label: {
                            HStack(spacing: 6) {
                                Text(device.name)
                                if device.current {
                                    Text("This Mac").font(.caption).padding(.horizontal, 5).padding(.vertical, 1)
                                        .background(.quaternary, in: Capsule())
                                }
                            }
                            Text(device.seen)
                        }
                    }
                }
                .formStyle(.grouped)
                .frame(minHeight: 120, maxHeight: 280)
            }
            SheetStatus(progress: [sheet.removing].compactMap { $0 }, error: sheet.error)
            HStack {
                if sheet.removed != true {
                    Button("Refresh") { Task { await model.relay("refresh") } }
                        .disabled(sheet.loading == true)
                }
                Spacer()
                Button("Done") { Task { await model.closeSheet() } }
                    .keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .confirmationDialog("Remove “\(removing?.name ?? "")” from the Relay?", isPresented: Binding(
            get: { removing != nil }, set: { if !$0 { removing = nil } }
        ), presenting: removing) { device in
            Button("Remove", role: .destructive) {
                Task { await model.relay("remove_device", ["device_id": .number(Double(device.id)), "name": .string(device.name)]) }
            }
        } message: { _ in
            Text(sheet.removeText ?? "")
        }
    }
}

/// "Stop Syncing … Through the Relay?": the copy on the relay stays; the last Mac of the
/// team can delete it.
private struct RelayTurnOffSheet: View {
    let model: DevicesModel
    let sheet: DevicesSheet
    @State private var delete = false

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            DeviceSheetHead(title: sheet.title ?? "", text: sheet.text)
            if sheet.last == true {
                Toggle(isOn: $delete) {
                    Text("Delete the Copy on the Relay")
                    Text(sheet.deleteText ?? "")
                }
            }
            SheetStatus(progress: sheet.progress ?? [])
            HStack {
                Spacer()
                Button("Cancel", role: .cancel) { Task { await model.closeSheet() } }
                    .keyboardShortcut(.cancelAction)
                Button(sheet.button ?? "Turn Off", role: .destructive) {
                    Task { await model.relay("turn_off", ["delete": .bool(delete)]) }
                }
                .disabled(sheet.enabled != true)
            }
        }
        .padding(20)
    }
}
