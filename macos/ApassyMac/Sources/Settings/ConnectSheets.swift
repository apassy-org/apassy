import AppKit
import CoreImage.CIFilterBuiltins
import SwiftUI

extension ConnectModel {
    /// The sheet that the backend has open now (Settings, or the start screen's path).
    var currentSheet: ConnectData.Sheet? { start ? startData?.sheet : data?.sheet }
}

/// The identity of a presented sheet: a new kind is a new sheet.
private struct SheetID: Identifiable, Hashable {
    var id: String
}

extension View {
    /// The sheets of the account flows: one sheet at a time, from the backend; the
    /// destructive steps as confirmation dialogs.
    func connectSheets(connect: ConnectModel, sheet: ConnectData.Sheet?, error: String?, busy: Bool, plans: ConnectData.Plans?) -> some View {
        modifier(ConnectSheets(connect: connect, sheet: sheet, error: error, busy: busy, plans: plans))
    }

    func connectSheets(connect: ConnectModel, data: ConnectData) -> some View {
        connectSheets(connect: connect, sheet: data.sheet, error: data.sheetError, busy: data.busy, plans: data.plans)
    }
}

private struct ConnectSheets: ViewModifier {
    let connect: ConnectModel
    let sheet: ConnectData.Sheet?
    let error: String?
    let busy: Bool
    let plans: ConnectData.Plans?

    private static let dialogs: Set<String> = ["revoke", "forget_removed", "remove_member", "delete", "members_first"]

    func body(content: Content) -> some View {
        content
            .sheet(item: Binding(get: {
                sheet.flatMap { Self.dialogs.contains($0.kind) ? nil : SheetID(id: $0.kind) }
            }, set: { new in
                // Escape: cancel the sheet that is still open in the backend.
                if new == nil, let open = connect.currentSheet, !Self.dialogs.contains(open.kind) {
                    Task { try? await connect.choose(open.kind == "recovery" ? "done" : "cancel") }
                }
            })) { _ in
                if let sheet {
                    ConnectSheetView(connect: connect, sheet: sheet, error: error, busy: busy, plans: plans).scrollContentBackground(.hidden)
                }
            }
            .confirmationDialog(dialogTitle, isPresented: dialogShown, titleVisibility: .visible) {
                if sheet?.kind == "members_first" {
                    Button("OK") { choose("done") }
                } else {
                    Button(dialogButton, role: .destructive) { choose("go") }
                    Button("Cancel", role: .cancel) { choose("cancel") }
                }
            } message: {
                Text(dialogMessage)
            }
    }

    private var dialogShown: Binding<Bool> {
        Binding(get: { sheet.map { Self.dialogs.contains($0.kind) } ?? false }, set: { _ in })
    }

    private func choose(_ choice: String) {
        Task { await connect.run("connect_sheet", ["choice": .string(choice)]) }
    }

    private var word: String { sheet?.group == "team" ? "team" : "family" }

    private var dialogTitle: String {
        guard let sheet else { return "" }
        switch sheet.kind {
        case "revoke": return sheet.this == true ? "Remove This Mac?" : "Remove \(sheet.name ?? "")?"
        case "forget_removed": return "Remove This Mac?"
        case "remove_member": return sheet.leave == true ? "Leave the \(word)?" : "Remove \(sheet.name ?? "")?"
        case "delete": return "Delete Your Connect Account?"
        case "members_first": return "Remove the Members First"
        default: return ""
        }
    }

    private var dialogButton: String {
        switch sheet?.kind {
        case "remove_member": sheet?.leave == true ? "Leave" : "Remove"
        case "delete": "Delete"
        case "forget_removed": "Remove"
        default: "Remove"
        }
    }

    private var dialogMessage: String {
        guard let sheet else { return "" }
        switch sheet.kind {
        case "revoke":
            if sheet.this == true {
                return "This Mac leaves your Apassy Connect account, and its key is deleted. To come back, add it from another device."
            }
            return "It leaves your Apassy Connect account and every vault copy there. Its vaults stay on it.\n\n\(sheet.detail ?? "")"
        case "forget_removed":
            return "The Connect key and the account file of this Mac are deleted, and the vault copies of the account stop syncing on this Mac. To come back, add it from another device."
        case "remove_member":
            let name = sheet.name ?? ""
            return sheet.leave == true
                ? "You leave the \(word) and its shared vaults. Your Connect account stays, without a plan."
                : "\(name) leaves your \(word) and its shared vaults. \(name) keeps an Apassy Connect account without a plan."
        case "delete":
            return "The plan ends now, and every vault copy, device, and link of the account is deleted at Connect. Your vaults stay on your devices."
        case "members_first":
            return "Your family or team still has members."
        default:
            return ""
        }
    }
}

/// One sheet of the account flows, with the backend's error of its last step.
private struct ConnectSheetView: View {
    let connect: ConnectModel
    let sheet: ConnectData.Sheet
    let error: String?
    let busy: Bool
    let plans: ConnectData.Plans?

    @State private var failure: String?

    /// The steps with fields: their `SheetButtons` show the error under the fields.
    private var form: Bool {
        ["create", "recover", "join_account", "seats", "join_group"].contains(sheet.kind)
            || (sheet.kind == "invite" && sheet.link == nil)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            content
            if !form, let message = failure ?? error {
                SheetError(text: message)
            }
        }
        .environment(\.sheetFailure, form ? failure ?? error : nil)
        .padding(20)
        .frame(width: sheet.kind == "picker" ? 480 : 440)
    }

    /// "go" with the typed fields; a refusal of the backend shows under the fields.
    private func go(_ fields: [String: JSONValue] = [:], _ choice: String = "go") {
        failure = nil
        Task {
            do {
                try await connect.choose(choice, fields)
            } catch {
                failure = (error as? BackendError)?.message ?? "Apassy did not take it."
            }
        }
    }

    @ViewBuilder
    private var content: some View {
        switch sheet.kind {
        case "create": CreateAccountForm(sheet: sheet, busy: busy, go: { go($0) }, cancel: { go([:], "cancel") })
        case "recovery": RecoveryCodeView(connect: connect, sheet: sheet)
        case "recover": RecoverForm(sheet: sheet, busy: busy, go: { go($0) }, cancel: { go([:], "cancel") })
        case "picker": PlanPicker(sheet: sheet, plans: plans, busy: busy, failed: error != nil && !busy,
                                  go: { go($0) }, choose: { go([:], $0) })
        case "waiting": WaitingView(stopped: sheet.stopped == true, choose: { go([:], $0) })
        case "active":
            ResultView(title: sheet.title ?? "", lines: (sheet.line ?? "").components(separatedBy: "\n")) { go([:], "done") }
        case "joined":
            ResultView(title: "This Mac Is Added", lines: []) { go([:], "done") }
        case "join_sent":
            let owner = sheet.ownerName ?? ""
            ResultView(title: "Request Sent to \(owner)", lines: ["\(owner) confirms you, then their plan covers you."]) { go([:], "done") }
        case "device_added": DeviceAddedView(sheet: sheet, choose: { go([:], $0) })
        case "add_device": AddDeviceView(connect: connect, sheet: sheet, choose: { go([:], $0) })
        case "words": WordsView(sheet: sheet, busy: busy, choose: { go([:], $0) })
        case "join_account": JoinAccountForm(busy: busy, go: { go($0) }, cancel: { go([:], "cancel") })
        case "join_waiting": JoinWaitingView(sheet: sheet) { go([:], "cancel") }
        case "invite": InviteView(connect: connect, sheet: sheet, busy: busy, choose: { choice, fields in go(fields, choice) })
        case "seats": SeatsForm(sheet: sheet, busy: busy, go: { go($0) }, cancel: { go([:], "cancel") })
        case "join_group": JoinGroupForm(sheet: sheet, busy: busy, go: { go($0) }, cancel: { go([:], "cancel") })
        default:
            Text("Apassy shows a step that this window does not know yet.")
            HStack { Spacer(); Button("Close") { go([:], "cancel") }.keyboardShortcut(.cancelAction) }
        }
    }
}

// MARK: Pieces

/// The title and the lead of a sheet: every sheet of Settings and the start screens
/// opens with it, then its content, an error under the fields, and `SheetButtons`.
struct SheetHead: View {
    let title: String
    var lead: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title).font(.title3.weight(.semibold))
            if let lead {
                Text(lead).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

extension EnvironmentValues {
    /// The refusal of the sheet's last step: `SheetButtons` shows it above the buttons,
    /// under the fields.
    @Entry var sheetFailure: String?
}

/// Cancel and the main button (Return and Escape); a spinner while the step runs, and the
/// sheet's error above them.
struct SheetButtons: View {
    @Environment(\.sheetFailure) private var failure
    let label: String
    var enabled = true
    var busy = false
    var cancelLabel = "Cancel"
    let go: () -> Void
    let cancel: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            if let failure {
                SheetError(text: failure)
            }
            HStack {
                if busy { ProgressView().controlSize(.small) }
                Spacer()
                Button(cancelLabel, action: cancel).keyboardShortcut(.cancelAction)
                Button(label, action: go)
                    .keyboardShortcut(.defaultAction)
                    .buttonStyle(.borderedProminent)
                    .disabled(!enabled || busy)
            }
        }
    }
}

/// The error of a sheet, in red with a symbol: never by color only.
struct SheetError: View {
    let text: String

    var body: some View {
        Label(text, systemImage: "exclamationmark.triangle.fill")
            .foregroundStyle(.red)
            .fixedSize(horizontal: false, vertical: true)
    }
}

extension View {
    /// A grouped form inside a sheet: as tall as its rows, its groups in line with the
    /// sheet's title.
    func sheetForm() -> some View {
        formStyle(.grouped)
            .scrollDisabled(true)
            .fixedSize(horizontal: false, vertical: true)
            // A grouped form insets its groups by 20 points: the sheet has its own margin.
            .padding(.horizontal, -20)
            .padding(.vertical, -12)
    }
}

/// "Expires in 9:41" by the second, then "The code expired.": the code sheets of Settings.
struct ExpiryRow: View {
    let expires: Date

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { context in
            if context.date >= expires {
                Label("The code expired.", systemImage: "clock.badge.exclamationmark")
                    .foregroundStyle(.orange)
            } else {
                LabeledContent("Expires in") {
                    Text(timerInterval: context.date...expires, countsDown: true)
                        .monospacedDigit()
                }
            }
        }
    }
}

/// The six safety words, large, in two rows of three, in one box: text to compare, not
/// six tiles that look like buttons.
struct SafetyWords: View {
    let words: String

    var body: some View {
        let list = words.split(separator: " ").map(String.init)
        GroupBox {
            LazyVGrid(columns: Array(repeating: GridItem(.flexible()), count: 3), spacing: 10) {
                ForEach(Array(list.enumerated()), id: \.offset) { _, word in
                    Text(word).font(.title3.monospaced().weight(.medium))
                }
            }
            .padding(.vertical, 6)
        }
        .accessibilityElement(children: .combine)
    }
}

private struct ResultView: View {
    let title: String
    let lines: [String]
    let done: () -> Void

    var body: some View {
        VStack(spacing: 10) {
            Image(systemName: "checkmark.circle.fill")
                .font(.largeTitle).imageScale(.large)
                .foregroundStyle(.green)
                .accessibilityHidden(true)
            Text(title).font(.title3.weight(.semibold))
            ForEach(lines.filter { !$0.isEmpty }, id: \.self) { line in
                Text(line).multilineTextAlignment(.center).foregroundStyle(.secondary)
            }
            HStack {
                Spacer()
                Button("Done", action: done).keyboardShortcut(.defaultAction).buttonStyle(.borderedProminent)
            }
        }
        .frame(maxWidth: .infinity)
        .closesOnEscape(done)
    }
}

// MARK: The account

private struct CreateAccountForm: View {
    let sheet: ConnectData.Sheet
    let busy: Bool
    let go: ([String: JSONValue]) -> Void
    let cancel: () -> Void

    @State private var name = ""
    @State private var device = ""
    @FocusState private var focused: Bool

    var body: some View {
        SheetHead(title: "Create an Apassy Connect Account", lead: "No password or email needed. You choose a plan later.")
        Form {
            Section {
                TextField("Your name", text: $name, prompt: Text("Required"))
                    .textContentType(.name)
                    .focused($focused)
                TextField("This Mac", text: $device, prompt: Text("MacBook Pro"))
            } footer: {
                Text("Members of your family or team see this name.")
            }
        }
        .sheetForm()
        .onAppear { focused = true }
        SheetButtons(label: "Create Account", enabled: !name.trimmed.isEmpty && !device.trimmed.isEmpty, busy: busy,
                     go: { go(["name": .string(name), "device_name": .string(device)]) }, cancel: cancel)
            .onAppear {
                name = sheet.name ?? ""
                device = sheet.deviceName ?? ""
            }
    }
}

/// The recovery code, shown once: its words come from `connect_code` into this view only.
private struct RecoveryCodeView: View {
    @Environment(AppModel.self) private var app
    let connect: ConnectModel
    let sheet: ConnectData.Sheet

    @State private var words: [String] = []

    private struct Code: Decodable, Sendable {
        var words: [String]
    }

    var body: some View {
        SheetHead(title: "Save Your Recovery Code",
                  lead: "It recovers the account if every device is lost. Shown once. Save it and the account ID in another password manager.")
        if sheet.unrecorded == true {
            Label("This Mac could not record the new code. It works: save it now.", systemImage: "exclamationmark.triangle.fill")
                .foregroundStyle(.orange)
        }
        LabeledContent("Account ID") {
            Text(sheet.accountId ?? "").font(.body.monospaced()).textSelection(.enabled)
        }
        GroupBox {
            Grid(alignment: .leading, horizontalSpacing: 16, verticalSpacing: 6) {
                ForEach(0..<4, id: \.self) { row in
                    GridRow {
                        ForEach(0..<4, id: \.self) { column in
                            let index = row * 4 + column
                            if index < words.count {
                                HStack(spacing: 6) {
                                    Text("\(index + 1)").foregroundStyle(.tertiary).frame(width: 18, alignment: .trailing)
                                    Text(words[index])
                                }
                                .font(.body.monospaced())
                            }
                        }
                    }
                }
            }
            .padding(6)
            .frame(maxWidth: .infinity)
        }
        .accessibilityElement(children: .combine)
        HStack {
            Button("Copy") { Task { await connect.copy("recovery") } }
                .help("Copy the account ID and the code. The clipboard clears in 2 minutes.")
            Spacer()
            Button("I Saved It") { Task { try? await connect.choose("done") } }
                .keyboardShortcut(.defaultAction)
                .buttonStyle(.borderedProminent)
        }
        .interactiveDismissDisabled()
        .task {
            words = (try? await app.call("connect_code", as: Code.self))?.words ?? []
        }
        .onDisappear { words = [] }
    }
}

private struct RecoverForm: View {
    let sheet: ConnectData.Sheet
    let busy: Bool
    let go: ([String: JSONValue]) -> Void
    let cancel: () -> Void

    @State private var accountID = ""
    @State private var code = ""
    @State private var device = ""
    @FocusState private var focused: Bool

    var body: some View {
        SheetHead(title: "Recover an Account", lead: "Use this only if no device of the account is left. The plan stays.")
        Form {
            Section {
                LabeledContent("Account ID") {
                    TextField("Account ID", text: $accountID, prompt: Text("acc_…"))
                        .font(.body.monospaced())
                        .labelsHidden()
                        .multilineTextAlignment(.trailing)
                        .focused($focused)
                }
                LabeledContent("Recovery code") {
                    TextEditor(text: $code)
                        .scrollContentBackground(.hidden)
                        .font(.body.monospaced())
                        .frame(height: 60)
                        .accessibilityLabel("Recovery code, the 16 words")
                }
                TextField("This Mac", text: $device, prompt: Text("MacBook Pro"))
            } footer: {
                Text("The vault copies at Apassy Connect are deleted; the vaults on your devices stay.")
            }
        }
        .sheetForm()
        SheetButtons(label: "Recover", enabled: !code.trimmed.isEmpty && !device.trimmed.isEmpty, busy: busy, go: {
            go(["account_id": .string(accountID), "code": .string(code), "device_name": .string(device)])
        }, cancel: {
            code = ""
            cancel()
        })
        .onAppear {
            accountID = sheet.accountId ?? ""
            device = sheet.deviceName ?? ""
            focused = true
        }
        .onDisappear { code = "" }
    }
}

private struct PlanPicker: View {
    let sheet: ConnectData.Sheet
    let plans: ConnectData.Plans?
    let busy: Bool
    let failed: Bool
    let go: ([String: JSONValue]) -> Void
    let choose: (String) -> Void

    @State private var plan = "personal"
    @State private var interval = "month"
    @State private var count: UInt64 = 1

    private var offer: ConnectData.Offer? { plans?.offers.first { $0.plan == plan } }

    var body: some View {
        SheetHead(title: "Choose a Plan")
        Picker("Billing", selection: $interval) {
            Text("Monthly").tag("month")
            Text("Yearly").tag("year")
        }
        .pickerStyle(.segmented)
        .labelsHidden()
        .fixedSize()
        .frame(maxWidth: .infinity)
        if let plans {
            Form {
                Section {
                    Picker("Plan", selection: $plan) {
                        ForEach(plans.offers.filter { $0.price(interval) != nil }) { offer in
                            if let price = offer.price(interval) {
                                HStack {
                                    VStack(alignment: .leading, spacing: 1) {
                                        Text(offer.name)
                                        Text(price.line).font(.caption).foregroundStyle(.secondary)
                                    }
                                    Spacer()
                                    VStack(alignment: .trailing, spacing: 1) {
                                        Text(price.text).fontWeight(.semibold)
                                        Text(price.unit).font(.caption).foregroundStyle(.secondary)
                                    }
                                }
                                .tag(offer.plan)
                            }
                        }
                    }
                    .pickerStyle(.radioGroup)
                    .labelsHidden()
                }
                Section {
                    if let offer, offer.counted {
                        // The value and its stepper on the trailing side, as in System Settings.
                        LabeledContent(offer.unitLabel) {
                            HStack {
                                Text("\(count)").monospacedDigit()
                                Stepper(offer.unitLabel, value: $count, in: 1...offer.max).labelsHidden()
                            }
                        }
                    }
                    LabeledContent {
                        Text(total).fontWeight(.semibold)
                    } label: {
                        Text("Total").fontWeight(.semibold)
                    }
                }
            }
            .sheetForm()
            .onChange(of: plan) { _, _ in
                count = offer.map { $0.counted ? Swift.max($0.included, 1) : 1 } ?? 1
            }
        } else {
            HStack(spacing: 8) {
                if failed {
                    Text("The prices did not load.")
                } else {
                    ProgressView().controlSize(.small)
                    Text("Loading prices…").foregroundStyle(.secondary)
                }
            }
            .frame(maxWidth: .infinity, minHeight: 80)
        }
        Text("VAT included. Apassy never sees your card.").font(.callout).foregroundStyle(.secondary)
        HStack {
            if plans == nil && failed {
                Button("Try Again") { choose("try_again") }
            }
            if busy { ProgressView().controlSize(.small) }
            Spacer()
            Button("Cancel") { choose("cancel") }.keyboardShortcut(.cancelAction)
            Button("Continue to Payment…") {
                go(["plan": .string(plan), "interval": .string(interval), "count": .number(Double(count))])
            }
            .keyboardShortcut(.defaultAction)
            .buttonStyle(.borderedProminent)
            .disabled(busy || offer?.total(interval, count) == nil)
        }
        .onAppear {
            plan = sheet.plan ?? "personal"
            interval = sheet.interval ?? "month"
            count = sheet.count ?? 1
        }
    }

    private var total: String {
        guard let plans, let offer, let cents = offer.total(interval, count) else { return "" }
        return "\(Self.money(plans.currency, cents)) \(interval == "year" ? "a year" : "a month")"
    }

    /// An amount in cents as the prices of Connect show it (`connect::money`): "€5", "€5.50", "CHF 3".
    static func money(_ currency: String, _ cents: UInt64) -> String {
        let sign = switch currency.lowercased() {
        case "eur": "€"
        case "usd": "$"
        case "gbp": "£"
        default: currency.uppercased() + " "
        }
        return cents % 100 == 0 ? "\(sign)\(cents / 100)" : String(format: "%@%llu.%02llu", sign, cents / 100, cents % 100)
    }
}

private struct WaitingView: View {
    let stopped: Bool
    let choose: (String) -> Void

    var body: some View {
        SheetHead(title: "Finish in Your Browser",
                  lead: stopped ? "Stopped waiting. If you paid, the plan shows here soon." : "Pay in your browser. This sheet closes when the plan is active.")
        if !stopped {
            HStack(spacing: 8) {
                ProgressView().controlSize(.small)
                Text("Waiting for Connect…").foregroundStyle(.secondary)
            }
            .frame(maxWidth: .infinity)
        }
        HStack {
            Button(stopped ? "Check Again" : "Open Page Again") { choose(stopped ? "check_again" : "open_again") }
            Spacer()
            // "Close", not "Cancel": closing does not cancel a payment in the browser.
            Button("Close") { choose("cancel") }
                .keyboardShortcut(.defaultAction)
                .buttonStyle(.borderedProminent)
        }
        .closesOnEscape { choose("cancel") }
    }
}

// MARK: Devices

private func kindName(_ platform: String?) -> String {
    switch platform {
    case "iphone": "iPhone"
    case "linux": "Linux node"
    default: "Mac"
    }
}

/// "Add a Device…": the code for the other device, as text and as a QR code. Its value
/// comes from `connect_code` into this view only.
private struct AddDeviceView: View {
    @Environment(AppModel.self) private var app
    let connect: ConnectModel
    let sheet: ConnectData.Sheet
    let choose: (String) -> Void

    @State private var code = ""
    @State private var expires = Date.distantFuture

    private struct Code: Decodable, Sendable {
        var code: String
    }

    var body: some View {
        SheetHead(title: "Add a Device",
                  lead: "On the other device, open Apassy and choose Add This Mac… in Settings › Connect, then paste this code, or scan it with the iPhone app.")
        // Laid out as the Share Code sheet: a centered column grew wider than the sheet
        // and clipped the lead.
        TimelineView(.periodic(from: .now, by: 1)) { context in
            let expired = context.date >= expires
            VStack(alignment: .leading, spacing: 12) {
                if !code.isEmpty, !expired {
                    QRCodeView(text: code, side: 150).frame(maxWidth: .infinity)
                }
                Form {
                    LabeledContent("Code") {
                        HStack {
                            Text(sheet.shown ?? "").font(.body.monospaced()).lineLimit(1)
                            Button("Copy") { Task { await connect.copy("code") } }
                                .disabled(expired)
                                .help("Copy the code. The clipboard clears in 2 minutes.")
                        }
                    }
                    ExpiryRow(expires: expires)
                }
                .sheetForm()
                HStack(spacing: 8) {
                    if expired {
                        Button("New Code") { choose("try_again") }
                    } else {
                        ProgressView().controlSize(.small)
                        Text("Waiting for the other device…").foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button("Cancel") { choose("cancel") }.keyboardShortcut(.cancelAction)
                }
            }
        }
        .task(id: sheet.shown) {
            expires = Date.now.addingTimeInterval(TimeInterval(sheet.secondsLeft ?? 0))
            code = (try? await app.call("connect_code", as: Code.self))?.code ?? ""
        }
        .onDisappear { code = "" }
    }
}

private struct WordsView: View {
    let sheet: ConnectData.Sheet
    let busy: Bool
    let choose: (String) -> Void

    var body: some View {
        let name = sheet.deviceName ?? ""
        SheetHead(title: "Add “\(name)”?",
                  lead: "The \(kindName(sheet.platform)) “\(name)” asks to join your Apassy Connect account. Confirm only if it shows these six words.")
        SafetyWords(words: sheet.words ?? "")
        // The refusal on the leading side, apart from Confirm, as in Settings › Devices.
        HStack {
            Button("Refuse", role: .destructive) { choose("refuse") }
                .disabled(busy)
            Spacer()
            if busy { ProgressView().controlSize(.small) }
            Button("Confirm") { choose("go") }
                .keyboardShortcut(.defaultAction)
                .buttonStyle(.borderedProminent)
                .disabled(busy)
        }
    }
}

private struct DeviceAddedView: View {
    let sheet: ConnectData.Sheet
    let choose: (String) -> Void

    var body: some View {
        VStack(spacing: 10) {
            Image(systemName: "checkmark.circle.fill").font(.largeTitle).imageScale(.large).foregroundStyle(.green)
                .accessibilityHidden(true)
            Text("“\(sheet.name ?? "")” Is Added").font(.title3.weight(.semibold))
            Text("The \(kindName(sheet.platform)) is a device of your Apassy Connect account.")
                .foregroundStyle(.secondary).multilineTextAlignment(.center)
            if sheet.offerSync == true {
                Text("Turn on sync so that this vault reaches it too.").foregroundStyle(.secondary)
            }
            HStack {
                Spacer()
                if sheet.offerSync == true {
                    Button("Done") { choose("done") }
                    Button("Turn On Sync") { choose("turn_on_sync") }
                        .keyboardShortcut(.defaultAction).buttonStyle(.borderedProminent)
                } else {
                    Button("Done") { choose("done") }
                        .keyboardShortcut(.defaultAction).buttonStyle(.borderedProminent)
                }
            }
        }
        .frame(maxWidth: .infinity)
        // Escape is Done, never Turn On Sync.
        .closesOnEscape { choose("done") }
    }
}

/// "Add This Mac…": the code of Add a Device… from another device of the account.
struct JoinAccountForm: View {
    let busy: Bool
    let go: ([String: JSONValue]) -> Void
    let cancel: () -> Void

    @State private var code = ""
    @FocusState private var focused: Bool

    var body: some View {
        SheetHead(title: "Add This Mac to an Account",
                  lead: "On another device of the account, choose Add a Device… in Settings › Devices, then paste its code here.")
        TextField("Code", text: $code, prompt: Text("apassy_alk_…"))
            .textFieldStyle(.roundedBorder)
            .font(.body.monospaced())
            .textContentType(.oneTimeCode)
            .focused($focused)
            .onSubmit(submit)
        SheetButtons(label: "Continue", enabled: !code.trimmed.isEmpty, busy: busy, go: submit, cancel: {
            code = ""
            cancel()
        })
        .onAppear { focused = true }
        .onDisappear { code = "" }
    }

    private func submit() {
        guard !code.trimmed.isEmpty else { return }
        let typed = code
        go(["code": .string(typed)])
    }
}

struct JoinWaitingView: View {
    let sheet: ConnectData.Sheet
    let cancel: () -> Void

    var body: some View {
        let confirmer = sheet.confirmer ?? ""
        if (sheet.words ?? "").isEmpty {
            SheetHead(title: "Finishing the Join…", lead: "\(confirmer) confirmed this Mac earlier. Apassy finishes the join.")
        } else {
            SheetHead(title: "Waiting for \(confirmer)…", lead: "Confirm on \(confirmer) only if it shows these words.")
            SafetyWords(words: sheet.words ?? "")
        }
        if let note = sheet.note {
            Label(note, systemImage: "info.circle").font(.callout).foregroundStyle(.secondary)
        }
        HStack {
            ProgressView().controlSize(.small)
            Text("Waiting…").foregroundStyle(.secondary)
            Spacer()
            Button("Cancel", action: cancel).keyboardShortcut(.cancelAction)
        }
    }
}

// MARK: The family or team

private struct InviteView: View {
    let connect: ConnectModel
    let sheet: ConnectData.Sheet
    let busy: Bool
    let choose: (String, [String: JSONValue]) -> Void

    @State private var role = "member"

    var body: some View {
        SheetHead(title: sheet.group == "team" ? "Invite to Your Team" : "Invite to Your Family",
                  lead: sheet.link == nil
                      ? "Apassy makes a link for one person. It works once, and you confirm the person here."
                      : "Send this link to the person. It works once. You confirm them here.")
        if let link = sheet.link {
            Form {
                LabeledContent("Link") {
                    HStack {
                        Text(link).font(.body.monospaced()).lineLimit(1).truncationMode(.middle)
                        Button("Copy") { Task { await connect.copy("invite") } }
                            .help("Copy the link. The clipboard clears in 2 minutes.")
                    }
                }
                LabeledContent("Expires", value: sheet.expires ?? "")
            }
            .sheetForm()
            HStack {
                Spacer()
                Button("Done") { choose("done", [:]) }.keyboardShortcut(.defaultAction).buttonStyle(.borderedProminent)
            }
            .closesOnEscape { choose("done", [:]) }
        } else {
            if sheet.chooseRole == true {
                Picker("Role", selection: $role) {
                    Text("Member").tag("member")
                    Text("Admin").tag("admin")
                }
                .pickerStyle(.segmented)
                Text("Admins manage members; only you change the seats and billing.")
                    .font(.callout).foregroundStyle(.secondary)
            } else if busy {
                HStack(spacing: 8) {
                    ProgressView().controlSize(.small)
                    Text("Apassy makes the link…").foregroundStyle(.secondary)
                }
            }
            SheetButtons(label: "Create Link", busy: busy, go: { choose("go", ["role": .string(role)]) }, cancel: { choose("cancel", [:]) })
        }
    }
}

private struct SeatsForm: View {
    let sheet: ConnectData.Sheet
    let busy: Bool
    let go: ([String: JSONValue]) -> Void
    let cancel: () -> Void

    @State private var quantity: UInt64 = 1

    var body: some View {
        let team = sheet.group == "team"
        SheetHead(title: team ? "Seats in Your Team" : "People in Your Family", lead: sheet.lead)
        Form {
            Section {
                LabeledContent(team ? "Seats" : "People") {
                    HStack {
                        Text("\(quantity)").monospacedDigit()
                        Stepper(team ? "Seats" : "People", value: $quantity, in: 1...(sheet.max ?? 1000)).labelsHidden()
                    }
                }
            } footer: {
                Text("Stripe charges or credits the difference for the rest of the period.")
            }
        }
        .sheetForm()
        SheetButtons(label: "Change", busy: busy, go: {
            go(["quantity": .number(Double(quantity)), "group": .string(sheet.group ?? "")])
        }, cancel: cancel)
        .onAppear { quantity = sheet.quantity ?? 1 }
    }
}

private struct JoinGroupForm: View {
    let sheet: ConnectData.Sheet
    let busy: Bool
    let go: ([String: JSONValue]) -> Void
    let cancel: () -> Void

    @State private var link = ""
    @FocusState private var focused: Bool

    var body: some View {
        SheetHead(title: "Join a Family or Team", lead: "Paste the invite link that the organizer sent you.")
        TextField("Invite link", text: $link, prompt: Text(verbatim: "https://apassy.wyderka.cc/connect/join#…"))
            .textFieldStyle(.roundedBorder)
            .font(.body.monospaced())
            .focused($focused)
            .onAppear { focused = true }
        if sheet.refused == true {
            Text("This account has a plan or another family or team. Cancel or leave it first.")
                .foregroundStyle(.red)
        }
        SheetButtons(label: "Join", enabled: !link.trimmed.isEmpty, busy: busy, go: { go(["link": .string(link)]) }, cancel: {
            link = ""
            cancel()
        })
        .onDisappear { link = "" }
    }
}

// MARK: Shared Vaults

extension View {
    func shareSheets(connect: ConnectModel, data: ConnectData) -> some View {
        modifier(ShareSheets(connect: connect, sheet: data.shareSheet, busy: data.share?.busy ?? false, error: data.share?.error))
    }
}

private struct ShareSheets: ViewModifier {
    let connect: ConnectModel
    let sheet: ConnectData.ShareSheet?
    let busy: Bool
    let error: String?

    func body(content: Content) -> some View {
        content
            .sheet(item: Binding(get: {
                sheet.flatMap { $0.kind == "end" ? nil : SheetID(id: $0.kind) }
            }, set: { new in
                if new == nil, let open = connect.data?.shareSheet, open.kind != "end" {
                    choose("cancel")
                }
            })) { _ in
                if let sheet {
                    ShareSheetView(connect: connect, sheet: sheet, busy: busy, error: error).scrollContentBackground(.hidden)
                }
            }
            .confirmationDialog(endTitle, isPresented: Binding(get: { sheet?.kind == "end" }, set: { _ in }), titleVisibility: .visible) {
                Button(sheet?.leave == true ? "Leave" : "Stop Sharing", role: .destructive) { choose("go") }
                Button("Cancel", role: .cancel) { choose("cancel") }
            } message: {
                Text(sheet?.leave == true
                     ? "This device stops syncing the shared copy. The vault stays here, and the other person keeps theirs."
                     : "Their devices stop syncing this vault. The copies that they have stay with them.")
            }
    }

    private var endTitle: String {
        sheet?.leave == true ? "Leave This Shared Vault?" : "Stop Sharing with \(sheet?.name ?? "")?"
    }

    private func choose(_ choice: String) {
        Task { await connect.run("connect_share_sheet", ["choice": .string(choice)]) }
    }
}

private struct ShareSheetView: View {
    @Environment(AppModel.self) private var app
    let connect: ConnectModel
    let sheet: ConnectData.ShareSheet
    let busy: Bool
    let error: String?

    @State private var chosen: String?
    @State private var code = ""
    @State private var shown = ""
    @State private var failure: String?
    @FocusState private var focused: Bool

    private struct Code: Decodable, Sendable {
        var code: String
    }

    /// The steps with `SheetButtons`: the error shows above them.
    private var form: Bool { ["pick", "paste"].contains(sheet.kind) }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            content
            if !form, let message = failure ?? error {
                SheetError(text: message)
            }
        }
        .environment(\.sheetFailure, form ? failure ?? error : nil)
        .padding(20)
        .frame(width: 440)
    }

    private func choose(_ choice: String, _ fields: [String: JSONValue] = [:]) {
        failure = nil
        Task {
            do {
                try await connect.attempt("connect_share_sheet", fields.merging(["choice": .string(choice)]) { $1 })
            } catch {
                failure = (error as? BackendError)?.message ?? "Apassy did not take it."
            }
        }
    }

    @ViewBuilder
    private var content: some View {
        switch sheet.kind {
        case "pick":
            let people = sheet.people ?? []
            SheetHead(title: "Share a Vault: \(sheet.vault ?? "")", lead: "They need the vault's passphrase to open it.")
            if people.isEmpty {
                Text("No other active member yet. Invite someone first.")
            } else {
                Picker("Person", selection: $chosen) {
                    ForEach(people, id: \.account) { person in
                        Text(person.name).tag(Optional(person.account))
                    }
                }
                .pickerStyle(.radioGroup)
                .labelsHidden()
            }
            SheetButtons(label: "Continue", enabled: chosen != nil, busy: busy, go: {
                choose("go", ["account": .string(chosen ?? "")])
            }, cancel: { choose("cancel") })
            .onAppear {
                if let index = sheet.chosen, index < people.count { chosen = people[index].account }
            }
        case "code":
            let expires = sheet.expiresAt.map { Date(timeIntervalSince1970: TimeInterval($0)) } ?? .distantFuture
            SheetHead(title: "Share Code", lead: sheet.lead)
            TimelineView(.periodic(from: .now, by: 1)) { context in
                let expired = context.date >= expires
                VStack(alignment: .leading, spacing: 12) {
                    if !shown.isEmpty, !expired {
                        QRCodeView(text: shown, side: 150).frame(maxWidth: .infinity)
                    }
                    Form {
                        LabeledContent("Code") {
                            HStack {
                                Text(shown.isEmpty ? "" : String(shown.prefix(26)) + "…").font(.body.monospaced()).lineLimit(1)
                                Button("Copy") { Task { await connect.copy("share_code") } }
                                    .disabled(expired)
                                    .help("Copy the code. The clipboard clears in 2 minutes.")
                            }
                        }
                        if sheet.expiresAt != nil {
                            ExpiryRow(expires: expires)
                        }
                    }
                    .sheetForm()
                    HStack(spacing: 8) {
                        if !expired {
                            ProgressView().controlSize(.small)
                            Text("Waiting for the other person…").foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button("Cancel") { choose("cancel") }.keyboardShortcut(.cancelAction)
                    }
                }
            }
            .task {
                shown = (try? await app.call("connect_code", as: Code.self))?.code ?? ""
            }
            .onDisappear { shown = "" }
        case "confirm", "match":
            SheetHead(title: "Compare the Words", lead: sheet.lead)
            SafetyWords(words: sheet.words ?? "")
            HStack {
                Button(sheet.kind == "confirm" ? "Refuse" : "The Words Differ", role: .destructive) { choose("differ") }
                Spacer()
                if busy { ProgressView().controlSize(.small) }
                Button(sheet.kind == "confirm" ? "Confirm" : "The Words Match") { choose("go") }
                    .keyboardShortcut(.defaultAction)
                    .buttonStyle(.borderedProminent)
                    .disabled(busy)
            }
        case "paste":
            SheetHead(title: "Accept a Shared Vault", lead: "Paste the code that the other person sent you.")
            TextField("Code", text: $code, prompt: Text("apassy_shr_…"))
                .textFieldStyle(.roundedBorder)
                .font(.body.monospaced())
                .textContentType(.oneTimeCode)
                .focused($focused)
                .onAppear { focused = true }
            SheetButtons(label: "Continue", enabled: !code.trimmed.isEmpty, busy: busy, go: {
                choose("go", ["code": .string(code)])
            }, cancel: {
                code = ""
                choose("cancel")
            })
            .onDisappear { code = "" }
        case "done":
            ResultView(title: sheet.title ?? "", lines: [sheet.line ?? ""]) { choose("done") }
        default:
            HStack { Spacer(); Button("Close") { choose("cancel") }.keyboardShortcut(.cancelAction) }
        }
    }
}

// MARK: The download of a vault store

extension View {
    /// The download of a shared vault ("Open…" of Shared Vaults): its progress, then the
    /// passphrase of the copy.
    func storeSheet(connect: ConnectModel, store: StoreJoin?, error: String?) -> some View {
        sheet(isPresented: Binding(get: { store != nil }, set: { shown in
            if !shown { Task { await connect.run("connect_store_cancel") } }
        })) {
            VStack(alignment: .leading, spacing: 14) {
                SheetHead(title: (store?.team ?? "").isEmpty ? "Open Shared Vault" : "Open “\(store?.team ?? "")”")
                if let store {
                    StoreJoinView(connect: connect, store: store, error: error, cancel: {
                        Task { await connect.run("connect_store_cancel") }
                    })
                }
            }
            .padding(20)
            .frame(width: 440)
        }
    }
}

/// The step of a vault store's download and the owner's part of it: a button for a copy
/// that needs a warning, the passphrase of the copy when it is here.
struct StoreJoinView: View {
    let connect: ConnectModel
    let store: StoreJoin
    let error: String?
    let cancel: () -> Void

    @State private var passphrase = ""
    @State private var name = ""
    @State private var failure: String?
    @State private var working = false
    @FocusState private var focused: Bool

    var body: some View {
        HStack(alignment: .top, spacing: 8) {
            if ["downloading", "opening", "sending", "waiting"].contains(store.kind) {
                ProgressView().controlSize(.small)
            } else {
                Image(systemName: store.tone == "good" ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                    .foregroundStyle(ConnectTone.color(store.tone))
            }
            Text(store.line).fixedSize(horizontal: false, vertical: true)
        }
        if let button = store.button {
            Button(button) {
                Task { await connect.run("connect_store_take", ["what": .string(store.kind)]) }
            }
        }
        if store.kind == "ready" {
            Grid(alignment: .leading, verticalSpacing: 8) {
                GridRow {
                    Text("Vault passphrase").gridColumnAlignment(.trailing)
                    SecureField("Vault passphrase", text: $passphrase, prompt: Text("Required"))
                        .labelsHidden()
                        .focused($focused)
                        .onSubmit(open)
                        .onAppear { focused = true }
                }
                GridRow {
                    Text("Name on this Mac")
                    TextField("Name on this Mac", text: $name, prompt: Text(store.team))
                        .labelsHidden()
                }
            }
            .textFieldStyle(.roundedBorder)
        }
        if let message = failure ?? error {
            Label(message, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.red)
        }
        HStack {
            Spacer()
            if store.kind != "opening" {
                Button("Cancel", action: cancel).keyboardShortcut(.cancelAction)
            }
            if store.kind == "ready" {
                Button("Use This Vault", action: open)
                    .keyboardShortcut(.defaultAction)
                    .buttonStyle(.borderedProminent)
                    .disabled(passphrase.isEmpty || working)
            }
        }
        .onDisappear { passphrase = "" }
    }

    private func open() {
        guard !passphrase.isEmpty, !working else { return }
        working = true
        failure = nil
        let typed = passphrase
        passphrase = ""
        Task {
            do {
                try await connect.attempt("connect_store_open", ["passphrase": .string(typed), "name": .string(name)])
            } catch {
                failure = (error as? BackendError)?.message ?? "The vault did not open."
            }
            working = false
        }
    }
}

extension String {
    var trimmed: String { trimmingCharacters(in: .whitespacesAndNewlines) }
}
