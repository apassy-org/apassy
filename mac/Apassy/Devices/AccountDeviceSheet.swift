import AppKit
import ApassyMacKit
import CoreImage.CIFilterBuiltins
import SwiftUI

enum AccountDeviceSheetKind: Identifiable {
    case add
    case remove(AccountDevice)

    var id: String {
        switch self {
        case .add: "add"
        case .remove(let device): "remove:\(device.id)"
        }
    }
}

struct AccountDeviceSheet: View {
    let kind: AccountDeviceSheetKind
    let account: any AccountDevices
    let close: () -> Void
    @State private var model = AccountDeviceModel()
    @State private var code = ""
    @State private var qr: CGImage?
    @State private var codeError = false
    @State private var approvedName: String?
    @State private var clipboard = ConcealedClipboard()

    private var flow: AccountFlow? { model.flow(account) }

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { context in
            let expired = flow?.expiresAt.map { Double($0) <= context.date.timeIntervalSince1970 } == true
            DeviceFlowSheet(title: title, icon: "laptop") {
                content(expired: expired)
                if let error = model.error ?? flow?.error?.text ?? attemptError {
                    DeviceFeedback(text: deviceDisplayText(error))
                } else if codeError {
                    DeviceFeedback(text: "Apassy could not show the code. Get a new code.")
                }
            } tray: {
                if let check = account.ownerCheck, model.owns(check, account: account) {
                    DeviceFlowOwnerCheck(check: check, owner: account)
                } else {
                    HStack(spacing: DS.s2) { actions(expired: expired) }
                }
            }
            .onChange(of: expired) { if expired { clearCode() } }
        }
        .task(id: codeAttempt) {
            guard let attempt = codeAttempt else { return }
            do {
                let secret = try await account.secret(attempt, kind: .linkCode)
                let value = try secret.consume { buffer in
                    try JSONDecoder().decode(LinkEnvelope.self, from: Data(buffer)).result.code
                }
                guard !Task.isCancelled, codeAttempt == attempt else { return }
                code = value
                let filter = CIFilter.qrCodeGenerator()
                filter.message = Data(value.utf8)
                if let image = filter.outputImage?.transformed(by: CGAffineTransform(scaleX: 6, y: 6)) {
                    qr = CIContext(options: [.cacheIntermediates: false]).createCGImage(image, from: image.extent)
                }
            } catch {
                if !Task.isCancelled, codeAttempt == attempt { codeError = true }
            }
        }
        .onChange(of: codeAttempt) { if codeAttempt == nil { clearCode() } }
        .onChange(of: account.snapshot?.state) {
            if account.snapshot?.state != "open" { dismiss() }
        }
        .onDisappear {
            clearCode()
            model.close()
        }
        .onAppear { if case .add = kind { model.startLink(using: account) } }
    }

    /// Account errors and check messages belong to this sheet only while its own attempt
    /// is the device flow; an older or other flow never shows here.
    private var attemptError: String? {
        guard flow != nil else { return nil }
        return account.message ?? account.deviceErrorCode.map(deviceError)
    }

    private var title: String {
        // Same question as the account sheet of PR 5.
        if model.paymentWait != nil { return "Stop Waiting for the Payment?" }
        return switch kind {
        case .add: "Add a Mac"
        case .remove(let device): "Remove “\(deviceDisplayText(device.name))”?"
        }
    }

    private var codeAttempt: UInt64? {
        guard flow?.step == "show_code" || flow?.step == "waiting",
              flow?.expiresAt.map({ Double($0) > Date.now.timeIntervalSince1970 }) != false else { return nil }
        return flow?.attempt
    }

    @ViewBuilder private func content(expired: Bool) -> some View {
        if model.paymentWait != nil {
            Text("A payment page is open. Apassy stops waiting for it before this action.")
            Text("If you still pay on that page, your plan appears later.")
                .font(.callout).foregroundStyle(.secondary)
        } else {
            actionContent(expired: expired)
        }
    }

    @ViewBuilder private func actionContent(expired: Bool) -> some View {
        switch kind {
        case .add:
            if expired {
                Text("The code expired.")
            } else if let flow {
                switch flow.step {
                case "show_code", "waiting":
                    Text("On the other Mac, choose Add This Mac to an Account and enter this code.")
                    if !code.isEmpty {
                        HStack(alignment: .top, spacing: DS.s4) {
                            if let qr {
                                Image(qr, scale: 1, label: Text("Code to scan on the other Mac"))
                                    .interpolation(.none).resizable().frame(width: 120, height: 120)
                                    .padding(DS.s2).background(.white, in: RoundedRectangle(cornerRadius: DS.rLg))
                            }
                            Text(code).font(.system(.body, design: .monospaced))
                                .lineLimit(4)
                                .accessibilityLabel("Link code")
                                .accessibilityValue(code)
                        }
                        if let expiresAt = flow.expiresAt {
                            Text("Code expires at \(Date(timeIntervalSince1970: Double(expiresAt)).formatted(date: .omitted, time: .shortened)).")
                                .font(.callout).foregroundStyle(.secondary)
                        }
                    }
                case "compare":
                    if let join = flow.join, let words = flow.words {
                        Text("“\(deviceDisplayText(join.device))” wants to join. Compare the words.")
                        ViewThatFits(in: .horizontal) {
                            Grid(horizontalSpacing: DS.s2, verticalSpacing: DS.s2) {
                                ForEach(Array(stride(from: 0, to: words.count, by: 3)), id: \.self) { start in
                                    GridRow {
                                        ForEach(start..<min(start + 3, words.count), id: \.self) { index in
                                            Text(deviceDisplayText(words[index]))
                                                .font(.system(.callout, design: .monospaced))
                                                .padding(DS.s2)
                                                .background(.quaternary, in: RoundedRectangle(cornerRadius: DS.rLg))
                                        }
                                    }
                                }
                            }
                            Text(words.map { deviceDisplayText($0) }.joined(separator: ", "))
                        }
                        .accessibilityElement(children: .ignore)
                        .accessibilityLabel("Safety words, \(words.map { deviceDisplayText($0) }.joined(separator: ", "))")
                    }
                case "done":
                    Text((approvedName ?? flow.join.map { deviceDisplayText($0.device) })
                        .map { "“\($0)” was added. It can now use your synced vaults." }
                         ?? "The device was added. It can now use your synced vaults.")
                case "failed":
                    if flow.error == nil { Text("Apassy could not add this Mac.") }
                default:
                    ProgressView("Prepare the code…").controlSize(.small)
                }
            } else if model.busy || model.error == nil {
                ProgressView("Prepare the code…").controlSize(.small)
            }
        case .remove:
            Text("It no longer gets updates. The vaults that are already on it stay there.")
            Text("If you lost it, change the passphrase and the important credentials.")
                .font(.callout).foregroundStyle(.secondary)
            if let flow, flow.step == "done" {
                Text("The device was removed.")
            } else if model.busy || (flow != nil && flow?.step != "failed") {
                ProgressView("Remove the device…").controlSize(.small)
            }
        }
    }

    @ViewBuilder private func actions(expired: Bool) -> some View {
        if model.paymentWait != nil {
            Button("Cancel", role: .cancel) {
                model.keepPayment()
                if case .add = kind { dismiss() }
            }
            .keyboardShortcut(.cancelAction)
            PrimaryButton(title: "Stop Waiting for the Payment") {
                Task { await model.closePaymentAndContinue(using: account) }
            }
        } else if flow?.step == "done" {
            PrimaryButton(title: "Done") { dismiss() }
        } else {
            Button("Cancel", role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction)
            switch kind {
            case .add:
                if expired || flow?.step == "failed" || model.error != nil || codeError {
                    Button("New Code") {
                        clearCode()
                        model.close()
                        model.startLink(using: account)
                    }
                } else if let flow, flow.step == "compare", let join = flow.join, flow.words?.count == 6 {
                    Button("Refuse") {
                        clearCode()
                        Task { await account.refuseLink(attempt: flow.attempt, join: join.id) }
                    }
                    PrimaryButton(title: "Words Match") {
                        clearCode()
                        approvedName = deviceDisplayText(join.device)
                        Task { await account.confirmLink(attempt: flow.attempt, join: join.id) }
                    }
                } else if !code.isEmpty {
                    Button("Copy") { copyCode() }
                }
            case .remove(let device):
                if !model.busy, flow == nil || flow?.step == "failed" {
                    Button("Remove", role: .destructive) {
                        model.close()
                        model.startRemoval(device, using: account)
                    }
                    .disabled(account.snapshot?.state != "open")
                }
            }
        }
    }

    private func dismiss() {
        clearCode()
        model.close()
        close()
    }

    private func clearCode() {
        code = ""
        qr = nil
        codeError = false
        clipboard.clear()
    }

    private func deviceError(_ code: String) -> String {
        switch code {
        case "expired": "The code expired."
        case "changed": "The device request changed. Try again."
        case "network", "unreachable": "Apassy Connect cannot be reached."
        case "cancelled": "The operation stopped."
        default: "Apassy could not complete the request."
        }
    }

    private func copyCode() {
        clipboard.copy(code)
    }

    private struct LinkEnvelope: Decodable {
        struct Result: Decodable { let code: String }
        let result: Result
    }
}
