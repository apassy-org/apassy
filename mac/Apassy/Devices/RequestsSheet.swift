import ApassyMacKit
import SwiftUI

/// One step of the requests that needs the owner: what it changes, then the owner check.
struct RequestsSheet: View {
    let step: DeviceRequestsModel.Step
    let model: DeviceRequestsModel
    let openAccount: () -> Void

    var body: some View {
        DeviceFlowSheet(title: title, icon: icon) {
            content
            if let failure = model.failure {
                DeviceFeedback(text: RequestsText.failure(failure))
            } else if let message = model.check.message {
                DeviceFeedback(text: message)
            }
        } tray: {
            if let check = model.check.ownerCheck {
                DeviceFlowOwnerCheck(check: check, owner: model.check)
            } else {
                HStack(spacing: DS.s2) { actions }
            }
        }
        .interactiveDismissDisabled(model.isRunning)
    }

    private var title: String {
        switch step {
        case .allow(let ask): "Allow requests on “\(deviceDisplayText(ask.name))”?"
        case .turnOn(let row): "Turn on requests on “\(deviceDisplayText(row.name))”?"
        case .move: "Move requests to Apassy Connect?"
        case .askHere: "Get requests on this Mac?"
        }
    }

    private var icon: String {
        switch step {
        case .allow(let ask): ask.kind.settingsIcon
        case .turnOn(let row): row.kind.settingsIcon
        case .move: "refresh-cw"
        case .askHere: "laptop"
        }
    }

    @ViewBuilder private var content: some View {
        switch step {
        case .allow(let ask):
            Text(RequestsText.scope(ask.kind))
            LabeledContent(ask.kind == .watch ? "Account key of its iPhone" : "Account key") {
                Text(verbatim: deviceDisplayText(ask.fingerprint))
                    .font(.system(.body, design: .monospaced))
                    .textSelection(.enabled)
            }
            Text("Allow it only if you asked for this. The device chose its name; the key identifies it.")
                .font(.callout).foregroundStyle(R9.mut)
        case .turnOn(let row):
            Text(RequestsText.scope(row.kind))
        case .move:
            Text("All your paired devices move together and keep their keys. If one cannot move, none does.")
            Text("For Apple Watch requests, keep Apassy open on the paired iPhone, with the vault unlocked.")
            Text("The Mac that asks must be awake and online. A Mac without its own Connect route also needs this Mac.")
                .font(.callout).foregroundStyle(R9.mut)
        case .askHere:
            Text("Your other Mac holds the requests. Allow this Mac there, in Settings › Devices.")
            Text("Both Macs must sync this vault.").font(.callout).foregroundStyle(R9.mut)
        }
    }

    @ViewBuilder private var actions: some View {
        if model.isRunning {
            ProgressView(model.isCancelling ? "Cancelling…" : "Please wait…").controlSize(.small)
            Spacer(minLength: DS.s2)
            Button("Cancel", role: .cancel) { model.dismiss() }.keyboardShortcut(.cancelAction)
        } else {
            let recovery = model.failure?.requestsRecovery
            Button(recovery == .close ? "Close" : "Cancel", role: .cancel) { model.dismiss() }
                .keyboardShortcut(.cancelAction)
            switch recovery {
            case .close:
                EmptyView()
            case .account:
                DevicePrimaryButton(title: "Go to Account") {
                    model.dismiss()
                    openAccount()
                }
            case .retry:
                run("Try Again")
            case nil:
                if case .allow(let ask) = step {
                    Button("Refuse") {
                        model.dismiss()
                        Task { await model.refuse(ask) }
                    }
                }
                run(action)
            }
        }
    }

    private var action: String {
        switch step {
        case .allow: "Allow"
        case .turnOn: "Turn On"
        case .move: "Move"
        case .askHere: "Ask"
        }
    }

    /// Return does not start it: the step gives a device access.
    private func run(_ title: String) -> some View {
        Button(title) { Task { await model.confirm() } }.buttonStyle(R9PrimaryButtonStyle())
    }
}

extension DeviceKind {
    var settingsIcon: String {
        switch self {
        case .iphone: "smartphone"
        case .watch: "watch"
        case .mac: "laptop"
        case .linux: "hard-drive"
        }
    }
}
