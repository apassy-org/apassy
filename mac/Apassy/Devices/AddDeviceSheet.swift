import ApassyMacKit
import SwiftUI

/// What the owner chose in `AddDeviceSheet`. The pane starts it after the sheet closed.
enum AddDeviceChoice {
    case account(AccountDeviceTarget)
    case pair(PairKind)
    case openAccount
}

/// The one place to add a device. The owner chooses between Apassy Connect and Self-hosted; each
/// side shows only its own devices and words.
struct AddDeviceSheet: View {
    let devices: DevicesSnapshot?
    /// Nil: the account is not read yet.
    let account: AccountSnapshot?
    let accountState: String?
    let choose: (AddDeviceChoice) -> Void
    @Environment(\.dismiss) private var dismiss
    /// Nil: the owner did not choose, so the sheet follows the account.
    @State private var chosen: DeviceSetup?
    @State private var showsWatch = false

    private var setup: DeviceSetup {
        chosen ?? .suggested(account: accountState, devices: devices)
    }

    var body: some View {
        DeviceFlowSheet(title: showsWatch ? "Add an Apple Watch" : "Add a Device", icon: showsWatch ? "watch" : "plus") {
            if showsWatch {
                watch
            } else {
                Picker("Setup", selection: Binding(get: { setup }, set: { chosen = $0 })) {
                    ForEach(DeviceSetup.allCases) { Text($0.title).tag($0) }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .accessibilityLabel("Setup")
                Text(setup.summary).font(.callout).foregroundStyle(R9.mut)
                switch setup {
                case .connect: connect
                case .selfHosted: selfHosted
                }
            }
        } tray: {
            HStack(spacing: DS.s2) {
                if showsWatch {
                    Button("Back") { showsWatch = false }
                    DevicePrimaryButton(title: "Done") { dismiss() }
                } else {
                    Button("Cancel", role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction)
                }
            }
        }
    }

    // MARK: Apassy Connect

    @ViewBuilder private var connect: some View {
        switch accountState {
        case nil:
            ProgressView("Opening your account…").controlSize(.small)
        case "none":
            accountNeeded("Create an account, or add this Mac to one.", button: "Set Up Account…")
        case "open":
            row("iPhone", detail: "Vaults and requests", icon: "smartphone") { start(.account(.iphone)) }
            row("Apple Watch", detail: "Requests only", icon: "watch") { showsWatch = true }
            row("Mac or Linux Computer", detail: "Vaults", icon: "laptop") { start(.account(.computer)) }
        default:
            accountNeeded(account?.stateNotice?.text ?? "The account is not open on this Mac.", button: "Go to Account")
        }
    }

    private func accountNeeded(_ text: String, button: String) -> some View {
        LabeledContent {
            Button(button) { start(.openAccount) }.buttonStyle(R9SecondaryButtonStyle()).fixedSize()
        } label: {
            Text(text).fixedSize(horizontal: false, vertical: true)
        }
    }

    /// The watch has no account. Its iPhone asks for it.
    @ViewBuilder private var watch: some View {
        Text("First add the iPhone of the watch and allow its requests.")
        Text("Then open Apassy on both and turn on requests for the watch on the iPhone.")
        Text("To get requests on the watch, keep Apassy open on that iPhone, with the vault unlocked.")
        Text("The watch shows in Settings › Devices. Choose Allow… there.")
            .font(.callout).foregroundStyle(R9.mut)
    }

    // MARK: Self-hosted

    @ViewBuilder private var selfHosted: some View {
        if let choices = devices?.choices {
            row("iPhone", detail: "Requests, with a code", icon: "smartphone") { start(.pair(.iphone)) }
                .disabled(choices.routes.isEmpty)
            row("Apple Watch", detail: "Requests, with a code from the paired iPhone", icon: "watch") {
                start(.pair(.watch))
            }
            .disabled(!choices.watch)
            if let note = selfHostedNote(choices) {
                Text(note).font(.callout).foregroundStyle(R9.mut).fixedSize(horizontal: false, vertical: true)
            }
        } else {
            ProgressView().controlSize(.small)
        }
    }

    private func selfHostedNote(_ choices: PairChoices) -> String? {
        if choices.routes.isEmpty { return choices.text.map { deviceDisplayText($0) } }
        if !choices.watch { return "An Apple Watch needs an iPhone that is paired through a relay." }
        return choices.macRouteNote
    }

    // MARK: Parts

    private func start(_ choice: AddDeviceChoice) {
        choose(choice)
        dismiss()
    }

    private func row(_ title: String, detail: String, icon: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            AddDeviceRow(title: title, detail: detail, icon: icon)
        }
        .buttonStyle(.plain)
        .accessibilityLabel(title)
        .accessibilityValue(detail)
    }
}

private struct AddDeviceRow: View {
    let title: String
    let detail: String
    let icon: String
    @Environment(\.isEnabled) private var isEnabled

    var body: some View {
        HStack(spacing: DS.s3) {
            Tile(icon: icon, size: 28, tint: R9.mut)
            VStack(alignment: .leading, spacing: DS.s0_5) {
                Text(title)
                Text(detail).font(.callout).foregroundStyle(R9.mut)
            }
            Spacer(minLength: DS.s2)
            Icon(name: "chevron-right", size: DS.signifier).foregroundStyle(R9.mut)
        }
        .padding(DS.s2)
        .background(R9.raised, in: RoundedRectangle(cornerRadius: DS.rLg, style: .continuous))
        .contentShape(Rectangle())
        .opacity(isEnabled ? 1 : 0.5)
    }
}
