import SwiftUI

/// Settings > Security: Touch ID unlock, the passphrase, how often to confirm, and the
/// auto-lock (`ui::settings::security_section`).
struct SecuritySettingsView: View {
    @Environment(SettingsModel.self) private var settings
    let security: SettingsData.Security

    @State private var settingUpTouchID = false
    @State private var changingPassphrase = false

    var body: some View {
        Form {
            Section {
                Toggle("Unlock with Touch ID", isOn: touchID)
                    .disabled(security.touchId.busy || !(security.touchId.on || security.touchId.canSetUp))
            } footer: {
                HStack(spacing: 6) {
                    if security.touchId.busy { ProgressView().controlSize(.small) }
                    Text(security.touchId.on ? "The passphrase still works. \(security.touchId.note)" : security.touchId.note)
                        .foregroundStyle(security.touchId.warning ? .orange : .secondary)
                }
            }
            Section {
                LabeledContent("Passphrase") {
                    Button("Change Passphrase…") { changingPassphrase = true }
                }
            } footer: {
                Text("Old backups still need the old passphrase.")
            }
            choice("Ask for Touch ID", security.ownerFrequency, method: "owner_frequency",
                   footer: "After you confirm with Touch ID or your passphrase, Apassy doesn’t ask again until this time is up. The time ends when your Mac locks or sleeps.")
            choice("Lock after inactivity", security.autoLock, method: "auto_lock",
                   footer: "Agents can’t use your credentials while the vault is locked.")
        }
        .formStyle(.grouped)
        .sheet(isPresented: $settingUpTouchID) { TouchIDSetupSheet() }
        .sheet(isPresented: $changingPassphrase) { ChangePassphraseSheet() }
        .onAppear {
            if CommandLine.arguments.contains("-ApassyDemoChangePassphrase") { changingPassphrase = true }
        }
    }

    private var touchID: Binding<Bool> {
        Binding {
            security.touchId.on
        } set: { on in
            if on {
                settingUpTouchID = true
            } else {
                Task { await settings.act("touch_id_off") }
            }
        }
    }

    /// A picker whose change goes to the backend; the value shows once it is saved.
    private func choice(_ title: String, _ choice: SettingsData.Choice, method: String, footer: String) -> some View {
        Section {
            Picker(title, selection: Binding {
                choice.value
            } set: { code in
                Task { await settings.act(method, ["policy": .string(code)]) }
            }) {
                ForEach(choice.options, id: \.code) { option in
                    Text(option.label).tag(option.code)
                }
            }
            .disabled(!choice.enabled)
        } footer: {
            VStack(alignment: .leading, spacing: 4) {
                Text(footer)
                if let note = choice.note {
                    Text(note).foregroundStyle(.orange)
                }
            }
        }
    }
}

/// Turn on Touch ID unlock: the passphrase, once.
private struct TouchIDSetupSheet: View {
    @Environment(SettingsModel.self) private var settings
    @Environment(\.dismiss) private var dismiss
    @State private var passphrase = ""
    @State private var failure: String?

    var body: some View {
        Form {
            Section {
                SecureField("Passphrase", text: $passphrase)
                    .onSubmit(submit)
            } header: {
                Text("Turn On Touch ID Unlock")
            } footer: {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Touch ID setup, a restore, and recovery need the passphrase. A fingerprint change turns Touch ID unlock off.")
                    if let failure { Text(failure).foregroundStyle(.red) }
                }
            }
        }
        .formStyle(.grouped)
        .frame(width: 440)
        .fixedSize(horizontal: false, vertical: true)
        .toolbar {
            ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
            ToolbarItem(placement: .confirmationAction) {
                Button("Turn On", action: submit).disabled(passphrase.isEmpty)
            }
        }
    }

    private func submit() {
        guard !passphrase.isEmpty else { return }
        let typed = passphrase
        passphrase = ""
        Task {
            do {
                try await settings.attempt("touch_id_on", ["passphrase": .string(typed)])
                dismiss()
            } catch {
                failure = (error as? BackendError)?.message ?? "Touch ID unlock is still off."
            }
        }
    }
}

/// Change the passphrase: the current one, and the new one twice.
private struct ChangePassphraseSheet: View {
    @Environment(SettingsModel.self) private var settings
    @Environment(\.dismiss) private var dismiss
    @State private var current = ""
    @State private var new = ""
    @State private var repeated = ""
    @State private var failure: String?
    @State private var working = false

    private var ready: Bool { !current.isEmpty && new.count >= 12 && new == repeated && !working }

    var body: some View {
        Form {
            Section {
                SecureField("Current Passphrase", text: $current)
            } header: {
                Text("Change Passphrase")
            } footer: {
                Text("Apassy encrypts the vault file again with the new passphrase. Agent runs that wait for you end.")
            }
            Section {
                SecureField("New Passphrase", text: $new)
                SecureField("Repeat", text: $repeated)
                    .onSubmit(submit)
            } footer: {
                VStack(alignment: .leading, spacing: 4) {
                    Text("12 or more characters. Old backups still need the old passphrase.")
                    if !repeated.isEmpty, new != repeated {
                        Text("The two passphrases are different.").foregroundStyle(.orange)
                    }
                    if let failure { Text(failure).foregroundStyle(.red) }
                }
            }
        }
        .formStyle(.grouped)
        .frame(width: 460)
        .fixedSize(horizontal: false, vertical: true)
        .toolbar {
            ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
            ToolbarItem(placement: .confirmationAction) {
                Button("Change Passphrase", action: submit).disabled(!ready)
            }
        }
    }

    private func submit() {
        guard ready else { return }
        let fields: [String: JSONValue] = ["current": .string(current), "new": .string(new), "repeat": .string(repeated)]
        current = ""
        new = ""
        repeated = ""
        working = true
        Task {
            do {
                try await settings.attempt("change_passphrase", fields)
                dismiss()
            } catch {
                failure = (error as? BackendError)?.message ?? "The passphrase did not change."
            }
            working = false
        }
    }
}
