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
            // How the vault opens: Touch ID and the passphrase.
            Section {
                Toggle("Unlock with Touch ID", isOn: touchID)
                    .disabled(security.touchId.busy || !(security.touchId.on || security.touchId.canSetUp))
                LabeledContent("Passphrase") {
                    Button("Change Passphrase…") { changingPassphrase = true }
                }
            } footer: {
                HStack(spacing: 6) {
                    if security.touchId.busy { ProgressView().controlSize(.small) }
                    if security.touchId.warning {
                        Label(note, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.orange)
                    } else {
                        Text(note)
                    }
                }
            }
            // When Apassy asks again, and when it locks.
            Section {
                choice("Ask for \(security.touchId.asksFor)",
                       security.ownerFrequency, method: "owner_frequency")
                choice("Lock after inactivity", security.autoLock, method: "auto_lock")
            } footer: {
                VStack(alignment: .leading, spacing: 4) {
                    Text("After you confirm, Apassy doesn’t ask again until this time is up or your Mac locks. Agents can’t use your credentials while the vault is locked.")
                    ForEach([security.ownerFrequency.note, security.autoLock.note].compactMap { $0 }, id: \.self) { note in
                        Label(note, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.orange)
                    }
                }
            }
        }
        .formStyle(.grouped)
        .sheet(isPresented: $settingUpTouchID) { TouchIDSetupSheet().scrollContentBackground(.hidden) }
        .sheet(isPresented: $changingPassphrase) { ChangePassphraseSheet().scrollContentBackground(.hidden) }
        .onAppear {
            if CommandLine.arguments.contains("-ApassyDemoChangePassphrase") { changingPassphrase = true }
            if CommandLine.arguments.contains("-ApassyDemoTouchIDSetup") { settingUpTouchID = true }
        }
    }

    private var note: String {
        security.touchId.on ? "The passphrase still works. \(security.touchId.note)" : security.touchId.note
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
    private func choice(_ title: String, _ choice: SettingsData.Choice, method: String) -> some View {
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
    }
}

/// Turn on Touch ID unlock: the passphrase, once.
private struct TouchIDSetupSheet: View {
    @Environment(SettingsModel.self) private var settings
    @Environment(\.dismiss) private var dismiss
    @State private var passphrase = ""
    @State private var failure: String?
    @State private var working = false
    @FocusState private var focused: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            SheetHead(title: "Turn On Touch ID Unlock", lead: "Type the passphrase once. It still works after Touch ID is on.")
            Form {
                Section {
                    SecureField("Passphrase", text: $passphrase, prompt: Text("Required"))
                        .focused($focused)
                        .onSubmit(submit)
                } footer: {
                    Text("A restore and recovery still need the passphrase. A fingerprint change turns Touch ID unlock off.")
                }
            }
            .sheetForm()
            SheetButtons(label: "Turn On", enabled: !passphrase.isEmpty, busy: working, go: submit, cancel: { dismiss() })
                .environment(\.sheetFailure, failure)
        }
        .padding(20)
        .frame(width: 440)
        .onAppear { focused = true }
    }

    private func submit() {
        guard !passphrase.isEmpty, !working else { return }
        let typed = passphrase
        passphrase = ""
        working = true
        Task {
            do {
                try await settings.attempt("touch_id_on", ["passphrase": .string(typed)])
                dismiss()
            } catch {
                failure = (error as? BackendError)?.message ?? "Touch ID unlock is still off."
            }
            working = false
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
    @FocusState private var focused: Bool

    private var ready: Bool { !current.isEmpty && new.count >= 12 && new == repeated && !working }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            SheetHead(title: "Change Passphrase",
                      lead: "Apassy encrypts the vault file again with the new passphrase. Agent runs that wait for you end.")
            Form {
                Section {
                    SecureField("Current passphrase", text: $current, prompt: Text("Required"))
                        .focused($focused)
                    SecureField("New passphrase", text: $new, prompt: Text("12 or more characters"))
                    SecureField("Verify", text: $repeated, prompt: Text("Required"))
                        .onSubmit(submit)
                } footer: {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Old backups still need the old passphrase.")
                        if !repeated.isEmpty, new != repeated {
                            Label("The two passphrases are different.", systemImage: "exclamationmark.triangle.fill")
                                .foregroundStyle(.orange)
                        }
                    }
                }
            }
            .sheetForm()
            SheetButtons(label: "Change Passphrase", enabled: ready, busy: working, go: submit, cancel: { dismiss() })
                .environment(\.sheetFailure, failure)
        }
        .padding(20)
        .frame(width: 440)
        .onAppear { focused = true }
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
