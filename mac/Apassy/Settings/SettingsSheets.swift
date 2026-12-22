import AppKit
import ApassyMacKit
import SwiftUI

/// The frame of a settings or account sheet: what it is about, its content, then the actions.
struct SettingsSheetFrame<Content: View, Tray: View>: View {
    let icon: String
    let title: String
    var subtitle = ""
    @ViewBuilder let content: Content
    @ViewBuilder let tray: Tray

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            R9Identity(symbol: icon, title: title, subtitle: subtitle)
                .accessibilityAddTraits(.isHeader)
                .padding(.horizontal, R9.inset)
            divider
            content
            divider
            tray
                .padding(.horizontal, R9.inset)
                .padding(.vertical, DS.s3)
                .frame(maxWidth: .infinity, minHeight: DS.tray, alignment: .trailing)
        }
        .frame(width: DS.sheet)
        .background(R9.panel)
        .tint(R9.blue)
    }

    private var divider: some View {
        Rectangle().fill(R9.stroke).frame(height: 1).accessibilityHidden(true)
    }
}

/// The main action of a sheet: Return selects it.
struct SettingsPrimaryButton: View {
    let title: String
    var enabled = true
    let action: () -> Void

    var body: some View {
        Button(title, action: action)
            .buttonStyle(R9PrimaryButtonStyle())
            .keyboardShortcut(.defaultAction)
            .disabled(!enabled)
    }
}

struct BackupSheet: View {
    let model: SettingsModel
    let session: SessionModel
    let path: String

    @Environment(\.dismiss) private var dismiss
    @State private var started = false
    @State private var finished = false

    var body: some View {
        SettingsSheetFrame(
            icon: "hard-drive", title: "Back Up Vault", subtitle: URL(fileURLWithPath: path).lastPathComponent
        ) {
            VStack(alignment: .leading, spacing: DS.s2) {
                Text("Use the vault passphrase from the time of this backup to restore it.")
                    .fixedSize(horizontal: false, vertical: true)
                if finished { SettingsFeedback(model: model) }
            }
            .padding(R9.inset)
        } tray: {
            if let check = model.ownerCheck, model.action == .backup {
                SettingsOwnerCheck(check: check, model: model)
            } else if finished {
                SettingsPrimaryButton(title: "Close") { dismiss() }
            } else {
                HStack(spacing: DS.s2) {
                    ProgressView().controlSize(.small)
                    Text("Backing up…").foregroundStyle(R9.mut)
                    Spacer(minLength: 0)
                }
                .accessibilityElement(children: .combine)
            }
        }
        .interactiveDismissDisabled(!finished)
        .task {
            guard !started else { return }
            started = true
            let saved = await model.backup(path: path)
            await session.load()
            finished = true
            if saved || model.failure == nil { dismiss() }
        }
    }
}

struct TouchIDSetupSheet: View {
    let model: SettingsModel
    @Environment(\.dismiss) private var dismiss
    @FocusState private var focused: Bool
    @State private var passphrase = ""

    var body: some View {
        SettingsFormSheet(
            title: "Unlock with Touch ID", icon: "lock", action: "Turn On",
            working: model.action != nil, enabled: !passphrase.isEmpty,
            cancel: { dismiss() }, submit: { submit() }
        ) {
            Section {
                SecureField("Vault passphrase", text: $passphrase).focused($focused)
            } footer: {
                Text("Enter the vault passphrase to turn on Touch ID unlock.")
            }
            SettingsFeedback(model: model)
        }
        .onAppear { focused = true }
        .onDisappear { passphrase = "" }
    }

    private func submit() {
        let input = VaultPassphrase(passphrase)
        passphrase = ""
        Task {
            if await model.setTouchID(true, passphrase: input) { dismiss() }
        }
    }
}

struct ChangePassphraseSheet: View {
    let model: SettingsModel
    @Environment(\.dismiss) private var dismiss
    @FocusState private var focused: Bool
    @State private var current = ""
    @State private var new = ""
    @State private var repeated = ""

    var body: some View {
        SettingsFormSheet(
            title: "Change Passphrase", icon: "lock", action: "Change Passphrase",
            working: model.action != nil, enabled: !current.isEmpty && !new.isEmpty && new == repeated,
            cancel: { dismiss() }, submit: { submit() }
        ) {
            Section {
                SecureField("Current passphrase", text: $current).focused($focused)
                SecureField("New passphrase", text: $new)
                SecureField("Repeat new passphrase", text: $repeated)
            } footer: {
                Text("If Touch ID unlock is on, Apassy turns it off after a passphrase change.")
            }
            if !repeated.isEmpty, repeated != new {
                Text("The passphrases do not match.").foregroundStyle(Color.productionText)
            }
            SettingsFeedback(model: model)
        }
        .onAppear { focused = true }
        .onDisappear { clear() }
    }

    private func clear() {
        current = ""
        new = ""
        repeated = ""
    }

    private func submit() {
        let input = SettingsPassphrases(current: current, new: new, repeat: repeated)
        clear()
        Task {
            if await model.changePassphrase(input) { dismiss() }
        }
    }
}

struct RestoreSheet: View {
    let model: SettingsModel
    let session: SessionModel
    var close: (() -> Void)? = nil

    @Environment(\.dismiss) private var dismiss
    @State private var source: URL?
    @State private var requestedPath: String?
    @State private var pathError: String?
    @State private var name: String
    @State private var passphrase = ""
    @FocusState private var focused: Bool

    init(
        model: SettingsModel, session: SessionModel, vaultName: String?,
        initialPath: String? = nil, close: (() -> Void)? = nil
    ) {
        self.model = model
        self.session = session
        self.close = close
        _requestedPath = State(initialValue: initialPath)
        _name = State(initialValue: vaultName.map { "\($0.prefix(29)) (restored)" } ?? "Restored")
    }

    var body: some View {
        SettingsFormSheet(
            title: "Restore Backup", icon: "hard-drive", action: "Restore",
            working: model.action != nil,
            enabled: source != nil && !passphrase.isEmpty && !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
            cancel: { closeSheet() }, submit: { restore() }
        ) {
            Section {
                LabeledContent("Backup file") {
                    Button("Choose Backup…") { choose() }
                }
                if let path = requestedPath ?? source?.path {
                    Text(verbatim: path).textSelection(.enabled)
                }
                if let pathError {
                    Text(pathError).foregroundStyle(Color.productionText)
                }
                TextField("Vault name", text: $name)
                SecureField("Backup passphrase", text: $passphrase, prompt: Text("Required")).focused($focused)
            } footer: {
                Text("Apassy restores the backup to a new locked vault. Use the passphrase from the time of the backup.")
            }
            SettingsFeedback(model: model)
        }
        .task {
            guard let requestedPath else { return }
            let valid = await Task.detached {
                let url = URL(fileURLWithPath: requestedPath)
                return (try? url.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile) == true
            }.value
            guard !Task.isCancelled, self.requestedPath == requestedPath else { return }
            if valid {
                source = URL(fileURLWithPath: requestedPath)
                focused = true
            } else {
                pathError = "Select an existing backup file."
            }
        }
        .onDisappear { passphrase = "" }
    }

    private func closeSheet() {
        if let close { close() } else { dismiss() }
    }

    private func choose() {
        let panel = NSOpenPanel()
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.prompt = "Choose Backup"
        if panel.runModal() == .OK {
            source = panel.url
            requestedPath = nil
            pathError = nil
            focused = true
        }
    }

    private func restore() {
        guard let source else { return }
        let name = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let input = VaultPassphrase(passphrase)
        passphrase = ""
        Task {
            if await model.restore(path: source.path, name: name, passphrase: input) {
                session.clearError()
                await session.load()
                closeSheet()
            } else {
                focused = true
            }
        }
    }
}

private struct SettingsFormSheet<Content: View>: View {
    let title: String
    let icon: String
    let action: String
    let working: Bool
    let enabled: Bool
    let cancel: () -> Void
    let submit: () -> Void
    @ViewBuilder let content: () -> Content

    var body: some View {
        SettingsSheetFrame(icon: icon, title: title) {
            Form { content() }
                .formStyle(.grouped)
                .scrollContentBackground(.hidden)
                .scrollDisabled(true)
                .fixedSize(horizontal: false, vertical: true)
                .disabled(working)
        } tray: {
            HStack(spacing: DS.s2) {
                if working { ProgressView().controlSize(.small) }
                Spacer()
                Button("Cancel", role: .cancel, action: cancel)
                    .buttonStyle(R9SecondaryButtonStyle())
                    .keyboardShortcut(.cancelAction)
                    .disabled(working)
                SettingsPrimaryButton(title: action, enabled: enabled && !working, action: submit)
            }
        }
        .interactiveDismissDisabled(working)
    }
}
