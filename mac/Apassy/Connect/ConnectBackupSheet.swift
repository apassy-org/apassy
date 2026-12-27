import ApassyMacKit
import SwiftUI

/// Choose a backup of Apassy Connect and restore it as a new vault on this Mac.
struct ConnectBackupSheet: View {
    let model: BackupsModel
    let close: () -> Void

    @State private var chosenVault: BackupVault.ID?
    @State private var passphrase = ""
    @FocusState private var passphraseFocused: Bool

    var body: some View {
        SettingsSheetFrame(icon: "history", title: "Restore a Backup", subtitle: "Apassy Connect") {
            VStack(alignment: .leading, spacing: DS.s3) {
                if let failure = model.failure {
                    DeviceFeedback(text: BackupText.text(failure))
                }
                content
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(R9.inset)
        } tray: {
            HStack(spacing: DS.s2) { tray }
        }
        .task { await model.open() }
        .onDisappear {
            passphrase = ""
            model.close()
        }
        .onExitCommand(perform: close)
        .onChange(of: model.step) { _, step in
            // The passphrase stays only while its field shows.
            if step != .passphrase { passphrase = "" }
        }
    }

    // MARK: Content

    @ViewBuilder
    private var content: some View {
        switch model.step {
        case .vaults: vaults
        case .versions: versions
        case .downloading:
            chosenBackup
            progress("Downloading and checking the backup…")
        case .passphrase:
            chosenBackup
            passphraseField
            Text("Apassy makes a new vault. Your other vaults do not change.")
                .font(.callout).foregroundStyle(R9.mut)
        case .opening:
            chosenBackup
            progress("Opening the backup…")
        case .restored: restored
        }
    }

    @ViewBuilder
    private var vaults: some View {
        if model.isLoading {
            progress("Checking your backups…")
        } else if let vaults = model.vaults {
            if vaults.isEmpty {
                empty("No backups yet", "Sync a vault with Apassy Connect to keep backups of it.")
            } else {
                Text("Choose a vault.")
                List(vaults, selection: $chosenVault) { vault in
                    VStack(alignment: .leading, spacing: DS.s0_5) {
                        Text(verbatim: AccountText.plain(vault.name))
                        Text(BackupText.summary(vault)).font(.callout).foregroundStyle(R9.mut)
                    }
                    .padding(.vertical, DS.s0_5)
                    .accessibilityElement(children: .combine)
                }
                .listStyle(.bordered)
                .contextMenu(forSelectionType: BackupVault.ID.self) { _ in
                } primaryAction: { ids in
                    chosenVault = ids.first
                    showVersions()
                }
                .frame(height: 220)
                .accessibilityLabel("Vaults with backups")
                .onAppear { chosenVault = chosenVault ?? vaults.first?.id }
            }
        }
    }

    @ViewBuilder
    private var versions: some View {
        if model.isLoading {
            progress("Checking the backups of this vault…")
        } else if let history = model.history {
            if history.versions.isEmpty {
                empty("No backup to restore", BackupText.refused(history.refused) ?? "This vault has no backups.")
            } else {
                @Bindable var model = model
                Text(verbatim: "Backups of “\(AccountText.plain(model.vault?.name ?? "Vault"))”")
                    .accessibilityAddTraits(.isHeader)
                List(history.versions, selection: $model.selection) { version in
                    HStack {
                        Text(BackupText.date(version.pushedAt))
                        Spacer()
                        Text(BackupText.size(version.size)).foregroundStyle(R9.mut)
                    }
                    .monospacedDigit()
                    .help("The time that Apassy Connect gives for this backup.")
                    .accessibilityElement(children: .combine)
                }
                .listStyle(.bordered)
                .contextMenu(forSelectionType: BackupVersion.ID.self) { _ in
                } primaryAction: { ids in
                    model.selection = ids.first
                    download()
                }
                .frame(height: 220)
                .accessibilityLabel("Backups, newest first")
                if let refused = BackupText.refused(history.refused) {
                    Label {
                        Text(refused)
                    } icon: {
                        Icon(name: "triangle-alert", size: DS.signifier)
                    }
                    .font(.callout)
                    .foregroundStyle(R9.warn)
                    .help("Their data does not match their signature, so Apassy does not restore them.")
                }
            }
        }
    }

    @ViewBuilder
    private var chosenBackup: some View {
        if let version = model.version {
            LabeledContent("Backup") {
                Text(verbatim: "\(AccountText.plain(version.name)), \(BackupText.date(version.pushedAt))")
            }
        }
    }

    private var passphraseField: some View {
        VStack(alignment: .leading, spacing: DS.s1) {
            Text("Vault passphrase at the time of this backup")
                .font(.callout).foregroundStyle(R9.mut).accessibilityHidden(true)
            SecureField("", text: $passphrase)
                .accessibilityLabel("Vault passphrase at the time of this backup")
                .focused($passphraseFocused)
                .privacySensitive()
            Text("Not the recovery code of the account.")
                .font(.callout).foregroundStyle(R9.mut)
        }
        // Also after a wrong passphrase: the field comes back empty.
        .onAppear { passphraseFocused = true }
    }

    @ViewBuilder
    private var restored: some View {
        Label {
            Text(verbatim: "“\(AccountText.plain(model.restored?.name ?? "The vault"))” is on this Mac.")
                .fontWeight(.semibold)
        } icon: {
            Icon(name: "circle-check").foregroundStyle(R9.ok)
        }
        .onAppear { AccessibilityNotification.Announcement("The backup was restored.").post() }
        Text("It is a separate, locked vault. Open it with the passphrase of the backup.")
        Text("Sync is off. No device is trusted or can answer requests for this vault until you set it up again.")
            .font(.callout).foregroundStyle(R9.mut)
            .fixedSize(horizontal: false, vertical: true)
    }

    private func empty(_ title: String, _ text: String) -> some View {
        ContentUnavailableView {
            Label {
                Text(title)
            } icon: {
                Icon(name: "history", size: DS.lead)
            }
        } description: {
            Text(text)
        }
        .frame(maxWidth: .infinity)
    }

    private func progress(_ text: String) -> some View {
        HStack(spacing: DS.s2) {
            ProgressView().controlSize(.small)
            Text(text).foregroundStyle(R9.mut)
        }
        .accessibilityElement(children: .combine)
    }

    // MARK: Buttons

    @ViewBuilder
    private var tray: some View {
        switch model.step {
        case .vaults:
            Spacer()
            if canRetry(model.vaults == nil) {
                cancelButton("Cancel", action: close)
                retryButton
            } else if model.isLoading || model.vaults?.isEmpty == false {
                cancelButton("Cancel", action: close)
                SettingsPrimaryButton(title: "Show Backups", enabled: chosenVault != nil && !model.isLoading) {
                    showVersions()
                }
            } else {
                cancelButton("Close", action: close)
            }
        case .versions:
            if model.hasVaultChoice {
                Button("Back") { model.backToVaults() }.buttonStyle(R9SecondaryButtonStyle())
                Spacer()
            } else {
                Spacer()
                cancelButton(model.version == nil && !model.isLoading ? "Close" : "Cancel", action: close)
            }
            if canRetry(model.history == nil) {
                retryButton
            } else if model.isLoading || model.version != nil {
                SettingsPrimaryButton(title: "Download Backup", enabled: model.version != nil) { download() }
            }
        case .downloading, .opening:
            Spacer()
            cancelButton("Cancel", action: cancelRestore)
        case .passphrase:
            Spacer()
            cancelButton("Cancel", action: cancelRestore)
            SettingsPrimaryButton(title: "Restore as New Vault", enabled: !passphrase.isEmpty) { submit() }
        case .restored:
            Spacer()
            SettingsPrimaryButton(title: "Done", action: close)
        }
    }

    private var retryButton: some View {
        SettingsPrimaryButton(title: "Try Again") { Task { await model.retry() } }
    }

    private func cancelButton(_ label: String, action: @escaping () -> Void) -> some View {
        Button(label, role: .cancel, action: action)
            .buttonStyle(R9SecondaryButtonStyle())
            .keyboardShortcut(.cancelAction)
    }

    /// A list failed to load, and another try can help.
    private func canRetry(_ listIsMissing: Bool) -> Bool {
        guard listIsMissing, !model.isLoading, let failure = model.failure else { return false }
        return !BackupText.isFinal(failure)
    }

    private func showVersions() {
        guard let vault = model.vaults?.first(where: { $0.id == chosenVault }) else { return }
        Task { await model.show(vault) }
    }

    private func download() {
        Task { await model.download() }
    }

    private func cancelRestore() {
        passphrase = ""
        Task { await model.cancelRestore() }
    }

    private func submit() {
        let input = VaultPassphrase(passphrase)
        passphrase = ""
        Task { await model.submit(input) }
    }
}
