import ApassyMacKit
import SwiftUI

struct ForgotPassphraseSheet: View {
    let vault: String
    let session: SessionModel

    @Environment(\.dismiss) private var dismiss
    @Environment(SettingsModel.self) private var currentSettings: SettingsModel?
    @State private var recoverySettings: SettingsModel
    @State private var page: Page = .help

    private enum Page { case help, restore, create }

    init(vault: String, session: SessionModel) {
        self.vault = vault
        self.session = session
        _recoverySettings = State(initialValue: SettingsModel(core: session.core))
    }

    var body: some View {
        switch page {
        case .help:
            help
        case .restore:
            RestoreSheet(model: currentSettings ?? recoverySettings, session: session, vaultName: vault)
        case .create:
            CreateVaultSheet(model: session, cancel: { dismiss() })
                .onChange(of: session.session?.vault?.path) { _, _ in dismiss() }
                .interactiveDismissDisabled(session.isWorking)
        }
    }

    private var help: some View {
        SettingsSheetFrame(icon: "lock", title: "Forgot the passphrase?", subtitle: vault) {
            VStack(alignment: .leading, spacing: DS.s3) {
                Text("No one, including Apassy, can recover it. Without it, \(vault) stays locked and no one can read its credentials.")
                Text("If you have a backup and remember its passphrase, restore it. If you cannot restore a backup, create a new vault and replace the credentials at their providers.")
                    .foregroundStyle(R9.mut)
            }
            .fixedSize(horizontal: false, vertical: true)
            .padding(R9.inset)
        } tray: {
            HStack(spacing: DS.s2) {
                Button("Restore Backup…") {
                    (currentSettings ?? recoverySettings).clearFeedback()
                    page = .restore
                }
                .buttonStyle(R9SecondaryButtonStyle())
                Button("New Vault…") {
                    session.clearError()
                    page = .create
                }
                .buttonStyle(R9SecondaryButtonStyle())
                .accessibilityLabel("Create New Vault")
                Spacer(minLength: 0)
                SettingsPrimaryButton(title: "Try Again") { dismiss() }
            }
        }
    }
}
