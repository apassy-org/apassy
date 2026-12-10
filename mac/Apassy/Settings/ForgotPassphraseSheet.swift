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
        VStack(spacing: 0) {
            HStack(alignment: .top, spacing: DS.s3) {
                Tile(icon: "lock", size: DS.lead)
                VStack(alignment: .leading, spacing: DS.s2) {
                    Text("Forgot the passphrase?").font(.system(size: 15, weight: .semibold))
                    Text("No one, including Apassy, can recover it. Without it, \(vault) stays locked and no one can read its credentials.")
                        .fixedSize(horizontal: false, vertical: true)
                    Text("If you have a backup and remember its passphrase, restore it. If you cannot restore a backup, create a new vault and replace the credentials at their providers.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .padding(DS.s5)
            HStack(spacing: DS.s2) {
                Button("Restore Backup…") {
                    (currentSettings ?? recoverySettings).clearFeedback()
                    page = .restore
                }
                Button("Create New Vault…") {
                    session.clearError()
                    page = .create
                }
                Spacer()
                PrimaryButton(title: "Try Again") { dismiss() }
            }
            .padding(.horizontal, DS.s5)
            .frame(height: DS.tray)
            .background(.quaternary.opacity(0.6))
        }
        .frame(width: DS.sheet)
    }
}
