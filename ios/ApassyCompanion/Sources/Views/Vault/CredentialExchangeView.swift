import ApassyVaultKit
import SwiftUI

/// Import from another app, or export to one, with Apple's credential exchange. The system shows
/// the other app; this screen says what moves, and what happened, in counts only.
struct CredentialExchangeView: View {
    enum Mode { case importing, exporting }

    let model: CredentialExchangeModel
    let mode: Mode
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VaultUtilityPage {
            switch model.state {
            case .working(let text):
                VaultUtilityCard {
                    HStack(spacing: 12) {
                        ProgressView()
                        Text(text)
                    }
                    .padding(.vertical, 12)
                }
            case .exportPaused:
                VaultUtilityCard(
                    footer:
                        "Apassy sends no credentials while the export is paused. It asks for Face ID again before it continues."
                ) {
                    result(
                        model.canResumeExport
                            ? "Apassy is open again. Continue to finish the export."
                            : model.exportWaitsForAnotherVault
                                ? "Select the vault where you started the export. Then unlock it to continue."
                                : "Apassy locked while you picked the other app. Unlock Apassy to continue.",
                        symbol: "lock", color: R9.mut)
                    VStack(spacing: 12) {
                        Button("Continue export", systemImage: "square.and.arrow.up") {
                            Task { await model.resumeExport() }
                        }
                        .buttonStyle(R9PrimaryButtonStyle())
                        .disabled(!model.canResumeExport)
                        Button("Cancel export", role: .cancel) { model.cancelPausedExport() }
                            .buttonStyle(R9SecondaryButtonStyle())
                    }
                    .padding(.vertical, 12)
                }
            case .finished(let text):
                VaultUtilityCard {
                    result(text, symbol: "checkmark.circle", color: R9.ok)
                }
                if model.duplicateGroups > 0 {
                    VaultUtilityCard(
                        footer: "Some items of the vault hold the same credential. Merge them, or keep them as they are."
                    ) {
                        NavigationLink {
                            DuplicatesView(vault: model.vault)
                        } label: {
                            HStack(spacing: 12) {
                                Label("Review duplicates (\(model.duplicateGroups))", systemImage: "square.on.square")
                                Spacer(minLength: 0)
                                Image(systemName: "chevron.forward")
                                    .font(.footnote.weight(.semibold))
                                    .foregroundStyle(R9.mut)
                                    .accessibilityHidden(true)
                            }
                            .padding(.vertical, 12)
                            .frame(minHeight: R9.rowHeight)
                            .contentShape(.rect)
                        }
                        .buttonStyle(.plain)
                    }
                    // Count again when the owner comes back from the duplicates.
                    .onAppear { Task { await model.refreshDuplicates() } }
                }
                doneButton
            case .failed(let text):
                VaultUtilityCard {
                    result(text, symbol: "exclamationmark.triangle", color: R9.bad)
                }
                doneButton
            case .idle, .importWaiting:
                if mode == .importing || model.state == .importWaiting {
                    importStart
                } else {
                    exportStart
                }
            }
        }
        .navigationTitle(mode == .importing ? "Import" : "Move to another app")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            if mode == .importing {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Close") { close() }
                        .disabled(model.isWorking)
                }
            }
        }
        .interactiveDismissDisabled(model.isWorking)
    }

    private var doneButton: some View {
        Button("Done") { close() }
            .buttonStyle(R9PrimaryButtonStyle())
    }

    private func result(_ text: String, symbol: String, color: Color) -> some View {
        Label {
            Text(text).foregroundStyle(R9.fg)
        } icon: {
            Image(systemName: symbol).foregroundStyle(color)
        }
        .fixedSize(horizontal: false, vertical: true)
        .padding(.vertical, 12)
    }

    private func explanation(_ text: String) -> some View {
        Text(text)
            .fixedSize(horizontal: false, vertical: true)
            .padding(.vertical, 12)
    }

    /// The vault that takes the import or gives the export.
    @ViewBuilder
    private func vaultIdentity(_ role: String) -> some View {
        if let name = model.vault.vault?.name {
            R9Identity(symbol: "key.fill", title: name, subtitle: role)
        }
    }

    @ViewBuilder
    private var importStart: some View {
        if model.state == .importWaiting {
            VaultUtilityCard(
                footer:
                    "Apassy keeps logins, passkeys with their extension data, and one-time passwords. Cards, Wi-Fi networks, documents, addresses, notes, and custom fields become items of the kind Other, with their numbers and secrets hidden. API keys and SSH keys keep their kinds. A passkey for a login that is in the vault already goes on that login."
            ) {
                vaultIdentity("Import into this vault")
                explanation(
                    "Another app sent its logins, passkeys, one-time passwords, and other items to Apassy. They go into this vault and sync with it."
                )
                VStack(spacing: 12) {
                    Button("Import", systemImage: "square.and.arrow.down") {
                        Task { await model.importNow() }
                    }
                    .buttonStyle(R9PrimaryButtonStyle())
                    Button("Not now", role: .cancel) {
                        model.cancelImport()
                        dismiss()
                    }
                    .buttonStyle(R9SecondaryButtonStyle())
                }
                .padding(.vertical, 12)
            }
        } else {
            VaultUtilityCard {
                explanation(
                    "To import, open the other app (for example Passwords or 1Password), choose Export, and pick Apassy.")
            }
        }
    }

    private var exportStart: some View {
        VaultUtilityCard(
            footer:
                "The export holds your passwords and the keys of your passkeys. It goes straight to the app you pick; Apassy writes no file. To import into Apassy, start the export in the other app and pick Apassy."
        ) {
            vaultIdentity("Export from this vault")
            explanation(
                "Move your logins, one-time passwords, and passkeys to another app on this iPhone that takes them, such as Passwords. You pick the app in the next step. Apassy keeps its own copy."
            )
            Button("Export to another app", systemImage: "square.and.arrow.up") {
                Task { await model.export() }
            }
            .buttonStyle(R9PrimaryButtonStyle())
            .padding(.vertical, 12)
        }
    }

    private func close() {
        model.dismiss()
        if mode == .importing { dismiss() }
    }
}
