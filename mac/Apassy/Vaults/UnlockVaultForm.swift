import ApassyMacKit
import SwiftUI

/// The passphrase field that unlocks one more vault beside the active one.
struct UnlockVaultForm: View {
    let vault: VaultStatus
    let model: MultiVaultModel
    let close: () -> Void

    @State private var passphrase = ""
    @FocusState private var focused: Bool

    private var isUnlocking: Bool { model.unlocking == vault.id }

    private var canUnlock: Bool { !passphrase.isEmpty && model.unlocking == nil }

    var body: some View {
        VStack(alignment: .leading, spacing: DS.s2) {
            SecureField("Passphrase", text: $passphrase)
                .textFieldStyle(.roundedBorder)
                .focused($focused)
                .disabled(isUnlocking)
                .onSubmit(unlock)
                .accessibilityLabel("Passphrase for \(vault.name)")
            if let error = model.unlockError {
                Text(error.userMessage)
                    .font(.callout)
                    .foregroundStyle(R9.bad)
                    .fixedSize(horizontal: false, vertical: true)
            }
            HStack(spacing: DS.s2) {
                if isUnlocking {
                    ProgressView().controlSize(.small).accessibilityLabel("Unlocking \(vault.name)")
                }
                Spacer(minLength: 0)
                Button("Cancel") {
                    passphrase = ""
                    if isUnlocking { Task { await model.cancelUnlock() } }
                    close()
                }
                .buttonStyle(R9SecondaryButtonStyle())
                Button("Unlock", action: unlock)
                    .buttonStyle(R9PrimaryButtonStyle())
                    .disabled(!canUnlock)
            }
        }
        .padding(.horizontal, DS.s2)
        .padding(.bottom, DS.s2)
        .onAppear {
            model.clearUnlockError()
            focused = true
        }
        .onDisappear { passphrase = "" }
        .onChange(of: model.unlockError) {
            guard let error = model.unlockError else { return }
            AccessibilityNotification.Announcement(error.userMessage).post()
            focused = true
        }
    }

    private func unlock() {
        guard canUnlock else { return }
        // Copy the bytes and clear the field before the core call.
        let input = VaultPassphrase(passphrase)
        passphrase = ""
        Task {
            if await model.unlock(vault.id, passphrase: input) { close() }
        }
    }
}
