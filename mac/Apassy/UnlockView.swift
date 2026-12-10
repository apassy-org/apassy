import ApassyMacKit
import SwiftUI

struct UnlockView: View {
    let model: SessionModel
    var offersSyncedVaults = false
    @State private var passphrase = ""
    @State private var showPassphrase = false
    @State private var offersRecovery = false
    @State private var showForgot = false
    @FocusState private var passphraseFocused: Bool

    private var offersTouchID: Bool {
        model.touchIDAvailable && model.session?.touchIDUnlock == true && !model.touchIDUnlockUnavailable
    }

    private var showsField: Bool {
        showPassphrase || !passphrase.isEmpty || !offersTouchID || model.error == .needsPassphrase
    }

    var body: some View {
        VStack(spacing: DS.s2) {
            if showsField {
                SecureField("Passphrase", text: $passphrase)
                    .textFieldStyle(.roundedBorder)
                    .frame(width: 220)
                    .focused($passphraseFocused)
                    .disabled(model.isWorking)

                PrimaryButton(title: "Unlock", enabled: !passphrase.isEmpty && !model.isWorking) {
                    let input = VaultPassphrase(passphrase)
                    passphrase = ""
                    Task { await model.unlock(passphrase: input) }
                }
            } else {
                touchIDButton.buttonStyle(.borderedProminent)
                Button("Use Passphrase") {
                    model.clearError()
                    showPassphrase = true
                }
                .buttonStyle(.link)
                .disabled(model.isWorking)
            }
            if offersRecovery, showsField {
                Button("Forgot Passphrase?") { showForgot = true }
                    .buttonStyle(.link)
                    .disabled(model.isWorking)
            }
            if offersSyncedVaults {
                OpenVaultEntry(disabled: model.isWorking)
                    .buttonStyle(.link)
            }
            if let error = model.error {
                Text(model.touchIDUnlockUnavailable ? "Touch ID is not available. Enter your passphrase." : error.userMessage)
                    .font(.callout)
                    .foregroundStyle(Color.productionText)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .onDisappear { passphrase = "" }
        .onChange(of: showsField, initial: true) { passphraseFocused = showsField }
        .onChange(of: model.error, initial: true) {
            if model.error == .wrongPassphrase { offersRecovery = true }
            if model.touchIDUnlockUnavailable || model.error == .needsPassphrase {
                showPassphrase = true
            }
        }
        .onChange(of: model.session?.vault?.path) {
            passphrase = ""
            showPassphrase = false
            offersRecovery = false
        }
        .sheet(isPresented: $showForgot, onDismiss: { passphraseFocused = showsField }) {
            ForgotPassphraseSheet(vault: model.session?.vault?.name ?? "the vault", session: model)
        }
    }

    private var touchIDButton: some View {
        Button("Unlock with Touch ID") {
            Task { await model.unlockTouchID() }
        }
        .disabled(model.isWorking)
    }
}

#if DEBUG
#Preview("Unlock · Light") {
    FixturePreview(state: .locked) { UnlockView(model: $0) }
        .padding()
        .preferredColorScheme(.light)
}

#Preview("Unlock · Dark") {
    FixturePreview(state: .locked) { UnlockView(model: $0) }
        .padding()
        .preferredColorScheme(.dark)
}
#endif
