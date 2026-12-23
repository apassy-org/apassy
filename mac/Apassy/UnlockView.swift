import ApassyMacKit
import SwiftUI

struct UnlockView: View {
    let model: SessionModel
    var offersSyncedVaults = false
    /// The main window passes this, so Touch ID starts when the owner comes to the locked window.
    var automaticUnlock: Binding<AutomaticUnlock>?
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

    private var startsTouchID: Bool {
        automaticUnlock?.wrappedValue.isArmed == true && model.session?.state == .locked
            && !showsField && !model.isWorking && !showForgot
    }

    private var errorText: String? {
        guard let error = model.error else { return nil }
        return model.touchIDUnlockUnavailable
            ? "Touch ID is not available. Enter your passphrase." : error.userMessage
    }

    var body: some View {
        VStack(alignment: .leading, spacing: DS.s3) {
            if showsField {
                VStack(alignment: .leading, spacing: DS.s1_5) {
                    Text("Passphrase")
                        .font(.system(size: 13))
                        .foregroundStyle(R9.mut)
                        .accessibilityHidden(true)
                    SecureField("Passphrase", text: $passphrase, prompt: Text(verbatim: ""))
                        .labelsHidden()
                        .textFieldStyle(.roundedBorder)
                        .controlSize(.large)
                        .focused($passphraseFocused)
                        .disabled(model.isWorking)
                        .accessibilityLabel("Passphrase")
                }
                errorRow
                Button(action: unlock) {
                    Text("Unlock").frame(maxWidth: .infinity)
                }
                .buttonStyle(R9PrimaryButtonStyle())
                .keyboardShortcut(.defaultAction)
                .disabled(passphrase.isEmpty || model.isWorking)
            } else {
                errorRow
                touchIDButton
                Button {
                    model.clearError()
                    showPassphrase = true
                } label: {
                    Text("Use Passphrase").frame(maxWidth: .infinity)
                }
                .buttonStyle(R9SecondaryButtonStyle())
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
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .onDisappear { passphrase = "" }
        .onChange(of: startsTouchID, initial: true) {
            guard startsTouchID, let automaticUnlock else { return }
            automaticUnlock.wrappedValue.observe(model.session?.state, vault: model.session?.vault?.path)
            guard automaticUnlock.wrappedValue.take() else { return }
            Task { await model.unlockTouchID() }
        }
        .onChange(of: showsField, initial: true) { passphraseFocused = showsField }
        .onChange(of: model.error, initial: true) {
            if model.error == .wrongPassphrase { offersRecovery = true }
            if model.touchIDUnlockUnavailable || model.error == .needsPassphrase {
                showPassphrase = true
            }
        }
        .onChange(of: errorText) {
            if let errorText { AccessibilityNotification.Announcement(errorText).post() }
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

    @ViewBuilder private var errorRow: some View {
        if let errorText {
            HStack(alignment: .firstTextBaseline, spacing: DS.s1_5) {
                Image(systemName: "exclamationmark.circle").accessibilityHidden(true)
                Text(errorText).fixedSize(horizontal: false, vertical: true)
            }
            .font(.system(size: 13))
            .foregroundStyle(R9.bad)
        }
    }

    private var touchIDButton: some View {
        Button {
            Task { await model.unlockTouchID() }
        } label: {
            Label("Unlock with Touch ID", systemImage: "touchid").frame(maxWidth: .infinity)
        }
        .buttonStyle(R9PrimaryButtonStyle())
        .disabled(model.isWorking)
    }

    private func unlock() {
        guard !passphrase.isEmpty, !model.isWorking else { return }
        let input = VaultPassphrase(passphrase)
        passphrase = ""
        Task {
            await model.unlock(passphrase: input)
            // The field was disabled during the check, so it lost the focus: type again at once.
            if model.error != nil, showsField, !showForgot { passphraseFocused = true }
        }
    }
}

#if DEBUG
#Preview("Unlock · Light") {
    FixturePreview(state: .locked) { UnlockView(model: $0) }
        .frame(width: 340)
        .padding()
        .preferredColorScheme(.light)
}

#Preview("Unlock · Dark") {
    FixturePreview(state: .locked) { UnlockView(model: $0) }
        .frame(width: 340)
        .padding()
        .preferredColorScheme(.dark)
}
#endif
