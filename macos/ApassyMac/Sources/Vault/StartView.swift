import SwiftUI

/// Unlock, or create the first vault.
struct StartView: View {
    @Environment(AppModel.self) private var model
    let creating: Bool

    @State private var name = ""
    @State private var passphrase = ""
    @State private var repeated = ""
    @State private var working = false
    @FocusState private var focused: Bool

    var body: some View {
        VStack(spacing: 20) {
            Image(systemName: creating ? "lock.shield" : "lock.fill")
                .font(.system(size: 44, weight: .regular))
                .foregroundStyle(.secondary)
                .symbolRenderingMode(.hierarchical)
            VStack(spacing: 4) {
                Text(creating ? "Create Your Vault" : model.state?.vaultName ?? "Apassy")
                    .font(.title2.weight(.semibold))
                Text(creating ? "Choose a passphrase of at least 12 characters." : "Enter your passphrase to unlock.")
                    .foregroundStyle(.secondary)
            }
            VStack(spacing: 10) {
                if creating {
                    TextField("Vault Name", text: $name, prompt: Text("Personal"))
                }
                SecureField("Passphrase", text: $passphrase)
                    .focused($focused)
                if creating {
                    SecureField("Repeat Passphrase", text: $repeated)
                }
            }
            .textFieldStyle(.roundedBorder)
            .labelsHidden()
            .frame(width: 280)
            .onSubmit(submit)
            Button(action: submit) {
                Text(creating ? "Create Vault" : "Unlock")
                    .frame(width: 120)
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
            .keyboardShortcut(.defaultAction)
            .disabled(!ready || working)
            if model.isDemo {
                Text("Demo: the passphrase is “demo-passphrase”.")
                    .font(.footnote)
                    .foregroundStyle(.tertiary)
            }
        }
        .padding(40)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .onAppear { focused = true }
    }

    private var ready: Bool {
        creating ? passphrase.count >= 12 && passphrase == repeated : !passphrase.isEmpty
    }

    private func submit() {
        guard ready, !working else { return }
        working = true
        let typed = passphrase
        passphrase = ""
        repeated = ""
        Task {
            if creating {
                await model.runState("create", ["name": .string(name), "passphrase": .string(typed)])
            } else {
                await model.runState("unlock", ["passphrase": .string(typed)])
            }
            working = false
            focused = true
        }
    }
}
