import SwiftUI

/// "Create a Vault": the name, and the passphrase twice.
struct CreateVaultForm: View {
    @Bindable var model: ICloudVaultModel
    @Environment(\.scenePhase) private var scenePhase
    @State private var name = ICloudVaultModel.defaultName
    @State private var passphrase = ""
    @State private var repeated = ""

    var body: some View {
        PairingScreen {
            VStack(spacing: 24) {
                PairingHero(
                    symbol: "lock.iphone", title: "Create a vault",
                    message: "The passphrase opens your vault. Nobody can reset it.")
                VaultUtilityCard {
                    VStack(spacing: 16) {
                        VaultPassphraseField(
                            title: "Name", text: $name, isSecret: false, isDisabled: model.isWorking)
                        VaultPassphraseField(
                            title: "Passphrase, at least 12 characters", text: $passphrase,
                            isDisabled: model.isWorking)
                        VaultPassphraseField(
                            title: "Passphrase again", text: $repeated, isDisabled: model.isWorking, onSubmit: create)
                    }
                    .padding(.vertical, R9.inset)
                }
                if let message = model.message {
                    CalloutView(symbol: "exclamationmark.triangle.fill", tint: R9.warn, text: message)
                }
            }
        } actions: {
            Button(action: create) {
                if model.isWorking {
                    ProgressView().tint(.white).accessibilityLabel("Creating the vault")
                } else {
                    Text("Create the vault")
                }
            }
            .buttonStyle(R9PrimaryButtonStyle())
            .disabled(model.isWorking || passphrase.isEmpty || repeated.isEmpty)
            .accessibilityIdentifier("create.vault")
            Button("Cancel") {
                clear()
                Task { await model.cancel() }
            }
            .buttonStyle(R9SecondaryButtonStyle())
        }
        .r9SurfaceBackground()
        .onChange(of: scenePhase) { _, phase in if phase == .background { clear() } }
        .onDisappear(perform: clear)
    }

    private func create() {
        // A typing mistake keeps the fields; a real try takes them.
        if ICloudVaultModel.problem(name: name, passphrase: passphrase, repeated: repeated) != nil {
            let (typed, again) = (passphrase, repeated)
            Task { await model.create(name: name, passphrase: typed, repeated: again) }
            return
        }
        let (typed, again) = (passphrase, repeated)
        clear()
        Task { await model.create(name: name, passphrase: typed, repeated: again) }
    }

    private func clear() {
        passphrase = ""
        repeated = ""
    }
}

/// A labeled text field on a card of the vault setup.
struct VaultPassphraseField: View {
    let title: String
    @Binding var text: String
    var isSecret = true
    var isDisabled = false
    var onSubmit: () -> Void = {}
    @FocusState private var focused: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(title)
                .font(.subheadline)
                .foregroundStyle(R9.mut)
                .accessibilityHidden(true)
            field
                .textFieldStyle(.plain)
                .foregroundStyle(R9.fg)
                .autocorrectionDisabled()
                .focused($focused)
                .disabled(isDisabled)
                .onSubmit(onSubmit)
                .accessibilityLabel(title)
                .padding(.horizontal, 12)
                .padding(.vertical, 8)
                .frame(minHeight: R9.buttonHeight)
                .background(R9.raised, in: .rect(cornerRadius: 9, style: .continuous))
                .overlay {
                    RoundedRectangle(cornerRadius: 9, style: .continuous)
                        .strokeBorder(focused ? R9.link : R9.edge, lineWidth: focused ? 2 : 1)
                        .allowsHitTesting(false)
                }
                // The margin of the field is part of its touch target.
                .contentShape(.rect)
                .onTapGesture { focused = true }
        }
    }

    @ViewBuilder private var field: some View {
        if isSecret {
            SecureField(title, text: $text, prompt: Text(verbatim: ""))
                .textInputAutocapitalization(.never)
        } else {
            TextField(title, text: $text, prompt: Text(verbatim: ""))
                .textInputAutocapitalization(.words)
        }
    }
}
