import ApassyMacKit
import SwiftUI

struct UnlockView: View {
    let model: SessionModel
    @State private var passphrase = ""

    var body: some View {
        VStack(spacing: DS.s2) {
            if model.session?.touchIDUnlock == true {
                if passphrase.isEmpty && !model.isWorking {
                    touchIDButton.buttonStyle(.borderedProminent)
                } else {
                    touchIDButton.buttonStyle(.bordered)
                }
            }
            SecureField("Passphrase", text: $passphrase)
                .textFieldStyle(.roundedBorder)
                .frame(maxWidth: 200)
                .disabled(model.isWorking)

            PrimaryButton(title: "Unlock", enabled: !passphrase.isEmpty && !model.isWorking) {
                let input = passphrase
                passphrase = ""
                Task { await model.unlock(passphrase: input) }
            }
            if let error = model.error {
                Text(error.userMessage)
                    .font(.callout)
                    .foregroundStyle(Color.productionText)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .onChange(of: model.session?.vault?.path) { passphrase = "" }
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
