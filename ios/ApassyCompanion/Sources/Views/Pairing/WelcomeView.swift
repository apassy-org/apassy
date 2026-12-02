import ApassyCompanionKit
import SwiftUI

/// What the approval of runs does, that it never carries a secret, and the name of this iPhone.
///
/// The Mac makes no new Wi-Fi pairing codes (ADR 0028): the Wi-Fi pairing goes on only with a code
/// that another scanner read (`hasScannedCode`). Without one, this screen offers "Connect this
/// iPhone", the flow that takes the code of "Add a Device…" on the Mac.
struct WelcomeView: View {
    @Bindable var model: PairingModel

    var body: some View {
        PairingScreen {
            VStack(spacing: 24) {
                Image("CoverIcon")
                    .resizable()
                    .scaledToFit()
                    .frame(width: 96)
                    .clipShape(.rect(cornerRadius: 22, style: .continuous))
                    .accessibilityHidden(true)
                VStack(spacing: 12) {
                    Text("Approve agent runs")
                        .font(.largeTitle.bold())
                        .multilineTextAlignment(.center)
                    Text("Approve the runs that wait on your Mac with Face ID. An approval never carries a secret.")
                        .multilineTextAlignment(.center)
                        .foregroundStyle(.secondary)
                }
                if let notice = model.notice {
                    CalloutView(symbol: "info.circle.fill", tint: .accentColor, text: notice)
                }
                if model.hasScannedCode {
                    if !model.usesSecureEnclave {
                        CalloutView(
                            symbol: "exclamationmark.triangle.fill",
                            text: "Simulator: keys are not in the Secure Enclave. This build is for development only.")
                    }
                    deviceName
                } else {
                    Text(ApassyCode.macPlace)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                }
            }
        } actions: {
            if model.hasScannedCode {
                Button {
                    model.startScanning()
                } label: {
                    Label("Continue", systemImage: "wifi").frame(maxWidth: .infinity)
                }
                .buttonStyle(.glassProminent)
                .disabled(model.deviceNameProblem != nil)
            } else {
                Button {
                    model.connectInstead()
                } label: {
                    Label("Connect this iPhone", systemImage: "qrcode.viewfinder").frame(maxWidth: .infinity)
                }
                .buttonStyle(.glassProminent)
                .accessibilityIdentifier("companion.connect")
            }
        }
    }

    private var deviceName: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("Name of this iPhone")
                .font(.subheadline.weight(.semibold))
            TextField("Name of this iPhone", text: $model.deviceName)
                .textFieldStyle(.roundedBorder)
                .textInputAutocapitalization(.words)
                .submitLabel(.done)
            if let problem = model.deviceNameProblem {
                Text(problem)
                    .font(.footnote)
                    .foregroundStyle(.red)
            } else {
                Text(
                    "Your Mac lists this iPhone under this name. iOS may give apps a generic name, so change it if you have more than one iPhone."
                )
                .font(.footnote)
                .foregroundStyle(.secondary)
            }
        }
    }
}

#if DEBUG
    #Preview("Welcome") {
        WelcomeView(model: PairingModel(store: InMemoryPairingStore(), notice: nil, deviceName: "Test iPhone") { _, _ in })
    }

    #Preview("Welcome, with a notice") {
        WelcomeView(
            model: PairingModel(
                store: InMemoryPairingStore(),
                notice: "This iPhone is no longer paired with the Mac. Pair it again.",
                deviceName: "Test iPhone"
            ) { _, _ in })
    }
#endif
