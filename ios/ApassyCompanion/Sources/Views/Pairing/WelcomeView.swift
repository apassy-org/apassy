import ApassyCompanionKit
import SwiftUI

/// What the approval of runs does, that it never carries a secret, and the name of this iPhone.
///
/// The Mac makes no new Wi-Fi pairing codes (ADR 0028): the Wi-Fi pairing goes on only with a code
/// that another scanner read (`hasScannedCode`). Without one, this screen offers "Connect this
/// iPhone", the flow that takes the code of "Add a Device…" on the Mac.
struct WelcomeView: View {
    @Bindable var model: PairingModel
    @FocusState private var nameFocused: Bool

    var body: some View {
        PairingScreen {
            VStack(spacing: 24) {
                Image("CoverIcon")
                    .resizable()
                    .scaledToFit()
                    .frame(width: 88)
                    .clipShape(.rect(cornerRadius: 20, style: .continuous))
                    .accessibilityHidden(true)
                VStack(spacing: 12) {
                    Text("Approve agent runs")
                        .font(.title.bold())
                        .foregroundStyle(R9.fg)
                        .multilineTextAlignment(.center)
                        .accessibilityAddTraits(.isHeader)
                    Text("Approve the runs that wait on your Mac with Face ID. An approval never carries a secret.")
                        .multilineTextAlignment(.center)
                        .foregroundStyle(R9.mut)
                }
                if let notice = model.notice {
                    CalloutView(symbol: "info.circle.fill", tint: R9.link, text: notice)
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
                        .foregroundStyle(R9.mut)
                        .multilineTextAlignment(.center)
                }
            }
        } actions: {
            if model.hasScannedCode {
                Button {
                    model.startScanning()
                } label: {
                    Label("Continue", systemImage: "wifi")
                }
                .buttonStyle(R9PrimaryButtonStyle())
                .disabled(model.deviceNameProblem != nil)
            } else {
                Button {
                    model.connectInstead()
                } label: {
                    Label("Connect this iPhone", systemImage: "qrcode.viewfinder")
                }
                .buttonStyle(R9PrimaryButtonStyle())
                .accessibilityIdentifier("companion.connect")
            }
        }
    }

    private var deviceName: some View {
        R9Card {
            VStack(alignment: .leading, spacing: 8) {
                Text("Name of this iPhone")
                    .font(.subheadline)
                    .foregroundStyle(R9.mut)
                    .accessibilityHidden(true)
                TextField("Name of this iPhone", text: $model.deviceName)
                    .textFieldStyle(.plain)
                    .font(.body)
                    .foregroundStyle(R9.fg)
                    .textInputAutocapitalization(.words)
                    .submitLabel(.done)
                    .focused($nameFocused)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 8)
                    .frame(minHeight: R9.buttonHeight)
                    .background(R9.raised, in: .rect(cornerRadius: 9, style: .continuous))
                    .overlay {
                        RoundedRectangle(cornerRadius: 9, style: .continuous)
                            .strokeBorder(nameFocused ? R9.link : R9.edge, lineWidth: nameFocused ? 2 : 1)
                            .allowsHitTesting(false)
                    }
                    // The margin of the field is part of its touch target.
                    .contentShape(.rect)
                    .onTapGesture { nameFocused = true }
                if let problem = model.deviceNameProblem {
                    Text(problem)
                        .font(.footnote)
                        .foregroundStyle(R9.bad)
                } else {
                    Text(
                        "Your Mac lists this iPhone under this name. iOS may give apps a generic name, so change it if you have more than one iPhone."
                    )
                    .font(.footnote)
                    .foregroundStyle(R9.mut)
                }
            }
            .fixedSize(horizontal: false, vertical: true)
            .padding(R9.inset)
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
