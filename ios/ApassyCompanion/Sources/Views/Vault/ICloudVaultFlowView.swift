import ApassyVaultKit
import SwiftUI
import UIKit
import UniformTypeIdentifiers

struct AddVaultChoiceView: View {
    @Environment(RootModel.self) private var root

    var body: some View {
        PairingScreen {
            PairingHero(
                symbol: "externaldrive.badge.plus", title: "Add a vault",
                message: "Open a vault from iCloud Drive or your account, or scan the code of your Mac.")
        } actions: {
            Button {
                root.addICloudVault()
            } label: {
                Label("iCloud · Free", systemImage: "icloud")
            }
            .buttonStyle(R9PrimaryButtonStyle())
            if root.offersConnectVaults {
                Button {
                    root.addConnectVault()
                } label: {
                    Label("Apassy Connect", systemImage: "person.crop.circle")
                }
                .buttonStyle(R9SecondaryButtonStyle())
                .accessibilityIdentifier("addVault.connect")
            }
            Button {
                root.joinTeam()
            } label: {
                Label("From your Mac", systemImage: "macbook.and.iphone")
            }
            .buttonStyle(R9SecondaryButtonStyle())
            Button("Cancel") { root.cancelAddVault() }
                .buttonStyle(R9SecondaryButtonStyle())
        }
        .r9SurfaceBackground()
    }
}

struct ICloudVaultFlowView: View {
    @Bindable var model: ICloudVaultModel
    @Environment(\.scenePhase) private var scenePhase
    @State private var showsPicker = false
    @State private var passphrase = ""
    @FocusState private var focused: Bool

    var body: some View {
        PairingScreen {
            VStack(spacing: 24) {
                switch model.step {
                case .instructions:
                    PairingHero(
                        symbol: "icloud", title: "Your personal vault in iCloud",
                        message:
                            "Personal sync with iCloud is free. On your Mac, select iCloud Drive in Settings > Vault > Sync."
                    )
                    VaultUtilityCard {
                        note(
                            "In Files, select iCloud Drive > Apassy > Personal.apassy. If you changed the filename, select that .apassy file."
                        )
                    }
                case .passphrase(let url):
                    PairingHero(
                        symbol: "key.fill", title: "Open “\(url.deletingPathExtension().lastPathComponent)”",
                        message: "Type the passphrase that opens this vault on your Mac.")
                    VaultUtilityCard {
                        passphraseField.padding(.vertical, R9.inset)
                    }
                case .faceID:
                    PairingHero(
                        symbol: model.biometry.symbol, title: "Unlock with \(model.biometry.name)?",
                        message:
                            "Apassy keeps the passphrase in the keychain of this iPhone. \(model.biometry.name) protects it. You can change this in Settings."
                    )
                case .done(let entry):
                    PairingHero(
                        symbol: "checkmark.seal.fill", tint: R9.ok, title: "“\(entry.name)” is on this iPhone",
                        message: "Open its credentials now, or enable Apassy to fill them in Safari and apps.")
                    VaultUtilityCard {
                        VaultUtilityField("AutoFill") {
                            Text(model.autoFillEnabled.map { $0 ? "On" : "Off" } ?? "Checking")
                        }
                        .accessibilityElement(children: .combine)
                        if model.autoFillEnabled != true {
                            note(
                                "Turn on Apassy in AutoFill settings. A vault passphrase or \(model.biometry == .none ? "device authentication" : model.biometry.name) may be needed when using a credential."
                            )
                        }
                    }
                    if let message = model.autoFillMessage {
                        CalloutView(symbol: "exclamationmark.triangle", tint: R9.warn, text: message)
                    }
                case .cancelled:
                    ProgressView()
                }
                if let message = model.message {
                    CalloutView(symbol: "exclamationmark.triangle.fill", tint: R9.warn, text: message)
                }
            }
        } actions: {
            switch model.step {
            case .instructions:
                Button("Select the iCloud vault file") { showsPicker = true }
                    .buttonStyle(R9PrimaryButtonStyle())
                cancel
            case .passphrase:
                Button(action: open) {
                    if model.isWorking {
                        ProgressView().tint(.white).accessibilityLabel("Opening the vault")
                    } else {
                        Text("Open the vault")
                    }
                }
                .buttonStyle(R9PrimaryButtonStyle())
                .disabled(model.isWorking || passphrase.isEmpty)
                Button("Select another file") {
                    passphrase = ""
                    model.chooseAnotherFile()
                    showsPicker = true
                }
                .buttonStyle(R9SecondaryButtonStyle())
                .disabled(model.isWorking)
                cancel
            case .faceID:
                Button("Unlock with \(model.biometry.name)") { model.turnOnFaceID() }
                    .buttonStyle(R9PrimaryButtonStyle())
                Button("Not now") { model.notNow() }.buttonStyle(R9SecondaryButtonStyle())
                cancel
            case .done:
                if model.autoFillEnabled == true {
                    Button("Open credentials") { model.complete() }.buttonStyle(R9PrimaryButtonStyle())
                } else {
                    Button("Enable AutoFill") { Task { await model.enableAutoFill() } }
                        .buttonStyle(R9PrimaryButtonStyle())
                    Button("Later") { model.complete() }.buttonStyle(R9SecondaryButtonStyle())
                }
                if model.cleanupPending { cancel }
            case .cancelled:
                EmptyView()
            }
        }
        .r9SurfaceBackground()
        .sheet(isPresented: $showsPicker) {
            ICloudVaultFilePicker { url in
                showsPicker = false
                if let url { model.selectFile(url) }
            }
        }
        .task(id: scenePhase) {
            if scenePhase == .active { await model.refreshAutoFillState() }
        }
        .task(id: model.step) { await model.refreshAutoFillState() }
        .onChange(of: scenePhase) { _, phase in
            if phase == .background {
                passphrase = ""
                showsPicker = false
            }
        }
        .onDisappear { passphrase = "" }
    }

    private func note(_ text: String) -> some View {
        Text(text)
            .font(.subheadline)
            .foregroundStyle(R9.mut)
            .fixedSize(horizontal: false, vertical: true)
            .padding(.vertical, 12)
    }

    private var passphraseField: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Passphrase")
                .font(.subheadline)
                .foregroundStyle(R9.mut)
                .accessibilityHidden(true)
            SecureField("Passphrase", text: $passphrase, prompt: Text(verbatim: ""))
                .textFieldStyle(.plain)
                .foregroundStyle(R9.fg)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .focused($focused)
                .disabled(model.isWorking)
                .onSubmit(open)
                .accessibilityLabel("Passphrase")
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

    private var cancel: some View {
        Button("Cancel") {
            passphrase = ""
            Task { await model.cancel() }
        }
        .buttonStyle(R9SecondaryButtonStyle())
    }

    private func open() {
        let typed = passphrase
        passphrase = ""
        Task { await model.open(passphrase: typed) }
    }
}

/// Open the original provider file. SwiftUI's importer does not expose `asCopy`.
struct ICloudVaultFilePicker: UIViewControllerRepresentable {
    let onSelected: @MainActor (URL?) -> Void

    func makeUIViewController(context: Context) -> UIDocumentPickerViewController {
        let type = UTType(exportedAs: "com.wydrox.apassy.vault", conformingTo: .data)
        let picker = UIDocumentPickerViewController(forOpeningContentTypes: [type], asCopy: false)
        picker.allowsMultipleSelection = false
        picker.delegate = context.coordinator
        return picker
    }

    func updateUIViewController(_ controller: UIDocumentPickerViewController, context: Context) {}
    func makeCoordinator() -> Coordinator { Coordinator(onSelected: onSelected) }

    final class Coordinator: NSObject, UIDocumentPickerDelegate {
        let onSelected: @MainActor (URL?) -> Void
        init(onSelected: @escaping @MainActor (URL?) -> Void) { self.onSelected = onSelected }
        func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
            onSelected(urls.first)
        }
        func documentPickerWasCancelled(_ controller: UIDocumentPickerViewController) {
            onSelected(nil)
        }
    }
}
