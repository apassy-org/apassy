import SwiftUI
import UIKit
import UniformTypeIdentifiers

/// "Save to iCloud Drive": the passphrase, then a folder. A new file; no other file changes.
struct ICloudCopyView: View {
    @Bindable var model: ICloudCopyModel
    /// The button after the file is there, and the one that leaves without it.
    let done: String
    let skip: String
    let close: () -> Void
    @Environment(\.scenePhase) private var scenePhase
    @State private var passphrase = ""
    @State private var showsPicker = false

    var body: some View {
        PairingScreen {
            VStack(spacing: 24) {
                if model.isSaved {
                    PairingHero(
                        symbol: "checkmark.seal.fill", tint: R9.ok, title: "Saved to the iCloud file",
                        message: "Open this file on your other devices with the same passphrase.")
                } else {
                    PairingHero(
                        symbol: "icloud", title: "Save to iCloud Drive?",
                        message: "This vault is only on this iPhone. iCloud gets an encrypted file.")
                    VaultUtilityCard {
                        VaultPassphraseField(title: "Passphrase", text: $passphrase, isDisabled: model.isWorking)
                            .padding(.vertical, R9.inset)
                    }
                }
                if let message = model.message {
                    CalloutView(symbol: "exclamationmark.triangle.fill", tint: R9.warn, text: message)
                }
            }
        } actions: {
            if model.isSaved {
                Button(done, action: close).buttonStyle(R9PrimaryButtonStyle())
            } else {
                Button {
                    if model.canContinue { save(to: nil) } else { showsPicker = true }
                } label: {
                    if model.isWorking {
                        ProgressView().tint(.white).accessibilityLabel("Saving the vault")
                    } else {
                        Text(model.canContinue ? "Try the same folder again" : "Save to iCloud Drive")
                    }
                }
                .buttonStyle(R9PrimaryButtonStyle())
                .disabled(model.isWorking || passphrase.isEmpty)
                .accessibilityIdentifier("copy.save")
                if model.canContinue {
                    Button("Select another folder") { showsPicker = true }
                        .buttonStyle(R9SecondaryButtonStyle())
                        .disabled(model.isWorking || passphrase.isEmpty)
                }
                Button(skip, action: close)
                    .buttonStyle(R9SecondaryButtonStyle())
                    .disabled(model.isWorking)
            }
        }
        .r9SurfaceBackground()
        .sheet(isPresented: $showsPicker) {
            ICloudFolderPicker { folder in
                showsPicker = false
                if let folder { save(to: folder) }
            }
        }
        .task { await model.refresh() }
        .onChange(of: scenePhase) { _, phase in
            if phase == .background {
                passphrase = ""
                showsPicker = false
            }
        }
        .onDisappear { passphrase = "" }
    }

    private func save(to folder: URL?) {
        let typed = passphrase
        passphrase = ""
        Task { await model.save(folder: folder, passphrase: typed) }
    }
}

/// The folder for the first iCloud file.
private struct ICloudFolderPicker: UIViewControllerRepresentable {
    let onSelected: @MainActor (URL?) -> Void

    func makeUIViewController(context: Context) -> UIDocumentPickerViewController {
        let picker = UIDocumentPickerViewController(forOpeningContentTypes: [.folder], asCopy: false)
        picker.allowsMultipleSelection = false
        picker.delegate = context.coordinator
        return picker
    }

    func updateUIViewController(_ controller: UIDocumentPickerViewController, context: Context) {}
    func makeCoordinator() -> ICloudVaultFilePicker.Coordinator { .init(onSelected: onSelected) }
}
