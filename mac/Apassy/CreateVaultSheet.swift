import ApassyMacKit
import SwiftUI
import UniformTypeIdentifiers

struct CreateVaultSheet: View {
    let model: SessionModel
    var cancel: (() -> Void)? = nil
    @State private var name = "Personal"
    @State private var passphrase = ""
    @State private var repeatedPassphrase = ""
    @State private var touchID = true
    @Environment(DevicesModel.self) private var devices: DevicesModel?
    @State private var showImporter = false
    @State private var fileError: String?

    private var vaultName: String {
        name.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private var canCreate: Bool {
        !vaultName.isEmpty && VaultPassphrase.meetsMinimumLength(passphrase)
            && passphrase.utf8.elementsEqual(repeatedPassphrase.utf8) && !model.isWorking
    }

    private var errorText: String? {
        if let fileError { return fileError }
        if let error = model.error { return error.userMessage }
        if !repeatedPassphrase.isEmpty && !passphrase.utf8.elementsEqual(repeatedPassphrase.utf8) {
            return "The passphrases do not match."
        }
        return nil
    }

    var body: some View {
        VStack(spacing: 0) {
            Form {
                Section {
                    TextField("Name", text: $name)
                    SecureField("Passphrase", text: $passphrase)
                    Text("Use at least \(VaultPassphrase.minimumBytes) characters.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                    SecureField("Repeat passphrase", text: $repeatedPassphrase)
                } header: {
                    HStack(spacing: DS.s3) {
                        Tile(icon: "shield-check", size: DS.lead)
                        VStack(alignment: .leading, spacing: 1) {
                            Text("Create a vault").font(.system(size: 15, weight: .semibold)).foregroundStyle(.primary)
                            Text("Your credentials, encrypted on this Mac.").font(.callout).foregroundStyle(.secondary)
                        }
                    }
                    .textCase(nil)
                    .padding(.bottom, DS.s2)
                } footer: {
                    Text("No one, including Apassy, can recover a lost passphrase. Write it down somewhere safe.")
                        .font(.callout)
                        .foregroundStyle(Color.productionText)
                }
                if model.touchIDAvailable {
                    Section {
                        Toggle(isOn: $touchID) {
                            Text("Unlock with Touch ID")
                            Text("Touch ID unlocks the vault. The passphrase still works.")
                        }
                    }
                }
                if model.session?.state == .noVault {
                    OpenVaultEntry(disabled: model.isWorking)
                }
                if let errorText {
                    Text(errorText).font(.callout).foregroundStyle(Color.productionText)
                }
            }
            .formStyle(.grouped)
            .scrollDisabled(true)
            .fixedSize(horizontal: false, vertical: true)
            .disabled(model.isWorking)
            HStack(spacing: DS.s2) {
                Button("Open Vault File…") {
                    fileError = nil
                    model.clearError()
                    showImporter = true
                }
                .disabled(model.isWorking)
                Spacer()
                if let cancel {
                    Button("Cancel", role: .cancel, action: cancel)
                        .keyboardShortcut(.cancelAction)
                        .disabled(model.isWorking)
                }
                PrimaryButton(title: "Create Vault", enabled: canCreate) {
                    guard canCreate else { return }
                    let input = VaultPassphrase(passphrase)
                    let name = vaultName
                    let enableTouchID = model.touchIDAvailable && touchID
                    passphrase = ""
                    repeatedPassphrase = ""
                    fileError = nil
                    Task { await model.create(name: name, passphrase: input, touchID: enableTouchID) }
                }
            }
            .padding(.horizontal, DS.s5)
            .frame(maxWidth: .infinity)
            .frame(height: DS.tray)
            .background(.background)
        }
        .frame(width: DS.sheet)
        .modifier(OpenVaultPresentation(
            session: model, insideCreateSheet: true, hasEdits: !passphrase.isEmpty || !repeatedPassphrase.isEmpty
        ))
        .fileImporter(isPresented: $showImporter, allowedContentTypes: VaultFileTypes.all) {
            switch $0 {
            case .success(let url):
                Task {
                    if let opener = devices?.openVault, opener.isAvailable {
                        do {
                            if try await opener.openLocalFile(url) { await model.load() }
                        } catch {
                            fileError = (error as? DevicesFailure).map { deviceDisplayText($0.message) }
                                ?? "Apassy could not open the vault file."
                        }
                    } else {
                        let scoped = url.startAccessingSecurityScopedResource()
                        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
                        await model.open(path: url.path)
                    }
                }
            case .failure:
                fileError = "Apassy could not open the vault file."
            }
        }
    }
}

#if DEBUG
#Preview("Create vault · Light") {
    FixturePreview(state: .noVault) { CreateVaultSheet(model: $0) }
        .preferredColorScheme(.light)
}

#Preview("Create vault · Dark") {
    FixturePreview(state: .noVault) { CreateVaultSheet(model: $0) }
        .preferredColorScheme(.dark)
}
#endif
