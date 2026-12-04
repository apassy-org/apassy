import ApassyMacKit
import SwiftUI
import UniformTypeIdentifiers

struct CreateVaultSheet: View {
    let model: SessionModel
    @State private var name = "Personal"
    @State private var passphrase = ""
    @State private var repeatedPassphrase = ""
    @State private var touchID = true
    @State private var showImporter = false
    @State private var fileError = false

    private var vaultName: String {
        name.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private var canCreate: Bool {
        !vaultName.isEmpty && !passphrase.isEmpty && passphrase == repeatedPassphrase && !model.isWorking
    }

    private var errorText: String? {
        if fileError { return "Apassy could not open the vault file." }
        if let error = model.error { return error.userMessage }
        if !repeatedPassphrase.isEmpty && repeatedPassphrase != passphrase {
            return "The passphrases do not match."
        }
        return nil
    }

    private var touchIDSelection: Binding<Bool> {
        Binding {
            model.touchIDAvailable && touchID
        } set: { touchID = $0 }
    }

    var body: some View {
        VStack(spacing: 0) {
            Form {
                Section {
                    TextField("Name", text: $name)
                    SecureField("Passphrase", text: $passphrase)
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
                Section {
                    Toggle(isOn: touchIDSelection) {
                        Text("Unlock with Touch ID")
                        Text(model.touchIDAvailable
                             ? "Touch ID unlocks the vault. The passphrase still works."
                             : "Touch ID is not available on this Mac.")
                    }
                    .disabled(!model.touchIDAvailable)
                }
                if let errorText {
                    Text(errorText).font(.callout).foregroundStyle(Color.productionText)
                }
            }
            .formStyle(.grouped)
            .disabled(model.isWorking)
            HStack(spacing: DS.s2) {
                Button("Open Vault File…") {
                    fileError = false
                    model.clearError()
                    showImporter = true
                }
                .disabled(model.isWorking)
                Spacer()
                PrimaryButton(title: "Create Vault", enabled: canCreate) {
                    let input = passphrase
                    let name = vaultName
                    let enableTouchID = touchIDSelection.wrappedValue
                    passphrase = ""
                    repeatedPassphrase = ""
                    fileError = false
                    Task { await model.create(name: name, passphrase: input, touchID: enableTouchID) }
                }
            }
            .padding(.horizontal, DS.s5)
            .frame(maxWidth: .infinity)
            .frame(height: DS.tray)
        }
        .frame(width: DS.sheet, height: 400)
        .fileImporter(isPresented: $showImporter, allowedContentTypes: [UTType(filenameExtension: "apassy") ?? .data]) {
            switch $0 {
            case .success(let url):
                Task {
                    let scoped = url.startAccessingSecurityScopedResource()
                    defer { if scoped { url.stopAccessingSecurityScopedResource() } }
                    await model.open(path: url.path)
                }
            case .failure:
                fileError = true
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
