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

    private var passphrasesDiffer: Bool {
        !repeatedPassphrase.isEmpty && !passphrase.utf8.elementsEqual(repeatedPassphrase.utf8)
    }

    /// An error of the vault or the file. A repeated passphrase that differs shows at its field.
    private var errorText: String? {
        fileError ?? model.error?.userMessage
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            R9Identity(
                symbol: "shield-check", title: "Create a vault", subtitle: "Your credentials, encrypted on this Mac."
            )
            .accessibilityAddTraits(.isHeader)
            .padding(.horizontal, R9.inset)
            divider
            VStack(alignment: .leading, spacing: DS.s4) {
                fields
                message(
                    "No one, including Apassy, can recover a lost passphrase. Write it down somewhere safe.",
                    symbol: "exclamationmark.triangle", color: R9.warn
                )
            }
            .padding(R9.inset)
            .disabled(model.isWorking)
            if model.touchIDAvailable {
                divider
                touchIDRow
            }
            if model.session?.state == .noVault {
                OpenVaultEntry(disabled: model.isWorking)
                    .buttonStyle(.link)
                    .padding(.horizontal, R9.inset)
                    .padding(.bottom, DS.s4)
            }
            if let errorText {
                message(errorText, symbol: "exclamationmark.circle", color: R9.bad)
                    .padding(.horizontal, R9.inset)
                    .padding(.bottom, DS.s4)
            }
            divider
            actions
        }
        .fixedSize(horizontal: false, vertical: true)
        .frame(width: DS.sheet)
        .background(R9.panel)
        .onChange(of: errorText) {
            if let errorText { AccessibilityNotification.Announcement(errorText).post() }
        }
        .modifier(OpenVaultPresentation(
            session: model, insideCreateSheet: true, hasEdits: !passphrase.isEmpty || !repeatedPassphrase.isEmpty
        ))
        .fileImporter(isPresented: $showImporter, allowedContentTypes: VaultFileTypes.all) {
            switch $0 {
            case .success(let url):
                Task {
                    if let opener = devices?.openVault, opener.isAvailable {
                        await opener.openFile(url, session: model)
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

    private var divider: some View {
        Rectangle().fill(R9.stroke).frame(height: 1)
    }

    /// The names and the fields in two columns. Each field has its own accessibility label, so
    /// VoiceOver skips the name beside it.
    private var fields: some View {
        Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: DS.s4, verticalSpacing: DS.s3) {
            GridRow {
                fieldName("Name")
                TextField("Name", text: $name, prompt: Text(verbatim: ""))
                    .accessibilityLabel("Name")
            }
            GridRow {
                fieldName("Passphrase")
                VStack(alignment: .leading, spacing: DS.s1) {
                    SecureField("Passphrase", text: $passphrase, prompt: Text(verbatim: ""))
                        .accessibilityLabel("Passphrase")
                    Text("Use at least \(VaultPassphrase.minimumBytes) characters.")
                        .font(.system(size: 13))
                        .foregroundStyle(R9.mut)
                }
            }
            GridRow {
                fieldName("Repeat passphrase")
                VStack(alignment: .leading, spacing: DS.s1) {
                    SecureField("Repeat passphrase", text: $repeatedPassphrase, prompt: Text(verbatim: ""))
                        .accessibilityLabel("Repeat passphrase")
                    if passphrasesDiffer {
                        message("The passphrases do not match.", symbol: "exclamationmark.circle", color: R9.bad)
                    }
                }
            }
        }
        .labelsHidden()
        .textFieldStyle(.roundedBorder)
        .controlSize(.large)
    }

    private func fieldName(_ name: String) -> some View {
        Text(name)
            .font(.system(size: 13))
            .foregroundStyle(R9.mut)
            .accessibilityHidden(true)
    }

    private func message(_ text: String, symbol: String, color: Color) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: DS.s1_5) {
            Image(systemName: symbol).accessibilityHidden(true)
            Text(text).fixedSize(horizontal: false, vertical: true)
        }
        .font(.system(size: 13))
        .foregroundStyle(color)
    }

    private var touchIDRow: some View {
        Toggle(isOn: $touchID) {
            VStack(alignment: .leading, spacing: DS.s0_5) {
                Text("Unlock with Touch ID")
                    .font(.system(size: 14))
                    .foregroundStyle(R9.fg)
                Text("Touch ID unlocks the vault. The passphrase still works.")
                    .font(.system(size: 13))
                    .foregroundStyle(R9.mut)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .toggleStyle(.switch)
        .tint(R9.blue)
        .disabled(model.isWorking)
        .padding(.horizontal, R9.inset)
        .padding(.vertical, DS.s3)
        .frame(minHeight: R9.rowHeight)
    }

    private var actions: some View {
        HStack(spacing: DS.s2) {
            Button("Open Vault File…") {
                fileError = nil
                model.clearError()
                showImporter = true
            }
            .buttonStyle(R9SecondaryButtonStyle())
            .disabled(model.isWorking)
            Spacer()
            if let cancel {
                Button("Cancel", role: .cancel, action: cancel)
                    .buttonStyle(R9SecondaryButtonStyle())
                    .keyboardShortcut(.cancelAction)
                    .disabled(model.isWorking)
            }
            Button("Create Vault", action: create)
                .buttonStyle(R9PrimaryButtonStyle())
                .keyboardShortcut(.defaultAction)
                .disabled(!canCreate)
        }
        .padding(.horizontal, R9.inset)
        .padding(.vertical, DS.s3)
        .frame(minHeight: DS.tray)
    }

    private func create() {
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
