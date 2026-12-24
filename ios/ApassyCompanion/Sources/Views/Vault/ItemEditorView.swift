import ApassyVaultKit
import SwiftUI

/// The form of a new or an edited item, in a sheet.
struct ItemEditorView: View {
    @State private var model: ItemEditorModel
    var onSaved: ([(id: UInt64, title: String)], String?) -> Void
    @Environment(VaultModel.self) private var vault
    @Environment(\.dismiss) private var dismiss
    /// The built-in field that the generator fills.
    @State private var generatorField: GeneratorTarget?
    @State private var scanningCode = false
    @State private var confirmsDiscard = false
    @State private var showsOptionalDetails = false
    @State private var scanNote: String?
    /// The editor is closing: every `SecretInput` shows an empty field (see `leaveEditor`).
    @State private var closing = false

    struct GeneratorTarget: Identifiable {
        let name: String
        var id: String { name }
    }

    init(
        model: ItemEditorModel,
        onSaved: @escaping ([(id: UInt64, title: String)], String?) -> Void = { _, _ in }
    ) {
        _model = State(initialValue: model)
        self.onSaved = onSaved
    }

    var body: some View {
        NavigationStack {
            R9Form {
                Section {
                    TextField("Name (required)", text: $model.title)
                        .font(.headline)
                } header: {
                    R9SectionHeader("Name")
                }
                if model.template != nil {
                    R9TemplateSections(model: model)
                } else {
                    mainFields
                }
                if let passkey = model.passkey {
                    Section {
                        LabeledContent("Website", value: passkey.rpID)
                        if !passkey.accountName.isEmpty {
                            LabeledContent("Account", value: passkey.accountName)
                        }
                    } header: {
                        Label("Passkey", systemImage: "person.badge.key")
                    } footer: {
                        Text(
                            "The passkey stays as it is, and the password is optional. Remove the passkey on the item screen."
                        )
                    }
                }
                if model.kind == .login {
                    Section {
                        TextField("https://example.com", text: $model.website)
                            .keyboardType(.URL)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                    } header: {
                        R9SectionHeader("Website (optional)")
                    } footer: {
                        Text("Add a website to find this login in AutoFill and browser suggestions.")
                    }
                }
                if !model.folders.isEmpty || model.folder != nil {
                    Section {
                        FolderMenuRow(folders: model.folders, selection: $model.folder)
                    }
                }
                Section {
                    DisclosureGroup("Optional details", isExpanded: $showsOptionalDetails) { EmptyView() }
                }
                if showsOptionalDetails {
                    if model.kind == .login { loginExtras }
                    detailsSection
                    tagsSection
                    Section {
                        TextField("Notes", text: $model.notes, axis: .vertical)
                            .lineLimit(3...12)
                    } header: {
                        R9SectionHeader("Notes")
                    } footer: {
                        if model.template != nil {
                            Text("Search finds the notes and the tags. Do not put protected text there.")
                        }
                    }
                }
                if model.isNew, !model.validationMessages.isEmpty {
                    Section(r9: "Still needed") {
                        ForEach(model.validationMessages, id: \.self) { message in
                            Text(message).foregroundStyle(R9.mut)
                        }
                    }
                }
                if let error = model.error {
                    Section {
                        Label(error, systemImage: "exclamationmark.triangle.fill")
                            .foregroundStyle(R9.bad)
                    }
                }
            }
            .disabled(model.isSaving)
            .environment(\.blanksSecretInputs, closing)
            .navigationTitle(title)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel", role: .cancel, action: cancel)
                        .disabled(model.isSaving || closing)
                        .confirmationDialog(
                            model.isUnfinished ? "Leave the saved item?" : "Discard changes?",
                            isPresented: $confirmsDiscard, titleVisibility: .visible
                        ) {
                            Button(
                                model.isUnfinished ? "Close Editor" : "Discard Changes", role: .destructive
                            ) {
                                leaveEditor()
                            }
                            Button("Keep Editing") { confirmsDiscard = false }
                        } message: {
                            if model.moveFailure != nil {
                                Text(
                                    "The last saved version stays in \(FolderMenu.label(model.folders, model.savedFolder)). Any later edits will be discarded."
                                )
                            } else {
                                Text("Your unsaved changes will be lost.")
                            }
                        }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(role: .confirm) {
                        Task {
                            if await model.save(in: vault) != nil {
                                leaveEditor()
                            }
                        }
                    } label: {
                        if model.isSaving { ProgressView() } else { Text("Save") }
                    }
                    .disabled(model.isSaving || closing)
                }
            }
            .sheet(item: $generatorField) { target in
                GeneratorView(model: GeneratorModel(service: vault.service)) { value in
                    guard !model.isSaving else { return }
                    model.values[target.name] = value
                }
                .environment(vault)
                .r9Sheet()
            }
            .sheet(isPresented: $scanningCode) { otpScanner.r9Sheet() }
        }
        .interactiveDismissDisabled(model.preventsDismissal)
        .task {
            showsOptionalDetails = !model.isNew
            await model.loadFolders(from: vault.service)
        }
    }

    /// Closes the editor with its secret fields empty. iOS takes a form with a user name and a
    /// secure field for a sign-in and, when the fields leave the screen, reads them and offers to
    /// keep the password in Apple Passwords (Apple asks a sign-in to clear its fields only after
    /// that read). Saving an item is no sign-in: the fields go blank first, so there is nothing to
    /// read. The values stay in the model.
    private func leaveEditor() {
        guard !model.isSaving, !closing else { return }
        model.reportSavedResult(to: onSaved)
        closing = true
        Task {
            // A state change draws at the next update; a short wait puts that update before the
            // sheet starts to leave.
            try? await Task.sleep(for: .milliseconds(100))
            dismiss()
        }
    }

    private func cancel() {
        guard !model.isSaving else { return }
        if model.preventsDismissal { confirmsDiscard = true } else { dismiss() }
    }

    private var title: String {
        guard model.isNew else { return "Edit “\(model.existing?.title ?? "")”" }
        return model.type.newTitle
    }

    // MARK: Fields of the kind

    @ViewBuilder
    private var mainFields: some View {
        Section {
            if model.kind == .custom {
                if model.isNew {
                    TextField("Field name (required), such as wifi_password", text: $model.customName)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .font(.body.monospaced())
                } else {
                    LabeledContent("Field name", value: model.customName)
                }
                SecretInput(
                    placeholder: model.isNew ? "Secret value (required)" : "Unchanged",
                    text: $model.customValue)
            }
            ForEach(model.specs) { spec in
                if spec.secret {
                    VStack(alignment: .leading, spacing: 4) {
                        Text(spec.required ? "\(spec.label) (required)" : spec.label)
                            .font(.caption)
                            .foregroundStyle(R9.mut)
                        if model.removedSecrets.contains(spec.name) {
                            HStack {
                                Text("Removed on save")
                                    .foregroundStyle(R9.mut)
                                Spacer()
                                Button("Undo") { model.removedSecrets.remove(spec.name) }
                                    .buttonStyle(.borderless)
                            }
                        } else {
                            SecretInput(
                                placeholder: model.isUnchanged(spec.name) ? "Unchanged" : spec.label,
                                text: value(spec.name), multiline: spec.multiline,
                                onGenerate: spec.role == .password
                                    ? { generatorField = GeneratorTarget(name: spec.name) } : nil)
                        }
                        if !spec.required, model.storedSecrets.contains(spec.name),
                            !model.removedSecrets.contains(spec.name)
                        {
                            Button("Remove \(VaultText.phrase(spec.label))", role: .destructive) {
                                model.values[spec.name] = nil
                                model.removedSecrets.insert(spec.name)
                            }
                            .buttonStyle(.borderless)
                            .font(.footnote)
                        }
                    }
                } else {
                    VStack(alignment: .leading, spacing: 4) {
                        Text(spec.required ? "\(spec.label) (required)" : spec.label)
                            .font(.caption)
                            .foregroundStyle(R9.mut)
                        TextField(
                            spec.label, text: value(spec.name), axis: spec.multiline ? .vertical : .horizontal
                        )
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .font(spec.multiline ? .footnote.monospaced() : .body)
                        .keyboardType(spec.role == .username ? .emailAddress : .default)
                    }
                }
            }
        } header: {
            Text(model.kind.label)
        } footer: {
            if !model.isNew {
                Text("A secret that you leave empty keeps its stored value.")
            }
        }
    }

    private var loginExtras: some View {
        Section {
            if model.otpRemoved {
                HStack {
                    Text("Removed on save")
                        .foregroundStyle(R9.mut)
                    Spacer()
                    Button("Undo") { model.otpRemoved = false }
                        .buttonStyle(.borderless)
                }
            } else {
                SecretInput(
                    placeholder: model.otpStored ? "Unchanged" : "otpauth:// link or setup key",
                    text: $model.otp)
                Button("Scan QR code", systemImage: "qrcode.viewfinder") {
                    scanNote = nil
                    scanningCode = true
                }
                if model.otpStored {
                    Button("Remove one-time password", role: .destructive) {
                        model.otp = ""
                        model.otpRemoved = true
                    }
                }
            }
        } header: {
            R9SectionHeader("One-time password")
        } footer: {
            Text("The setup code of the website: the QR code, or the key under it.")
        }
    }

    private var otpScanner: some View {
        NavigationStack {
            VStack(spacing: 16) {
                CodeScannerPanel(
                    accessibilityLabel: "Camera for the setup code",
                    use: "to read the setup code of the one-time password"
                ) { text in
                    if let uri = VaultText.otpURI(from: text) {
                        model.otp = uri
                        scanningCode = false
                    } else {
                        scanNote = "This is not the setup code of a one-time password."
                    }
                }
                if let scanNote {
                    CalloutView(symbol: "exclamationmark.triangle.fill", text: scanNote)
                }
                Spacer()
            }
            .padding()
            .navigationTitle("Scan the setup code")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(role: .close) { scanningCode = false }
                }
            }
        }
    }

    // MARK: Custom details

    private var detailsSection: some View {
        Section {
            ForEach($model.details) { $detail in
                VStack(alignment: .leading, spacing: 8) {
                    TextField("Label", text: $detail.label)
                        .font(.caption.weight(.semibold))
                    if detail.hidden {
                        SecretInput(placeholder: detail.stored ? "Unchanged" : "Value", text: $detail.value)
                    } else {
                        TextField("Value", text: $detail.value, axis: .vertical)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                    }
                    Toggle("Hidden", isOn: $detail.hidden)
                        .font(.footnote)
                }
            }
            .onDelete { model.removeDetails(at: $0) }
            Button("Add a detail", systemImage: "plus.circle") { model.addDetail() }
                .disabled(!model.canAddDetail)
        } header: {
            R9SectionHeader("Custom details")
        } footer: {
            Text("At most 10. A hidden detail shows only after Face ID or the passphrase.")
        }
    }

    private var tagsSection: some View {
        Section {
            if !model.tags.isEmpty {
                FlowLayout(spacing: 8) {
                    ForEach(model.tags, id: \.self) { tag in
                        TagChip(text: tag) { model.removeTag(tag) }
                    }
                }
                .padding(.vertical, 4)
            }
            HStack {
                TextField("Add a tag", text: $model.pendingTag)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .submitLabel(.done)
                    .onSubmit(addTag)
                Button("Add", action: addTag)
                    .buttonStyle(.borderless)
                    .disabled(model.pendingTag.trimmingCharacters(in: .whitespaces).isEmpty)
            }
            if let message = model.tagMessage {
                Text(message)
                    .font(.footnote)
                    .foregroundStyle(R9.bad)
            }
        } header: {
            R9SectionHeader("Tags")
        }
    }

    private func addTag() {
        model.commitPendingTag()
    }

    private func value(_ name: String) -> Binding<String> {
        Binding(get: { model.values[name] ?? "" }, set: { model.values[name] = $0 })
    }
}

extension EnvironmentValues {
    /// Set by `ItemEditorView` while it closes: every `SecretInput` shows an empty field.
    @Entry var blanksSecretInputs = false
}

/// A secret that the owner types: hidden with a show button, or in several lines for a key.
struct SecretInput: View {
    let placeholder: String
    @Binding var text: String
    var multiline = false
    var onGenerate: (() -> Void)?
    @State private var shows = false
    @Environment(\.blanksSecretInputs) private var blank

    var body: some View {
        // While the editor closes, the field shows nothing; the value stays in `text`.
        let shown = blank ? .constant("") : $text
        HStack(spacing: 12) {
            Group {
                if multiline {
                    // A key is pasted in several lines; a secure field would join them.
                    TextField(placeholder, text: shown, axis: .vertical)
                        .font(.footnote.monospaced())
                        .lineLimit(3...8)
                } else if shows {
                    TextField(placeholder, text: shown)
                        .font(.body.monospaced())
                } else {
                    SecureField(placeholder, text: shown)
                }
            }
            .textInputAutocapitalization(.never)
            .autocorrectionDisabled()
            if !multiline {
                Button {
                    shows.toggle()
                } label: {
                    Image(systemName: shows ? "eye.slash" : "eye")
                }
                .buttonStyle(.borderless)
                .accessibilityLabel(shows ? "Hide what you typed" : "Show what you typed")
            }
            if let onGenerate {
                Button(action: onGenerate) {
                    Label("Generate", systemImage: "dice")
                        .labelStyle(.iconOnly)
                }
                .buttonStyle(.borderless)
                .accessibilityLabel("Generate a password")
            }
        }
    }
}
