import ApassyMacKit
import SwiftUI

struct ItemEditSheet: View {
    let model: ItemEditModel
    let id: Int64

    @Environment(\.dismiss) private var dismiss
    @Environment(\.mainWindowContentHeight) private var contentHeight
    @State private var form: ItemForm?
    @State private var editor = ItemEditorDraft()
    @State private var production = false
    @State private var saved: ItemSaved?
    @State private var isSaving = false
    @State private var environmentPending = false
    @State private var error: String?

    var body: some View {
        VStack(spacing: 0) {
            if let form {
                Form {
                    ItemDraftFields(editor: $editor, stored: form.secrets)
                        .disabled(isSaving || environmentPending || saved != nil)
                    Section {
                        Picker("Production", selection: $production) {
                            Text("Off").tag(false)
                            Text("On").tag(true)
                        }
                        .disabled(isSaving || environmentPending || saved != nil)
                    }
                    if let saved {
                        Section {
                            if let check = model.ownerCheck, check.item.flatMap(Int64.init(exactly:)) == saved.id {
                                ItemOwnerCheck(check: check, model: model)
                            } else if environmentPending {
                                ProgressView()
                            } else {
                                Text("Apassy saved the credential fields. Confirm the Production change.")
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                    if let error {
                        Text(error).font(.callout).foregroundStyle(Color.warningText)
                    }
                }
                .formStyle(.grouped)
            } else if let error {
                Text(error).font(.callout).foregroundStyle(Color.warningText).padding(DS.s5)
            } else {
                ProgressView().frame(maxHeight: .infinity)
            }
            Divider()
            HStack(spacing: DS.s2) {
                Spacer()
                Button("Cancel") {
                    Task {
                        if environmentPending { await model.cancel(checkID: nil) }
                        dismiss()
                    }
                }
                .keyboardShortcut(.cancelAction)
                .disabled(isSaving)
                Button(saved == nil ? "Save" : "Confirm Production Change", action: save)
                    .buttonStyle(.borderedProminent)
                    .disabled(form == nil || editor.draft.name.isEmpty || isSaving || environmentPending)
            }
            .padding(DS.s4)
            .background(.background)
        }
        .frame(width: DS.sheet, height: min(560, contentHeight))
        .navigationTitle("Edit Credential")
        .interactiveDismissDisabled(isSaving || environmentPending)
        .task {
            do {
                let form = try await model.form(id: id)
                self.form = form
                editor = ItemEditorDraft(form.draft)
                production = form.environment == .production
            } catch {
                if !Task.isCancelled { self.error = ItemEditModel.displayMessage(error) }
            }
        }
        .onChange(of: model.status) { _, status in
            guard environmentPending else { return }
            switch status {
            case .done(let attempt) where attempt.id == id && attempt.outcome == .saved:
                dismiss()
            case .failed(let reason):
                environmentPending = false
                error = reason
            case .idle:
                environmentPending = false
            default:
                break
            }
        }
        .onDisappear {
            editor.wipeInputs()
            if environmentPending, model.isWorking {
                Task { await model.cancel(checkID: nil) }
            }
        }
    }

    private func save() {
        guard let form, !isSaving, !environmentPending else { return }
        error = nil
        if let saved {
            setEnvironment(after: saved)
            return
        }
        isSaving = true
        let input = editor.consume()
        Task {
            defer { isSaving = false }
            do {
                let saved = try await model.save(
                    input.draft, original: form, secrets: input.secrets, detailSecrets: input.details
                )
                if production == (form.environment == .production) {
                    dismiss()
                } else {
                    self.saved = saved
                    setEnvironment(after: saved)
                }
            } catch {
                self.error = ItemEditModel.displayMessage(error)
            }
        }
    }

    private func setEnvironment(after saved: ItemSaved) {
        environmentPending = true
        Task {
            await model.changeEnvironment(id: saved.id, revision: saved.revision, to: production ? .production : .development)
            if !model.isWorking, case .idle = model.status { environmentPending = false }
        }
    }
}

struct ItemEditorDraft {
    struct CustomDetail: Identifiable {
        let id = UUID()
        var draft: ItemDraftDetail
        var secret = ""
    }

    var draft: ItemDraft
    var secrets: [ItemSecretField: String] = [:]
    var details: [CustomDetail]

    init(_ draft: ItemDraft = ItemDraft()) {
        self.draft = draft
        details = draft.details.map { CustomDetail(draft: $0) }
    }

    mutating func consume() -> (draft: ItemDraft, secrets: [ItemSecretField: SecretInput], details: [SecretInput?]) {
        let saved = secrets.filter { !$0.value.isEmpty }.mapValues(SecretInput.init)
        let hidden = details.map { row in row.secret.isEmpty ? nil : SecretInput(row.secret) }
        draft.details = details.map(\.draft)
        wipeInputs()
        return (draft, saved, hidden)
    }

    mutating func wipeInputs() {
        secrets.removeAll()
        for index in details.indices { details[index].secret.removeAll() }
    }
}

struct ItemDraftFields: View {
    @Binding var editor: ItemEditorDraft
    let stored: ItemForm.StoredSecrets?

    var body: some View {
        Section {
            if stored == nil {
                Picker("Category", selection: $editor.draft.kind) {
                    ForEach(CredentialKind.allCases, id: \.self) { kind in Text(kind.title).tag(kind) }
                }
                .onChange(of: editor.draft.kind) { editor.secrets.removeAll() }
            }
            TextField("Name", text: $editor.draft.name)
            switch editor.draft.kind {
            case .apiKey:
                secretField("Token", field: .token)
            case .login:
                TextField("Username", text: $editor.draft.username)
                TextField("Website", text: $editor.draft.website)
                secretField("Password", field: .password)
            case .sshKey:
                TextField("Public key", text: $editor.draft.publicLabel)
                secretField("Private key", field: .privateKey)
                secretField("Key passphrase", field: .keyPassphrase)
            case .database:
                TextField("Host", text: $editor.draft.host)
                TextField("Database", text: $editor.draft.databaseName)
                TextField("Username", text: $editor.draft.username)
                secretField("Password", field: .password)
            case .custom:
                TextField("Field name", text: $editor.draft.fieldName)
                secretField("Secret value", field: .customValue)
            }
        } header: {
            Text(stored == nil ? "New Credential" : "Edit Credential")
                .font(.headline)
                .textCase(nil)
        }
        Section("Details") {
            TextField("Service", text: $editor.draft.service)
            TextField("Project", text: $editor.draft.project)
            TextField("Notes", text: $editor.draft.notes, axis: .vertical)
        }
        Section("Custom Details") {
            ForEach($editor.details) { $row in
                CustomDetailEditor(row: $row) {
                    let id = row.id
                    editor.details.removeAll { $0.id == id }
                }
            }
            Button("Add Custom Detail") {
                editor.details.append(.init(draft: ItemDraftDetail()))
            }
            .disabled(editor.details.count >= 10)
        }
    }

    private func secretField(_ label: String, field: ItemSecretField) -> some View {
        SecureField(label, text: Binding {
            editor.secrets[field, default: ""]
        } set: { value in
            editor.secrets[field] = value
        }, prompt: stored?[field] == true ? Text("Unchanged") : nil)
    }
}

private struct CustomDetailEditor: View {
    @Binding var row: ItemEditorDraft.CustomDetail
    let remove: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: DS.s2) {
            TextField("Label", text: $row.draft.label)
            if row.draft.hidden {
                SecureField("Value", text: $row.secret, prompt: row.draft.stored != nil ? Text("Unchanged") : nil)
            } else {
                TextField("Value", text: $row.draft.value)
                    .onChange(of: row.draft.value) { protectSetupKey() }
            }
            HStack {
                Toggle("Hidden", isOn: Binding {
                    row.draft.hidden
                } set: { hidden in
                    if hidden {
                        conceal()
                    } else {
                        row.secret.removeAll()
                        row.draft.stored = nil
                        row.draft.hidden = false
                    }
                })
                .disabled(oneTimePasswordLabel)
                Spacer()
                Button("Remove Detail", role: .destructive, action: remove)
            }
        }
        .onChange(of: row.draft.label) { protectSetupKey() }
    }

    private var oneTimePasswordLabel: Bool {
        let label = row.draft.label.lowercased().split(whereSeparator: \.isWhitespace).joined(separator: " ")
        for prefix in ["otp", "totp"] where label.hasPrefix(prefix) {
            let suffix = label.dropFirst(prefix.count)
            if suffix.isEmpty { return true }
            guard suffix.first == " " else { return false }
            let name = suffix.dropFirst()
            return !name.isEmpty && (
                name.utf8.allSatisfy { (48...57).contains($0) }
                    || (name.first == "(" && name.last == ")")
                    || (name.first == "[" && name.last == "]")
            )
        }
        return ["one-time", "one time", "one‑time"].contains { prefix in
            ["password", "code"].contains { word in
                let full = "\(prefix) \(word)"
                return label.hasPrefix(full)
                    && label.dropFirst(full.count).first.map { !$0.isLetter && !$0.isNumber } != false
            }
        }
    }

    private func protectSetupKey() {
        let value = row.draft.value.drop(while: \.isWhitespace).prefix(15).lowercased()
        if oneTimePasswordLabel || value == "otpauth://totp"
            || value.hasPrefix("otpauth://totp/") || value.hasPrefix("otpauth://totp?") {
            conceal()
        }
    }

    private func conceal() {
        if row.draft.hidden { return }
        row.secret = row.draft.value
        row.draft.value.removeAll()
        row.draft.hidden = true
    }
}
