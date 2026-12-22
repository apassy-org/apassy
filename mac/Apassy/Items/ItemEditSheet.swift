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
    /// The owner check for the stored note runs.
    @State private var isLoadingNote = false
    @State private var hideNote: Task<Void, Never>?
    @State private var error: String?
    /// The unlock of the vault that showed the item when the sheet opened. The form keeps it.
    @State private var unlockID: String?

    init(model: ItemEditModel, id: Int64) {
        self.model = model
        self.id = id
        _unlockID = State(initialValue: model.unlockID)
    }

    private var isLocked: Bool { isSaving || environmentPending || isLoadingNote || saved != nil }

    var body: some View {
        VStack(spacing: 0) {
            if let form {
                Form {
                    ItemDraftFields(editor: $editor, stored: form.secrets, showNote: showNote)
                        .disabled(isLocked)
                    if isLoadingNote, let check = model.ownerCheck, check.item.flatMap(Int64.init(exactly:)) == id {
                        Section { ItemOwnerCheck(check: check, model: model) }
                    }
                    Section {
                        Picker("Production", selection: $production) {
                            Text("Off").tag(false)
                            Text("On").tag(true)
                        }
                        .disabled(isLocked)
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
                    if saved == nil { ItemDraftProblems(editor: editor) }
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
                        if environmentPending || isLoadingNote { await model.cancel(checkID: nil) }
                        dismiss()
                    }
                }
                .keyboardShortcut(.cancelAction)
                .disabled(isSaving)
                Button(saved == nil ? "Save" : "Confirm Production Change", action: save)
                    .buttonStyle(.borderedProminent)
                    .disabled(
                        form == nil || isSaving || environmentPending || isLoadingNote
                            || (saved == nil && !editor.canSave)
                    )
            }
            .padding(DS.s4)
            .background(.background)
        }
        .frame(width: DS.sheet, height: min(560, contentHeight))
        .navigationTitle("Edit Credential")
        .interactiveDismissDisabled(isSaving || environmentPending || isLoadingNote)
        .task {
            do {
                let form = try await model.form(id: id, in: unlockID)
                self.form = form
                editor = ItemEditorDraft(form)
                production = form.environment == .production
            } catch {
                if !Task.isCancelled { self.error = ItemEditModel.displayMessage(error) }
            }
        }
        .onChange(of: model.status) { _, status in
            if isLoadingNote {
                finishNote(status)
                return
            }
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
            hideNote?.cancel()
            editor.wipeInputs()
            if environmentPending || isLoadingNote, model.isWorking {
                Task { await model.cancel(checkID: nil) }
            }
        }
    }

    private func save() {
        guard let form, !isSaving, !environmentPending, !isLoadingNote else { return }
        error = nil
        if let saved {
            setEnvironment(after: saved, of: form)
            return
        }
        let input: ItemEditorDraft.Submission
        do throws(R9TemplateError) {
            input = try editor.submission()
        } catch {
            self.error = error.message
            return
        }
        isSaving = true
        Task {
            defer { isSaving = false }
            do {
                let saved = try await model.save(
                    input.draft, original: form, secrets: input.secrets, detailSecrets: input.details
                )
                // Only a saved form drops what the owner typed. A refused one keeps it.
                editor.wipeInputs()
                if production == (form.environment == .production) {
                    dismiss()
                } else {
                    self.saved = saved
                    setEnvironment(after: saved, of: form)
                }
            } catch {
                self.error = editor.refusal(error)
            }
        }
    }

    /// `form` comes from the click. The state of a closed sheet can be gone when the save ends.
    private func setEnvironment(after saved: ItemSaved, of form: ItemForm) {
        environmentPending = true
        Task {
            await model.changeEnvironment(
                id: saved.id, revision: saved.revision, to: production ? .production : .development,
                in: form.unlockID
            )
            if !model.isWorking, case .idle = model.status { environmentPending = false }
        }
    }

    // MARK: The stored note

    /// Put the stored text of a note in the editor, after the owner check of a reveal. The reveal has
    /// only this field, so no other secret of the item is read.
    private func showNote() {
        guard let form, !isLocked, editor.template?.template == .note else { return }
        error = nil
        isLoadingNote = true
        Task {
            await model.reveal(
                id: id, revision: form.revision, field: R9Template.note.mainName, in: form.unlockID
            )
            if !model.isWorking, case .idle = model.status { isLoadingNote = false }
        }
    }

    private func finishNote(_ status: ItemEditModel.Status) {
        switch status {
        case .done(let attempt) where attempt.id == id && attempt.outcome == .revealed:
            isLoadingNote = false
            guard let revealed = model.revealed,
                  let text = revealed.withValue(R9Template.note.mainName, { String(decoding: $0, as: UTF8.self) })
            else { return }
            let seconds = revealed.seconds
            model.hide()
            editor.load(main: text)
            // The time of a reveal. Text that the owner changed is a draft and stays.
            hideNote?.cancel()
            hideNote = Task {
                do { try await Task.sleep(for: .seconds(seconds)) } catch { return }
                editor.hideLoadedMain()
            }
        case .failed(let reason):
            isLoadingNote = false
            error = reason
        case .idle, .done:
            isLoadingNote = false
        case .starting, .checking:
            break
        }
    }
}

struct ItemDraftFields: View {
    @Binding var editor: ItemEditorDraft
    let stored: ItemForm.StoredSecrets?
    /// Show the stored text of a note to edit it.
    var showNote: (() -> Void)?

    @FocusState private var nameFocused: Bool

    var body: some View {
        Section {
            TextField("Name", text: $editor.draft.name)
                .focused($nameFocused)
                .onAppear { if stored == nil { nameFocused = true } }
            switch editor.type {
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
            case .other:
                TextField("Field name", text: $editor.draft.fieldName)
                secretField("Secret value", field: .customValue)
            case .template:
                R9TemplateFields(editor: $editor, showNote: showNote)
            }
        } header: {
            if stored != nil {
                Text("Edit Credential")
                    .font(.headline)
                    .textCase(nil)
            }
        }
        Section {
            // The service of a structured item is the marker of its type.
            if editor.template == nil {
                TextField("Service", text: $editor.draft.service)
            }
            TextField("Project", text: $editor.draft.project)
            TextField("Notes", text: $editor.draft.notes, axis: .vertical)
        } header: {
            Text("Details")
        } footer: {
            if editor.template != nil {
                Text("Search finds the project and the notes. Do not put protected text there.")
            }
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
            .disabled(!editor.canAddDetail)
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

/// What a structured item still needs, below its fields.
struct ItemDraftProblems: View {
    let editor: ItemEditorDraft

    var body: some View {
        let problems = editor.problems
        if !problems.isEmpty {
            Section("Still Needed") {
                ForEach(problems, id: \.self) { problem in
                    Text(verbatim: problem).font(.callout).foregroundStyle(.secondary)
                }
            }
        }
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
