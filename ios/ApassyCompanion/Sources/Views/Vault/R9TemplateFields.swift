import ApassyVaultKit
import SwiftUI
import UniformTypeIdentifiers

/// A type in "New Credential": its symbol, its name, and what it holds.
struct R9TemplateTypeButton: View {
    let type: R9TemplateType
    let choose: () -> Void

    var body: some View {
        Button(action: choose) {
            HStack(spacing: 12) {
                Image(systemName: type.symbol)
                    .font(.body)
                    .foregroundStyle(R9.mut)
                    .frame(width: 28)
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 2) {
                    Text(verbatim: type.title).font(.body).foregroundStyle(R9.fg)
                    Text(verbatim: type.summary).font(.footnote).foregroundStyle(R9.mut)
                }
                Spacer(minLength: 0)
            }
            .frame(minHeight: 44)
            .contentShape(.rect)
        }
        .buttonStyle(.plain)
        .accessibilityElement(children: .combine)
        .accessibilityIdentifier(type.title)
    }
}

/// The fields of a structured item in the editor.
struct R9TemplateSections: View {
    @Bindable var model: ItemEditorModel

    var body: some View {
        if let form = model.template {
            switch form.template {
            case .file:
                R9TemplateFileSection(model: model, form: form)
            case .note:
                R9TemplateNoteSection(model: model)
            case .card, .bank, .identity, .wifi:
                Section {
                    switch form.template {
                    case .identity:
                        // The type of the document gives the number its name.
                        rows(form.fields.filter { $0.required })
                        mainRow(form)
                        rows(form.fields.filter { !$0.required })
                    case .wifi:
                        rows(form.fields)
                        mainRow(form)
                    default:
                        mainRow(form)
                        rows(form.fields)
                    }
                } header: {
                    Text(verbatim: form.template.marker)
                } footer: {
                    if !model.isNew {
                        Text("A secret that you leave empty keeps its stored value.")
                    }
                }
            }
        }
    }

    private func rows(_ fields: [R9TemplateField]) -> some View {
        ForEach(fields) { field in
            R9TemplateFieldRow(
                field: field,
                form: Binding {
                    model.template ?? R9TemplateForm(.note)
                } set: { form in
                    model.template = form
                })
        }
    }

    private func mainRow(_ form: R9TemplateForm) -> some View {
        R9TemplateRow(label: "\(form.mainLabel) (required)", problem: mainProblem(form)) {
            SecretInput(placeholder: model.keepsMain ? "Unchanged" : form.mainLabel, text: $model.customValue)
                .keyboardType(keyboard(form.template.main))
                .accessibilityLabel(form.mainLabel)
        }
    }

    private func mainProblem(_ form: R9TemplateForm) -> String? {
        do throws(R9TemplateError) {
            _ = try form.template.main.normalized(model.customValue)
            return nil
        } catch {
            return error.message
        }
    }
}

/// The keyboard for a field.
@MainActor private func keyboard(_ field: R9TemplateField) -> UIKeyboardType {
    switch field.format {
    case .digits: .numberPad
    case .month, .day, .expiry: .numbersAndPunctuation
    default: .default
    }
}

/// A label, a field, and what is wrong with its value after the owner leaves it.
private struct R9TemplateRow<Content: View>: View {
    let label: String
    let problem: String?
    @ViewBuilder let content: Content

    @FocusState private var isFocused: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(verbatim: label)
                .font(.caption)
                .foregroundStyle(R9.mut)
                .accessibilityHidden(true)
            content.focused($isFocused)
            if !isFocused, let problem {
                Text(verbatim: problem)
                    .font(.footnote)
                    .foregroundStyle(R9.bad)
            }
        }
    }
}

private struct R9TemplateFieldRow: View {
    let field: R9TemplateField
    @Binding var form: R9TemplateForm

    private var text: Binding<String> {
        Binding { form[field] } set: { form[field] = $0 }
    }

    private var label: String { field.required ? "\(field.label) (required)" : field.label }

    var body: some View {
        switch field.format {
        case .choice:
            Picker(label, selection: text) {
                Text(field.required ? "Choose…" : "Not set").tag("")
                ForEach(form.choices(field), id: \.self) { Text(verbatim: $0).tag($0) }
            }
        case .expiry:
            R9TemplateExpiryRow(label: label, value: text)
        default:
            if form.isRemoved(field) {
                R9TemplateRow(label: label, problem: nil) {
                    HStack {
                        Text("Removed on save").foregroundStyle(R9.mut)
                        Spacer()
                        Button("Undo") { form.keep(field) }
                            .buttonStyle(.borderless)
                            .accessibilityLabel("Undo the removal of \(field.label)")
                    }
                }
            } else {
                R9TemplateRow(label: label, problem: form.inputProblem(field)) {
                    if field.hidden { secret } else { plain }
                }
                if form.canRemove(field), form[field].isEmpty {
                    Button("Remove \(VaultText.phrase(field.label))", role: .destructive) { form.remove(field) }
                        .buttonStyle(.borderless)
                        .font(.footnote)
                }
            }
        }
    }

    private var placeholder: String { field.prompt.isEmpty ? field.label : field.prompt }

    private var secret: some View {
        SecretInput(
            placeholder: form.isUnchanged(field) ? "Unchanged" : placeholder, text: text,
            multiline: field.format == .paragraph
        )
        .keyboardType(keyboard(field))
        .accessibilityLabel(field.label)
    }

    private var plain: some View {
        TextField(placeholder, text: text)
            .textInputAutocapitalization(field.format == .currency ? .characters : .words)
            .autocorrectionDisabled()
            .keyboardType(keyboard(field))
            .accessibilityLabel(field.label)
    }
}

/// The end of a document: a date, no expiry, or not set. The three are different facts.
private struct R9TemplateExpiryRow: View {
    let label: String
    @Binding var value: String

    private enum Choice: Hashable { case missing, date, never }

    private var choice: Binding<Choice> {
        Binding {
            value.isEmpty ? .missing : value == R9TemplateDate.never ? .never : .date
        } set: { choice in
            switch choice {
            case .missing: value = ""
            case .never: value = R9TemplateDate.never
            case .date: value = R9TemplateDate.value(Date())
            }
        }
    }

    var body: some View {
        Picker(label, selection: choice) {
            Text("Not set").tag(Choice.missing)
            Text("Date").tag(Choice.date)
            Text("No expiry").tag(Choice.never)
        }
        if choice.wrappedValue == .date {
            if let date = R9TemplateDate.date(value) {
                DatePicker(
                    "Expiry date",
                    selection: Binding {
                        date
                    } set: { date in
                        value = R9TemplateDate.value(date)
                    }, displayedComponents: .date)
            } else {
                TextField("YYYY-MM-DD", text: $value)
                    .keyboardType(.numbersAndPunctuation)
                    .accessibilityLabel("Expiry date")
            }
        }
    }
}

/// The protected text of a note. The stored text shows only after the owner check, and goes with the
/// other revealed values.
private struct R9TemplateNoteSection: View {
    @Bindable var model: ItemEditorModel
    @Environment(VaultModel.self) private var vault
    @Environment(\.blanksSecretInputs) private var blank
    @State private var isChecking = false

    var body: some View {
        Section {
            // While the editor closes, the field shows nothing; the text stays in the model.
            TextField(
                model.keepsMain ? "Unchanged" : "Note (required)", text: blank ? .constant("") : $model.customValue,
                axis: .vertical
            )
            .lineLimit(6...20)
            .writingToolsBehavior(.disabled)
            .privacySensitive()
            .accessibilityLabel("Note")
            if model.keepsMain, model.customValue.isEmpty {
                Button("Show the note to edit it", systemImage: "eye") {
                    isChecking = true
                    Task {
                        await model.showNote(in: vault)
                        isChecking = false
                    }
                }
                .disabled(isChecking)
            }
        } header: {
            R9SectionHeader("Secure note")
        } footer: {
            Text(
                model.keepsMain
                    ? "The saved note is hidden. It stays as it is while this field is empty."
                    : "The text is encrypted and hidden. Search does not find it.")
        }
        .onChange(of: vault.revealEpoch) { model.hideNote() }
        .onChange(of: vault.isUnlocked) { _, unlocked in
            if !unlocked { model.hideNote() }
        }
        .task(id: model.showsStoredNote) {
            // The time of a revealed value.
            guard model.showsStoredNote else { return }
            do { try await Task.sleep(for: .seconds(30)) } catch { return }
            model.hideNote()
        }
    }
}

/// The chosen or stored file of an item.
private struct R9TemplateFileSection: View {
    let model: ItemEditorModel
    let form: R9TemplateForm
    @State private var isChoosing = false
    @State private var isReading = false
    @State private var error: String?

    private var isStored: Bool { model.keepsMain && model.customValue.isEmpty }
    private var hasFile: Bool { isStored || !model.customValue.isEmpty }

    var body: some View {
        Section {
            if hasFile {
                LabeledContent("File", value: isStored ? "Saved file" : form.values[R9TemplateFile.nameLabel] ?? "File")
                ForEach(form.fields.filter { !$0.hidden && !form[$0].isEmpty }) { field in
                    LabeledContent(field.label, value: field.display(form[field]))
                }
            }
            Button(hasFile ? "Replace file" : "Choose a file", systemImage: "doc.badge.plus") { isChoosing = true }
                .disabled(isReading)
                .fileImporter(isPresented: $isChoosing, allowedContentTypes: [.data]) { result in
                    switch result {
                    case .success(let url): read(url)
                    case .failure: error = "Apassy could not read the file."
                    }
                }
            if isReading { ProgressView() }
            if let error {
                Text(verbatim: error).font(.footnote).foregroundStyle(R9.bad)
            }
        } header: {
            R9SectionHeader("File")
        } footer: {
            Text(verbatim: R9TemplateFile.help)
        }
    }

    private func read(_ url: URL) {
        isReading = true
        error = nil
        Task {
            defer { isReading = false }
            switch await R9TemplateFile.open(url) {
            case .success(let file): model.attach(file)
            case .failure(let failure): error = failure.message
            }
        }
    }
}
