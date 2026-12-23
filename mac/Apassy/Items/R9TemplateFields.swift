import ApassyMacKit
import SwiftUI
import UniformTypeIdentifiers

/// The types of a new credential. The arrow keys move the highlight, and Return chooses.
struct R9TemplateTypeList: View {
    let choose: (R9TemplateType) -> Void

    @State private var highlighted = R9TemplateType.allCases[0]
    @FocusState private var isFocused: Bool

    var body: some View {
        ScrollViewReader { scroll in
            ScrollView {
                VStack(spacing: 0) {
                    ForEach(R9TemplateType.allCases) { type in
                        Button { choose(type) } label: { row(type) }
                            .buttonStyle(.plain)
                            .background(type == highlighted ? R9.selection : .clear)
                            .onHover { if $0 { highlighted = type } }
                            .id(type)
                    }
                }
            }
            .focusable()
            .focusEffectDisabled()
            .focused($isFocused)
            .onAppear { isFocused = true }
            .onKeyPress(.downArrow) { move(1, scroll) }
            .onKeyPress(.upArrow) { move(-1, scroll) }
            .onKeyPress(.return) {
                choose(highlighted)
                return .handled
            }
        }
        .background(R9.panel)
    }

    private func row(_ type: R9TemplateType) -> some View {
        HStack(spacing: DS.s3) {
            Image(systemName: type.symbol)
                .font(.system(size: 15))
                .foregroundStyle(R9.mut)
                .frame(width: DS.s6)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: DS.s0_5) {
                Text(verbatim: type.title).font(.system(size: 14)).foregroundStyle(R9.fg)
                Text(verbatim: type.summary).font(.system(size: 12)).foregroundStyle(R9.mut)
            }
            Spacer(minLength: DS.s3)
        }
        .padding(.horizontal, R9.inset)
        .padding(.vertical, DS.s1)
        .frame(minHeight: R9.rowHeight)
        .contentShape(Rectangle())
        .accessibilityElement(children: .combine)
    }

    private func move(_ step: Int, _ scroll: ScrollViewProxy) -> KeyPress.Result {
        let types = R9TemplateType.allCases
        guard let index = types.firstIndex(of: highlighted), types.indices.contains(index + step) else { return .handled }
        highlighted = types[index + step]
        scroll.scrollTo(highlighted)
        return .handled
    }
}

/// The fields of a structured item.
struct R9TemplateFields: View {
    @Binding var editor: ItemEditorDraft
    var showNote: (() -> Void)?

    var body: some View {
        if let form = editor.template {
            switch form.template {
            case .file:
                R9TemplateFileRows(editor: $editor)
            case .note:
                note
            case .identity:
                // The type of the document gives the number its name.
                rows(form.fields.filter { $0.required })
                mainField(form)
                rows(form.fields.filter { !$0.required })
            case .wifi:
                rows(form.fields)
                mainField(form)
            case .card, .bank:
                mainField(form)
                rows(form.fields)
            }
        }
    }

    private func rows(_ fields: [R9TemplateField]) -> some View {
        ForEach(fields) { field in
            R9TemplateFieldRow(field: field, form: Binding {
                editor.template ?? R9TemplateForm(.note)
            } set: { form in
                editor.template = form
            })
        }
    }

    private func mainField(_ form: R9TemplateForm) -> some View {
        R9TemplateSecretRow(
            label: form.mainLabel, prompt: editor.keepsMain ? "Unchanged" : "", text: $editor.main,
            problem: { problem(form.template.main, $0) }
        )
    }

    private func problem(_ field: R9TemplateField, _ text: String) -> String? {
        do throws(R9TemplateError) {
            _ = try field.normalized(text)
            return nil
        } catch {
            return error.message
        }
    }

    @ViewBuilder private var note: some View {
        VStack(alignment: .leading, spacing: DS.s2) {
            Text("Note")
            TextEditor(text: $editor.main)
                .font(.body)
                .frame(minHeight: 140)
                .scrollContentBackground(.hidden)
                .padding(DS.s1_5)
                .background(R9.raised, in: RoundedRectangle(cornerRadius: DS.rMd))
                .accessibilityLabel("Note")
                .privacySensitive()
        }
        if editor.keepsMain, editor.main.isEmpty {
            HStack(spacing: DS.s3) {
                Text("The saved note is hidden. It stays as it is while this field is empty.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: DS.s2)
                if let showNote { Button("Show Note", action: showNote) }
            }
        }
    }
}

/// One field of a structured type.
private struct R9TemplateFieldRow: View {
    let field: R9TemplateField
    @Binding var form: R9TemplateForm

    @FocusState private var isFocused: Bool

    private var text: Binding<String> {
        Binding { form[field] } set: { form[field] = $0 }
    }

    var body: some View {
        if form.isRemoved(field) {
            LabeledContent(field.label) {
                HStack(spacing: DS.s2) {
                    Text("Removed on save").foregroundStyle(.secondary)
                    Button("Undo") { form.keep(field) }
                }
            }
        } else {
            VStack(alignment: .leading, spacing: DS.s1) {
                control.focused($isFocused)
                if !isFocused, !field.hidden, let problem = form.inputProblem(field) {
                    Text(verbatim: problem).font(.callout).foregroundStyle(Color.warningText)
                }
                if form.canRemove(field), form[field].isEmpty {
                    Button("Remove \(field.label)", role: .destructive) { form.remove(field) }
                        .controlSize(.small)
                }
            }
        }
    }

    @ViewBuilder private var control: some View {
        let prompt = form.isUnchanged(field) ? "Unchanged" : field.prompt
        switch field.format {
        case .choice:
            Picker(field.label, selection: text) {
                Text(field.required ? "Choose…" : "Not set").tag("")
                ForEach(form.choices(field), id: \.self) { Text(verbatim: $0).tag($0) }
            }
        case .expiry:
            R9TemplateExpiryRow(label: field.label, value: text)
        case .paragraph:
            TextField(field.label, text: text, prompt: Text(verbatim: prompt), axis: .vertical)
                .lineLimit(1...5)
        case _ where field.hidden:
            R9TemplateSecretRow(label: field.label, prompt: prompt, text: text) { _ in form.inputProblem(field) }
        default:
            TextField(field.label, text: text, prompt: Text(verbatim: prompt))
        }
    }
}

/// A secret that the owner types: masked, with a button that shows only what was typed here.
struct R9TemplateSecretRow: View {
    let label: String
    let prompt: String
    @Binding var text: String
    let problem: (String) -> String?

    @State private var shows = false
    @FocusState private var isFocused: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: DS.s1) {
            LabeledContent(label) {
                HStack(spacing: DS.s1) {
                    Group {
                        if shows {
                            TextField(label, text: $text, prompt: Text(verbatim: prompt))
                        } else {
                            SecureField(label, text: $text, prompt: Text(verbatim: prompt))
                        }
                    }
                    .labelsHidden()
                    .multilineTextAlignment(.trailing)
                    .autocorrectionDisabled()
                    .focused($isFocused)
                    IconButton(
                        icon: shows ? "eye-off" : "eye",
                        label: shows ? "Hide the typed \(label)" : "Show the typed \(label)"
                    ) { shows.toggle() }
                    .disabled(text.isEmpty)
                }
            }
            if !isFocused, !text.isEmpty, let problem = problem(text) {
                Text(verbatim: problem).font(.callout).foregroundStyle(Color.warningText)
            }
        }
        .onChange(of: text.isEmpty) { _, isEmpty in if isEmpty { shows = false } }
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
                DatePicker("Expiry date", selection: Binding {
                    date
                } set: { date in
                    value = R9TemplateDate.value(date)
                }, displayedComponents: .date)
            } else {
                TextField("Expiry date", text: $value, prompt: Text(verbatim: "YYYY-MM-DD"))
            }
        }
    }
}

/// The chosen or stored file of an item.
private struct R9TemplateFileRows: View {
    @Binding var editor: ItemEditorDraft

    @State private var isChoosing = false
    @State private var isReading = false
    @State private var error: String?

    var body: some View {
        if let form = editor.template {
            let isStored = editor.keepsMain && editor.main.isEmpty
            if isStored || !editor.main.isEmpty {
                LabeledContent("File", value: isStored ? "Saved file" : form.values[R9TemplateFile.nameLabel] ?? "File")
                ForEach(form.fields.filter { !$0.hidden && !form[$0].isEmpty }) { field in
                    LabeledContent(field.label, value: field.display(form[field]))
                }
            }
            VStack(alignment: .leading, spacing: DS.s1) {
                HStack(spacing: DS.s2) {
                    Button(isStored || !editor.main.isEmpty ? "Replace File…" : "Choose File…") { isChoosing = true }
                        .disabled(isReading)
                    if isReading { ProgressView().controlSize(.small) }
                }
                Text(verbatim: R9TemplateFile.help)
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                if let error {
                    Text(verbatim: error).font(.callout).foregroundStyle(Color.warningText)
                }
            }
            .fileImporter(isPresented: $isChoosing, allowedContentTypes: [.data]) { result in
                switch result {
                case .success(let url): read(url)
                case .failure: error = "Apassy could not read the file."
                }
            }
        }
    }

    private func read(_ url: URL) {
        isReading = true
        error = nil
        Task {
            defer { isReading = false }
            switch await R9TemplateFile.open(url) {
            case .success(let file): editor.attach(file)
            case .failure(let failure): error = failure.message
            }
        }
    }
}

#if DEBUG
#Preview("Types") {
    R9TemplateTypeList { _ in }.frame(width: DS.sheet, height: 520)
}

#Preview("Identity document") {
    @Previewable @State var editor = ItemEditorDraft(.template(.identity))
    Form { ItemDraftFields(editor: $editor, stored: nil) }
        .formStyle(.grouped)
        .frame(width: DS.sheet, height: 560)
}
#endif
