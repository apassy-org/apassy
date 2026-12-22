import Foundation

/// What the owner types in "New Credential" and "Edit Credential".
///
/// `submission()` makes the request without a change to the draft, so a refused save loses nothing.
/// Call `wipeInputs()` after a save and when the form goes away.
public struct ItemEditorDraft: Sendable {
    public struct CustomDetail: Identifiable, Sendable {
        public let id = UUID()
        public var draft: ItemDraftDetail
        public var secret = ""

        public init(draft: ItemDraftDetail) { self.draft = draft }
    }

    public struct Submission: Sendable {
        public let draft: ItemDraft
        public let secrets: [ItemSecretField: SecretInput]
        public let details: [SecretInput?]
    }

    public let type: R9TemplateType
    public var draft: ItemDraft
    public var secrets: [ItemSecretField: String] = [:]
    /// The custom details that are not fields of the structured type.
    public var details: [CustomDetail]
    /// The fields of a structured type; nil for the other kinds and for a free item.
    public var template: R9TemplateForm?
    /// The item has a main secret that stays while its field is empty.
    public let keepsMain: Bool
    /// Text that the owner check loaded into the main field to edit it.
    private var loadedMain: String?

    /// A new item.
    public init(_ type: R9TemplateType = .apiKey) {
        self.type = type
        var draft = ItemDraft()
        draft.kind = type.kind
        if let template = type.template {
            draft.service = template.marker
            draft.fieldName = template.mainName
        }
        self.draft = draft
        details = []
        template = type.template.map { R9TemplateForm($0) }
        keepsMain = false
    }

    /// A stored item.
    public init(_ form: ItemForm) {
        type = R9TemplateType(form.draft)
        draft = form.draft
        keepsMain = form.secrets[.customValue]
        guard let template = type.template else {
            details = form.draft.details.map { CustomDetail(draft: $0) }
            return
        }
        var others: [R9TemplateForm.Detail] = []
        self.template = R9TemplateForm(
            template,
            details: form.draft.details.map {
                .init(label: $0.label, value: $0.hidden ? nil : $0.value, hidden: $0.hidden, stored: $0.stored)
            },
            others: &others
        )
        details = others.map {
            CustomDetail(draft: ItemDraftDetail(
                label: $0.label, value: $0.value ?? "", hidden: $0.hidden, stored: $0.stored
            ))
        }
    }

    public var main: String {
        get { secrets[.customValue] ?? "" }
        set { secrets[.customValue] = newValue.isEmpty ? nil : newValue }
    }

    /// The custom details that the item will have, with the fields of the type.
    public var detailCount: Int { details.count + (template?.details().count ?? 0) }

    public var canAddDetail: Bool { detailCount < R9Template.maxDetails }

    /// The owner typed something that a change of the type drops.
    public var hasInput: Bool {
        var empty = ItemEditorDraft(type).draft
        empty.name = draft.name
        return draft != empty || !main.isEmpty || !secrets.isEmpty || !details.isEmpty || template?.hasInput == true
    }

    /// What is missing or wrong in a structured item. The core checks the other kinds.
    public var problems: [String] {
        guard let template else { return [] }
        var problems = template.problems(main: main, keepsMain: keepsMain, others: details.map(\.draft.label))
        if detailCount > R9Template.maxDetails {
            problems.append("This item has too many custom details. Remove one.")
        }
        return problems
    }

    public var canSave: Bool {
        !draft.name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && problems.isEmpty
    }

    public func submission() throws(R9TemplateError) -> Submission {
        if let problem = problems.first { throw R9TemplateError(problem) }
        var draft = draft
        var secrets = secrets.filter { !$0.value.isEmpty }
        var rows = details.map(\.draft)
        var hidden = details.map { $0.secret.isEmpty ? nil : SecretInput($0.secret) }
        if let template {
            // Text that was loaded and not changed keeps the stored value.
            if main.isEmpty || main == loadedMain {
                secrets[.customValue] = nil
            } else {
                secrets[.customValue] = try template.main(main)
            }
            let fields = template.details()
            rows = fields.map { field in
                ItemDraftDetail(
                    label: field.label, value: field.hidden ? "" : field.value ?? "",
                    hidden: field.hidden, stored: field.stored
                )
            } + rows
            hidden = fields.map { $0.hidden ? $0.value.map(SecretInput.init) : nil } + hidden
        }
        draft.details = rows
        return Submission(draft: draft, secrets: secrets.mapValues(SecretInput.init), details: hidden)
    }

    /// The message for a save that the core refused. For a new file it also names the limit of all
    /// files, which the core reports only as invalid input.
    @MainActor
    public func refusal(_ error: any Error) -> String {
        let message = ItemEditModel.displayMessage(error)
        guard type.template == .file, !main.isEmpty, (error as? ItemEditFailure)?.code == "invalid_input" else {
            return message
        }
        return "\(message) \(R9TemplateFile.refusedHelp)"
    }

    /// Put a chosen file in the item.
    public mutating func attach(_ file: R9TemplateFile) {
        guard type.template == .file else { return }
        let form = R9TemplateForm.attaching(file)
        let labels = Set(form.fields.map { $0.label.lowercased() })
        details.removeAll { labels.contains($0.draft.label.trimmingCharacters(in: .whitespaces).lowercased()) }
        template = form
        main = form.attached ?? ""
    }

    /// Put the stored main text in its field, after the owner check that revealed it.
    public mutating func load(main text: String) {
        guard keepsMain, main.isEmpty else { return }
        main = text
        loadedMain = text
    }

    /// Hide loaded text that the owner did not change. The stored value stays.
    public mutating func hideLoadedMain() {
        if let loadedMain, main == loadedMain { main = "" }
        loadedMain = nil
    }

    public var showsLoadedMain: Bool { loadedMain != nil && main == loadedMain }

    public mutating func wipeInputs() {
        secrets.removeAll()
        loadedMain = nil
        template?.wipeSecrets()
        for index in details.indices { details[index].secret.removeAll() }
    }
}
