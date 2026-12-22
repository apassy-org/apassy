import Foundation

// The structured types for the rows, the details, and the drafts of the Mac.

public extension R9TemplateType {
    /// The kind of the vault core.
    var kind: CredentialKind {
        switch self {
        case .login: .login
        case .sshKey: .sshKey
        case .apiKey: .apiKey
        case .database: .database
        case .other, .template: .custom
        }
    }

    init(kind: CredentialKind) {
        self = switch kind {
        case .login: .login
        case .sshKey: .sshKey
        case .apiKey: .apiKey
        case .database: .database
        case .custom: .other
        }
    }

    /// The type of a list row (`R9Template.inList`).
    init(_ item: ItemSummary) {
        if let template = R9Template.inList(isCustom: item.kind == .custom, service: item.service) {
            self = .template(template)
        } else {
            self.init(kind: item.kind)
        }
    }

    /// The type of an open item (`R9Template.inDetails`).
    init(_ item: ItemDetails) {
        let main = item.secretFields.first { !$0.name.hasPrefix("x_") }?.name
        if let template = R9Template.inDetails(isCustom: item.kind == .custom, service: item.service, mainName: main) {
            self = .template(template)
        } else {
            self.init(kind: item.kind)
        }
    }

    /// The type of the item in an edit form.
    init(_ draft: ItemDraft) {
        if let template = R9Template.inDetails(
            isCustom: draft.kind == .custom, service: draft.service, mainName: draft.fieldName
        ) {
            self = .template(template)
        } else {
            self.init(kind: draft.kind)
        }
    }
}

public extension R9TemplateFilter {
    /// The kind for the `items` request. The rows of the kind `custom` still need `includes`.
    var kind: CredentialKind { types[0].kind }

    func includes(_ item: ItemSummary) -> Bool { includes(R9TemplateType(item)) }
}

public extension ItemDetails {
    /// The structured type of the item; nil for the other kinds and for a free item.
    var template: R9Template? { R9TemplateType(self).template }

    /// The value of a visible field of the type, as it is stored.
    func templateValue(_ label: String) -> String? {
        details.first { $0.label == label && !$0.hidden }?.value
    }

    /// The owner-facing name of a secret field. The core gives the main field of a custom item its
    /// stored name, such as `card_number`.
    func templateLabel(_ field: SecretField) -> String {
        guard let template, field.name == template.mainName else { return field.label }
        return template.mainLabel(documentType: templateValue(R9Template.documentTypeLabel))
    }
}

public extension R9TemplateFile {
    /// The file of an open item from the values of one reveal, after the owner check. The caller
    /// hides the reveal at once.
    init(_ item: ItemDetails, revealed: RevealedSecrets) throws(R9TemplateError) {
        let text = { (field: String) in revealed.withValue(field) { String(decoding: $0, as: UTF8.self) } }
        guard item.template == .file, revealed.id == item.id, let encoded = text(R9Template.file.mainName) else {
            throw R9TemplateError("Apassy could not read the stored file.")
        }
        let name = item.details.first { $0.label == Self.nameLabel }
        try self.init(name: name.flatMap { $0.value ?? text($0.name) } ?? item.name, encoded: encoded)
    }
}
