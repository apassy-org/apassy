import ApassyVaultKit
import Foundation

// The structured types for the rows and the details of the iPhone.

extension R9TemplateType {
    /// The kind of the vault core.
    var kind: ItemKind {
        switch self {
        case .login: .login
        case .sshKey: .sshKey
        case .apiKey: .apiKey
        case .database: .database
        case .other, .template: .custom
        }
    }

    /// The title of the editor of a new item.
    var newTitle: String {
        switch self {
        case .other: "New item"
        case .template(.wifi): "New Wi-Fi network"
        default: "New \(VaultText.phrase(title))"
        }
    }

    init(kind: ItemKind) {
        self = switch kind {
        case .login: .login
        case .sshKey: .sshKey
        case .apiKey: .apiKey
        case .database: .database
        case .custom: .other
        }
    }

    /// The type of a list row (`R9Template.inList`). The core puts the service of a custom item in
    /// the subtitle.
    init(_ row: ItemRow) {
        if let template = R9Template.inList(isCustom: row.kind == .custom, service: row.subtitle) {
            self = .template(template)
        } else {
            self.init(kind: row.kind)
        }
    }

    /// The type of an open item (`R9Template.inDetails`).
    init(_ detail: ItemDetail) {
        let service = detail.fields.first { $0.name == "service" && !$0.secret }?.value ?? ""
        let main = detail.fields.first {
            $0.secret && !$0.custom && !ItemEditorModel.builtInNames.contains($0.name)
        }?.name
        if let template = R9Template.inDetails(
            isCustom: detail.row.kind == .custom, service: service, mainName: main)
        {
            self = .template(template)
        } else {
            self.init(kind: detail.row.kind)
        }
    }
}

extension R9TemplateFilter {
    func includes(_ row: ItemRow) -> Bool { includes(R9TemplateType(row)) }
}

extension ItemDetail {
    /// The structured type of the item; nil for the other kinds and for a free item.
    var template: R9Template? { R9TemplateType(self).template }

    /// The value of a visible field of the type, as it is stored.
    func templateValue(_ label: String) -> String? {
        fields.first { $0.custom && $0.label == label && !$0.secret }?.value
    }

    /// The owner-facing name of a field. The core gives the main field of a custom item its stored
    /// name, such as `card_number`.
    func templateLabel(_ field: FieldView) -> String {
        guard let template, !field.custom, field.name == template.mainName else { return field.label }
        return template.mainLabel(documentType: templateValue(R9Template.documentTypeLabel))
    }
}
