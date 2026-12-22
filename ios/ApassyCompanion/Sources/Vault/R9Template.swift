import Foundation

// The structured types of design system 0.9 on top of the kinds that the vault has.
//
// This file and R9TemplateForm.swift are the same, byte for byte, in ApassyMacKit (ItemEdit) and in
// the iPhone app (Sources/Vault). Change both copies together: they are the storage format.
//
// A structured item is an ordinary item of the kind `custom` ("Other"). Nothing in the vault core,
// in sync, or in an older app has to know it:
//
//   service        the marker of the type, a fixed English text such as "Payment card" (plain)
//   <main name>    the main field of the item, always secret, for example `card_number`
//   x_<hex label>  each other field, a custom detail with the fixed English label (plain or hidden)
//
// Titles, notes, tags, the service, and plain details are readable without an owner check, and
// agents see the plain ones in their catalog. So a value that must stay protected is always the
// main field or a hidden detail. The markers and the labels are never translated.

/// A structured type that is stored as a custom item.
public enum R9Template: String, CaseIterable, Identifiable, Hashable, Sendable {
    case card, bank, note, file, identity, wifi

    /// The most custom details of one item, the longest label of one, and the longest value of a
    /// field, in UTF-8 bytes. They are the limits of the vault core. Only the contents of a file can
    /// be longer (`R9TemplateFile.maxEncodedBytes`).
    public static let maxDetails = 10
    public static let maxLabelBytes = 31
    public static let maxValueBytes = 65_536

    public var id: String { rawValue }

    /// The value of the `service` field. It is also the name of the type in the app.
    public var marker: String {
        switch self {
        case .card: "Payment card"
        case .bank: "Bank account"
        case .note: "Secure note"
        case .file: "File"
        case .identity: "Identity document"
        case .wifi: "Wi-Fi"
        }
    }

    /// The stored name of the main field.
    public var mainName: String {
        switch self {
        case .card: "card_number"
        case .bank: "account_number"
        case .note: "note"
        case .file: "file_data"
        case .identity: "document_number"
        case .wifi: "wifi_password"
        }
    }

    /// The main field. It is always secret and always required.
    public var main: R9TemplateField {
        switch self {
        case .card: .init("Card number", hidden: true, required: true, .digits(8...19))
        case .bank: .init("Account number or IBAN", hidden: true, required: true, .compact)
        case .note: .init("Note", hidden: true, required: true, .verbatim)
        case .file: .init("File", hidden: true, required: true, .contents)
        case .identity: .init("Document number", hidden: true, required: true, .text)
        case .wifi: .init("Password", hidden: true, required: true, .verbatim)
        }
    }

    /// The other fields, in the order of the form and of the stored item.
    public var fields: [R9TemplateField] {
        switch self {
        case .card:
            [
                .init("Issuer", .text),
                .init("Network", .choice([
                    "Visa", "Mastercard", "American Express", "Discover", "Maestro", "JCB", "UnionPay", "Diners Club",
                ])),
                .init("Expiry", .month),
                .init("Cardholder", hidden: true, .text),
                .init("Security code", hidden: true, .digits(3...4)),
                .init("PIN", hidden: true, .digits(4...12)),
                .init("Billing address", hidden: true, .paragraph),
            ]
        case .bank:
            [
                .init("Bank", .text),
                .init("Currency", .currency),
                .init("Account holder", hidden: true, .text),
                .init("Routing number or sort code", hidden: true, .compact),
                .init("SWIFT/BIC", hidden: true, .compact),
            ]
        case .note:
            []
        case .file:
            [
                // The name of a file can say what is in it, so agents and search never get it.
                .init(R9TemplateFile.nameLabel, hidden: true, required: true, .file),
                .init(R9TemplateFile.formatLabel, .file),
                .init(R9TemplateFile.sizeLabel, .file),
            ]
        case .identity:
            [
                .init(Self.documentTypeLabel, required: true, .choice(["Passport", "ID card", "Driver's license"])),
                .init("Full name", hidden: true, .text),
                .init("Date of birth", hidden: true, .day),
                .init("Issuing country", .text),
                .init("Expires", .expiry),
            ]
        case .wifi:
            [
                .init("Network name", required: true, .text),
                .init("Security", .choice([
                    "WPA3 Personal", "WPA2/WPA3 Personal", "WPA2 Personal", "WPA Personal", "WEP",
                    "WPA3 Enterprise", "WPA2 Enterprise",
                ])),
            ]
        }
    }

    static let documentTypeLabel = "Document type"

    /// The label of the main field. The number of a document has the name of its type.
    public func mainLabel(documentType: String? = nil) -> String {
        guard self == .identity, let documentType else { return main.label }
        switch documentType {
        case "Passport": return "Passport number"
        case "ID card": return "ID card number"
        case "Driver's license": return "Driver's license number"
        default: return main.label
        }
    }

    /// A new item of the type asks the owner for each use by an agent ("Always ask me"). A Wi-Fi
    /// password stays under the rules of the bouncer, as any other password.
    public var asksEveryTime: Bool { self != .wifi }

    /// One line for the list of types.
    public var summary: String {
        switch self {
        case .card: "Card number, expiry and security code"
        case .bank: "Account number, bank and currency"
        case .note: "Protected text"
        case .file: "A small file, up to 2 MB"
        case .identity: "Passport, ID card or driver's license"
        case .wifi: "Network name and password"
        }
    }

    /// An SF Symbol.
    public var symbol: String {
        switch self {
        case .card: "creditcard"
        case .bank: "building.columns"
        case .note: "note.text"
        case .file: "doc"
        case .identity: "person.text.rectangle"
        case .wifi: "wifi"
        }
    }

    /// The type of a row in a list, from its kind and its service only. A row has no field names,
    /// so an item that the owner made by hand with the same service shows the type here too.
    public static func inList(isCustom: Bool, service: String) -> R9Template? {
        guard isCustom else { return nil }
        let service = service.trimmingCharacters(in: .whitespacesAndNewlines)
        return allCases.first { $0.marker == service }
    }

    /// The type of an open item. The main field must match too, so an imported or free item of the
    /// kind Other keeps its own form.
    public static func inDetails(isCustom: Bool, service: String, mainName: String?) -> R9Template? {
        guard let template = inList(isCustom: isCustom, service: service), template.mainName == mainName else { return nil }
        return template
    }
}

/// A field of a structured type.
public struct R9TemplateField: Identifiable, Hashable, Sendable {
    public enum Format: Hashable, Sendable {
        /// One line, without spaces at its ends.
        case text
        /// Several lines.
        case paragraph
        /// Kept as it was typed.
        case verbatim
        /// Without any space.
        case compact
        /// Digits only; spaces and hyphens are removed. The range is the number of digits.
        case digits(ClosedRange<Int>)
        /// A month, stored as `2028-09`.
        case month
        /// A day, stored as `2031-06-21`.
        case day
        /// A day, or `Never`.
        case expiry
        /// A code of three letters, such as `PLN`.
        case currency
        /// One of the values. A stored value that is not in the list stays.
        case choice([String])
        /// Set from the chosen file. The owner does not type it.
        case file
        /// The contents of a file as canonical Base64. The one value with a limit of its own.
        case contents
    }

    public let label: String
    /// Stored as a secret: masked, with an owner check to show it, never in search or a catalog.
    public let hidden: Bool
    public let required: Bool
    public let format: Format

    public var id: String { label }

    init(_ label: String, hidden: Bool = false, required: Bool = false, _ format: Format) {
        self.label = label
        self.hidden = hidden
        self.required = required
        self.format = format
    }

    /// The example in an empty field.
    public var prompt: String {
        switch format {
        case .month: "MM/YY"
        case .day: "YYYY-MM-DD"
        case .currency: "PLN"
        default: ""
        }
    }

    /// The stored form of what the owner typed; empty for an empty field.
    public func normalized(_ text: String) throws(R9TemplateError) -> String {
        if format == .contents {
            // Checked in place and returned as it is: the text can have megabytes.
            guard text.isEmpty || R9TemplateFile.isEncoded(text) else {
                throw R9TemplateError("Apassy cannot store this file. Choose it again.")
            }
            return text
        }
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "" }
        let value: String
        switch format {
        case .verbatim:
            value = text
        case .text, .paragraph, .choice, .file, .contents:
            value = trimmed
        case .compact:
            value = String(trimmed.filter { !$0.isWhitespace })
        case .digits(let count):
            value = String(trimmed.filter { !$0.isWhitespace && $0 != "-" })
            guard value.utf8.allSatisfy({ (48...57).contains($0) }), count.contains(value.utf8.count) else {
                throw R9TemplateError("\(label) has \(count.lowerBound) to \(count.upperBound) digits.")
            }
        case .month:
            guard let month = R9TemplateDate.month(trimmed) else {
                throw R9TemplateError("Enter the month and the year of “\(label)”, for example 09/28.")
            }
            value = month
        case .day, .expiry:
            if format == .expiry, trimmed == R9TemplateDate.never { return trimmed }
            guard let day = R9TemplateDate.day(trimmed) else {
                throw R9TemplateError("Enter “\(label)” as a date, for example 2031-06-21.")
            }
            value = day
        case .currency:
            value = trimmed.uppercased()
            guard value.utf8.count == 3, value.utf8.allSatisfy({ (65...90).contains($0) }) else {
                throw R9TemplateError("Enter the currency as three letters, for example PLN.")
            }
        }
        guard value.utf8.count <= R9Template.maxValueBytes else {
            throw R9TemplateError("“\(label)” is too long. Use at most 64 KB of text.")
        }
        return value
    }

    /// A stored value for the screen, in the language and the calendar of the device.
    public func display(_ value: String, locale: Locale = .current) -> String {
        switch format {
        case .month:
            guard let month = R9TemplateDate.month(value) else { return value }
            return "\(month.suffix(2))/\(month.dropFirst(2).prefix(2))"
        case .day, .expiry:
            if value == R9TemplateDate.never { return "No expiry" }
            guard let date = R9TemplateDate.date(value) else { return value }
            return date.formatted(Date.FormatStyle(date: .abbreviated, time: .omitted, locale: locale))
        case .file where label == R9TemplateFile.sizeLabel:
            guard let count = R9TemplateFile.byteCount(value) else { return value }
            return Int64(count).formatted(ByteCountFormatStyle(style: .file, locale: locale))
        default:
            return value
        }
    }

    /// What the form shows for a stored value: a month as the owner types it.
    func editable(_ value: String) -> String {
        guard format == .month, let month = R9TemplateDate.month(value) else { return value }
        return "\(month.suffix(2))/\(month.prefix(4))"
    }

    var missing: String {
        switch format {
        case .file, .contents: return "Choose a file."
        case .choice: return "Choose the \(Self.phrase(label))."
        default: return "Enter the \(Self.phrase(label))."
        }
    }

    /// A label inside a sentence: "Network name" reads "network name", "ID card number" stays.
    static func phrase(_ label: String) -> String {
        if let second = label.dropFirst().first, second.isUppercase { return label }
        return label.prefix(1).lowercased() + label.dropFirst()
    }
}

/// Why a structured item cannot be saved. It never has a value in it.
public struct R9TemplateError: LocalizedError, Equatable, Sendable {
    public let message: String

    public init(_ message: String) { self.message = message }

    public var errorDescription: String? { message }
}

/// Each type that the owner can make, in the order of the list of types.
public enum R9TemplateType: Hashable, Identifiable, Sendable, CaseIterable {
    case login, sshKey, apiKey, database, other
    case template(R9Template)

    public static let allCases: [R9TemplateType] = [
        .login, .template(.card), .template(.bank), .template(.note), .template(.file), .template(.identity),
        .sshKey, .apiKey, .database, .template(.wifi), .other,
    ]

    public var id: String {
        switch self {
        case .login: "login"
        case .sshKey: "ssh_key"
        case .apiKey: "api_key"
        case .database: "database"
        case .other: "custom"
        case .template(let template): "template_\(template.rawValue)"
        }
    }

    public var template: R9Template? {
        if case .template(let template) = self { template } else { nil }
    }

    public var title: String {
        switch self {
        case .login: "Login"
        case .sshKey: "SSH key"
        case .apiKey: "API key"
        case .database: "Database"
        case .other: "Other"
        case .template(let template): template.marker
        }
    }

    public var summary: String {
        switch self {
        case .login: "Username, password and website"
        case .sshKey: "Private key, passphrase and public key"
        case .apiKey: "Token of a service"
        case .database: "Host, database, username and password"
        case .other: "One secret with a name that you choose"
        case .template(let template): template.summary
        }
    }

    /// An SF Symbol.
    public var symbol: String {
        switch self {
        case .login: "person.crop.rectangle"
        case .sshKey: "terminal"
        case .apiKey: "key.horizontal"
        case .database: "cylinder.split.1x2"
        case .other: "square.grid.2x2"
        case .template(let template): template.symbol
        }
    }
}

/// The type filters above the vault list. "All" is no filter, and folders are not a type.
public enum R9TemplateFilter: String, CaseIterable, Identifiable, Hashable, Sendable {
    case logins, payments, notes, files, ids, sshKeys, apiKeys, databases, wifi, other

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .logins: "Logins"
        case .payments: "Payments"
        case .notes: "Notes"
        case .files: "Files"
        case .ids: "IDs"
        case .sshKeys: "SSH keys"
        case .apiKeys: "API keys"
        case .databases: "Databases"
        case .wifi: "Wi-Fi"
        case .other: "Other"
        }
    }

    public var types: [R9TemplateType] {
        switch self {
        case .logins: [.login]
        case .payments: [.template(.card), .template(.bank)]
        case .notes: [.template(.note)]
        case .files: [.template(.file)]
        case .ids: [.template(.identity)]
        case .sshKeys: [.sshKey]
        case .apiKeys: [.apiKey]
        case .databases: [.database]
        case .wifi: [.template(.wifi)]
        case .other: [.other]
        }
    }

    public func includes(_ type: R9TemplateType) -> Bool { types.contains(type) }
}
