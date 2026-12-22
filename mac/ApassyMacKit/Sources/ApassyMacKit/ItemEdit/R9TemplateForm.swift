import Foundation

// This file is the same, byte for byte, in ApassyMacKit (ItemEdit) and in the iPhone app
// (Sources/Vault), as R9Template.swift is. Change both copies together.

/// The fields of a structured item in an editor, without the main field.
///
/// A hidden value of a stored item is never read: it starts empty and keeps its value until the
/// owner types a new one. A custom detail that is not a field of the type, or that has a field's
/// label with another protection, is not part of this form. The editor shows it as a custom detail,
/// so an edit loses nothing and never changes how a value is protected.
public struct R9TemplateForm: Equatable, Sendable {
    /// A custom detail as the form reads and writes it.
    public struct Detail: Equatable, Sendable {
        public var label: String
        /// Nil keeps the hidden value of the stored field `stored`.
        public var value: String?
        public var hidden: Bool
        /// The stored field name of a hidden detail.
        public var stored: String?

        public init(label: String, value: String?, hidden: Bool, stored: String? = nil) {
            self.label = label
            self.value = value
            self.hidden = hidden
            self.stored = stored
        }
    }

    public let template: R9Template
    /// The fields that the form shows.
    public let fields: [R9TemplateField]
    /// What the owner typed or chose, by label.
    public var values: [String: String] = [:]
    /// The stored field names of the hidden values, by label.
    public private(set) var stored: [String: String] = [:]
    /// The labels of the stored hidden values that a save removes.
    public private(set) var removed: Set<String> = []
    /// The contents of the file that `attaching` put in the form, as Base64. The editor uses the same
    /// string for the main field, so the text is in memory once and is not checked at each keystroke.
    public private(set) var attached: String?

    /// A visible value as it was stored and as the form shows it. While it is untouched, it is saved
    /// as it was, also when this version would not accept it.
    private struct Loaded: Equatable {
        let value: String
        let shown: String
    }
    private var loaded: [String: Loaded] = [:]
    /// Required fields that the stored item does not have: they do not block an edit of the rest.
    private var absent: Set<String> = []

    /// A new item.
    public init(_ template: R9Template) {
        self.template = template
        fields = template.fields
    }

    /// A stored item. `others` gets the details that are not part of the form, in their order.
    public init(_ template: R9Template, details: [Detail], others: inout [Detail]) {
        self.template = template
        var found: [String: Detail] = [:]
        others = []
        for detail in details {
            if let field = template.fields.first(where: { $0.label == detail.label }),
                field.hidden == detail.hidden, found[detail.label] == nil
            {
                found[detail.label] = detail
            } else {
                others.append(detail)
            }
        }
        let taken = Set(others.map { $0.label.lowercased() })
        fields = template.fields.filter { !taken.contains($0.label.lowercased()) }
        for field in fields {
            guard let detail = found[field.label] else {
                if field.required { absent.insert(field.label) }
                continue
            }
            if field.hidden {
                stored[field.label] = detail.stored
            } else if let value = detail.value {
                let shown = field.editable(value)
                loaded[field.label] = Loaded(value: value, shown: shown)
                values[field.label] = shown
            }
        }
    }

    public subscript(_ field: R9TemplateField) -> String {
        get { values[field.label] ?? "" }
        // An emptied field equals one that was never typed.
        set { values[field.label] = newValue.isEmpty ? nil : newValue }
    }

    public func isRemoved(_ field: R9TemplateField) -> Bool { removed.contains(field.label) }

    /// A stored hidden value that stays while the field is empty.
    public func isUnchanged(_ field: R9TemplateField) -> Bool {
        stored[field.label] != nil && !isRemoved(field) && self[field].isEmpty
    }

    public func canRemove(_ field: R9TemplateField) -> Bool {
        !field.required && stored[field.label] != nil && !isRemoved(field)
    }

    /// Remove an optional hidden value on save.
    public mutating func remove(_ field: R9TemplateField) {
        guard canRemove(field) else { return }
        values[field.label] = nil
        removed.insert(field.label)
    }

    public mutating func keep(_ field: R9TemplateField) { removed.remove(field.label) }

    /// The values of a choice, with a stored one that is not in the list.
    public func choices(_ field: R9TemplateField) -> [String] {
        guard case .choice(let values) = field.format else { return [] }
        let current = [loaded[field.label]?.value, self[field]].compactMap { $0 }.filter { !$0.isEmpty }
        return current.reduce(into: values) { if !$0.contains($1) { $0.append($1) } }
    }

    /// The label of the main field for the values of the form.
    public var mainLabel: String { template.mainLabel(documentType: values[R9Template.documentTypeLabel]) }

    public var hasInput: Bool { !values.isEmpty || !removed.isEmpty }

    /// Forget the hidden values that the owner typed.
    public mutating func wipeSecrets() {
        for field in fields where field.hidden { values[field.label] = nil }
        attached = nil
    }

    // MARK: Saving

    /// Why the field cannot be saved, or nil.
    public func problem(_ field: R9TemplateField) -> String? {
        do throws(R9TemplateError) {
            _ = try output(field)
            return nil
        } catch {
            return error.message
        }
    }

    /// The problem of a field that has a value: an empty required field is not an error yet.
    public func inputProblem(_ field: R9TemplateField) -> String? {
        self[field].isEmpty ? nil : problem(field)
    }

    /// The stored form of the main field; empty for an empty field.
    public func main(_ text: String) throws(R9TemplateError) -> String {
        // Two references to one string compare without a look at the text.
        if let attached, attached == text { return text }
        return try template.main.normalized(text)
    }

    /// Everything that is missing or wrong, in the order of the form. `keepsMain`: the item has a
    /// stored main value, and `main` is empty. `others`: the labels of the custom details.
    public func problems(main: String, keepsMain: Bool, others: [String]) -> [String] {
        var problems: [String] = []
        do throws(R9TemplateError) {
            if try self.main(main).isEmpty, !keepsMain { problems.append(missingMain) }
        } catch {
            problems.append(error.message)
        }
        problems += fields.compactMap(problem)
        // A file has several fields and one thing to do.
        problems = problems.reduce(into: []) { if !$0.contains($1) { $0.append($1) } }
        let names = Set(details().map { $0.label.lowercased() })
        for label in others.map({ $0.trimmingCharacters(in: .whitespacesAndNewlines) })
        where names.contains(label.lowercased()) {
            problems.append("“\(label)” is a field of this item. Use another name for the custom detail.")
        }
        return problems
    }

    private var missingMain: String {
        guard template == .identity else { return template.main.missing }
        return "Enter the \(R9TemplateField.phrase(mainLabel))."
    }

    /// The details of the item, in the order of the type. A field with a problem is left out: check
    /// `problems` before a save.
    public func details() -> [Detail] {
        fields.compactMap { field in
            do throws(R9TemplateError) { return try output(field) } catch { return nil }
        }
    }

    private func output(_ field: R9TemplateField) throws(R9TemplateError) -> Detail? {
        let label = field.label
        let text = removed.contains(label) ? "" : self[field]
        if let loaded = loaded[label], loaded.shown == text, !text.isEmpty {
            return Detail(label: label, value: loaded.value, hidden: false)
        }
        let value = try field.normalized(text)
        if !value.isEmpty { return Detail(label: label, value: value, hidden: field.hidden) }
        if let name = stored[label], !removed.contains(label) {
            return Detail(label: label, value: nil, hidden: true, stored: name)
        }
        if field.required, !absent.contains(label) { throw R9TemplateError(field.missing) }
        return nil
    }

    /// A form with the name, the format, and the size of `file`. The editor puts `attached` in the
    /// main field, and drops custom details with the labels of these fields.
    public static func attaching(_ file: R9TemplateFile) -> R9TemplateForm {
        var form = R9TemplateForm(.file)
        form.values[R9TemplateFile.nameLabel] = file.name
        form.values[R9TemplateFile.formatLabel] = file.format
        form.values[R9TemplateFile.sizeLabel] = file.size
        form.attached = file.encoded
        return form
    }
}

/// A small file inside an item. The vault has no storage for files: the contents are standard Base64
/// in the main field, in the encrypted vault and in its sync. The vault core takes a value over
/// `R9Template.maxValueBytes` only there (`file_item.rs`). A larger file is refused, never cut or kept
/// elsewhere.
public struct R9TemplateFile: Equatable, Sendable {
    /// 2 MiB, and the length of their Base64.
    public static let maxBytes = 2 * 1_024 * 1_024
    public static let maxEncodedBytes = (maxBytes + 2) / 3 * 4
    /// All files of one vault together, in Base64: 24 MiB, which is 18 MiB of files. Only the vault
    /// core knows the sum and checks it, when it saves.
    public static let maxVaultEncodedBytes = 24 * 1_024 * 1_024

    /// What the form says about both limits.
    public static let help =
        "Apassy keeps a copy of up to 2 MB in the encrypted vault. All files of a vault can have up to 18 MB together. The original file stays where it is."
    /// Add it to the message when the core refuses a new file as invalid input: the core does not say
    /// that the sum of the files is the reason.
    public static let refusedHelp =
        "The files of this vault can be over their limit of 18 MB together. Choose a smaller file, or delete a file that you do not need."

    public static let nameLabel = "File name"
    public static let formatLabel = "Format"
    public static let sizeLabel = "Size"

    public let name: String
    public let contents: Data

    public init(name: String, contents: Data) throws(R9TemplateError) {
        guard !contents.isEmpty else { throw R9TemplateError("The file is empty.") }
        guard contents.count <= Self.maxBytes else { throw Self.tooLarge }
        self.name = Self.safeName(name)
        self.contents = contents
    }

    /// The file of a stored item, after the owner check that revealed both values.
    public init(name: String, encoded: String) throws(R9TemplateError) {
        // A merge or another app can store any text, so the length comes before the decoding.
        guard encoded.utf8.count <= Self.maxEncodedBytes else {
            throw R9TemplateError("The stored file is too large. Apassy did not export it.")
        }
        guard let contents = Data(base64Encoded: encoded) else {
            throw R9TemplateError("The stored file is damaged. Apassy did not export it.")
        }
        try self.init(name: name, contents: contents)
    }

    public var encoded: String { contents.base64EncodedString() }

    /// Whether `text` is what the vault core takes as the contents of a file: canonical standard
    /// Base64 with padding and without line breaks, of 1 to `maxBytes` bytes. It decodes nothing.
    static func isEncoded(_ text: String) -> Bool {
        let count = text.utf8.count
        guard count > 0, count <= maxEncodedBytes, count.isMultiple(of: 4) else { return false }
        // The copy shares the storage of the text.
        var text = text
        return text.withUTF8 { bytes in
            let padding = bytes[count - 1] != 61 ? 0 : bytes[count - 2] != 61 ? 1 : 2
            guard count / 4 * 3 - padding <= maxBytes else { return false }
            // The bits of the last digit that belong to no byte: they must be zero.
            let spare: UInt8 = padding == 0 ? 0 : padding == 1 ? 0b11 : 0b1111
            var last: UInt8 = 0
            for index in 0..<(count - padding) {
                switch bytes[index] {
                case 65...90: last = bytes[index] - 65
                case 97...122: last = bytes[index] - 71
                case 48...57: last = bytes[index] + 4
                case 43: last = 62
                case 47: last = 63
                default: return false
                }
            }
            return last & spare == 0
        }
    }

    /// The extension of the name, such as `PDF`; `File` without one.
    public var format: String {
        let suffix = (name as NSString).pathExtension.uppercased()
        return suffix.isEmpty || suffix.utf8.count > 12 ? "File" : suffix
    }

    public var size: String { "\(contents.count) bytes" }

    /// The number of bytes in a stored `Size`.
    public static func byteCount(_ size: String) -> Int? {
        guard size.hasSuffix(" bytes") else { return nil }
        return Int(size.dropLast(6)).flatMap { $0 >= 0 ? $0 : nil }
    }

    /// A name that stays in the folder that the owner chooses. The name can come from another
    /// member of a shared vault.
    static func safeName(_ name: String) -> String {
        let last = name.split(whereSeparator: { "/\\:".contains($0) }).last.map(String.init) ?? ""
        let plain = last.unicodeScalars.filter { !CharacterSet.controlCharacters.contains($0) }
        var safe = String(String.UnicodeScalarView(plain)).trimmingCharacters(in: .whitespaces)
        // The end stays: it has the extension.
        while safe.utf8.count > 200 { safe.removeFirst() }
        while safe.hasPrefix(".") { safe.removeFirst() }
        return safe.isEmpty ? "File" : safe
    }

    /// Read a file that the owner chose. It waits for a file in iCloud, so do not call it on the
    /// main actor. A file over the limit is refused before its contents are read.
    public static func read(_ url: URL) throws(R9TemplateError) -> R9TemplateFile {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        var result: Result<R9TemplateFile, R9TemplateError> = .failure(unreadable)
        var failure: NSError?
        NSFileCoordinator().coordinate(readingItemAt: url, options: [], error: &failure) { place in
            result = load(place, name: url.lastPathComponent)
        }
        return try result.get()
    }

    /// `read` away from the main actor.
    public static func open(_ url: URL) async -> Result<R9TemplateFile, R9TemplateError> {
        await Task.detached(priority: .userInitiated) { () -> Result<R9TemplateFile, R9TemplateError> in
            do throws(R9TemplateError) { return .success(try R9TemplateFile.read(url)) } catch { return .failure(error) }
        }.value
    }

    private static func load(_ url: URL, name: String) -> Result<R9TemplateFile, R9TemplateError> {
        guard let values = try? url.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey]),
            values.isRegularFile == true
        else { return .failure(unreadable) }
        if let size = values.fileSize, size > maxBytes { return .failure(tooLarge) }
        guard let handle = try? FileHandle(forReadingFrom: url) else { return .failure(unreadable) }
        defer { try? handle.close() }
        // One byte more than the limit shows a file that grew after the first check.
        var contents = Data()
        do {
            while contents.count <= maxBytes,
                let part = try handle.read(upToCount: maxBytes + 1 - contents.count), !part.isEmpty
            {
                // The first part is usually the whole file.
                if contents.isEmpty { contents = part } else { contents.append(part) }
            }
        } catch {
            return .failure(unreadable)
        }
        if let size = values.fileSize, contents.count < size { return .failure(unreadable) }
        do throws(R9TemplateError) {
            return .success(try R9TemplateFile(name: name, contents: contents))
        } catch {
            return .failure(error)
        }
    }

    private static let unreadable = R9TemplateError("Apassy could not read the file.")
    private static let tooLarge = R9TemplateError(
        "The file is too large. Apassy keeps files up to 2 MB in the vault.")
}

/// The dates of the structured types. The stored form is ISO 8601 in the Gregorian calendar.
public enum R9TemplateDate {
    /// The stored value of a document without an end date.
    public static let never = "Never"

    static var calendar: Calendar {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = .current
        return calendar
    }

    /// `2028-09` from `09/28`, `9/2028`, `0928`, or `2028-09`.
    static func month(_ text: String) -> String? {
        var parts = numbers(text)
        if parts.count == 1, parts[0].count == 4 {
            parts = [String(parts[0].prefix(2)), String(parts[0].suffix(2))]
        }
        guard parts.count == 2 else { return nil }
        if parts[0].count == 4 { parts.reverse() }
        guard (1...2).contains(parts[0].count), let month = Int(parts[0]), (1...12).contains(month),
            let digits = Int(parts[1]), [2, 4].contains(parts[1].count)
        else { return nil }
        let year = parts[1].count == 2 ? 2000 + digits : digits
        guard (1900...2999).contains(year) else { return nil }
        return pad(year, 4) + "-" + pad(month, 2)
    }

    /// `2031-06-21` from a year, a month, and a day in this order. A date that does not exist is nil.
    static func day(_ text: String) -> String? {
        let parts = numbers(text)
        guard parts.count == 3, parts[0].count == 4, parts[1].count <= 2, parts[2].count <= 2,
            let year = Int(parts[0]), let month = Int(parts[1]), let day = Int(parts[2]),
            DateComponents(calendar: calendar, year: year, month: month, day: day).isValidDate
        else { return nil }
        return pad(year, 4) + "-" + pad(month, 2) + "-" + pad(day, 2)
    }

    /// The start of a stored day in the time zone of the device.
    public static func date(_ value: String) -> Date? {
        guard let day = day(value) else { return nil }
        let parts = day.split(separator: "-").compactMap { Int($0) }
        return calendar.date(from: DateComponents(year: parts[0], month: parts[1], day: parts[2]))
    }

    /// The stored form of the day of `date` in the time zone of the device.
    public static func value(_ date: Date) -> String {
        let parts = calendar.dateComponents([.year, .month, .day], from: date)
        return pad(parts.year ?? 0, 4) + "-" + pad(parts.month ?? 0, 2) + "-" + pad(parts.day ?? 0, 2)
    }

    /// The moment when a stored month or day is over.
    static func end(_ value: String) -> Date? {
        if let day = date(value) { return calendar.date(byAdding: .day, value: 1, to: day) }
        guard let month = month(value), let first = date(month + "-01") else { return nil }
        return calendar.date(byAdding: .month, value: 1, to: first)
    }

    private static func numbers(_ text: String) -> [String] {
        let parts = text.filter { !$0.isWhitespace }.split(omittingEmptySubsequences: false) { "/-.".contains($0) }
        guard parts.allSatisfy({ !$0.isEmpty && $0.utf8.allSatisfy { (48...57).contains($0) } }) else { return [] }
        return parts.map(String.init)
    }

    private static func pad(_ number: Int, _ width: Int) -> String {
        let text = String(number)
        return String(repeating: "0", count: max(0, width - text.count)) + text
    }
}

/// Whether a card or a document is still valid. A card is valid to the end of its month.
public enum R9TemplateExpiry: Equatable, Sendable {
    /// No date, or a text that is not a date.
    case missing
    /// A document without an end date.
    case never
    case valid, soon, expired

    static let soonDays = 60

    public init(_ value: String?, now: Date = Date()) {
        guard let value else { self = .missing; return }
        if value == R9TemplateDate.never { self = .never; return }
        guard let end = R9TemplateDate.end(value) else { self = .missing; return }
        if now >= end {
            self = .expired
        } else if let soon = R9TemplateDate.calendar.date(byAdding: .day, value: -Self.soonDays, to: end), now >= soon {
            self = .soon
        } else {
            self = .valid
        }
    }

    /// The words to show with the date; nil when the date alone is enough.
    public var note: String? {
        switch self {
        case .soon: "Expires soon"
        case .expired: "Expired"
        case .never: "No expiry"
        case .missing, .valid: nil
        }
    }
}
