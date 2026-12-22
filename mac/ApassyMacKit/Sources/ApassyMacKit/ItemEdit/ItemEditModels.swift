import Darwin
import Foundation
import Synchronization

public enum ItemEnvironment: String, Codable, Sendable {
    case local, development, staging, production
}

public enum ItemSecretField: String, Codable, CaseIterable, Sendable {
    case token, password
    case privateKey = "private_key"
    case keyPassphrase = "key_passphrase"
    case customValue = "custom_value"
}

public struct ItemDraftDetail: Codable, Equatable, Sendable {
    public var label: String
    public var value: String
    public var hidden: Bool
    public var stored: String?

    public init(label: String = "", value: String = "", hidden: Bool = false, stored: String? = nil) {
        self.label = label
        self.value = value
        self.hidden = hidden
        self.stored = stored
    }
}

public struct ItemDraft: Codable, Equatable, Sendable {
    public var kind: CredentialKind = .apiKey
    public var name = ""
    public var service = ""
    public var project = ""
    public var notes = ""
    public var username = ""
    public var website = ""
    public var host = ""
    public var databaseName = ""
    public var fieldName = ""
    public var publicLabel = ""
    public var details: [ItemDraftDetail] = []

    public init() {}

    enum CodingKeys: String, CodingKey {
        case kind, name, service, project, notes, username, website, host, details
        case databaseName = "database_name"
        case fieldName = "field_name"
        case publicLabel = "public_label"
    }
}

public struct ItemForm: Codable, Equatable, Sendable {
    public let id: Int64
    public let revision: UInt64
    public let draft: ItemDraft
    public let secrets: StoredSecrets
    public let environment: ItemEnvironment
    /// The unlock that this form was read in. It is not a part of the reply. A save keeps it, so the form
    /// never saves to another vault that has the same item number and revision.
    public internal(set) var unlockID: String?

    public struct StoredSecrets: Codable, Equatable, Sendable {
        let token: Bool
        let password: Bool
        let privateKey: Bool
        let keyPassphrase: Bool
        let customValue: Bool

        enum CodingKeys: String, CodingKey {
            case token, password
            case privateKey = "private_key"
            case keyPassphrase = "key_passphrase"
            case customValue = "custom_value"
        }

        public subscript(_ field: ItemSecretField) -> Bool {
            switch field {
            case .token: token
            case .password: password
            case .privateKey: privateKey
            case .keyPassphrase: keyPassphrase
            case .customValue: customValue
            }
        }
    }

    private enum CodingKeys: String, CodingKey { case id, revision, secrets, environment }

    init(id: Int64, revision: UInt64, draft: ItemDraft, secrets: StoredSecrets, environment: ItemEnvironment) {
        self.id = id
        self.revision = revision
        self.draft = draft
        self.secrets = secrets
        self.environment = environment
    }

    public init(from decoder: any Decoder) throws {
        let metadata = try decoder.container(keyedBy: CodingKeys.self)
        id = try metadata.decode(Int64.self, forKey: .id)
        revision = try metadata.decode(UInt64.self, forKey: .revision)
        secrets = try metadata.decode(StoredSecrets.self, forKey: .secrets)
        environment = try metadata.decode(ItemEnvironment.self, forKey: .environment)
        draft = try ItemDraft(from: decoder)
    }

    public func encode(to encoder: any Encoder) throws {
        try draft.encode(to: encoder)
        var metadata = encoder.container(keyedBy: CodingKeys.self)
        try metadata.encode(id, forKey: .id)
        try metadata.encode(revision, forKey: .revision)
        try metadata.encode(secrets, forKey: .secrets)
        try metadata.encode(environment, forKey: .environment)
    }
}

public struct ItemAnswer: Codable, Equatable, Identifiable, Sendable {
    public enum Duration: String, Codable, Sendable {
        case untilLock = "until_lock"
        case for24Hours = "for_24_hours"
        case always

        public var title: String {
            switch self {
            case .untilLock: "Until Apassy locks"
            case .for24Hours: "For 24 hours"
            case .always: "Always"
            }
        }
    }

    public let id: UInt64
    public let project: String
    public let duration: Duration
    public let scope: String
    public let action: String
}

public struct ItemReviewSettings: Codable, Equatable, Sendable {
    public let digest: String
    public let declaration: String?
    /// The name of the environment variable.
    public let variable: String?
    /// What the variable gets, for example "Gets the field Token".
    public let variableField: String?
    public let connector: String?

    enum CodingKeys: String, CodingKey {
        case digest, declaration, variable, connector
        case variableField = "variable_field"
    }
}

public struct ItemActions: Codable, Equatable, Sendable {
    public struct Code: Codable, Equatable, Identifiable, Sendable {
        public let field: String
        public let label: String

        public var id: String { field }
    }

    public let id: Int64
    public let revision: UInt64
    public let production: Bool
    public let archived: Bool
    public let copyable: [String]
    public let codes: [Code]
    public let clipboard: Bool
    public let clipboardNote: String?
    public let alwaysAsk: Bool
    public let answers: [ItemAnswer]
    public let review: ItemReviewSettings?

    enum CodingKeys: String, CodingKey {
        case id, revision, production, archived, copyable, codes, clipboard, answers, review
        case alwaysAsk = "always_ask"
        case clipboardNote = "clipboard_note"
    }
}

public struct ItemAttempt: Codable, Equatable, Sendable {
    public enum State: String, Codable, Sendable { case checking, done, failed }
    public enum Action: String, Codable, Sendable {
        case environment, reveal, copy, codeCopy = "code_copy", unarchive, delete
        case removeAnswer = "remove_answer"
        case alwaysAsk = "always_ask"
        case removeException = "remove_exception"
        case confirmReview = "confirm_review"
    }
    public enum Outcome: String, Codable, Sendable { case revealed, copied, deleted, restored, saved }

    public let attempt: UInt64
    public let id: Int64
    public let action: Action
    public let state: State
    public let outcome: Outcome?
    public let clearIn: UInt64?
    public let message: String?
    public var code: String? = nil

    enum CodingKeys: String, CodingKey {
        case attempt, id, action, state, outcome, message, code
        case clearIn = "clear_in"
    }
}

public struct ItemSaved: Codable, Equatable, Sendable {
    public let id: Int64
    public let revision: UInt64
}

struct ItemStarted: Codable, Sendable {
    let state: ItemAttempt.State
    let attempt: UInt64
}

struct ItemEditFailure: Error, Equatable, Sendable {
    let code: String
    let message: String
}

// The String from SecureField exists only in the view. Take its UTF-8 bytes
// before clearing the field. The byte buffer can only be used once.
public struct SecretInput: Sendable {
    private let storage: CoreRequestBytes
    let count: Int

    public init(_ value: String) {
        let bytes = Array(value.utf8)
        count = bytes.count
        storage = CoreRequestBytes(bytes)
    }

    func appendHex(to request: inout [UInt8]) throws {
        // CoreRequestBytes treats an empty array as consumed. An empty field
        // contributes no bytes and means "keep the saved value".
        guard count > 0 else { return }
        try storage.consume { value in
            let digits = Self.hexDigits
            for byte in value {
                request.append(digits[Int(byte >> 4)])
                request.append(digits[Int(byte & 15)])
            }
        }
    }

    static let hexDigits = Array("0123456789abcdef".utf8)
}

struct ItemRequest: Encodable, Sendable {
    let op: String
    var id: Int64?
    var revision: UInt64?
    var review_digest: String?
    var draft: ItemDraft?
    var environment: ItemEnvironment?
    var field: String?
    var attempt: UInt64?
    var session: String?
    var answer: UInt64?
    var always_ask: Bool?
    var agent: UInt64?
    var kind: String?

    func bytes(
        secrets: [ItemSecretField: SecretInput] = [:], detailSecrets: [SecretInput?] = []
    ) throws -> CoreRequestBytes {
        let metadata = try JSONEncoder().encode(self)
        let fields = ItemSecretField.allCases.compactMap { field in secrets[field].map { (field, $0) } }
        if fields.isEmpty && detailSecrets.isEmpty {
            return CoreRequestBytes(Array(metadata) + [0])
        }

        let secretKey = #","secrets":{"#.utf8
        let detailKey = #"},"detail_secrets":["#.utf8
        var bytes = [UInt8]()
        // Reserve before writing any secret. Include the quotes, colons, commas
        // and NUL so no earlier allocation can contain a partial request.
        let fieldBytes = fields.reduce(0) { $0 + $1.0.rawValue.utf8.count + 6 + 2 * $1.1.count }
        let detailBytes = detailSecrets.reduce(0) { $0 + ($1.map { 2 * $0.count + 3 } ?? 5) }
        bytes.reserveCapacity(metadata.count + secretKey.count + detailKey.count + fieldBytes + detailBytes + 3)
        bytes.append(contentsOf: metadata.dropLast())
        bytes.append(contentsOf: secretKey)
        do {
            for (index, pair) in fields.enumerated() {
                if index > 0 { bytes.append(44) }
                let (field, input) = pair
                bytes.append(34)
                bytes.append(contentsOf: field.rawValue.utf8)
                bytes.append(contentsOf: [34, 58, 34])
                try input.appendHex(to: &bytes)
                bytes.append(34)
            }
            bytes.append(contentsOf: detailKey)
            for (index, input) in detailSecrets.enumerated() {
                if index > 0 { bytes.append(44) }
                if let input {
                    bytes.append(34)
                    try input.appendHex(to: &bytes)
                    bytes.append(34)
                } else {
                    bytes.append(contentsOf: "null".utf8)
                }
            }
            bytes.append(contentsOf: [93, 125, 0])
        } catch {
            eraseItemBytes(&bytes)
            throw error
        }
        return CoreRequestBytes(bytes)
    }
}

func eraseItemBytes(_ bytes: inout [UInt8]) {
    zeroItemBytes(&bytes)
    bytes.removeAll()
}

func zeroItemBytes(_ bytes: inout [UInt8]) {
    bytes.withUnsafeMutableBytes { buffer in
        if let address = buffer.baseAddress {
            _ = memset_s(address, buffer.count, 0, buffer.count)
        }
    }
}

public final class RevealedSecrets: Sendable {
    public let id: Int64
    public let seconds: UInt64

    private struct Field: Sendable {
        let name: String
        var bytes: [UInt8]
    }

    private let fields: Mutex<[Field]>

    private init(id: Int64, seconds: UInt64, fields: consuming [Field]) {
        self.id = id
        self.seconds = seconds
        self.fields = Mutex(fields)
    }

    deinit { wipe() }

    public func hasValue(_ field: String) -> Bool {
        fields.withLock { $0.contains { $0.name == field } }
    }

    // Only the visible row borrows these bytes. Format text for display there.
    public func withValue<Result: Sendable>(_ field: String, _ body: (UnsafeBufferPointer<UInt8>) -> Result) -> Result? {
        fields.withLock { fields in
            guard let index = fields.firstIndex(where: { $0.name == field }) else { return nil }
            return fields[index].bytes.withUnsafeBufferPointer(body)
        }
    }

    public func wipe() {
        fields.withLock { fields in
            for index in fields.indices { eraseItemBytes(&fields[index].bytes) }
            fields.removeAll()
        }
    }

    static func decode(_ reply: SecretReply) throws -> RevealedSecrets {
        try reply.consume { bytes in
            var reader = RevealReader(bytes: bytes)
            // Core errors contain only ordinary JSON. The success path only
            // decodes field names and labels with JSONDecoder.
            if !reader.take(#"{"ok":true,"result":{"id":"#) {
                if reader.take(#"{"error":"#) || reader.take(#"{"ok":false,"#),
                   let envelope = try? JSONDecoder().decode(CoreEnvelope<EmptyResult>.self, from: Data(bytes)),
                   envelope.ok == false, let failure = envelope.error {
                    throw ItemEditFailure(code: failure.code, message: failure.message)
                }
                throw RevealReader.invalid
            }
            let id = try reader.number()
            try reader.require(#","seconds":"#)
            let seconds = try reader.number()
            guard id <= UInt64(Int64.max), (1...30).contains(seconds) else { throw RevealReader.invalid }
            try reader.require(#","values":["#)
            var fields: [Field] = []
            do {
                if !reader.take("]") {
                    repeat {
                        try reader.require(#"{"field":"#)
                        let name = try reader.name()
                        try reader.require(#","label":"#)
                        _ = try reader.name()
                        try reader.require(#","hex":""#)
                        fields.append(Field(name: name, bytes: try reader.secret()))
                        try reader.require("}")
                    } while reader.take(",")
                    try reader.require("]")
                }
                try reader.require("}}")
                guard reader.atEnd, !fields.isEmpty else { throw RevealReader.invalid }
            } catch {
                for index in fields.indices { eraseItemBytes(&fields[index].bytes) }
                throw error
            }
            return RevealedSecrets(id: Int64(id), seconds: seconds, fields: fields)
        }
    }
}

// Read the single success envelope that Rust writes without an intermediate
// JSON object. The hex bytes never enter a String, Data, or JSONDecoder.
private struct RevealReader {
    static let invalid = ItemEditFailure(code: "internal", message: "Invalid reveal response.")
    let bytes: UnsafeBufferPointer<UInt8>
    private var offset = 0

    init(bytes: UnsafeBufferPointer<UInt8>) { self.bytes = bytes }

    var atEnd: Bool { offset == bytes.count }

    mutating func take(_ literal: StaticString) -> Bool {
        literal.withUTF8Buffer { expected in
            guard offset + expected.count <= bytes.count,
                  bytes[offset..<(offset + expected.count)].elementsEqual(expected) else { return false }
            offset += expected.count
            return true
        }
    }

    mutating func require(_ literal: StaticString) throws {
        guard take(literal) else { throw Self.invalid }
    }

    mutating func number() throws -> UInt64 {
        let start = offset
        var number: UInt64 = 0
        while offset < bytes.count, (48...57).contains(bytes[offset]) {
            let digit = UInt64(bytes[offset] - 48)
            guard number <= (UInt64.max - digit) / 10 else { throw Self.invalid }
            number = number * 10 + digit
            offset += 1
        }
        guard offset > start else { throw Self.invalid }
        return number
    }

    mutating func name() throws -> String {
        let start = offset
        try require("\"")
        while offset < bytes.count {
            let byte = bytes[offset]
            offset += 1
            if byte == 34 {
                guard let name = try? JSONDecoder().decode(String.self, from: Data(bytes[start..<offset])) else {
                    throw Self.invalid
                }
                return name
            }
            if byte == 92 { offset += 1 }
        }
        throw Self.invalid
    }

    mutating func secret() throws -> [UInt8] {
        let start = offset
        while offset < bytes.count, bytes[offset] != 34 { offset += 1 }
        let length = offset - start
        guard !atEnd, length.isMultiple(of: 2) else { throw Self.invalid }
        var result = [UInt8]()
        result.reserveCapacity(length / 2)
        for index in stride(from: start, to: offset, by: 2) {
            guard let high = Self.digit(bytes[index]), let low = Self.digit(bytes[index + 1]) else {
                eraseItemBytes(&result)
                throw Self.invalid
            }
            result.append(high << 4 | low)
        }
        offset += 1
        return result
    }

    private static func digit(_ byte: UInt8) -> UInt8? {
        switch byte {
        case 48...57: byte - 48
        case 97...102: byte - 87
        default: nil
        }
    }
}
