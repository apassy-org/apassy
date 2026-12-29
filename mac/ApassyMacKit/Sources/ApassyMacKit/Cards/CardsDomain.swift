import Foundation

public enum CardsDomain {
    public static let readOperations: Set<String> = ["cards", "owner_check_engaged", "scoped_access_grants"]
}

public enum CardSource: String, Codable, Equatable, Sendable {
    case cli, browser, autofill, platform, access, mail, connect, remote, other

    public init(from decoder: any Decoder) throws {
        let value = try decoder.singleValueContainer().decode(String.self)
        self = Self(rawValue: value) ?? .other
    }

    public var icon: String {
        switch self {
        case .cli: "terminal"
        case .mail: "sticky-note"
        case .connect, .remote: "link"
        default: "key-round"
        }
    }
}

public struct CardChoice: Codable, Equatable, Sendable {
    public let label: String
    public let detail: String
}

public struct CardRow: Codable, Equatable, Sendable {
    public enum Kind: String, Codable, Equatable, Sendable {
        case value, origin, recipient, target, detail
    }

    public let label: String
    public let value: String
    public let kind: Kind
}

public struct MailReviewProgress: Equatable, Sendable {
    public private(set) var endWasVisible = false

    public init() {}

    public mutating func observe(visibleBottom: Double, contentHeight: Double) {
        if contentHeight > 0, visibleBottom >= contentHeight - 2 { endWasVisible = true }
    }
}

public struct CardCredentialField: Codable, Equatable, Sendable {
    public let name: String
    public let secret: Bool
}

public struct ScopedAccessGrant: Codable, Equatable, Identifiable, Sendable {
    public let id: UInt64
    public let digest: String
    public let agent: String
    public let project: String
    public let folder: String
    public let action: String
    public let hosts: [String]
    public let choice: String
    public let expiresAt: UInt64?
    public let available: Bool

    enum CodingKeys: String, CodingKey {
        case id, digest, agent, project, folder, action, hosts, choice, available
        case expiresAt = "expires_at"
    }
}

public struct CardRequest: Codable, Equatable, Sendable {
    public let id: UInt64
    public let title: String
    public let source: CardSource
    public let facts: [String]
    public let secondsLeft: Int
    public let readOnly: Bool
    public let canAllow: Bool
    public let device: String?
    public let notificationKey: UInt64?
    public var choices: [CardChoice] = []
    public var credentialFields: [CardCredentialField] = []
    public var autoStart = false
    public var rows: [CardRow] = []
    public var warnings: [String] = []
    public var mailBody: String?
    public var priority = false
    /// The fields of an access request, or of a run of another Mac.
    public var request: RequestAsk?
    /// The choice that Allow and the automatic Touch ID mean: the one-time answer of an access
    /// request. Nil for a list of accounts, where the owner must choose.
    public var defaultChoice: Int?

    enum CodingKeys: String, CodingKey {
        case id, title, source, facts, device, choices, rows, warnings, priority, request
        case defaultChoice = "default_choice"
        case mailBody = "mail_body"
        case credentialFields = "credential_fields"
        case autoStart = "auto_start"
        case secondsLeft = "seconds_left"
        case readOnly = "read_only"
        case canAllow = "can_allow"
        case notificationKey = "notification_key"
    }
}

extension CardRequest {
    public init(from decoder: any Decoder) throws {
        let fields = try decoder.container(keyedBy: CodingKeys.self)
        id = try fields.decode(UInt64.self, forKey: .id)
        title = try fields.decode(String.self, forKey: .title)
        source = try fields.decode(CardSource.self, forKey: .source)
        facts = try fields.decode([String].self, forKey: .facts)
        secondsLeft = try fields.decode(Int.self, forKey: .secondsLeft)
        readOnly = try fields.decode(Bool.self, forKey: .readOnly)
        canAllow = try fields.decode(Bool.self, forKey: .canAllow)
        device = try fields.decodeIfPresent(String.self, forKey: .device)
        notificationKey = try fields.decodeIfPresent(UInt64.self, forKey: .notificationKey)
        choices = try fields.decodeIfPresent([CardChoice].self, forKey: .choices) ?? []
        credentialFields = try fields.decodeIfPresent([CardCredentialField].self, forKey: .credentialFields) ?? []
        autoStart = try fields.decodeIfPresent(Bool.self, forKey: .autoStart) ?? false
        rows = try fields.decodeIfPresent([CardRow].self, forKey: .rows) ?? []
        warnings = try fields.decodeIfPresent([String].self, forKey: .warnings) ?? []
        mailBody = try fields.decodeIfPresent(String.self, forKey: .mailBody)
        priority = try fields.decodeIfPresent(Bool.self, forKey: .priority) ?? false
        request = try fields.decodeIfPresent(RequestAsk.self, forKey: .request)
        defaultChoice = try fields.decodeIfPresent(Int.self, forKey: .defaultChoice)
    }
}

extension CardRow.Kind {
    /// Values that name where a secret or proof goes: the owner must be able to see each one.
    public var isTarget: Bool {
        switch self {
        case .origin, .recipient, .target: true
        default: false
        }
    }
}

extension CardRow {
    /// Consecutive target rows of one kind. Rust labels only the first row of a group.
    public struct TargetGroup: Equatable, Sendable {
        public let start: Int
        public let count: Int
        public let noun: String
    }

    public static func targetGroups(_ rows: [CardRow]) -> [TargetGroup] {
        var groups: [TargetGroup] = []
        var index = rows.startIndex
        while index < rows.endIndex {
            let row = rows[index]
            var end = index + 1
            if row.kind.isTarget {
                while end < rows.endIndex, rows[end].kind == row.kind, rows[end].label.isEmpty { end += 1 }
                groups.append(TargetGroup(start: index, count: end - index, noun: row.pluralNoun))
            }
            index = end
        }
        return groups
    }

    private var pluralNoun: String {
        switch kind {
        case .recipient: "recipients"
        case .origin: "origins"
        default: label.isEmpty ? "values" : label.lowercased() + "s"
        }
    }
}

struct CardSnapshot: Codable, Sendable {
    let questions: [CardRequest]
    let attempt: QuestionAttempt?
    var interruptedRun: UInt64? = nil
    /// Grows each time Rust records an interruption, so two interruptions of one run differ.
    var interruption: UInt64? = nil

    enum CodingKeys: String, CodingKey {
        case questions, attempt, interruption
        case interruptedRun = "interrupted_run"
    }
}

public struct RequestActivation: Decodable, Sendable {
    public enum Kind: String, Decodable, Sendable {
        case run, credential, remote, history, updates, requests, unlock
        case historyActivity = "history_activity"
    }

    public let kind: Kind
    public let id: UInt64?

    public var historyFilter: String? {
        guard kind == .history, let id else { return nil }
        return "entry=\(id)"
    }
}

private struct ActivationReply: Decodable, Sendable {
    let route: RequestActivation?
}

struct CardOperation: Encodable, Sendable {
    let op: String
    var id: UInt64?
    var answer: String?
    var choice: Int?
    var auto: Bool?
}

private struct ScopedGrantOperation: Encodable, Sendable {
    let op: String
    let item: Int64
    var id: UInt64?
    var digest: String?
}

private struct ScopedGrantList: Decodable, Sendable {
    let grants: [ScopedAccessGrant]
}

extension MacCore {
    func cards() async throws -> CardSnapshot {
        try await send(CardOperation(op: "cards"))
    }

    func answerCard(
        id: UInt64, answer: QuestionAnswer, choice: Int?, automatic: Bool
    ) async throws -> QuestionAnswerReply {
        try await send(CardOperation(
            op: "card_answer", id: id, answer: answer == .deny ? "deny" : "allow",
            choice: choice, auto: automatic
        ))
    }

    public func scopedAccessGrants(item: Int64) async throws -> [ScopedAccessGrant] {
        let result: ScopedGrantList = try await send(ScopedGrantOperation(op: "scoped_access_grants", item: item))
        return result.grants
    }

    public func revokeScopedAccessGrant(item: Int64, grant: ScopedAccessGrant) async throws {
        let _: EmptyResult = try await send(ScopedGrantOperation(
            op: "scoped_access_revoke", item: item, id: grant.id, digest: grant.digest
        ))
    }

    public func pollNotificationActivation() async throws -> RequestActivation? {
        let reply: ActivationReply = try await send(CardOperation(op: "notification_activation"))
        return reply.route
    }

    public func notificationAppActivated() async throws {
        let _: EmptyResult = try await send(CardOperation(op: "notification_activated"))
    }
}
