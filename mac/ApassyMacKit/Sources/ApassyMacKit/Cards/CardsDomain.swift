import Foundation

public enum CardsDomain {
    public static let readOperations: Set<String> = ["cards"]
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
    public var autoStart = false

    enum CodingKeys: String, CodingKey {
        case id, title, source, facts, device, choices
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
        autoStart = try fields.decodeIfPresent(Bool.self, forKey: .autoStart) ?? false
    }
}

struct CardSnapshot: Codable, Sendable {
    let questions: [CardRequest]
    let attempt: QuestionAttempt?
}

public struct RequestActivation: Decodable, Sendable {
    public enum Kind: String, Decodable, Sendable {
        case run, credential, remote, history, updates, requests, unlock
    }

    public let kind: Kind
    public let id: UInt64?
}

private struct ActivationReply: Decodable, Sendable {
    let route: RequestActivation?
}

private struct CardOperation: Encodable, Sendable {
    let op: String
    var id: UInt64?
    var answer: String?
    var choice: Int?
    var auto: Bool?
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

    public func pollNotificationActivation() async throws -> RequestActivation? {
        let reply: ActivationReply = try await send(CardOperation(op: "notification_activation"))
        return reply.route
    }

    public func notificationAppActivated() async throws {
        let _: EmptyResult = try await send(CardOperation(op: "notification_activated"))
    }
}
