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

    enum CodingKeys: String, CodingKey {
        case id, title, source, facts, device
        case secondsLeft = "seconds_left"
        case readOnly = "read_only"
        case canAllow = "can_allow"
        case notificationKey = "notification_key"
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
}

extension MacCore {
    func cards() async throws -> CardSnapshot {
        try await send(CardOperation(op: "cards"))
    }

    func answerCard(id: UInt64, answer: QuestionAnswer) async throws -> QuestionAnswerReply {
        try await send(CardOperation(op: "card_answer", id: id, answer: answer == .deny ? "deny" : "allow"))
    }

    public func pollNotificationActivation() async throws -> RequestActivation? {
        let reply: ActivationReply = try await send(CardOperation(op: "notification_activation"))
        return reply.route
    }

    public func notificationAppActivated() async throws {
        let _: EmptyResult = try await send(CardOperation(op: "notification_activated"))
    }
}
