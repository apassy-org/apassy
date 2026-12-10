import Foundation

public enum HistoryFilter: String, Codable, CaseIterable, Sendable {
    case all
    case askedYou = "asked_you"
    case automatic
    case denied

    public var title: String {
        switch self {
        case .all: "All"
        case .askedYou: "Asked You"
        case .automatic: "Automatic"
        case .denied: "Denied"
        }
    }
}

public struct HistoryRequest: Codable, Sendable {
    public let op: String
    public let pages: Int
    public let filter: HistoryFilter
    public let agent: String?
    public let agentID: UInt64?
    public let stamp: String?

    enum CodingKeys: String, CodingKey {
        case op, pages, filter, agent, stamp
        case agentID = "agent_id"
    }

    public init(
        pages: Int = 1, filter: HistoryFilter = .all, agent: String? = nil, agentID: UInt64? = nil, stamp: String? = nil
    ) {
        op = "history"
        self.pages = pages
        self.filter = filter
        self.agent = agent
        self.agentID = agentID
        self.stamp = stamp
    }
}

public enum HistoryOutcome: Codable, Equatable, Sendable {
    case allowedByBouncer, allowedByYou, allowedOn
    case deniedByYou, deniedOn, denied, deniedByBouncer, tokenExpired
    case noAnswer, timedOut, invalidated, anotherQuestionPending, notAllowed, failed
    case other(String)

    public init(from decoder: any Decoder) throws {
        self = switch try decoder.singleValueContainer().decode(String.self) {
        case "allowed_by_bouncer": .allowedByBouncer
        case "allowed_by_you": .allowedByYou
        case "allowed_on": .allowedOn
        case "denied_by_you": .deniedByYou
        case "denied_on": .deniedOn
        case "denied": .denied
        case "denied_by_bouncer": .deniedByBouncer
        case "token_expired": .tokenExpired
        case "no_answer": .noAnswer
        case "timed_out": .timedOut
        case "invalidated": .invalidated
        case "another_question_pending": .anotherQuestionPending
        case "not_allowed": .notAllowed
        case "failed": .failed
        case let code: .other(code)
        }
    }

    public func encode(to encoder: any Encoder) throws {
        let code = switch self {
        case .allowedByBouncer: "allowed_by_bouncer"
        case .allowedByYou: "allowed_by_you"
        case .allowedOn: "allowed_on"
        case .deniedByYou: "denied_by_you"
        case .deniedOn: "denied_on"
        case .denied: "denied"
        case .deniedByBouncer: "denied_by_bouncer"
        case .tokenExpired: "token_expired"
        case .noAnswer: "no_answer"
        case .timedOut: "timed_out"
        case .invalidated: "invalidated"
        case .anotherQuestionPending: "another_question_pending"
        case .notAllowed: "not_allowed"
        case .failed: "failed"
        case .other(let code): code
        }
        var container = encoder.singleValueContainer()
        try container.encode(code)
    }
}

public struct HistorySnapshot: Codable, Sendable {
    public let stamp: String
    public let unchanged: Bool
    public let entries: [HistoryEntry]?
    public let agents: [String]?
    public let more: Bool?
    public let noneYet: Bool?
    public let attempt: HistoryAttempt?

    enum CodingKeys: String, CodingKey {
        case stamp, unchanged, entries, agents, more, attempt
        case noneYet = "none_yet"
    }
}

public struct HistoryEntry: Codable, Equatable, Sendable {
    public enum Source: String, Codable, Sendable {
        case decision, activity
        case accessRequest = "access_request"
    }

    public enum Kind: String, Codable, Sendable {
        case run, request
        case mailTask = "mail_task"
    }

    public let key: String
    public let source: Source
    public let id: UInt64
    public let at: TimeInterval
    public let kind: Kind
    public let agent: String?
    public let remoteAgent: Bool
    public let credential: String?
    public let production: Bool
    public let project: String
    public let outcome: HistoryOutcome
    public let device: String?
    public let reason: String
    public let text: String?
    public let detail: Bool

    enum CodingKeys: String, CodingKey {
        case key, source, id, at, kind, agent, credential, production, project, outcome, device, reason, text, detail
        case remoteAgent = "remote_agent"
    }
}

public struct PastDetail: Codable, Equatable, Sendable {
    public struct Facts: Codable, Equatable, Sendable {
        public let agent: String
        public let credentials: [String]
        public let project: String
        public let action: String
        public let hosts: [String]
        public let at: TimeInterval
        public let outcome: HistoryOutcome
        public let device: String?
    }

    public struct Detail: Codable, Equatable, Sendable {
        public let label: String
        public let value: String
    }

    public let id: UInt64
    public let view: String
    public let facts: Facts
    public let reason: String
    public let note: String
    public let command: String
    public let details: [Detail]
    public let next: [NextRow]
}

public struct NextRow: Codable, Equatable, Sendable {
    public let text: String
    public let detail: String?
    public let buttons: [NextButton]
}

public struct NextButton: Codable, Equatable, Identifiable, Sendable {
    public enum ID: String, Codable, Sendable {
        case allow, forget, never
        case removeAnswer = "remove_answer"
        case alwaysAsk = "always_ask"
        case removeException = "remove_exception"
        case turnOff = "turn_off"
        case openCredential = "open_credential"
        case openSettings = "open_settings"
    }

    public enum Role: String, Codable, Sendable { case bordered, destructive }

    public struct Target: Codable, Equatable, Sendable {
        public let item: UInt64?
        public let settings: String?
    }

    public let id: ID
    public let label: String
    public let spoken: String
    public let role: Role
    public let loosens: Bool
    public let target: Target?
}

public struct HistoryAttempt: Codable, Equatable, Sendable {
    public enum State: String, Codable, Sendable { case checking, success, failed }

    public let id: UInt64
    public let decision: UInt64
    public let button: NextButton.ID
    public let state: State
    public let message: String?
}

public struct HistoryActResult: Codable, Sendable {
    public enum State: String, Codable, Sendable { case done, checking }

    public let state: State
    public let message: String?
    public let attempt: UInt64?
}

struct HistoryEntryRequest: Codable, Sendable {
    let op: String
    let id: UInt64

    init(id: UInt64) {
        op = "history_entry"
        self.id = id
    }
}

struct HistoryActRequest: Codable, Sendable {
    let op: String
    let id: UInt64
    let view: String
    let button: NextButton.ID

    init(id: UInt64, view: String, button: NextButton.ID) {
        op = "history_act"
        self.id = id
        self.view = view
        self.button = button
    }
}
