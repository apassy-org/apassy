import Foundation

public struct QuestionSnapshot: Codable, Equatable, Sendable {
    public let broker: Bool
    public let vault: Session.State
    public let questions: [Question]
    public let closed: [ClosedQuestion]
    public let attempt: QuestionAttempt?
}

public struct Question: Codable, Equatable, Identifiable, Sendable {
    public struct Project: Codable, Equatable, Sendable {
        public let label: String
    }

    public struct Answers: Codable, Equatable, Sendable {
        public struct InProject: Codable, Equatable, Sendable {
            public let action: String
            public let production: Bool
            public let scopes: [AnswerScope]

            private enum CodingKeys: String, CodingKey { case action, production, scopes }

            init(action: String, production: Bool, scopes: [AnswerScope]) {
                self.action = action
                self.production = production
                self.scopes = scopes
            }

            public init(from decoder: any Decoder) throws {
                let fields = try decoder.container(keyedBy: CodingKeys.self)
                action = try fields.decode(String.self, forKey: .action)
                production = try fields.decode(Bool.self, forKey: .production)
                scopes = try fields.decode([String].self, forKey: .scopes).compactMap(AnswerScope.init(rawValue:))
            }
        }

        public let once: Bool
        public let inProject: InProject?

        enum CodingKeys: String, CodingKey {
            case once
            case inProject = "in_project"
        }
    }

    public let id: UInt64
    public let view: String
    public var position: Int
    public var count: Int
    public let agent: String
    public let credentials: [String]
    public let title: String
    public let project: Project?
    public let projectText: String
    public let action: String
    public let hosts: [String]
    public let reason: String
    public let why: String
    public let command: String?
    public let production: Bool
    public let cloud: Bool
    public let flags: [String]
    public let answers: Answers
    public let defaultOnce: Bool
    public let fresh: Bool
    public let secondsLeft: Int
    public var waitingForUnlock: Bool

    enum CodingKeys: String, CodingKey {
        case id, view, position, count, agent, credentials, title, project, action, hosts
        case reason, why, command, production, cloud, flags, answers, fresh
        case projectText = "project_text"
        case defaultOnce = "default_once"
        case secondsLeft = "seconds_left"
        case waitingForUnlock = "waiting_for_unlock"
    }

    public var panelTitle: String {
        guard !credentials.isEmpty else { return title }
        return "\(agent) requests \(credentials.joined(separator: ", "))"
    }

    public var queueLabel: String? { count > 1 ? "\(position) of \(count)" : nil }

    public var allowsReturn: Bool {
        defaultOnce && answers.once && !production && !isDelete
    }

    public var isDelete: Bool { action.caseInsensitiveCompare("delete") == .orderedSame }
}

public enum QuestionAnswer: String, Codable, Equatable, Sendable {
    case deny, once
    case inProject = "in_project"
}

public enum AnswerScope: String, Codable, Equatable, Sendable, CaseIterable {
    case untilLock = "until_lock"
    case day = "24h"
    case always
}

public struct QuestionAnswerReply: Codable, Equatable, Sendable {
    public enum State: String, Codable, Sendable { case done, checking }
    public let state: State
    public var outcome: String?
    public var attempt: UInt64?
}

public struct QuestionAttempt: Codable, Equatable, Sendable {
    public enum State: String, Codable, Sendable { case checking, success, failed }
    public let id: UInt64
    public let question: UInt64
    public let answer: QuestionAnswer
    public let state: State
    public let message: String?
}

public struct ClosedQuestion: Codable, Equatable, Sendable {
    public enum Kind: String, Codable, Sendable {
        case answeredHere = "answered_here"
        case answeredElsewhere = "answered_elsewhere"
        case expired
        case vaultLocked = "vault_locked"
        case withdrawn
    }

    public let id: UInt64
    public let agent: String
    public let kind: Kind
    public var device: String?
    public var outcome: String?
    public var at: TimeInterval?
}

public struct OwnerCheck: Codable, Equatable, Sendable {
    public enum Method: String, Codable, Sendable {
        case touchID = "touch_id"
        case passphrase
        case unknown

        public init(from decoder: any Decoder) throws {
            let value = try decoder.singleValueContainer().decode(String.self)
            self = Self(rawValue: value) ?? .unknown
        }
    }

    public enum Failure: String, Codable, Sendable {
        case touchIDFailed = "touch_id_failed"
        case wrongPassphrase = "wrong_passphrase"
        case unknown

        public init(from decoder: any Decoder) throws {
            let value = try decoder.singleValueContainer().decode(String.self)
            self = Self(rawValue: value) ?? .unknown
        }
    }

    public let checkID: String
    public let attempt: UInt64
    public let subject: String
    public let question: UInt64?
    public let item: UInt64?
    public let method: Method
    public let title: String
    public let reason: String
    public let fresh: Bool
    public let allowPassphrase: Bool
    public let error: Failure?

    enum CodingKeys: String, CodingKey {
        case attempt, subject, question, item, method, title, reason, fresh, error
        case checkID = "check_id"
        case allowPassphrase = "allow_passphrase"
    }

    init(
        checkID: String, attempt: UInt64, question: UInt64?, method: Method, title: String,
        reason: String, fresh: Bool, allowPassphrase: Bool, error: Failure?,
        subject: String = "question", item: UInt64? = nil
    ) {
        self.checkID = checkID
        self.attempt = attempt
        self.subject = subject
        self.question = question
        self.item = item
        self.method = method
        self.title = title
        self.reason = reason
        self.fresh = fresh
        self.allowPassphrase = allowPassphrase
        self.error = error
    }

    public init(from decoder: any Decoder) throws {
        let fields = try decoder.container(keyedBy: CodingKeys.self)
        checkID = try fields.decode(String.self, forKey: .checkID)
        attempt = try fields.decode(UInt64.self, forKey: .attempt)
        subject = try fields.decodeIfPresent(String.self, forKey: .subject) ?? "question"
        question = try fields.decodeIfPresent(UInt64.self, forKey: .question)
        item = try fields.decodeIfPresent(UInt64.self, forKey: .item)
        method = try fields.decode(Method.self, forKey: .method)
        title = try fields.decode(String.self, forKey: .title)
        reason = try fields.decode(String.self, forKey: .reason)
        fresh = try fields.decode(Bool.self, forKey: .fresh)
        allowPassphrase = try fields.decode(Bool.self, forKey: .allowPassphrase)
        error = try fields.decodeIfPresent(Failure.self, forKey: .error)
    }
}

public enum OwnerCheckEvent: Codable, Equatable, Sendable {
    case check(OwnerCheck)
    case cancel(String)

    private enum Kind: String, Codable { case check, cancel }
    private enum CodingKeys: String, CodingKey { case type, checkID = "check_id" }

    public init(from decoder: any Decoder) throws {
        let fields = try decoder.container(keyedBy: CodingKeys.self)
        switch try fields.decode(Kind.self, forKey: .type) {
        case .check: self = .check(try OwnerCheck(from: decoder))
        case .cancel: self = .cancel(try fields.decode(String.self, forKey: .checkID))
        }
    }

    public func encode(to encoder: any Encoder) throws {
        var fields = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case .check(let check):
            try fields.encode(Kind.check, forKey: .type)
            try check.encode(to: encoder)
        case .cancel(let id):
            try fields.encode(Kind.cancel, forKey: .type)
            try fields.encode(id, forKey: .checkID)
        }
    }
}

public enum OwnerCheckOutcome: String, Codable, Equatable, Sendable {
    case passed, cancelled, failed, unavailable, passphrase
    case usePassphrase = "use_passphrase"
    case notEnrolled = "not_enrolled"
    case lockedOut = "locked_out"
}

public enum RequestPanelPosition {
    public struct Screen: Equatable, Sendable {
        public let frame: CGRect
        public let menuBarBottom: CGFloat

        public init(frame: CGRect, menuBarBottom: CGFloat) {
            self.frame = frame
            self.menuBarBottom = menuBarBottom
        }
    }

    public static func origin(
        panel: CGSize, pointer: CGPoint, screens: [Screen], fallback: Screen
    ) -> CGPoint {
        let screen = screens.first { $0.frame.contains(pointer) } ?? fallback
        return CGPoint(x: screen.frame.midX - panel.width / 2, y: screen.menuBarBottom - 16 - panel.height)
    }
}
