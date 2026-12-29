import Foundation

public struct QuestionSnapshot: Codable, Equatable, Sendable {
    public let broker: Bool
    public let vault: Session.State
    public let questions: [Question]
    public let closed: [ClosedQuestion]
    public let attempt: QuestionAttempt?
}

public enum QuestionKind: String, Codable, Equatable, Sendable {
    case run, credential, card, unknown

    public init(from decoder: any Decoder) throws {
        let value = try decoder.singleValueContainer().decode(String.self)
        self = Self(rawValue: value) ?? .unknown
    }
}

public struct RequestField: Codable, Equatable, Sendable {
    public let label: String
    public let envName: String?
    public let secret: Bool
    public let kind: String

    enum CodingKeys: String, CodingKey {
        case label, secret, kind
        case envName = "env_name"
    }
}

public struct QuestionItem: Codable, Equatable, Identifiable, Sendable {
    public let id: UInt64
    public let name: String
    public let subtitle: String
    public let envNames: [String]

    enum CodingKeys: String, CodingKey {
        case id, name, subtitle
        case envNames = "env_names"
    }
}

public struct QuestionItemsReply: Codable, Equatable, Sendable {
    public let items: [QuestionItem]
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
        public var save: Bool? = nil
        public var useExisting: Bool? = nil

        enum CodingKeys: String, CodingKey {
            case once, save
            case inProject = "in_project"
            case useExisting = "use_existing"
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
    public var kind: QuestionKind = .run
    public var name: String? = nil
    public var purpose: String? = nil
    public var whereToGet: String? = nil
    public var whereDomain: String? = nil
    public var saveTo: String? = nil
    public var fields: [RequestField]? = nil
    public var card: CardRequest? = nil
    public var notificationKey: UInt64? = nil
    /// The kind of action of a run, or `send_mail`, `fill_login` or `capture`. `purpose` is what the agent says
    /// that it needs a run for, and `note` is what Apassy says about a run that no agent described.
    public var effect: String? = nil
    /// `purpose` is a sentence of Apassy with the words of the agent in it.
    public var purposeIsMixed: Bool? = nil
    public var note: String? = nil
    public var folder: String? = nil
    public var variables: [String]? = nil

    enum CodingKeys: String, CodingKey {
        case id, view, position, count, agent, credentials, title, project, action, hosts
        case reason, why, command, production, cloud, flags, answers, fresh
        case kind, name, purpose, fields, effect, note, folder, variables
        case whereToGet = "where_to_get"
        case whereDomain = "where_domain"
        case saveTo = "save_to"
        case purposeIsMixed = "purpose_is_mixed"
        case card
        case notificationKey = "notification_key"
        case projectText = "project_text"
        case defaultOnce = "default_once"
        case secondsLeft = "seconds_left"
        case waitingForUnlock = "waiting_for_unlock"
    }

    public var panelTitle: String {
        guard kind == .run, !credentials.isEmpty else { return title }
        return "\(agent) requests \(credentials.joined(separator: ", "))"
    }

    public var queueLabel: String? { count > 1 ? "\(position) of \(count)" : nil }

    public var allowsReturn: Bool {
        kind == .run && defaultOnce && answers.once && !production && !isDelete
    }

    public var isDelete: Bool { action.caseInsensitiveCompare("delete") == .orderedSame }

    /// The key of the run belongs to another project.
    public var isForeignProject: Bool { reason == "ForeignProject" }
}

extension Question.Answers {
    public init(from decoder: any Decoder) throws {
        let fields = try decoder.container(keyedBy: CodingKeys.self)
        once = try fields.decodeIfPresent(Bool.self, forKey: .once) ?? false
        inProject = try fields.decodeIfPresent(InProject.self, forKey: .inProject)
        save = try fields.decodeIfPresent(Bool.self, forKey: .save)
        useExisting = try fields.decodeIfPresent(Bool.self, forKey: .useExisting)
    }
}

extension Question {
    init(card request: CardRequest) {
        id = request.id
        view = String(request.id)
        position = 0
        count = 0
        agent = request.device ?? ""
        credentials = []
        title = request.title
        project = nil
        projectText = ""
        action = ""
        hosts = []
        reason = ""
        why = ""
        command = nil
        production = false
        cloud = false
        flags = []
        answers = Answers(once: request.canAllow, inProject: nil)
        defaultOnce = false
        fresh = true
        secondsLeft = request.secondsLeft
        waitingForUnlock = false
        kind = .card
        card = request
        notificationKey = request.notificationKey
    }

    var ownerSubject: String {
        switch kind {
        case .credential: "credential"
        case .card: "card"
        default: "question"
        }
    }

    public init(from decoder: any Decoder) throws {
        let data = try decoder.container(keyedBy: CodingKeys.self)
        id = try data.decode(UInt64.self, forKey: .id)
        view = try data.decode(String.self, forKey: .view)
        position = try data.decode(Int.self, forKey: .position)
        count = try data.decode(Int.self, forKey: .count)
        agent = try data.decode(String.self, forKey: .agent)
        title = try data.decodeIfPresent(String.self, forKey: .title) ?? ""
        project = try data.decodeIfPresent(Project.self, forKey: .project)
        projectText = try data.decodeIfPresent(String.self, forKey: .projectText) ?? ""
        kind = try data.decodeIfPresent(QuestionKind.self, forKey: .kind) ?? .run
        credentials = try data.decodeIfPresent([String].self, forKey: .credentials) ?? []
        action = try data.decodeIfPresent(String.self, forKey: .action) ?? ""
        hosts = try data.decodeIfPresent([String].self, forKey: .hosts) ?? []
        reason = try data.decodeIfPresent(String.self, forKey: .reason) ?? ""
        why = try data.decodeIfPresent(String.self, forKey: .why) ?? ""
        command = try data.decodeIfPresent(String.self, forKey: .command)
        production = try data.decodeIfPresent(Bool.self, forKey: .production) ?? false
        cloud = try data.decodeIfPresent(Bool.self, forKey: .cloud) ?? false
        flags = try data.decodeIfPresent([String].self, forKey: .flags) ?? []
        answers = try data.decodeIfPresent(Answers.self, forKey: .answers) ?? Answers(once: false, inProject: nil)
        defaultOnce = try data.decodeIfPresent(Bool.self, forKey: .defaultOnce) ?? false
        fresh = try data.decodeIfPresent(Bool.self, forKey: .fresh) ?? false
        secondsLeft = try data.decode(Int.self, forKey: .secondsLeft)
        waitingForUnlock = try data.decodeIfPresent(Bool.self, forKey: .waitingForUnlock) ?? false
        name = try data.decodeIfPresent(String.self, forKey: .name)
        purpose = try data.decodeIfPresent(String.self, forKey: .purpose)
        whereToGet = try data.decodeIfPresent(String.self, forKey: .whereToGet)
        whereDomain = try data.decodeIfPresent(String.self, forKey: .whereDomain)
        saveTo = try data.decodeIfPresent(String.self, forKey: .saveTo)
        fields = try data.decodeIfPresent([RequestField].self, forKey: .fields)
        card = try data.decodeIfPresent(CardRequest.self, forKey: .card)
        effect = try data.decodeIfPresent(String.self, forKey: .effect)
        purposeIsMixed = try data.decodeIfPresent(Bool.self, forKey: .purposeIsMixed)
        note = try data.decodeIfPresent(String.self, forKey: .note)
        folder = try data.decodeIfPresent(String.self, forKey: .folder)
        variables = try data.decodeIfPresent([String].self, forKey: .variables)
        notificationKey = try data.decodeIfPresent(UInt64.self, forKey: .notificationKey)
    }
}

public enum QuestionAnswer: String, Codable, Equatable, Sendable {
    case deny, once, save
    case useExisting = "use_existing"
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
    public var questionKind: QuestionKind = .run

    enum CodingKeys: String, CodingKey {
        case id, agent, kind, device, outcome, at
        case questionKind = "question_kind"
    }
}

extension ClosedQuestion {
    public init(from decoder: any Decoder) throws {
        let data = try decoder.container(keyedBy: CodingKeys.self)
        id = try data.decode(UInt64.self, forKey: .id)
        agent = try data.decode(String.self, forKey: .agent)
        kind = try data.decode(Kind.self, forKey: .kind)
        device = try data.decodeIfPresent(String.self, forKey: .device)
        outcome = try data.decodeIfPresent(String.self, forKey: .outcome)
        at = try data.decodeIfPresent(TimeInterval.self, forKey: .at)
        questionKind = try data.decodeIfPresent(QuestionKind.self, forKey: .questionKind) ?? .run
    }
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
