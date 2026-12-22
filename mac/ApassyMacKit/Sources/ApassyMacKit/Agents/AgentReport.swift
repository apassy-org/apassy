import Foundation

/// The Bouncer figures of this Mac in the open vault.
///
/// They count decisions about runs, not uses of credentials: a final access check can still refuse
/// a run that was allowed. The last request of an agent is in `AgentSummary`.
public struct AgentReport: Codable, Equatable, Sendable {
    public enum Source: String, Codable, Sendable {
        /// An agent in the list of this Mac.
        case local
        /// An agent that reaches this Mac through remote access.
        case remote
        /// An agent of this Mac that the owner removed.
        case removed
        case unknown

        public init(from decoder: any Decoder) throws {
            self = try decodeAgentValue(decoder, fallback: .unknown)
        }
    }

    public struct Agent: Codable, Equatable, Identifiable, Sendable {
        public let id: UInt64
        public let name: String
        public let source: Source
        public let runs: Int
        public let asked: Int
        public let denied: Int
        public let allowedWithoutAsking: Int

        enum CodingKeys: String, CodingKey {
            case id, name, source, runs, asked, denied
            case allowedWithoutAsking = "allowed_without_asking"
        }
    }

    public struct Period: Codable, Equatable, Identifiable, Sendable {
        public var id: UInt64 { since }
        public let since: UInt64
        public let until: UInt64
        /// False when the vault no longer has all decisions of the period.
        public let complete: Bool
        public let runs: Int
        public let asked: Int
        /// Denied by the owner, by a rule, or without an answer.
        public let denied: Int
        public let allowedWithoutAsking: Int
        public let medianAnswerMs: Int?
        public let ownerAnswers: Int
        public let agents: [Agent]

        enum CodingKeys: String, CodingKey {
            case since, until, complete, runs, asked, denied, agents
            case allowedWithoutAsking = "allowed_without_asking"
            case medianAnswerMs = "median_answer_ms"
            case ownerAnswers = "owner_answers"
        }

        public var start: Date { Date(timeIntervalSince1970: TimeInterval(since)) }

        /// Runs that Apassy decided without a question, allowed or denied.
        public var withoutAsking: Int { max(0, runs - asked) }
        public var withoutAskingRate: Double? { rate(withoutAsking, of: runs) }

        public func runs(from source: Source) -> Int {
            agents.reduce(0) { $1.source == source ? $0 + $1.runs : $0 }
        }
    }

    public let total: Period
    /// The local days of the report, oldest first.
    public let days: [Period]
}

/// Nil without a whole: a share of nothing is not zero.
private func rate(_ part: Int, of whole: Int) -> Double? {
    whole > 0 ? Double(part) / Double(whole) : nil
}

public enum AgentReportRange: Int, CaseIterable, Identifiable, Sendable {
    case today = 1
    case week = 7
    case month = 30

    public var id: Self { self }

    public var title: String {
        switch self {
        case .today: "Today"
        case .week: "Last 7 days"
        case .month: "Last 30 days"
        }
    }

    /// The start of each local day, oldest first. A day can have 23 or 25 hours.
    func dayStarts(now: Date, calendar: Calendar) -> [UInt64] {
        let today = calendar.startOfDay(for: now)
        return (0..<rawValue).reversed().compactMap { back in
            calendar.date(byAdding: .day, value: -back, to: today).map {
                UInt64(max(0, calendar.startOfDay(for: $0).timeIntervalSince1970))
            }
        }
    }
}

public enum AgentFilter: CaseIterable, Identifiable, Sendable {
    case all, withRuns, needsAttention

    public var id: Self { self }

    public var title: String {
        switch self {
        case .all: "All"
        case .withRuns: "With runs"
        case .needsAttention: "Not ready"
        }
    }
}

/// One agent of this Mac in the table: its state, and its figures in the shown period.
public struct AgentTableRow: Identifiable, Equatable, Sendable {
    /// Bouncer can ask often about an agent only when there are enough runs to tell.
    static let asksOftenRuns = 10
    static let asksOftenRate = 0.25

    public let agent: AgentSummary
    /// Nil without a report. An agent without a run in the period has zeros.
    public let runs: Int?
    public let asked: Int?
    public let denied: Int?
    public let allowedWithoutAsking: Int?

    public var id: UInt64 { agent.id }
    public var name: String { agent.name }
    public var askRate: Double? { asked.flatMap { rate($0, of: runs ?? 0) } }
    public var asksOften: Bool {
        (runs ?? 0) >= Self.asksOftenRuns && (askRate ?? 0) >= Self.asksOftenRate
    }

    // A missing value sorts before zero.
    public var runsOrder: Int { runs ?? -1 }
    public var askedOrder: Int { asked ?? -1 }
    public var deniedOrder: Int { denied ?? -1 }
    public var askRateOrder: Double { askRate ?? -1 }
    public var lastRequestOrder: TimeInterval { agent.lastRequestAt ?? -1 }

    public init(agent: AgentSummary, period: AgentReport.Period?) {
        self.agent = agent
        let figures = period?.agents.first { $0.id == agent.id }
        runs = period.map { _ in figures?.runs ?? 0 }
        asked = period.map { _ in figures?.asked ?? 0 }
        denied = period.map { _ in figures?.denied ?? 0 }
        allowedWithoutAsking = period.map { _ in figures?.allowedWithoutAsking ?? 0 }
    }

    func matches(_ filter: AgentFilter) -> Bool {
        switch filter {
        case .all: true
        case .withRuns: (runs ?? 0) > 0
        case .needsAttention: agent.state != .ready
        }
    }

    func matches(words: [Substring]) -> Bool {
        words.allSatisfy { word in
            name.localizedStandardContains(word) || agent.host.title.localizedStandardContains(word)
        }
    }
}

struct AgentReportRequest: Codable, Sendable {
    var op = "agent_report"
    let days: [UInt64]
    let until: UInt64
}

public extension MacCore {
    /// `days` has the start of each local day, oldest first. The last day ends before `until`.
    func agentReport(days: [UInt64], until: UInt64) async throws -> AgentReport {
        try await send(AgentReportRequest(days: days, until: until))
    }
}
