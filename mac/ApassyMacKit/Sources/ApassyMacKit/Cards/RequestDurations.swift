/// How long an answer counts. The first entry is the answer that Touch ID gives without a choice.
public struct RequestDurations: Equatable, Sendable {
    public enum Choice: Equatable, Sendable {
        case once
        /// A remembered answer for the project of a run.
        case project(AnswerScope)
        /// The index of a choice of a card.
        case card(Int)
    }

    public struct Entry: Equatable, Sendable {
        public let title: String
        /// When a duration ends, if its title does not say it.
        public var detail = ""
        public let choice: Choice
    }

    public let entries: [Entry]
    /// Who a longer answer is for, above the longer entries.
    public let header: String?

    /// Nil when the run offers only the one-time answer. A delete is never remembered.
    public init?(run question: Question, scopes: [AnswerScope]) {
        guard question.kind == .run, question.answers.once, !question.isDelete, !scopes.isEmpty else { return nil }
        entries = [Entry(title: "Once", choice: .once)] + scopes.map { Entry(title: $0.title, choice: .project($0)) }
        let project = question.project?.label ?? "this project"
        header = question.answers.inProject?.production == true
            ? "Changes by every agent in \(project). Apassy still checks each run."
            : "Every agent in \(project)"
    }

    /// Nil when the card offers one duration, or a list of accounts.
    public init?(card: CardRequest) {
        guard let first = card.defaultChoice, card.choices.count > 1, card.choices.indices.contains(first) else {
            return nil
        }
        entries = [Entry(title: "Once", choice: .card(first))]
            + card.choices.indices.filter { $0 != first }.map {
                Entry(title: card.choices[$0].label, detail: card.choices[$0].detail, choice: .card($0))
            }
        header = nil
    }

    /// What `entry` changes beyond this run, for the owner check that confirms it: the exact words
    /// of the menu. Only a run of another Mac has such an answer on its card.
    public static func reach(_ entry: Entry?, of card: CardRequest) -> String? {
        guard card.source == .remote, let entry, !entry.detail.isEmpty else { return nil }
        return entry.detail
    }

    /// "Touch ID to allow for 24 hours", for the check of one entry. An answer that every agent of
    /// a project gets names the project.
    public static func touchTitle(_ entry: Entry, project: String? = nil) -> String {
        let words = entry.title.split(separator: " ").map { $0 == "Apassy" ? String($0) : $0.lowercased() }
        if case .project = entry.choice, let project {
            return "Touch ID to allow in \(project) \(words.joined(separator: " "))"
        }
        return "Touch ID to allow \(words.joined(separator: " "))"
    }
}

extension AnswerScope {
    public var title: String {
        switch self {
        case .untilLock: "Until Apassy Locks"
        case .day: "For 24 Hours"
        case .always: "Always"
        }
    }
}
