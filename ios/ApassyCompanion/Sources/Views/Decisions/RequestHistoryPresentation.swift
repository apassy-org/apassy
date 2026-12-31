import ApassyVaultKit
import Foundation

/// Presentation keeps selected authority, delivery, and authoritative confirmation distinct.
enum RequestHistoryPresentation {
    enum Filter: String, CaseIterable, Identifiable {
        case all = "All", waiting = "Waiting", allowed = "Allowed", denied = "Denied"
        var id: Self { self }
        /// It asks how a request ended, so nothing that waits can match.
        var isOutcome: Bool { self == .allowed || self == .denied }
    }

    static func status(_ entry: RequestHistoryEntry) -> String {
        switch entry.outcome {
        case "approved": entry.confirmedKind == "approve_once" ? "Allowed once" : "Allowed"
        case "denied": "Denied"
        case "timed_out": "Request expired"
        case "replaced": "Request changed"
        case .some: "Ended · outcome not reported"
        case nil:
            if entry.sentAt != nil || entry.attemptedAt != nil { "Not confirmed" }
            else { "No decision confirmed" }
        }
    }

    /// The tone of the status: only a confirmed outcome has a color.
    static func tone(_ entry: RequestHistoryEntry) -> QuestionOutcome.Tone {
        switch entry.outcome {
        case "approved": .allowed
        case "denied": .denied
        default: .neutral
        }
    }

    static func tone(_ receipt: AccessReceipt?) -> QuestionOutcome.Tone {
        if AccessRequestPresentation.isAllowed(receipt) { return .allowed }
        return receipt?.outcome == "denied" ? .denied : .neutral
    }

    static func scope(_ kind: String?) -> String {
        switch kind {
        case "approve", "approve_once": "This request only"
        case "approve_as_development": "This request only, classified as development"
        case "approve_as_production": "This request only, classified as production"
        case "approve_in_project": "All agents in this project"
        case "allow_production": "All agents in this project, production included"
        case "deny", "deny_with_comment": "Denied this request"
        case "never_for_agent": "Not for this agent"
        case "always_ask_for_agent": "Always ask for this agent"
        case "correct_environment": "Credential environment correction"
        case "disconnect": "Disconnect"
        default: "Not reported"
        }
    }

    static func dayTitle(_ date: Date) -> String {
        if Calendar.current.isDateInToday(date) { return "Today" }
        if Calendar.current.isDateInYesterday(date) { return "Yesterday" }
        return date.formatted(date: .abbreviated, time: .omitted)
    }
}

/// One line of the history: a question, or an access request, at the time of its decision.
enum RequestHistoryItem: Identifiable, Sendable {
    case question(RequestHistoryEntry)
    case access(RelayAccessRequest)

    var id: String {
        switch self {
        case .question(let entry): "question:\(entry.id)"
        case .access(let row): "access:\(row.id)"
        }
    }

    var key: RequestKey {
        switch self {
        case .question(let entry): RequestKey(vaultID: entry.vaultID, qid: entry.qid, teamID: entry.teamID)
        case .access(let row): RequestKey(vaultID: row.vault_id, qid: row.card.qid, teamID: row.queueTeam)
        }
    }

    /// The vault on this iPhone.
    var vaultID: String {
        switch self {
        case .question(let entry): entry.vaultID
        case .access(let row): row.vault_id
        }
    }

    /// When the Mac confirmed the decision, else when the request was first seen.
    var date: Date {
        switch self {
        case .question(let entry):
            Date(timeIntervalSince1970: TimeInterval(entry.confirmedAt ?? entry.firstSeenAt))
        case .access(let row):
            Date(timeIntervalSince1970: TimeInterval(row.receipt?.at ?? row.card.created_at))
        }
    }

    func matches(_ filter: RequestHistoryPresentation.Filter) -> Bool {
        let tone =
            switch self {
            case .question(let entry): RequestHistoryPresentation.tone(entry)
            case .access(let row): RequestHistoryPresentation.tone(row.receipt)
            }
        return switch filter {
        case .all: true
        case .waiting: false
        case .allowed: tone == .allowed
        case .denied: tone == .denied
        }
    }

    /// Names and metadata only: the history keeps no command and no request text.
    func matches(query: String, vaultName: String?) -> Bool {
        guard !query.isEmpty else { return true }
        let words: [String?] =
            switch self {
            case .question(let entry):
                [entry.title, entry.agent, AgentName.display(entry.agent), entry.project, entry.deviceName,
                    entry.action, vaultName]
            case .access(let row):
                [row.card.item.name, row.card.agent.name, row.card.project?.label, row.card.asker.name,
                    row.card.action, row.card.vault_name, vaultName]
            }
        return words.compactMap { $0 }.joined(separator: " ").localizedStandardContains(query)
    }
}

/// A vault that the list can be narrowed to. It changes what shows, never what an
/// answer allows.
struct RequestsVaultScope: Identifiable, Hashable {
    let id: String
    let name: String

    /// The vaults in the order of `vaults`, each once. Two vaults of one name get the end of
    /// their identifiers, so the owner can tell them apart.
    static func options(_ vaults: [(id: String, name: String)]) -> [RequestsVaultScope] {
        var seen: Set<String> = []
        let unique = vaults.filter { !$0.id.isEmpty && seen.insert($0.id).inserted }
        return unique.map { vault in
            let repeats = unique.contains { $0.id != vault.id && $0.name == vault.name }
            return RequestsVaultScope(
                id: vault.id, name: repeats ? "\(vault.name) (\(vault.id.suffix(4)))" : vault.name)
        }
    }
}
