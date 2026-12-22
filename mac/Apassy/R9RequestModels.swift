import ApassyMacKit
import SwiftUI

extension Question {
    /// The credential belongs to a project other than the one that asks (`ReasonKind` of the broker).
    var isForeignProject: Bool { reason == "ForeignProject" }
}

/// The first filter of the Requests page.
enum R9RequestScope: String, CaseIterable, Identifiable {
    case all, waiting, allowed, denied

    var id: Self { self }

    var title: String {
        switch self {
        case .all: "All"
        case .waiting: "Waiting"
        case .allowed: "Allowed"
        case .denied: "Denied"
        }
    }
}

/// Who made a decision.
enum R9RequestDecider: String, CaseIterable, Identifiable {
    case anyone, you, automatic

    var id: Self { self }

    var title: String {
        switch self {
        case .anyone: "Anyone"
        case .you: "You"
        case .automatic: "Apassy"
        }
    }
}

/// The filters of the Requests page.
///
/// The core has one filter for each request to it (`HistoryFilter`). The page applies the others to
/// the decisions that it has loaded.
struct R9RequestFilters: Equatable {
    var scope = R9RequestScope.all
    var decider = R9RequestDecider.anyone
    var query = ""

    var core: HistoryFilter {
        if scope == .denied { return .denied }
        return switch decider {
        case .anyone: .all
        case .you: .askedYou
        case .automatic: .automatic
        }
    }

    var showsWaiting: Bool { scope == .all || scope == .waiting }
    var showsDecisions: Bool { scope != .waiting }
    var isNarrowed: Bool { scope != .all || decider != .anyone || !search.isEmpty }

    private var search: String { query.trimmingCharacters(in: .whitespacesAndNewlines) }

    /// Follows a filter that something other than this page set in the model.
    mutating func adopt(_ filter: HistoryFilter) {
        scope = filter == .denied ? .denied : .all
        decider = switch filter {
        case .askedYou: .you
        case .automatic: .automatic
        case .all, .denied: .anyone
        }
    }

    func matches(_ words: [String]) -> Bool {
        search.isEmpty || words.contains { $0.localizedStandardContains(search) }
    }

    func matches(_ entry: HistoryEntry) -> Bool {
        if scope == .allowed, !entry.outcome.isAllowed { return false }
        if scope == .denied {
            switch decider {
            case .anyone: break
            case .you: if !entry.outcome.isDeniedByOwner { return false }
            case .automatic: if entry.outcome.isDeniedByOwner { return false }
            }
        }
        return matches([
            entry.credential, entry.agent, entry.project, entry.reason, entry.text, entry.device,
            entry.outcome.word, entry.outcome.decider(device: entry.device),
        ].compactMap { $0 })
    }
}

extension HistoryOutcome {
    var isAllowed: Bool { [.allowedByBouncer, .allowedByYou, .allowedOn].contains(self) }
    var isDeniedByOwner: Bool { [.deniedByYou, .deniedOn].contains(self) }

    private var tone: Tone { HistoryPresentation.status(self, device: nil).tone }

    /// The result without the one who decided, which has its own column.
    var word: String {
        switch self {
        case .allowedByBouncer, .allowedByYou, .allowedOn: "Allowed"
        case .deniedByYou, .deniedOn, .deniedByBouncer, .denied, .notAllowed: "Denied"
        default: HistoryPresentation.status(self, device: nil).label
        }
    }

    var icon: String {
        if isAllowed { return "check" }
        return tone == .warning ? "circle-alert" : "x"
    }

    var tint: Color {
        if isAllowed { return R9.ok }
        if tone == .warning { return R9.warn }
        return word == "Denied" ? R9.bad : R9.mut
    }

    /// Who decided. Nil when nobody did, for example when the request expired.
    func decider(device: String?) -> String? {
        switch self {
        case .allowedByYou, .deniedByYou: "You"
        case .allowedOn, .deniedOn: device ?? "Another device"
        case .allowedByBouncer, .deniedByBouncer, .denied, .notAllowed, .tokenExpired: "Apassy"
        default: nil
        }
    }
}

/// A request that waits, as a row of the table. It has no secret values: the snapshot has none.
struct R9WaitingRequest: Identifiable {
    struct Mark: Identifiable {
        let text: String
        let tint: Color
        var icon: String?
        var id: String { text }
    }

    let id: UInt64
    let icon: String
    let title: String
    let subtitle: String
    let agent: String
    let project: String
    let mac: String
    let marks: [Mark]
    let deadline: Date?
    let readOnly: Bool

    init(_ question: Question, deadline: Date?) {
        id = question.id
        self.deadline = deadline
        var marks: [Mark] = []
        if let card = question.card {
            let credentials = Self.values("Credential", in: card.rows)
            icon = card.source.icon
            title = credentials.isEmpty ? card.title : credentials.joined(separator: ", ")
            subtitle = credentials.isEmpty ? "" : card.title
            agent = Self.values("Agent", in: card.rows).first ?? ""
            project = Self.values("Project", in: card.rows).first ?? ""
            mac = card.device ?? "This Mac"
            readOnly = card.readOnly
            if card.rows.contains(where: { $0.kind == .delete }) { marks.append(Self.delete) }
            if card.rows.contains(where: { $0.kind == .production }) { marks.append(Self.production) }
            if marks.isEmpty, !card.warnings.isEmpty {
                marks.append(Mark(text: "Check request", tint: R9.warn, icon: "triangle-alert"))
            }
        } else {
            let isCredential = question.kind == .credential
            icon = "key-round"
            title = isCredential
                ? question.name ?? question.panelTitle
                : (question.credentials.isEmpty ? question.panelTitle : question.credentials.joined(separator: ", "))
            let detail = isCredential ? question.purpose ?? "" : (question.why.isEmpty ? question.title : question.why)
            subtitle = detail == title ? "" : detail
            agent = question.agent
            project = question.project?.label ?? question.projectText
            mac = "This Mac"
            readOnly = false
            if question.isForeignProject {
                marks.append(Mark(text: "Other project", tint: R9.warn, icon: "triangle-alert"))
            }
            if question.isDelete { marks.append(Self.delete) }
            if question.production { marks.append(Self.production) }
            if question.waitingForUnlock { marks.append(Mark(text: "Vault locked", tint: R9.mut, icon: "lock")) }
            if isCredential { marks.append(Mark(text: "New credential", tint: R9.mut)) }
        }
        self.marks = marks
    }

    var words: [String] { [title, subtitle, agent, project, mac] + marks.map(\.text) }

    private static let production = Mark(text: "Production", tint: R9.warn)
    private static let delete = Mark(text: "Delete", tint: R9.bad, icon: "triangle-alert")

    /// The values of a row and of the rows without a label that follow it: they are one group.
    private static func values(_ label: String, in rows: [CardRow]) -> [String] {
        guard let start = rows.firstIndex(where: { $0.label == label }) else { return [] }
        let more = rows[(start + 1)...].prefix { $0.label.isEmpty && $0.kind == rows[start].kind }
        return [rows[start].value] + more.map(\.value)
    }
}
