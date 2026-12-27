import ApassyVaultKit
import Foundation

/// The one list of the Requests tab: what waits, then the history, each request once.
///
/// The iPhone writes a question into its history when it first sees it, and an access request too,
/// so a request that waits is in both sources. These types decide which of the two shows it.

/// A request through the relay. A qid alone is not enough: two vaults, or two Macs of one vault, can
/// have the same one.
struct RequestKey: Hashable, Sendable {
    let vaultID: String
    let qid: String
    /// The own queue of a Mac; nil for the team of the vault.
    let teamID: String?

    init(vaultID: String, qid: String, teamID: String? = nil) {
        self.vaultID = vaultID
        self.qid = qid
        self.teamID = teamID
    }
}

/// What the list is narrowed to.
struct RequestsFilter: Equatable, Sendable {
    var kind = RequestHistoryPresentation.Filter.all
    /// A vault on this iPhone; nil shows all.
    var vaultID: String?
    var query = ""

    var search: String { query.trimmingCharacters(in: .whitespacesAndNewlines) }
    var showsWaiting: Bool { kind == .all || kind == .waiting }
    var showsHistory: Bool { kind != .waiting }
    /// A request that starts to wait now can be outside the filter.
    var canHideWaiting: Bool { !showsWaiting || vaultID != nil || !search.isEmpty }

    func matches(_ item: RequestHistoryItem, vaultName: String?) -> Bool {
        showsHistory && (vaultID == nil || item.vaultID == vaultID) && item.matches(kind)
            && item.matches(query: search, vaultName: vaultName)
    }
}

/// One request of the queue, from any source.
struct RequestsEntry<Source>: Identifiable {
    enum State: Equatable, Sendable {
        /// An agent is blocked until the owner answers.
        case waiting
        /// This iPhone answered it. The card keeps its place until Done, or until the Mac confirms.
        case held
        /// It ended without an answer that waits for Done.
        case ended
    }

    let id: String
    let source: Source
    /// Nil for a request of the Mac on Wi-Fi: no history row belongs to it.
    let key: RequestKey?
    /// Nil for a request of the Mac on Wi-Fi, which names no vault.
    let vaultID: String?
    let deadline: Date?
    let state: State
    /// Names and metadata for the search, as in the history: no command and no request text.
    let words: [String]

    func matches(_ filter: RequestsFilter) -> Bool {
        guard filter.showsWaiting, filter.kind == .all || state != .ended,
            filter.vaultID == nil || vaultID == filter.vaultID
        else { return false }
        return filter.search.isEmpty || words.joined(separator: " ").localizedStandardContains(filter.search)
    }
}

/// The queue after the join with the history.
struct RequestsFeed<Source> {
    /// The cards in their order: the shortest time first, and what ended last.
    let cards: [RequestsEntry<Source>]
    /// The cards that really wait: the number of the header.
    let waitingCount: Int
    /// The requests of the queue that show nowhere because of the filter.
    let hiddenCount: Int
    /// The queue has no request, with or without the filter.
    let isEmpty: Bool
    /// Nothing waits and no answered card waits for Done, with or without the filter.
    let isIdle: Bool
    /// The history leaves these out: a card shows them, or they still wait.
    let cardKeys: Set<RequestKey>

    init(_ entries: [RequestsEntry<Source>], history: RequestsHistoryIndex, filter: RequestsFilter) {
        // What ended belongs to the history as soon as the history has its row.
        let queue = entries.filter { entry in
            entry.state != .ended || entry.key.map { history.item($0) == nil } ?? true
        }
        cards = queue.filter { $0.matches(filter) }.sorted(by: Self.comesFirst)
        waitingCount = cards.count { $0.state == .waiting }
        hiddenCount = queue.count { entry in
            if entry.matches(filter) { return false }
            guard entry.state != .waiting, let item = entry.key.flatMap(history.item) else { return true }
            return !filter.matches(item, vaultName: history.vaultName(item.vaultID))
        }
        isEmpty = queue.isEmpty
        isIdle = queue.allSatisfy { $0.state == .ended }
        cardKeys = Set(queue.filter { $0.state == .waiting || $0.matches(filter) }.compactMap(\.key))
    }

    /// The Mac reports the time of a run in whole seconds at each poll, so its deadline moves by a
    /// second. Steps of five seconds keep two cards from changing places under a finger.
    private static func comesFirst(_ lhs: RequestsEntry<Source>, _ rhs: RequestsEntry<Source>) -> Bool {
        if (lhs.state == .ended) != (rhs.state == .ended) { return rhs.state == .ended }
        let step = { (entry: RequestsEntry<Source>) -> Double in
            entry.deadline.map { ($0.timeIntervalSince1970 / 5).rounded() } ?? .infinity
        }
        let (left, right) = (step(lhs), step(rhs))
        return left == right ? lhs.id < rhs.id : left < right
    }
}

/// What the history of the list is made of.
struct RequestsHistorySource: Equatable, Sendable {
    var vaults: [RequestHistoryVault] = []
    var access: [RelayAccessRequest] = []

    /// Without the rows of a vault that locked: the model keeps its last access rows when a read fails.
    var openAccess: [RelayAccessRequest] {
        let locked = Set(vaults.filter { $0.availability == .locked }.map(\.vaultID))
        return locked.isEmpty ? access : access.filter { !locked.contains($0.vault_id) }
    }

    private var openVaults: Set<String> {
        Set(vaults.filter { $0.availability == .available }.map(\.vaultID)).union(openAccess.map(\.vault_id))
    }

    /// Whether the list can keep `shown` until the finger leaves it. Never when a vault left: the
    /// rows of a locked vault go at once.
    func canWait(shown: RequestsHistorySource) -> Bool { shown.openVaults.isSubset(of: openVaults) }
}

/// The history, joined and sorted once for each read. It can hold a thousand rows for each vault, so
/// the clock of the cards never makes it again; views compare it by identity.
final class RequestsHistoryIndex: Sendable {
    struct Day: Identifiable, Sendable {
        let id: Date
        let items: [RequestHistoryItem]
    }

    let source: RequestsHistorySource
    /// The newest first, each request once.
    let items: [RequestHistoryItem]
    private let byKey: [RequestKey: RequestHistoryItem]
    private let names: [String: String]

    init(_ source: RequestsHistorySource = RequestsHistorySource()) {
        self.source = source
        let all = source.openAccess.map(RequestHistoryItem.access)
            + source.vaults.filter { $0.availability == .available }.flatMap(\.entries)
            .map(RequestHistoryItem.question)
        byKey = Dictionary(all.map { ($0.key, $0) }, uniquingKeysWith: { first, _ in first })
        items = byKey.values.sorted { $0.date == $1.date ? $0.id < $1.id : $0.date > $1.date }
        names = Dictionary(source.vaults.map { ($0.vaultID, $0.vaultName) }, uniquingKeysWith: { first, _ in first })
    }

    func item(_ key: RequestKey) -> RequestHistoryItem? { byKey[key] }
    func vaultName(_ id: String) -> String? { names[id] }

    /// The rows that show, by day, without the requests that a card shows.
    func days(_ filter: RequestsFilter, without cardKeys: Set<RequestKey>, calendar: Calendar = .current) -> [Day] {
        var days: [(day: Date, items: [RequestHistoryItem])] = []
        for item in items where !cardKeys.contains(item.key)
            && filter.matches(item, vaultName: vaultName(item.vaultID))
        {
            let day = calendar.startOfDay(for: item.date)
            if days.last?.day == day { days[days.count - 1].items.append(item) } else { days.append((day, [item])) }
        }
        return days.map { Day(id: $0.day, items: $0.items) }
    }
}

/// The vaults whose history does not show and that no row of the queue names yet.
enum RequestsVaultRows {
    static func fromHistory(
        _ vaults: [RequestHistoryVault], shownAbove: Set<String>, filter: RequestsFilter
    ) -> [RequestHistoryVault] {
        guard filter.showsHistory else { return [] }
        return vaults.filter {
            $0.availability != .available && !shownAbove.contains($0.vaultID)
                && (filter.vaultID == nil || $0.vaultID == filter.vaultID)
        }
    }
}
