import ApassyVaultKit
import Foundation
import Testing

@testable import AppModels

/// The one list of the Requests tab: what waits, then the history, each request once.
@MainActor
struct RequestsFeedTests {
    private typealias Entry = RequestsEntry<String>
    private typealias Feed = RequestsFeed<String>

    private let now = Date(timeIntervalSince1970: 1_790_000_000)

    private func card(
        _ qid: String?, vault: String? = "A", state: Entry.State = .waiting, in seconds: Double? = 100,
        words: [String] = []
    ) -> Entry {
        RequestsEntry(
            id: "\(vault ?? "wifi"):\(qid ?? "run")", source: qid ?? "run",
            key: qid.flatMap { qid in vault.map { RequestKey(vaultID: $0, qid: qid) } }, vaultID: vault,
            deadline: seconds.map(now.addingTimeInterval), state: state, words: words)
    }

    private func row(
        _ qid: String, vault: String = "A", title: String = "Key", outcome: String? = nil, ago: Int64 = 60
    ) -> RequestHistoryEntry {
        let at = Int64(now.timeIntervalSince1970) - ago
        return RequestHistoryEntry(
            id: "relay:\(vault):\(qid)", vaultID: vault, qid: qid, title: title, agent: "codex", project: nil,
            action: "read", production: false, deviceName: "Mac mini", firstSeenAt: at, lastSeenAt: at,
            expiresAt: at + 300, outcome: outcome, confirmedAt: outcome == nil ? nil : at)
    }

    private func history(_ rows: [RequestHistoryEntry], access: [RelayAccessRequest] = []) -> RequestsHistoryIndex {
        let vaults = Dictionary(grouping: rows, by: \.vaultID).map {
            RequestHistoryVault(vaultID: $0.key, vaultName: "Vault \($0.key)", availability: .available, entries: $0.value)
        }
        return RequestsHistoryIndex(RequestsHistorySource(vaults: vaults, access: access))
    }

    /// The keys of the history rows that show below the cards of `feed`.
    private func rows(_ history: RequestsHistoryIndex, _ filter: RequestsFilter, _ feed: Feed) -> [RequestKey] {
        history.days(filter, without: feed.cardKeys).flatMap(\.items).map(\.key)
    }

    private func key(_ qid: String, _ vault: String = "A") -> RequestKey { RequestKey(vaultID: vault, qid: qid) }

    @Test("A request that waits shows as its card only")
    func waitingShowsOnce() {
        let history = history([row("q1"), row("q2", outcome: "approved")])
        let feed = Feed([card("q1")], history: history, filter: RequestsFilter())
        #expect(feed.cards.map(\.source) == ["q1"])
        #expect(feed.waitingCount == 1)
        #expect(rows(history, RequestsFilter(), feed) == [key("q2")])
    }

    @Test("The same qid in two vaults is two requests")
    func sameQidInTwoVaults() {
        let history = history([row("q", vault: "A"), row("q", vault: "B", outcome: "denied")])
        let feed = Feed([card("q", vault: "A")], history: history, filter: RequestsFilter())
        #expect(feed.waitingCount == 1)
        #expect(rows(history, RequestsFilter(), feed) == [key("q", "B")])
    }

    @Test("The same qid on two Macs of one vault is two requests")
    func sameQidOnTwoMacs() {
        var studio = row("q", outcome: "denied")
        studio.id = "relay:A:t_studio0001:q"
        studio.teamID = "t_studio0001"
        let history = history([row("q"), studio])
        let feed = Feed([card("q")], history: history, filter: RequestsFilter())
        #expect(feed.waitingCount == 1)
        #expect(rows(history, RequestsFilter(), feed) == [RequestKey(vaultID: "A", qid: "q", teamID: "t_studio0001")])
    }

    @Test("An answered card stays until Done, is not counted, and then is a history row")
    func receiptUntilDone() {
        let history = history([row("q1", outcome: "approved"), row("q2")])
        let held = Feed([card("q1", state: .held), card("q2")], history: history, filter: RequestsFilter())
        #expect(held.cards.map(\.source) == ["q1", "q2"])
        #expect(held.waitingCount == 1)
        #expect(!held.isIdle)
        #expect(rows(history, RequestsFilter(), held).isEmpty)
        let done = Feed([card("q2")], history: history, filter: RequestsFilter())
        #expect(rows(history, RequestsFilter(), done) == [key("q1")])
    }

    @Test("An answered access request moves to the history once the history has its row")
    func answeredAccess() {
        let request = PreviewVaultService.sampleAccessRequest()
        let entry = card(request.card.qid, vault: request.vault_id, state: .ended)
        let before = Feed([entry], history: RequestsHistoryIndex(), filter: RequestsFilter())
        #expect(before.cards.count == 1)
        #expect(before.waitingCount == 0)
        #expect(before.isIdle)
        let index = history([], access: [request])
        let after = Feed([entry], history: index, filter: RequestsFilter())
        #expect(after.cards.isEmpty)
        #expect(after.isEmpty)
        #expect(rows(index, RequestsFilter(), after) == [key(request.card.qid, request.vault_id)])
        let waits = Feed(
            [card(request.card.qid, vault: request.vault_id)], history: index, filter: RequestsFilter())
        #expect(rows(index, RequestsFilter(), waits).isEmpty)
    }

    @Test("An ended request without a history row keeps a place after everything that waits")
    func endedWithoutARow() {
        let feed = Feed(
            [card("ended", state: .ended, in: -10), card(nil, vault: nil, in: nil), card("late", in: 200), card("soon", in: 20)],
            history: RequestsHistoryIndex(), filter: RequestsFilter())
        #expect(feed.cards.map(\.source) == ["soon", "late", "run", "ended"])
        #expect(feed.waitingCount == 3)
    }

    @Test("An expired request goes from the cards to the history")
    func expired() {
        let history = history([row("q1", outcome: "timed_out")])
        let feed = Feed([card("q1", state: .ended, in: -1)], history: history, filter: RequestsFilter())
        #expect(feed.cards.isEmpty)
        #expect(rows(history, RequestsFilter(), feed) == [key("q1")])
    }

    @Test("Each filter says how many requests it leaves out", arguments: [
        RequestsFilter(kind: .allowed), RequestsFilter(kind: .denied), RequestsFilter(vaultID: "B"),
        RequestsFilter(query: "nothing like this"),
    ])
    func filtersNeverHideThatSomethingWaits(filter: RequestsFilter) {
        let history = history([row("q1"), row("q2")])
        let feed = Feed(
            [card("q1", words: ["Stripe"]), card("q2", words: ["GitHub"]), card(nil, vault: nil)], history: history,
            filter: filter)
        #expect(feed.cards.isEmpty)
        #expect(feed.hiddenCount == 3)
        #expect(!feed.isEmpty)
        #expect(filter.canHideWaiting)
        #expect(rows(history, filter, feed).isEmpty, "A request that waits is never a history row")
    }

    @Test("The filters choose the cards and the rows")
    func filters() {
        let history = history([
            row("q1", title: "Stripe"), row("yes", title: "Stripe", outcome: "approved", ago: 100),
            row("no", outcome: "denied", ago: 200), row("other", vault: "B", outcome: "approved", ago: 300),
        ])
        let cards = [card("q1", words: ["Stripe"])]
        func shown(_ filter: RequestsFilter) -> ([String], [RequestKey]) {
            let feed = Feed(cards, history: history, filter: filter)
            return (feed.cards.map(\.source), rows(history, filter, feed))
        }
        #expect(shown(RequestsFilter()) == (["q1"], [key("yes"), key("no"), key("other", "B")]))
        #expect(shown(RequestsFilter(kind: .waiting)) == (["q1"], []))
        #expect(shown(RequestsFilter(kind: .allowed)) == ([], [key("yes"), key("other", "B")]))
        #expect(shown(RequestsFilter(kind: .denied)) == ([], [key("no")]))
        #expect(shown(RequestsFilter(vaultID: "B")) == ([], [key("other", "B")]))
        #expect(shown(RequestsFilter(query: " stripe ")) == (["q1"], [key("yes")]))
        #expect(!RequestsFilter(kind: .waiting).canHideWaiting)
        #expect(!RequestsFilter().canHideWaiting)
    }

    /// With every filter, a request of the queue is a card, a history row, or in the number of the
    /// requests outside the filter; and never both a card and a row.
    @Test("No request vanishes and none shows twice")
    func nothingVanishes() {
        let entries = [
            card("waits"), card("held", state: .held), card("heldNoRow", state: .held),
            card("endedNoRow", state: .ended), card(nil, vault: nil),
        ]
        let history = history([row("waits"), row("held", outcome: "approved"), row("old", outcome: "denied")])
        for kind in RequestHistoryPresentation.Filter.allCases {
            for vault in [nil, "A", "B"] {
                for query in ["", "key", "none"] {
                    let filter = RequestsFilter(kind: kind, vaultID: vault, query: query)
                    let feed = Feed(entries, history: history, filter: filter)
                    let below = Set(rows(history, filter, feed))
                    let cards = Set(feed.cards.compactMap(\.key))
                    #expect(cards.isDisjoint(with: below), "\(filter)")
                    let moved = entries.filter { entry in
                        !feed.cards.contains { $0.id == entry.id } && entry.key.map(below.contains) == true
                    }
                    #expect(feed.cards.count + moved.count + feed.hiddenCount == entries.count, "\(filter)")
                }
            }
        }
    }

    @Test("The history is by day, the newest first")
    func days() {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = .gmt
        let history = history([row("b", ago: 86_400), row("a", ago: 10), row("c", ago: 86_410), row("d", ago: 5 * 86_400)])
        let days = history.days(RequestsFilter(), without: [], calendar: calendar)
        #expect(days.map { $0.items.map(\.key.qid) } == [["a"], ["b", "c"], ["d"]])
    }

    @Test("A vault that has a row above gets none in the history")
    func unavailableVaultOnce() {
        let vaults = [
            RequestHistoryVault(vaultID: "A", vaultName: "Personal", availability: .available),
            RequestHistoryVault(vaultID: "B", vaultName: "Family", availability: .locked),
            RequestHistoryVault(vaultID: "C", vaultName: "Work", availability: .off),
        ]
        func ids(_ above: Set<String>, _ filter: RequestsFilter = RequestsFilter()) -> [String] {
            RequestsVaultRows.fromHistory(vaults, shownAbove: above, filter: filter).map(\.vaultID)
        }
        #expect(ids(["B"]) == ["C"])
        #expect(ids([]) == ["B", "C"])
        #expect(ids([], RequestsFilter(vaultID: "C")) == ["C"])
        #expect(ids([], RequestsFilter(kind: .waiting)).isEmpty)
    }

    @Test("New rows can wait for the finger; the rows of a vault that locked go at once")
    func historyUnderAFinger() {
        let open = RequestHistoryVault(
            vaultID: "A", vaultName: "Personal", availability: .available, entries: [row("q1")])
        let more = RequestHistoryVault(
            vaultID: "A", vaultName: "Personal", availability: .available, entries: [row("q1"), row("q2")])
        let locked = RequestHistoryVault(vaultID: "A", vaultName: "Personal", availability: .locked)
        let shown = RequestsHistorySource(vaults: [open])
        #expect(RequestsHistorySource(vaults: [more]).canWait(shown: shown))
        #expect(!RequestsHistorySource(vaults: [locked]).canWait(shown: shown))
        #expect(!RequestsHistorySource().canWait(shown: shown))
        #expect(!RequestsHistorySource(vaults: [open])
            .canWait(shown: RequestsHistorySource(vaults: [open], access: [PreviewVaultService.sampleAccessRequest()])))
    }

    @Test("The access rows of a vault that locked go too, also when their last read failed")
    func accessRowsOfALockedVault() {
        let request = PreviewVaultService.sampleAccessRequest()
        func source(_ availability: RequestHistoryAvailability) -> RequestsHistorySource {
            let entries = availability == .available ? [row("q1", vault: request.vault_id)] : []
            return RequestsHistorySource(
                vaults: [RequestHistoryVault(
                    vaultID: request.vault_id, vaultName: "Personal", availability: availability, entries: entries)],
                access: [request])
        }
        #expect(RequestsHistoryIndex(source(.available)).items.count == 2)
        #expect(!source(.locked).canWait(shown: source(.available)))
        #expect(RequestsHistoryIndex(source(.locked)).items.isEmpty)
        // Only the question history of this vault could not be read.
        #expect(RequestsHistoryIndex(source(.unavailable)).items.count == 1)
    }
}
