import ApassyVaultKit
import Testing

@testable import AppModels

/// What the Search tab shows before and while the owner types. Synthetic rows only.
@MainActor
@Suite("Search tab")
struct SearchTests {
    private func row(
        _ id: UInt64, _ title: String, added: Int64? = nil, used: Int64? = nil, kind: ItemKind = .login,
        tags: [String] = [], archived: Bool = false, folder: String? = nil
    ) -> ItemRow {
        ItemRow(
            id: id, revision: 1, title: title, kind: kind, subtitle: "", websites: [], tags: tags, archived: archived,
            hasTotp: false, conflictOf: nil, addedAt: added, changedAt: nil, usedAt: used, folder: folder)
    }

    private func vault(_ id: String, _ items: [ItemRow], folders: [Folder] = []) -> LibraryVault {
        LibraryVault(id: id, name: id, items: items, folders: folders)
    }

    private func titles(_ rows: [SearchRecents.Row]) -> [String] { rows.map(\.entry.title) }

    // MARK: Recents

    @Test("each section has the three newest items, the newest first")
    func newestThree() {
        let recents = SearchRecents(
            VaultLibrary(vaults: [
                vault(
                    "one",
                    [
                        row(1, "A", added: 10, used: 90), row(2, "B", added: 40), row(3, "C", added: 20, used: 70),
                        row(4, "D", added: 30, used: 80), row(5, "E", added: 5, used: 95),
                    ])
            ]))
        #expect(titles(recents.added) == ["B", "D", "C"])
        #expect(titles(recents.used) == ["E", "A", "D"])
    }

    @Test("an item without the date and an archived one are left out, and folders never show")
    func leftOut() {
        let folder = Folder(uuid: "f", parent: nil, name: "Folder", position: 0, count: 0)
        let recents = SearchRecents(
            VaultLibrary(vaults: [
                vault(
                    "one",
                    [
                        row(1, "No dates"), row(2, "Archived", added: 90, used: 90, archived: true),
                        row(3, "Added", added: 10, folder: "f"),
                    ], folders: [folder])
            ]))
        #expect(titles(recents.added) == ["Added"])
        #expect(recents.added.first?.entry.placeLabel == "Folder")
        #expect(recents.used.isEmpty)
    }

    @Test("equal times are in the order of the name, the vault, and the item")
    func ties() {
        let one = vault("one", [row(7, "Same", added: 10), row(3, "Same", added: 10), row(1, "Zebra", added: 10)])
        let two = vault("two", [row(3, "Same", added: 10), row(9, "Apple", added: 10)])
        let recents = SearchRecents(VaultLibrary(vaults: [two, one]))
        #expect(recents.added.map(\.entry.id) == [.item(9, in: "two"), .item(3, in: "one"), .item(7, in: "one")])
        #expect(SearchRecents(VaultLibrary(vaults: [one, two])) == recents)
    }

    @Test("the same item of two vaults, and one item in both sections, are different rows")
    func identity() {
        let recents = SearchRecents(
            VaultLibrary(vaults: [
                vault("one", [row(1, "Mail", added: 10, used: 20)]), vault("two", [row(1, "Mail", added: 11, used: 21)]),
            ]))
        let rows = recents.added + recents.used
        #expect(rows.count == 4)
        #expect(Set(rows.map(\.id)).count == 4)
        #expect(recents.added.map(\.entry.id) == [.item(1, in: "two"), .item(1, in: "one")])
    }

    // MARK: Results

    private var library: VaultLibrary {
        VaultLibrary(vaults: [
            vault(
                "one",
                [
                    row(1, "Stripe", kind: .apiKey, tags: ["work"], folder: "f"), row(2, "Billing at Stripe"),
                    row(3, "Netflix"), row(4, "Old Stripe", archived: true),
                ], folders: [Folder(uuid: "f", parent: nil, name: "Stripe keys", position: 0, count: 0)])
        ])
    }

    private func results(_ filter: LibraryFilter) -> SearchResults {
        SearchResults(library, filter: filter, sort: .title)
    }

    @Test("the words find items and folders, the names that start with them first, and the archive apart")
    func finds() {
        let results = results(LibraryFilter(text: "stripe"))
        #expect(results.found.map(\.title) == ["Stripe", "Stripe keys", "Billing at Stripe"])
        #expect(results.archived.map(\.title) == ["Old Stripe"])
        #expect(results.count == 4)
        #expect(!results.isEmpty && !results.isHiddenByFilter)
    }

    @Test("a type or a tag narrows the archive too, and says when it hides everything")
    func narrowed() {
        let work = results(LibraryFilter(tag: "work", text: "stripe"))
        #expect(work.found.map(\.title) == ["Stripe"])
        #expect(work.archived.isEmpty)
        let hidden = results(LibraryFilter(tag: "work", text: "netflix"))
        #expect(hidden.isEmpty && hidden.isHiddenByFilter)
        let nothing = results(LibraryFilter(tag: "work", text: "nothing"))
        #expect(nothing.isEmpty && !nothing.isHiddenByFilter)
    }

    @Test("spaces are not a search")
    func spaces() {
        #expect(!SearchResults.isSearch(""))
        #expect(!SearchResults.isSearch("  "))
        #expect(SearchResults.isSearch(" a"))
    }
}
