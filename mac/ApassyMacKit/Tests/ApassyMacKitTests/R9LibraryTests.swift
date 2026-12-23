import Foundation
import Testing
@testable import ApassyMacKit

private let vault = "studio-id"

private func item(_ id: Int64, _ name: String, _ kind: CredentialKind = .apiKey, service: String = "") -> ItemSummary {
    ItemSummary(id: id, name: name, kind: kind, service: service, project: "", revision: 1)
}

private func folder(_ uuid: String, _ name: String, in parent: String? = nil, count: Int = 0) -> FolderRow {
    FolderRow(uuid: uuid, parent: parent, name: name, position: 0, count: count, link: false)
}

private func id(_ item: Int64, in owner: String = vault) -> R9LibraryID { R9LibraryID(vault: owner, record: .item(item)) }
private func id(_ folder: String, in owner: String = vault) -> R9LibraryID {
    R9LibraryID(vault: owner, record: .folder(folder))
}

/// Atlas / Billing and Launch, and Stripe in both Billing and Launch.
private func studio() -> R9LibrarySource {
    R9LibrarySource(
        vault: vault, name: "Studio",
        items: [item(1, "Stripe"), item(2, "GitHub", .sshKey), item(3, "Zoom", .login)],
        tree: FolderTree(
            folders: [
                folder("atlas", "Atlas", count: 2), folder("billing", "Billing", in: "atlas", count: 1),
                folder("launch", "Launch", count: 1),
            ],
            maxDepth: 4, maxNameBytes: 64
        ),
        memberships: [
            1: [ItemFolder(uuid: "billing", path: ["Atlas", "Billing"]), ItemFolder(uuid: "launch", path: ["Launch"])],
            2: [ItemFolder(uuid: "atlas", path: ["Atlas"])],
            3: [],
        ]
    )
}

struct R9LibraryTests {
    @Test func mixesFoldersOfAllLevelsWithItemsByName() {
        let library = R9Library(R9LibraryInput(sources: [studio()]))
        #expect(library.rows.map(\.name) == ["Atlas", "Billing", "GitHub", "Launch", "Stripe", "Zoom"])
        #expect(library.summary == "3 folders · 3 items")
        #expect(library[id(1)]?.location == "Billing, Launch")
        #expect(library[id(1)]?.paths == ["Atlas / Billing", "Launch"])
        #expect(library[id("billing")]?.location == "Atlas")
        #expect(library[id(3)]?.paths == [])
    }

    @Test func hiddenFoldersLeaveEachItemOnceWithItsLocation() {
        var input = R9LibraryInput(sources: [studio()])
        input.showsFolders = false
        input.expandsFolders = true
        let library = R9Library(input)
        #expect(!input.isTree)
        #expect(library.rows.map(\.id) == [id(2), id(1), id(3)])
        #expect(library[id(1)]?.location == "Billing, Launch")
        #expect(library.summary == "3 items")
    }

    @Test func expandedFoldersShowEachItemOnceBelowAnOpenFolder() {
        var input = R9LibraryInput(sources: [studio()])
        input.expandsFolders = true
        var library = R9Library(input)
        #expect(library.rows.map(\.name) == ["Atlas", "Launch", "Zoom"])
        #expect(library.summary == "3 folders · 3 items")

        // Billing is open, but it is inside a closed folder.
        input.expanded = [id("billing")]
        #expect(R9Library(input).rows.map(\.name) == ["Atlas", "Launch", "Zoom"])

        input.expanded = [id("atlas"), id("billing"), id("launch")]
        library = R9Library(input)
        #expect(library.rows.map(\.name) == ["Atlas", "Billing", "Stripe", "GitHub", "Launch", "Zoom"])
        #expect(library.rows.map(\.depth) == [0, 1, 2, 1, 0, 0])
        #expect(library[id(1)]?.parent == id("billing"))

        input.expanded = [id("launch")]
        #expect(R9Library(input)[id(1)]?.parent == id("launch"))
        #expect(studio().foldersToReveal(1) == [id("atlas"), id("billing")])
    }

    @Test func anItemWithUnknownFoldersStaysVisible() {
        var source = studio()
        source.memberships[1] = nil
        var input = R9LibraryInput(sources: [source])
        input.expandsFolders = true
        let row = R9Library(input)[id(1)]
        #expect(row != nil)
        #expect(row?.paths == nil)
        #expect(row?.location == nil)
    }

    @Test func anOpenFolderShowsItsChildrenAndASearchIncludesSubfolders() {
        var source = studio()
        source.items.removeLast()
        var input = R9LibraryInput(sources: [source])
        input.scope = id("atlas")
        #expect(R9Library(input).rows.map(\.name) == ["Billing", "GitHub"])

        input.showsFolders = false
        #expect(R9Library(input).rows.map(\.name) == ["GitHub", "Stripe"])

        input.showsFolders = true
        input.query = " bill "
        source.items = [item(1, "Stripe")]
        input.sources = [source]
        #expect(R9Library(input).rows.map(\.name) == ["Billing", "Stripe"])

        input.query = "launch"
        #expect(R9Library(input).folderCount == 0)
    }

    @Test func filtersSeparateFoldersFromItems() {
        var input = R9LibraryInput(sources: [studio()])
        input.filter = .folders
        #expect(R9Library(input).rows.allSatisfy { $0.folder != nil })
        #expect(R9Library(input).itemCount == 0)
        input.filter = .type(.logins)
        #expect(R9Library(input).rows.map(\.id) == [id(3)])
        #expect(R9Library(input).folderCount == 0)
    }

    @Test func typesThatShareAKindHaveSeparateFiltersAndNames() {
        let items = [
            item(1, "Travel card", .custom, service: "Payment card"),
            item(2, "Handover", .custom, service: "Secure note"),
            item(3, "Legacy", .custom, service: "Intranet"),
        ]
        var input = R9LibraryInput(sources: [R9LibrarySource(vault: vault, name: "Studio", items: items)])
        let library = R9Library(input)
        #expect(library[id(1)]?.type == "Payment card")
        #expect(library[id(1)]?.details == "")
        #expect(library[id(3)]?.type == "Other")
        #expect(library[id(3)]?.details == "Intranet")

        #expect(R9LibraryFilter.type(.payments).kind == .custom)
        input.filter = .type(.payments)
        #expect(R9Library(input).rows.map(\.id) == [id(1)])
        input.filter = .type(.other)
        #expect(R9Library(input).rows.map(\.id) == [id(3)])
    }

    @Test func sortsByColumnWithEmptyValuesLast() {
        var input = R9LibraryInput(sources: [studio()])
        input.showsFolders = false
        input.sort.choose(.folder)
        #expect(R9Library(input).rows.map(\.name) == ["GitHub", "Stripe", "Zoom"])
        input.sort.choose(.folder)
        #expect(!input.sort.ascending)
        #expect(R9Library(input).rows.map(\.name) == ["Stripe", "GitHub", "Zoom"])
        input.sort.choose(.type)
        #expect(input.sort.ascending)
        #expect(R9Library(input).rows.map(\.type) == ["API key", "Login", "SSH key"])
    }

    @Test func equalRecordsOfTwoVaultsStaySeparate() {
        var other = studio()
        other.vault = "personal-id"
        other.name = "Personal"
        var input = R9LibraryInput(sources: [studio(), other])
        let library = R9Library(input)
        #expect(library.rows.count == 12)
        #expect(Set(library.rows.map(\.id)).count == 12)
        #expect(library[id(1, in: other.vault)]?.vault == "Personal")

        input.scope = id("launch", in: other.vault)
        #expect(R9Library(input).rows.allSatisfy { $0.id.vault == other.vault })
    }

    @Test func foldersWithTheSameNameShowTheirPath() {
        var source = studio()
        source.tree = FolderTree(
            folders: (source.tree?.folders ?? []) + [folder("other", "Billing", in: "launch")],
            maxDepth: 4, maxNameBytes: 64
        )
        #expect(R9Library(R9LibraryInput(sources: [source]))[id(1)]?.location == "Atlas / Billing, Launch")
    }

    @Test func aDamagedFolderTreeEnds() {
        let tree = FolderTree(
            folders: [folder("a", "A", in: "b"), folder("b", "B", in: "a"), folder("c", "C", in: "gone")],
            maxDepth: 4, maxNameBytes: 64
        )
        var input = R9LibraryInput(sources: [R9LibrarySource(vault: vault, name: "Studio", items: [], tree: tree)])
        #expect(R9Library(input).rows.count == 3)
        input.expandsFolders = true
        input.expanded = [id("a"), id("b")]
        #expect(R9Library(input).rows.map(\.name) == ["C"])
    }

    @Test func reviewShowsConflictsInOrderAlsoWhenTheItemIsMissing() {
        var source = studio()
        source.conflicts = ConflictReview([
            SyncConflict(id: 9, name: "Stripe copy", original: SyncConflictOriginal(id: 1, name: "Stripe")),
        ])
        var input = R9LibraryInput(sources: [source])
        input.reviewsConflicts = true
        let library = R9Library(input)
        #expect(library.rows.map(\.id) == [id(9), id(1)])
        #expect(library.rows.first?.details == "Other version of “Stripe”")
        #expect(library.rows.first?.item == nil)
        #expect(library.rows.last?.item?.id == 1)
    }

    @Test func theKeyboardStopsAtTheEnds() {
        let library = R9Library(R9LibraryInput(sources: [studio()]))
        #expect(library.neighbor(of: nil, by: 1) == library.rows.first?.id)
        #expect(library.neighbor(of: library.rows.first?.id, by: -1) == library.rows.first?.id)
        #expect(library.neighbor(of: library.rows.last?.id, by: 1) == library.rows.last?.id)
        #expect(R9Library().neighbor(of: nil, by: 1) == nil)
    }

    @Test func aMoveNeverGuessesTheSourceFolder() {
        let source = studio()
        #expect(source.placement(of: 1, in: nil) == .unclear)
        #expect(source.placement(of: 1, in: "launch") == .folder("launch"))
        #expect(source.placement(of: 2, in: nil) == .folder("atlas"))
        #expect(source.placement(of: 3, in: nil) == .none)
        #expect(source.placement(of: 99, in: nil) == .unclear)
    }

    @Test func narrowTablesHideTheLessImportantColumns() {
        let wide = R9LibraryLayout(width: 1000)
        #expect(wide.columns == R9LibraryColumn.allCases)
        #expect(wide.widths.values.reduce(0, +) + 4 * R9LibraryLayout.gap == 1000)

        let medium = R9LibraryLayout(width: 660)
        #expect(medium.hidden == [.details])
        #expect((medium.widths[.name] ?? 0) >= R9LibraryLayout.minimumName)

        #expect(R9LibraryLayout(width: 220).columns == [.name])
        #expect(R9LibraryLayout(width: 0).widths[.name] == 0)
    }
}

/// "Studio" is active and "Personal" is additional. Both have item 1 and the folder "shared".
struct R9LibraryVaultsTests {
    private let active = VaultStatus(id: "studio-id", name: "Studio", path: "/studio", isActive: true, unlockID: "a1")
    private let additional = VaultStatus(
        id: "personal-id", name: "Personal", path: "/personal", isActive: false, unlockID: "b2"
    )

    private func folders(_ vault: String) throws -> [MultiVaultFolder] {
        try JSONDecoder().decode([MultiVaultFolder].self, from: Data("""
        [{"vault":"\(vault)","uuid":"shared","parent":null,"name":"Work","position":0,"path":["Work"],"count":1},\
        {"vault":"\(vault)","uuid":"inner","parent":"shared","name":"Billing","position":0,\
        "path":["Work","Billing"],"count":1}]
        """.utf8))
    }

    private func sources() throws -> [R9LibrarySource] {
        R9LibrarySource.all(
            vaults: [active, additional, additional.locked],
            items: [
                MultiVaultItem(vault: active.id, summary: item(1, "GitHub"), folders: ["shared", "inner"]),
                MultiVaultItem(vault: additional.id, summary: item(1, "GitHub")),
            ],
            folders: try folders(active.id) + folders(additional.id),
            activeTree: FolderTree(
                folders: [FolderRow(uuid: "shared", parent: nil, name: "Work", position: 0, count: 1, link: true)],
                maxDepth: 4, maxNameBytes: 64
            ),
            conflicts: ConflictReview([
                SyncConflict(id: 1, name: "GitHub", original: SyncConflictOriginal(id: 9, name: "GitHub")),
            ])
        )
    }

    @Test func eachUnlockedVaultKeepsItsOwnRecords() throws {
        let sources = try sources()
        #expect(sources.map(\.vault) == ["studio-id", "personal-id"])
        let library = R9Library(R9LibraryInput(sources: sources))
        #expect(library.summary == "4 folders · 2 items")
        #expect(library[id(1)]?.paths == ["Work", "Work / Billing"])
        #expect(library[id(1, in: "personal-id")]?.paths == [])
        #expect(library[id("inner", in: "personal-id")]?.location == "Work")
    }

    @Test func linksAndConflictsStayWithTheActiveVault() throws {
        let sources = try sources()
        let library = R9Library(R9LibraryInput(sources: sources))
        #expect(library[id("shared")]?.folder?.link == true)
        #expect(library[id("shared", in: "personal-id")]?.folder?.link == false)
        #expect(sources[0].conflicts.count > 0)
        #expect(sources[1].conflicts.count == 0)
    }

    @Test func theIdentityKeepsTheVault() {
        let item = VaultItemID(vault: "personal-id", item: 1)
        let folder = VaultFolderID(vault: "personal-id", uuid: "shared")
        #expect(R9LibraryID(item).vaultItem == item)
        #expect(R9LibraryID(item).vaultFolder == nil)
        #expect(R9LibraryID(folder).vaultFolder == folder)
        #expect(R9LibraryID(item) != id(1))
    }

    @Test func onlyAnItemOfTheActiveVaultCanBeDragged() throws {
        #expect(R9LibraryDrag(item: 1, in: additional) == nil)
        #expect(R9LibraryDrag(item: 1, in: active.locked) == nil)
        let drag = try #require(R9LibraryDrag(item: 1, in: active))
        #expect(R9LibraryDrag(text: drag.text) == drag)
        #expect(R9LibraryDrag.items([drag.text, drag.text], for: active) == [1])
    }

    @Test func aDropAfterALockOrASwitchIsRefused() throws {
        let text = try #require(R9LibraryDrag(item: 1, in: active)).text
        let again = VaultStatus(id: active.id, name: active.name, path: active.path, isActive: true, unlockID: "a2")
        let other = VaultStatus(
            id: additional.id, name: additional.name, path: additional.path, isActive: true, unlockID: "b2"
        )
        #expect(R9LibraryDrag.items([text], for: again) == nil)
        #expect(R9LibraryDrag.items([text], for: other) == nil)
        #expect(R9LibraryDrag.items([text], for: additional) == nil)
        #expect(R9LibraryDrag.items([text, "apassy-item:1"], for: active) == nil)
        #expect(R9LibraryDrag.items([], for: active) == nil)
    }
}
