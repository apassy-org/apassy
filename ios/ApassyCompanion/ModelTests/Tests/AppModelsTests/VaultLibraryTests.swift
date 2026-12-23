import ApassyVaultKit
import Foundation
import Testing

@testable import AppModels

/// The list of folders and items (R9). Synthetic rows only.
@MainActor
@Suite("VaultLibrary")
struct VaultLibraryTests {
    private static let studio = "studio"
    private static let home = "home"

    private func row(
        _ id: UInt64, _ title: String, in folders: [String] = [], kind: ItemKind = .login, tags: [String] = [],
        subtitle: String = "", changedAt: Int64 = 0, archived: Bool = false
    ) -> ItemRow {
        ItemRow(
            id: id, revision: 1, title: title, kind: kind, subtitle: subtitle, websites: [], tags: tags,
            archived: archived, hasTotp: false, conflictOf: nil, addedAt: nil, changedAt: changedAt, usedAt: nil,
            folder: folders.first, folders: folders)
    }

    private func folder(_ uuid: String, _ parent: String?, _ name: String) -> Folder {
        Folder(uuid: uuid, parent: parent, name: name, position: 0, count: 0)
    }

    /// Atlas with Billing inside, and Launch. Stripe is in Billing and in Launch.
    private var one: VaultLibrary {
        VaultLibrary(vaults: [
            LibraryVault(
                id: Self.studio, name: "Studio",
                items: [
                    row(1, "Stripe", in: ["billing", "launch"], kind: .apiKey, tags: ["work"], changedAt: 30),
                    row(2, "GitHub", in: ["atlas"], kind: .sshKey, changedAt: 20),
                    row(3, "Netflix", changedAt: 40),
                    row(4, "Old Stripe", in: ["billing"], changedAt: 90, archived: true),
                ],
                folders: [folder("atlas", nil, "Atlas"), folder("billing", "atlas", "Billing"), folder("launch", nil, "Launch")])
        ])
    }

    /// Two vaults that use the same item ID and the same folder UUID.
    private var two: VaultLibrary {
        VaultLibrary(vaults: [
            LibraryVault(
                id: Self.studio, name: "Studio", items: [row(1, "Stripe", in: ["billing"])],
                folders: [folder("billing", nil, "Billing")]),
            LibraryVault(
                id: Self.home, name: "Personal", items: [row(1, "Stripe", in: ["billing"])],
                folders: [folder("billing", nil, "Billing")]),
        ])
    }

    private let byName = LibraryOptions(sort: .title)
    private let outline = LibraryOptions(expandsFolders: true, sort: .title)

    private func folderID(_ uuid: String) -> LibraryID { .folder(uuid, in: Self.studio) }

    @Test("folders of every level and items are one list, and an item in two folders shows once")
    func mixedList() throws {
        let entries = one.entries(options: byName)
        #expect(entries.map(\.title) == ["Atlas", "Billing", "GitHub", "Launch", "Netflix", "Stripe"])
        #expect(Set(entries.map(\.id)).count == entries.count)
        let stripe = try #require(entries.last)
        #expect(stripe.places == ["Atlas › Billing", "Launch"])
        #expect(stripe.placeLabel == "2 folders")
        #expect(entries.first { $0.title == "Billing" }?.placeLabel == "Atlas")
        #expect(entries.first { $0.title == "Netflix" }?.placeLabel == nil)
    }

    @Test("a folder counts the items below it once, without the archived")
    func counts() {
        let counts = one.entries(options: byName).compactMap { entry -> String? in
            guard case .folder(let folder, let count) = entry.content else { return nil }
            return "\(folder.name) \(count)"
        }
        #expect(counts == ["Atlas 2", "Billing 1", "Launch 1"])
    }

    @Test("the recent order puts a folder at the last change below it")
    func recent() {
        #expect(
            one.entries().map(\.title) == ["Netflix", "Atlas", "Billing", "Launch", "Stripe", "GitHub"])
    }

    @Test("without folder rows every item stays, once, with its place")
    func hiddenFolders() {
        let entries = one.entries(options: LibraryOptions(showsFolders: false, expandsFolders: true, sort: .title))
        #expect(entries.map(\.title) == ["GitHub", "Netflix", "Stripe"])
        #expect(entries.first?.placeLabel == "Atlas")
        #expect(entries.allSatisfy { $0.level == 0 })
    }

    @Test("collapsed folders keep their records, and expanded ones show them below, each once")
    func expansion() throws {
        #expect(one.entries(options: outline).map(\.title) == ["Atlas", "Launch", "Netflix"])

        let open = one.entries(options: outline, expanded: [folderID("atlas"), folderID("billing"), folderID("launch")])
        #expect(open.map(\.title) == ["Atlas", "Billing", "Stripe", "GitHub", "Launch", "Netflix"])
        #expect(open.map(\.level) == [0, 1, 2, 1, 0, 0])
        #expect(open.first { $0.title == "Stripe" }?.shownIn == folderID("billing"))

        // Billing is expanded, but its parent is not: Stripe shows in Launch.
        let launch = one.entries(options: outline, expanded: [folderID("billing"), folderID("launch")])
        #expect(launch.map(\.title) == ["Atlas", "Launch", "Stripe", "Netflix"])
        #expect(launch.first { $0.title == "Stripe" }?.shownIn == folderID("launch"))
    }

    @Test("folders that hold each other end the outline")
    func cycle() {
        let library = VaultLibrary(vaults: [
            LibraryVault(
                id: Self.studio, name: "Studio", items: [row(1, "Stripe", in: ["a"])],
                folders: [folder("a", "b", "A"), folder("b", "a", "B")])
        ])
        #expect(library.entries(options: outline, expanded: [folderID("a"), folderID("b")]).isEmpty)
        #expect(library.entries(options: byName).count == 3)
    }

    @Test("a type, a tag, or a search gives a flat list")
    func filters() {
        let expanded: Set = [folderID("atlas")]
        func titles(_ filter: LibraryFilter) -> [String] {
            one.entries(filter: filter, options: outline, expanded: expanded).map(\.title)
        }
        #expect(titles(LibraryFilter(kind: .items(.apiKeys))) == ["Stripe"])
        #expect(titles(LibraryFilter(kind: .folders)) == ["Atlas", "Billing", "Launch"])
        #expect(titles(LibraryFilter(tag: "WORK")) == ["Stripe"])
        #expect(titles(LibraryFilter(text: "  ")) == ["Atlas", "Billing", "GitHub", "Launch", "Netflix"])
        // The folder of that name first, then the item by its path.
        #expect(titles(LibraryFilter(text: "billing")) == ["Billing", "Stripe"])
    }

    /// One item of each structured type, a free item, and items that only look structured. The core
    /// puts the plain service of a custom item in the subtitle.
    private var typed: VaultLibrary {
        VaultLibrary(vaults: [
            LibraryVault(
                id: Self.studio, name: "Studio",
                items: [
                    row(1, "Visa", kind: .custom, tags: ["work"], subtitle: "Payment card"),
                    row(2, "Main account", kind: .custom, subtitle: "Bank account"),
                    row(3, "Door", in: ["papers"], kind: .custom, subtitle: "Secure note"),
                    row(4, "Lease", kind: .custom, subtitle: "File"),
                    row(5, "Passport", kind: .custom, subtitle: "Identity document"),
                    row(6, "Office", kind: .custom, subtitle: "Wi-Fi"),
                    row(7, "Free", kind: .custom),
                    row(8, "Own service", kind: .custom, subtitle: "payment card"),
                    row(9, "Shop", kind: .login, subtitle: "Payment card"),
                    row(10, "Old card", kind: .custom, subtitle: "Payment card", archived: true),
                ],
                folders: [folder("papers", nil, "Papers")])
        ])
    }

    @Test("each structured type has its filter, and Other keeps only the free items")
    func structuredTypes() {
        func titles(_ kind: LibraryFilter.Kind, tag: String? = nil) -> [String] {
            typed.entries(filter: LibraryFilter(kind: kind, tag: tag), options: byName).map(\.title)
        }
        #expect(titles(.items(.payments)) == ["Main account", "Visa"])
        #expect(titles(.items(.payments), tag: "work") == ["Visa"])
        #expect(titles(.items(.notes)) == ["Door"])
        #expect(titles(.items(.files)) == ["Lease"])
        #expect(titles(.items(.ids)) == ["Passport"])
        #expect(titles(.items(.wifi)) == ["Office"])
        // The marker is exact, and only a custom item has a structured type.
        #expect(titles(.items(.other)) == ["Free", "Own service"])
        #expect(titles(.items(.logins)) == ["Shop"])
        #expect(titles(.all).count == 10)
    }

    @Test("every item that is not archived is in one type filter")
    func oneFilterEach() {
        let ids = R9TemplateFilter.allCases.flatMap { filter in
            typed.entries(filter: LibraryFilter(kind: .items(filter)), options: byName).map(\.id)
        }
        #expect(ids.count == 9)
        #expect(Set(ids).count == 9)
    }

    @Test("a search finds an item by the name of its type and of its filter")
    func typeSearch() {
        func titles(_ text: String) -> [String] {
            typed.entries(filter: LibraryFilter(text: text), options: byName).map(\.title)
        }
        #expect(titles("payments") == ["Main account", "Visa"])
        #expect(titles("bank account") == ["Main account"])
        #expect(titles("secure note") == ["Door"])
        #expect(titles("wifi") == ["Office"])
        #expect(titles("wi-fi") == ["Office"])
        #expect(titles("other") == ["Free", "Own service"])
        #expect(typed.archived(matching: "payments").map(\.id) == [.item(10, in: Self.studio)])
    }

    @Test("the type filters have the symbols of their rows, and different names")
    func typeLooks() {
        let kinds = R9TemplateFilter.allCases.map(LibraryFilter.Kind.items)
        #expect(Set(kinds.map(\.label)).count == kinds.count)
        #expect(Set(kinds.map(\.symbol)).count == kinds.count)
        #expect(LibraryFilter.Kind.items(.payments).symbol == "creditcard")
        #expect(LibraryFilter.Kind.items(.logins).symbol == ItemKind.login.symbol)
        #expect(LibraryFilter.Kind.items(.other).symbol == ItemKind.custom.symbol)
    }

    @Test("Folders as the type means all types while folder rows are hidden")
    func foldersWithoutRows() {
        let filter = LibraryFilter(kind: .folders)
        #expect(filter.resolved(showsFolders: true).kind == .folders)
        #expect(filter.resolved(showsFolders: false).kind == .all)
        #expect(one.entries(filter: filter, options: LibraryOptions(showsFolders: false)).count == 3)
    }

    @Test("a folder lists what is right in it, and a search there looks below it")
    func folderScope() {
        let atlas = LibraryScope.folder("atlas", vault: Self.studio)
        // Its subfolders show whatever the options say.
        let options = LibraryOptions(showsFolders: false, expandsFolders: true, sort: .title)
        #expect(one.entries(in: atlas, options: options).map(\.title) == ["Billing", "GitHub"])
        #expect(one.entries(in: atlas, filter: LibraryFilter(text: "stripe"), options: options).map(\.title) == ["Stripe"])
        #expect(one.entries(in: atlas, filter: LibraryFilter(text: "netflix"), options: options).isEmpty)
        #expect(one.entries(in: .folder("atlas", vault: Self.home), options: options).isEmpty)
    }

    @Test("the same IDs in two vaults stay apart")
    func vaultIdentity() {
        let entries = two.entries(options: byName)
        #expect(entries.map(\.title) == ["Billing", "Billing", "Stripe", "Stripe"])
        #expect(entries.map(\.vaultName) == ["Personal", "Studio", "Personal", "Studio"])
        #expect(Set(entries.map(\.id)).count == 4)

        let open = two.entries(options: outline, expanded: [folderID("billing")])
        #expect(open.map(\.title) == ["Billing", "Billing", "Stripe"])
        #expect(open.last?.id == .item(1, in: Self.studio))
        #expect(two.entries(in: .folder("billing", vault: Self.home), options: byName).map(\.id) == [.item(1, in: Self.home)])
    }

    @Test("a search finds a vault by its name only among several")
    func vaultName() {
        #expect(one.entries(filter: LibraryFilter(text: "studio")).isEmpty)
        #expect(two.entries(filter: LibraryFilter(text: "studio")).allSatisfy { $0.id.vault == Self.studio })
        #expect(two.entries(filter: LibraryFilter(text: "studio")).count == 2)
    }

    @Test("archived items show only in the archive of a search")
    func archive() {
        #expect(one.archived(matching: "stripe").map(\.id) == [.item(4, in: Self.studio)])
        #expect(one.archived(matching: " ").isEmpty)
    }

    @Test("favorites and the archive keep the same item ID of two vaults apart")
    func plainLists() {
        #expect(two.favorites { $0 == Self.home ? [1] : [] }.map(\.id) == [.item(1, in: Self.home)])
        #expect(two.favorites { _ in [1] }.map(\.id) == [.item(1, in: Self.studio), .item(1, in: Self.home)])
        #expect(two.favorites { _ in [9] }.isEmpty)
        #expect(one.items(in: .archive).map(\.id) == [.item(4, in: Self.studio)])
        #expect(two.items(in: .kind(.login)).map(\.id) == [.item(1, in: Self.home), .item(1, in: Self.studio)])
        #expect(one.activeCount == 3)
        #expect(two.activeCount == 2)
    }

    @Test("a new item has a known vault only when one vault is listed")
    func destination() {
        #expect(one.onlyVaultID == Self.studio)
        #expect(two.onlyVaultID == nil)
        #expect(two.only(Self.home).onlyVaultID == Self.home)
        #expect(two.only("closed").vaults.isEmpty)
    }

    @Test("a screen goes with its vault or its folder, not with the same ID of another vault")
    func screens() {
        #expect(two.canShow(.folder("billing", in: Self.home)))
        #expect(!two.canShow(.folder("gone", in: Self.home)))
        let left = two.only(Self.studio)
        #expect(left.canShow(.item(1, in: Self.studio)))
        #expect(!left.canShow(.item(1, in: Self.home)))
        #expect(!left.canShow(.folder("billing", in: Self.home)))
    }

    @Test("the vault filter changes the list only: the active vault stays")
    func vaultFilter() async throws {
        let (vault, _) = makeVault()
        await vault.start()
        await vault.unlock(passphrase: PreviewVaultService.passphrase)
        let active = try #require(vault.vault?.id)
        vault.vaultFilter = .vault(active)
        #expect(vault.library == vault.openLibrary)
        #expect(vault.vault?.id == active)
        #expect(vault.folderTree(in: active).folders == vault.folders)
        #expect(vault.folderTree(in: "closed").folders.isEmpty)
        await vault.lock()
        #expect(vault.openLibrary.vaults.isEmpty)
    }

    @Test("the options stay on the iPhone, and start with folders that open separately")
    func options() {
        let store = MemorySettingsStore()
        #expect(LibraryOptions(from: store) == LibraryOptions(showsFolders: true, expandsFolders: false, sort: .changed))
        let chosen = LibraryOptions(showsFolders: false, expandsFolders: true, sort: .title)
        chosen.save(to: store)
        #expect(LibraryOptions(from: store) == chosen)
    }

    @Test("the library of a locked vault is empty")
    func lock() async {
        let (vault, _) = makeVault()
        await vault.start()
        await vault.unlock(passphrase: PreviewVaultService.passphrase)
        #expect(vault.library.vaults.map(\.id) == [vault.vault?.id].compactMap { $0 })
        #expect(!vault.library.entries().isEmpty)
        await vault.lock()
        #expect(vault.library.vaults.isEmpty)
        #expect(vault.library.entries().isEmpty)
    }
}
