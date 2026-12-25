import ApassyVaultKit
import Foundation

/// A group of items on Home: a kind, or the archive.
enum ItemCategory: Hashable, Identifiable, Sendable {
    case kind(ItemKind)
    case archive

    static let all: [ItemCategory] = ItemKind.allCases.map { .kind($0) } + [.archive]

    var id: String {
        switch self {
        case .kind(let kind): kind.rawValue
        case .archive: "archive"
        }
    }

    var label: String {
        switch self {
        case .kind(let kind): kind.pluralLabel
        case .archive: "Archive"
        }
    }

    var symbol: String {
        switch self {
        case .kind(let kind): kind.symbol
        case .archive: "archivebox"
        }
    }
}

/// The order of the item list.
enum ItemSort: String, CaseIterable, Identifiable, Sendable {
    case title
    case changed

    var id: String { rawValue }

    var label: String {
        switch self {
        case .title: "Name"
        case .changed: "Recent"
        }
    }
}

/// The items under one letter of the A–Z list.
struct ItemSection: Identifiable, Equatable, Sendable {
    /// "A" to "Z", or "#" for a title that does not start with a letter.
    let letter: String
    let items: [ItemRow]

    var id: String { letter }
}

/// The lists that the screens show, made from the rows of the vault. No call to the core.
enum VaultQuery {
    static func active(_ items: [ItemRow]) -> [ItemRow] {
        items.filter { !$0.archived }
    }

    static func archived(_ items: [ItemRow]) -> [ItemRow] {
        items.filter(\.archived)
    }

    /// The items of a category on Home. A kind lists only items that are not archived.
    static func items(_ items: [ItemRow], in category: ItemCategory) -> [ItemRow] {
        switch category {
        case .kind(let kind): items.filter { !$0.archived && $0.kind == kind }
        case .archive: items.filter(\.archived)
        }
    }

    /// The newest changed items that are not archived, newest first.
    static func recent(_ items: [ItemRow], limit: Int = 5) -> [ItemRow] {
        Array(
            active(items)
                .sorted { ($0.changedAt ?? 0, $1.title) > ($1.changedAt ?? 0, $0.title) }
                .prefix(limit))
    }

    /// The favorites in the order of `ids`. An ID that is gone or archived is skipped.
    static func favorites(_ items: [ItemRow], ids: [UInt64]) -> [ItemRow] {
        let byID = Dictionary(items.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        return ids.compactMap { byID[$0] }.filter { !$0.archived }
    }

    /// Every tag of the items that are not archived, A–Z, each once without regard to case.
    static func tags(_ items: [ItemRow]) -> [String] {
        var seen = Set<String>()
        var tags: [String] = []
        for tag in active(items).flatMap(\.tags) where seen.insert(tag.lowercased()).inserted {
            tags.append(tag)
        }
        return tags.sorted { $0.localizedCaseInsensitiveCompare($1) == .orderedAscending }
    }

    /// Items of one kind and with one tag; nil keeps all.
    static func filter(_ items: [ItemRow], kind: ItemKind?, tag: String?) -> [ItemRow] {
        items.filter { item in
            (kind == nil || item.kind == kind)
                && (tag == nil || item.tags.contains { $0.caseInsensitiveCompare(tag ?? "") == .orderedSame })
        }
    }

    static func sorted(_ items: [ItemRow], by sort: ItemSort) -> [ItemRow] {
        switch sort {
        case .title:
            items.sorted { titleOrder($0, $1) }
        case .changed:
            items.sorted { ($0.changedAt ?? 0) != ($1.changedAt ?? 0) ? ($0.changedAt ?? 0) > ($1.changedAt ?? 0) : titleOrder($0, $1) }
        }
    }

    private static func titleOrder(_ a: ItemRow, _ b: ItemRow) -> Bool {
        let order = a.title.localizedStandardCompare(b.title)
        return order == .orderedSame ? a.id < b.id : order == .orderedAscending
    }

    /// The A–Z sections of `items`, in title order, with "#" last.
    static func sections(_ items: [ItemRow]) -> [ItemSection] {
        let grouped = Dictionary(grouping: sorted(items, by: .title)) { letter(of: $0.title) }
        return grouped.keys
            .sorted { ($0 == "#" ? 1 : 0, $0) < ($1 == "#" ? 1 : 0, $1) }
            .map { ItemSection(letter: $0, items: grouped[$0] ?? []) }
    }

    /// The section letter of a title: its first letter without accents, A to Z, or "#".
    static func letter(of title: String) -> String {
        guard let first = title.trimmingCharacters(in: .whitespaces).first else { return "#" }
        let folded = String(first).folding(options: [.caseInsensitive, .diacriticInsensitive], locale: nil).uppercased()
        guard folded.count == 1, let scalar = folded.unicodeScalars.first, ("A"..."Z").contains(scalar) else {
            return "#"
        }
        return folded
    }

    /// The items whose title, subtitle, type, a tag, or a website contains every word of `text`,
    /// without regard to case or accents. Items that are not archived first, then the archived.
    static func search(_ items: [ItemRow], text: String) -> (active: [ItemRow], archived: [ItemRow]) {
        let words = words(text)
        guard !words.isEmpty else { return ([], []) }
        let found = sorted(items, by: .title).filter { item in
            matches(words, in: texts(of: item))
        }
        return (found.filter { !$0.archived }, found.filter(\.archived))
    }

    /// What a search finds an item by. A row has no protected value, so none is here.
    static func texts(of item: ItemRow) -> [String] {
        [item.title, item.subtitle] + typeNames(of: item) + item.tags + item.websites
    }

    /// The name of the type and of its filter: "Payment card" and "Payments". A name with a hyphen
    /// is here without it too, so "wifi" finds "Wi-Fi".
    private static func typeNames(of item: ItemRow) -> [String] {
        let type = R9TemplateType(item)
        let names = [type.title] + R9TemplateFilter.allCases.filter { $0.includes(type) }.map(\.title)
        return names + names.filter { $0.contains("-") }.map { $0.replacingOccurrences(of: "-", with: "") }
    }

    /// The words of a search; none for a blank text.
    static func words(_ text: String) -> [String] {
        text.split(whereSeparator: \.isWhitespace).map(String.init)
    }

    /// Whether every word is in one of `texts`, without regard to case or accents.
    static func matches(_ words: [String], in texts: [String]) -> Bool {
        let haystack = texts.joined(separator: "\n")
        return words.allSatisfy { haystack.range(of: $0, options: [.caseInsensitive, .diacriticInsensitive]) != nil }
    }
}

// MARK: - The library (R9)

/// A record of the library. An item ID and a folder UUID are unique in their vault only, so the
/// identity names the vault and the kind of the record too.
struct LibraryID: Hashable, Sendable {
    enum Record: Hashable, Sendable {
        case item(UInt64)
        case folder(String)
    }

    let vault: String
    let record: Record

    static func item(_ id: UInt64, in vault: String) -> LibraryID { LibraryID(vault: vault, record: .item(id)) }
    static func folder(_ uuid: String, in vault: String) -> LibraryID { LibraryID(vault: vault, record: .folder(uuid)) }
}

/// An unlocked vault of the library: its rows and its folders, as they were read.
struct LibraryVault: Identifiable, Equatable, Sendable {
    let id: String
    let name: String
    let items: [ItemRow]
    let folders: [Folder]
}

/// How the owner wants the library to look on this iPhone. No filter is kept here.
struct LibraryOptions: Equatable, Sendable {
    private enum Key {
        static let hidesFolders = "library.hidesFolders"
        static let expandsFolders = "library.expandsFolders"
        static let sort = "library.sort"
    }

    /// Folders are rows of the list. Without them each item still shows once, with its place.
    var showsFolders = true
    /// A folder expands in the list; else it opens as a screen of its own.
    var expandsFolders = false
    var sort = ItemSort.changed

    init(showsFolders: Bool = true, expandsFolders: Bool = false, sort: ItemSort = .changed) {
        self.showsFolders = showsFolders
        self.expandsFolders = expandsFolders
        self.sort = sort
    }

    init(from store: any SettingsStore) {
        self.init(
            showsFolders: !store.bool(forKey: Key.hidesFolders), expandsFolders: store.bool(forKey: Key.expandsFolders),
            sort: store.string(forKey: Key.sort).flatMap(ItemSort.init(rawValue:)) ?? .changed)
    }

    func save(to store: any SettingsStore) {
        store.set(!showsFolders, forKey: Key.hidesFolders)
        store.set(expandsFolders, forKey: Key.expandsFolders)
        store.set(sort.rawValue, forKey: Key.sort)
    }
}

/// What the owner looks for in a list: a type, a tag, and the words of the search field.
struct LibraryFilter: Equatable, Sendable {
    enum Kind: Hashable, Sendable {
        case all
        case folders
        /// Payments, Notes, and the other structured types are apart from "Other".
        case items(R9TemplateFilter)

        var label: String {
            switch self {
            case .all: "All types"
            case .folders: "Folders"
            case .items(let filter): filter.title
            }
        }

        /// An SF Symbol: for a type, the one on the tiles of its items.
        var symbol: String {
            switch self {
            case .all: "square.stack"
            case .folders: "folder"
            case .items(let filter):
                filter.types.first.map { $0.template?.symbol ?? $0.kind.symbol } ?? ItemKind.custom.symbol
            }
        }

        func includes(_ row: ItemRow) -> Bool {
            switch self {
            case .all: true
            case .folders: false
            case .items(let filter): filter.includes(row)
            }
        }
    }

    var kind = Kind.all
    var tag: String?
    var text = ""

    /// A type or a tag narrows the list.
    var narrows: Bool { kind != .all || tag != nil }

    /// The filter in a list without folder rows: "Folders" would leave nothing there.
    func resolved(showsFolders: Bool) -> LibraryFilter {
        guard kind == .folders, !showsFolders else { return self }
        var filter = self
        filter.kind = .all
        return filter
    }
}

/// The part of the library that a list shows.
enum LibraryScope: Hashable, Sendable {
    /// Every record of the unlocked vaults.
    case all
    /// What is right in a folder; a search also looks in its subfolders.
    case folder(String, vault: String)
}

/// A row of the library: a folder or an item. A record has one row, also when it is in several folders.
struct LibraryEntry: Identifiable, Equatable, Sendable {
    enum Content: Equatable, Sendable {
        case item(ItemRow)
        /// A folder, and the number of the items in it and below it.
        case folder(Folder, count: Int)
    }

    let id: LibraryID
    let content: Content
    let vaultName: String
    /// The paths of the folders that hold the record; empty at the top level.
    let places: [String]
    /// The folders that hold the record.
    let holders: [LibraryID]
    /// The last change; of a folder, that of its newest item.
    let changedAt: Int64
    /// The depth below expanded folders: 0 for a row that no expanded folder shows.
    var level = 0
    /// The expanded folder that shows the row.
    var shownIn: LibraryID?

    var title: String {
        switch content {
        case .item(let row): row.title
        case .folder(let folder, _): folder.name
        }
    }

    /// "Acme / Billing", "2 folders", or nil at the top level.
    var placeLabel: String? {
        places.count > 1 ? "\(places.count) folders" : places.first
    }
}

/// The unlocked vaults as one list of folders and items. It reads rows only: no secret, and no
/// call to the core. A locked vault is not in `vaults`, so nothing of it is found.
struct VaultLibrary: Equatable, Sendable {
    let vaults: [LibraryVault]

    /// The rows of a list. A search or a filter gives a flat list. Otherwise, with
    /// `expandsFolders`, the records of a folder show under it while it is in `expanded`.
    func entries(
        in scope: LibraryScope = .all, filter: LibraryFilter = LibraryFilter(),
        options: LibraryOptions = LibraryOptions(), expanded: Set<LibraryID> = []
    ) -> [LibraryEntry] {
        // The screen of a folder always lists its subfolders: they have no other way in.
        let showsFolders = options.showsFolders || scope != .all
        let filter = filter.resolved(showsFolders: showsFolders)
        let words = VaultQuery.words(filter.text)
        var found: [LibraryEntry] = []
        for vault in vaults {
            if case .folder(_, let id) = scope, id != vault.id { continue }
            // With one vault its name would match every row.
            let index = FolderIndex(vault, searchesName: vaults.count > 1)
            if showsFolders, filter.tag == nil, filter.kind == .all || filter.kind == .folders {
                found += index.folderEntries(in: scope, words: words)
            }
            if filter.kind != .folders {
                found += index.itemEntries(in: scope, filter: filter, words: words)
            }
        }
        found = Self.sorted(found, by: options.sort, text: filter.text)
        guard Self.expandsFolders(in: scope, filter: filter, options: options) else { return found }
        return Self.outline(found, expanded: expanded)
    }

    /// Whether a folder of the list expands in place. In the screen of a folder and in the flat
    /// list of a search or a filter it opens as a screen of its own.
    static func expandsFolders(in scope: LibraryScope, filter: LibraryFilter, options: LibraryOptions) -> Bool {
        scope == .all && options.showsFolders && options.expandsFolders && !filter.narrows
            && VaultQuery.words(filter.text).isEmpty
    }

    /// The archived items that a search finds, A–Z in each vault. Their folders do not show.
    func archived(matching text: String) -> [LibraryEntry] {
        vaults.flatMap { vault in
            VaultQuery.search(vault.items, text: text).archived.map { Self.entry($0, in: vault) }
        }
    }

    /// The items of a category, A–Z over every vault. Their folders do not show.
    func items(in category: ItemCategory) -> [LibraryEntry] {
        Self.sorted(
            vaults.flatMap { vault in VaultQuery.items(vault.items, in: category).map { Self.entry($0, in: vault) } },
            by: .title, text: "")
    }

    /// The favorites: vault after vault, each in the order that its owner added them. `ids` gives
    /// the favorite IDs of a vault: the same number in another vault is another item.
    func favorites(_ ids: (_ vaultID: String) -> [UInt64]) -> [LibraryEntry] {
        vaults.flatMap { vault in
            VaultQuery.favorites(vault.items, ids: ids(vault.id)).map { Self.entry($0, in: vault) }
        }
    }

    /// The first `limit` items by `date`, the newest first, over every vault. An item without that date
    /// and an archived one are left out. Equal dates keep an order: the name, the vault, the item.
    func newest(_ limit: Int, by date: KeyPath<ItemRow, Int64?>) -> [LibraryEntry] {
        let dated = vaults.flatMap { vault in
            VaultQuery.active(vault.items).compactMap { row in
                row[keyPath: date].map { (at: $0, row: row, vault: vault) }
            }
        }
        let first = dated.sorted { a, b in
            if a.at != b.at { return a.at > b.at }
            return Self.nameOrder(Self.entry(a.row, in: a.vault), Self.entry(b.row, in: b.vault))
        }.prefix(limit)
        // Only these rows need the paths of their folders.
        return first.flatMap { found in
            FolderIndex(
                LibraryVault(id: found.vault.id, name: found.vault.name, items: [found.row], folders: found.vault.folders),
                searchesName: false
            ).itemEntries(in: .all, filter: LibraryFilter(), words: [])
        }
    }

    /// The items that are not archived, in every vault.
    var activeCount: Int { vaults.reduce(0) { $0 + VaultQuery.active($1.items).count } }

    /// The library of one vault only; empty when it is not open.
    func only(_ vaultID: String) -> VaultLibrary { VaultLibrary(vaults: vaults.filter { $0.id == vaultID }) }

    /// Whether a screen of the record can stay: its vault is open, and a folder is still there. The
    /// screen of an item says itself that the item is gone.
    func canShow(_ record: LibraryID) -> Bool {
        guard let vault = vaults.first(where: { $0.id == record.vault }) else { return false }
        guard case .folder(let uuid) = record.record else { return true }
        return vault.folders.contains { $0.uuid == uuid }
    }

    /// The vault for a new item: that of the only one listed. nil among several: the owner says.
    var onlyVaultID: String? { vaults.count == 1 ? vaults[0].id : nil }

    private static func entry(_ row: ItemRow, in vault: LibraryVault) -> LibraryEntry {
        LibraryEntry(
            id: .item(row.id, in: vault.id), content: .item(row), vaultName: vault.name, places: [], holders: [],
            changedAt: row.changedAt ?? 0)
    }

    /// Every tag of the items, A–Z.
    var tags: [String] { VaultQuery.tags(vaults.flatMap(\.items)) }

    /// By name or the last change. In a search, a name that starts with the text comes first.
    private static func sorted(_ entries: [LibraryEntry], by sort: ItemSort, text: String) -> [LibraryEntry] {
        let text = text.trimmingCharacters(in: .whitespacesAndNewlines)
        func leads(_ entry: LibraryEntry) -> Bool {
            !text.isEmpty
                && entry.title.range(of: text, options: [.anchored, .caseInsensitive, .diacriticInsensitive]) != nil
        }
        return entries.map { (entry: $0, leads: leads($0)) }
            .sorted { a, b in
                if a.leads != b.leads { return a.leads }
                if sort == .changed, a.entry.changedAt != b.entry.changedAt { return a.entry.changedAt > b.entry.changedAt }
                return nameOrder(a.entry, b.entry)
            }
            .map(\.entry)
    }

    /// The name, then the vault, the place, and the record: rows of the same name keep their order.
    private static func nameOrder(_ a: LibraryEntry, _ b: LibraryEntry) -> Bool {
        for (one, other) in [(a.title, b.title), (a.vaultName, b.vaultName), (a.places.first ?? "", b.places.first ?? "")] {
            let order = one.localizedStandardCompare(other)
            if order != .orderedSame { return order == .orderedAscending }
        }
        if a.id.vault != b.id.vault { return a.id.vault < b.id.vault }
        switch (a.id.record, b.id.record) {
        case (.folder(let one), .folder(let other)): return one < other
        case (.item(let one), .item(let other)): return one < other
        case (.folder, .item): return true
        case (.item, .folder): return false
        }
    }

    /// The top level, with the records of each expanded folder under it. A record in several
    /// expanded folders shows in the first of them only.
    private static func outline(_ entries: [LibraryEntry], expanded: Set<LibraryID>) -> [LibraryEntry] {
        let byID = Dictionary(entries.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        var decided: [LibraryID: Bool] = [:]
        var shownIn: [LibraryID: LibraryID] = [:]

        func isShown(_ entry: LibraryEntry) -> Bool {
            if let known = decided[entry.id] { return known }
            // Until it is decided: folders that hold each other end here.
            decided[entry.id] = false
            let holders = entry.holders.compactMap { byID[$0] }
            if !holders.isEmpty {
                guard let holder = holders.first(where: { expanded.contains($0.id) && isShown($0) }) else { return false }
                shownIn[entry.id] = holder.id
            }
            decided[entry.id] = true
            return true
        }

        var top: [LibraryEntry] = []
        var children: [LibraryID: [LibraryEntry]] = [:]
        for entry in entries where isShown(entry) {
            if let holder = shownIn[entry.id] { children[holder, default: []].append(entry) } else { top.append(entry) }
        }

        func rows(_ entries: [LibraryEntry], level: Int) -> [LibraryEntry] {
            entries.flatMap { entry in
                var row = entry
                row.level = level
                row.shownIn = shownIn[entry.id]
                return [row] + rows(children[entry.id] ?? [], level: level + 1)
            }
        }
        return rows(top, level: 0)
    }
}

extension VaultModel {
    /// The open vaults that the vault filter leaves: the Vault tab. Empty while locked.
    var library: VaultLibrary { VaultLibrary(vaults: visibleVaults) }

    /// Every open vault, whatever the filter: the Search tab, and the screens of one record.
    var openLibrary: VaultLibrary { VaultLibrary(vaults: openVaults) }

    /// The folders of an open vault; none for a closed one.
    func folderTree(in vaultID: String) -> FolderTree {
        FolderTree(openVaults.first { $0.id == vaultID }?.folders ?? [])
    }

    /// Refresh of a list: every open vault, also those that the filter hides. A sync, or for a vault
    /// that does not sync, its rows again.
    func refreshLibrary() async {
        await refreshOpenVaults()
    }
}

/// The folders of a vault with what each row needs, made once for a list.
private struct FolderIndex {
    private let vault: LibraryVault
    /// What a search finds each row of the vault by, beside the row itself.
    private let vaultTexts: [String]
    /// The items that are not archived, with the folders of each that are here.
    private let items: [(row: ItemRow, folders: [String])]
    private let paths: [String: String]
    /// A folder and the folders above it, by its UUID.
    private let chains: [String: [String]]
    private var counts: [String: Int] = [:]
    private var changes: [String: Int64] = [:]

    init(_ vault: LibraryVault, searchesName: Bool) {
        self.vault = vault
        vaultTexts = searchesName ? [vault.name] : []
        let tree = FolderTree(vault.folders)
        let byID = Dictionary(vault.folders.map { ($0.uuid, $0) }, uniquingKeysWith: { first, _ in first })
        paths = byID.mapValues { tree.pathLabel($0.uuid) }
        let chains = byID.mapValues { folder in
            var chain = [folder.uuid]
            var parent = folder.parent
            while let uuid = parent, let above = byID[uuid], !chain.contains(uuid) {
                chain.append(uuid)
                parent = above.parent
            }
            return chain
        }
        self.chains = chains
        items = vault.items.filter { !$0.archived }.map { row in
            (row: row, folders: row.folders.filter { byID[$0] != nil })
        }
        for item in items {
            // An item in several folders of one branch counts once there.
            for uuid in Set(item.folders.flatMap { chains[$0] ?? [] }) {
                counts[uuid, default: 0] += 1
                changes[uuid] = max(changes[uuid] ?? 0, item.row.changedAt ?? 0)
            }
        }
    }

    func folderEntries(in scope: LibraryScope, words: [String]) -> [LibraryEntry] {
        vault.folders.compactMap { folder in
            if case .folder(let uuid, _) = scope {
                let chain = chains[folder.uuid] ?? []
                guard folder.uuid != uuid, words.isEmpty ? folder.parent == uuid : chain.contains(uuid) else { return nil }
            }
            let path = paths[folder.uuid] ?? folder.name
            guard words.isEmpty || VaultQuery.matches(words, in: [path] + vaultTexts) else { return nil }
            let parent = folder.parent.flatMap { paths[$0] == nil ? nil : $0 }
            return LibraryEntry(
                id: .folder(folder.uuid, in: vault.id), content: .folder(folder, count: counts[folder.uuid] ?? 0),
                vaultName: vault.name, places: parent.flatMap { paths[$0] }.map { [$0] } ?? [],
                holders: parent.map { [.folder($0, in: vault.id)] } ?? [], changedAt: changes[folder.uuid] ?? 0)
        }
    }

    func itemEntries(in scope: LibraryScope, filter: LibraryFilter, words: [String]) -> [LibraryEntry] {
        items.compactMap { row, folders in
            if case .folder(let uuid, _) = scope {
                let isInside = words.isEmpty
                    ? folders.contains(uuid) : folders.contains { chains[$0]?.contains(uuid) == true }
                guard isInside else { return nil }
            }
            guard filter.kind.includes(row), !VaultQuery.filter([row], kind: nil, tag: filter.tag).isEmpty else {
                return nil
            }
            let places = folders.compactMap { paths[$0] }
            guard words.isEmpty
                || VaultQuery.matches(words, in: VaultQuery.texts(of: row) + places + vaultTexts)
            else { return nil }
            return LibraryEntry(
                id: .item(row.id, in: vault.id), content: .item(row), vaultName: vault.name, places: places,
                holders: folders.map { .folder($0, in: vault.id) }, changedAt: row.changedAt ?? 0)
        }
    }
}
