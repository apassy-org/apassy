import Foundation

/// A row of the vault list. Record numbers and folder names repeat between vaults, so the vault is
/// always a part of the identity.
public struct R9LibraryID: Hashable, Sendable {
    public enum Record: Hashable, Sendable {
        case folder(String)
        case item(Int64)
    }

    /// The ID in the vault list. A rename does not change it.
    public let vault: String
    public let record: Record

    public init(vault: String, record: Record) {
        self.vault = vault
        self.record = record
    }

    public var item: Int64? {
        if case .item(let id) = record { id } else { nil }
    }

    public var folder: String? {
        if case .folder(let uuid) = record { uuid } else { nil }
    }
}

public enum R9LibraryFilter: Hashable, Sendable {
    case all, folders
    case type(R9TemplateFilter)

    public static let available: [Self] = [.all, .folders] + R9TemplateFilter.allCases.map(Self.type)

    /// The kind for the search of the core. Several types can share it, so the list filters again.
    public var kind: CredentialKind? {
        if case .type(let filter) = self { filter.kind } else { nil }
    }

    public var title: String {
        switch self {
        case .all: "All"
        case .folders: "Folders"
        case .type(let filter): filter.title
        }
    }
}

/// There is no "Last used" column: the core does not report when an item was used.
public enum R9LibraryColumn: String, CaseIterable, Sendable {
    case name, type, vault, folder, details

    public var title: String {
        switch self {
        case .name: "Name"
        case .type: "Type"
        case .vault: "Vault"
        case .folder: "Folder"
        case .details: "Details"
        }
    }
}

public struct R9LibrarySort: Equatable, Sendable {
    public private(set) var column: R9LibraryColumn
    public private(set) var ascending: Bool

    public init(column: R9LibraryColumn = .name, ascending: Bool = true) {
        self.column = column
        self.ascending = ascending
    }

    /// A second click on the same column changes the direction.
    public mutating func choose(_ column: R9LibraryColumn) {
        ascending = column == self.column ? !ascending : true
        self.column = column
    }
}

/// The one membership that a move of an item can change.
public enum R9LibraryPlacement: Equatable, Sendable {
    /// The item is in no folder.
    case none
    case folder(String)
    /// The item is in more than one folder, or its folders were not read. The owner must choose.
    case unclear
}

/// What one unlocked vault contributes to the list.
public struct R9LibrarySource: Equatable, Sendable {
    public var vault: String
    public var name: String
    /// The items that the core found for the query, the kind, and the folder of the list.
    public var items: [ItemSummary]
    /// All folders of the vault, also while a search or a folder limits the items.
    public var tree: FolderTree?
    /// The folders that hold an item directly. An item without an entry was not read yet.
    public var memberships: [Int64: [ItemFolder]]
    public var conflicts: ConflictReview

    public init(
        vault: String, name: String, items: [ItemSummary], tree: FolderTree? = nil,
        memberships: [Int64: [ItemFolder]] = [:], conflicts: ConflictReview = ConflictReview([])
    ) {
        self.vault = vault
        self.name = name
        self.items = items
        self.tree = tree
        self.memberships = memberships
        self.conflicts = conflicts
    }

    /// The folders that must be open for the item to show in the expanded list.
    public func foldersToReveal(_ item: Int64) -> Set<R9LibraryID> {
        guard let tree else { return [] }
        let path = (memberships[item] ?? []).lazy.map { tree.path(to: $0.uuid) }.first { !$0.isEmpty }
        return Set((path ?? []).map { R9LibraryID(vault: vault, record: .folder($0.uuid)) })
    }

    /// `folder` is the folder that shows the item: the row above it, or the open page. A move without
    /// a source would remove the item from every folder, so a doubt is never "no folder".
    public func placement(of item: Int64, in folder: String?) -> R9LibraryPlacement {
        guard let holders = memberships[item] else { return .unclear }
        if let folder, holders.contains(where: { $0.uuid == folder }) { return .folder(folder) }
        guard let first = holders.first else { return .none }
        return holders.count == 1 ? .folder(first.uuid) : .unclear
    }
}

public struct R9LibraryInput: Equatable, Sendable {
    public var sources: [R9LibrarySource]
    public var query = ""
    public var filter = R9LibraryFilter.all
    /// The open folder.
    public var scope: R9LibraryID?
    public var showsFolders = true
    /// Folders open in the list and not as a separate page.
    public var expandsFolders = false
    public var expanded: Set<R9LibraryID> = []
    public var sort = R9LibrarySort()
    /// Shows only the items that changed on two devices, each copy next to its original.
    public var reviewsConflicts = false

    public init(sources: [R9LibrarySource] = []) {
        self.sources = sources
    }

    fileprivate var text: String { query.trimmingCharacters(in: .whitespacesAndNewlines) }

    /// A search, a type, or an open folder always gives a flat list.
    public var isTree: Bool {
        showsFolders && expandsFolders && filter == .all && scope == nil && text.isEmpty && !reviewsConflicts
    }
}

public struct R9LibraryRow: Identifiable, Equatable, Sendable {
    public let id: R9LibraryID
    public let name: String
    public let icon: String
    /// The icon is an SF Symbol and not an icon in the assets of this package.
    public let isSymbol: Bool
    /// Empty when the type is not known.
    public let type: String
    public let vault: String
    /// The full path of each folder that holds the row. Nil until it was read.
    public let paths: [String]?
    /// A short form of `paths` for the column.
    public let location: String?
    public let details: String
    /// Nil for a folder, and for a conflict whose item is not in the list.
    public let item: ItemSummary?
    public let folder: FolderRow?
    /// The folder that the row is below in the expanded list.
    public fileprivate(set) var parent: R9LibraryID?
    public fileprivate(set) var depth = 0
    /// Nil for a row that does not open in the list.
    public fileprivate(set) var isOpen: Bool?

    public func text(_ column: R9LibraryColumn) -> String {
        switch column {
        case .name: name
        case .type: type
        case .vault: vault
        case .folder: location ?? ""
        case .details: details
        }
    }
}

/// The rows of the vault list. Each folder and each item is in it at most one time.
public struct R9Library: Equatable, Sendable {
    public private(set) var rows: [R9LibraryRow] = []
    /// The folders and items that match, also those inside a closed folder.
    public private(set) var folderCount = 0
    public private(set) var itemCount = 0

    public init() {}

    public init(_ input: R9LibraryInput) {
        if input.reviewsConflicts {
            rows = input.sources.flatMap(Self.conflicts)
            itemCount = rows.count
            return
        }
        var children: [R9LibraryID?: [R9LibraryRow]] = [:]
        for source in input.sources where input.scope.map({ $0.vault == source.vault }) ?? true {
            let index = FolderIndex(source)
            for folder in Self.folders(source, index, input) {
                var row = Self.row(folder, source, index)
                folderCount += 1
                if input.isTree {
                    row.isOpen = input.expanded.contains(row.id)
                    if let parent = folder.parent, index.byID[parent] != nil {
                        row.parent = R9LibraryID(vault: source.vault, record: .folder(parent))
                    }
                }
                children[row.parent, default: []].append(row)
            }
            for item in Self.items(source, index, input) {
                var row = Self.row(item, source, index)
                itemCount += 1
                if input.isTree {
                    let holders = (source.memberships[item.id] ?? []).filter { index.byID[$0.uuid] != nil }
                    let open = holders.first { holder in
                        index.path(holder.uuid).allSatisfy {
                            input.expanded.contains(R9LibraryID(vault: source.vault, record: .folder($0.uuid)))
                        }
                    }
                    // Inside closed folders only. It counts, but it has no row.
                    if open == nil, !holders.isEmpty { continue }
                    row.parent = open.map { R9LibraryID(vault: source.vault, record: .folder($0.uuid)) }
                }
                children[row.parent, default: []].append(row)
            }
        }

        var result: [R9LibraryRow] = []
        func add(below parent: R9LibraryID?, depth: Int) {
            // Removing the group also ends a damaged tree that contains itself.
            guard let group = children.removeValue(forKey: parent) else { return }
            for var row in Self.sorted(group, by: input.sort) {
                row.depth = depth
                result.append(row)
                if row.isOpen == true { add(below: row.id, depth: depth + 1) }
            }
        }
        add(below: nil, depth: 0)
        rows = result
    }

    public subscript(id: R9LibraryID?) -> R9LibraryRow? {
        guard let id else { return nil }
        return rows.first { $0.id == id }
    }

    /// The row that the keyboard moves to. It stops at the first and the last row.
    public func neighbor(of id: R9LibraryID?, by offset: Int) -> R9LibraryID? {
        guard !rows.isEmpty else { return nil }
        guard let id, let index = rows.firstIndex(where: { $0.id == id }) else {
            return offset < 0 ? rows.last?.id : rows.first?.id
        }
        return rows[min(max(index + offset, 0), rows.count - 1)].id
    }

    /// "8 folders · 15 items"
    public var summary: String {
        let items = itemCount == 1 ? "1 item" : "\(itemCount) items"
        guard folderCount > 0 else { return items }
        return (folderCount == 1 ? "1 folder" : "\(folderCount) folders") + " · " + items
    }

    // MARK: Folders

    private struct FolderIndex {
        let byID: [String: FolderRow]
        private let repeated: Set<String>

        init(_ source: R9LibrarySource) {
            let folders = source.tree?.folders ?? []
            byID = Dictionary(folders.map { ($0.uuid, $0) }, uniquingKeysWith: { first, _ in first })
            repeated = Set(Dictionary(grouping: byID.values, by: \.name).filter { $0.value.count > 1 }.keys)
        }

        func path(_ uuid: String) -> [FolderRow] {
            var path: [FolderRow] = []
            var seen = Set<String>()
            var next: String? = uuid
            while let id = next, seen.insert(id).inserted, let folder = byID[id] {
                path.append(folder)
                next = folder.parent
            }
            return path.reversed()
        }

        func isBelow(_ uuid: String, _ ancestor: String) -> Bool {
            uuid != ancestor && path(uuid).contains { $0.uuid == ancestor }
        }

        /// The name of a folder, or its path when another folder has the same name.
        func title(_ path: [String]) -> String {
            guard let name = path.last else { return "" }
            return repeated.contains(name) ? path.joined(separator: " / ") : name
        }
    }

    private static func folders(
        _ source: R9LibrarySource, _ index: FolderIndex, _ input: R9LibraryInput
    ) -> [FolderRow] {
        guard input.showsFolders, input.filter == .all || input.filter == .folders else { return [] }
        let scope = input.scope?.folder
        let text = input.text
        return index.byID.values.filter { folder in
            if text.isEmpty { return scope == nil || folder.parent == scope }
            return folder.name.localizedStandardContains(text)
                && (scope.map { index.isBelow(folder.uuid, $0) } ?? true)
        }
    }

    private static func row(_ folder: FolderRow, _ source: R9LibrarySource, _ index: FolderIndex) -> R9LibraryRow {
        let parents = index.path(folder.uuid).dropLast().map(\.name)
        return R9LibraryRow(
            id: R9LibraryID(vault: source.vault, record: .folder(folder.uuid)),
            name: folder.name, icon: "folder.fill", isSymbol: true, type: "Folder", vault: source.name,
            paths: parents.isEmpty ? [] : [parents.joined(separator: " / ")],
            location: index.title(parents),
            details: folder.count == 1 ? "1 item" : "\(folder.count) items",
            item: nil, folder: folder
        )
    }

    // MARK: Items

    private static func items(
        _ source: R9LibrarySource, _ index: FolderIndex, _ input: R9LibraryInput
    ) -> [ItemSummary] {
        if input.filter == .folders { return [] }
        var seen = Set<Int64>()
        let items = source.items.filter { item in
            if case .type(let filter) = input.filter, !filter.includes(item) { return false }
            return seen.insert(item.id).inserted
        }
        // The core also returns the items of the subfolders. When a subfolder has its own row, its
        // items are behind that row.
        guard let scope = input.scope?.folder, input.showsFolders, input.filter == .all, input.text.isEmpty else {
            return items
        }
        return items.filter { item in
            guard let holders = source.memberships[item.id] else { return true }
            return holders.contains { $0.uuid == scope } || !holders.contains { index.isBelow($0.uuid, scope) }
        }
    }

    private static func row(_ item: ItemSummary, _ source: R9LibrarySource, _ index: FolderIndex) -> R9LibraryRow {
        let holders = source.memberships[item.id]
        let type = R9TemplateType(item)
        // A structured type is stored as the service. The Type column shows it already.
        let service = type.template == nil ? item.service : ""
        let metadata = [service, item.project].filter { !$0.isEmpty }.joined(separator: " · ")
        return R9LibraryRow(
            id: R9LibraryID(vault: source.vault, record: .item(item.id)),
            name: item.name, icon: type.template?.symbol ?? item.kind.icon, isSymbol: type.template != nil,
            type: type.title, vault: source.name,
            paths: holders?.map { $0.path.joined(separator: " / ") },
            location: holders?.map { index.title($0.path) }.joined(separator: ", "),
            details: source.conflicts.copies[item.id].map(versionText) ?? metadata,
            item: item, folder: nil
        )
    }

    private static func conflicts(_ source: R9LibrarySource) -> [R9LibraryRow] {
        let index = FolderIndex(source)
        let items = Dictionary(source.items.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        return source.conflicts.rows.map { conflict in
            if let item = items[conflict.id] { return row(item, source, index) }
            return R9LibraryRow(
                id: R9LibraryID(vault: source.vault, record: .item(conflict.id)),
                name: deviceDisplayText(conflict.name), icon: conflict.isCopy ? "copy" : "key-round",
                isSymbol: false, type: "", vault: source.name, paths: nil, location: nil,
                details: conflict.isCopy ? versionText(conflict) : "", item: nil, folder: nil
            )
        }
    }

    private static func versionText(_ conflict: ConflictReview.Row) -> String {
        conflict.originalName.map { "Other version of “\(deviceDisplayText($0))”" } ?? "Other version"
    }

    // MARK: Order

    /// Rows without a value come last in both directions. Equal rows go by name, then by identity, so
    /// the order does not change between two reads.
    private static func sorted(_ rows: [R9LibraryRow], by sort: R9LibrarySort) -> [R9LibraryRow] {
        rows.sorted { left, right in
            let values = (left.text(sort.column), right.text(sort.column))
            if values.0.isEmpty != values.1.isEmpty { return values.1.isEmpty }
            let order = values.0.localizedStandardCompare(values.1)
            if order != .orderedSame { return (order == .orderedAscending) == sort.ascending }
            let names = left.name.localizedStandardCompare(right.name)
            if names != .orderedSame { return names == .orderedAscending }
            return precedes(left.id, right.id)
        }
    }

    private static func precedes(_ left: R9LibraryID, _ right: R9LibraryID) -> Bool {
        if left.vault != right.vault { return left.vault < right.vault }
        return switch (left.record, right.record) {
        case (.folder(let left), .folder(let right)): left < right
        case (.item(let left), .item(let right)): left < right
        case (.folder, .item): true
        case (.item, .folder): false
        }
    }
}

/// The widths of the columns. In a narrow window the less important columns go away, and the row
/// shows their values below the name.
public struct R9LibraryLayout: Equatable, Sendable {
    public static let gap: CGFloat = 16
    static let minimumName: CGFloat = 200

    public private(set) var widths: [R9LibraryColumn: CGFloat]

    private static let columns: [(column: R9LibraryColumn, share: CGFloat, minimum: CGFloat)] = [
        (.type, 0.14, 96), (.vault, 0.13, 92), (.folder, 0.18, 110), (.details, 0.19, 120),
    ]

    /// `width` is the space for the columns, without the margins of the row.
    public init(width: CGFloat) {
        var shown = Self.columns
        for column in [R9LibraryColumn.details, .vault, .type, .folder] {
            let needed = shown.reduce(Self.minimumName) { $0 + $1.minimum + Self.gap }
            guard needed > width else { break }
            shown.removeAll { $0.column == column }
        }
        widths = [:]
        for entry in shown {
            widths[entry.column] = max(entry.minimum, (width * entry.share).rounded(.down))
        }
        let used = widths.values.reduce(0) { $0 + $1 + Self.gap }
        widths[.name] = max(width - used, 0)
    }

    public var columns: [R9LibraryColumn] { R9LibraryColumn.allCases.filter { widths[$0] != nil } }
    public var hidden: [R9LibraryColumn] { R9LibraryColumn.allCases.filter { widths[$0] == nil } }
}
