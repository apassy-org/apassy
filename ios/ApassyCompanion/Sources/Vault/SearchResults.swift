import ApassyVaultKit

/// What the Search tab finds: folders and items of every open vault, and the archive apart. The type
/// and the tag narrow both groups.
struct SearchResults: Equatable, Sendable {
    let found: [LibraryEntry]
    let archived: [LibraryEntry]
    /// Something has the words, and the type or the tag leaves all of it out.
    let isHiddenByFilter: Bool

    var count: Int { found.count + archived.count }
    var isEmpty: Bool { count == 0 }

    init(_ library: VaultLibrary, filter: LibraryFilter, sort: ItemSort) {
        let options = LibraryOptions(sort: sort)
        let archive = library.archived(matching: filter.text)
        let found = library.entries(filter: filter, options: options)
        let archived = archive.filter { entry in
            guard case .item(let row) = entry.content else { return false }
            return filter.kind.includes(row) && !VaultQuery.filter([row], kind: nil, tag: filter.tag).isEmpty
        }
        self.found = found
        self.archived = archived
        isHiddenByFilter =
            filter.narrows && found.isEmpty && archived.isEmpty
            && (!archive.isEmpty || !library.entries(filter: LibraryFilter(text: filter.text), options: options).isEmpty)
    }

    /// Whether the text has a word to search for.
    static func isSearch(_ text: String) -> Bool { !VaultQuery.words(text).isEmpty }
}
