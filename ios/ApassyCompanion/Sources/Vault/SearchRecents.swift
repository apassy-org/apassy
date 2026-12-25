import ApassyVaultKit

/// What the Search tab shows before the owner types: the newest items, and those used last on this
/// iPhone. It reads rows only, of the open vaults: a closed vault is not in the library.
struct SearchRecents: Equatable, Sendable {
    enum Section: Hashable, Sendable {
        case added
        case used
    }

    /// An item can be in both sections, so the identity of a row names its section.
    struct Row: Identifiable, Equatable, Sendable {
        struct ID: Hashable, Sendable {
            let section: Section
            let record: LibraryID
        }

        let id: ID
        let entry: LibraryEntry

        init(_ entry: LibraryEntry, in section: Section) {
            id = ID(section: section, record: entry.id)
            self.entry = entry
        }
    }

    static let limit = 3

    let added: [Row]
    let used: [Row]

    init(_ library: VaultLibrary) {
        added = library.newest(Self.limit, by: \.addedAt).map { Row($0, in: .added) }
        used = library.newest(Self.limit, by: \.usedAt).map { Row($0, in: .used) }
    }
}
