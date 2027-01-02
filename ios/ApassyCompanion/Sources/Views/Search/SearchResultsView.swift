import SwiftUI

/// What the words find: folders and items, then the archive.
struct SearchResultsView: View {
    let library: VaultLibrary
    let text: String
    let sort: ItemSort
    /// The type and the tag.
    @Binding var filter: LibraryFilter

    var body: some View {
        let results = SearchResults(library, filter: current, sort: sort)
        VStack(spacing: 0) {
            SearchResultsBar(filter: $filter, tags: library.tags, count: results.count)
            List {
                if results.isHiddenByFilter {
                    NoItemsMatchView(filter: filter) { filter = LibraryFilter() }.modifier(SearchMessageRow())
                } else if results.isEmpty {
                    ContentUnavailableView.search(text: text).modifier(SearchMessageRow())
                }
                rows(results.found)
                if !results.archived.isEmpty {
                    SearchSectionHeader(title: "Archive")
                    rows(results.archived)
                }
            }
            .modifier(SearchListLook())
        }
    }

    private var current: LibraryFilter {
        var filter = self.filter
        filter.text = text
        return filter
    }

    private func rows(_ entries: [LibraryEntry]) -> some View {
        ForEach(entries) { entry in
            R9LibraryRow(entry: entry, place: LibraryPlace(entry, showsVault: library.vaults.count > 1))
        }
    }
}
