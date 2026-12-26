import SwiftUI

/// A short group of items below its title. Without items it does not show.
struct SearchRecentsSection: View {
    let title: String
    let rows: [SearchRecents.Row]
    let showsVault: Bool

    var body: some View {
        if !rows.isEmpty {
            SearchSectionHeader(title: title)
            ForEach(rows) { row in
                R9LibraryRow(entry: row.entry, place: LibraryPlace(row.entry, showsVault: showsVault))
            }
        }
    }
}
