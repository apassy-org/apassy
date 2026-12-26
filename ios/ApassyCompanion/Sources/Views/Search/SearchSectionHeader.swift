import SwiftUI

/// The title of a group in the lists of Search. A row, so it moves with the list.
struct SearchSectionHeader: View {
    let title: String

    var body: some View {
        R9SectionHeader(title)
            .padding(.top, 12)
            .listRowInsets(.horizontal, R9.inset)
            .listRowBackground(R9.bg)
            .listRowSeparator(.hidden, edges: .bottom)
    }
}
