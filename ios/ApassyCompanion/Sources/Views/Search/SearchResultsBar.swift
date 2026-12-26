import SwiftUI

/// One quiet line above the results: the type and the tag, and the number of the results.
struct SearchResultsBar: View {
    @Binding var filter: LibraryFilter
    let tags: [String]
    let count: Int

    var body: some View {
        VStack(spacing: 0) {
            // Large text: the number goes below the type, and nothing is cut off.
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 12) {
                    menu
                    Spacer(minLength: 0)
                    number
                }
                VStack(alignment: .leading, spacing: 0) {
                    menu
                    number.padding(.bottom, 8)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .padding(.horizontal, R9.inset)
            Rectangle()
                .fill(R9.stroke)
                .frame(height: 1)
                .padding(.horizontal, R9.inset)
        }
    }

    private var menu: some View { LibraryTypeMenu(filter: $filter, tags: tags, offersFolders: true) }

    private var number: some View {
        Text(LibraryTypeMenu.results(count))
            .font(.subheadline)
            .monospacedDigit()
            .foregroundStyle(R9.mut)
            .accessibilityIdentifier("search.count")
    }
}
