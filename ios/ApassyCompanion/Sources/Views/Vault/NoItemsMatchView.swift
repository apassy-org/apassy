import SwiftUI

/// The type and the tag leave no row: the way back to all of them.
struct NoItemsMatchView: View {
    let filter: LibraryFilter
    let showAll: () -> Void

    var body: some View {
        ContentUnavailableView {
            Label("No items match", systemImage: "line.3.horizontal.decrease.circle")
        } description: {
            Text(reason)
        } actions: {
            Button("Show all items", action: showAll)
                .buttonStyle(R9SecondaryButtonStyle())
        }
    }

    private var reason: String {
        guard let tag = filter.tag else { return "Nothing here has the type “\(filter.kind.label)”." }
        if filter.kind == .all { return "Nothing here has the tag “\(tag)”." }
        return "Nothing here has the type “\(filter.kind.label)” and the tag “\(tag)”."
    }
}
