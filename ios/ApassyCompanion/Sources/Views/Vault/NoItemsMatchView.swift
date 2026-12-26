import SwiftUI

/// The type and the tag leave no row: the way back to all of them.
struct NoItemsMatchView: View {
    let showAll: () -> Void

    var body: some View {
        ContentUnavailableView {
            Label("No items match", systemImage: "line.3.horizontal.decrease.circle")
        } description: {
            Text("Nothing here has this type and this tag.")
        } actions: {
            Button("Show all items", action: showAll)
                .buttonStyle(R9SecondaryButtonStyle())
        }
    }
}
