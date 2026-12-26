import SwiftUI

/// A message in the place of the rows.
struct SearchMessageRow: ViewModifier {
    func body(content: Content) -> some View {
        content
            .frame(maxWidth: .infinity)
            .listRowBackground(R9.bg)
            .listRowSeparator(.hidden)
    }
}
