import SwiftUI

/// The look of the library for the lists of Search.
struct SearchListLook: ViewModifier {
    func body(content: Content) -> some View {
        content
            .listStyle(.plain)
            .environment(\.defaultMinListRowHeight, R9.listRowHeight)
            .scrollContentBackground(.hidden)
            .scrollDismissesKeyboard(.immediately)
    }
}
