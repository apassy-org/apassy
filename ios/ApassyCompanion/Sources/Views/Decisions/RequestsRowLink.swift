import SwiftUI

/// The part of a request that opens its page. The answers are outside it, so a tap on one never
/// activates the other.
struct RequestsRowLink<Content: View>: View {
    let route: DecisionRoute
    @ViewBuilder let content: () -> Content

    var body: some View {
        NavigationLink(value: route) {
            content()
                .frame(maxWidth: .infinity, minHeight: R9.rowHeight, alignment: .leading)
                .contentShape(.rect)
        }
        .buttonStyle(RequestsRowButtonStyle())
    }
}

/// A pressed row has the raised surface, as a system list row.
struct RequestsRowButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .background(configuration.isPressed ? R9.raised : .clear)
    }
}
