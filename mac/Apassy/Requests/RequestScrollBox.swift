import ApassyMacKit
import SwiftUI

/// Text that scrolls when it is longer than its place, and says once that its end was visible.
struct RequestScrollBox<Content: View>: View {
    let maxHeight: CGFloat
    /// Under a box that scrolls.
    var hint: String?
    var endWasSeen: () -> Void = {}
    @ViewBuilder let content: Content

    @State private var height: CGFloat = 0

    var body: some View {
        VStack(alignment: .leading, spacing: DS.s1) {
            ScrollView {
                content
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { height = $0 }
            }
            .defaultScrollAnchor(.top)
            .scrollBounceBehavior(.basedOnSize)
            .onScrollGeometryChange(for: Bool.self) { geometry in
                geometry.contentSize.height > 0 && geometry.visibleRect.maxY >= geometry.contentSize.height - 1
            } action: { _, atEnd in
                if atEnd { endWasSeen() }
            }
            .frame(height: min(max(height, DS.s4), maxHeight))
            if let hint, height > maxHeight {
                Text(hint).font(.system(size: 12)).foregroundStyle(R9.mut)
            }
        }
    }
}
