import ApassyMacKit
import SwiftUI

/// A text that a request carries. With an author, its name is above the text, so the words of an
/// agent never read as those of Apassy.
struct RequestWords: View {
    var author: String?
    let text: String

    private static let lines = 3
    @State private var isWhole = false
    @State private var fullHeight: CGFloat = 0
    @State private var shownHeight: CGFloat = 0

    var body: some View {
        VStack(alignment: .leading, spacing: 1) {
            if let author {
                Text(verbatim: "\(author) says").font(.system(size: 12)).foregroundStyle(R9.mut)
            }
            words
                .lineLimit(isWhole ? nil : Self.lines)
                .textSelection(.enabled)
                .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { shownHeight = $0 }
                .background(alignment: .topLeading) {
                    words.hidden()
                        .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { fullHeight = $0 }
                        .accessibilityHidden(true)
                }
            if isWhole || fullHeight > shownHeight + 1 {
                Button(isWhole ? "Show less" : "Show more") { isWhole.toggle() }
                    .buttonStyle(.link)
                    .foregroundStyle(R9.link)
                    .font(.system(size: 13))
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private var words: some View {
        Text(verbatim: text)
            .font(.system(size: 14))
            .foregroundStyle(R9.fg)
            .fixedSize(horizontal: false, vertical: true)
            .frame(maxWidth: .infinity, alignment: .leading)
    }
}
