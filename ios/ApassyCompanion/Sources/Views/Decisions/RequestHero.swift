import SwiftUI

/// The first thing that the owner reads: what the request does, and why Apassy asks. The color is
/// there only for a risk, and the words always say the same.
struct RequestHero: View {
    let headline: String
    let why: String
    let tone: RequestSummary.Tone

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(verbatim: headline)
                .font(.largeTitle.bold())
                .foregroundStyle(tone.ink)
                .accessibilityAddTraits(.isHeader)
            if !why.isEmpty {
                Text(verbatim: why)
                    .font(.body)
                    .foregroundStyle(tone == .calm ? R9.mut : R9.fg)
            }
        }
        .fixedSize(horizontal: false, vertical: true)
        .padding(.horizontal, R9.inset)
        .padding(.top, 8)
        .padding(.bottom, 16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(alignment: .bottom) { surface }
    }

    /// The color goes up behind the navigation bar, also while the owner pulls the page down.
    @ViewBuilder
    private var surface: some View {
        if let color = tone.surface {
            color.padding(.top, -Self.overscroll).accessibilityHidden(true)
        } else {
            DecisionDivider()
        }
    }

    private static let overscroll: CGFloat = 1000
}
