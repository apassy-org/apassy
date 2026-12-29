import ApassyMacKit
import SwiftUI

/// The first thing that the owner reads: what the request does, and why Apassy asks. The color is
/// there only for a risk, and the words always say the same.
struct RequestHero: View {
    let headline: String
    let why: String
    let tone: RequestSummary.Tone

    var body: some View {
        VStack(alignment: .leading, spacing: DS.s0_5) {
            Text(verbatim: headline)
                .font(.system(size: 30, weight: .bold))
                .tracking(-0.6)
                .foregroundStyle(ink)
                .accessibilityAddTraits(.isHeader)
            if !why.isEmpty {
                Text(verbatim: why)
                    .font(.system(size: 15))
                    .foregroundStyle(tone == .calm ? R9.mut : R9.fg)
                    .lineLimit(3)
                    .help(why)
            }
        }
        .fixedSize(horizontal: false, vertical: true)
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, R9.inset)
        .padding(.top, DS.s1)
        .padding(.bottom, DS.s4)
    }

    private var ink: Color {
        switch tone {
        case .calm: R9.fg
        case .caution: R9.warn
        case .danger: R9.bad
        }
    }
}

extension RequestSummary.Tone {
    /// The surface behind the headline.
    var surface: Color {
        switch self {
        case .calm: R9.panel
        case .caution: R9.warningBg
        case .danger: R9.dangerBg
        }
    }
}
