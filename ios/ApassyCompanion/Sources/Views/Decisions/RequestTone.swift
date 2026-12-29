import SwiftUI

extension RequestSummary.Tone {
    var ink: Color {
        switch self {
        case .calm: R9.fg
        case .caution: R9.warn
        case .danger: R9.bad
        }
    }

    /// The surface behind the headline; nil when it has none of its own.
    var surface: Color? {
        switch self {
        case .calm: nil
        case .caution: R9.warningBg
        case .danger: R9.dangerBg
        }
    }
}
