import ApassyMacKit
import SwiftUI

struct NoticesBand: View {
    let notice: Notice
    let more: String?
    let dismiss: () -> Void
    @Environment(\.dynamicTypeSize) private var typeSize

    private var noticeFont: Font {
        if typeSize.isAccessibilitySize { return .title3 }
        return typeSize > .large ? .body : .callout
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: DS.s2) {
                Icon(name: notice.kind == .warning ? "circle-alert" : "info")
                    .foregroundStyle(notice.kind == .warning ? AnyShapeStyle(Color.warningText) : AnyShapeStyle(.secondary))
                Text(notice.text)
                    .font(noticeFont)
                    .lineLimit(3)
                    .fixedSize(horizontal: false, vertical: true)
                    .layoutPriority(1)
                    .help(notice.text)
                    .accessibilityLabel(notice.spokenText)
                    .frame(maxWidth: .infinity, alignment: .leading)
                if let more {
                    Text(more)
                        .font(typeSize.isAccessibilitySize ? .callout : .caption)
                        .foregroundStyle(.secondary)
                        .fixedSize()
                }
                IconButton(icon: "x", label: "Dismiss", action: dismiss)
            }
            .padding(.horizontal, DS.s4)
            .padding(.vertical, DS.s1)
            Divider()
        }
        .background(Color(nsColor: .windowBackgroundColor))
    }
}

extension Notice {
    var spokenText: String {
        kind == .warning ? "Warning. \(text)" : text
    }
}
