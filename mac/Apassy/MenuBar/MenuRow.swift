import ApassyMacKit
import SwiftUI

struct MenuRow<Label: View>: View {
    let action: () -> Void
    @ViewBuilder let label: () -> Label

    @Environment(\.isEnabled) private var isEnabled
    @State private var hovered = false

    var body: some View {
        Button(action: action) {
            label()
                .foregroundStyle(R9.fg)
                .padding(.horizontal, DS.s2)
                .frame(maxWidth: .infinity, minHeight: 28, alignment: .leading)
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .background(
            hovered && isEnabled ? R9.raised : .clear,
            in: RoundedRectangle(cornerRadius: DS.rLg, style: .continuous)
        )
        .onHover { hovered = $0 }
    }
}
