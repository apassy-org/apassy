import SwiftUI

// The parts that every area of the main window draws the same way: the header of a
// detail, its tags, and the production mark.

/// The header of a detail (a credential, a decision, an agent): the tile, the title, and
/// the line under it, as the header of the first section of a grouped form.
struct PageHeader<Mark: View, Line: View>: View {
    let title: String
    @ViewBuilder let mark: Mark
    @ViewBuilder let line: Line

    var body: some View {
        HStack(alignment: .center, spacing: 14) {
            mark
            VStack(alignment: .leading, spacing: 3) {
                Text(title)
                    .font(.title2.weight(.semibold))
                    .foregroundStyle(.primary)
                    .fixedSize(horizontal: false, vertical: true)
                    .textSelection(.enabled)
                HStack(spacing: 0) { line }
                    .foregroundStyle(.secondary)
            }
            Spacer(minLength: 0)
        }
        .textCase(nil)
        .padding(.bottom, 6)
    }
}

/// A small label in a capsule: "Archived", "Remote", "Always Ask".
struct TagLabel: View {
    let text: String

    var body: some View {
        Text(text)
            .font(.caption.weight(.medium))
            .foregroundStyle(.secondary)
            .padding(.horizontal, 7)
            .padding(.vertical, 2)
            .background(.quaternary, in: Capsule())
    }
}

/// "Production" with its mark: red, and never by color only. `compact` (a row of a list)
/// draws the mark alone; VoiceOver and the tooltip still say the word.
struct ProductionLabel: View {
    var compact = false

    var body: some View {
        Label("Production", systemImage: "exclamationmark.triangle.fill")
            .labelStyle(ProductionStyle(compact: compact))
            .font(compact ? .caption : .callout.weight(.medium))
            .foregroundStyle(.red)
            .help("Production credential")
            .accessibilityElement(children: .ignore)
            .accessibilityLabel("Production")
    }
}

private struct ProductionStyle: LabelStyle {
    let compact: Bool

    func makeBody(configuration: Configuration) -> some View {
        HStack(spacing: 3) {
            configuration.icon
            if !compact { configuration.title }
        }
    }
}

/// The toolbar item of a detail column with no action of its own: with an item there,
/// macOS keeps the list column's buttons over the list instead of moving them over the
/// detail. Nothing to see or to click: no glass behind it on macOS 26 and later.
struct ToolbarPlaceholder: ToolbarContent {
    var body: some ToolbarContent {
        #if compiler(>=6.2)
        if #available(macOS 26, *) {
            item.sharedBackgroundVisibility(.hidden)
        } else {
            item
        }
        #else
        item
        #endif
    }

    private var item: some ToolbarContent {
        ToolbarItem(placement: .primaryAction) {
            Color.clear
                .frame(width: 1, height: 1)
                .accessibilityHidden(true)
        }
    }
}

extension View {
    /// Escape runs `close`, for a sheet whose only way out is Done or Close: an invisible
    /// button with the cancel shortcut, as the Cancel of other sheets. Only for a `close`
    /// that changes nothing; a sheet with Cancel has its own.
    func closesOnEscape(_ close: @escaping () -> Void) -> some View {
        background {
            Button("Close", action: close)
                .keyboardShortcut(.cancelAction)
                .opacity(0)
                .allowsHitTesting(false)
                .accessibilityHidden(true)
        }
    }
}

/// The label of a toolbar's Filter menu. The toolbar's glass is the button's border, so the
/// symbol has no circle (HIG, Toolbars); an active filter tints the symbol.
struct FilterLabel: View {
    let active: Bool

    var body: some View {
        Label {
            Text("Filter")
        } icon: {
            Image(systemName: "line.3.horizontal.decrease")
                .foregroundStyle(active ? Color.accentColor : Color.primary)
        }
        .accessibilityValue(active ? "On" : "Off")
    }
}
