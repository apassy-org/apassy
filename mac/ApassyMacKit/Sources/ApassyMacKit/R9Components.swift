import AppKit
import SwiftUI

/// The object that a card is about: a 40 pt icon, a name, and a short description.
///
/// It has the vertical space of the design and no horizontal margin, and it takes only the width
/// that it needs. Put a status or a button after it with a `Spacer`.
public struct R9Identity: View {
    private let symbol: String
    private let title: String
    private let subtitle: String

    @Environment(\.dynamicTypeSize) private var typeSize
    @ScaledMetric(relativeTo: .headline) private var titleSize: CGFloat = 16
    @ScaledMetric(relativeTo: .subheadline) private var subtitleSize: CGFloat = 13
    @ScaledMetric(relativeTo: .headline) private var tileSize: CGFloat = 40

    /// `symbol` is the name of an icon in the assets of this package, or else of an SF Symbol. The
    /// icon is decorative: VoiceOver reads the title and the subtitle.
    public init(symbol: String, title: String, subtitle: String) {
        self.symbol = symbol
        self.title = title
        self.subtitle = subtitle
    }

    public var body: some View {
        let layout = typeSize.isAccessibilitySize
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: 8))
            : AnyLayout(HStackLayout(alignment: .center, spacing: 12))
        layout {
            tile
            VStack(alignment: .leading, spacing: 2) {
                Text(verbatim: title)
                    .font(.system(size: titleSize, weight: .semibold))
                    .foregroundStyle(R9.fg)
                if !subtitle.isEmpty {
                    Text(verbatim: subtitle)
                        .font(.system(size: subtitleSize))
                        .foregroundStyle(R9.mut)
                }
            }
            .multilineTextAlignment(.leading)
            .fixedSize(horizontal: false, vertical: true)
        }
        .padding(.vertical, 12)
        .accessibilityElement(children: .combine)
    }

    private var tile: some View {
        // The icon grows with the text, but it must leave room for the name.
        let size = min(tileSize, 64)
        return RoundedRectangle(cornerRadius: size / 4, style: .continuous)
            .fill(R9.raised)
            .frame(width: size, height: size)
            .overlay { icon(size: size * 0.55) }
            .foregroundStyle(R9.mut)
            .accessibilityHidden(true)
    }

    @ViewBuilder private func icon(size: CGFloat) -> some View {
        if Bundle.module.image(forResource: symbol) != nil {
            Icon(name: symbol, size: size)
        } else {
            Image(systemName: symbol).font(.system(size: size * 0.9))
        }
    }
}

/// The name of a group of rows. VoiceOver reads it as a heading.
public struct R9SectionHeader: View {
    private let title: String

    @ScaledMetric(relativeTo: .subheadline) private var size: CGFloat = 13

    public init(_ title: String) {
        self.title = title
    }

    public var body: some View {
        Text(verbatim: title)
            .font(.system(size: size))
            .foregroundStyle(R9.mut)
            .fixedSize(horizontal: false, vertical: true)
            .frame(maxWidth: .infinity, alignment: .leading)
            .accessibilityAddTraits(.isHeader)
    }
}

/// The surface of a card: panel color, outline, and rounded corners. The content has no margin, so
/// a divider or a selected row can go from edge to edge; use `R9.inset` for the text.
public struct R9Card<Content: View>: View {
    private let content: Content

    @Environment(\.colorSchemeContrast) private var contrast

    public init(@ViewBuilder content: () -> Content) {
        self.content = content()
    }

    public var body: some View {
        let shape = RoundedRectangle(cornerRadius: R9.radius, style: .continuous)
        VStack(alignment: .leading, spacing: 0) { content }
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(R9.panel)
            .clipShape(shape)
            .overlay {
                shape.strokeBorder(contrast == .increased ? R9.mut : R9.edge, lineWidth: 1)
                    .allowsHitTesting(false)
            }
            .accessibilityElement(children: .contain)
    }
}

/// The one main action of a card. A button with the `.destructive` role gets the danger colors.
///
/// The style sets no keyboard shortcut: Return must not approve a request unless the view adds
/// `.keyboardShortcut(.defaultAction)` itself.
public struct R9PrimaryButtonStyle: ButtonStyle {
    public init() {}

    public func makeBody(configuration: Configuration) -> some View {
        R9ButtonBody(configuration: configuration, primary: true)
    }
}

/// Any other action of a card, such as Deny or Cancel. A button with the `.destructive` role gets
/// red text.
public struct R9SecondaryButtonStyle: ButtonStyle {
    public init() {}

    public func makeBody(configuration: Configuration) -> some View {
        R9ButtonBody(configuration: configuration, primary: false)
    }
}

private struct R9ButtonBody: View {
    private let configuration: ButtonStyleConfiguration
    private let primary: Bool

    @Environment(\.isEnabled) private var isEnabled
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @ScaledMetric(relativeTo: .headline) private var textSize: CGFloat = 14
    @State private var isHovered = false

    init(configuration: ButtonStyleConfiguration, primary: Bool) {
        self.configuration = configuration
        self.primary = primary
    }

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: 9, style: .continuous)
        configuration.label
            .font(.system(size: textSize, weight: .semibold))
            .multilineTextAlignment(.center)
            .foregroundStyle(ink)
            .padding(.horizontal, 16)
            .padding(.vertical, 6)
            .frame(minHeight: R9.buttonHeight)
            .background {
                shape.fill(fill)
                // Darker, not lighter: white text on the blue keeps its contrast.
                shape.fill(Color.black.opacity(shade))
            }
            .overlay {
                if let border { shape.strokeBorder(border, lineWidth: 1) }
            }
            .opacity(isEnabled ? 1 : 0.55)
            .contentShape([.interaction, .focusEffect], shape)
            .animation(reduceMotion ? nil : .easeOut(duration: 0.12), value: configuration.isPressed)
            .onHover { isHovered = $0 }
    }

    private var destructive: Bool { configuration.role == .destructive }

    private var ink: Color {
        if destructive { return R9.bad }
        return primary ? .white : R9.fg
    }

    private var fill: Color {
        if primary { return destructive ? R9.dangerBg : R9.blue }
        return isEnabled && (isHovered || configuration.isPressed) ? R9.raised : R9.panel
    }

    private var border: Color? {
        if primary { return destructive ? R9.bad : nil }
        return contrast == .increased ? R9.mut : R9.edge
    }

    private var shade: Double {
        guard isEnabled else { return 0 }
        if configuration.isPressed { return primary ? 0.18 : 0.08 }
        if isHovered, primary { return 0.08 }
        return 0
    }
}

#if DEBUG
#Preview("R9 · Light") {
    R9ComponentsPreview().preferredColorScheme(.light)
}

#Preview("R9 · Dark") {
    R9ComponentsPreview().preferredColorScheme(.dark)
}

private struct R9ComponentsPreview: View {
    var body: some View {
        R9Card {
            R9Identity(symbol: "key-round", title: "Stripe · Payments", subtitle: "API key · Production")
                .padding(.horizontal, R9.inset)
            Rectangle().fill(R9.stroke).frame(height: 1)
            R9SectionHeader("Destination folder")
                .padding(.horizontal, R9.inset)
                .padding(.vertical, 12)
            HStack(spacing: 8) {
                Button("Cancel") {}.buttonStyle(R9SecondaryButtonStyle())
                Button("Move") {}.buttonStyle(R9PrimaryButtonStyle())
            }
            .padding(.horizontal, R9.inset)
            .padding(.bottom, 12)
        }
        .padding(R9.inset)
        .background(R9.bg)
    }
}
#endif
