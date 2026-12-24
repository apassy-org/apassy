import SwiftUI

extension EnvironmentValues {
    /// The surface below the rows: `R9.bg` on a screen, `R9.panel` in a sheet.
    @Entry var r9Surface: Color = R9.bg
}

/// A form or a list of settings with the look of R9: one surface, rows of 56 points from edge to
/// edge with a margin of 20, a line between them, and quiet headers. No card around a group.
struct R9Form<Content: View>: View {
    private let content: Content
    @Environment(\.r9Surface) private var surface

    init(@ViewBuilder content: () -> Content) {
        self.content = content()
    }

    var body: some View {
        Form {
            Group { content }
                .listRowBackground(surface)
                .listRowSeparatorTint(R9.stroke)
                .listRowInsets(.horizontal, R9.inset)
        }
        .r9FormLook()
    }
}

/// `R9Form` for the places that need a selection or an edit mode of their own: put it on a `List`.
private struct R9FormLook: ViewModifier {
    @Environment(\.r9Surface) private var surface

    func body(content: Content) -> some View {
        content
            .listStyle(.grouped)
            .scrollContentBackground(.hidden)
            // The rows bring their own margin of 20, and the system adds one more around a form.
            .contentMargins(.horizontal, 0, for: .scrollContent)
            .contentMargins(.top, 8, for: .scrollContent)
            .environment(\.defaultMinListRowHeight, R9.rowHeight)
            .background(surface)
            .tint(R9.link)
    }
}

private struct R9SurfaceRow: ViewModifier {
    @Environment(\.r9Surface) private var surface

    func body(content: Content) -> some View {
        content
            .listRowInsets(EdgeInsets(top: 8, leading: R9.inset, bottom: 8, trailing: R9.inset))
            .listRowBackground(surface)
            .listRowSeparatorTint(R9.stroke)
            .alignmentGuide(.listRowSeparatorLeading) { _ in 0 }
            .alignmentGuide(.listRowSeparatorTrailing) { $0.width }
    }
}

private struct R9SurfaceBackground: ViewModifier {
    @Environment(\.r9Surface) private var surface

    func body(content: Content) -> some View { content.background(surface) }
}

/// The bar with the main action below a sheet: a line, then the button.
private struct R9Footer<Bar: View>: ViewModifier {
    let bar: Bar
    @Environment(\.r9Surface) private var surface

    func body(content: Content) -> some View {
        content.safeAreaInset(edge: .bottom, spacing: 0) {
            VStack(spacing: 0) {
                Rectangle().fill(R9.stroke).frame(height: 1)
                bar
                    .padding(.horizontal, R9.inset)
                    .padding(.top, 12)
                    .padding(.bottom, 8)
            }
            .background(surface)
        }
    }
}

extension View {
    func r9FormLook() -> some View { modifier(R9FormLook()) }

    /// A row of a list with full-width lines, on the surface of its screen.
    func r9SurfaceRow() -> some View { modifier(R9SurfaceRow()) }

    func r9SurfaceBackground() -> some View { modifier(R9SurfaceBackground()) }

    /// The line of the design between the bar and the content of a screen. In a sheet it has the full width.
    func r9BarLine(inset: CGFloat = R9.inset) -> some View {
        safeAreaInset(edge: .top, spacing: 0) {
            Rectangle().fill(R9.stroke).frame(height: 1).padding(.horizontal, inset).accessibilityHidden(true)
        }
    }

    func r9Footer<Bar: View>(@ViewBuilder _ bar: () -> Bar) -> some View { modifier(R9Footer(bar: bar())) }

    /// The content of a sheet: the panel surface, the corners of the design, and its colors.
    func r9Sheet() -> some View {
        environment(\.r9Surface, R9.panel)
            .tint(R9.link)
            .presentationBackground(R9.panel)
            .presentationCornerRadius(R9.sheetRadius)
    }
}

extension Section where Parent == R9SectionHeader, Content: View, Footer == EmptyView {
    /// A group with the header of R9.
    @MainActor init(r9 title: String, @ViewBuilder content: () -> Content) {
        self.init(content: content, header: { R9SectionHeader(title) })
    }
}

/// Close, at the right of the title of a sheet.
struct R9CloseButton: ToolbarContent {
    var label = "Close"
    let action: () -> Void

    var body: some ToolbarContent {
        ToolbarItem(placement: .topBarTrailing) {
            Button(action: action) {
                Image(systemName: "xmark")
                    .font(.system(size: 13, weight: .medium))
                    .foregroundStyle(R9.mut)
                    .frame(minWidth: 44, minHeight: 44)
                    .contentShape(.rect)
            }
            .accessibilityLabel(label)
        }
        .sharedBackgroundVisibility(.hidden)
    }
}

/// Back, at the left of the title of a sheet, in the look of `R9CloseButton`.
struct R9BackButton: View {
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            Image(systemName: "chevron.backward")
                .font(.system(size: 13, weight: .semibold))
                .foregroundStyle(R9.mut)
                .frame(minWidth: 44, minHeight: 44)
                .contentShape(.rect)
        }
        .accessibilityLabel("Back")
    }
}

/// Two or more choices side by side, as large as the design has them.
struct R9Segments<Value: Hashable>: View {
    struct Option: Identifiable {
        let value: Value
        let title: String
        var symbol: String?
        var identifier: String?
        /// Why nobody can choose it, for example "Locked". VoiceOver reads it after the title.
        var spoken: String?

        var id: Value { value }
    }

    enum Look {
        /// The selected choice is a raised tile: People and Link.
        case raised
        /// The selected choice has the selection color: the vaults of Move.
        case selection
    }

    let options: [Option]
    let selection: Value?
    var look = Look.raised
    let select: (Value) -> Void
    @Environment(\.dynamicTypeSize) private var typeSize
    @ScaledMetric(relativeTo: .subheadline) private var textSize: CGFloat = 15.5

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: 11, style: .continuous)
        let layout =
            typeSize.isAccessibilitySize || options.count > 4
            ? AnyLayout(VStackLayout(spacing: 0)) : AnyLayout(HStackLayout(spacing: 0))
        layout {
            ForEach(options) { option in segment(option) }
        }
        .padding(3)
        .background(R9.panel, in: shape)
        .overlay { shape.strokeBorder(look == .raised ? R9.stroke : R9.edge, lineWidth: 1).allowsHitTesting(false) }
        .accessibilityElement(children: .contain)
    }

    private func segment(_ option: Option) -> some View {
        let isSelected = option.value == selection
        return Button {
            select(option.value)
        } label: {
            HStack(spacing: 8) {
                if let symbol = option.symbol {
                    Image(systemName: symbol).font(.system(size: 14)).accessibilityHidden(true)
                }
                Text(verbatim: option.title).lineLimit(typeSize.isAccessibilitySize ? nil : 1)
            }
            .font(.system(size: textSize, weight: .medium))
            .foregroundStyle(ink(option, isSelected: isSelected))
            .padding(.horizontal, 6)
            .frame(maxWidth: .infinity, minHeight: 40)
            .background { background(isSelected) }
            // The target is 44 points high with the margin of the group.
            .contentShape(Rectangle().inset(by: -3))
        }
        .buttonStyle(.borderless)
        .disabled(option.spoken != nil)
        .accessibilityLabel([option.title, option.spoken].compactMap { $0 }.joined(separator: ", "))
        .accessibilityIdentifier(option.identifier ?? "")
        .accessibilityAddTraits(isSelected ? .isSelected : [])
    }

    private func ink(_ option: Option, isSelected: Bool) -> Color {
        if isSelected { return look == .raised ? R9.fg : R9.link }
        return look == .raised || option.spoken != nil ? R9.mut : R9.fg
    }

    @ViewBuilder
    private func background(_ isSelected: Bool) -> some View {
        if isSelected {
            let shape = RoundedRectangle(cornerRadius: 9, style: .continuous)
            if look == .raised {
                shape.fill(R9.raised).overlay { shape.strokeBorder(R9.edge, lineWidth: 1) }
            } else {
                shape.fill(R9.selection)
            }
        }
    }
}

/// The symbol at the start of a row, in a column of one width.
struct R9RowIcon: View {
    let symbol: String
    var color = R9.mut
    /// Between the icon and the name of the row.
    static let spacing: CGFloat = 9
    @ScaledMetric(relativeTo: .body) private var size: CGFloat = 14.5
    @ScaledMetric(relativeTo: .body) private var column: CGFloat = 18

    init(_ symbol: String, color: Color = R9.mut) {
        self.symbol = symbol
        self.color = color
    }

    var body: some View {
        Image(systemName: symbol)
            .font(.system(size: size))
            .foregroundStyle(color)
            // One width for all: "person.2" is wider than the others, and the names stay in one line.
            .frame(width: column)
            .accessibilityHidden(true)
    }
}

/// The arrow of the design at the end of a row: small, in the middle of 16 points.
struct R9Arrow: View {
    var isExpanded = false
    @ScaledMetric(relativeTo: .body) private var size: CGFloat = 10.5
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        Image(systemName: "chevron.forward")
            .font(.system(size: size, weight: .semibold))
            .foregroundStyle(R9.mut)
            .rotationEffect(.degrees(isExpanded ? 90 : 0))
            .animation(reduceMotion ? nil : .easeOut(duration: 0.15), value: isExpanded)
            .frame(minWidth: 16)
            .accessibilityHidden(true)
    }
}

/// The symbol and the text of a button. In a list row, `Label` gives the symbol a size of its own.
struct R9ButtonLabel: View {
    let title: String
    let symbol: String
    @ScaledMetric(relativeTo: .body) private var size: CGFloat = 13

    init(_ title: String, symbol: String) {
        self.title = title
        self.symbol = symbol
    }

    var body: some View {
        HStack(spacing: 8) {
            Image(systemName: symbol).font(.system(size: size, weight: .medium)).accessibilityHidden(true)
            Text(verbatim: title)
        }
    }
}

/// The content of a link in a list with the arrow of the design: the one of the system is much darker.
/// The link needs `navigationLinkIndicatorVisibility(.hidden)`.
struct R9LinkLabel<Content: View>: View {
    @ViewBuilder let content: () -> Content

    var body: some View {
        HStack(spacing: 8) {
            content().frame(maxWidth: .infinity, alignment: .leading)
            R9Arrow()
        }
    }
}

/// A disclosure group with the arrow of the design: the style of the system ignores its tint.
struct R9DisclosureStyle: DisclosureGroupStyle {
    func makeBody(configuration: Configuration) -> some View { Look(configuration: configuration) }

    private struct Look: View {
        let configuration: DisclosureGroupStyleConfiguration
        @Environment(\.accessibilityReduceMotion) private var reduceMotion

        var body: some View {
            VStack(spacing: 0) {
                Button {
                    withAnimation(reduceMotion ? nil : .snappy) { configuration.isExpanded.toggle() }
                } label: {
                    HStack(spacing: 8) {
                        configuration.label.frame(maxWidth: .infinity, alignment: .leading)
                        R9Arrow(isExpanded: configuration.isExpanded)
                    }
                    .contentShape(.rect)
                }
                .buttonStyle(.plain)
                .accessibilityValue(configuration.isExpanded ? "Expanded" : "Collapsed")
                if configuration.isExpanded { configuration.content }
            }
        }
    }
}

/// A short action in a row or below an empty state: "Unlock", "Try again".
struct R9SmallButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View { Look(configuration: configuration) }

    private struct Look: View {
        let configuration: ButtonStyleConfiguration
        @Environment(\.isEnabled) private var isEnabled

        var body: some View {
            let shape = RoundedRectangle(cornerRadius: 10, style: .continuous)
            configuration.label
                .font(.subheadline.weight(.medium))
                .foregroundStyle(configuration.role == .destructive ? R9.bad : R9.fg)
                .padding(.horizontal, 14)
                .frame(minHeight: 36)
                .background(R9.raised, in: shape)
                .overlay { shape.strokeBorder(R9.edge, lineWidth: 1) }
                .opacity(isEnabled ? (configuration.isPressed ? 0.6 : 1) : 0.45)
                .frame(minHeight: 44)
                .contentShape(.rect)
        }
    }
}
