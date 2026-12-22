import ApassyMacKit
import SwiftUI

/// The line between two rows of the detail card. Each row draws its own line above it, so a row
/// that is not there leaves no line behind.
struct R9DetailDivider: View {
    var body: some View {
        Rectangle().fill(R9.stroke).frame(height: 1)
            .padding(.horizontal, R9.inset)
            .accessibilityHidden(true)
    }
}

/// A row of the detail card: the line above, the margin, and the minimum height.
struct R9DetailRow<Content: View>: View {
    @ViewBuilder let content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            R9DetailDivider()
            content
                .padding(.horizontal, R9.inset)
                .padding(.vertical, DS.s2)
                .frame(maxWidth: .infinity, minHeight: R9.rowHeight, alignment: .leading)
        }
    }
}

/// A field of a structured item, in the order of the card.
struct R9DetailEntry: Identifiable {
    enum Content {
        case secret(R9DetailSecret)
        /// A visible value as the owner reads it, and whether its date is over.
        case value(label: String, text: String, expiry: R9TemplateExpiry)
        /// A visible detail that is not a field of the type.
        case custom(Detail)
    }

    /// The name of the field in the core.
    let id: String
    let content: Content

    /// Each field once: what identifies the item, its main field, the other fields of the type, and
    /// then the custom details. Fields without a value are left out.
    ///
    /// A detail is a field of the type only if its label and its protection are those of the type.
    /// The contents of a file are not in the list: they are encoded, and `R9DetailFileActions` has them.
    static func all(of item: ItemDetails, template: R9Template) -> [R9DetailEntry] {
        var details = item.details
        var secrets = R9DetailSecret.all(of: item)

        func takeSecret(_ name: String) -> R9DetailEntry? {
            guard let index = secrets.firstIndex(where: { $0.id == name }) else { return nil }
            return R9DetailEntry(id: name, content: .secret(secrets.remove(at: index)))
        }
        func takeDetail(_ field: R9TemplateField) -> Detail? {
            guard let index = details.firstIndex(where: {
                $0.label == field.label && $0.hidden == field.hidden && !$0.totp
            }) else { return nil }
            return details.remove(at: index)
        }
        func take(_ field: R9TemplateField) -> R9DetailEntry? {
            guard let detail = takeDetail(field) else { return nil }
            if field.hidden { return takeSecret(detail.name) }
            guard let value = detail.value, !value.isEmpty else { return nil }
            let expiry = [.month, .expiry].contains(field.format) ? R9TemplateExpiry(value) : .missing
            return R9DetailEntry(id: detail.name, content: .value(
                label: field.label, text: field.display(value), expiry: expiry
            ))
        }

        let leading = leadingLabels(template)
        var first = template.fields.filter { leading.contains($0.label) }.compactMap { take($0) }
        // The issuer and the network of a card share a row.
        if template == .card, first.count == 2,
            case .value(let label, let issuer, _) = first[0].content,
            case .value(_, let network, _) = first[1].content {
            first = [R9DetailEntry(id: first[0].id, content: .value(
                label: label, text: "\(issuer) · \(network)", expiry: .missing
            ))]
        }
        let main = takeSecret(template.mainName)
        let rest = template.fields.filter { !leading.contains($0.label) }.compactMap { take($0) }
        let custom = details.compactMap { detail -> R9DetailEntry? in
            if detail.hidden || detail.totp { return takeSecret(detail.name) }
            guard detail.value?.isEmpty == false else { return nil }
            return R9DetailEntry(id: detail.name, content: .custom(detail))
        }
        var entries = first
        if let main, template != .file { entries.append(main) }
        entries += rest
        entries += custom
        entries += secrets.map { R9DetailEntry(id: $0.id, content: .secret($0)) }
        return entries
    }

    /// The visible fields above the main one.
    private static func leadingLabels(_ template: R9Template) -> Set<String> {
        switch template {
        case .card: ["Issuer", "Network"]
        case .bank: ["Bank", "Currency"]
        case .file: [R9TemplateFile.formatLabel, R9TemplateFile.sizeLabel]
        case .identity: ["Document type"]
        case .wifi: ["Network name", "Security"]
        case .note: []
        }
    }
}

/// A name and a value that is not secret. A long value goes below its name.
struct R9DetailValueRow: View {
    let label: String
    let value: String
    var mono = false
    var multiline = false
    /// A date that is over or ends soon gets a word next to it, not only a color.
    var expiry = R9TemplateExpiry.missing

    var body: some View {
        R9DetailRow {
            if multiline {
                stacked
            } else {
                ViewThatFits(in: .horizontal) {
                    HStack(alignment: .firstTextBaseline, spacing: DS.s3) {
                        name
                        Spacer(minLength: DS.s3)
                        status
                        text.fixedSize()
                    }
                    stacked
                }
            }
        }
    }

    private var stacked: some View {
        VStack(alignment: .leading, spacing: DS.s1) {
            name
            text.fixedSize(horizontal: false, vertical: true)
            status
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private var name: some View {
        Text(verbatim: label).font(.system(size: 14)).foregroundStyle(R9.fg)
    }

    /// "No expiry" is already the value of its row.
    @ViewBuilder private var status: some View {
        if expiry == .soon || expiry == .expired, let note = expiry.note {
            Text(verbatim: note)
                .font(.system(size: 13))
                .foregroundStyle(expiry == .expired ? R9.bad : R9.warn)
                .fixedSize()
        }
    }

    private var text: some View {
        Text(verbatim: value)
            .font(mono ? .system(size: 13, design: .monospaced) : .system(size: 14))
            .foregroundStyle(R9.mut)
            .textSelection(.enabled)
    }
}

/// The icon, the name, and the value of a row that opens something.
struct R9DetailLinkLabel: View {
    let icon: String
    let title: String
    var subtitle = ""
    var value = ""
    /// Nil for a row that opens a menu.
    var isExpanded: Bool?

    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        HStack(spacing: DS.s3) {
            Icon(name: icon).foregroundStyle(R9.mut)
            VStack(alignment: .leading, spacing: DS.s0_5) {
                Text(verbatim: title).font(.system(size: 14)).foregroundStyle(R9.fg)
                if !subtitle.isEmpty {
                    Text(verbatim: subtitle).font(.system(size: 13)).foregroundStyle(R9.mut)
                }
            }
            Spacer(minLength: DS.s3)
            if !value.isEmpty {
                Text(verbatim: value)
                    .font(.system(size: 14))
                    .foregroundStyle(R9.mut)
                    .lineLimit(2)
                    .multilineTextAlignment(.trailing)
                    .help(value)
            }
            Icon(name: "chevron-right", size: DS.signifier)
                .foregroundStyle(R9.mut)
                .rotationEffect(.degrees(isExpanded == true ? 90 : 0))
                .animation(reduceMotion ? nil : .easeOut(duration: 0.15), value: isExpanded)
        }
        .contentShape(Rectangle())
    }
}

/// A row that shows more rows below it.
struct R9DetailDisclosure<Content: View>: View {
    let icon: String
    let title: String
    var subtitle = ""
    var value = ""
    @Binding var isExpanded: Bool
    @ViewBuilder let content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            R9DetailRow {
                Button { isExpanded.toggle() } label: {
                    R9DetailLinkLabel(
                        icon: icon, title: title, subtitle: subtitle, value: value, isExpanded: isExpanded
                    )
                }
                .buttonStyle(.plain)
                .accessibilityValue(isExpanded ? "Expanded" : "Collapsed")
            }
            if isExpanded {
                VStack(alignment: .leading, spacing: DS.s3) { content }
                    .labeledContentStyle(R9DetailPairStyle())
                    .padding(.leading, R9.inset + DS.icon + DS.s3)
                    .padding(.trailing, R9.inset)
                    .padding(.bottom, DS.s4)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
    }
}

/// A `LabeledContent` across the full width: outside a `Form` the system style keeps the value next
/// to the name.
struct R9DetailPairStyle: LabeledContentStyle {
    func makeBody(configuration: Configuration) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: DS.s3) {
            VStack(alignment: .leading, spacing: DS.s0_5) { configuration.label }
            Spacer(minLength: DS.s3)
            configuration.content
                .foregroundStyle(R9.mut)
                .multilineTextAlignment(.trailing)
        }
    }
}

/// The quiet actions at the end of the card: text in the link color, without an outline.
struct R9DetailQuietButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        QuietButton(configuration: configuration)
    }

    private struct QuietButton: View {
        let configuration: ButtonStyleConfiguration
        @Environment(\.isEnabled) private var isEnabled
        @State private var isHovered = false

        var body: some View {
            let shape = RoundedRectangle(cornerRadius: DS.rLg, style: .continuous)
            configuration.label
                .font(.system(size: 14))
                .foregroundStyle(configuration.role == .destructive ? R9.bad : R9.link)
                .padding(.horizontal, DS.s2)
                .frame(minHeight: R9.buttonHeight)
                .background(shape.fill(isEnabled && (isHovered || configuration.isPressed) ? R9.raised : .clear))
                .opacity(isEnabled ? 1 : 0.55)
                .contentShape([.interaction, .focusEffect], shape)
                .onHover { isHovered = $0 }
        }
    }
}
