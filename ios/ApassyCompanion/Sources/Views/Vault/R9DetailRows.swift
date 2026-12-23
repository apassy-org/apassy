import ApassyVaultKit
import SwiftUI

extension View {
    /// A row of the item screen: the full width, the margin of a card, and a line across it. The
    /// screen is one surface, so a row has no card of its own.
    func r9DetailRow() -> some View {
        listRowInsets(EdgeInsets(top: 8, leading: R9.inset, bottom: 8, trailing: R9.inset))
            .listRowBackground(R9.bg)
            .listRowSeparatorTint(R9.stroke)
            .alignmentGuide(.listRowSeparatorLeading) { _ in 0 }
            .alignmentGuide(.listRowSeparatorTrailing) { $0.width }
    }
}

/// The identity of the item and its status: the environment, then Passkey, Archived, and Favorite.
struct R9DetailHeader: View {
    let detail: ItemDetail
    let vaultName: String?
    let isFavorite: Bool
    @Environment(\.dynamicTypeSize) private var typeSize
    @ScaledMetric(relativeTo: .headline) private var titleSize: CGFloat = 16
    @ScaledMetric(relativeTo: .subheadline) private var subtitleSize: CGFloat = 14

    /// `ProviderTile` is 38 pt wide; the tile of an identity is 40 pt.
    private static let tileScale: CGFloat = 40 / 38

    var body: some View {
        let layout =
            typeSize.isAccessibilitySize
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: 8))
            : AnyLayout(HStackLayout(alignment: .center, spacing: 12))
        layout {
            if let template = detail.template {
                R9DetailTemplateTile(symbol: template.symbol)
            } else {
                ProviderTile(detail.row, scale: Self.tileScale)
            }
            VStack(alignment: .leading, spacing: 2) {
                Text(verbatim: detail.row.title)
                    .font(.system(size: titleSize, weight: .semibold))
                    .foregroundStyle(R9.fg)
                Text(verbatim: subtitle)
                    .font(.system(size: subtitleSize))
                    .foregroundStyle(R9.mut)
            }
            .fixedSize(horizontal: false, vertical: true)
            .frame(maxWidth: .infinity, alignment: .leading)
            if let environment = CredentialLooks.environmentCap(detail) {
                HStack(spacing: 6) {
                    if environment.red {
                        Circle().fill(R9.warn).frame(width: 6, height: 6)
                    }
                    Text(verbatim: environment.label)
                }
                .font(.system(size: subtitleSize))
                .foregroundStyle(environment.red ? R9.warn : R9.mut)
                .fixedSize()
            }
        }
        .padding(.vertical, 4)
        .accessibilityElement(children: .combine)
        .accessibilityAddTraits(.isHeader)
    }

    private var subtitle: String {
        var parts = [vaultName ?? ""]
        if let template = detail.template {
            parts += [detail.row.provider ?? "", template.marker]
        } else {
            parts.append(CredentialLooks.headerLine(detail.row))
        }
        if detail.row.hasPasskey || detail.passkey != nil { parts.append("Passkey") }
        if detail.row.archived { parts.append("Archived") }
        if isFavorite { parts.append("Favorite") }
        return parts.filter { !$0.isEmpty }.joined(separator: " · ")
    }
}

/// The tile of a structured item, as the one of `R9Identity`.
private struct R9DetailTemplateTile: View {
    let symbol: String
    @ScaledMetric(relativeTo: .body) private var size: CGFloat = 40

    var body: some View {
        RoundedRectangle(cornerRadius: size / 4, style: .continuous)
            .fill(R9.raised)
            .frame(width: size, height: size)
            .overlay { Image(systemName: symbol).font(.system(size: size * 0.46, weight: .medium)) }
            .foregroundStyle(R9.mut)
            .accessibilityHidden(true)
    }
}

/// The icon, the name, and the value of a row that opens something.
struct R9DetailLinkLabel: View {
    let symbol: String
    let title: String
    var subtitle = ""
    var value = ""
    /// Nil for a row that opens a menu or a sheet.
    var isExpanded: Bool?
    @Environment(\.dynamicTypeSize) private var typeSize
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: symbol)
                .foregroundStyle(R9.mut)
                .frame(minWidth: 24)
                .accessibilityHidden(true)
            let layout =
                typeSize.isAccessibilitySize
                ? AnyLayout(VStackLayout(alignment: .leading, spacing: 4))
                : AnyLayout(HStackLayout(alignment: .center, spacing: 12))
            layout {
                VStack(alignment: .leading, spacing: 2) {
                    Text(verbatim: title).foregroundStyle(R9.fg)
                    if !subtitle.isEmpty {
                        Text(verbatim: subtitle).font(.subheadline).foregroundStyle(R9.mut)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                if !value.isEmpty {
                    Text(verbatim: value)
                        .font(.subheadline)
                        .foregroundStyle(R9.mut)
                        .multilineTextAlignment(typeSize.isAccessibilitySize ? .leading : .trailing)
                }
            }
            Image(systemName: "chevron.forward")
                .font(.footnote.weight(.semibold))
                .foregroundStyle(R9.mut)
                .rotationEffect(.degrees(isExpanded == true ? 90 : 0))
                .animation(reduceMotion ? nil : .easeOut(duration: 0.15), value: isExpanded)
                .accessibilityHidden(true)
        }
        .frame(minHeight: 40)
        .contentShape(.rect)
    }
}

/// A row that shows more rows below it. The rows come after it in the list, so they keep the full
/// width.
struct R9DetailDisclosureRow: View {
    let symbol: String
    let title: String
    var subtitle = ""
    @Binding var isExpanded: Bool

    var body: some View {
        Button {
            isExpanded.toggle()
        } label: {
            R9DetailLinkLabel(symbol: symbol, title: title, subtitle: subtitle, isExpanded: isExpanded)
        }
        .buttonStyle(.plain)
        .accessibilityValue(isExpanded ? "Expanded" : "Collapsed")
    }
}

/// An icon button of a field, with a target of 44 pt. The label names the field.
struct R9DetailIconButton: View {
    let symbol: String
    let label: String
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            Image(systemName: symbol)
                .foregroundStyle(R9.link)
                .frame(minWidth: 44, minHeight: 44)
                .contentShape(.rect)
        }
        // In a list row, a button without a style of its own takes the taps of the whole row.
        .buttonStyle(.borderless)
        .accessibilityLabel(label)
    }
}

/// How the screen names the fields of an item.
struct R9DetailFields {
    let detail: ItemDetail
    let rows: [ItemDetailRow]

    init(detail: ItemDetail) {
        self.detail = detail
        rows = detail.detailRows
    }

    /// The variable of the item, when it has exactly one secret to belong to. With more secrets the
    /// core does not say which one the variable gets: the screen then shows it as a row.
    func variable(of field: FieldView) -> String? {
        guard let name = detail.envName, !name.isEmpty, field.id == onlySecret else { return nil }
        return name
    }

    /// The variable that no field shows.
    var looseVariable: String? {
        guard let name = detail.envName, !name.isEmpty, onlySecret == nil else { return nil }
        return name
    }

    /// Tells apart a custom field that has the label of another field.
    func note(of field: FieldView) -> String? {
        guard field.custom else { return nil }
        let same = rows.count(where: { Self.label($0.field) == Self.label(field) })
        return same > 1 ? "Custom field" : nil
    }

    private var onlySecret: String? {
        // A note and the contents of a file have no row with a place for the variable.
        if detail.template == .note || detail.template == .file { return nil }
        let secrets = detail.fields.filter { $0.secret && $0.role != .totp }
        return secrets.count == 1 ? secrets.first?.id : nil
    }

    static func label(_ field: FieldView) -> String {
        let label = field.label.trimmingCharacters(in: .whitespacesAndNewlines)
        if !label.isEmpty { return label }
        return field.secret ? "Protected field" : "Detail"
    }
}
