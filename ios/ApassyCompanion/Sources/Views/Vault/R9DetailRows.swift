import ApassyVaultKit
import SwiftUI

extension View {
    /// A row of the item screen: the full width, the margin of a card, and a line across it. The
    /// screen is one surface, so a row has no card of its own.
    func r9DetailRow() -> some View { r9SurfaceRow() }
}

/// The identity of the item and its status: the environment, then Passkey, Archived, and Favorite.
struct R9DetailHeader: View {
    let detail: ItemDetail
    let vaultName: String?
    /// The folder of the item, when it is in one only: the row of the folders names several.
    var folder: String?
    let isFavorite: Bool
    @Environment(\.dynamicTypeSize) private var typeSize
    @ScaledMetric(relativeTo: .headline) private var titleSize: CGFloat = 16
    @ScaledMetric(relativeTo: .subheadline) private var subtitleSize: CGFloat = 14

    var body: some View {
        let layout =
            typeSize.isAccessibilitySize
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: 8))
            : AnyLayout(HStackLayout(alignment: .center, spacing: 12))
        layout {
            ProviderTile(detail.row, size: 40)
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
                EnvironmentMark(label: environment.label, isProduction: environment.red, size: 13).fixedSize()
            }
        }
        .padding(.vertical, 7)
        .accessibilityElement(children: .combine)
        .accessibilityAddTraits(.isHeader)
    }

    private var subtitle: String {
        var parts = [vaultName ?? ""]
        if let template = detail.template {
            parts.append(template.marker)
        } else {
            parts.append(CredentialLooks.headerLine(detail.row))
        }
        if let folder { parts.append(folder) }
        if detail.row.hasPasskey || detail.passkey != nil { parts.append("Passkey") }
        if detail.row.archived { parts.append("Archived") }
        if isFavorite { parts.append("Favorite") }
        return parts.filter { !$0.isEmpty }.joined(separator: " · ")
    }
}

/// The icon, the name, and the value of a row that opens something.
struct R9DetailLinkLabel: View {
    let symbol: String
    let title: String
    var subtitle = ""
    var value = ""
    /// The names of the people before the value.
    var people: [String] = []
    var ink = R9.mut
    /// Nil for a row that opens a menu or a sheet.
    var isExpanded: Bool?
    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        HStack(spacing: R9RowIcon.spacing) {
            R9RowIcon(symbol, color: ink)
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
                if !people.isEmpty { R9AvatarStack(names: people) }
                if !value.isEmpty {
                    Text(verbatim: value)
                        .modifier(R9SmallText())
                        .foregroundStyle(R9.mut)
                        .multilineTextAlignment(typeSize.isAccessibilitySize ? .leading : .trailing)
                }
            }
            R9Arrow(isExpanded: isExpanded == true)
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
    var ink = R9.mut
    @Binding var isExpanded: Bool

    var body: some View {
        Button {
            isExpanded.toggle()
        } label: {
            R9DetailLinkLabel(symbol: symbol, title: title, subtitle: subtitle, ink: ink, isExpanded: isExpanded)
        }
        .buttonStyle(.plain)
        .accessibilityValue(isExpanded ? "Expanded" : "Collapsed")
    }
}

/// An icon button of a field, with a target of 44 pt. The label names the field.
struct R9DetailIconButton: View {
    let symbol: String
    let label: String
    var ink = R9.link
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            Image(systemName: symbol)
                // The eye of the system is much wider than its other symbols.
                .imageScale(symbol.hasPrefix("eye") ? .small : .medium)
                .foregroundStyle(ink)
                .frame(minWidth: 44, minHeight: 44)
                .contentShape(.rect)
        }
        // In a list row, a button without a style of its own takes the taps of the whole row.
        .buttonStyle(.borderless)
        .accessibilityLabel(label)
    }
}

/// The name of a field: 16 points, a little stronger than its value.
struct R9FieldName: ViewModifier {
    @ScaledMetric(relativeTo: .body) private var size: CGFloat = 16

    func body(content: Content) -> some View { content.font(.system(size: size, weight: .medium)) }
}

/// The value at the end of a row and the lines about the use: 14 points.
struct R9SmallText: ViewModifier {
    @ScaledMetric(relativeTo: .subheadline) private var size: CGFloat = 14

    func body(content: Content) -> some View { content.font(.system(size: size)) }
}

/// How the screen names the fields of an item.
struct R9DetailFields {
    let detail: ItemDetail
    let rows: [ItemDetailRow]

    init(detail: ItemDetail) {
        self.detail = detail
        rows = detail.detailRows
    }

    /// A structured item and an SSH key: each value stands beside its name.
    var isCompact: Bool { detail.template != nil || detail.row.kind == .sshKey }

    /// The rows above the folders: what the owner opens the item for.
    var primary: [ItemDetailRow] { rows.filter(isPrimary) }

    /// Plain facts about the item, below the last use.
    var secondary: [ItemDetailRow] { rows.filter { !isPrimary($0) && !isFileName($0) } }

    /// The protected name of a stored file, below its other facts.
    var fileName: [ItemDetailRow] { rows.filter(isFileName) }

    private func isFileName(_ row: ItemDetailRow) -> Bool {
        detail.template == .file && row.part != nil && row.field.secret
    }

    private func isPrimary(_ row: ItemDetailRow) -> Bool {
        if detail.template == .file { return row.part != nil && !row.field.secret }
        if detail.template != nil { return row.part != nil || row.field.secret }
        if row.field.secret { return true }
        switch row.field.role {
        case .service, .project: return false
        case .username, .host, .database, .website, .publicKey, .totp: return true
        default: return detail.row.kind == .login || detail.row.kind == .database
        }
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
