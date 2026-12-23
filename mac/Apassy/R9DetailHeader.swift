import ApassyMacKit
import SwiftUI

/// A protected field of the item as the card names it.
struct R9DetailSecret: Identifiable {
    /// The name of the field in the core. A custom field has an encoded name, so it is never shown.
    let id: String
    let label: String
    /// Tells apart a custom field that has the label of another field.
    let note: String
    /// The setup key of one-time codes. It has no Show and no Copy of its own.
    let isCode: Bool

    /// The fields of the kind first, then the hidden custom details, each field once.
    static func all(of item: ItemDetails) -> [R9DetailSecret] {
        let hidden = item.details.filter { $0.hidden || $0.totp }
        let standard = item.secretFields.filter { field in !hidden.contains { $0.name == field.name } }
        let labels = standard.map { name(item.templateLabel($0)) } + hidden.map { name($0.label) }
        let repeated = Set(labels.filter { label in labels.count(where: { $0 == label }) > 1 })
        return standard.map { field in
            R9DetailSecret(id: field.name, label: name(item.templateLabel(field)), note: "", isCode: false)
        } + hidden.map { detail in
            let label = name(detail.label)
            return R9DetailSecret(
                id: detail.name, label: label, note: repeated.contains(label) ? "Custom field" : "", isCode: detail.totp
            )
        }
    }

    static func name(_ label: String, fallback: String = "Protected field") -> String {
        let label = label.trimmingCharacters(in: .whitespacesAndNewlines)
        return label.isEmpty ? fallback : label
    }
}

/// The identity of the item, its status, and the control that closes the card.
struct R9DetailHeader: View {
    let item: ItemDetails
    let vault: String?
    let production: Bool
    let onCollapse: (() -> Void)?

    var body: some View {
        HStack(spacing: DS.s3) {
            R9Identity(symbol: item.template?.symbol ?? item.kind.icon, title: item.name, subtitle: subtitle)
                .accessibilityAddTraits(.isHeader)
                .layoutPriority(1)
            Spacer(minLength: DS.s2)
            if item.archived {
                Text("Archived").font(.system(size: 14)).foregroundStyle(R9.mut).fixedSize()
            }
            if production {
                HStack(spacing: DS.s1_5) {
                    Circle().fill(R9.warn).frame(width: DS.s1_5, height: DS.s1_5).accessibilityHidden(true)
                    Text("Production")
                }
                .font(.system(size: 14))
                .foregroundStyle(R9.warn)
                .fixedSize()
            }
            if let onCollapse {
                Button(action: onCollapse) {
                    Icon(name: "chevron-right")
                        .rotationEffect(.degrees(90))
                        .frame(width: DS.iconButton, height: DS.iconButton)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.borderless)
                .help("Close Details")
                .accessibilityLabel("Close the details of \(item.name)")
            }
        }
        .padding(.horizontal, R9.inset)
        .frame(minHeight: R9.headerHeight)
    }

    private var subtitle: String {
        [vault, item.template?.marker ?? item.kind.title].compactMap(\.self).filter { !$0.isEmpty }.joined(separator: " · ")
    }
}
