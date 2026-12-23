import ApassyVaultKit
import SwiftUI

/// The vaults of a move side by side: the vault of the item, the other open ones, and the locked ones,
/// which nobody can choose here. A move between vaults is a separate flow with its own review.
struct R9MoveVaults: View {
    let selection: String?
    let select: (String) -> Void
    @Environment(VaultModel.self) private var vault

    var body: some View {
        let entries = vault.vaults.filter { vault.isVaultOpen($0.id) }
        let locked = vault.vaults.filter { !vault.isVaultOpen($0.id) }
        VStack(alignment: .leading, spacing: 8) {
            R9SectionHeader("Destination vault")
            R9Segments(
                options: entries.map { entry in
                    .init(
                        value: entry.id, title: title(entry, among: entries),
                        identifier: "transfer.vault.\(entry.id)")
                } + locked.map { entry in
                    .init(value: entry.id, title: entry.name, symbol: "lock", spoken: "Locked")
                }, selection: selection, look: .selection
            ) { id in
                if vault.isVaultOpen(id) { select(id) }
            }
            if !locked.isEmpty {
                Text("To unlock another vault, use the vault name on the Vault tab.")
                    .font(.footnote)
                    .foregroundStyle(R9.mut)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(.vertical, 4)
        .listRowSeparator(.hidden, edges: .bottom)
    }

    /// Vaults with the same name need something else to tell them apart.
    private func title(_ entry: VaultEntry, among entries: [VaultEntry]) -> String {
        entries.contains { $0.id != entry.id && $0.name == entry.name }
            ? "\(entry.name) · \(entry.id.prefix(6))" : entry.name
    }
}

/// From or To of a review: the vault in a column, then each path.
struct R9MovePaths: View {
    let title: String
    let vaultName: String
    let paths: [String]
    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(verbatim: title).font(.subheadline).foregroundStyle(R9.mut)
            ForEach(paths, id: \.self) { path in
                let layout =
                    typeSize.isAccessibilitySize
                    ? AnyLayout(VStackLayout(alignment: .leading, spacing: 2))
                    : AnyLayout(HStackLayout(alignment: .firstTextBaseline, spacing: 12))
                layout {
                    Text(verbatim: vaultName).foregroundStyle(R9.mut).frame(minWidth: 72, alignment: .leading)
                    Text(verbatim: path).fontWeight(.medium).foregroundStyle(R9.fg)
                }
                .fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(.vertical, 4)
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .combine)
    }
}
