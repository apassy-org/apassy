import ApassyVaultKit
import SwiftUI

/// The rows of the first step: another unlocked vault, then a folder of it or no folder. Nothing is
/// chosen for the owner, except the vault when there is only one.
struct R9VaultTransferChoice: View {
    let source: LibraryVault
    let destinations: [LibraryVault]
    @Binding var destinationID: String?
    @Binding var place: SharingMoveModel.Destination?

    private var destination: LibraryVault? { destinations.first { $0.id == destinationID } }

    var body: some View {
        R9SectionHeader("Destination vault")
            .listRowSeparator(.hidden, edges: .bottom)
        ForEach(destinations) { open in
            R9VaultTransferRow(
                symbol: "lock.open", title: open.name, detail: detail(open), isSelected: open.id == destinationID
            ) {
                guard destinationID != open.id else { return }
                destinationID = open.id
                // A folder belongs to one vault.
                place = nil
            }
            .accessibilityIdentifier("transfer.vault.\(open.id)")
        }
        R9SharingNote(["Only unlocked vaults are here. To unlock another one, use the vault name on the Vault tab."])
        if let destination {
            let tree = FolderTree(destination.folders)
            R9SectionHeader("Destination folder")
                .listRowSeparator(.hidden, edges: .bottom)
            R9VaultTransferRow(symbol: "tray", title: FolderTree.noFolder, isSelected: place == .noFolder) {
                place = .noFolder
            }
            .accessibilityIdentifier("transfer.noFolder")
            ForEach(tree.choices()) { choice in
                R9VaultTransferRow(
                    symbol: "folder", title: tree.pathLabel(choice.folder.uuid),
                    isSelected: place == .folder(choice.folder.uuid)
                ) {
                    place = .folder(choice.folder.uuid)
                }
            }
        }
    }

    /// Vaults with the same name need something else to tell them apart.
    private func detail(_ open: LibraryVault) -> String {
        let count = open.items.count(where: { !$0.archived })
        let items = count == 1 ? "1 item" : "\(count) items"
        let sameName = ([source] + destinations).contains { $0.id != open.id && $0.name == open.name }
        return sameName ? "\(items) · Vault ID \(open.id)" : items
    }
}

private struct R9VaultTransferRow: View {
    let symbol: String
    let title: String
    var detail = ""
    let isSelected: Bool
    let select: () -> Void

    var body: some View {
        Button(action: select) {
            HStack(spacing: 12) {
                Image(systemName: symbol)
                    .foregroundStyle(isSelected ? R9.link : R9.mut)
                    .frame(minWidth: 24)
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 2) {
                    Text(verbatim: title).foregroundStyle(R9.fg)
                    if !detail.isEmpty {
                        Text(verbatim: detail).font(.subheadline).foregroundStyle(R9.mut)
                    }
                }
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, alignment: .leading)
                if isSelected {
                    Image(systemName: "checkmark")
                        .font(.body.weight(.semibold))
                        .foregroundStyle(R9.link)
                        .accessibilityHidden(true)
                }
            }
            .frame(minHeight: 40)
            .contentShape(.rect)
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(isSelected ? .isSelected : [])
    }
}
