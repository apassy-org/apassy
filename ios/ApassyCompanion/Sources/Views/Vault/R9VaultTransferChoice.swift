import ApassyVaultKit
import SwiftUI

/// The rows of the first step: another unlocked vault, then a folder of it or no folder. Nothing is
/// chosen for the owner, except the vault when there is only one.
struct R9VaultTransferChoice: View {
    let source: LibraryVault
    let destinations: [LibraryVault]
    @Binding var destinationID: String?
    @Binding var place: SharingMoveModel.Destination?
    /// The vault of the item: the move stays inside it.
    let onSource: () -> Void

    private var destination: LibraryVault? { destinations.first { $0.id == destinationID } }

    var body: some View {
        R9MoveVaults(selection: destinationID) { id in
            if id == source.id {
                onSource()
            } else if destinationID != id {
                destinationID = id
                // A folder belongs to one vault.
                place = nil
            }
        }
        if let destination {
            let tree = FolderTree(destination.folders)
            R9SectionHeader("Destination folder")
                .listRowSeparator(.hidden, edges: .bottom)
            R9VaultTransferRow(symbol: "folder", title: FolderTree.noFolder, isSelected: place == .noFolder) {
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
}

private struct R9VaultTransferRow: View {
    let symbol: String
    let title: String
    let isSelected: Bool
    let select: () -> Void

    var body: some View {
        Button(action: select) {
            HStack(spacing: 12) {
                Image(systemName: symbol)
                    .foregroundStyle(isSelected ? R9.link : R9.mut)
                    .frame(minWidth: 24)
                    .accessibilityHidden(true)
                Text(verbatim: title).foregroundStyle(R9.fg)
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
