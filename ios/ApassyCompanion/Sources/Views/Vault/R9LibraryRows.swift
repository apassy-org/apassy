import ApassyVaultKit
import SwiftUI

/// A row of the library: an item, or a folder that opens or expands.
struct R9LibraryRow: View {
    let entry: LibraryEntry
    /// nil when the list says already where the row is.
    var place: LibraryPlace?
    /// The folder that lists the item.
    var folder: String?
    /// Whether the folder is expanded in the list; nil: it opens as a screen.
    var expansion: Binding<Bool>?
    @Environment(VaultModel.self) private var vault

    var body: some View {
        content
            .listRowInsets(
                EdgeInsets(
                    top: 8, leading: R9.inset + CGFloat(min(entry.level, Folder.maxDepth)) * 20, bottom: 8,
                    trailing: R9.inset))
            .listRowBackground(R9.bg)
            .listRowSeparatorTint(R9.stroke)
            .alignmentGuide(.listRowSeparatorLeading) { _ in 0 }
    }

    @ViewBuilder
    private var content: some View {
        switch entry.content {
        case .item(let item):
            ItemListRow(item: item, vaultID: entry.id.vault, folder: folder, place: place)
        case .folder(let folder, let count):
            FolderListRow(
                folder: folder, vaultID: entry.id.vault, tree: vault.folderTree(in: entry.id.vault), count: count,
                line: folderLine,
                spokenLine: ["Folder", place?.spoken].compactMap { $0 }.joined(separator: ", "), expansion: expansion)
        }
    }

    /// The path of the parent, or "Folder" at the top level: two folders of one name stay apart.
    private var folderLine: String {
        guard let place else { return "Folder" }
        return entry.places.isEmpty ? "\(place.label) · Folder" : place.label
    }
}

/// An item in a plain list of several vaults, such as Favorites, with the look of that list.
struct R9LibraryItemRow: View {
    let entry: LibraryEntry
    let showsVault: Bool

    var body: some View {
        if case .item(let item) = entry.content {
            ItemListRow(
                item: item, vaultID: entry.id.vault, place: LibraryPlace(entry, showsVault: showsVault))
        }
    }
}

/// A folder in a list: its name, one line, and the count of the credentials in it and below it. It
/// opens the folder, or expands it in place; a swipe or a long press manages it.
struct FolderListRow: View {
    let folder: Folder
    let vaultID: String
    let tree: FolderTree
    let count: Int
    let line: String
    var spokenLine: String?
    /// nil: the row opens the folder.
    var expansion: Binding<Bool>?
    @Environment(VaultUI.self) private var ui
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        row
            .swipeActions(edge: .trailing) {
                Button {
                    ui.folderPrompt = .delete(folder, vault: vaultID)
                } label: {
                    Label("Delete", systemImage: "trash")
                }
                .tint(.red)
                Button {
                    ui.folderPrompt = .rename(folder, vault: vaultID)
                } label: {
                    Label("Rename", systemImage: "pencil")
                }
                .tint(.gray)
            }
            .contextMenu {
                if expansion != nil {
                    Button("Open Folder", systemImage: "folder", action: open)
                    Divider()
                }
                FolderMenuItems(folder: folder, vaultID: vaultID, tree: tree)
            }
    }

    @ViewBuilder
    private var row: some View {
        if let expansion {
            Button {
                withAnimation(reduceMotion ? nil : .default) { expansion.wrappedValue.toggle() }
            } label: {
                HStack(spacing: 8) {
                    label
                    Image(systemName: "chevron.right")
                        .font(.footnote.weight(.semibold))
                        .foregroundStyle(R9.mut)
                        .rotationEffect(.degrees(expansion.wrappedValue ? 90 : 0))
                        .accessibilityHidden(true)
                }
                .contentShape(.rect)
            }
            .accessibilityValue(expansion.wrappedValue ? "Expanded" : "Collapsed")
            .accessibilityAction(named: "Open Folder", open)
        } else {
            NavigationLink(value: VaultRoute.folder(folder.uuid, vault: vaultID)) { label }
        }
    }

    /// Only the Vault tab expands folders, so its stack is the one on the screen.
    private func open() {
        ui.homePath.append(.folder(folder.uuid, vault: vaultID))
    }

    private var label: some View {
        let large = dynamicTypeSize.isAccessibilitySize
        return HStack(spacing: 12) {
            FolderIcon()
            VStack(alignment: .leading, spacing: 2) {
                Text(folder.name)
                    .font(.body)
                    .foregroundStyle(R9.fg)
                    .lineLimit(large ? nil : 1)
                if !line.isEmpty {
                    Text(line)
                        .font(.subheadline)
                        .foregroundStyle(R9.mut)
                        .lineLimit(large ? nil : 1)
                        .accessibilityLabel(spokenLine ?? line)
                }
                if large { countText }
            }
            Spacer(minLength: 4)
            if !large { countText }
        }
        .accessibilityElement(children: .combine)
    }

    private var countText: some View {
        Text(count == 1 ? "1 item" : "\(count) items")
            .font(.subheadline)
            .foregroundStyle(R9.mut)
            .monospacedDigit()
            .lineLimit(1)
    }
}

/// The folder symbol, as wide as the tile of a credential.
private struct FolderIcon: View {
    @ScaledMetric(relativeTo: .body) private var size: CGFloat = 38

    var body: some View {
        Image(systemName: "folder.fill")
            .font(.system(size: size * 0.74))
            .foregroundStyle(Color(rgb: 0x3086EB))
            .frame(width: size, height: size)
            .accessibilityHidden(true)
    }
}
