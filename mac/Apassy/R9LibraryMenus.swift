import AppKit
import ApassyMacKit
import SwiftUI

/// Runs an action of a row only while the vault of the row is still the active one. A menu can stay
/// open during a lock or a switch, and its numbers can name other records after that.
@MainActor
private func perform(
    in vault: VaultStatus, _ session: SessionModel, _ action: @escaping @MainActor () async -> Void
) {
    Task {
        guard await session.isCurrent(vault) else { return }
        await action()
    }
}

/// The actions of a folder row in the active vault.
struct R9LibraryFolderMenu: View {
    let folder: FolderRow
    let vault: VaultStatus
    let session: SessionModel

    @Environment(SharingModel.self) private var sharing: SharingModel?
    @Environment(SharingPresentation.self) private var presentation: SharingPresentation?

    var body: some View {
        if let presentation, let tree = sharing?.tree {
            Button("New Folder…") { open(.folder(.create(parent: folder.uuid)), presentation) }
                .disabled(tree.depth(of: folder.uuid) >= tree.maxDepth)
            Button("Rename…") { open(.folder(.rename(folder)), presentation) }
            Button("Move Folder…") { open(.folder(.move(folder)), presentation) }
            Button("Share…") {
                open(.share(.init(
                    target: .folder(folder.uuid), name: folder.name, icon: "folder", count: folder.count
                )), presentation)
            }
            .disabled(sharing?.isWorking == true)
            Divider()
            Button("Delete…", role: .destructive) { open(.folder(.delete(folder)), presentation) }
        }
    }

    private func open(_ sheet: SharingPresentation.Sheet, _ presentation: SharingPresentation) {
        perform(in: vault, session) { presentation.sheet = sheet }
    }
}

/// The actions of an item row in the active vault. "Move…" names the folder that the item leaves when
/// the row makes it clear. Otherwise the dialog asks.
struct R9LibraryItemMenu: View {
    let id: Int64
    let item: ItemSummary?
    /// The folder that shows the item: the row above it, or the open page.
    let folder: String?
    let source: R9LibrarySource
    let vault: VaultStatus
    let session: SessionModel

    @Environment(SharingModel.self) private var sharing: SharingModel?
    @Environment(SharingPresentation.self) private var presentation: SharingPresentation?
    @Environment(\.undoManager) private var undoManager

    var body: some View {
        let hasFolders = sharing?.tree?.folders.isEmpty == false
        if let presentation, hasFolders || sharing?.crossVault != nil {
            Button("Move…") { open(.folder(.moveItem(id, from: origin)), presentation) }
        }
        if let sharing, let presentation, hasFolders {
            Button("Add to Folder…") { open(.folder(.addItem(id)), presentation) }
            if let folder, source.memberships[id]?.contains(where: { $0.uuid == folder }) == true {
                Button("Remove from This Folder") {
                    perform(in: vault, session) {
                        await sharing.change([.remove(id: id, from: folder)], undoManager: undoManager, in: vault.unlockID)
                    }
                }
            }
        }
        if let item, let sharing, let presentation {
            Button("Share…") {
                open(.share(.init(target: .item(id), name: item.name, icon: item.kind.icon)), presentation)
            }
            .disabled(sharing.isWorking)
        }
    }

    private var origin: String? {
        if case .folder(let uuid) = source.placement(of: id, in: folder) { uuid } else { nil }
    }

    private func open(_ sheet: SharingPresentation.Sheet, _ presentation: SharingPresentation) {
        perform(in: vault, session) { presentation.sheet = sheet }
    }
}

/// Puts dragged items in a folder. With the Option key the items leave the folder they came from.
struct R9LibraryFolderDrop: ViewModifier {
    let folder: FolderRow
    /// Nil for a folder that cannot take items now, such as one of an additional vault.
    let vault: VaultStatus?
    let session: SessionModel
    let placement: (Int64) -> R9LibraryPlacement
    @Binding var isTargeted: Bool

    @Environment(SharingModel.self) private var sharing: SharingModel?
    @Environment(\.undoManager) private var undoManager

    func body(content: Content) -> some View {
        content.dropDestination(for: String.self) { values, _ in
            drop(values)
        } isTargeted: { isTargeted = $0 && vault != nil }
    }

    private func drop(_ values: [String]) -> Bool {
        guard let vault, let sharing, let ids = R9LibraryDrag.items(values, for: vault) else { return false }
        var changes: [FolderChange] = []
        for id in ids {
            guard NSEvent.modifierFlags.contains(.option) else {
                changes.append(.add(id: id, to: folder.uuid))
                continue
            }
            switch placement(id) {
            case .none: changes.append(.add(id: id, to: folder.uuid))
            case .folder(folder.uuid): continue
            case .folder(let from): changes.append(.move(id: id, from: from, to: folder.uuid))
            // The menu of the item asks which folder it leaves. A drop cannot ask.
            case .unclear: return false
            }
        }
        guard !changes.isEmpty else { return false }
        perform(in: vault, session) {
            await sharing.change(changes, undoManager: undoManager, in: vault.unlockID)
        }
        return true
    }
}
