import ApassyMacKit
import SwiftUI

/// The folders of the item. The row opens a menu that changes one membership at a time.
struct R9DetailFolders: View {
    let item: ItemDetails

    @Environment(SharingModel.self) private var sharing: SharingModel?
    @Environment(SharingPresentation.self) private var presentation: SharingPresentation?
    @Environment(\.undoManager) private var undoManager

    var body: some View {
        if let sharing, let presentation, sharing.tree?.folders.isEmpty == false {
            let folders = sharing.inspectedItem == item.id ? sharing.itemFolders : []
            let unlockID = sharing.unlockID
            R9DetailRow {
                Menu {
                    Button("Add to Folder…") { presentation.sheet = .folder(.addItem(item.id)) }
                    if !folders.isEmpty {
                        Divider()
                        ForEach(folders) { folder in
                            Button("Remove from \(R9DetailPlacement.title(folder))") {
                                Task {
                                    await sharing.change(
                                        [.remove(id: item.id, from: folder.uuid)], undoManager: undoManager, in: unlockID
                                    )
                                }
                            }
                        }
                    }
                } label: {
                    R9DetailLinkLabel(
                        icon: "folder", title: "Folders",
                        value: folders.isEmpty
                            ? "No folder" : folders.map(R9DetailPlacement.title).joined(separator: ", ")
                    )
                }
                .menuStyle(.button)
                .buttonStyle(.plain)
                .menuIndicator(.hidden)
                .accessibilityHint("Adds the item to a folder or removes it from one")
            }
        }
    }
}

enum R9DetailPlacement {
    static func title(_ folder: ItemFolder) -> String { folder.path.joined(separator: " / ") }

    /// The folder that a move from the folder on the screen leaves. A folder also lists the items of its
    /// subfolders, so more than one can be possible. Nil then, and for an item in no folder.
    static func source(_ folders: [ItemFolder], within folder: String?, tree: FolderTree?) -> String? {
        if let folder {
            if folders.contains(where: { $0.uuid == folder }) { return folder }
            let nested = folders.filter { membership in
                tree?.path(to: membership.uuid).contains { $0.uuid == folder } == true
            }
            if nested.count == 1 { return nested[0].uuid }
        }
        return folders.count == 1 ? folders[0].uuid : nil
    }
}

/// "Move…" at the end of the card. It reads the folders of the item again to find the one that the item
/// leaves. When that is not clear, the dialog asks.
struct R9DetailMoveButton: View {
    let item: ItemDetails
    let session: SessionModel

    @Environment(SharingModel.self) private var sharing: SharingModel?
    @Environment(SharingPresentation.self) private var presentation: SharingPresentation?
    @State private var isReading = false

    var body: some View {
        if let sharing, let presentation {
            let hasFolders = sharing.tree?.folders.isEmpty == false
            let hasVaults = sharing.crossVault != nil
            Button { start(sharing, presentation) } label: {
                HStack(spacing: DS.s1_5) {
                    Icon(name: "folder")
                    Text("Move…")
                }
            }
            .disabled(!(hasFolders || hasVaults) || isReading || !session.canInteractWithDetail)
            .help(
                hasVaults ? "Move to another folder or vault"
                    : hasFolders ? "Move to another folder" : "Create a folder or unlock another vault first"
            )
        }
    }

    private func start(_ sharing: SharingModel, _ presentation: SharingPresentation) {
        guard !isReading, let vault = session.multiVault.activeVault else { return }
        let id = item.id
        // The open folder can be one of another vault only while the page changes.
        let page = session.multiVault.filter.folder.flatMap { $0.vault == vault.id ? $0.uuid : nil }
        isReading = true
        Task {
            defer { isReading = false }
            do {
                let folders = try await session.core.itemFolders(id)
                guard await session.isCurrent(vault), session.canInteractWithDetail,
                      session.selection == id else { return }
                let source = R9DetailPlacement.source(folders, within: page, tree: sharing.tree)
                presentation.sheet = .folder(.moveItem(id, from: source))
            } catch {
                sharing.reportFolderError(error)
            }
        }
    }
}

/// Who has access to the item: the people of the vault, and links to the item or to one of its folders.
struct R9DetailSharing: View {
    let item: ItemDetails

    @Environment(SharingModel.self) private var sharing: SharingModel?
    @State private var isExpanded = false

    var body: some View {
        if let sharing {
            R9DetailDisclosure(
                icon: "users", title: "Shared with", value: summary(sharing), isExpanded: $isExpanded
            ) {
                AccessSection(item: item)
            }
            .onChange(of: item.id) { isExpanded = false }
        }
    }

    private func summary(_ sharing: SharingModel) -> String {
        sharing.inspectedItem == item.id ? sharing.accessSummary : ""
    }
}
