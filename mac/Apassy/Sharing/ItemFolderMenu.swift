import ApassyMacKit
import SwiftUI

struct ItemFolderMenu: View {
    let id: Int64
    var folder: FolderFilter?
    var isDirectMember: Bool?

    @Environment(SharingModel.self) private var model: SharingModel?
    @Environment(SharingPresentation.self) private var presentation: SharingPresentation?
    @Environment(\.undoManager) private var undoManager

    var body: some View {
        if let model, let presentation {
            let hasFolders = model.tree?.folders.isEmpty == false
            if hasFolders || model.crossVault != nil {
                Button("Move…") {
                    Task {
                        do {
                            let source = try await model.moveSource(id: id, within: folder?.uuid)
                            presentation.sheet = .folder(.moveItem(id, from: source))
                        } catch {
                            model.reportFolderError(error)
                        }
                    }
                }
            }
            if hasFolders {
                Button("Add to Folder…") { presentation.sheet = .folder(.addItem(id)) }
            }
            if let folder, isDirectMember ?? (model.inspectedItem == id && model.itemFolders.contains { $0.uuid == folder.uuid }) {
                Button("Remove from This Folder") {
                    let unlock = model.unlockID
                    Task {
                        await model.change(
                            [.remove(id: id, from: folder.uuid)], undoManager: undoManager, in: unlock
                        )
                    }
                }
            }
        }
    }
}

struct ItemSubtitle: View {
    let item: ItemDetails
    @Environment(SharingModel.self) private var model: SharingModel?

    var body: some View {
        let folders = model?.inspectedItem == item.id ? model?.itemFolders ?? [] : []
        let names = folders.compactMap { $0.path.last }
        Text(names.isEmpty ? item.kind.title : "\(item.kind.title) · \(names.joined(separator: ", "))")
            .font(.body)
            .foregroundStyle(.secondary)
    }
}

#if DEBUG
#Preview("Item folders · Light") {
    SharingPreview { session, _ in
        if let item = session.selectedItem {
            Menu("More Actions") { ItemFolderMenu(id: item.id) }
        }
    }
    .padding()
    .preferredColorScheme(.light)
}

#Preview("Item folders · Dark") {
    SharingPreview { session, _ in
        if let item = session.selectedItem {
            Menu("More Actions") { ItemFolderMenu(id: item.id) }
        }
    }
    .padding()
    .preferredColorScheme(.dark)
}
#endif
