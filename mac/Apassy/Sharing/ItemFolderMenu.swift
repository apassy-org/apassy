import ApassyMacKit
import SwiftUI

struct ItemFolderMenu: View {
    let id: Int64
    var folder: FolderFilter?

    @Environment(SharingModel.self) private var model: SharingModel?
    @Environment(SharingPresentation.self) private var presentation: SharingPresentation?
    @Environment(\.undoManager) private var undoManager

    var body: some View {
        if let model, let presentation, model.tree?.folders.isEmpty == false {
            Button("Move to Folder…") {
                presentation.sheet = .folder(.moveItem(id, from: folder?.uuid))
            }
            Button("Add to Folder…") { presentation.sheet = .folder(.addItem(id)) }
            if let folder {
                Button("Remove from This Folder") {
                    Task { await model.change([.remove(id: id, from: folder.uuid)], undoManager: undoManager) }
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
