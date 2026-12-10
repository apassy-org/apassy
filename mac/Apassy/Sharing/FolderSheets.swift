import ApassyMacKit
import SwiftUI

struct FolderSheet: View {
    enum Action {
        case create(parent: String?)
        case rename(FolderRow)
        case move(FolderRow)
        case delete(FolderRow)
        case moveItem(Int64, from: String?)
        case addItem(Int64)

        var icon: String {
            if case .create = self { return "folder-plus" }
            return "folder"
        }

        var title: String {
            switch self {
            case .create: "New Folder"
            case .rename: "Rename Folder"
            case .move: "Move Folder"
            case .delete: "Delete Folder"
            case .moveItem: "Move to Folder"
            case .addItem: "Add to Folder"
            }
        }
    }

    let model: SharingModel
    let session: SessionModel
    let action: Action
    var undoManager: UndoManager?

    @Environment(\.dismiss) private var dismiss
    @FocusState private var nameFocused: Bool
    @State private var name = ""
    @State private var parent: String?
    @State private var working = false
    @State private var error: String?

    private var valid: Bool {
        switch action {
        case .create, .rename:
            let value = name.trimmingCharacters(in: .whitespacesAndNewlines)
            return !value.isEmpty && value.utf8.count <= (model.tree?.maxNameBytes ?? 64)
        case .move(let folder): return parent != folder.parent
        case .delete: return true
        case .moveItem(_, let from): return parent != from
        case .addItem: return parent != nil
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            Form {
                Section {
                    fields
                    if let error {
                        Text(error).foregroundStyle(Color.productionText)
                    }
                } header: {
                    Label {
                        Text(action.title).font(.system(size: 16, weight: .semibold))
                    } icon: {
                        Tile(icon: action.icon, size: DS.lead)
                    }
                    .textCase(nil)
                }
            }
            .formStyle(.grouped)
            .disabled(working)

            HStack {
                Spacer()
                Button("Cancel") { dismiss() }
                    .keyboardShortcut(.cancelAction)
                    .disabled(working)
                if case .delete = action {
                    Button("Delete Folder", role: .destructive, action: submit)
                        .disabled(working)
                } else {
                    PrimaryButton(title: action.title, enabled: valid && !working, action: submit)
                }
            }
            .padding(.horizontal, DS.s5)
            .frame(height: DS.tray)
            .background(.background)
        }
        .frame(width: DS.sheet, height: 245)
        .interactiveDismissDisabled(working)
        .onAppear {
            switch action {
            case .rename(let folder):
                name = folder.name
                nameFocused = true
            case .create(let parent):
                self.parent = parent
                nameFocused = true
            case .move(let folder): parent = folder.parent
            case .moveItem(_, let from): parent = from
            case .addItem: parent = model.tree?.folders.first?.uuid
            case .delete: break
            }
        }
    }

    @ViewBuilder private var fields: some View {
        switch action {
        case .create, .rename:
            TextField("Folder name", text: $name)
                .focused($nameFocused)
        case .move, .moveItem, .addItem:
            Picker("Folder", selection: $parent) {
                if case .addItem = action {
                    Text("Select a folder").tag(nil as String?)
                } else {
                    Text("Top level").tag(nil as String?)
                }
                ForEach(destinations) { folder in
                    Text(model.tree?.path(to: folder.uuid).map(\.name).joined(separator: " / ") ?? folder.name)
                        .tag(Optional(folder.uuid))
                }
            }
        case .delete(let folder):
            let parent = folder.parent.flatMap { uuid in model.tree?.folders.first { $0.uuid == uuid }?.name }
            Text("Delete \(folder.name)? Its credentials move to \(parent ?? "the top level").")
        }
    }

    private var destinations: [FolderRow] {
        guard let tree = model.tree else { return [] }
        let folders = tree.folders.sorted {
            tree.path(to: $0.uuid).map(\.name).lexicographicallyPrecedes(tree.path(to: $1.uuid).map(\.name))
        }
        guard case .move(let folder) = action else { return folders }
        let depth = tree.depth(of: folder.uuid)
        let height = folders.map { tree.path(to: $0.uuid) }
            .filter { $0.contains(where: { $0.uuid == folder.uuid }) }
            .map { $0.count - depth + 1 }.max() ?? 1
        return folders.filter { candidate in
            let path = tree.path(to: candidate.uuid)
            return path.count + height <= tree.maxDepth && !path.contains { $0.uuid == folder.uuid }
        }
    }

    private func submit() {
        guard valid, !working else { return }
        working = true
        error = nil
        Task {
            defer { working = false }
            do {
                switch action {
                case .create:
                    _ = try await model.createFolder(name: name, parent: parent)
                case .rename(let folder):
                    try await model.renameFolder(folder.uuid, name: name)
                case .move(let folder):
                    try await model.moveFolder(folder.uuid, to: parent)
                case .delete(let folder):
                    let parent = model.tree?.folders.first { $0.uuid == folder.parent }
                    let selected = session.folder?.uuid == folder.uuid
                    try await model.deleteFolder(folder.uuid)
                    if selected { session.folder = parent?.filter }
                case .moveItem(let id, let from):
                    try await model.applyFolderChanges([.move(id: id, from: from, to: parent)], undoManager: undoManager)
                case .addItem(let id):
                    if let parent {
                        try await model.applyFolderChanges([.add(id: id, to: parent)], undoManager: undoManager)
                    }
                }
                dismiss()
            } catch {
                self.error = error.localizedDescription
            }
        }
    }
}

#if DEBUG
#Preview("New folder · Light") {
    SharingPreview { session, model in FolderSheet(model: model, session: session, action: .create(parent: nil)) }
        .preferredColorScheme(.light)
}

#Preview("New folder · Dark") {
    SharingPreview { session, model in FolderSheet(model: model, session: session, action: .create(parent: nil)) }
        .preferredColorScheme(.dark)
}
#endif
