import ApassyVaultKit
import SwiftUI

/// A folder (ADR 0026 §5, §8): the library list with only what is in the folder. A search there also
/// looks in its subfolders. "⋯" manages the folder; "+" adds a credential to it.
struct FolderView: View {
    let uuid: String
    /// nil: the vault that is active when the screen opens.
    let vaultID: String?
    @Environment(VaultModel.self) private var vault
    @State private var pinned: String?

    private var home: String { vaultID ?? pinned ?? vault.vault?.id ?? "" }

    var body: some View {
        let home = self.home
        let tree = vault.folderTree(in: home)
        Group {
            if tree.folder(uuid) != nil {
                // Its own vault, whatever the filter of the library leaves.
                R9LibraryList(
                    library: vault.openLibrary.only(home), scope: .folder(uuid, vault: home),
                    footer: "Agents see these names, never the values. Apassy decides each use.")
            } else {
                ContentUnavailableView(
                    "This folder is gone", systemImage: "folder",
                    description: Text("It was deleted on this iPhone or on a Mac. Its credentials moved to its parent."))
            }
        }
        .onAppear { if pinned == nil { pinned = vault.vault?.id } }
        .navigationTitle(tree.folder(uuid)?.name ?? "Folder")
        .navigationBarTitleDisplayMode(.inline)
        .navigationSubtitle(subtitle(tree, home: home))
        .toolbar {
            if let folder = tree.folder(uuid) {
                ToolbarItem(placement: .topBarTrailing) {
                    Menu {
                        R9LibraryRefreshButton()
                        FolderMenuItems(folder: folder, vaultID: home, tree: tree)
                    } label: {
                        Label("More", systemImage: "ellipsis")
                    }
                }
                ToolbarSpacer(.fixed, placement: .topBarTrailing)
                ToolbarItem(placement: .topBarTrailing) {
                    NewCredentialButton(folder: uuid, vaultID: home)
                }
            }
        }
    }

    /// "in Acme · 2 items": the path to the folder, whose name is the title, and the credentials in
    /// it and below it. With several open vaults the vault comes first.
    private func subtitle(_ tree: FolderTree, home: String) -> String {
        guard let folder = tree.folder(uuid) else { return "" }
        let open = vault.openVaults
        let own = open.first { $0.id == home }
        let count = tree.count(uuid, in: own?.items ?? [])
        let items = count == 1 ? "1 item" : "\(count) items"
        let place = tree.folder(folder.parent) == nil ? nil : "in \(tree.pathLabel(folder.parent))"
        return [open.count > 1 ? own?.name : nil, place, items].compactMap { $0 }.joined(separator: " · ")
    }
}

/// The actions on a folder, in its "⋯" menu and its context menu.
struct FolderMenuItems: View {
    let folder: Folder
    let vaultID: String
    let tree: FolderTree
    @Environment(VaultModel.self) private var vault
    @Environment(VaultUI.self) private var ui

    var body: some View {
        if tree.canHoldSubfolder(folder.uuid) {
            Button("New folder", systemImage: "folder.badge.plus") { ui.folderPrompt = .create(parent: folder.uuid, vault: vaultID) }
        }
        Button("Rename", systemImage: "pencil") { ui.folderPrompt = .rename(folder, vault: vaultID) }
        Button("Move…", systemImage: "folder") { ui.present(.moveFolder(folder), in: vaultID, of: vault) }
        Button("Who has access", systemImage: "person.2") {
            ui.present(.sharing(.folder(folder.uuid)), in: vaultID, of: vault)
        }
        Divider()
        Button("Delete Folder", systemImage: "trash", role: .destructive) { ui.folderPrompt = .delete(folder, vault: vaultID) }
    }
}

/// New folder, Rename, or Delete of a folder, in the vault that the owner chose it in.
enum FolderPrompt: Identifiable, Equatable {
    /// A folder in `parent` (nil: the top level).
    case create(parent: String?, vault: String)
    case rename(Folder, vault: String)
    case delete(Folder, vault: String)

    var id: String {
        switch self {
        case .create(let parent, let vault): "create-\(vault)-\(parent ?? "")"
        case .rename(let folder, let vault): "rename-\(vault)-\(folder.uuid)"
        case .delete(let folder, let vault): "delete-\(vault)-\(folder.uuid)"
        }
    }

    var vault: String {
        switch self {
        case .create(_, let vault), .rename(_, let vault), .delete(_, let vault): vault
        }
    }
}

extension View {
    /// The alerts of `VaultUI.folderPrompt`. `VaultTabView` has them once, around the tabs: the Vault
    /// tab and Search list folders.
    func folderPrompts() -> some View {
        modifier(FolderPrompts())
    }
}

/// The alerts of New folder, Rename, and Delete. Deleting a folder moves its credentials and
/// subfolders to its parent; it never deletes a credential (ADR 0026 §5).
private struct FolderPrompts: ViewModifier {
    @Environment(VaultModel.self) private var vault
    @Environment(VaultUI.self) private var ui
    @State private var name = ""

    func body(content: Content) -> some View {
        content
            .alert(
                title, isPresented: Binding(get: { ui.folderPrompt != nil }, set: { if !$0 { ui.folderPrompt = nil } }),
                presenting: ui.folderPrompt
            ) { prompt in
                switch prompt {
                case .create(let parent, let home):
                    TextField("Name", text: $name)
                    Button("Cancel", role: .cancel) {}
                    Button("Create") {
                        let typed = name
                        act(in: home) { await create(typed, parent: parent, in: home) }
                    }
                    .disabled(isBlank)
                case .rename(let folder, let home):
                    TextField("Name", text: $name)
                    Button("Cancel", role: .cancel) {}
                    Button("Rename") {
                        let typed = name
                        act(in: home) { await vault.renameFolder(folder, to: typed) }
                    }
                    .disabled(isBlank)
                case .delete(let folder, let home):
                    Button("Delete", role: .destructive) {
                        act(in: home) { await vault.deleteFolder(folder) }
                    }
                    Button("Cancel", role: .cancel) {}
                }
            } message: { prompt in
                Text(message(prompt))
            }
            .onChange(of: ui.folderPrompt?.id, initial: true) {
                if case .rename(let folder, _) = ui.folderPrompt { name = folder.name } else { name = "" }
            }
    }

    /// The new folder can be hidden in the list (View options), so its place is said.
    private func create(_ name: String, parent: String?, in home: String) async {
        guard let made = await vault.createFolder(parent: parent, name: name, in: home) else { return }
        let open = vault.openVaults
        let places = [
            open.count > 1 ? open.first { $0.id == home }?.name : nil,
            parent == nil ? nil : vault.folderTree(in: home).pathLabel(parent),
        ].compactMap { $0 }
        Toast.shared.show(
            places.isEmpty ? "Folder “\(made.name)” created." : "Folder “\(made.name)” created in \(places.joined(separator: " · ")).")
    }

    /// The folder calls work with the active vault: the vault of the prompt first.
    private func act(in home: String, _ work: @escaping @MainActor () async -> Void) {
        Task {
            if await vault.activateVault(home) { await work() }
        }
    }

    private var isBlank: Bool { name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }

    private var title: String {
        switch ui.folderPrompt {
        case .create?: "New folder"
        case .rename?: "Rename Folder"
        case .delete(let folder, _)?: "Delete “\(folder.name)”?"
        case nil: ""
        }
    }

    private func message(_ prompt: FolderPrompt) -> String {
        let tree = vault.folderTree(in: prompt.vault)
        switch prompt {
        case .create(let parent, let home):
            let open = vault.openVaults
            if parent == nil, open.count > 1, let name = open.first(where: { $0.id == home })?.name {
                return "A folder at the top level of “\(name)”."
            }
            return parent == nil ? "A folder at the top level." : "A folder in “\(tree.pathLabel(parent))”."
        case .rename:
            return "Agents see the folder path as context."
        case .delete(let folder, _):
            let place = folder.parent.map { "“\(tree.pathLabel($0))”" } ?? "the top level"
            return "Its credentials and subfolders move to \(place). No credential is deleted."
        }
    }
}
