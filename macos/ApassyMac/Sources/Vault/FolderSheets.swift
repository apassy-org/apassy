import SwiftUI

/// A folder sheet (ADR 0026 §5, `ui::folders`): New Folder, Rename, Move Folder.
/// Delete is a confirmation dialog. A folder change needs no owner check: it changes no
/// access, and deleting a folder never deletes a credential.
enum FolderSheet: Identifiable, Hashable {
    case new(parent: String?)
    case rename(String)
    case move(String)

    var id: String {
        switch self {
        case .new(let parent): "new-\(parent ?? "")"
        case .rename(let uuid): "rename-\(uuid)"
        case .move(let uuid): "move-\(uuid)"
        }
    }
}

struct FolderCreated: Codable, Sendable {
    var uuid: String
}

struct FolderDeleted: Codable, Sendable {
    var parent: String?
}

extension VaultModel {
    /// "New Folder…" at the top level, or "New Subfolder…" in `parent`.
    func newFolder(parent: String? = nil) { folderSheet = .new(parent: parent) }
    func renameFolder(_ uuid: String) { folderSheet = .rename(uuid) }
    func moveFolder(_ uuid: String) { folderSheet = .move(uuid) }
    func deleteFolder(_ uuid: String) { deletingFolder = uuid }

    func folderName(_ uuid: String) -> String? { listing.folders.first { $0.uuid == uuid }?.name }

    /// Make the folder and show it. Throws for the sheet to show the message.
    func createFolder(named name: String, in parent: String?) async throws {
        let made = try await app.call("create_folder", ["name": .string(name), "parent": JSONValue(parent)], as: FolderCreated.self)
        await reload()
        app.place = .folder(made.uuid)
    }

    func saveFolderName(_ uuid: String, _ name: String) async throws {
        _ = try await app.call("rename_folder", ["uuid": .string(uuid), "name": .string(name)], as: Empty.self)
        await reload()
    }

    func saveFolderMove(_ uuid: String, to parent: String?) async throws {
        _ = try await app.call("move_folder", ["uuid": .string(uuid), "parent": JSONValue(parent)], as: Empty.self)
        await reload()
    }

    /// Delete the folder: its credentials and subfolders go to its parent. A list that
    /// showed it shows the parent.
    func confirmDeleteFolder(_ uuid: String) async {
        let shown = placeFolderID
        let inside = shown.map { folderSubtree(uuid).contains($0) } ?? false
        guard let deleted: FolderDeleted = await app.run("delete_folder", ["uuid": .string(uuid)]) else { return }
        if inside { app.place = deleted.parent.map(AppModel.Place.folder) ?? .allCredentials }
        await reload()
    }

    /// The egui alert's text: where the credentials go.
    func deleteFolderMessage(_ uuid: String) -> String {
        let parent = listing.folders.first { $0.uuid == uuid }?.parent.flatMap { folderName($0) != nil ? $0 : nil }
        let moves = parent.map { "Its credentials and subfolders move to \(path(of: $0))." }
            ?? "Its credentials move out of folders, and its subfolders to the top level."
        return "\(moves) No credential is deleted."
    }

    /// The folder and every folder under it.
    func folderSubtree(_ uuid: String) -> Set<String> {
        var found: Set<String> = [uuid]
        var frontier = [uuid]
        while let next = frontier.popLast() {
            for child in listing.folders where child.parent == next && !found.contains(child.uuid) {
                found.insert(child.uuid)
                frontier.append(child.uuid)
            }
        }
        return found
    }
}

/// The folder commands of a sidebar row or of the list's folder menu. `uuid` nil: the
/// top level (All Credentials).
struct FolderMenuItems: View {
    @Environment(VaultModel.self) private var model
    let uuid: String?
    /// "Rename Folder…" in the list's menu, "Rename…" on the row itself.
    var long = false

    var body: some View {
        if let uuid {
            Button("New Subfolder…") { model.newFolder(parent: uuid) }
            Button(long ? "Rename Folder…" : "Rename…") { model.renameFolder(uuid) }
            Button("Move Folder…") { model.moveFolder(uuid) }
            Divider()
            Button(long ? "Delete Folder…" : "Delete…", role: .destructive) { model.deleteFolder(uuid) }
        } else {
            Button("New Folder…") { model.newFolder() }
        }
    }
}

extension View {
    /// The sheets of organizing: folders, import, duplicates, and Hosts and Risk.
    func organizeSheets() -> some View {
        modifier(OrganizeSheets())
    }
}

private struct OrganizeSheets: ViewModifier {
    @Environment(VaultModel.self) private var model

    func body(content: Content) -> some View {
        @Bindable var model = model
        content
            .sheet(item: $model.folderSheet) { sheet in
                Group {
                    switch sheet {
                    case .new(let parent): FolderNameSheet(uuid: nil, parent: parent)
                    case .rename(let uuid): FolderNameSheet(uuid: uuid, parent: nil)
                    case .move(let uuid): MoveFolderSheet(uuid: uuid)
                    }
                }
                .ownerCheckSheet(window: "sheet").scrollContentBackground(.hidden)
            }
            .sheet(isPresented: $model.showingImport) { ImportSheet().ownerCheckSheet(window: "sheet").scrollContentBackground(.hidden) }
            .sheet(isPresented: $model.showingDuplicates) { DuplicatesSheet().ownerCheckSheet(window: "sheet").scrollContentBackground(.hidden) }
            .sheet(item: $model.hostsSheet) { sheet in HostsAndRiskSheet(sheet: sheet).ownerCheckSheet(window: "sheet").scrollContentBackground(.hidden) }
            .confirmationDialog(
                "Delete “\(model.deletingFolder.flatMap(model.folderName) ?? "")”?",
                isPresented: Binding(get: { model.deletingFolder != nil }, set: { if !$0 { model.deletingFolder = nil } }),
                presenting: model.deletingFolder
            ) { uuid in
                Button("Delete", role: .destructive) { Task { await model.confirmDeleteFolder(uuid) } }
            } message: { uuid in
                Text(model.deleteFolderMessage(uuid))
            }
    }
}

/// "New Folder" (with its place) and "Rename “Work”".
private struct FolderNameSheet: View {
    @Environment(VaultModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let uuid: String?
    let parent: String?

    @State private var name = ""
    @State private var saving = false
    @State private var message: String?

    var body: some View {
        let old = uuid.flatMap(model.folderName)
        VStack(alignment: .leading, spacing: 12) {
            Text(old.map { "Rename “\($0)”" } ?? "New Folder")
                .font(.headline)
            if uuid == nil {
                Text(parent.flatMap { model.folderName($0) != nil ? $0 : nil }.map { "In \(model.path(of: $0))." } ?? "At the top level.")
                    .foregroundStyle(.secondary)
            }
            TextField("Folder name", text: $name, prompt: Text("Name"))
                .textFieldStyle(.roundedBorder)
                .onSubmit(save)
            if let message {
                Label(message, systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(.red)
                    .font(.callout)
            }
            HStack {
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Button(uuid == nil ? "Create" : "Rename", action: save)
                    .keyboardShortcut(.defaultAction)
                    .disabled(name.trimmingCharacters(in: .whitespaces).isEmpty || saving)
            }
        }
        .padding(20)
        .frame(width: 380)
        .onAppear { if let old { name = old } }
    }

    private func save() {
        let typed = name.trimmingCharacters(in: .whitespaces)
        guard !typed.isEmpty, !saving else { return }
        saving = true
        message = nil
        Task {
            do {
                if let uuid {
                    try await model.saveFolderName(uuid, typed)
                } else {
                    try await model.createFolder(named: typed, in: parent)
                }
                dismiss()
            } catch {
                message = (error as? BackendError)?.message ?? "The folder did not change."
            }
            saving = false
        }
    }
}

/// "Move Folder “Acme”": the top level, then each folder that is not the folder or
/// under it.
private struct MoveFolderSheet: View {
    @Environment(VaultModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let uuid: String

    /// The chosen parent; "" is the top level.
    @State private var chosen: String?
    @State private var message: String?

    var body: some View {
        let excluded = model.folderSubtree(uuid)
        VStack(alignment: .leading, spacing: 12) {
            Text("Move Folder “\(model.folderName(uuid) ?? "Missing Folder")”")
                .font(.headline)
            Text("Choose a destination. Sharing, rules, and history stay the same.")
                .foregroundStyle(.secondary)
            List(selection: $chosen) {
                Label("Top Level", systemImage: "tray").tag("")
                ForEach(model.folderChoices.filter { !excluded.contains($0.uuid) }, id: \.uuid) { choice in
                    Label(choice.path, systemImage: "folder").tag(choice.uuid)
                }
            }
            .listStyle(.bordered)
            .frame(minHeight: 180)
            if let message {
                Label(message, systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(.red)
                    .font(.callout)
            }
            HStack {
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Button("Move") {
                    let parent = chosen.flatMap { $0.isEmpty ? nil : $0 }
                    Task {
                        do {
                            try await model.saveFolderMove(uuid, to: parent)
                            dismiss()
                        } catch {
                            message = (error as? BackendError)?.message ?? "The folder did not move."
                        }
                    }
                }
                .keyboardShortcut(.defaultAction)
                .disabled(chosen == nil)
            }
        }
        .padding(20)
        .frame(minWidth: 360, idealWidth: 400, minHeight: 320, idealHeight: 380)
        .presentationSizing(.fitted)
        .onAppear {
            chosen = model.listing.folders.first { $0.uuid == uuid }.map { $0.parent ?? "" }
        }
    }
}
