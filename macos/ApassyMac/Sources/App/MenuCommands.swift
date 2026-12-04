import AppKit
import SwiftUI

/// The main window while it is unlocked and in front: the commands of the credentials,
/// folders, and places act on it. Nil while it is locked, or while Settings or the
/// question window is the key window.
extension FocusedValues {
    @Entry var apassyWindow: AppModel?
}

extension AppModel {
    /// A sheet, a confirmation, or the owner check is open in the main window: no menu
    /// command opens another one or acts on the selection behind it.
    var mainWindowBusy: Bool {
        state?.ownerCheck != nil || error != nil
            || vault.showingNew || vault.editing != nil || vault.folderAction != nil || vault.sharing != nil
            || vault.folderSheet != nil || vault.deletingFolder != nil || vault.showingImport
            || vault.showingDuplicates || vault.hostsSheet != nil
            || vault.confirmingDelete != nil || vault.confirmingArchive != nil || vault.confirmingPasskey != nil
            || agents.showingConnect || agents.showingToken || agents.choosing != nil
            || agents.disconnecting != nil || agents.rotating != nil
    }

    /// The main window in front takes a command: unlocked, with nothing open on it.
    var takesCommands: Bool { isOpen && !mainWindowBusy }

    /// Lock: an owner check of the main window holds the lock; one of the question window does not.
    var canLock: Bool { isOpen && state?.ownerCheck?.question != false }

    /// The list of credentials shows: a credential command switches to it first.
    fileprivate func showCredentials() {
        switch place {
        case .allCredentials, .folder: break
        default: place = .allCredentials
        }
    }
}

/// The menu bar of the main window (the egui window's `native_menu.rs` and shortcuts):
/// File, Edit, View, Item, Folder, Vault. The system adds the app menu, Window, and Help,
/// and the text commands of Edit (Undo, Redo, Cut, Copy, Paste, Select All), which act on
/// the focused field or list; Undo also takes back a folder move (`VaultModel`).
struct AppMenuCommands: Commands {
    let model: AppModel
    @FocusedValue(\.apassyWindow) private var window: AppModel?

    /// The unlocked main window in front, with nothing open on it.
    private var free: AppModel? {
        guard let window, window.takesCommands else { return nil }
        return window
    }

    var body: some Commands {
        SidebarCommands()

        // File
        CommandGroup(after: .newItem) {
            Button("New Credential…") {
                free?.showCredentials()
                free?.vault.newCredential()
            }
            .keyboardShortcut("n")
            .disabled(free == nil)
            Button("New Folder…") {
                free?.showCredentials()
                let parent: String? = if case .folder(let uuid) = free?.place { uuid } else { nil }
                free?.vault.newFolder(parent: parent)
            }
            .keyboardShortcut("n", modifiers: [.command, .shift])
            .disabled(free == nil)
            Button("Import from 1Password…") {
                free?.showCredentials()
                free?.vault.importFromOnePassword()
            }
            .disabled(free == nil)
            Button("Find Duplicates…") {
                free?.showCredentials()
                free?.vault.findDuplicates()
            }
            .disabled(free == nil)
            Button("Connect an Agent…") {
                free?.place = .agents
                free?.agents.showingConnect = true
            }
            .disabled(free == nil)
        }

        // Edit: ⌘C of a selected row copies its username (`ItemListView`), never a secret.
        CommandGroup(after: .pasteboard) {
            Divider()
            Button("Find…") {
                guard let app = free else { return }
                app.showCredentials()
                // A new presentation focuses the field again, also when it held the focus before.
                app.vault.searchFocused = false
                Task { @MainActor in app.vault.searchFocused = true }
            }
            .keyboardShortcut("f")
            .disabled(free == nil)
        }

        // View: Show Sidebar (⌃⌘S) comes from `SidebarCommands`.
        CommandGroup(before: .sidebar) {
            place("All Credentials", .allCredentials, key: "1")
            place("Decisions", .decisions, key: "2")
            place("Agents", .agents, key: "3")
            Divider()
        }

        ItemCommands(app: free)
        FolderCommands(app: free)

        CommandMenu("Vault") {
            let vaults = model.state?.start?.vaults ?? []
            Button("Lock") { Task { await model.runState("lock") } }
                .keyboardShortcut("l", modifiers: [.command, .control])
                .disabled(!model.canLock)
            Divider()
            Menu("Switch To") {
                ForEach(vaults) { vault in
                    Button(vault.missing ? "\(vault.name) — File Missing" : vault.name) {
                        Task { await model.runState("vault_switch", ["id": .string(vault.id)]) }
                    }
                    .disabled(vault.current)
                }
            }
            .disabled(free == nil || vaults.count < 2)
            Button("New Vault…") { Task { await model.runState("start_step", ["step": "create"]) } }
                .disabled(free == nil)
            Button("Open Vault File…") { Task { await openVaultFile(model) } }
                .disabled(free == nil)
        }
    }

    private func place(_ title: String, _ place: AppModel.Place, key: KeyEquivalent) -> some View {
        Button(title) { free?.place = place }
            .keyboardShortcut(key)
            .disabled(free == nil)
    }
}

/// Item: the selected credentials, as the ⋯ menu and the context menu of a row.
private struct ItemCommands: Commands {
    let app: AppModel?

    var body: some Commands {
        CommandMenu("Item") {
            let vault = app?.vault
            let menu = ItemMenuSelection(app)
            let ids = menu.ids
            let detail = menu.detail
            let row = menu.row

            Button("Edit") { if let detail { Task { await vault?.openEdit(detail.id) } } }
                .keyboardShortcut("e")
                .disabled(!menu.canEdit)
            Divider()
            Button("Copy Username") { if let row { vault?.copyUsername(row.username) } }
                .disabled(!menu.canCopyUsername)
            Button("Copy \(row?.secretLabel ?? "Password")…") {
                if let row { Task { await vault?.copySecret(of: row.id) } }
            }
            .keyboardShortcut("c", modifiers: [.command, .shift])
            .disabled(!menu.canCopySecret)
            Button(detail?.revealed == true || detail?.codeShown == true ? "Hide Values" : "Show Values…") {
                if let detail { Task { await vault?.toggleReveal(detail) } }
            }
            .keyboardShortcut("h", modifiers: [.command, .shift])
            .disabled(!menu.canToggleValues)
            Divider()
            Button("Move to Folder…") { vault?.folderAction = .init(mode: .move, ids: ids.sorted()) }
                .keyboardShortcut("m", modifiers: [.command, .shift])
                .disabled(!menu.canMove)
            Button("Add to Folder…") { vault?.folderAction = .init(mode: .add, ids: ids.sorted()) }
                .disabled(!menu.canAddToFolder)
            Button("Remove from This Folder") {
                Task { await vault?.removeFromThisFolder(ids.sorted()) }
            }
            .disabled(!menu.canRemoveFromThisFolder)
            Button("Share…") { if let detail { vault?.sharing = .item(detail.id) } }
                .disabled(!menu.canShare)
            Divider()
            if detail?.archived == true {
                Button("Restore from Archive…") { if let detail { Task { await vault?.unarchive(detail.id) } } }
            } else {
                Button("Archive…") { vault?.confirmingArchive = detail }
                    .disabled(!menu.canArchive)
            }
            Button("Delete…") {
                // ⌘⌫ in a text field (the search field) deletes to the start of the line there.
                if let text = NSApp.keyWindow?.firstResponder as? NSTextView {
                    text.deleteToBeginningOfLine(nil)
                } else {
                    vault?.confirmingDelete = detail
                }
            }
            .keyboardShortcut(.delete, modifiers: .command)
            .disabled(!menu.canDelete)
        }
    }
}

/// What the Item menu acts on: the selection of the list in front (none in Decisions or
/// Agents), the detail of the one selected credential once it loaded, and its row.
@MainActor
struct ItemMenuSelection {
    let ids: Set<UInt64>
    let detail: ItemDetail?
    let row: ItemRow?
    private let vault: VaultModel?

    init(_ app: AppModel?) {
        let inList = switch app?.place ?? .decisions {
        case .allCredentials, .folder: true
        default: false
        }
        let vault = app?.vault
        let ids = inList ? vault?.selection ?? [] : []
        self.vault = vault
        self.ids = ids
        detail = ids.count == 1 ? vault?.detail.flatMap { ids.contains($0.id) ? $0 : nil } : nil
        row = ids.count == 1 ? ids.first.flatMap { vault?.row($0) } : nil
    }

    var canEdit: Bool { detail != nil }
    var canCopyUsername: Bool { !(row?.username.isEmpty ?? true) }
    var canCopySecret: Bool { row != nil }
    var canToggleValues: Bool { !(detail?.secrets.isEmpty ?? true) }
    var canMove: Bool { !ids.isEmpty }
    var canAddToFolder: Bool { !ids.isEmpty && vault?.listing.folders.isEmpty == false && detail?.canAddFolder != false }
    var canRemoveFromThisFolder: Bool { vault?.canRemoveFromThisFolder(ids) ?? false }
    var canShare: Bool { detail != nil }
    var canArchive: Bool { detail != nil }
    var canDelete: Bool { detail != nil }
}

/// Folder: the folder of the list (a folder place in the sidebar).
private struct FolderCommands: Commands {
    let app: AppModel?

    var body: some Commands {
        CommandMenu("Folder") {
            let folder: String? = if case .folder(let uuid) = app?.place { uuid } else { nil }
            let idle = app.map { $0.isOpen && !$0.mainWindowBusy } ?? false
            Button("New Subfolder…") { if let folder { app?.vault.newFolder(parent: folder) } }
                .disabled(folder == nil || !idle)
            Button("Rename…") { if let folder { app?.vault.renameFolder(folder) } }
                .disabled(folder == nil || !idle)
            Button("Move Folder…") { if let folder { app?.vault.moveFolder(folder) } }
                .disabled(folder == nil || !idle)
            Button("Delete…") { if let folder { app?.vault.deleteFolder(folder) } }
                .disabled(folder == nil || !idle)
            Divider()
            Button("Share…") { if let folder { app?.vault.sharing = .folder(folder) } }
                .disabled(folder == nil)
        }
    }
}

#if DEBUG
/// `-ApassyMenuDump` (Debug builds, beside `-ApassySnapshot`): print the menu bar with each
/// item's shortcut and "[off]" for a disabled one, then quit. Menus can't be snapshotted.
/// shortcut: an off-screen run has no key window, so every command of the window reads
/// "[off]"; it checks the items and shortcuts, not their enabling.
enum MenuDump {
    @MainActor
    static func scheduleIfAsked() {
        let arguments = CommandLine.arguments
        guard arguments.contains("-ApassyMenuDump") else { return }
        // Just before the snapshot (`-ApassySnapshotDelay`, default 3 seconds) would quit.
        let delay = arguments.firstIndex(of: "-ApassySnapshotDelay")
            .flatMap { $0 + 1 < arguments.count ? Double(arguments[$0 + 1]) : nil } ?? 3
        DispatchQueue.main.asyncAfter(deadline: .now() + delay - 0.5) {
            var out = ""
            func walk(_ menu: NSMenu, _ depth: Int) {
                menu.update()
                for item in menu.items where !item.isSeparatorItem && !item.isHidden {
                    let mods = item.keyEquivalentModifierMask
                    var key = ""
                    if !item.keyEquivalent.isEmpty {
                        let name = item.keyEquivalent == "\u{8}" ? "⌫" : item.keyEquivalent.uppercased()
                        key = (mods.contains(.control) ? "⌃" : "") + (mods.contains(.option) ? "⌥" : "")
                            + (mods.contains(.shift) ? "⇧" : "") + (mods.contains(.command) ? "⌘" : "") + name
                    }
                    out += String(repeating: "  ", count: depth) + item.title + (key.isEmpty ? "" : "  \(key)")
                        + (item.isEnabled ? "" : "  [off]") + "\n"
                    if let submenu = item.submenu { walk(submenu, depth + 1) }
                }
            }
            if let main = NSApp.mainMenu { walk(main, 0) }
            FileHandle.standardError.write(Data(out.utf8))
            exit(0)
        }
    }
}
#endif
