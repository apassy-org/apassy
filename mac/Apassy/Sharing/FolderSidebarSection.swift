import AppKit
import ApassyMacKit
import SwiftUI

struct FolderSidebarSection: View {
    let model: SessionModel
    @Environment(SharingModel.self) private var sharing: SharingModel?

    var body: some View {
        if let sharing, let tree = sharing.tree, !tree.folders.isEmpty {
            Section("Folders") {
                ForEach(tree.children(of: nil)) { folder in
                    FolderBranch(folder: folder, tree: tree, session: model, sharing: sharing)
                }
            }
        }
    }
}

private struct FolderBranch: View {
    let folder: FolderRow
    let tree: FolderTree
    let session: SessionModel
    let sharing: SharingModel

    @Environment(SharingPresentation.self) private var presentation: SharingPresentation?
    @Environment(\.undoManager) private var undoManager
    @State private var expanded = false
    @State private var dropTarget = false

    var body: some View {
        let children = tree.children(of: folder.uuid)
        if children.isEmpty {
            row.tag("folder:\(folder.uuid)")
        } else {
            DisclosureGroup(isExpanded: $expanded) {
                ForEach(children) { child in
                    FolderBranch(folder: child, tree: tree, session: session, sharing: sharing)
                }
            } label: { row }
            .tag("folder:\(folder.uuid)")
        }
    }

    private var row: some View {
        HStack(spacing: DS.s2) {
            Icon(name: "folder")
            Text(folder.name).lineLimit(1).help(folder.name)
            Spacer(minLength: DS.s1)
            if folder.link {
                Icon(name: "link", size: DS.signifier)
                    .foregroundStyle(.secondary)
                    .help("Shared by link")
            }
        }
        .badge(folder.count)
        .contentShape(Rectangle())
        .background(dropTarget ? Color.accentColor.opacity(0.14) : Color.clear)
        .accessibilityLabel(accessibilityTitle)
        .contextMenu {
            Button("New Folder…") { presentation?.sheet = .folder(.create(parent: folder.uuid)) }
                .disabled(tree.depth(of: folder.uuid) >= tree.maxDepth)
            Button("Rename…") { presentation?.sheet = .folder(.rename(folder)) }
            Button("Move Folder…") { presentation?.sheet = .folder(.move(folder)) }
            Button("Share…") {
                presentation?.sheet = .share(.init(target: .folder(folder.uuid), name: folder.name, icon: "folder", count: folder.count))
            }
            Divider()
            Button("Delete…", role: .destructive) { presentation?.sheet = .folder(.delete(folder)) }
        }
        .dropDestination(for: String.self) { values, _ in
            guard session.session?.state == .unlocked,
                  !values.isEmpty, values.allSatisfy({ $0.hasPrefix("apassy-item:") }) else { return false }
            let ids = Set(values.compactMap { Int64($0.dropFirst("apassy-item:".count)) })
            guard !ids.isEmpty else { return false }
            let move = NSEvent.modifierFlags.contains(.option)
            let current = session.folder?.uuid
            let unlock = sharing.unlockID
            Task {
                if move {
                    await sharing.moveItems(
                        ids.sorted(), from: current, to: folder.uuid, undoManager: undoManager, in: unlock
                    )
                } else {
                    await sharing.change(
                        ids.sorted().map { .add(id: $0, to: folder.uuid) }, undoManager: undoManager, in: unlock
                    )
                }
            }
            return true
        } isTargeted: { dropTarget = $0 }
    }

    private var accessibilityTitle: String {
        let count = folder.count == 1 ? "1 credential" : "\(folder.count) credentials"
        return "\(folder.name), \(count)" + (folder.link ? ", shared by link" : "")
    }
}

#if DEBUG
#Preview("Folders · Light") {
    SharingPreview { session, _ in List { FolderSidebarSection(model: session) }.listStyle(.sidebar) }
        .frame(width: DS.sidebar, height: 220)
        .preferredColorScheme(.light)
}

#Preview("Folders · Dark") {
    SharingPreview { session, _ in List { FolderSidebarSection(model: session) }.listStyle(.sidebar) }
        .frame(width: DS.sidebar, height: 220)
        .preferredColorScheme(.dark)
}
#endif
