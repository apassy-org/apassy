import ApassyMacKit
import SwiftUI

struct SharingRoot: View, AppDomain {
    static let isAvailable = false

    let session: SessionModel

    private static var model: SharingModel?
    private static let presentation = SharingPresentation()

    static func start(_ context: DomainContext) {
        sharingModel(for: context).start()
    }

    static func receive(_ event: CoreEvent) async {
        await model?.receive(event)
    }

    static func stop() {
        model?.stop()
        model = nil
        presentation.sheet = nil
    }

    static func inject(_ context: DomainContext) -> some ViewModifier {
        SharingEnvironment(model: sharingModel(for: context), presentation: presentation)
    }

    private static func sharingModel(for context: DomainContext) -> SharingModel {
        if let model { return model }
        let sharing = SharingModel(core: context.core, session: context.session)
        model = sharing
        return sharing
    }

    var body: some View { EmptyView() }
}

@MainActor @Observable
final class SharingPresentation {
    struct Subject: Identifiable {
        let target: LinkTarget
        let name: String
        let icon: String
        var count: Int?
        var id: LinkTarget { target }
    }

    enum Sheet: Identifiable {
        case share(Subject)
        /// Everyone with synced access to the open vault.
        case vault
        /// Answer a share code, or join a vault that another account offers.
        case joinVault
        /// `FolderSheet.Action.moveItem` opens the same dialog.
        case folder(FolderSheet.Action)

        var id: String {
            switch self {
            case .share(let subject): "share-\(subject.id)"
            case .vault: "share-vault"
            case .joinVault: "join-vault"
            case .folder(let action): action.title
            }
        }
    }

    var sheet: Sheet?
}

private struct SharingEnvironment: ViewModifier {
    let model: SharingModel?
    let presentation: SharingPresentation

    func body(content: Content) -> some View {
        content.environment(model).environment(presentation)
    }
}

struct SharingSheets: ViewModifier {
    let session: SessionModel

    @Environment(\.undoManager) private var undoManager
    @Environment(SharingModel.self) private var model: SharingModel?
    @Environment(SharingPresentation.self) private var presentation: SharingPresentation?

    func body(content: Content) -> some View {
        if let model, let presentation {
            @Bindable var presentation = presentation
            content
                .safeAreaInset(edge: .bottom, spacing: 0) { TransferSyncBanner(syncs: model.transfer.syncs) }
                // It ends with the window and after a limited time. The Move dialog shows the same state.
                .task(id: model.transfer.syncs.round) { await model.transfer.syncs.follow() }
                .sheet(item: $presentation.sheet, onDismiss: {
                    if model.target != nil { model.closeSheet() }
                    model.closePeople()
                }) { sheet in
                    switch sheet {
                    case .share(let subject):
                        ShareSheet(model: model, subject: subject, vaultName: session.session?.vault?.name ?? "Personal")
                    case .vault:
                        VaultShareSheet(model: model, vaultName: session.session?.vault?.name ?? "Personal")
                    case .joinVault:
                        JoinVaultSheet(model: model)
                    case .folder(.moveItem(let id, let source)):
                        MoveItemSheet(
                            sharing: model, session: session, item: id, from: source, undoManager: undoManager
                        )
                    case .folder(let action):
                        FolderSheet(model: model, session: session, action: action, undoManager: undoManager)
                    }
                }
                .onChange(of: session.session) { previous, current in
                    if current?.state != .unlocked || previous?.vault != current?.vault {
                        presentation.sheet = nil
                    }
                }
                .onChange(of: model.tree) { previous, tree in
                    // The tree is that of the active vault. When its open folder is gone, show the parent.
                    let list = session.multiVault
                    guard let tree, let folder = list.filter.folder, folder.vault == list.activeVault?.id,
                          !tree.folders.contains(where: { $0.uuid == folder.uuid }) else { return }
                    let parent = previous?.path(to: folder.uuid).dropLast().last { row in
                        tree.folders.contains { $0.uuid == row.uuid }
                    }
                    list.filter.folder = parent.map { VaultFolderID(vault: folder.vault, uuid: $0.uuid) }
                }
                .alert("Sharing", isPresented: Binding(
                    get: { model.error != nil },
                    set: { if !$0 { model.clearError() } }
                )) {
                    Button("Dismiss", role: .cancel) { model.clearError() }
                    if model.attempt?.retry == true {
                        Button("Try Again") {
                            let unlock = model.unlockID
                            Task { await model.retry(in: unlock) }
                        }
                    }
                } message: {
                    Text(model.error ?? "")
                }
        } else {
            content
        }
    }
}

#if DEBUG
struct SharingPreview<Content: View>: View {
    @State private var session: SessionModel
    @State private var sharing: SharingModel
    @State private var presentation = SharingPresentation()
    private let content: (SessionModel, SharingModel) -> Content

    init(@ViewBuilder content: @escaping (SessionModel, SharingModel) -> Content) {
        let core = MacCore(transport: FakeTransport(state: .unlocked))
        let session = SessionModel(core: core)
        _session = State(initialValue: session)
        _sharing = State(initialValue: SharingModel(core: core, session: session))
        self.content = content
    }

    var body: some View {
        content(session, sharing)
            .environment(presentation)
            .environment(sharing)
            .task {
                await session.load()
                guard sharing.tree?.folders.isEmpty != false else { return }
                if let uuid = try? await sharing.createFolder(name: "Work", parent: nil) {
                    _ = try? await sharing.createFolder(name: "Billing", parent: uuid)
                    if let id = session.items.first?.id {
                        await sharing.change([.add(id: id, to: uuid)], undoManager: nil)
                        await sharing.inspect(id)
                    }
                }
                await sharing.reloadFolders()
            }
    }
}
#endif
