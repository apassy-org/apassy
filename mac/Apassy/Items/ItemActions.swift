import ApassyMacKit
import SwiftUI

struct ItemActions: View, AppDomain {
    let session: SessionModel
    let item: ItemDetails

    @Environment(ItemEditModel.self) private var model: ItemEditModel?
    @Environment(ItemSheetState.self) private var presentation: ItemSheetState?
    private static var current: ItemEditModel?

    static func inject(_ context: DomainContext) -> some ViewModifier {
        ItemEditEnvironment(model: model(for: context))
    }

    static func start(_ context: DomainContext) {
        let model = model(for: context)
        model.onOutcome = { result in
            switch result.outcome {
            case .copied:
                if let seconds = result.clearIn {
                    AccessibilityNotification.Announcement("Copied. Clears in \(seconds) seconds").post()
                }
            case .deleted:
                AccessibilityNotification.Announcement("Deleted").post()
            default:
                break
            }
        }
        model.start()
    }

    static func receive(_ event: CoreEvent) async {
        await current?.receive(event)
    }

    static func stop() {
        current?.stop()
        current = nil
    }

    private static func model(for context: DomainContext) -> ItemEditModel {
        if let current { return current }
        let model = ItemEditModel(core: context.core)
        current = model
        return model
    }

    var body: some View {
        if let model {
            if item.archived {
                Section {
                    Text("Agents cannot use this archived credential.")
                    Button("Restore from Archive") {
                        Task { await model.restore(id: item.id) }
                    }
                    .disabled(model.isWorking)
                }
            }
            if let actions = model.actions, actions.id == item.id, actions.revision == item.revision,
               !actions.copyable.isEmpty || !actions.codes.isEmpty, let note = actions.clipboardNote {
                Text(note).font(.callout).foregroundStyle(.secondary)
            }
            if presentation?.sheet != .edit, !model.isConfirmingReview, let check = model.ownerCheck,
               check.item.flatMap(Int64.init(exactly:)) == item.id {
                Section {
                    ItemOwnerCheck(check: check, model: model)
                }
            } else if case .failed(let message) = model.status, model.reviewMessage == nil || model.actions?.review == nil {
                Text(message).foregroundStyle(Color.warningText)
            } else if case .done(let attempt) = model.status, attempt.id == item.id,
                      attempt.outcome == .copied {
                Text("Copied").foregroundStyle(.secondary)
            }
        }
    }
}

private struct ItemEditEnvironment: ViewModifier {
    let model: ItemEditModel
    func body(content: Content) -> some View { content.environment(model) }
}

extension EnvironmentValues {
    @Entry var newCredential: Binding<Bool>? = nil
}

extension FocusedValues {
    @Entry var newCredentialCommand: Binding<Bool>? = nil
}

struct NewCredentialCommands: Commands {
    @FocusedValue(\.newCredentialCommand) private var showsSheet

    var body: some Commands {
        CommandGroup(replacing: .newItem) {
            Button("New Credential…") { showsSheet?.wrappedValue = true }
                .keyboardShortcut("n")
                .disabled(showsSheet == nil)
        }
    }
}

struct NewCredentialControl: ViewModifier {
    let session: SessionModel

    @Environment(ItemEditModel.self) private var model: ItemEditModel?
    @Environment(SharingPresentation.self) private var sharing: SharingPresentation?
    @State private var showsSheet = false

    private var canCreate: Bool {
        model != nil && session.session?.state == .unlocked && !session.isWorking
    }

    func body(content: Content) -> some View {
        content
            .environment(\.newCredential, canCreate ? $showsSheet : nil)
            .focusedSceneValue(\.newCredentialCommand, canCreate ? $showsSheet : nil)
            .toolbar {
                if model != nil {
                    ToolbarItem {
                        Menu {
                            Button("New Credential…") { showsSheet = true }
                            if let sharing {
                                Button("New Folder…") { sharing.sheet = .folder(.create(parent: nil)) }
                            }
                        } label: {
                            Icon(name: "plus")
                        } primaryAction: {
                            showsSheet = true
                        }
                        .accessibilityLabel("New Credential or Folder")
                        .help("New Credential or Folder")
                        .disabled(!canCreate)
                    }
                }
            }
            .sheet(isPresented: $showsSheet) {
                if let model { NewCredentialSheet(model: model, session: session) }
            }
            .onChange(of: session.session) { previous, current in
                if current?.state != .unlocked || previous?.vault != current?.vault {
                    showsSheet = false
                }
            }
    }
}

@Observable
private final class ItemSheetState {
    enum Sheet: String, Identifiable {
        case edit, archive, delete
        var id: String { rawValue }
    }
    var sheet: Sheet?
}

struct ItemHeaderActions: View {
    let item: ItemDetails
    var folder: FolderFilter?

    @Environment(ItemEditModel.self) private var model: ItemEditModel?
    @Environment(ItemSheetState.self) private var presentation: ItemSheetState?

    var body: some View {
        if let model, let presentation {
            ShareButton(item: item)
            Button("Edit") {
                model.hide()
                model.dismissStatus()
                presentation.sheet = .edit
            }
            .disabled(model.isWorking)
            Menu {
                ItemFolderMenu(id: item.id, folder: folder)
                Divider()
                if !item.archived {
                    Button("Archive…") { presentation.sheet = .archive }
                }
                Button("Delete…", role: .destructive) { presentation.sheet = .delete }
            } label: {
                Icon(name: "ellipsis")
            }
            .menuIndicator(.hidden)
            .help("More")
            .accessibilityLabel("More actions")
            .fixedSize()
            .disabled(model.isWorking)
        }
    }
}

struct ItemProductionRow: View {
    let item: ItemDetails
    @Environment(ItemEditModel.self) private var model: ItemEditModel?

    var body: some View {
        if let actions = model?.actions, actions.id == item.id, actions.revision == item.revision {
            LabeledContent("Production", value: actions.production ? "On" : "Off")
        }
    }
}

struct ItemSecretRow: View {
    let item: ItemDetails
    let field: String
    let label: String

    @Environment(ItemEditModel.self) private var model: ItemEditModel?

    var body: some View {
        let actions = model?.actions.flatMap {
            $0.id == item.id && $0.revision == item.revision ? $0 : nil
        }
        let code = actions?.codes.first { $0.field == field }
        let setupKey = item.details.contains { $0.name == field && $0.totp }
        let reveal = model?.revealed.flatMap { $0.id == item.id ? $0 : nil }
        HStack {
            VStack(alignment: .leading, spacing: DS.s0_5) {
                Text(label).font(.callout).foregroundStyle(.secondary).accessibilityHidden(true)
                // Create text only for this displayed row. The model stores
                // the value in erasable UTF-8 bytes.
                if let value = reveal?.withValue(field, { String(decoding: $0, as: UTF8.self) }) {
                    Text(value)
                        .font(.system(size: 12, design: .monospaced))
                        .accessibilityLabel(label)
                        .accessibilityValue(value)
                } else {
                    Text("••••••••••••")
                        .font(.system(size: 12, design: .monospaced))
                        .accessibilityLabel(label)
                        .accessibilityValue("Hidden")
                }
            }
            Spacer()
            if let model, let actions {
                if let code {
                    Button("Copy Code") { Task { await model.copyCode(id: item.id, field: code.field) } }
                        .disabled(!actions.clipboard || model.isWorking)
                        .help(actions.clipboardNote ?? "Copy Code")
                } else if !setupKey && (actions.copyable.contains(field) || item.archived) {
                    let shown = reveal?.hasValue(field) == true
                    IconButton(icon: shown ? "eye-off" : "eye", label: shown ? "Hide Secret" : "Show Secret") {
                        if shown { model.hide() }
                        else { Task { await model.reveal(id: item.id, revision: item.revision) } }
                    }
                    .accessibilityValue(reveal.flatMap { shown ? "Shown for \($0.seconds) seconds" : nil } ?? "Hidden")
                    .disabled(model.isWorking)
                    if actions.copyable.contains(field) {
                        IconButton(icon: "copy", label: "Copy Secret") {
                            Task { await model.copy(id: item.id, revision: item.revision, field: field) }
                        }
                        .disabled(!actions.clipboard || model.isWorking)
                        .help(actions.clipboardNote ?? "Copy Secret")
                    }
                }
            }
        }
    }
}

struct ItemActionsSheets: ViewModifier {
    let item: ItemDetails

    @Environment(ItemEditModel.self) private var model: ItemEditModel?
    @State private var presentation = ItemSheetState()

    private struct Selected: Equatable {
        let id: Int64
        let revision: UInt64
    }

    func body(content: Content) -> some View {
        @Bindable var presentation = presentation
        content
            .environment(presentation)
            .task(id: Selected(id: item.id, revision: item.revision)) {
                await model?.select(id: item.id, revision: item.revision)
            }
            .onChange(of: item.id) {
                presentation.sheet = nil
            }
            .onDisappear {
                model?.deselect(id: item.id)
            }
            .sheet(item: $presentation.sheet) { sheet in
                if let model {
                    switch sheet {
                    case .edit:
                        ItemEditSheet(model: model, id: item.id)
                    case .archive, .delete:
                        ItemConfirmSheet(kind: sheet == .delete ? .delete : .archive, item: item, model: model)
                    }
                }
            }
    }
}

struct ItemOwnerCheck: View {
    let check: OwnerCheck
    let model: ItemEditModel

    var body: some View {
        switch check.method {
        case .touchID:
            HStack(spacing: DS.s2) {
                TouchIDGlyph(check: check, model: model, label: check.title, simulated: false)
                OwnerCheckStrip(check: check, model: model, title: check.title)
            }
        case .passphrase:
            PassphraseRow(action: "Confirm", check: check, model: model)
        case .unknown:
            Button("Cancel") { Task { await model.cancel(checkID: check.checkID) } }
        }
    }
}
