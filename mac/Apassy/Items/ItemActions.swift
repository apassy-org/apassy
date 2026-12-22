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
        model.session = context.session
        current = model
        return model
    }

    var body: some View {
        if let model {
            if item.archived {
                R9DetailRow {
                    HStack(spacing: DS.s3) {
                        Text("Agents cannot use this archived credential.")
                            .font(.system(size: 14))
                            .foregroundStyle(R9.fg)
                            .fixedSize(horizontal: false, vertical: true)
                        Spacer(minLength: DS.s3)
                        Button("Restore from Archive") {
                            presentation?.origin = .fields
                            Task { await model.restore(id: item.id) }
                        }
                        .disabled(model.isWorking)
                    }
                }
            }
            if let actions = model.actions, actions.id == item.id, actions.revision == item.revision,
               !actions.copyable.isEmpty || !actions.codes.isEmpty, let note = actions.clipboardNote {
                R9DetailRow {
                    Text(note)
                        .font(.system(size: 13))
                        .foregroundStyle(R9.mut)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            ItemActionStatus(item: item, place: .fields)
        }
    }
}

/// The owner check and the result of the last action, near the control that started it.
struct ItemActionStatus: View {
    let item: ItemDetails
    let place: ItemSheetState.Origin

    @Environment(ItemEditModel.self) private var model: ItemEditModel?
    @Environment(ItemSheetState.self) private var presentation: ItemSheetState?

    var body: some View {
        if let model, (presentation?.origin ?? .fields) == place {
            if presentation?.sheet != .edit, !model.isConfirmingReview, let check = model.ownerCheck,
               check.item.flatMap(Int64.init(exactly:)) == item.id {
                R9DetailRow { ItemOwnerCheck(check: check, model: model) }
            } else if case .failed(let message) = model.status, model.reviewMessage == nil || model.actions?.review == nil {
                R9DetailRow {
                    HStack(alignment: .firstTextBaseline, spacing: DS.s2) {
                        Icon(name: "circle-alert")
                        Text(message).fixedSize(horizontal: false, vertical: true)
                    }
                    .font(.system(size: 14))
                    .foregroundStyle(R9.warn)
                    .accessibilityElement(children: .combine)
                }
            } else if case .done(let attempt) = model.status, attempt.id == item.id,
                      attempt.outcome == .copied {
                R9DetailRow {
                    Text(copied(attempt)).font(.system(size: 14)).foregroundStyle(R9.mut)
                }
            }
        }
    }

    // It names the field, and never contains the value.
    private func copied(_ attempt: ItemAttempt) -> String {
        let text = presentation?.copiedLabel.map { "\($0) copied" } ?? "Copied"
        return attempt.clearIn.map { "\(text). Clears in \($0) seconds." } ?? text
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

/// Opens "New Credential" for the footer, the empty vault, and the menu command.
///
/// The core adds a credential to the active vault only. With more than one unlocked vault in the list,
/// the owner first chooses the vault. The choice of another vault makes it the active one, and the same
/// sheet goes on with the form. A switch that fails, or a lock, closes the sheet.
struct NewCredentialControl: ViewModifier {
    let session: SessionModel

    @Environment(ItemEditModel.self) private var model: ItemEditModel?
    @State private var showsSheet = false
    @State private var choosesVault = false
    /// The path of the chosen vault until it is the active one.
    @State private var switchTarget: String?

    private struct Mark: Equatable {
        let session: Session?
        let canCreate: Bool
    }

    private var canCreate: Bool {
        model != nil && session.session?.state == .unlocked && !session.isWorking
    }

    /// A list that shows only the active vault already names the destination.
    private var needsVault: Bool {
        let list = session.multiVault
        guard list.unlockedVaults.count > 1 else { return false }
        return list.filter.vault == nil || list.filter.vault != list.activeVault?.id
    }

    private var request: Binding<Bool> {
        Binding { showsSheet } set: { shows in
            guard shows else {
                showsSheet = false
                return
            }
            // A second command must not replace a form that is open.
            guard canCreate, !showsSheet else { return }
            switchTarget = nil
            choosesVault = needsVault
            showsSheet = true
        }
    }

    func body(content: Content) -> some View {
        content
            .environment(\.newCredential, canCreate ? request : nil)
            .focusedSceneValue(\.newCredentialCommand, canCreate ? request : nil)
            .sheet(isPresented: $showsSheet) {
                if choosesVault {
                    NewCredentialVaultSheet(session: session, choose: choose)
                } else if let model {
                    NewCredentialSheet(model: model, session: session)
                }
            }
            // Every change of the vault closes the sheet, except the one that the sheet itself asked for.
            .onChange(of: Mark(session: session.session, canCreate: canCreate), initial: true) { previous, current in
                if current.canCreate, let switchTarget, current.session?.vault?.path == switchTarget {
                    finishSwitch()
                } else if current.session?.state != .unlocked || previous.session?.vault != current.session?.vault {
                    switchTarget = nil
                    showsSheet = false
                }
            }
    }

    private func choose(_ id: String) {
        // The vault can lock, or stop being the active one, while the sheet is open.
        guard canCreate, let vault = session.multiVault.vault(id), vault.isUnlocked else { return }
        if vault.isActive {
            choosesVault = false
            return
        }
        guard switchTarget == nil else { return }
        switchTarget = vault.path
        Task {
            // The sheet offers a switch without a lock. `makeActive` locks for a vault that locked since.
            if session.multiVault.vault(id)?.unlockID == vault.unlockID {
                await session.multiVault.makeActive(id)
            }
            if switchTarget == vault.path { finishSwitch() }
        }
    }

    /// Goes on with the form only in the chosen vault. Otherwise the sheet closes, and the window shows
    /// why the switch failed. The first of the two callers decides. Cancel leaves the sheet closed.
    private func finishSwitch() {
        guard let target = switchTarget else { return }
        switchTarget = nil
        if canCreate, session.session?.vault?.path == target {
            choosesVault = false
        } else {
            showsSheet = false
        }
    }
}

/// What the detail card shows for its item, apart from the state of `ItemEditModel`.
@MainActor @Observable
final class ItemSheetState {
    enum Sheet: String, Identifiable {
        case edit, archive, delete
        var id: String { rawValue }
    }

    /// The part of the card that started the current action.
    enum Origin { case fields, agentAccess }

    var sheet: Sheet?
    var origin = Origin.fields
    /// The only row that can show its value: the owner asked for this field. The core reveals no other
    /// field, and a reveal for another purpose, such as an export, shows in no row.
    var revealedField: String?
    /// The label of the field of the last copy.
    var copiedLabel: String?

    func reset() {
        sheet = nil
        origin = .fields
        revealedField = nil
        copiedLabel = nil
    }
}

/// The quiet actions of the item at the end of the card. `R9DetailMoveButton` follows them.
struct ItemHeaderActions: View {
    let item: ItemDetails

    @Environment(ItemEditModel.self) private var model: ItemEditModel?
    @Environment(ItemSheetState.self) private var presentation: ItemSheetState?

    var body: some View {
        if let model, let presentation {
            Button("Edit") {
                model.hide()
                model.dismissStatus()
                presentation.origin = .fields
                presentation.sheet = .edit
            }
            .disabled(model.isWorking)
            ShareButton(item: item)
            Menu {
                if !item.archived {
                    Button("Archive…") { presentation.sheet = .archive }
                }
                Button("Delete…", role: .destructive) {
                    presentation.origin = .fields
                    presentation.sheet = .delete
                }
            } label: {
                Icon(name: "ellipsis")
            }
            .menuStyle(.button)
            .menuIndicator(.hidden)
            .help("More")
            .accessibilityLabel("More actions")
            .fixedSize()
            .disabled(model.isWorking)
        }
    }
}

/// Production is a status of the header when it is on. This row says that it is off.
struct ItemProductionRow: View {
    let item: ItemDetails
    @Environment(ItemEditModel.self) private var model: ItemEditModel?

    var body: some View {
        if let actions = model?.actions, actions.id == item.id, actions.revision == item.revision,
           !actions.production {
            R9DetailValueRow(label: "Production", value: "Off")
        }
    }
}

/// One protected field: its name, a mask, and its own Show and Copy. Each Show asks the owner again
/// and hides the field that was visible.
struct ItemSecretRow: View {
    let item: ItemDetails
    let field: String
    let label: String
    /// The environment variable, or another name that tells two fields apart.
    var note = ""

    @Environment(ItemEditModel.self) private var model: ItemEditModel?
    @Environment(ItemSheetState.self) private var presentation: ItemSheetState?

    /// A value in one line next to its name. A longer one goes below.
    private static let inlineLength = 32

    private var actions: ApassyMacKit.ItemActions? {
        model?.actions.flatMap {
            $0.id == item.id && $0.revision == item.revision ? $0 : nil
        }
    }

    // Create text only for this displayed row. The model stores the value in erasable UTF-8 bytes.
    private var value: String? {
        guard actions != nil, presentation?.revealedField == field,
              let reveal = model?.revealed, reveal.id == item.id else { return nil }
        return reveal.withValue(field) { String(decoding: $0, as: UTF8.self) }
    }

    var body: some View {
        let shown = value
        let isLong = shown.map { $0.count > Self.inlineLength || $0.contains(where: \.isNewline) } ?? false
        R9DetailRow {
            VStack(alignment: .leading, spacing: DS.s2) {
                HStack(spacing: DS.s3) {
                    name.layoutPriority(1)
                    Spacer(minLength: DS.s2)
                    if !isLong { text(shown) }
                    buttons(shown: shown != nil)
                }
                if isLong { text(shown).fixedSize(horizontal: false, vertical: true) }
            }
        }
        .accessibilityElement(children: .contain)
    }

    private var name: some View {
        VStack(alignment: .leading, spacing: DS.s0_5) {
            Text(verbatim: label).font(.system(size: 14)).foregroundStyle(R9.fg)
            if !note.isEmpty {
                Text(verbatim: note)
                    .font(.system(size: 12, design: .monospaced))
                    .foregroundStyle(R9.mut)
                    .textSelection(.enabled)
            }
        }
    }

    // No text selection: a selection copies the value without the concealed, expiring clipboard.
    private func text(_ value: String?) -> some View {
        Text(verbatim: value ?? "••••••••••••")
            .font(.system(size: 13, design: .monospaced))
            .foregroundStyle(value == nil ? R9.mut : R9.fg)
            .accessibilityLabel(label)
            .accessibilityValue(value ?? "Hidden")
    }

    @ViewBuilder private func buttons(shown: Bool) -> some View {
        if let model, let presentation, let actions {
            let setupKey = item.details.contains { $0.name == field && $0.totp }
            if let code = actions.codes.first(where: { $0.field == field }) {
                Button("Copy Code") {
                    presentation.origin = .fields
                    presentation.copiedLabel = code.label
                    Task { await model.copyCode(id: item.id, field: code.field) }
                }
                .disabled(!actions.clipboard || model.isWorking)
                .help(actions.clipboardNote ?? "Copy Code")
                .accessibilityLabel("Copy the code of \(label)")
            } else if !setupKey && (actions.copyable.contains(field) || item.archived) {
                HStack(spacing: DS.s1) {
                    IconButton(icon: shown ? "eye-off" : "eye", label: shown ? "Hide \(label)" : "Show \(label)") {
                        if shown {
                            hide(model, presentation)
                        } else {
                            show(model, presentation)
                        }
                    }
                    .accessibilityValue(state(shown: shown, model))
                    .disabled(model.isWorking)
                    if actions.copyable.contains(field) {
                        IconButton(icon: "copy", label: "Copy \(label)") {
                            presentation.origin = .fields
                            presentation.copiedLabel = label
                            Task { await model.copy(id: item.id, revision: item.revision, field: field) }
                        }
                        .disabled(!actions.clipboard || model.isWorking)
                        .help(actions.clipboardNote ?? "Copy \(label)")
                    }
                }
            }
        }
    }

    private func state(shown: Bool, _ model: ItemEditModel) -> String {
        guard shown, let reveal = model.revealed else { return "Hidden" }
        return "Shown for \(reveal.seconds) seconds"
    }

    private func hide(_ model: ItemEditModel, _ presentation: ItemSheetState) {
        model.hide()
        presentation.revealedField = nil
    }

    private func show(_ model: ItemEditModel, _ presentation: ItemSheetState) {
        Task {
            guard !model.isWorking else { return }
            // No suspension from here until the model works on the reveal: the value of the previous
            // check is gone before this field becomes the visible one.
            model.hide()
            presentation.origin = .fields
            presentation.revealedField = field
            await model.reveal(id: item.id, revision: item.revision, field: field)
            // The model did not start the action. Another reveal must not show this field.
            if !model.isWorking, model.revealed == nil, presentation.revealedField == field {
                presentation.revealedField = nil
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

    /// No value is visible, and no action can make one visible.
    private var isMasked: Bool {
        guard let model else { return true }
        return model.revealed == nil && !model.isWorking
    }

    func body(content: Content) -> some View {
        @Bindable var presentation = presentation
        content
            .environment(presentation)
            .task(id: Selected(id: item.id, revision: item.revision)) {
                await model?.select(id: item.id, revision: item.revision)
            }
            .onChange(of: item.id) {
                presentation.reset()
            }
            .onChange(of: isMasked) { _, isMasked in
                // The value expired, or the check failed or was cancelled.
                if isMasked { presentation.revealedField = nil }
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
