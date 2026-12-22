import ApassyMacKit
import SwiftUI

/// "Move…": the destination, the consequences, and the move. It is the only dialog that moves an item,
/// inside its vault and to another one.
struct MoveItemSheet: View {
    let session: SessionModel
    let undoManager: UndoManager?

    @Environment(\.dismiss) private var dismiss
    @State private var model: MoveItemModel

    init(
        sharing: SharingModel, session: SessionModel, item: Int64, from source: String?, undoManager: UndoManager?
    ) {
        self.session = session
        self.undoManager = undoManager
        _model = State(initialValue: MoveItemModel(
            sharing: sharing, item: item, source: source, vault: session.multiVault.activeVault
        ))
    }

    var body: some View {
        SharingPanel(
            title: title,
            canClose: !model.isCommitting,
            back: model.canGoBack ? { model.back() } : nil,
            close: { dismiss() }
        ) {
            if let item = model.item {
                // The review of a transfer starts with the item itself.
                if model.step != .review || model.otherVault == nil {
                    R9Identity(symbol: item.kind.icon, title: item.name, subtitle: subtitle(item))
                    SharingLine()
                }
                switch model.step {
                case .choose: chooser
                case .review:
                    if model.otherVault == nil { review } else { MoveTransferReview(model: model) }
                case .moved: MoveTransferResult(model: model)
                case .unconfirmed: MoveTransferSync(model: model)
                }
            } else if model.isWorking {
                ProgressView("Loading…").controlSize(.small).padding(.vertical, R9.inset)
            }
            if let error = model.transferError { MoveTransferError(error: error) }
            if let error = model.error {
                SharingNote(error, kind: .error)
                if model.item == nil {
                    Button("Try Again") { Task { await model.load() } }.buttonStyle(R9SecondaryButtonStyle())
                }
            }
        } footer: {
            footer
        }
        .interactiveDismissDisabled(model.isCommitting)
        .task { await model.load() }
        .onChange(of: session.multiVault.vaults) { _, vaults in model.vaultsChanged(vaults) }
        .onDisappear { model.cancel() }
    }

    private var title: String {
        switch model.step {
        case .choose: "Move item"
        case .review: model.sourceRemains || model.transferPreview?.finishesEarlier == true ? "Finish move" : "Review move"
        case .moved: "Item moved"
        case .unconfirmed: "Move not confirmed"
        }
    }

    private func subtitle(_ item: ItemDetails) -> String {
        [item.kind.title, item.project].filter { !$0.isEmpty }.joined(separator: " · ")
    }

    // MARK: Choose

    @ViewBuilder private var chooser: some View {
        @Bindable var model = model
        VStack(alignment: .leading, spacing: DS.s2) {
            R9SectionHeader("Move from")
            if model.otherVault != nil {
                Text(verbatim: model.vaultName).font(.system(size: 14)).foregroundStyle(R9.fg)
                SharingNote("The whole item moves with all its secrets. It leaves all its folders in this vault.")
            } else if model.memberships.count > 1 {
                Picker("Move from", selection: $model.source) {
                    if model.needsSource { Text("Choose a folder").tag(nil as String?) }
                    ForEach(model.memberships) { folder in
                        Text(([model.vaultName] + folder.path).joined(separator: " / ")).tag(Optional(folder.uuid))
                    }
                }
                .labelsHidden()
                .disabled(model.isWorking)
            } else {
                Text(verbatim: model.sourcePath).font(.system(size: 14)).foregroundStyle(R9.fg)
            }
        }
        .padding(.top, DS.s3)

        if model.vaults.count > 1 {
            VStack(alignment: .leading, spacing: DS.s2) {
                R9SectionHeader("Destination vault")
                Picker("Destination vault", selection: vault) {
                    ForEach(model.vaults) { vault in
                        Text(vault.isUnlocked ? vault.name : "\(vault.name) (locked)")
                            .tag(vault.id)
                            .selectionDisabled(!vault.isUnlocked)
                    }
                }
                .labelsHidden()
                .disabled(model.isWorking)
            }
            .padding(.top, DS.s4)
        }

        R9SectionHeader("Destination folder").padding(.top, DS.s4)
        ForEach(model.choices) { choice in
            DestinationRow(choice: choice, isSelected: model.destination == choice.destination) {
                model.destination = choice.destination
            }
            .disabled(choice.isCurrent || model.isWorking)
        }
        if model.otherVault == nil, model.choices.allSatisfy(\.isCurrent), model.vaults.count(where: \.isUnlocked) > 1 {
            SharingNote("There is no other folder in this vault. Choose another vault.")
        }
    }

    private var vault: Binding<String> {
        Binding {
            (model.otherVault ?? model.home)?.id ?? ""
        } set: { id in
            guard let vault = model.vaults.first(where: { $0.id == id }) else { return }
            Task { await model.choose(vault: vault) }
        }
    }

    // MARK: Review

    @ViewBuilder private var review: some View {
        VStack(alignment: .leading, spacing: DS.s3) {
            pathRow("From", model.sourcePath)
            pathRow("To", model.destinationPath)
            if !model.remaining.isEmpty {
                pathRow("Also stays in", model.remaining.joined(separator: ", "))
            }
        }
        .padding(.vertical, DS.s3)
        SharingLine()

        if let preview = model.preview {
            R9SectionHeader("Access after the move").padding(.top, DS.s3)
            if preview.changes.isEmpty {
                SharingNote("This vault is not shared with other people through Apassy Connect.")
            } else {
                AccessChangeList(changes: preview.changes)
            }
            ForEach(preview.notes, id: \.self) { SharingNote($0) }
        }
    }

    private func pathRow(_ label: String, _ path: String) -> some View {
        VStack(alignment: .leading, spacing: DS.s0_5) {
            Text(label).font(.system(size: 13)).foregroundStyle(R9.mut)
            Text(verbatim: path)
                .font(.system(size: 14, weight: .medium))
                .foregroundStyle(R9.fg)
                .fixedSize(horizontal: false, vertical: true)
        }
        .accessibilityElement(children: .combine)
    }

    // MARK: Actions

    @ViewBuilder private var footer: some View {
        if model.isCommitting, model.otherVault != nil {
            MoveTransferProgress(model: model)
        } else {
            HStack(spacing: DS.s2) {
                if model.isWorking, model.item != nil { ProgressView().controlSize(.small) }
                Spacer()
                Button(closeTitle) { dismiss() }
                    .buttonStyle(R9SecondaryButtonStyle())
                    .keyboardShortcut(.cancelAction)
                    .disabled(model.isCommitting)
                switch model.step {
                case .choose:
                    reviewButton("Review Move")
                case .review where model.otherVault != nil && model.transferPreview == nil:
                    // Each preview works once, and for a limited time.
                    reviewButton("Review Again")
                case .review:
                    Button(model.transferPreview?.finishesEarlier == true ? "Finish Move" : "Move Item") {
                        Task {
                            // A move to another vault stays open with its result and its sync.
                            if await model.commit(undoManager: undoManager), model.step != .moved { dismiss() }
                        }
                    }
                    .buttonStyle(R9PrimaryButtonStyle())
                    .keyboardShortcut(.defaultAction)
                    .disabled(model.isWorking || (model.preview == nil && model.transferPreview == nil))
                case .moved, .unconfirmed:
                    EmptyView()
                }
            }
        }
    }

    private var closeTitle: String {
        switch model.step {
        case .moved: "Done"
        case .unconfirmed: "Close"
        case .choose, .review: model.sourceRemains ? "Close" : "Cancel"
        }
    }

    private func reviewButton(_ title: String) -> some View {
        Button(title) { Task { await model.review() } }
            .buttonStyle(R9PrimaryButtonStyle())
            .keyboardShortcut(.defaultAction)
            .disabled(!model.canReview)
    }
}

private struct DestinationRow: View {
    let choice: MoveItemModel.Choice
    let isSelected: Bool
    let select: () -> Void

    var body: some View {
        VStack(spacing: 0) {
            Button(action: select) {
                HStack(spacing: DS.s3) {
                    Icon(name: "folder").foregroundStyle(isSelected ? R9.link : R9.mut)
                    Text(verbatim: choice.title)
                        .font(.system(size: 14))
                        .foregroundStyle(choice.isCurrent ? R9.mut : R9.fg)
                        .fixedSize(horizontal: false, vertical: true)
                    Spacer(minLength: DS.s2)
                    if choice.isCurrent {
                        Text("Current").font(.system(size: 13)).foregroundStyle(R9.mut)
                    } else if isSelected {
                        Icon(name: "check").foregroundStyle(R9.link)
                    }
                }
                .padding(.horizontal, DS.s2)
                .frame(minHeight: R9.rowHeight)
                .background(isSelected ? R9.selection : .clear, in: RoundedRectangle(cornerRadius: DS.rLg))
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityAddTraits(isSelected ? .isSelected : [])
            .accessibilityValue(choice.isCurrent ? "Current folder" : "")
            SharingLine()
        }
    }
}

#if DEBUG
#Preview("Move item · Light") {
    SharingPreview { session, model in
        if let id = session.items.first?.id {
            MoveItemSheet(sharing: model, session: session, item: id, from: nil, undoManager: nil)
        }
    }
    .preferredColorScheme(.light)
}

#Preview("Move item · Dark") {
    SharingPreview { session, model in
        if let id = session.items.first?.id {
            MoveItemSheet(sharing: model, session: session, item: id, from: nil, undoManager: nil)
        }
    }
    .preferredColorScheme(.dark)
}
#endif
