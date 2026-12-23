import ApassyMacKit
import SwiftUI

struct ItemConfirmSheet: View {
    let kind: ItemConfirmation
    let item: ItemDetails
    let model: ItemEditModel

    @Environment(\.dismiss) private var dismiss
    @State private var error: String?
    @State private var isWorking = false
    /// The unlock of the vault that showed the item when the sheet opened.
    @State private var unlockID: String?

    init(kind: ItemConfirmation, item: ItemDetails, model: ItemEditModel) {
        self.kind = kind
        self.item = item
        self.model = model
        _unlockID = State(initialValue: model.unlockID)
    }

    private static let width: CGFloat = 500

    private var action: String { kind == .delete ? "Delete" : "Archive" }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Text("\(action) credential")
                .font(.system(size: 17, weight: .semibold))
                .foregroundStyle(R9.fg)
                .frame(minHeight: R9.headerHeight)
                .padding(.horizontal, R9.inset)
                .accessibilityAddTraits(.isHeader)
            R9DetailDivider()
            R9Identity(symbol: item.kind.icon, title: item.name, subtitle: item.kind.title)
                .lineLimit(4)
                .help(item.name)
                .padding(.horizontal, R9.inset)
            R9DetailRow {
                VStack(alignment: .leading, spacing: DS.s2) {
                    Text(kind == .delete
                        ? "Apassy removes the credential and its agent settings from the vault file. You cannot undo this."
                        : "Agents cannot use an archived credential. The vault keeps the credential and its history. You can find it with search and restore it."
                    )
                    .foregroundStyle(R9.mut)
                    if let error {
                        Text(error).foregroundStyle(R9.warn)
                    }
                }
                .font(.system(size: 14))
                .fixedSize(horizontal: false, vertical: true)
                .padding(.vertical, DS.s1)
            }
            R9DetailDivider()
            HStack(spacing: DS.s2) {
                Spacer()
                Button("Cancel") { dismiss() }
                    .buttonStyle(R9SecondaryButtonStyle())
                    .keyboardShortcut(.cancelAction)
                    .disabled(isWorking)
                if kind == .archive {
                    Button("Archive", action: archive)
                        .buttonStyle(R9PrimaryButtonStyle())
                        .disabled(isWorking)
                } else {
                    Button("Delete", role: .destructive) {
                        let unlock = unlockID
                        dismiss()
                        Task { await model.delete(id: item.id, revision: item.revision, in: unlock) }
                    }
                    .buttonStyle(R9PrimaryButtonStyle())
                }
            }
            .padding(.horizontal, R9.inset)
            .padding(.vertical, DS.s4)
        }
        .frame(width: Self.width)
        .background(R9.panel)
        .onKeyPress(.return) { kind.allowsDefaultAction ? .ignored : .handled }
        .interactiveDismissDisabled(isWorking)
    }

    private func archive() {
        guard !isWorking else { return }
        isWorking = true
        let unlock = unlockID
        Task {
            defer { isWorking = false }
            do {
                try await model.archive(id: item.id, revision: item.revision, in: unlock)
                dismiss()
            } catch {
                self.error = ItemEditModel.displayMessage(error)
            }
        }
    }
}

#if DEBUG
#Preview("Delete a credential with a long name") {
    ConfirmationPreview(kind: .delete, region: "Warsaw")
}

#Preview("Archive a credential with a long name") {
    ConfirmationPreview(kind: .archive, region: "Gdańsk")
}

private struct ConfirmationPreview: View {
    let kind: ItemConfirmation
    let region: String
    @State private var session = SessionModel(core: MacCore(transport: FakeTransport(state: .unlocked)))

    var body: some View {
        Group {
            if let item = session.selectedItem {
                ItemConfirmSheet(kind: kind, item: item, model: ItemEditModel(core: session.core))
            }
        }
        .task {
            let editor = ItemEditModel(core: session.core)
            var draft = ItemDraft()
            draft.kind = .login
            draft.name = "Production account for the billing integration and nightly settlement service in \(region)"
            if let saved = try? await editor.save(draft, secrets: [.password: SecretInput("fixture-password")], detailSecrets: []) {
                await session.load()
                await session.select(saved.id)
            }
        }
    }
}
#endif
