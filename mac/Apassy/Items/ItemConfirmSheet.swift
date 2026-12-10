import ApassyMacKit
import SwiftUI

struct ItemConfirmSheet: View {
    let kind: ItemConfirmation
    let item: ItemDetails
    let model: ItemEditModel

    @Environment(\.dismiss) private var dismiss
    @State private var error: String?
    @State private var isWorking = false

    private var title: String {
        "\(kind == .delete ? "Delete" : "Archive") “\(item.name)”?"
    }

    var body: some View {
        VStack(alignment: .leading, spacing: DS.s3) {
            Tile(icon: kind == .delete ? "trash-2" : "archive", size: DS.lead)
            Text(title)
                .font(.system(size: 13, weight: .semibold))
                .lineLimit(4)
                .fixedSize(horizontal: false, vertical: true)
                .help(title)
            Text(kind == .delete
                ? "Apassy removes the credential and its agent settings from the vault file. You cannot undo this."
                : "Agents cannot use an archived credential. The vault keeps the credential and its history. You can find it with search and restore it."
            )
            .font(.callout)
            .fixedSize(horizontal: false, vertical: true)
            if let error {
                Text(error).font(.callout).foregroundStyle(Color.warningText)
            }
            HStack(spacing: DS.s2) {
                Button("Cancel") { dismiss() }
                    .frame(maxWidth: .infinity)
                    .keyboardShortcut(.cancelAction)
                    .disabled(isWorking)
                if kind == .archive {
                    Button("Archive", action: archive)
                        .frame(maxWidth: .infinity)
                        .disabled(isWorking)
                } else {
                    Button("Delete", role: .destructive) {
                        dismiss()
                        Task { await model.delete(id: item.id, revision: item.revision) }
                    }
                    .frame(maxWidth: .infinity)
                }
            }
            .controlSize(.large)
        }
        .padding(DS.s5)
        .frame(width: 280)
        .background(.background)
        .onKeyPress(.return) { kind.allowsDefaultAction ? .ignored : .handled }
        .interactiveDismissDisabled(isWorking)
    }

    private func archive() {
        guard !isWorking else { return }
        isWorking = true
        Task {
            defer { isWorking = false }
            do {
                try await model.archive(id: item.id, revision: item.revision)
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
