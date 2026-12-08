import ApassyMacKit
import SwiftUI

struct ItemConfirmSheet: View {
    let kind: ItemConfirmation
    let item: ItemDetails
    let model: ItemEditModel

    @Environment(\.dismiss) private var dismiss
    @State private var error: String?
    @State private var isWorking = false

    var body: some View {
        VStack(alignment: .leading, spacing: DS.s3) {
            Tile(icon: kind == .delete ? "trash-2" : "archive", size: DS.lead)
            Text(kind == .delete ? "Delete credential?" : "Archive credential?")
                .font(.system(size: 13, weight: .semibold))
            Text(item.name)
                .lineLimit(1)
                .help(item.name)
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
