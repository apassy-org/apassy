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
        VStack(alignment: .leading, spacing: DS.s4) {
            Text("\(kind == .delete ? "Delete" : "Archive") “\(item.name)”?")
                .font(.headline)
            Text(kind == .delete
                ? "Apassy removes the credential and its agent settings from the vault file. You cannot undo this."
                : "Agents cannot use an archived credential. It stays in the vault with its history, and a search or the \"Archived\" filter finds it. Restoring it asks for your passphrase."
            )
            .foregroundStyle(.secondary)
            if let error {
                Text(error).font(.callout).foregroundStyle(Color.warningText)
            }
            HStack(spacing: DS.s2) {
                Spacer()
                Button("Cancel") { dismiss() }
                    .keyboardShortcut(.cancelAction)
                    .disabled(isWorking)
                if kind.allowsDefaultAction {
                    Button("Archive", action: archive)
                        .buttonStyle(.borderedProminent)
                        .keyboardShortcut(.defaultAction)
                        .disabled(isWorking)
                } else {
                    Button("Delete", role: .destructive) {
                        dismiss()
                        Task { await model.delete(id: item.id, revision: item.revision) }
                    }
                    .buttonStyle(.borderedProminent)
                }
            }
        }
        .padding(DS.s5)
        .frame(width: 380)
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
