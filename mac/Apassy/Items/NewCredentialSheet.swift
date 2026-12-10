import ApassyMacKit
import SwiftUI

struct NewCredentialSheet: View {
    let model: ItemEditModel
    let session: SessionModel

    @Environment(\.dismiss) private var dismiss
    @Environment(\.mainWindowContentHeight) private var contentHeight
    @State private var editor = ItemEditorDraft()
    @State private var error: String?
    @State private var isSaving = false

    var body: some View {
        VStack(spacing: 0) {
            Form {
                ItemDraftFields(editor: $editor, stored: nil)
                if let error {
                    Text(error).font(.callout).foregroundStyle(Color.warningText)
                }
            }
            .formStyle(.grouped)
            .disabled(isSaving)
            Divider()
            HStack(spacing: DS.s2) {
                Spacer()
                Button("Cancel") { dismiss() }
                    .keyboardShortcut(.cancelAction)
                    .disabled(isSaving)
                Button("Create Credential", action: save)
                    .buttonStyle(.borderedProminent)
                    .disabled(editor.draft.name.isEmpty || isSaving)
            }
            .padding(DS.s4)
            .background(.background)
        }
        .frame(width: DS.sheet, height: min(520, contentHeight))
        .navigationTitle("New Credential")
        .interactiveDismissDisabled(isSaving)
        .onDisappear { editor.wipeInputs() }
    }

    private func save() {
        guard !isSaving else { return }
        let input = editor.consume()
        let vault = session.session?.vault
        isSaving = true
        error = nil
        Task {
            defer { isSaving = false }
            do {
                let saved = try await model.save(input.draft, secrets: input.secrets, detailSecrets: input.details)
                dismiss()
                guard session.session?.state == .unlocked, session.session?.vault == vault else { return }
                if session.kind != input.draft.kind { session.kind = nil }
                session.query = ""
                await session.search()
                await session.select(saved.id)
            } catch {
                self.error = ItemEditModel.displayMessage(error)
            }
        }
    }
}
