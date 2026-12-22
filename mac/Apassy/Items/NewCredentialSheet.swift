import ApassyMacKit
import SwiftUI

/// "New Credential": the type first, then its fields.
struct NewCredentialSheet: View {
    let model: ItemEditModel
    let session: SessionModel

    @Environment(\.dismiss) private var dismiss
    @Environment(\.mainWindowContentHeight) private var contentHeight
    @Environment(R9WindowNavigation.self) private var navigation: R9WindowNavigation?
    /// The active vault when the form opened. The form saves to no other vault.
    @State private var destination: Session.Vault?
    /// The unlock of `destination`. The core refuses the save after it ended.
    @State private var unlockID: String?
    @State private var editor: ItemEditorDraft?
    @State private var confirmsTypeChange = false
    @State private var error: String?
    @State private var isSaving = false

    var body: some View {
        VStack(spacing: 0) {
            if let editor {
                header(editor.type)
                Form {
                    ItemDraftFields(editor: Binding { self.editor ?? editor } set: { self.editor = $0 }, stored: nil)
                        .disabled(isSaving)
                    ItemDraftProblems(editor: editor)
                    if let error {
                        Text(error).font(.callout).foregroundStyle(Color.warningText)
                    }
                }
                .formStyle(.grouped)
            } else {
                R9TemplateTypeList { type in editor = ItemEditorDraft(type) }
            }
            Divider()
            HStack(spacing: DS.s2) {
                if let destination, session.vaults.count > 1 {
                    Text("Saves to \(destination.name)")
                        .font(.system(size: 13))
                        .foregroundStyle(R9.mut)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
                Spacer()
                Button("Cancel") { dismiss() }
                    .keyboardShortcut(.cancelAction)
                    .disabled(isSaving)
                if let editor {
                    Button("Create Credential", action: save)
                        .buttonStyle(.borderedProminent)
                        .disabled(isSaving || !editor.canSave)
                }
            }
            .padding(DS.s4)
            .background(.background)
        }
        .frame(width: DS.sheet, height: min(560, contentHeight))
        .navigationTitle("New Credential")
        .interactiveDismissDisabled(isSaving)
        .confirmationDialog("Change the type?", isPresented: $confirmsTypeChange) {
            Button("Change Type", role: .destructive, action: changeType)
            Button("Keep Editing", role: .cancel) {}
        } message: {
            Text("Apassy clears what you typed in this form.")
        }
        .onAppear { if destination == nil { destination = session.session?.vault } }
        .task {
            // After a choice of another vault, the vault list can still be on its way. The core model
            // already has the unlock that the session on the screen came with.
            let unlock = await session.core.activeUnlockID
            if unlockID == nil, session.session?.vault == destination { unlockID = unlock }
        }
        .onDisappear { editor?.wipeInputs() }
    }

    private func header(_ type: R9TemplateType) -> some View {
        HStack(spacing: DS.s3) {
            R9Identity(symbol: type.symbol, title: type.title, subtitle: type.summary)
            Spacer(minLength: DS.s3)
            Button("Change Type…") {
                if editor?.hasInput == true || editor?.draft.name.isEmpty == false {
                    confirmsTypeChange = true
                } else {
                    changeType()
                }
            }
            .disabled(isSaving)
        }
        .padding(.horizontal, R9.inset)
    }

    private func changeType() {
        editor?.wipeInputs()
        editor = nil
        error = nil
    }

    private func save() {
        guard !isSaving, let editor else { return }
        error = nil
        guard let vault = destination, session.session?.state == .unlocked, session.session?.vault == vault else {
            error = "The vault changed. Close this form and start again."
            return
        }
        let input: ItemEditorDraft.Submission
        do throws(R9TemplateError) {
            input = try editor.submission()
        } catch {
            self.error = error.message
            return
        }
        isSaving = true
        let unlock = unlockID
        Task {
            defer { isSaving = false }
            do {
                let saved = try await model.save(
                    input.draft, in: unlock, secrets: input.secrets, detailSecrets: input.details
                )
                // Only a saved form drops what the owner typed. A refused one keeps it.
                self.editor?.wipeInputs()
                await show(saved, vault: vault)
            } catch {
                self.error = editor.refusal(error)
            }
        }
    }

    private func show(_ saved: ItemSaved, vault: Session.Vault) async {
        dismiss()
        guard session.session?.state == .unlocked, session.session?.vault == vault else { return }
        // It also clears a type filter of the same kind, which `session.kind` cannot tell apart.
        navigation?.openItem(saved.id, in: session)
        await session.search()
        if navigation == nil { await session.select(saved.id) }
    }
}

/// The first step of "New Credential" while more than one vault is unlocked.
struct NewCredentialVaultSheet: View {
    let session: SessionModel
    /// Gets the `VaultStatus.id` of the vault.
    let choose: (String) -> Void

    @Environment(\.dismiss) private var dismiss
    @Environment(\.mainWindowContentHeight) private var contentHeight
    @State private var highlighted: String?
    @FocusState private var isFocused: Bool

    /// The active vault first. A vault that locks leaves the list.
    private var vaults: [VaultStatus] {
        let unlocked = session.multiVault.unlockedVaults
        return unlocked.filter(\.isActive) + unlocked.filter { !$0.isActive }
    }

    private var current: String? {
        vaults.contains { $0.id == highlighted } ? highlighted : vaults.first?.id
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                R9Identity(symbol: "key-round", title: "New Credential", subtitle: "Choose the vault to save it in.")
                Spacer(minLength: 0)
            }
            .padding(.horizontal, R9.inset)
            Divider()
            ScrollView {
                VStack(spacing: 0) {
                    ForEach(vaults) { vault in
                        Button { choose(vault.id) } label: { row(vault) }
                            .buttonStyle(.plain)
                            .background(vault.id == current ? R9.selection : .clear)
                            .onHover { if $0 { highlighted = vault.id } }
                    }
                }
            }
            .focusable()
            .focusEffectDisabled()
            .focused($isFocused)
            .onAppear { isFocused = true }
            .onKeyPress(.downArrow) { move(1) }
            .onKeyPress(.upArrow) { move(-1) }
            .onKeyPress(.return) {
                if let current { choose(current) }
                return .handled
            }
            .background(R9.panel)
            .disabled(session.isWorking)
            Divider()
            HStack(alignment: .top, spacing: DS.s3) {
                Text("Apassy makes the chosen vault the active one. All vaults stay unlocked. Waiting requests of the earlier active vault are denied.")
                    .font(.system(size: 13))
                    .foregroundStyle(R9.mut)
                    .fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: 0)
                Button("Cancel") { dismiss() }
                    .keyboardShortcut(.cancelAction)
            }
            .padding(DS.s4)
            .background(.background)
        }
        .frame(width: DS.sheet, height: min(360, contentHeight))
        .navigationTitle("New Credential")
    }

    private func row(_ vault: VaultStatus) -> some View {
        HStack(spacing: DS.s3) {
            Icon(name: "shield-check")
                .foregroundStyle(R9.mut)
                .frame(width: DS.s6)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: DS.s0_5) {
                Text(verbatim: vault.name).font(.system(size: 14)).foregroundStyle(R9.fg)
                Text(vault.isActive ? "Active vault" : "Becomes the active vault")
                    .font(.system(size: 12))
                    .foregroundStyle(R9.mut)
            }
            Spacer(minLength: DS.s3)
        }
        .padding(.horizontal, R9.inset)
        .padding(.vertical, DS.s1)
        .frame(minHeight: R9.rowHeight)
        .contentShape(Rectangle())
        .accessibilityElement(children: .combine)
    }

    private func move(_ step: Int) -> KeyPress.Result {
        let vaults = vaults
        guard let index = vaults.firstIndex(where: { $0.id == current }),
              vaults.indices.contains(index + step) else { return .handled }
        highlighted = vaults[index + step].id
        return .handled
    }
}
