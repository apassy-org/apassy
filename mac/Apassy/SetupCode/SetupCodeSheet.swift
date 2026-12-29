import ApassyMacKit
import SwiftUI

/// Opens "Save One-Time Code" for a setup link when the vault is unlocked. While another sheet is
/// open, macOS shows this one after it. A lock or another active vault closes it, and the link waits
/// for the next unlocked vault.
struct SetupCodePresentation: ViewModifier {
    let session: SessionModel
    let navigation: R9WindowNavigation

    @Environment(SetupCodeInbox.self) private var inbox: SetupCodeInbox?
    @Environment(ItemEditModel.self) private var editor: ItemEditModel?
    @State private var form: SetupCodeForm?

    private struct Mark: Equatable {
        let sequence: UInt64?
        let isUnlocked: Bool
        let isWorking: Bool
        let vault: Session.Vault?
        let isOpen: Bool
    }

    private var mark: Mark {
        Mark(
            sequence: inbox?.sequence, isUnlocked: session.session?.state == .unlocked,
            isWorking: session.isWorking, vault: session.session?.vault, isOpen: form != nil
        )
    }

    func body(content: Content) -> some View {
        content
            .sheet(item: shownForm) { form in
                SetupCodeSheet(form: form, session: session) { saved in
                    navigation.openItem(saved.id, in: session)
                }
            }
            .alert("One-Time Code", isPresented: showsRefusal) {
                Button("OK", role: .cancel) { inbox?.clearRefusal() }
            } message: {
                Text(inbox?.refusal ?? "")
            }
            .onChange(of: mark, initial: true) { old, mark in
                if form != nil, !mark.isUnlocked || mark.vault != old.vault {
                    form = nil
                    inbox?.putBack()
                } else if form == nil, mark.isUnlocked, !mark.isWorking, let inbox, let editor,
                          let link = inbox.open() {
                    form = SetupCodeForm(link: link, core: session.core, editor: editor)
                }
            }
    }

    /// SwiftUI writes nil only when the owner closes the sheet or the save ends.
    private var shownForm: Binding<SetupCodeForm?> {
        Binding { form } set: { new in
            guard new == nil, form != nil else { return }
            form = nil
            inbox?.close()
        }
    }

    private var showsRefusal: Binding<Bool> {
        Binding { inbox?.refusal != nil } set: { if !$0 { inbox?.clearRefusal() } }
    }
}

struct SetupCodeSheet: View {
    @Bindable var form: SetupCodeForm
    let session: SessionModel
    let saved: (ItemSaved) -> Void

    @Environment(\.dismiss) private var dismiss

    var body: some View {
        SharingPanel(title: "Save One-Time Code", canClose: !form.isSaving, close: { dismiss() }) {
            R9Identity(symbol: "key-round", title: form.link.name, subtitle: account)
            SharingLine()
            if form.isLoading {
                ProgressView("Loading…").controlSize(.small).padding(.vertical, R9.inset)
            } else {
                chooser.disabled(form.isSaving)
            }
        } footer: {
            footer
        }
        .interactiveDismissDisabled(form.isSaving)
        .task { await form.load() }
        .onDisappear { form.wipe() }
    }

    /// The account under the service. A link without a service already has the account as its title.
    private var account: String { form.link.issuer.isEmpty ? "" : form.link.account }

    @ViewBuilder private var chooser: some View {
        row(.newLogin, icon: "plus", title: "New login", subtitle: "")
        if form.choice == .newLogin { newLogin }
        if form.hasLogins {
            TextField("Search logins", text: $form.query)
                .textFieldStyle(.roundedBorder)
                .padding(.top, DS.s4)
                .padding(.bottom, DS.s2)
            LazyVStack(spacing: 0) {
                ForEach(form.shownLogins) { login in
                    row(
                        .login(login.id), icon: login.kind.icon, title: login.name,
                        subtitle: form.usernames[login.id] ?? login.service
                    )
                }
            }
            if form.shownLogins.isEmpty { SharingNote("No logins found.") }
        }
    }

    private var newLogin: some View {
        VStack(spacing: DS.s2) {
            TextField("Name", text: $form.name)
            TextField("Username", text: $form.username)
            SecureField("Password", text: $form.password)
            TextField("Website (optional)", text: $form.website, prompt: Text("Website, for example https://example.com"))
        }
        .textFieldStyle(.roundedBorder)
        .padding(.vertical, DS.s3)
    }

    private func row(_ choice: SetupCodeForm.Choice, icon: String, title: String, subtitle: String) -> some View {
        let isSelected = form.choice == choice
        return VStack(spacing: 0) {
            Button { Task { await form.choose(choice) } } label: {
                HStack(spacing: DS.s3) {
                    Icon(name: icon).foregroundStyle(isSelected ? R9.link : R9.mut)
                    VStack(alignment: .leading, spacing: DS.s0_5) {
                        Text(verbatim: title).font(.system(size: 14)).foregroundStyle(R9.fg)
                        if !subtitle.isEmpty {
                            Text(verbatim: subtitle).font(.system(size: 12)).foregroundStyle(R9.mut)
                        }
                    }
                    .lineLimit(1)
                    Spacer(minLength: DS.s2)
                    if isSelected { Icon(name: "check").foregroundStyle(R9.link) }
                }
                .padding(.horizontal, DS.s2)
                .frame(minHeight: R9.rowHeight)
                .background(isSelected ? R9.selection : .clear, in: RoundedRectangle(cornerRadius: DS.rLg))
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityAddTraits(isSelected ? .isSelected : [])
            SharingLine()
        }
    }

    // The messages stay beside the button, because the list can be long.
    private var footer: some View {
        VStack(alignment: .leading, spacing: 0) {
            if let error = form.error {
                SharingNote(error, kind: .error)
            } else if form.replaces != nil {
                SharingNote("This login already has a code. The new one replaces it.", kind: .warning)
            }
            HStack(spacing: DS.s2) {
                if session.vaults.count > 1, let vault = session.session?.vault {
                    Text(verbatim: "Saves to \(vault.name)")
                        .font(.system(size: 13))
                        .foregroundStyle(R9.mut)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
                Spacer()
                Button("Cancel") { dismiss() }
                    .buttonStyle(R9SecondaryButtonStyle())
                    .keyboardShortcut(.cancelAction)
                    .disabled(form.isSaving)
                Button(form.replaces == nil ? "Save Code" : "Replace Code", action: save)
                    .buttonStyle(R9PrimaryButtonStyle())
                    .disabled(!form.canSave)
            }
        }
    }

    private func save() {
        Task {
            guard let item = await form.save() else { return }
            dismiss()
            saved(item)
        }
    }
}

#if DEBUG
#Preview("One-time code · Light") {
    SetupCodePreview().preferredColorScheme(.light)
}

#Preview("One-time code · Dark") {
    SetupCodePreview().preferredColorScheme(.dark)
}

private struct SetupCodePreview: View {
    private static let url = URL(
        string: "otpauth://totp/GitHub:owner@example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub"
    )!

    var body: some View {
        FixturePreview { session in
            if session.session?.state == .unlocked, let link = try? SetupCodeLink(Self.url) {
                SetupCodeSheet(
                    form: SetupCodeForm(link: link, core: session.core, editor: ItemEditModel(core: session.core)),
                    session: session, saved: { _ in }
                )
            }
        }
    }
}
#endif
