import ApassyMacKit
import SwiftUI

struct ShareSheet: View {
    let model: SharingModel
    let subject: SharingPresentation.Subject
    let vaultName: String

    @Environment(\.dismiss) private var dismiss
    @State private var access: LinkAccess = .anyone
    @State private var addresses = ""
    @State private var expiry: LinkOptions.Expiry = .week
    @State private var oneTime = false
    @State private var copyFeedback = LinkCopyFeedback()
    /// Link first: it is the only way to share one item or folder.
    @State private var mode = Mode.link
    @State private var showsVault = false
    /// The unlock of the vault that showed the item or folder when the sheet opened.
    @State private var unlockID: String?

    init(model: SharingModel, subject: SharingPresentation.Subject, vaultName: String) {
        self.model = model
        self.subject = subject
        self.vaultName = vaultName
        _unlockID = State(initialValue: model.unlockID)
    }

    private var options: LinkOptions {
        LinkOptions(
            expiry: expiry, oneTime: oneTime,
            emails: access == .emails ? addresses.split(whereSeparator: { ",;".contains($0) || $0.isWhitespace })
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty } : nil
        )
    }

    private var created: String? {
        model.attempt?.outcome == .created ? model.attempt?.link : nil
    }

    private var liveLinks: [LinkRow] {
        model.sheetLinks?.links.filter { $0.state == .live } ?? []
    }

    private var block: String? {
        guard let snapshot = model.sheetLinks else { return "Apassy is checking the account." }
        switch snapshot.account {
        case .none: return "This Mac has no Apassy Connect account. Set up an account in Settings › Connect."
        case .opening: return "Apassy is opening the Connect account."
        case .signedOut: return "Sign in again in Settings › Connect."
        case .removed: return "This Mac no longer has access to the Connect account."
        case .open: break
        }
        if snapshot.connect?.noLinks == true { return "This relay does not offer links." }
        if snapshot.connect?.atLimit == true {
            return "This account has its most live links. Revoke a link in Settings › Connect › Public Links."
        }
        if access == .emails, snapshot.connect?.mail == false {
            return "This relay cannot send e-mail codes. Choose “Anyone with the link”."
        }
        if let emails = options.emails, !(1...20).contains(emails.count) {
            return "Enter 1 to 20 e-mail addresses."
        }
        return nil
    }

    private enum Mode: Hashable { case people, link }

    var body: some View {
        if showsVault {
            VaultShareSheet(model: model, vaultName: vaultName, unlockID: unlockID) {
                model.closePeople()
                showsVault = false
            }
        } else {
            sheet
        }
    }

    private var sheet: some View {
        SharingPanel(
            title: subject.count == nil ? "Share item" : "Share folder", canClose: !model.isWorking,
            close: { dismiss() }
        ) {
            R9Identity(symbol: subject.icon, title: subject.name, subtitle: subtitle)
            SharingLine()
            if let created {
                ready.id(created)
            } else {
                Picker("How to share", selection: $mode) {
                    Label("People", systemImage: "person.2").tag(Mode.people)
                    Label("Link", systemImage: "link").tag(Mode.link)
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .disabled(model.isWorking)
                .padding(.vertical, DS.s3)
                switch mode {
                case .people: people
                case .link: link
                }
            }
        } footer: {
            footer
        }
        .interactiveDismissDisabled(model.isWorking)
        .task(id: copyFeedback.expiresAt) { await copyFeedback.clearAfterExpiry() }
        .task(id: subject.id) {
            await model.openSheet(target: subject.target)
            await model.openPeople()
        }
        .onExitCommand {
            if model.attempt?.state == .checking {
                Task { await model.cancel(checkID: model.ownerCheck?.checkID) }
            } else if !model.isWorking {
                dismiss()
            }
        }
    }

    private var ready: some View {
        VStack(alignment: .leading, spacing: 0) {
            Label {
                Text(copyFeedback.isVisible ? "Link copied. Clears in 2 minutes." : "Link ready")
            } icon: {
                Icon(name: "circle-check").foregroundStyle(R9.ok)
            }
            .font(.system(size: 14, weight: .medium))
            .frame(minHeight: R9.rowHeight)
            if let error = model.sheetError { SharingNote(error, kind: .error) }
        }
    }

    // MARK: People

    @ViewBuilder private var people: some View {
        if let access = model.people {
            ForEach(access.people) { person in
                PersonAccessRow(
                    person: person.accessPerson, detail: person.detail(source: "Via \(vaultName) vault")
                ) {
                    Text(person.roleTitle).font(.system(size: 13)).foregroundStyle(R9.mut)
                }
                .accessibilityElement(children: .combine)
            }
            if access.others.isEmpty {
                SharingNote("No one else has synced access through Apassy Connect.")
            } else {
                SharingNote("""
                    People with access to the \(vaultName) vault see updates to this \(noun). \
                    Their access covers the whole vault.
                    """)
            }
            if let error = access.error { SharingNote(error, kind: .error) }
        } else {
            ProgressView("Reading who has access…").controlSize(.small).padding(.vertical, DS.s3)
        }
        SharingNote("""
            Apassy gives people synced access to a whole vault only. To share just this \(noun), \
            make a link. A link holds a copy and does not update.
            """)
    }

    private var noun: String { subject.count == nil ? "item" : "folder" }

    // MARK: Link

    @ViewBuilder private var link: some View {
        VStack(alignment: .leading, spacing: 0) {
            if !liveLinks.isEmpty {
                R9SectionHeader("Live links")
                ForEach(liveLinks) { row in
                    PublicLinkAccessRow(row: row, model: model, unlockID: unlockID).frame(minHeight: R9.rowHeight)
                    SharingLine()
                }
                R9SectionHeader("New link").padding(.top, DS.s4)
            }
            VStack(alignment: .leading, spacing: DS.s3) {
                Picker("Who can open it", selection: $access) {
                    Text("Anyone with the link").tag(LinkAccess.anyone)
                    Text("Only these e-mail addresses").tag(LinkAccess.emails)
                }
                if access == .emails {
                    TextField("E-mail addresses", text: $addresses).textFieldStyle(.roundedBorder)
                }
                Picker("Expires", selection: $expiry) {
                    ForEach(LinkOptions.Expiry.allCases) { expiry in Text(expiry.label).tag(expiry) }
                }
                Toggle("Show once", isOn: $oneTime)
            }
            .disabled(model.isWorking)
            .padding(.vertical, DS.s3)
            SharingNote("A link holds a copy. Later changes do not reach it.")
            SharingNote(EffectSentence.make(name: subject.name, count: subject.count, options: options))
            if let error = model.sheetError ?? block { SharingNote(error, kind: .error) }
        }
        .accessibilityHidden(model.ownerCheck != nil)
    }

    private var subtitle: String {
        guard let count = subject.count else { return "Credential · \(vaultName)" }
        return "Folder · \(count) \(count == 1 ? "credential" : "credentials") · \(vaultName)"
    }

    // MARK: Decide

    @ViewBuilder private var footer: some View {
        if let check = model.ownerCheck {
            SharingOwnerCheck(
                check: check, model: model, action: "Share", title: "Touch ID to share \(subject.name)"
            )
        } else {
            HStack(spacing: DS.s2) {
                if model.isWorking {
                    ProgressView().controlSize(.small)
                    Text(model.attempt?.state == .sending ? "Contacting Connect…" : "Waiting for the owner check…")
                        .font(.callout).foregroundStyle(R9.mut)
                }
                Spacer()
                if let created {
                    Button("Copy Link") {
                        let unlock = unlockID
                        Task { await copyFeedback.copy(created, model: model, in: unlock) }
                    }
                    .buttonStyle(R9SecondaryButtonStyle())
                    Button("Done") { dismiss() }
                        .buttonStyle(R9PrimaryButtonStyle())
                        .keyboardShortcut(.defaultAction)
                } else if model.attempt?.state == .checking {
                    Button("Cancel") { Task { await model.cancel(checkID: nil) } }
                        .buttonStyle(R9SecondaryButtonStyle())
                        .keyboardShortcut(.cancelAction)
                } else if !model.isWorking {
                    if mode == .people {
                        Button("Share Whole Vault…") { showsVault = true }
                            .buttonStyle(R9SecondaryButtonStyle())
                        Button("Done") { dismiss() }
                            .buttonStyle(R9PrimaryButtonStyle())
                            .keyboardShortcut(.defaultAction)
                    } else {
                        Button("Cancel") { dismiss() }
                            .buttonStyle(R9SecondaryButtonStyle())
                            .keyboardShortcut(.cancelAction)
                        if model.attempt?.retry == true {
                            Button("Try Again") {
                                let unlock = unlockID
                                Task { await model.retry(in: unlock) }
                            }
                                .buttonStyle(R9PrimaryButtonStyle())
                                .keyboardShortcut(.defaultAction)
                        } else {
                            Button("Create Link") {
                                let unlock = unlockID
                                Task {
                                    await model.createLink(target: subject.target, options: options, in: unlock)
                                }
                            }
                            .buttonStyle(R9PrimaryButtonStyle())
                            .keyboardShortcut(.defaultAction)
                            .disabled(block != nil)
                            .help(block ?? "Create a link to \(subject.name)")
                        }
                    }
                }
            }
        }
    }
}

#if DEBUG
#Preview("Share · Light") {
    SharingPreview { _, model in
        ShareSheet(model: model, subject: .init(target: .folder("work"), name: "Work", icon: "folder", count: 12), vaultName: "Personal")
    }
    .preferredColorScheme(.light)
}

#Preview("Share a folder with a long name · Dark") {
    SharingPreview { _, model in
        ShareSheet(
            model: model,
            subject: .init(target: .folder("work"), name: "Billing integration and nightly settlement service", icon: "folder", count: 12),
            vaultName: "Personal"
        )
    }
    .preferredColorScheme(.dark)
}
#endif
