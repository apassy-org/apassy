import ApassyMacKit
import SwiftUI

/// Who has synced access to the whole vault, and the steps that give or end it.
struct VaultShareSheet: View {
    let model: SharingModel
    let vaultName: String
    /// Set when the sheet of an item or folder opened this one.
    let back: (() -> Void)?

    private enum Pending: Equatable {
        case invite(VaultInvitee)
        case again(VaultPerson)
        case stop(VaultPerson)
    }

    @Environment(\.dismiss) private var dismiss
    @State private var pending: Pending?
    /// The unlock of the vault when the sheet opened.
    @State private var unlockID: String?

    /// `unlockID` is the one of the sheet that opened this one.
    init(model: SharingModel, vaultName: String, unlockID: String? = nil, back: (() -> Void)? = nil) {
        self.model = model
        self.vaultName = vaultName
        self.back = back
        _unlockID = State(initialValue: unlockID ?? model.unlockID)
    }

    var body: some View {
        SharingPanel(
            title: title, canClose: model.peopleStep?.state != .sending,
            back: goBack,
            close: { dismiss() }
        ) {
            R9Identity(symbol: "lock", title: vaultName, subtitle: "Entire vault")
            SharingLine()
            if let step = model.peopleStep, step.state == .code || step.state == .words {
                PeopleStepBody(step: step)
            } else if let pending {
                confirmation(pending)
            } else {
                members
            }
            if let error = model.peopleError { SharingNote(error, kind: .error) }
        } footer: {
            footer
        }
        .interactiveDismissDisabled(model.isPeopleWorking)
        .task { await model.openPeople() }
        .onChange(of: model.peopleStep?.state) { _, state in
            if state == .done { pending = nil }
        }
        .onExitCommand {
            if model.isPeopleWorking {
                Task { await model.cancel(checkID: model.ownerCheck?.checkID) }
            } else if pending != nil {
                pending = nil
            } else {
                dismiss()
            }
        }
    }

    private var goBack: (() -> Void)? {
        guard !model.isPeopleWorking else { return nil }
        guard pending != nil else { return back }
        return { pending = nil }
    }

    private var title: String {
        switch pending {
        case nil: "Share vault"
        case .invite, .again: "Share with a person"
        case .stop: "Stop sharing"
        }
    }

    // MARK: Members

    @ViewBuilder private var members: some View {
        SharingNote("""
            People can read and change every item in this vault, also new ones. \
            To join, a person needs the vault passphrase.
            """)
        if let people = model.people {
            switch people.account {
            case .none: SharingNote("This Mac has no Apassy Connect account. Set up an account in Settings › Connect.")
            case .opening: SharingNote("Apassy is opening the Connect account.")
            case .signedOut: SharingNote("Sign in again in Settings › Connect to change who has access.", kind: .warning)
            case .removed: SharingNote("This Mac no longer has access to the Connect account.", kind: .warning)
            case .open: EmptyView()
            }
            if people.scope == .none {
                if people.account == .open {
                    SharingNote("This vault does not sync with Apassy Connect. Turn on sync before you share it.")
                }
            } else {
                R9SectionHeader("Vault members").padding(.top, DS.s2)
                ForEach(people.people) { person in memberRow(person, people: people) }
                if let error = people.error { SharingNote(error, kind: .error) }
                if people.scope == .own { invitees(people) }
                if people.scope == .joined {
                    SharingNote("The owner of this vault decides who has access.")
                }
            }
        } else {
            ProgressView("Reading who has access…").controlSize(.small).padding(.vertical, DS.s3)
        }
    }

    private func memberRow(_ person: VaultPerson, people: VaultPeople) -> some View {
        PersonAccessRow(person: person.accessPerson, detail: person.detail(source: "Entire vault")) {
            HStack(spacing: DS.s2) {
                Text(person.roleTitle).font(.system(size: 13)).foregroundStyle(R9.mut)
                if person.canStop, people.account == .open {
                    Menu {
                        if person.state == .notAccepted || person.state == .reset {
                            Button("Compare Words Again…") { choose(.again(person)) }
                        }
                        Button("Stop Sharing…", role: .destructive) { choose(.stop(person)) }
                    } label: {
                        Icon(name: "ellipsis").frame(width: DS.iconButton, height: DS.iconButton)
                            .contentShape(Rectangle())
                    }
                    .menuStyle(.button)
                    .buttonStyle(.plain)
                    .foregroundStyle(R9.mut)
                    .menuIndicator(.hidden)
                    .fixedSize()
                    .disabled(model.isWorking)
                    .accessibilityLabel("Manage access of \(person.displayName)")
                }
            }
        }
        .accessibilityElement(children: .contain)
    }

    @ViewBuilder private func invitees(_ people: VaultPeople) -> some View {
        if let invite = people.invite {
            R9SectionHeader("Share with your family or team").padding(.top, DS.s4)
            ForEach(invite) { person in
                PersonAccessRow(
                    person: AccessPerson(id: person.accountID, name: person.name),
                    detail: person.known ? "You compared words before" : "First time sharing"
                ) {
                    Button("Invite…") { choose(.invite(person)) }
                        .buttonStyle(R9SecondaryButtonStyle())
                        .disabled(model.isWorking || people.account != .open)
                        .accessibilityLabel("Invite \(person.name)")
                }
                .accessibilityElement(children: .contain)
            }
            if invite.isEmpty {
                SharingNote("There is no one else to invite. Add people to your family or team in Settings › Connect.")
            }
        } else if people.refreshing {
            ProgressView("Reading your family or team…").controlSize(.small).padding(.vertical, DS.s3)
        }
    }

    private func choose(_ next: Pending) {
        model.closePeople()
        pending = next
    }

    // MARK: Confirm

    @ViewBuilder private func confirmation(_ pending: Pending) -> some View {
        R9SectionHeader("Access after this step").padding(.top, DS.s3)
        AccessChangeList(changes: changes(pending))
        switch pending {
        case .invite(let person):
            SharingNote("\(person.name) can read and change every item in \(vaultName), also new ones.", kind: .warning)
            SharingNote("Give the vault passphrase to \(person.name) yourself. Apassy never sends it.")
            if !person.known {
                SharingNote("Next, \(person.name) enters a code, and you both compare six words.")
            }
        case .again(let person):
            SharingNote("\(person.displayName) enters a new code, and you both compare six words.")
        case .stop(let person):
            SharingNote("""
                The vault stops syncing with \(person.displayName). They keep the copy that is on their devices. \
                Change the secrets that matter.
                """, kind: .warning)
            if !(model.sheetLinks?.links.isEmpty ?? true) {
                SharingNote("Public links stay open until you revoke them.")
            }
        }
    }

    /// Every other person of the vault with the one that changes, by name.
    private func changes(_ pending: Pending) -> [AccessChange] {
        let now = model.people?.grants(vaultName: vaultName) ?? []
        switch pending {
        case .invite(let person):
            let grant = AccessGrant(
                person: AccessPerson(id: person.accountID, name: person.name), role: .edit,
                source: .vault(name: vaultName)
            )
            return AccessChange.between(now, now + [grant])
        case .again:
            return AccessChange.between(now, now)
        case .stop(let person):
            return AccessChange.between(now, now.filter { $0.person.id != person.accountID })
        }
    }

    // MARK: Decide

    @ViewBuilder private var footer: some View {
        if let check = model.ownerCheck {
            SharingOwnerCheck(
                check: check, model: model, action: isStopping ? "Stop Sharing" : "Share",
                title: isStopping ? "Touch ID to stop sharing" : "Touch ID to share \(vaultName)"
            )
        } else if let step = model.peopleStep, step.state == .code || step.state == .words {
            PeopleStepFooter(step: step, model: model)
        } else {
            HStack(spacing: DS.s2) {
                if model.isPeopleWorking {
                    ProgressView().controlSize(.small)
                    Text("Contacting Connect…").font(.callout).foregroundStyle(R9.mut)
                } else if model.peopleStep?.state == .done, pending == nil {
                    Icon(name: "circle-check").foregroundStyle(R9.ok)
                    Text("Access updated").font(.callout).foregroundStyle(R9.fg)
                }
                Spacer()
                if let pending {
                    Button("Cancel") {
                        if model.isPeopleWorking { Task { await model.cancel(checkID: nil) } } else { self.pending = nil }
                    }
                    .buttonStyle(R9SecondaryButtonStyle())
                    .disabled(model.peopleStep?.state == .sending)
                    if isStopping {
                        Button("Stop Sharing", role: .destructive) { start(pending) }
                            .buttonStyle(R9PrimaryButtonStyle())
                            .disabled(model.isWorking)
                    } else {
                        Button("Continue") { start(pending) }
                            .buttonStyle(R9PrimaryButtonStyle())
                            .disabled(model.isWorking)
                    }
                } else {
                    Button("Done") { dismiss() }
                        .buttonStyle(R9PrimaryButtonStyle())
                        .keyboardShortcut(.defaultAction)
                        .disabled(model.isPeopleWorking)
                }
            }
        }
    }

    private var isStopping: Bool {
        if case .stop = pending { return true }
        return false
    }

    private func start(_ pending: Pending) {
        let unlock = unlockID
        Task {
            switch pending {
            case .invite(let person): await model.shareVault(with: person, in: unlock)
            case .again(let person): await model.shareVaultAgain(with: person, in: unlock)
            case .stop(let person): await model.stopSharingVault(with: person, in: unlock)
            }
        }
    }
}

/// The code for the other person, or the six words that both devices show.
struct PeopleStepBody: View {
    let step: PeopleStep

    var body: some View {
        if step.state == .code {
            R9SectionHeader("Send the code to \(step.person)").padding(.top, DS.s3)
            SharingNote("""
                Copy the code and send it to \(step.person). They enter it in Apassy under \
                “Join a shared vault”. The code works one time\(expiry).
                """)
            SharingNote("Keep this window open. The words show here when \(step.person) enters the code.")
        } else if let words = step.words {
            R9SectionHeader("Compare the words with \(step.person)").padding(.top, DS.s3)
            LazyVGrid(columns: Array(repeating: GridItem(.flexible(), alignment: .leading), count: 3), spacing: DS.s3) {
                ForEach(Array(words.enumerated()), id: \.offset) { index, word in
                    HStack(spacing: DS.s2) {
                        Text("\(index + 1)").foregroundStyle(R9.mut).monospacedDigit()
                        Text(verbatim: word).fontWeight(.semibold).foregroundStyle(R9.fg)
                    }
                    .font(.system(size: 16))
                    .accessibilityElement(children: .ignore)
                    .accessibilityLabel("Word \(index + 1): \(word)")
                }
            }
            .padding(.vertical, DS.s4)
            SharingNote(device)
            SharingNote("Read the words to each other in a call or in person. If one word differs, stop.", kind: .warning)
        }
    }

    private var expiry: String {
        guard let end = step.expiresAt else { return "" }
        let time = Date(timeIntervalSince1970: TimeInterval(end)).formatted(date: .omitted, time: .shortened)
        return ", until \(time)"
    }

    private var device: String {
        guard let device = step.device, !device.isEmpty else { return "Both devices must show the same words." }
        return "“\(device)” of \(step.person) must show the same words."
    }
}

struct PeopleStepFooter: View {
    let step: PeopleStep
    let model: SharingModel
    @State private var copied = false

    var body: some View {
        HStack(spacing: DS.s2) {
            if step.state == .code {
                ProgressView().controlSize(.small)
                Text(copied ? "Code copied. Clears in 2 minutes." : "Waiting for \(step.person)…")
                    .font(.callout).foregroundStyle(R9.mut)
                Spacer()
                Button("Cancel") { Task { await model.cancel(checkID: nil) } }
                    .buttonStyle(R9SecondaryButtonStyle())
                    .keyboardShortcut(.cancelAction)
                Button("Copy Code") {
                    Task {
                        guard await model.copyShareCode() else { return }
                        copied = true
                        AccessibilityNotification.Announcement("Code copied. Clears in 2 minutes.").post()
                    }
                }
                .buttonStyle(R9PrimaryButtonStyle())
            } else {
                Spacer()
                Button("They Don’t Match") { Task { await model.confirmWords(matches: false) } }
                    .buttonStyle(R9SecondaryButtonStyle())
                // No default key: the owner must compare the words first.
                Button("The Words Match") { Task { await model.confirmWords(matches: true) } }
                    .buttonStyle(R9PrimaryButtonStyle())
            }
        }
    }
}

#if DEBUG
#Preview("Share vault · Light") {
    SharingPreview { _, model in VaultShareSheet(model: model, vaultName: "Personal") }
        .preferredColorScheme(.light)
}

#Preview("Share vault · Dark") {
    SharingPreview { _, model in VaultShareSheet(model: model, vaultName: "Personal") }
        .preferredColorScheme(.dark)
}
#endif
