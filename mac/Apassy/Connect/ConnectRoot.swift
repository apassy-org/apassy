import AppKit
import ApassyMacKit
import SwiftUI

struct ConnectRoot: View, AppDomain {
    static let isAvailable = ConnectDomain.isAvailable
    private static var model: ConnectModel?

    @Environment(ConnectModel.self) private var account: ConnectModel?
    @Environment(AppRouter.self) private var router
    @Environment(\.accountOpenVaultPresenter) private var openVault

    var body: some View {
        if let account {
            AccountPane(model: account) {
                router.showMain()
            } syncAgain: {
                router.openSettings(section: "vault")
            }
            .task { await account.showPane() }
            .onDisappear { account.hidePane() }
            .sheet(item: Binding(
                get: { account.sheet },
                set: { if $0 == nil, account.sheet != nil { account.dismissSheetFromWindow() } }
            )) { sheet in
                AccountFlowSheet(model: account, sheet: sheet, openVault: openVault)
            }
        }
    }

    static func start(_ context: DomainContext) {
        guard isAvailable, model == nil else { return }
        let model = ConnectModel(core: context.core, openURL: { url in
            if !simulated { NSWorkspace.shared.open(url) }
        })
        self.model = model
        model.follow(context.session)
        model.start()
    }

    static func stop() {
        model?.stop()
        model = nil
    }

    static func receive(_ event: CoreEvent) async {
        model?.receive(event)
    }

    static func inject(_ context: DomainContext) -> some ViewModifier {
        start(context)
        return ConnectEnvironment(model: model, session: context.session)
    }

    static var simulated: Bool {
        #if DEBUG
        let arguments = ProcessInfo.processInfo.arguments
        if let flag = arguments.firstIndex(of: "-ApassyFakeCore") {
            return arguments.dropFirst(flag + 1).first == "YES"
        }
        #endif
        return false
    }
}

private struct ConnectEnvironment: ViewModifier {
    let model: ConnectModel?
    let session: SessionModel

    func body(content: Content) -> some View {
        content
            .environment(model)
            .environment(\.devicesAccount, model)
            // A click on Lock closes the account and device sheets at once and erases their codes,
            // in every window and also when the Account pane was never shown.
            .onChange(of: session.isLocking, initial: true) { _, locking in
                model?.setLocking(locking)
            }
    }
}

extension EnvironmentValues {
    @Entry var accountOpenVaultPresenter: (any OpenVaultPresenting)? = nil
    @Entry var devicesAccount: (any AccountDevices)? = nil
}

struct AccountPane: View {
    let model: ConnectModel
    let unlock: () -> Void
    let syncAgain: () -> Void

    var body: some View {
        Form {
            if let snapshot = model.snapshot {
                switch snapshot.state {
                case "none": setup(snapshot)
                case "open": account(snapshot, editable: true)
                case "unreachable": account(snapshot, editable: false)
                default:
                    if let notice = snapshot.stateNotice {
                        Section { noticeRow(notice) }
                    }
                }
            } else if model.errorCode != nil {
                Section {
                    noticeRow(.init(text: "Apassy could not read the account.",
                                    instruction: "Try again.", action: .refresh))
                }
            } else {
                Section {
                    HStack(spacing: DS.s2) {
                        ProgressView().controlSize(.small)
                        Text("Opening your account…").foregroundStyle(.secondary)
                    }
                    .accessibilityElement(children: .combine)
                }
            }
        }
        .formStyle(.grouped)
        .disabled(model.isDeviceFlowActive)
    }

    private func setup(_ snapshot: AccountSnapshot) -> some View {
        Section {
            Text("An account syncs your vaults through Apassy Connect and keeps your devices in one list. You do not need one for iCloud Drive.")
                .fixedSize(horizontal: false, vertical: true)
            VStack(alignment: .leading, spacing: DS.s2) {
                PrimaryButton(title: "Create Account…") { show(.create) }
                Button("Add This Mac to an Account…") { show(.join) }
                Button("Recover an Account…") { show(.recover) }
                    .buttonStyle(.link)
                    .disabled(!snapshot.canRecover)
                if !snapshot.canRecover {
                    Text("Open a vault first.").font(.callout).foregroundStyle(.secondary)
                }
            }
            .padding(.vertical, DS.s1)
        }
    }

    @ViewBuilder
    private func account(_ snapshot: AccountSnapshot, editable: Bool) -> some View {
        Section("Account") {
            if let name = snapshot.name {
                LabeledContent("Name", value: AccountText.plain(name))
            }
            if let id = snapshot.accountId {
                LabeledContent {
                    Button {
                        AccountClipboard.copy(id)
                    } label: {
                        Icon(name: "copy")
                    }
                    .help("Copy Account ID")
                    .accessibilityLabel("Copy Account ID")
                } label: {
                    Text("Account ID")
                    Text(AccountText.plain(id)).font(.system(.callout, design: .monospaced))
                }
            }
            if let checked = snapshot.checkedAt {
                let date = Date(timeIntervalSince1970: Double(checked))
                TimelineView(.periodic(from: .now, by: 60)) { context in
                    Text("Checked \(date.formatted(.relative(presentation: .named, unitsStyle: .wide)))")
                        .foregroundStyle(.secondary)
                        .id(context.date)
                }
            }
            if let group = snapshot.group {
                Text(AccountText.plain(group)).foregroundStyle(.secondary)
            }
            if let notice = snapshot.stateNotice ?? snapshot.recoveryNotice {
                noticeRow(notice)
            } else if model.recoveryCopies > 0 {
                let count = model.recoveryCopies
                noticeRow(.init(text: count == 1 ? "1 vault must sync again." : "\(count) vaults must sync again.",
                                action: .syncAgain))
            } else if model.sheet == nil, model.errorCode != nil {
                noticeRow(.init(text: "Apassy could not finish the account action.",
                                instruction: "Try again.", action: .refresh))
            }
        }
        if editable {
            Section("Plan") {
                if let plan = snapshot.plan {
                    if plan.status != "none" { Text(AccountText.plain(plan.name)) }
                    if let notice = model.notice(for: plan) { noticeRow(notice) }
                } else {
                    noticeRow(.init(text: "Choose a plan to sync through Apassy Connect.", action: .choosePlan))
                }
            }
            Section("Security") {
                LabeledContent("Recovery code") {
                    Button("Make a New Recovery Code…") { show(.newCode) }
                }
            }
            Section("This Mac") {
                LabeledContent("Sign out of this Mac") {
                    Button("Sign Out…") { show(.signOut) }
                }
                LabeledContent {
                    Button("Delete Account…", role: .destructive) { show(.delete) }
                        .disabled(snapshot.sharedVaults > 0)
                } label: {
                    Text("Delete this account")
                    if snapshot.sharedVaults > 0 {
                        Text("Other people use a vault of this account. Remove the other people first.")
                    }
                }
            }
        }
    }

    @ViewBuilder
    private func noticeRow(_ notice: AccountNotice) -> some View {
        if let action = notice.action {
            ViewThatFits(in: .horizontal) {
                LabeledContent {
                    noticeButton(action).fixedSize()
                } label: {
                    noticeText(notice)
                }
                VStack(alignment: .leading, spacing: DS.s2) {
                    noticeText(notice)
                    noticeButton(action)
                }
            }
        } else {
            noticeText(notice)
        }
    }

    private func noticeText(_ notice: AccountNotice) -> some View {
        VStack(alignment: .leading, spacing: DS.s1) {
            Text(notice.text)
            if let instruction = notice.instruction {
                Text(instruction).foregroundStyle(.secondary).font(.callout)
            }
        }
        .fixedSize(horizontal: false, vertical: true)
    }

    private func noticeButton(_ action: AccountAction) -> some View {
        Button(action.title) {
            switch action {
            case .unlock: unlock()
            case .signIn: Task { await model.signIn() }
            case .refresh: Task {
                if model.snapshot == nil { await model.reload() }
                else { await model.refresh() }
            }
            case .forget: show(.forget)
            case .forgetOld: model.showForgetOld()
            case .choosePlan:
                show(.plans)
                Task { await model.choosePlan() }
            case .reopenPayment: Task { await model.reopenPayment() }
            case .checkAgain: Task { await model.refresh() }
            case .manageBilling:
                show(.portal)
                Task { await model.manageBilling() }
            case .newCode: show(.newCode)
            case .acknowledgeCode: Task { await model.acknowledgeCode() }
            case .syncAgain:
                model.acknowledgeSyncAgain()
                syncAgain()
            }
        }
    }

    private func show(_ sheet: AccountSheet) { model.show(sheet) }
}

@MainActor
enum AccountClipboard {
    @discardableResult
    static func copy(_ text: String, concealed: Bool = false) -> Int? {
        let item = NSPasteboardItem()
        item.setString(text, forType: .string)
        if concealed {
            item.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"))
        }
        let clipboard = NSPasteboard.general
        clipboard.clearContents()
        guard clipboard.writeObjects([item]) else { return nil }
        let count = clipboard.changeCount
        if concealed {
            Task {
                try? await Task.sleep(for: .seconds(30))
                clear(count)
            }
        }
        return count
    }

    static func clear(_ count: Int?) {
        guard let count, NSPasteboard.general.changeCount == count else { return }
        NSPasteboard.general.clearContents()
    }
}
