import AppKit
import ApassyMacKit
import SwiftUI

struct ConnectRoot: View, AppDomain {
    static let isAvailable = ConnectDomain.isAvailable
    private static var model: ConnectModel?
    private static var backups: BackupsModel?

    @Environment(ConnectModel.self) private var account: ConnectModel?
    @Environment(BackupsModel.self) private var backups: BackupsModel?
    @Environment(AppRouter.self) private var router
    @Environment(\.accountOpenVaultPresenter) private var openVault

    var body: some View {
        if let account {
            AccountPane(model: account) {
                router.showMain()
            } syncAgain: {
                router.openSettings(section: "vault")
            } manageDevices: {
                router.openSettings(section: "devices")
            }
            .task { await account.showPane() }
            .onDisappear { account.hidePane() }
            .sheet(item: Binding(
                get: { account.sheet },
                set: { if $0 == nil, account.sheet != nil { account.dismissSheetFromWindow() } }
            )) { sheet in
                if sheet == .backups {
                    if let backups { ConnectBackupSheet(model: backups) { account.dismissSheet() } }
                } else {
                    AccountFlowSheet(model: account, sheet: sheet, openVault: openVault)
                }
            }
        }
    }

    static func start(_ context: DomainContext) {
        guard isAvailable, model == nil else { return }
        let model = ConnectModel(core: context.core, openURL: { url in
            if !simulated { NSWorkspace.shared.open(url) }
        })
        self.model = model
        backups = BackupsModel(core: context.core)
        model.follow(context.session)
        model.start()
    }

    static func stop() {
        model?.stop()
        model = nil
        backups?.stop()
        backups = nil
    }

    static func receive(_ event: CoreEvent) async {
        model?.receive(event)
        backups?.receive(event)
    }

    static func inject(_ context: DomainContext) -> some ViewModifier {
        start(context)
        return ConnectEnvironment(model: model, backups: backups, session: context.session)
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
    let backups: BackupsModel?
    let session: SessionModel

    func body(content: Content) -> some View {
        content
            .environment(model)
            .environment(backups)
            .environment(\.devicesAccount, model)
            // A click on Lock closes the account and device sheets at once and erases their codes,
            // in every window and also when the Account pane was never shown.
            .onChange(of: session.isLocking, initial: true) { _, locking in
                model?.setLocking(locking)
                backups?.setLocking(locking)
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
    let manageDevices: () -> Void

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
                        Text("Opening your account…").foregroundStyle(R9.mut)
                    }
                    .accessibilityElement(children: .combine)
                }
            }
        }
        .formStyle(.grouped)
        .disabled(model.isDeviceFlowActive)
    }

    @ViewBuilder
    private func setup(_ snapshot: AccountSnapshot) -> some View {
        Section {
            R9Identity(
                symbol: "user-round", title: "Sync your vaults across devices",
                subtitle: "An account syncs your vaults and keeps your devices in one list. You do not need one for iCloud Drive."
            )
        } footer: {
            Text(privacy)
        }
        Section("Get started") {
            LabeledContent {
                Button("Create Account…") { show(.create) }.buttonStyle(.borderedProminent)
            } label: {
                Text("New to Apassy Connect")
                Text("Start with this Mac.")
            }
            LabeledContent {
                Button("Add This Mac to an Account…") { show(.join) }
            } label: {
                Text("Already have an account")
                Text("Use a code from another device.")
            }
            LabeledContent {
                Button("Recover an Account…") { show(.recover) }
                    .disabled(!snapshot.canRecover)
            } label: {
                Text("Lost every device")
                Text(snapshot.canRecover ? "Use your account ID and recovery code." : "Open a vault first.")
            }
        }
    }

    @ViewBuilder
    private func account(_ snapshot: AccountSnapshot, editable: Bool) -> some View {
        Section {
            identity(snapshot)
            if let id = snapshot.accountId {
                LabeledContent {
                    Button {
                        AccountClipboard.copy(id)
                    } label: {
                        Icon(name: "copy").frame(width: DS.iconButton, height: DS.iconButton)
                    }
                    .buttonStyle(.borderless)
                    .help("Copy Account ID")
                    .accessibilityLabel("Copy Account ID")
                } label: {
                    Text("Account ID")
                    Text(AccountText.plain(id)).font(.system(.callout, design: .monospaced))
                }
            }
            if let group = snapshot.group {
                Text(AccountText.plain(group)).foregroundStyle(R9.mut)
            }
            if let notice = snapshot.stateNotice ?? snapshot.recoveryNotice {
                noticeRow(notice)
            } else if model.recoveryCopies > 0 {
                let count = model.recoveryCopies
                noticeRow(.init(text: count == 1 ? "1 vault must sync again." : "\(count) vaults must sync again.",
                                action: .syncAgain))
            } else if model.sheet == nil, model.errorCode != nil {
                noticeRow(AccountFailure.panelNotice(code: model.errorCode, text: model.errorText))
            }
        } footer: {
            Text(privacy)
        }
        if editable {
            Section("Plan") {
                if let plan = snapshot.plan {
                    if plan.status != "none" { LabeledContent("Current plan", value: AccountText.plain(plan.name)) }
                    if let notice = model.notice(for: plan) { noticeRow(notice) }
                } else {
                    noticeRow(.init(text: "Choose a plan to sync through Apassy Connect.", action: .choosePlan))
                }
            }
        }
        Section("Devices") {
            LabeledContent {
                Button("Manage Devices…") { manageDevices() }
            } label: {
                let count = snapshot.devices.count
                // An account that cannot be reached may have no list: no "0 devices".
                Text(count == 0 ? "Devices of this account" : count == 1 ? "1 device" : "\(count) devices")
                Text("Add a device to the account, or remove one.")
            }
        }
        if editable {
            Section("Backups") {
                LabeledContent {
                    Button("Restore a Backup…") { show(.backups) }
                } label: {
                    Text("Vault backups")
                    Text("Restore an earlier version as a new vault.")
                }
            }
            Section("Account security") {
                LabeledContent {
                    Button("Make a New Code…") { show(.newCode) }
                        .accessibilityLabel("Make a New Recovery Code")
                } label: {
                    Text("Recovery code")
                    Text("For access if you lose every device.")
                }
            }
            Section("Leave the account") {
                LabeledContent {
                    Button("Sign Out…") { show(.signOut) }
                } label: {
                    Text("Sign out of this Mac")
                    Text("Vaults stay on this Mac. Those on Apassy Connect stop syncing here.")
                }
                LabeledContent {
                    Button("Delete Account…", role: .destructive) { show(.delete) }
                        .foregroundStyle(snapshot.sharedVaults > 0 ? R9.mut : R9.bad)
                        .disabled(snapshot.sharedVaults > 0)
                } label: {
                    Text("Delete this account")
                    Text(snapshot.sharedVaults > 0
                         ? "Other people use a vault of this account. Remove the other people first."
                         : "The copies at Apassy Connect are deleted and the plan ends.")
                }
            }
        }
    }

    private var privacy: String { "Apassy Connect keeps only encrypted copies of your vaults." }

    @ViewBuilder
    private func identity(_ snapshot: AccountSnapshot) -> some View {
        let name = snapshot.name.map(AccountText.plain) ?? "Your account"
        if let checked = snapshot.checkedAt {
            let date = Date(timeIntervalSince1970: Double(checked))
            // Each minute, so the relative time stays correct.
            TimelineView(.periodic(from: .now, by: 60)) { context in
                R9Identity(
                    symbol: "user-round", title: name,
                    subtitle: "Checked \(date.formatted(.relative(presentation: .named, unitsStyle: .wide)))"
                )
                .id(context.date)
            }
        } else {
            R9Identity(symbol: "user-round", title: name, subtitle: "")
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
                Text(instruction).foregroundStyle(R9.mut).font(.callout)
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
            case .forget, .forgetOtherVault: show(.forget)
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
