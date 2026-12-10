import AppKit
import ApassyMacKit
import SwiftUI

struct AccountFlowSheet: View {
    let model: ConnectModel
    let sheet: AccountSheet
    let openVault: (any OpenVaultPresenting)?
    let simulated: Bool

    @State private var name: String
    @State private var device: String
    @State private var accountID = ""
    @State private var pastedCode = ""
    @State private var recoveryCode = ""
    @State private var codeUnavailable = false
    @State private var codeClipboard: Int?
    @State private var selectedInterval: String?
    @State private var savedCode = false
    @State private var saveFailed = false
    @FocusState private var focus: Field?

    init(
        model: ConnectModel, sheet: AccountSheet, openVault: (any OpenVaultPresenting)?,
        simulated: Bool = ConnectRoot.simulated,
        accountName: String = NSFullUserName(), deviceName: String = Host.current().localizedName ?? "Mac"
    ) {
        self.model = model
        self.sheet = sheet
        self.openVault = openVault
        self.simulated = simulated
        _name = State(initialValue: accountName)
        _device = State(initialValue: deviceName)
    }

    private enum Field { case name, device, accountID, code }

    private var flow: AccountFlow? { model.flow }
    private var showCode: Bool { flow?.step == "show_code" && sheet != .join }
    private var checkout: Bool { flow?.kind == "checkout" }
    private var paymentPage: Bool { checkout && ["open_url", "waiting"].contains(flow?.step ?? "") }
    private var pending: Bool {
        model.isStarting || ["working", "owner_check"].contains(flow?.step ?? "") ||
            (flow?.step == "waiting" && !checkout && sheet != .join)
    }

    private var title: String {
        if showCode { return "Save Your Recovery Code" }
        if model.paymentBlocksSheet { return "Stop Waiting for the Payment?" }
        switch sheet {
        case .create: return "Create Account"
        case .join: return "Add This Mac"
        case .recover: return "Recover an Account"
        case .plans: return "Choose a Plan"
        case .portal: return "Manage Billing"
        case .signOut: return "Sign Out of This Mac?"
        case .newCode: return "Make a New Recovery Code?"
        case .delete: return "Delete Account?"
        case .forget: return model.isForgettingOldAccount ? "Forget and Add Again?" : "Forget Account?"
        }
    }

    private var icon: String {
        if showCode { return "lock" }
        return sheet == .join ? "laptop" : "user-round"
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: DS.s3) {
                Tile(icon: icon, size: DS.lead)
                Text(title).font(.headline).accessibilityAddTraits(.isHeader)
                Spacer(minLength: 0)
            }
            .padding(DS.s5)

            ViewThatFits(in: .vertical) {
                contentLayout.fixedSize(horizontal: false, vertical: true)
                ScrollView { contentLayout }
                    .defaultScrollAnchor(.top)
            }
            .frame(maxHeight: 318)

            tray
                .padding(.horizontal, DS.s5)
                .padding(.vertical, DS.s2)
                .frame(minHeight: DS.tray)
                .background(.quaternary.opacity(0.6))
        }
        .frame(width: DS.sheet)
        .onAppear { focus = initialFocus }
        .onDisappear { eraseSecrets() }
        .onExitCommand {
            eraseSecrets()
            model.dismissSheetFromWindow()
        }
        .task(id: showCode ? flow?.attempt : nil) { await readRecoveryCode() }
        .onChange(of: flow?.step) { _, step in
            if step != "show_code" { eraseSecrets() }
        }
        .onChange(of: offers, initial: true) { _, offers in
            if !offers.contains(where: { $0.interval == selectedInterval }) {
                selectedInterval = offers.first?.interval
            }
        }
    }

    private var contentLayout: some View {
        VStack(alignment: .leading, spacing: DS.s3) {
            content
            if sheet == .signOut, let warning = flow?.waitingChangeWarning {
                Text(warning).foregroundStyle(Color.productionText)
            }
            if let message = model.message {
                DeviceFeedback(text: message)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, DS.s5)
        .padding(.bottom, DS.s5)
    }

    @ViewBuilder
    private var content: some View {
        if showCode {
            recoveryCodeContent
        } else if model.paymentBlocksSheet {
            Text("A payment page is open. Apassy stops waiting for it before this action.")
            Text("If you still pay on that page, your plan appears later.")
                .font(.callout).foregroundStyle(.secondary)
        } else if let code = model.errorCode {
            failure(code)
        } else if let check = model.ownerCheck {
            Text(AccountText.plain(check.title))
        } else if pending {
            progress(progressText)
        } else if paymentPage {
            progress("Waiting for the payment in your browser…")
        } else {
            switch sheet {
            case .create:
                field("Your name", text: $name, focus: .name)
                deviceField
            case .join:
                joinContent
            case .recover:
                Text("Use this only if no device of the account is left.")
                field("Account ID", text: $accountID, focus: .accountID)
                codeField("Recovery code")
                deviceField
                Text("Your other devices lose access. The copies at Apassy Connect are deleted. The vaults on your devices stay. Your plan stays.")
                    .foregroundStyle(Color.productionText)
                sharedWarning
            case .plans:
                if offers.isEmpty {
                    Text("No personal plan is available.")
                } else {
                    Picker("Plan", selection: $selectedInterval) {
                        ForEach(offers, id: \.interval) { offer in
                            Text(offerLabel(offer)).tag(Optional(offer.interval))
                        }
                    }
                    .pickerStyle(.radioGroup)
                    Text("VAT included. Apassy never sees your card.")
                        .font(.callout).foregroundStyle(.secondary)
                }
            case .portal:
                if flow?.step == "open_url" {
                    Text("Manage your payment method in your browser.")
                } else {
                    progress("Opening billing…")
                }
            case .signOut:
                let count = model.snapshot?.syncedVaults ?? 0
                Text("Vaults stay on this Mac.")
                if count > 0 {
                    Text(count == 1 ? "1 vault stops syncing here." : "\(count) vaults stop syncing here.")
                }
                if model.snapshot?.onlyDevice == true {
                    Text("This is the only device of the account. You need the recovery code to come back.")
                        .foregroundStyle(Color.productionText)
                }
                sharedWarning
            case .newCode:
                Text("The current recovery code stops working. Save the new code when Apassy shows it.")
            case .delete:
                Text("The copies at Apassy Connect are deleted and the plan ends. The vaults on your devices stay.")
                    .foregroundStyle(Color.productionText)
            case .forget:
                Text("Apassy removes the account from this Mac. Vaults stay here.")
                if model.isForgettingOldAccount { Text("Then add this Mac to the account again.") }
            }
        }
    }

    @ViewBuilder
    private var joinContent: some View {
        switch flow?.step {
        case "compare", "waiting":
            if !model.joinWords.isEmpty {
                Text("Compare these words with your other device.")
                wordGrid(model.joinWords, numbered: false)
            }
            progress("Waiting for your other device…")
        case "done":
            Label {
                Text("This Mac was added.").fontWeight(.semibold)
            } icon: {
                Icon(name: "circle-check").foregroundStyle(Color.successText)
            }
        default:
            Text("On your other device, open Settings › Devices › Add Device. Paste the code here.")
            codeField("Code from your other device")
            deviceField
        }
    }

    @ViewBuilder
    private var recoveryCodeContent: some View {
        if saveFailed {
            DeviceFeedback(text: "Apassy could not save this. Try again.")
        } else if codeUnavailable {
            DeviceFeedback(text: "Apassy could not show the recovery code. Make a new code in Account.")
        } else if recoveryCode.isEmpty {
            progress(savedCode ? "Saving…" : "Opening the recovery code…")
        } else {
            Text("It recovers the account if every device is lost. It is shown once. Save it and the account ID in another password manager.")
            if let id = model.snapshot?.accountId {
                LabeledContent("Account ID", value: AccountText.plain(id))
            }
            HStack {
                Button("Copy Code") { codeClipboard = AccountClipboard.copy(recoveryCode, concealed: true) }
                if let id = model.snapshot?.accountId {
                    Button("Copy Account ID") { AccountClipboard.copy(id) }
                }
            }
            if let copies = flow?.deletedCopies, copies > 0 {
                Text(copies == 1 ? "1 vault must sync again." : "\(copies) vaults must sync again.")
                    .foregroundStyle(.secondary)
            }
            wordGrid(recoveryCode.split(whereSeparator: \.isWhitespace).map(String.init), numbered: true)
                .privacySensitive()
        }
    }

    private func wordGrid(_ words: [String], numbered: Bool) -> some View {
        let minimum: CGFloat = numbered ? 96 : 128
        let columns = [GridItem(.adaptive(minimum: minimum), spacing: DS.s2, alignment: .leading)]
        return LazyVGrid(columns: columns, alignment: .leading, spacing: DS.s2) {
            ForEach(words.indices, id: \.self) { index in
                let word = AccountText.plain(words[index])
                Text(numbered ? "\(index + 1). \(word)" : word)
                    .font(.system(.body, design: .monospaced))
                    .lineLimit(1)
                    .minimumScaleFactor(0.7)
                    .padding(.vertical, DS.s1)
                    .padding(.horizontal, DS.s2)
                    .frame(maxWidth: .infinity, minHeight: 28, alignment: .leading)
                    .background(.quaternary, in: RoundedRectangle(cornerRadius: DS.rLg))
            }
        }
        .accessibilityElement(children: .contain)
        .accessibilityLabel(numbered ? "Recovery words" : "Comparison words")
    }

    private var deviceField: some View {
        field("Name of this Mac", text: $device, focus: .device)
    }

    private func field(_ label: String, text: Binding<String>, focus field: Field) -> some View {
        VStack(alignment: .leading, spacing: DS.s1) {
            Text(label).font(.callout).foregroundStyle(.secondary).accessibilityHidden(true)
            TextField("", text: text)
                .accessibilityLabel(label)
                .focused($focus, equals: field)
        }
    }

    private func codeField(_ label: String) -> some View {
        VStack(alignment: .leading, spacing: DS.s1) {
            Text(label).font(.callout).foregroundStyle(.secondary).accessibilityHidden(true)
            HStack {
                SecureField("", text: $pastedCode)
                    .accessibilityLabel(label)
                    .focused($focus, equals: .code)
                    .privacySensitive()
                Button("Paste Code") {
                    if let value = NSPasteboard.general.string(forType: .string) { pastedCode = value }
                }
                .help("Paste the full code, including all lines.")
            }
        }
    }

    @ViewBuilder
    private var sharedWarning: some View {
        if let count = model.snapshot?.sharedVaults, count > 0 {
            Text(count == 1
                 ? "You lose the updates of 1 shared vault until you are invited again."
                 : "You lose the updates of \(count) shared vaults until you are invited again.")
        }
    }

    private var offers: [AccountPlanOffer] {
        let choices = flow?.plans ?? []
        return ["month", "year"].compactMap { interval in
            choices.first { $0.id == "personal" && $0.interval == interval }
        }
    }

    private func offerLabel(_ offer: AccountPlanOffer) -> String {
        let period = offer.interval == "month" ? "month" : "year"
        return "\(AccountText.plain(offer.name)) · \(AccountText.plain(offer.price)) per \(period)"
    }

    private var progressText: String {
        switch sheet {
        case .create: "Creating the account…"
        case .join: "Sending the request…"
        case .recover: "Recovering the account…"
        case .plans: checkout ? "Opening payment…" : "Checking plans…"
        case .portal: "Opening billing…"
        case .signOut: "Checking for changes to sync…"
        case .newCode: "Preparing a recovery code…"
        case .delete: "Deleting the account…"
        case .forget: "Removing the account from this Mac…"
        }
    }

    private func failure(_ code: String) -> some View {
        let text: String
        switch (sheet, code) {
        case (.signOut, "unavailable"), (.signOut, "network"), (.signOut, "offline"):
            text = "Apassy Connect cannot be reached. This Mac is still signed in. Try again when you are online."
        case (.delete, "conflict"), (.delete, "group_not_empty"):
            text = "Other people use this account. Remove the other people first."
        case (_, "cancelled"):
            text = "The action stopped. Try again."
        case (_, "busy"):
            text = "Another account action is running. Wait until it ends, then try again."
        case (_, "payment_open"):
            text = "A payment page is open. Stop waiting for the payment, then try again."
        case (_, "locked"):
            text = "The vault is locked. Unlock it, then try again."
        case (_, "changed"):
            text = "The account changed during the check. Try again."
        case (_, "invalid_input"):
            text = "Apassy could not use the information you entered. Check it and try again."
        case (.plans, "invalid_url"):
            text = "Apassy could not open the payment page. Close this and choose the plan again."
        case (_, "invalid_url"):
            text = "Apassy could not open the page. Try again."
        case (_, "expired"):
            text = "The request expired. Try again."
        default:
            text = "Apassy could not finish this action. Try again."
        }
        return DeviceFeedback(text: text)
    }

    @ViewBuilder
    private var tray: some View {
        if let check = model.ownerCheck {
            switch check.method {
            case .touchID:
                HStack(spacing: DS.s3) {
                    TouchIDGlyph(check: check, model: model, label: "Confirm", simulated: simulated)
                    OwnerCheckStrip(check: check, model: model, title: "Confirm")
                }
            case .passphrase where check.allowPassphrase:
                PassphraseRow(action: "Confirm", check: check, model: model).id(check.checkID)
            default:
                HStack { Spacer(); closeButton("Cancel") }
            }
        } else {
            HStack(spacing: DS.s2) {
                Spacer()
                actions
            }
        }
    }

    @ViewBuilder
    private var actions: some View {
        if showCode {
            if saveFailed {
                closeButton("Close")
                PrimaryButton(title: "Try Again") { retrySave() }
            } else if codeUnavailable {
                closeButton("Close")
            } else {
                closeButton("Close")
                PrimaryButton(title: "I Saved It", enabled: !recoveryCode.isEmpty) { saveCode() }
            }
        } else if model.paymentBlocksSheet {
            closeButton("Cancel")
            PrimaryButton(title: "Stop Waiting for the Payment") { Task { await model.endPayment() } }
        } else if model.errorCode != nil {
            if model.errorCode == "invalid_url", checkout {
                closeButton("Close")
            } else if sheet == .delete, ["conflict", "group_not_empty"].contains(model.errorCode ?? "") {
                // Trying again cannot help while other people use the account.
                closeButton("Close")
            } else {
                PrimaryButton(title: "Try Again") {
                    model.retrySheet()
                    Task {
                        if sheet == .plans { await model.choosePlan() }
                        if sheet == .portal { await model.manageBilling() }
                    }
                }
            }
        } else if pending {
            closeButton("Cancel")
        } else if paymentPage {
            closeButton("Close", cancel: false)
            Button("Open the Page Again") { Task { await model.reopenPayment() } }
        } else {
            switch sheet {
            case .create:
                closeButton("Cancel")
                PrimaryButton(title: "Create Account", enabled: valid(name) && valid(device)) {
                    Task { await model.create(name: AccountText.plain(name), device: AccountText.plain(device)) }
                }
            case .join:
                joinActions
            case .recover:
                closeButton("Cancel")
                PrimaryButton(title: "Recover Account", enabled: valid(accountID) && valid(pastedCode) && valid(device)) {
                    let code = takeInput()
                    Task { await model.recover(accountID: accountID.trimmingCharacters(in: .whitespacesAndNewlines),
                                               device: AccountText.plain(device), code: code) }
                }
            case .plans:
                closeButton("Cancel")
                if let offer = offers.first(where: { $0.interval == selectedInterval }) {
                    PrimaryButton(title: "Continue to Payment…") { Task { await model.checkout(offer) } }
                }
            case .portal:
                closeButton("Done", cancel: false)
            case .signOut:
                closeButton("Cancel")
                destructive("Sign Out") { Task { await model.signOut() } }
            case .newCode:
                closeButton("Cancel")
                PrimaryButton(title: "Make a New Code") { Task { await model.newCode() } }
            case .delete:
                closeButton("Cancel")
                destructive("Delete Account") { Task { await model.deleteAccount() } }
                    .disabled(model.snapshot?.sharedVaults != 0)
            case .forget:
                closeButton("Cancel")
                destructive(model.isForgettingOldAccount ? "Forget and Add Again" : "Forget Account") {
                    Task { await model.forgetAccount() }
                }
            }
        }
    }

    @ViewBuilder
    private var joinActions: some View {
        switch flow?.step {
        case "waiting", "compare": closeButton("Cancel")
        case "done":
            if flow?.hasRemoteVaults == true, let openVault {
                Button("Use a Vault from Another Mac…") {
                    model.dismissSheet(cancel: false)
                    openVault.presentOpenVault(file: nil)
                }
            }
            PrimaryButton(title: "Done") { model.dismissSheet(cancel: false) }
        default:
            closeButton("Cancel")
            PrimaryButton(title: "Continue", enabled: valid(pastedCode) && valid(device)) {
                let code = takeInput()
                Task { await model.join(device: AccountText.plain(device), code: code) }
            }
        }
    }

    private func destructive(_ label: String, _ action: @escaping () -> Void) -> some View {
        Button(label, role: .destructive, action: action).buttonStyle(.bordered)
    }

    private func closeButton(_ label: String, cancel: Bool = true) -> some View {
        Button(label, role: .cancel) {
            eraseSecrets()
            model.dismissSheet(cancel: cancel)
        }
        .keyboardShortcut(.cancelAction)
    }

    private var initialFocus: Field? {
        switch sheet {
        case .create: .name
        case .join: .code
        case .recover: .accountID
        default: nil
        }
    }

    private func valid(_ text: String) -> Bool { text.contains { !$0.isWhitespace } }

    private func takeInput() -> AccountCodeInput {
        let input = AccountCodeInput(pastedCode)
        pastedCode = ""
        return input
    }

    private func readRecoveryCode() async {
        guard showCode, let attempt = flow?.attempt else { return }
        codeUnavailable = false
        do {
            let reply = try await model.secret(attempt, kind: .recoveryCode)
            guard !Task.isCancelled, model.sheet == sheet, model.flow?.attempt == attempt else { return }
            recoveryCode = try AccountSecretKind.recoveryCode.takeCode(from: reply)
        } catch {
            if !Task.isCancelled, model.sheet == sheet, model.flow?.attempt == attempt {
                codeUnavailable = true
            }
            return
        }
        try? await Task.sleep(for: .seconds(model.recoveryCodeLifetime(attempt)))
        guard !Task.isCancelled, model.flow?.attempt == attempt else { return }
        eraseSecrets()
        model.dismissSheet()
    }

    private func saveCode() {
        guard let attempt = flow?.attempt, !recoveryCode.isEmpty else { return }
        eraseSecrets()
        savedCode = true
        Task {
            await model.acknowledgeCode(attempt: attempt)
            if model.errorCode != nil {
                savedCode = false
                saveFailed = true
            }
        }
    }

    private func retrySave() {
        guard let attempt = flow?.attempt else { return }
        saveFailed = false
        savedCode = true
        Task {
            await model.acknowledgeCode(attempt: attempt)
            if model.errorCode != nil {
                savedCode = false
                saveFailed = true
            }
        }
    }

    private func progress(_ text: String) -> some View {
        HStack(spacing: DS.s2) {
            ProgressView().controlSize(.small)
            Text(text).foregroundStyle(.secondary)
        }
        .accessibilityElement(children: .combine)
    }

    private func eraseSecrets() {
        pastedCode = ""
        recoveryCode = ""
        AccountClipboard.clear(codeClipboard)
        codeClipboard = nil
    }
}
