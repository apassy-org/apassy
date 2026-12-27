import Foundation
import Observation

public enum AccountSheet: String, Identifiable, Sendable {
    case create, join, recover, plans, portal, signOut = "sign_out", newCode = "new_code", delete, forget
    /// `BackupsModel` does its work. It has no account flow.
    case backups

    public var id: String { rawValue }
}

@MainActor @Observable
public final class ConnectModel: AccountDevices, OwnerCheckHandling {
    public private(set) var snapshot: AccountSnapshot?
    public private(set) var flow: AccountFlow?
    public private(set) var sheet: AccountSheet?
    public private(set) var isStarting = false
    public private(set) var isVisible = false
    public private(set) var ownerCheck: OwnerCheck?
    public private(set) var isSending = false
    public private(set) var message: String?
    public private(set) var errorCode: String? { didSet { errorText = nil } }
    /// The core's text for the error. The sheets show it only for a code they do not know.
    public private(set) var errorText: String?
    public private(set) var recoveryCopies: UInt64 = 0
    public private(set) var joinWords: [String] = []
    /// A checkout that waits for the payment while no sheet shows it. It never holds the sheet's attempt,
    /// so other account actions stay possible: they ask the owner to close it first.
    public private(set) var paymentFlow: AccountFlow?

    public var devices: [AccountDevice] { snapshot?.devices ?? [] }
    public var deviceFlow: AccountFlow? { isDeviceFlowActive ? flow : finishedDeviceFlow }
    public var deviceErrorCode: String? { isDeviceFlowActive ? errorCode : finishedDeviceFlow?.error?.code }
    public private(set) var isDeviceFlowActive = false
    private var finishedDeviceFlow: AccountFlow?

    @ObservationIgnored private let core: MacCore
    @ObservationIgnored private let openURL: (URL) -> Void
    @ObservationIgnored private let now: () -> Date
    @ObservationIgnored private let eventReload = CoreEventReload()
    @ObservationIgnored private var ownerReader: Task<Void, Never>?
    @ObservationIgnored private var touchLease: TouchCheckLease?
    @ObservationIgnored private(set) var pendingCheck: OwnerCheck?
    @ObservationIgnored private var attempt: UInt64?
    @ObservationIgnored private var attemptKind: String?
    @ObservationIgnored private var retired: Set<UInt64> = []
    /// Attempts whose `account_cancel` has not answered yet. Their flows are not shown or taken over meanwhile.
    @ObservationIgnored private var cancelling: Set<UInt64> = []
    /// The sheet of an attempt that this model follows without having started it from that sheet:
    /// a recovery that the core resumed, a code nobody asked for here, or a change that was too late to cancel.
    @ObservationIgnored private var attemptSheet: AccountSheet?
    private var opened: Set<UInt64> = []
    @ObservationIgnored private var secretReads: Set<UInt64> = []
    @ObservationIgnored private var generation = 0
    @ObservationIgnored private var read = 0
    @ObservationIgnored private var checkoutOffer: AccountPlanOffer?
    @ObservationIgnored private var enteringJoin = false
    @ObservationIgnored private var deviceStartID: UUID?
    @ObservationIgnored private var paneWasClosed = false
    @ObservationIgnored private var isLocking = false
    @ObservationIgnored private weak var session: SessionModel?
    @ObservationIgnored private var sessionRead = 0
    @ObservationIgnored private var sessionKnown = false
    @ObservationIgnored private var vaultPath: String?
    @ObservationIgnored private var unlockID: String?
    @ObservationIgnored private var isEndingPayment = false
    public private(set) var isForgettingOldAccount = false
    /// An attempt whose cancel came too late: the core answered `busy` and sends the approved change to
    /// Apassy Connect. The model follows it to its end, so a new recovery code is still shown.
    public private(set) var finishingAttempt: UInt64?

    /// The sheet waits for the core to finish a change that could no longer be cancelled. It has no Cancel.
    public var isFinishing: Bool {
        guard let finishingAttempt, flow?.attempt ?? finishingAttempt == finishingAttempt else { return false }
        return flow == nil || flow?.step == "working"
    }

    /// The core refused the code or the account ID: the form stays open with the sentence,
    /// so the owner corrects the entry. The code field is empty, because a code leaves the field when it is sent.
    public var keepsFormAfterError: Bool {
        (sheet == .recover || sheet == .join) && errorCode == "invalid_input" && !isStarting
    }

    /// The payment page can be opened by hand only while the core is at `open_url` and the page was not opened
    /// yet for this attempt (contract: open a URL only at `open_url`, once for each attempt).
    public var canReopenPayment: Bool {
        guard let flow = paymentFlow ?? (self.flow?.kind == "checkout" ? self.flow : nil) else { return false }
        return flow.step == "open_url" && !opened.contains(flow.attempt) && usableURL(flow) != nil
    }

    /// The open sheet must first ask to close the waiting payment, because the core runs one account flow at a time.
    public var paymentBlocksSheet: Bool {
        sheet != nil && paymentFlow != nil && attempt == nil && !isStarting
    }

    /// From the click on Lock until the reply, nothing new starts and no secret leaves.
    private var locking: Bool { isLocking || session?.isLocking == true }

    public init(core: MacCore, openURL: @escaping (URL) -> Void = { _ in }, now: @escaping () -> Date = { .now }) {
        self.core = core
        self.openURL = openURL
        self.now = now
    }

    public func start() {
        guard ownerReader == nil else { return }
        let checks = core.ownerChecks
        ownerReader = Task { [weak self] in
            for await json in checks {
                guard let self, !Task.isCancelled else { return }
                if let event = try? JSONDecoder().decode(OwnerCheckEvent.self, from: Data(json.utf8)) {
                    await self.handle(event)
                }
            }
        }
        receive(CoreEvent(topics: ["connect", "session"]))
    }

    /// Follow the Lock click of the app session in the model itself, so a late reply is dropped
    /// even before the views see the change.
    public func follow(_ session: SessionModel) {
        self.session = session
        observeLocking()
    }

    private func observeLocking() {
        guard let session else { return }
        let locking = withObservationTracking {
            session.isLocking
        } onChange: { [weak self] in
            Task { @MainActor in self?.observeLocking() }
        }
        setLocking(locking)
    }

    public func stop() {
        ownerReader?.cancel()
        ownerReader = nil
        eventReload.cancel()
        closeSheet(cancel: true)
    }

    @discardableResult
    public func receive(_ event: CoreEvent) -> Task<Void, Never>? {
        let sessionChanged = event.topics.contains("session")
        guard sessionChanged || event.topics.contains("connect") else { return nil }
        return eventReload.schedule(event) { [weak self] event in await self?.reload(after: event) }
    }

    private func reload(after event: CoreEvent) async {
        if event.topics.contains("session") { await checkSession() }
        guard !Task.isCancelled else { return }
        await reload()
    }

    /// The core sends `session` also for settings that do not lock (Touch ID, passphrase, show the window).
    /// Only a lock, a closed vault or another vault ends the account sheets. Events that arrive during a
    /// reload are merged, so a lock and an unlock can look like no change: the session's `unlock_id`
    /// changes at each unlock and shows it. A core without `unlock_id` cannot show it; then the sheets
    /// that hold a typed code and have no flow yet (Recover, Add This Mac) close at every session event.
    /// Sheets with a flow end through the next snapshot: the core ends the flow, and `apply(nil)` closes them.
    private func checkSession() async {
        sessionRead += 1
        let request = sessionRead
        guard let current = try? await core.sessionMark() else {
            if request == sessionRead { retireForLock() }
            return
        }
        guard request == sessionRead else { return }
        let unlocked = current.state == "unlocked"
        let path = unlocked ? current.vault?.path : nil
        let unlock = unlocked ? current.unlockID : nil
        if !unlocked || (sessionKnown && (path != vaultPath || unlock != unlockID)) {
            retireForLock()
        } else if sessionKnown, unlock == nil {
            closeTypedCodeForms()
        }
        sessionKnown = true
        vaultPath = path
        unlockID = unlock
    }

    private func closeTypedCodeForms() {
        guard attempt == nil, !isStarting, sheet == .recover || sheet == .join else { return }
        closeSheet(cancel: false)
    }

    public func setLocking(_ locking: Bool) {
        guard locking != isLocking else { return }
        isLocking = locking
        if locking { retireForLock() }
    }

    private func retireForLock() {
        finishedDeviceFlow = nil
        if sheet != nil || attempt != nil || isStarting || pendingCheck != nil {
            closeSheet(cancel: true, preserveJoin: true)
        }
    }

    public func showPane() async {
        isVisible = true
        paneWasClosed = false
        presentResumableFlow()
        await reload()
        bindPendingCheck()
    }

    public func hidePane() {
        isVisible = false
        paneWasClosed = true
        if !isDeviceFlowActive { closeSheet(cancel: true, preserveJoin: true, preserveCheckout: true) }
    }

    public func show(_ sheet: AccountSheet) {
        guard !locking, self.sheet == nil, !isStarting else { return }
        if attempt != nil {
            // A join continues in the background. Show it instead of a button that does nothing.
            if isVisible, flow?.kind == "join" { self.sheet = .join }
            return
        }
        clearFeedback()
        self.sheet = sheet
    }

    public func dismissSheet(cancel: Bool = true) {
        guard !isDeviceFlowActive, !isFinishing else { return }
        closeSheet(cancel: cancel, preserveCheckout: !cancel && flow?.kind == "checkout")
    }

    public func dismissSheetFromWindow() {
        guard !isDeviceFlowActive, !isFinishing else { return }
        closeSheet(cancel: true, preserveJoin: true, preserveCheckout: true)
    }

    public func retrySheet() {
        guard let sheet else { return }
        let oldAccount = isForgettingOldAccount
        closeSheet(cancel: false)
        show(sheet)
        isForgettingOldAccount = oldAccount
    }

    public func reload() async {
        read += 1
        let requestRead = read
        let before = generation
        do {
            let result: AccountSnapshot = try await core.account(.init(op: "account"))
            guard requestRead == read, before == generation, !Task.isCancelled else { return }
            if result.state == "none" || (result.accountId != nil && result.accountId != snapshot?.accountId) {
                recoveryCopies = 0
                checkoutOffer = nil
            }
            snapshot = result
            apply(result.flow)
        } catch {
            guard requestRead == read, before == generation, !Task.isCancelled else { return }
            if snapshot == nil { errorCode = "unavailable" }
        }
    }

    public func create(name: String, device: String) async {
        await run(.init(op: "account_create", name: name, device: device), sheet: .create)
    }

    public func join(device: String, code: AccountCodeInput) async {
        await run(.init(op: "account_join", device: device), sheet: .join, code: code)
    }

    public func recover(accountID: String, device: String, code: AccountCodeInput) async {
        guard snapshot?.canRecover == true else { return }
        await run(.init(op: "account_recover", device: device, account_id: accountID), sheet: .recover, code: code)
    }

    public func choosePlan() async { await run(.init(op: "account_plans"), sheet: .plans) }
    public func manageBilling() async { await run(.init(op: "account_portal"), sheet: .portal) }
    public func signOut() async { await run(.init(op: "account_sign_out"), sheet: .signOut) }
    public func newCode() async { await run(.init(op: "account_new_code"), sheet: .newCode) }
    public func deleteAccount() async {
        guard snapshot?.sharedVaults == 0 else { return }
        await run(.init(op: "account_delete"), sheet: .delete)
    }
    public func forgetAccount() async { await run(.init(op: "account_forget"), sheet: .forget) }

    public func checkout(_ offer: AccountPlanOffer) async {
        guard offer.id == "personal", ["month", "year"].contains(offer.interval) else { return }
        checkoutOffer = offer
        await run(.init(op: "account_checkout", plan: offer.id, interval: offer.interval), sheet: .plans)
    }

    /// Open the payment page of the waiting checkout. The page opens only at `open_url` and once for each
    /// attempt; after that the owner pays in the open page, and the Plan row offers Check Again.
    /// A new checkout starts only after the page expired or the attempt failed: two open pages can mean two payments.
    public func reopenPayment() async {
        guard isVisible, !locking else { return }
        guard let flow = paymentFlow ?? (self.flow?.kind == "checkout" ? self.flow : nil) else { return }
        if ["waiting", "open_url"].contains(flow.step) {
            guard isExpired(flow) else {
                guard flow.step == "open_url" else { return }
                if let url = usableURL(flow) {
                    if opened.insert(flow.attempt).inserted { openURL(url) }
                } else {
                    errorCode = "invalid_url"
                }
                return
            }
            if paymentFlow?.attempt == flow.attempt {
                paymentFlow = nil
                retired.insert(flow.attempt)
            } else {
                closeSheet(cancel: false)
            }
            await cancelAttempt(flow.attempt)
            guard isVisible, sheet == nil else { return }
            show(.plans)
        } else if flow.step == "failed" {
            if sheet == nil {
                closeSheet(cancel: false)
                show(.plans)
            }
        } else {
            return
        }
        if let checkoutOffer { await checkout(checkoutOffer) }
        else { await choosePlan() }
    }

    /// End the waiting payment after the owner confirmed it. The payment page in the browser is not changed;
    /// the plan still appears if the owner pays there.
    /// Choose a Plan and Manage Billing continue after it: they did not start while the payment waited.
    public func endPayment() async {
        guard let payment = paymentFlow, !locking, !isEndingPayment else { return }
        isEndingPayment = true
        defer { isEndingPayment = false }
        message = nil
        do {
            let _: EmptyResult = try await core.account(.init(op: "account_cancel", attempt: payment.attempt))
        } catch {
            // Keep the payment, so the owner can try again instead of meeting `busy` until a restart.
            message = "Apassy could not stop waiting for the payment. Try again."
            return
        }
        retired.insert(payment.attempt)
        if paymentFlow?.attempt == payment.attempt { paymentFlow = nil }
        if errorCode == "payment_open" { errorCode = nil }
        await reload()
        guard paymentFlow == nil, attempt == nil, !isStarting else { return }
        switch sheet {
        case .plans: await choosePlan()
        case .portal: await manageBilling()
        default: break
        }
    }

    /// The Plan row action. "Open the Page Again" only while the known page was not opened yet; else Check Again.
    public func notice(for plan: AccountPlan) -> AccountNotice? {
        if paymentFlow != nil, ["none", "pending", "read_only"].contains(plan.status) {
            return .init(text: "Waiting for the payment.", action: canReopenPayment ? .reopenPayment : .checkAgain)
        }
        return plan.notice
    }

    /// The owner went to sync the vaults again; the line is not shown again.
    public func acknowledgeSyncAgain() {
        recoveryCopies = 0
    }

    public func signIn() async { await perform(.init(op: "account_sign_in")) }
    public func refresh() async { await perform(.init(op: "account_refresh")) }

    public func acknowledgeCode(attempt: UInt64? = nil) async {
        if let attempt {
            guard flow?.attempt == attempt, flow?.step == "show_code" else { return }
        }
        await perform(.init(op: "account_recovery_seen", attempt: attempt))
        if let attempt, flow?.attempt == attempt, errorCode == nil { dismissSheet(cancel: false) }
    }

    public func link() async throws -> UInt64 {
        try await beginDevice(.init(op: "account_link"))
    }

    public func remove(device: String) async throws -> UInt64 {
        guard devices.contains(where: { $0.id == device && $0.removable && !$0.this }) else {
            throw CoreError.invalidInput
        }
        return try await beginDevice(.init(op: "account_device_remove", device: device))
    }

    public func endDeviceFlow(attempt id: UInt64) {
        if finishedDeviceFlow?.attempt == id { finishedDeviceFlow = nil }
        guard isDeviceFlowActive else { return }
        if attempt == id || (isStarting && pendingCheck?.attempt == id) {
            closeSheet(cancel: true)
        }
    }

    public func confirmLink(attempt: UInt64, join: String) async {
        await respondToLink("account_link_confirm", attempt: attempt, join: join)
    }

    public func refuseLink(attempt: UInt64, join: String) async {
        await respondToLink("account_link_refuse", attempt: attempt, join: join)
    }

    public func secret(_ id: UInt64, kind: AccountSecretKind) async throws -> SecretReply {
        guard !locking, let flow, flow.attempt == id, flow.step == "show_code",
              kind == .linkCode ? flow.kind == "link" : sheet != nil && flow.kind != "link",
              secretReads.insert(id).inserted else { throw CoreError.cancelled }
        let before = generation
        let reply = try await core.accountSecret(id, kind: kind)
        guard !locking, generation == before, self.flow?.attempt == id, self.flow?.step == "show_code",
              !Task.isCancelled else { throw CoreError.cancelled }
        return reply
    }

    public func recoveryCodeLifetime(_ id: UInt64) -> TimeInterval {
        guard flow?.attempt == id else { return 0 }
        guard let expires = flow?.expiresAt else { return 600 }
        return max(0, min(600, Double(expires) - now().timeIntervalSince1970))
    }

    public func usePassphrase(checkID: String?) async {
        guard let checkID, ownerCheck?.method == .touchID, ownerCheck?.allowPassphrase == true else { return }
        await finish(checkID, outcome: .usePassphrase)
    }

    public func cancel(checkID: String?) async {
        guard checkID == nil || ownerCheck?.checkID == checkID else { return }
        closeSheet(cancel: true)
    }

    public func attachTouch(_ lease: TouchCheckLease, checkID: String) -> Bool {
        guard ownerCheck?.checkID == checkID, ownerCheck?.method == .touchID else {
            lease.invalidate()
            return false
        }
        if lease !== touchLease { touchLease?.invalidate() }
        touchLease = lease
        return true
    }

    public func finishTouch(_ id: String, outcome: OwnerCheckOutcome) async {
        guard ownerCheck?.method == .touchID, outcome != .passphrase else { return }
        await finish(id, outcome: outcome)
    }

    public func submitOwnerCheck(passphrase: VaultPassphrase, checkID: String) async {
        guard ownerCheck?.method == .passphrase, ownerCheck?.allowPassphrase == true else { return }
        await finish(checkID, outcome: .passphrase, passphrase: passphrase)
    }

    private func run(_ request: AccountRequest, sheet: AccountSheet, code: AccountCodeInput? = nil) async {
        // While a payment waits, the sheet asks to stop waiting first; nothing starts here.
        guard self.sheet == sheet, !isStarting, paymentFlow == nil else { return }
        do { _ = try await begin(request, expectedSheet: sheet, code: code) }
        catch CoreError.cancelled {}
        catch { fail(error) }
    }

    /// The wire code of the core, or a local code. A local failure never reads as "cannot be reached".
    static func code(for error: any Error) -> String {
        if let error = error as? AccountSyncError { return error.code }
        switch error {
        case CoreError.busy: return "busy"
        case CoreError.changed: return "changed"
        case CoreError.exists: return "exists"
        case CoreError.invalidInput: return "invalid_input"
        case CoreError.locked, CoreError.noVault: return "locked"
        case CoreError.notFound: return "not_found"
        case CoreError.unavailable: return "unavailable"
        case CoreError.wrongPassphrase: return "wrong_passphrase"
        default: return "internal"
        }
    }

    /// The text that goes with `code(for:)`: the core's own text for a code Swift does not know.
    static func text(for error: any Error) -> String? {
        if let error = error as? AccountSyncError { return error.text }
        if let error = error as? CoreError, case .internal = error.kind { return error.message }
        return nil
    }

    private func fail(_ error: any Error) {
        errorCode = Self.code(for: error)
        errorText = Self.text(for: error)
    }

    private func beginDevice(_ request: AccountRequest) async throws -> UInt64 {
        guard !isStarting, sheet == nil, attempt == nil else { throw CoreError.busy }
        try Task.checkCancellation()
        let start = UUID()
        deviceStartID = start
        let work = Task {
            guard deviceStartID == start else { throw CoreError.cancelled }
            return try await begin(request, expectedSheet: nil)
        }
        return try await withTaskCancellationHandler {
            defer { if deviceStartID == start { deviceStartID = nil } }
            let id = try await work.value
            if Task.isCancelled {
                endDeviceFlow(attempt: id)
                throw CoreError.cancelled
            }
            return id
        } onCancel: { [weak self] in
            Task { @MainActor in
                guard let self, self.deviceStartID == start else { return }
                self.closeSheet(cancel: true)
            }
        }
    }

    private func begin(
        _ request: AccountRequest, expectedSheet: AccountSheet?, code: AccountCodeInput? = nil
    ) async throws -> UInt64 {
        guard !locking, !isStarting, sheet == expectedSheet else { throw CoreError.busy }
        // The core runs one account flow at a time. The owner closes the waiting payment first.
        guard paymentFlow == nil else { throw AccountSyncError(code: "payment_open", text: "") }
        if let attempt {
            guard let flow, ["choose", "done", "failed"].contains(flow.step) else { throw CoreError.busy }
            retired.insert(attempt)
        }
        generation += 1
        let before = generation
        let wasJoin = request.op == "account_join"
        enteringJoin = wasJoin
        isStarting = true
        isDeviceFlowActive = expectedSheet == nil
        attempt = nil
        attemptKind = nil
        flow = nil
        clearFeedback()
        let started: AccountSyncAttempt
        do {
            started = try await core.account(request, code: code)
        } catch {
            guard generation == before else { throw CoreError.cancelled }
            enteringJoin = false
            isStarting = false
            if isDeviceFlowActive { closeSheet(cancel: true) }
            throw error
        }
        guard generation == before else {
            retired.insert(started.attempt)
            await cancelAttempt(started.attempt)
            throw CoreError.cancelled
        }
        enteringJoin = false
        isStarting = false
        attempt = started.attempt
        attemptKind = request.op == "account_device_remove" ? "remove" : String(request.op.dropFirst("account_".count))
        await reload()
        if expectedSheet == nil, attempt != started.attempt, finishedDeviceFlow?.attempt != started.attempt {
            throw CoreError.cancelled
        }
        return started.attempt
    }

    private func perform(_ request: AccountRequest) async {
        guard !locking, !isStarting else { return }
        let before = generation
        clearFeedback()
        do {
            let _: EmptyResult = try await core.account(request)
            await reload()
        } catch CoreError.cancelled {
        } catch {
            guard generation == before else { return }
            fail(error)
        }
    }

    private func respondToLink(_ op: String, attempt: UInt64, join: String) async {
        guard flow?.attempt == attempt, flow?.step == "compare", flow?.join?.id == join else { return }
        await perform(.init(op: op, attempt: attempt, join: join))
    }

    private func apply(_ next: AccountFlow?) {
        guard !isStarting else { return }
        guard let next else {
            paymentFlow = nil
            // A finishing attempt may end before any snapshot showed it (an unlock or a vault switch clears
            // the flow in the core): its sheet has no Cancel, so it must close here.
            if flow != nil || finishingAttempt != nil { closeSheet(cancel: false) }
            return
        }
        guard !retired.contains(next.attempt), !cancelling.contains(next.attempt) else { return }
        if next.kind == "checkout", attempt != next.attempt {
            // A payment that no sheet shows (closed sheet, restart). It does not take the attempt.
            paymentFlow = ["waiting", "open_url"].contains(next.step) ? next : nil
            return
        }
        paymentFlow = nil
        if let attempt {
            guard next.attempt == attempt, next.kind == attemptKind else {
                // The core ended the finishing attempt and runs another one: close the sheet without Cancel,
                // then treat the new flow as one that this model does not follow.
                if finishingAttempt == attempt {
                    closeSheet(cancel: false)
                    apply(next)
                }
                return
            }
        } else {
            let resumable = next.kind == "join"
            let checksMatch = next.step == "owner_check" && pendingCheck?.attempt == next.attempt && !paneWasClosed
            let adopted = resumable || checksMatch ? nil : Self.codeSheet(for: next)
            guard resumable || checksMatch || adopted != nil else { return }
            if let adopted {
                // A recovery that the core resumed, or a code that no sheet here asked for. A form without an
                // attempt gives way: the code is shown once and only here.
                if let sheet, sheet != adopted { closeSheet(cancel: false) }
                attemptSheet = adopted
            }
            attempt = next.attempt
            attemptKind = next.kind
        }
        flow = next
        if next.kind == "join", let words = next.words { joinWords = words }
        if next.step != "owner_check" { setCheck(nil) }
        if next.kind == "recover", let count = next.deletedCopies { recoveryCopies = count }
        if next.step == "failed" {
            errorCode = next.error?.code ?? "unavailable"
            errorText = next.error?.text
        }
        presentResumableFlow()
        bindPendingCheck()

        if sheet != nil, next.step == "open_url", ["checkout", "portal"].contains(next.kind), isVisible {
            if let url = usableURL(next) {
                if opened.insert(next.attempt).inserted { openURL(url) }
            } else if next.kind == "portal" || !isExpired(next) {
                errorCode = "invalid_url"
            }
        }

        if isDeviceFlowActive, ["done", "failed"].contains(next.step) {
            finishedDeviceFlow = next
            closeSheet(cancel: false)
        } else if next.step == "done", sheet != .join {
            let addAgain = sheet == .forget && next.kind == "forget" && isForgettingOldAccount
            closeSheet(cancel: false)
            if addAgain, isVisible { show(.join) }
        }
    }

    public func showForgetOld() {
        show(.forget)
        if sheet == .forget { isForgettingOldAccount = true }
    }

    private func presentResumableFlow() {
        guard !locking, isVisible, sheet == nil, let flow else { return }
        switch flow.kind {
        case "join": sheet = .join
        default:
            if pendingCheck?.attempt == flow.attempt { sheet = AccountSheet(rawValue: flow.kind) }
            else if let attemptSheet, flow.attempt == attempt { sheet = attemptSheet }
        }
    }

    /// The sheet for a flow that this model does not follow and must show: a recovery code of any kind
    /// except a link code (the device sheet shows that), or a recovery that the core resumed.
    private static func codeSheet(for flow: AccountFlow) -> AccountSheet? {
        let sheet: AccountSheet? = switch flow.kind {
        case "create": .create
        case "recover": .recover
        case "new_code": .newCode
        default: nil
        }
        guard let sheet else { return nil }
        if flow.step == "show_code" { return sheet }
        return flow.kind == "recover" && flow.step == "working" ? sheet : nil
    }

    private func isExpired(_ flow: AccountFlow) -> Bool {
        flow.expiresAt.map { Double($0) <= now().timeIntervalSince1970 } ?? false
    }

    private func usableURL(_ flow: AccountFlow) -> URL? {
        guard !isExpired(flow),
              let value = flow.url, let url = URL(string: value),
              url.scheme?.lowercased() == "https", let host = url.host, !host.isEmpty,
              url.user == nil, url.password == nil else { return nil }
        return url
    }

    private func closeSheet(cancel: Bool, preserveJoin: Bool = false, preserveCheckout: Bool = false) {
        let closedSheet = isDeviceFlowActive ? nil : attemptSheet ?? sheet
        let closedKind = attemptKind
        sheet = nil
        isForgettingOldAccount = false
        clearFeedback()
        if preserveJoin, enteringJoin || flow?.kind == "join" {
            if flow?.step != "done", flow?.step != "failed" { return }
        }
        // A waiting payment moves to the Plan row. Its attempt stays alive, and the sheet's place is free.
        let keepPayment = preserveCheckout && flow?.kind == "checkout" &&
            ["waiting", "open_url"].contains(flow?.step ?? "")
        if keepPayment { paymentFlow = flow }
        generation += 1
        isStarting = false
        enteringJoin = false
        isDeviceFlowActive = false
        deviceStartID = nil
        let current = attempt
        let check = ownerCheck ?? pendingCheck
        attempt = nil
        attemptKind = nil
        attemptSheet = nil
        finishingAttempt = nil
        flow = nil
        joinWords = []
        pendingCheck = nil
        setCheck(nil)
        if keepPayment { return }
        if let current {
            // A cancel can come too late: then the core finishes the change, and the attempt is followed again.
            if cancel { cancelling.insert(current) } else { retired.insert(current) }
        }
        if cancel {
            Task { [weak self, core] in
                if let check { try? await core.ownerCheckFinish(check.checkID, outcome: .cancelled) }
                if let current {
                    await self?.cancelFollowed(current, kind: closedKind, sheet: closedSheet)
                }
            }
        }
    }

    /// Cancel an attempt of a closed sheet. The attempt retires only after the core took the cancel.
    /// `busy` means that the core already sends an approved change to Apassy Connect and ends the attempt
    /// by itself: the sheet follows it again, so a new recovery code is shown and the result is not lost.
    private func cancelFollowed(_ id: UInt64, kind: String?, sheet closed: AccountSheet?) async {
        var tooLate = false
        do {
            let _: EmptyResult = try await core.account(.init(op: "account_cancel", attempt: id))
        } catch let error as AccountSyncError where error.code == "busy" {
            tooLate = true
        } catch {}
        cancelling.remove(id)
        if !tooLate || !followFinishing(id, kind: kind, sheet: closed) { retired.insert(id) }
        await reload()
    }

    private func followFinishing(_ id: UInt64, kind: String?, sheet closed: AccountSheet?) -> Bool {
        // A lock ends the flow in the core. Another running attempt or start keeps its place: then the
        // attempt retires and its code is not shown here. This is intended; the account then shows
        // `recovery: unseen`, and Make a New Code… is the way back.
        guard let closed, let kind, !locking, attempt == nil, !isStarting else { return false }
        if let sheet, sheet != closed { closeSheet(cancel: false) }
        attempt = id
        attemptKind = kind
        attemptSheet = closed
        finishingAttempt = id
        flow = nil
        clearFeedback()
        if isVisible { sheet = closed }
        return true
    }

    private func cancelAttempt(_ id: UInt64) async {
        let _: EmptyResult? = try? await core.account(.init(op: "account_cancel", attempt: id))
        await reload()
    }

    private func handle(_ event: OwnerCheckEvent) async {
        switch event {
        case .check(let check):
            guard check.subject == "account" else { return }
            let isOrphan = paneWasClosed && !isDeviceFlowActive
            let isStale = retired.contains(check.attempt) || cancelling.contains(check.attempt) ||
                (attempt != nil && check.attempt != attempt)
            guard !isOrphan, !isStale else {
                try? await core.ownerCheckFinish(check.checkID, outcome: .cancelled)
                return
            }
            pendingCheck = check
            bindPendingCheck()
            if ownerCheck == nil, !isStarting { await reload() }
        case .cancel(let id):
            if pendingCheck?.checkID == id { pendingCheck = nil }
            if ownerCheck?.checkID == id { setCheck(nil) }
        }
    }

    private func bindPendingCheck() {
        guard let check = pendingCheck, flow?.attempt == check.attempt, flow?.step == "owner_check",
              (isVisible && sheet != nil) || isDeviceFlowActive else { return }
        pendingCheck = nil
        setCheck(check)
    }

    private func finish(_ id: String, outcome: OwnerCheckOutcome, passphrase: VaultPassphrase? = nil) async {
        guard !locking, ownerCheck?.checkID == id, !isSending else { return }
        touchLease?.invalidate()
        touchLease = nil
        isSending = true
        do {
            try await core.ownerCheckFinish(id, outcome: outcome, passphrase: passphrase)
            if ownerCheck?.checkID == id { setCheck(nil) }
            await reload()
        } catch {
            if ownerCheck?.checkID == id {
                isSending = false
                message = "Apassy could not confirm. Try again."
            }
        }
    }

    private func setCheck(_ check: OwnerCheck?) {
        guard check != ownerCheck else { return }
        touchLease?.invalidate()
        touchLease = nil
        ownerCheck = check
        isSending = false
        message = nil
    }

    private func clearFeedback() {
        errorCode = nil
        message = nil
    }
}
