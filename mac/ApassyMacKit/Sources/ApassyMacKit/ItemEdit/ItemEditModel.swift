import Foundation
import Observation

@MainActor @Observable
public final class ItemEditModel: OwnerCheckHandling {
    public enum Status: Equatable, Sendable {
        case idle, starting, checking(UInt64), done(ItemAttempt), failed(String)
    }

    public private(set) var status: Status = .idle
    public private(set) var actions: ItemActions?
    public private(set) var revealed: RevealedSecrets?
    public private(set) var ownerCheck: OwnerCheck?
    public private(set) var reviewMessage: String?
    public private(set) var message: String?
    public private(set) var isSending = false

    @ObservationIgnored public var onOutcome: (@MainActor (ItemAttempt) -> Void)?
    /// The model of the screen that shows the items. Without it, an action uses the last unlock that the
    /// app read.
    @ObservationIgnored public weak var session: SessionModel?
    @ObservationIgnored private let core: MacCore
    @ObservationIgnored private let sleep: @Sendable (Duration) async throws -> Void
    @ObservationIgnored private let readRevealed: @Sendable (UInt64) async throws -> RevealedSecrets
    @ObservationIgnored private var ownerReader: Task<Void, Never>?
    @ObservationIgnored private var hideTask: Task<Void, Never>?
    @ObservationIgnored private var touchLease: TouchCheckLease?
    @ObservationIgnored private var pending: Pending?
    @ObservationIgnored private var earlyCheck: OwnerCheck?
    @ObservationIgnored private var selectedID: Int64?
    @ObservationIgnored private var selectedRevision: UInt64?
    @ObservationIgnored private var selectedVaultPath: String?
    @ObservationIgnored private var latestAttempt: UInt64?
    @ObservationIgnored private var sessionRead = 0
    @ObservationIgnored private var sessionEvent = 0
    @ObservationIgnored private var actionsRead = 0
    @ObservationIgnored private let eventReload = CoreEventReload()

    private struct Pending {
        let token = UUID()
        let id: Int64
        let request: ItemRequest
        var attempt: UInt64?
    }

    public convenience init(
        core: MacCore,
        sleep: @escaping @Sendable (Duration) async throws -> Void = { try await Task.sleep(for: $0) }
    ) {
        self.init(core: core, sleep: sleep, readRevealed: { try await core.itemRevealed($0) })
    }

    init(
        core: MacCore,
        sleep: @escaping @Sendable (Duration) async throws -> Void = { try await Task.sleep(for: $0) },
        readRevealed: @escaping @Sendable (UInt64) async throws -> RevealedSecrets
    ) {
        self.core = core
        self.sleep = sleep
        self.readRevealed = readRevealed
    }

    /// The unlock of the vault on the screen. A sheet reads it when it opens and gives it to its action.
    public var unlockID: String? { session?.shownUnlockID }

    public var isWorking: Bool {
        switch status {
        case .starting, .checking: true
        default: false
        }
    }

    public func start() {
        guard ownerReader == nil else { return }
        let events = core.ownerChecks
        ownerReader = Task { [weak self] in
            for await event in events {
                guard let self, !Task.isCancelled else { return }
                self.receiveOwnerEvent(event)
            }
        }
    }

    public func stop() {
        eventReload.cancel()
        ownerReader?.cancel()
        ownerReader = nil
        deselect()
    }

    public func select(id: Int64, revision: UInt64) async {
        if selectedID != id {
            deselect()
            selectedID = id
        } else if selectedRevision != revision {
            hide()
        }
        selectedRevision = revision
        if selectedVaultPath == nil {
            let read = sessionRead
            let session = try? await core.session()
            guard read == sessionRead, selectedID == id, selectedRevision == revision else { return }
            guard session?.state == .unlocked else { return }
            selectedVaultPath = session?.vault?.path
        }
        await refreshActions()
    }

    public func deselect(id: Int64? = nil) {
        guard id == nil || id == selectedID else { return }
        hide()
        selectedID = nil
        selectedRevision = nil
        selectedVaultPath = nil
        latestAttempt = nil
        sessionRead += 1
        actionsRead += 1
        actions = nil
        // A Delete result can remove the view before the items event reaches
        // this model. Give the completed action one last status read.
        if pending?.request.op == "item_delete", pending?.attempt != nil, ownerCheck == nil {
            let token = pending?.token
            Task {
                await refreshAttempt()
                if pending?.token == token { await cancel(checkID: nil) }
            }
        } else {
            if let attempt = reset() {
                Task { [core] in try? await core.itemCancel(attempt) }
            }
        }
    }

    @discardableResult
    public func receive(_ event: CoreEvent) async -> Task<Void, Never>? {
        let sessionChanged = event.topics.contains("session")
        guard sessionChanged || event.topics.contains("items") else { return nil }
        if sessionChanged { sessionEvent += 1 }
        return eventReload.schedule(event) { [weak self] in await self?.reload($0) }
    }

    private func reload(_ event: CoreEvent) async {
        let sessionChanged = event.topics.contains("session")
        if sessionChanged, !(await refreshSession()) { return }
        guard !Task.isCancelled else { return }
        await refreshAttempt()
        await refreshActions()
    }

    private func refreshSession() async -> Bool {
        sessionRead += 1
        let read = sessionRead
        guard let session = try? await core.session(), read == sessionRead else { return false }
        let path = session.vault?.path
        if session.state != .unlocked || (selectedVaultPath != nil && selectedVaultPath != path) {
            await clearSessionActions()
            return false
        }
        if selectedID != nil { selectedVaultPath = path }
        // The session reply has no epoch. Rust only returns attempts for the
        // current epoch, including when a vault is reopened at the same path.
        if pending == nil, let attempt = latestAttempt {
            do {
                _ = try await core.itemAttempt(attempt)
            } catch let error as ItemEditFailure where error.code == "not_found" || error.code == "locked" {
                guard read == sessionRead, latestAttempt == attempt, pending == nil else { return false }
                await clearSessionActions()
                return false
            } catch {
                // A failed read does not identify a session change.
            }
        }
        return read == sessionRead
    }

    private func clearSessionActions() async {
        hide()
        let attempt = reset()
        latestAttempt = nil
        selectedVaultPath = nil
        actionsRead += 1
        actions = nil
        if let attempt { try? await core.itemCancel(attempt) }
    }

    // `unlockID` of the actions below is the unlock that a form or a sheet kept from the time it opened.
    // The core refuses the action after that unlock ended. Nil: the unlock of the vault on the screen now.

    public func form(id: Int64, in unlockID: String? = nil) async throws -> ItemForm {
        let unlock = await core.unlockToKeep(unlockID ?? self.unlockID)
        var form = try await core.itemForm(id: id)
        form.unlockID = unlock
        return form
    }

    /// An edit uses the unlock of its `original` form, and `unlockID` is for a new credential.
    public func save(
        _ draft: ItemDraft, original: ItemForm? = nil, in unlockID: String? = nil,
        secrets: [ItemSecretField: SecretInput], detailSecrets: [SecretInput?]
    ) async throws -> ItemSaved {
        let unlock = original?.unlockID ?? unlockID ?? self.unlockID
        return try await VaultFence.$unlockID.withValue(unlock) {
            try await core.itemSave(draft, original: original, secrets: secrets, detailSecrets: detailSecrets)
        }
    }

    public func archive(id: Int64, revision: UInt64, in unlockID: String? = nil) async throws {
        hide()
        try await VaultFence.$unlockID.withValue(unlockID ?? self.unlockID) {
            try await core.itemArchive(id: id, revision: revision)
        }
        await refreshActions()
    }

    public func changeEnvironment(
        id: Int64, revision: UInt64, to environment: ItemEnvironment, in unlockID: String? = nil
    ) async {
        await perform(
            ItemRequest(op: "item_environment", id: id, revision: revision, environment: environment), in: unlockID
        )
    }

    public func removeAnswer(id: Int64, revision: UInt64, answer: UInt64) async {
        await perform(ItemRequest(op: "item_answer_remove", id: id, revision: revision, answer: answer))
    }

    public func setAlwaysAsk(id: Int64, revision: UInt64, on: Bool) async {
        await perform(ItemRequest(op: "item_always_ask", id: id, revision: revision, always_ask: on))
    }

    public var isConfirmingReview: Bool {
        isWorking && pending?.request.op == "item_confirm_review"
    }

    public func confirmReview(id: Int64, revision: UInt64, digest: String) async {
        await perform(ItemRequest(op: "item_confirm_review", id: id, revision: revision, review_digest: digest))
    }

    public func removeException(agent: UInt64, exception: AgentDetails.Exception) async {
        guard let id = Int64(exactly: exception.itemID), !isWorking else { return }
        await select(id: id, revision: exception.revision)
        guard !Task.isCancelled else { return }
        await perform(ItemRequest(
            op: "item_exception_remove", id: id, revision: exception.revision,
            agent: agent, kind: exception.rule.rawValue
        ))
    }

    /// Show every secret field of the item. A screen that shows or exports one field, such as the
    /// contents of a file, uses `reveal(id:revision:field:)`.
    public func reveal(id: Int64, revision: UInt64) async {
        hide()
        await perform(ItemRequest(op: "item_reveal", id: id, revision: revision))
    }

    /// Show one secret field. The core keeps the field with the owner check and reads no other one,
    /// so `revealed` then has only this field. A field that the core cannot show fails without an
    /// owner check.
    public func reveal(id: Int64, revision: UInt64, field: String, in unlockID: String? = nil) async {
        hide()
        await perform(ItemRequest(op: "item_reveal_field", id: id, revision: revision, field: field), in: unlockID)
    }

    public func copy(id: Int64, revision: UInt64, field: String) async {
        await copy(id: id, revision: revision, field: field, session: nil)
    }

    func copy(id: Int64, revision: UInt64, field: String, session: String?) async {
        await perform(ItemRequest(op: "item_copy", id: id, revision: revision, field: field, session: session))
    }

    public func copyCode(id: Int64, field: String) async {
        await perform(ItemRequest(op: "item_code_copy", id: id, field: field))
    }

    public func restore(id: Int64) async {
        await perform(ItemRequest(op: "item_unarchive", id: id))
    }

    public func delete(id: Int64, revision: UInt64, in unlockID: String? = nil) async {
        hide()
        await perform(ItemRequest(op: "item_delete", id: id, revision: revision), in: unlockID)
    }

    public func hide() {
        hideTask?.cancel()
        hideTask = nil
        revealed?.wipe()
        revealed = nil
    }

    public func dismissStatus() {
        guard pending == nil else { return }
        status = .idle
        message = nil
    }

    public static func displayMessage(_ error: any Error) -> String {
        if let failure = error as? ItemEditFailure { return failure.message }
        if let core = error as? CoreError {
            if let message = core.message { return message }
            switch core {
            case .cancelled: return "The credential action stopped."
            case .locked: return "Unlock the vault first."
            case .noVault: return "Open a vault first."
            case .busy: return "An owner check is active."
            default: break
            }
        }
        return "Apassy could not complete the credential action."
    }

    public func usePassphrase(checkID: String?) async {
        guard let checkID, let check = ownerCheck, check.checkID == checkID,
              check.method == .touchID, check.allowPassphrase else { return }
        await finish(checkID, outcome: .usePassphrase)
    }

    public func cancel(checkID: String?) async {
        if let checkID, ownerCheck?.checkID != checkID { return }
        let check = ownerCheck ?? earlyCheck
        let attempt = reset()
        if let attempt {
            try? await core.itemCancel(attempt)
        } else if let check {
            try? await core.ownerCheckFinish(check.checkID, outcome: .cancelled)
        }
    }

    public func attachTouch(_ lease: TouchCheckLease, checkID: String) -> Bool {
        guard ownerCheck?.checkID == checkID, ownerCheck?.method == .touchID else {
            lease.invalidate()
            return false
        }
        if touchLease !== lease { touchLease?.invalidate() }
        touchLease = lease
        return true
    }

    public func finishTouch(_ id: String, outcome: OwnerCheckOutcome) async {
        guard ownerCheck?.method == .touchID, outcome != .passphrase else { return }
        await finish(id, outcome: outcome)
    }

    public func submitOwnerCheck(passphrase: VaultPassphrase, checkID: String) async {
        guard ownerCheck?.method == .passphrase else { return }
        await finish(checkID, outcome: .passphrase, passphrase: passphrase)
    }

    private func refreshActions() async {
        guard let id = selectedID else { return }
        let revision = selectedRevision
        actionsRead += 1
        let reading = actionsRead
        let snapshot = try? await core.itemActions(id: id)
        guard reading == actionsRead, id == selectedID, revision == selectedRevision else { return }
        actions = snapshot?.revision == revision ? snapshot : nil
    }

    private func perform(_ request: ItemRequest, in unlockID: String? = nil) async {
        guard let id = request.id, selectedID == id, pending == nil else { return }
        let unlock = unlockID ?? self.unlockID
        let operation = Pending(id: id, request: request)
        pending = operation
        reviewMessage = nil
        status = .starting
        message = nil
        do {
            let started = try await VaultFence.$unlockID.withValue(unlock) { try await core.itemStart(request) }
            guard pending?.token == operation.token else {
                try? await core.itemCancel(started.attempt)
                return
            }
            pending?.attempt = started.attempt
            latestAttempt = started.attempt
            status = .checking(started.attempt)
            if let earlyCheck, earlyCheck.attempt == started.attempt {
                setCheck(earlyCheck)
            }
            earlyCheck = nil
            // The first event may arrive before the operation reply.
            await refreshAttempt()
        } catch {
            guard pending?.token == operation.token else { return }
            fail(Self.displayMessage(error))
            if (error as? ItemEditFailure)?.code == "conflict" { await refreshActions() }
        }
    }

    private func refreshAttempt() async {
        guard let operation = pending, let number = operation.attempt else { return }
        do {
            let result = try await core.itemAttempt(number)
            guard pending?.token == operation.token, result.attempt == number,
                  result.id == operation.id else { return }
            if result.state == .checking { return }
            if result.state == .failed {
                fail(result.message ?? "Apassy could not complete the credential action.")
                if result.code == "conflict" { await refreshActions() }
                return
            }
            setCheck(nil)
            pending = nil
            if result.outcome == .revealed {
                // Claim completion before calling the one-shot operation. Another
                // items event must not use the same reveal twice.
                let sessionBeforeReveal = sessionRead
                let eventBeforeReveal = sessionEvent
                let value = try await readRevealed(number)
                if eventReload.hasPending("session") || sessionRead != sessionBeforeReveal
                    || sessionEvent != eventBeforeReveal {
                    let eventBeforeCheck = sessionEvent
                    guard await refreshSession(), sessionEvent == eventBeforeCheck else {
                        value.wipe()
                        return
                    }
                }
                guard !Task.isCancelled, value.id == selectedID, value.id == operation.id,
                      selectedRevision == operation.request.revision,
                      status == .checking(number) else {
                    value.wipe()
                    return
                }
                // Only a reveal of one field has a field in its request.
                if let field = operation.request.field, !value.hasValue(field) {
                    value.wipe()
                    throw ItemEditFailure(
                        code: "internal", message: "Apassy could not complete the credential action."
                    )
                }
                show(value)
            }
            status = .done(result)
            if result.outcome == .saved { await refreshActions() }
            onOutcome?(result)
        } catch let error as ItemEditFailure where pending?.token == operation.token
            && (error.code == "not_found" || error.code == "locked") {
            await clearSessionActions()
        } catch {
            if pending?.token == operation.token || status == .checking(number) {
                fail(Self.displayMessage(error))
            }
        }
    }

    private func show(_ value: RevealedSecrets) {
        hide()
        revealed = value
        hideTask = Task { [weak self, weak value, sleep] in
            guard let seconds = value?.seconds else { return }
            do { try await sleep(.seconds(seconds)) } catch { return }
            if let self, let value, revealed === value { hide() }
        }
    }

    private func receiveOwnerEvent(_ json: String) {
        guard let event = try? JSONDecoder().decode(OwnerCheckEvent.self, from: Data(json.utf8)) else { return }
        switch event {
        case .check(let check):
            guard check.subject == "item", let id = check.item.flatMap(Int64.init(exactly:)),
                  let pending, id == pending.id, id == selectedID else { return }
            if check.attempt == pending.attempt {
                setCheck(check)
            } else if pending.attempt == nil {
                earlyCheck = check
            }
        case .cancel(let checkID):
            if earlyCheck?.checkID == checkID { earlyCheck = nil }
            if ownerCheck?.checkID == checkID { setCheck(nil) }
        }
    }

    private func finish(_ id: String, outcome: OwnerCheckOutcome, passphrase: VaultPassphrase? = nil) async {
        guard ownerCheck?.checkID == id, !isSending else { return }
        touchLease?.invalidate()
        touchLease = nil
        isSending = true
        do {
            try await core.ownerCheckFinish(id, outcome: outcome, passphrase: passphrase)
            if ownerCheck?.checkID == id { setCheck(nil) }
            await refreshAttempt()
        } catch {
            if ownerCheck?.checkID == id {
                isSending = false
                message = Self.displayMessage(error)
            }
        }
    }

    @discardableResult
    private func reset() -> UInt64? {
        let number = pending?.attempt
        pending = nil
        earlyCheck = nil
        setCheck(nil)
        status = .idle
        message = nil
        reviewMessage = nil
        return number
    }

    private func fail(_ message: String) {
        let reviewing = pending?.request.op == "item_confirm_review"
        reset()
        if reviewing { reviewMessage = message }
        status = .failed(message)
    }

    private func setCheck(_ check: OwnerCheck?) {
        guard ownerCheck != check else { return }
        touchLease?.invalidate()
        touchLease = nil
        ownerCheck = check
        isSending = false
        message = nil
    }
}

public enum ItemConfirmation: Equatable, Sendable {
    case archive, delete

    public var allowsDefaultAction: Bool { self == .archive }
}
