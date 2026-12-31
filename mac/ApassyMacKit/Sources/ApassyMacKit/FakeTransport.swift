import CryptoKit
import Foundation

/// A synthetic vault for the app, previews, and tests. It has no file or Keychain access.
public actor FakeTransport: CoreTransport {
    public static let fixturePassphrase = "correct horse battery"

    public typealias Handler = @Sendable (isolated FakeTransport, Data) throws -> String
    /// An optional gate for an ordinary registered call. A reply stops the handler.
    public typealias CallGate = @Sendable (isolated FakeTransport, Data) async throws -> String?
    public typealias SecretHandler = @Sendable (isolated FakeTransport, Data) throws -> SecretReply

    private struct OperationName: Decodable {
        let op: String
    }

    private var handlers: [String: Handler] = [
        FakeTransport.historyHandlers, FakeTransport.agentsHandlers, FakeTransport.itemsHandlers,
        FakeTransport.menuBarHandlers, FakeTransport.sharingHandlers,
        FakeTransport.cardsHandlers, FakeTransport.updatesHandlers, FakeTransport.toolsHandlers,
        FakeTransport.reviewHandlers, FakeTransport.remoteHandlers, FakeTransport.connectHandlers,
        FakeTransport.noticesHandlers, FakeTransport.multiVaultHandlers,
    ].reduce(into: [:]) { handlers, domain in
        for (op, handler) in domain {
            precondition(handlers[op] == nil, "Duplicate fake operation: \(op)")
            handlers[op] = handler
        }
    }
    private var callGates: [String: CallGate]
    private var secretHandlers: [String: SecretHandler] = [:]

    public enum TouchIDOutcome: Sendable {
        case success, cancelled, unavailable
    }

    public enum QuestionScript: String, Sendable {
        case answers, touch, passphrase, error, success, closed, locked, production, queue
        case waitingCore = "waiting"
        case unlockPassphrase = "unlock-passphrase"

        fileprivate var startsLocked: Bool { self == .locked || self == .unlockPassphrase }
    }

    public nonisolated let events: AsyncStream<String>
    public nonisolated let ownerChecks: AsyncStream<String>
    private var finishHandlers: [String: Handler] = [:]
    private var checkSubjects: [String: String] = [:]
    private let ownerContinuation: AsyncStream<String>.Continuation
    private let questionScript: QuestionScript?
    private let answerScopes: [AnswerScope]
    private var waiting: [Question]
    private var closed: [ClosedQuestion] = []
    private var attempt: QuestionAttempt?
    private var check: OwnerCheck?
    private var preparingShutdown = false
    var syntheticNotices: [Notice] = []
    private var nextAttempt: UInt64 = 0
    private var automatic = false
    private var touchFailures = 0
    private let eventContinuation: AsyncStream<String>.Continuation
    private let touchIDOutcome: TouchIDOutcome

    private struct Vault {
        let ref: Session.Vault
        var passphraseHash: SHA256.Digest
        var touchID: Bool
        var items: [ItemDetails]
    }

    struct SyntheticVaultBackup: Sendable {
        let passphraseHash: SHA256.Digest
        let items: [ItemDetails]

        func matches(_ passphrase: String) -> Bool {
            FakeTransport.hash(passphrase) == passphraseHash
        }
    }

    private var vaults: [Vault]
    private var active: Vault?
    private var state: Session.State
    /// Each change ends the vault session, and the additional vaults lock with it.
    private(set) var syntheticSessionRevision: UInt64 = 0 {
        didSet { multiVault.lockAll() }
    }
    /// Each unlock of a vault, active or additional, has its own number.
    private var lastUnlockNumber: UInt64 = 0
    /// The last owner check of a credential action. Its result can wait after the check ends.
    private var lastItemAttempt: UInt64?
    var multiVault = SyntheticMultiVault()
    private var initialScenario: FakeMultiVault.Scenario?

    public init(
        state: Session.State = .noVault, touchIDOutcome: TouchIDOutcome = .success,
        questions: QuestionScript? = nil, answerScopes: [AnswerScope] = AnswerScope.allCases,
        additionalVault: FakeMultiVault.Scenario? = nil, devices: FakeDevices.State = .both
    ) {
        let settings = Self.settingsDomain()
        if devices.hasAccount { handlers["account"] = Self.openAccountHandler }
        let deviceDomain = Self.devicesDomain(devices)
        callGates = settings.gates.merging(deviceDomain.gates) { first, _ in first }
        for domain in [settings.handlers, deviceDomain.handlers] {
            for (op, handler) in domain {
                let existing = handlers.updateValue(handler, forKey: op)
                precondition(existing == nil, "Duplicate fake operation: \(op)")
            }
        }
        let state: Session.State = questions?.startsLocked == true ? .locked : (questions == nil ? state : .unlocked)
        questionScript = questions
        self.answerScopes = answerScopes
        waiting = Self.questionFixtures(questions)
        (events, eventContinuation) = AsyncStream.makeStream(bufferingPolicy: .unbounded)
        (ownerChecks, ownerContinuation) = AsyncStream.makeStream()
        self.touchIDOutcome = touchIDOutcome
        self.state = state
        initialScenario = state == .unlocked ? additionalVault : nil
        if state == .noVault {
            vaults = []
            active = nil
        } else {
            let personal = Vault(
                ref: Session.Vault(name: "Personal", path: "/fake/Personal.apassy"),
                passphraseHash: Self.hash(Self.fixturePassphrase), touchID: true, items: Self.fixtures
            )
            let family = Vault(
                ref: Session.Vault(name: "Family", path: "/fake/Family.apassy"),
                passphraseHash: Self.hash(Self.fixturePassphrase), touchID: false, items: []
            )
            vaults = [personal, family]
            active = personal
        }
    }

    deinit {
        eventContinuation.finish()
        ownerContinuation.finish()
    }

    public func closeForTermination() async {
        eventContinuation.finish()
        ownerContinuation.finish()
    }

    public func prepareToClose() async {
        preparingShutdown = true
        setNotices([])
        if let check {
            self.check = nil
            if let attempt { resolve(attempt, state: .failed) }
            emitOwnerCheck(.cancel(check.checkID))
        }
        cancelSubjectChecks()
    }

    private func cancelSubjectChecks() {
        for (id, subject) in checkSubjects {
            if let handler = finishHandlers[subject] {
                let request = CoreRequest(op: "owner_check_finish", checkID: id, outcome: .cancelled)
                _ = try? handler(self, JSONEncoder().encode(request))
            }
            emitOwnerCheck(.cancel(id))
        }
    }

    public func simulateAutoLock() {
        if state == .unlocked { setState(.locked) }
    }

    public func register(op: String, handler: @escaping Handler) {
        handlers[op] = handler
        callGates[op] = nil
    }

    public func registerCallGate(op: String, gate: CallGate?) {
        callGates[op] = gate
    }

    func callGate(op: String) -> CallGate? { callGates[op] }

    /// Only secret calls use this handler.
    public func registerSecret(op: String, handler: @escaping SecretHandler) {
        secretHandlers[op] = handler
    }

    public func registerOwnerCheckFinish(subject: String, handler: @escaping Handler) {
        finishHandlers[subject] = handler
    }

    public func emit(topics: [String]) {
        if let data = try? JSONEncoder().encode(CoreEvent(topics: topics)) {
            eventContinuation.yield(String(decoding: data, as: UTF8.self))
        }
    }

    private enum Invocation: Sendable {
        case reply(String)
        case gated(CallGate, Data)
    }

    public func call(_ bytes: CoreRequestBytes) async throws -> String {
        guard !preparingShutdown else { throw CoreError.unavailable }
        // The actor can seed the second vault only after init, before the first session read.
        if let initialScenario {
            self.initialScenario = nil
            configureMultiVault(initialScenario)
        }
        let invocation: Invocation = try bytes.consume { buffer in
            let data = Data(buffer.dropLast())
            if let name = try? JSONDecoder().decode(OperationName.self, from: data),
               handlers[name.op] != nil, let gate = callGates[name.op],
               // A refused operation must not ask for an owner check first.
               !refusesForActiveVault(name.op) {
                return .gated(gate, data)
            }
            return .reply(try respond(to: data))
        }
        switch invocation {
        case .reply(let reply):
            return reply
        case .gated(let gate, let data):
            if let reply = try await gate(self, data) { return reply }
            return try respond(to: data)
        }
    }

    public func callSecret(_ bytes: CoreRequestBytes) async throws -> SecretReply {
        guard !preparingShutdown else { throw CoreError.unavailable }
        return try bytes.consume { buffer in
            let data = Data(buffer.dropLast())
            guard let name = try? JSONDecoder().decode(OperationName.self, from: data) else {
                throw CoreError.invalidInput
            }
            if refusesForActiveVault(name.op) {
                return SecretReply(Array(try unsupportedForActiveVault().utf8))
            }
            if let handler = secretHandlers[name.op] {
                return try handler(self, data)
            }
            guard let handler = handlers[name.op] else { throw CoreError.unavailable }
            let reply = try handler(self, data)
            return SecretReply(Array(reply.utf8))
        }
    }

    func respond(to data: Data) throws -> String {
        let decoder = JSONDecoder()
        guard let name = try? decoder.decode(OperationName.self, from: data) else {
            return try failure("invalid_input", "Invalid request.")
        }
        // The core does this before the operation, also when the operation then fails.
        if SyntheticMultiVault.lockAllBefore.contains(name.op) { multiVault.lockAll() }
        if name.op != "owner_check_finish", let handler = handlers[name.op] {
            if refusesForActiveVault(name.op) { return try unsupportedForActiveVault() }
            return try scopeToActiveVault(name.op) { try handler(self, data) }
        }
        guard let request = try? decoder.decode(CoreRequest.self, from: data) else {
            return try failure("invalid_input", "Invalid request.")
        }
        switch request.op {
        case "info":
            return try success(CoreInfo(version: "0.5.23", commit: ""))
        case "vaults":
            return try success(VaultList(vaults: vaults.map { vault in
                VaultRef(name: vault.ref.name, path: vault.ref.path, current: vault.ref.path == active?.ref.path)
            }, touchID: touchIDOutcome != .unavailable))
        case "session":
            return try success(session)
        case "vault_open":
            guard let vault = vaults.first(where: { $0.ref.path == request.path }) else {
                return try failure("not_found", "Vault not found.")
            }
            if active?.ref.path != vault.ref.path {
                active = vault
                setState(.locked)
            }
            return try success(session)
        case "vault_create":
            guard let name = request.name, !name.isEmpty, let passphrase = request.passphrase, !passphrase.isEmpty else {
                return try failure("invalid_input", "Enter a name and a passphrase.")
            }
            let path = "/fake/\(name).apassy"
            guard !vaults.contains(where: { $0.ref.path == path }) else {
                return try failure("exists", "That vault already exists.")
            }
            let vault = Vault(
                ref: Session.Vault(name: name, path: path),
                passphraseHash: Self.hash(passphrase),
                touchID: request.touchID == true && touchIDOutcome != .unavailable, items: []
            )
            vaults.append(vault)
            active = vault
            setState(.unlocked)
            return try success(session)
        case "unlock":
            guard let active else { return try failure("no_vault", "Open a vault first.") }
            guard let passphrase = request.passphrase, Self.hash(passphrase) == active.passphraseHash else {
                return try failure("wrong_passphrase", "The passphrase is incorrect.")
            }
            setState(.unlocked)
            return try success(session)
        case "unlock_touch_id":
            guard let active else { return try failure("no_vault", "Open a vault first.") }
            guard active.touchID else { return try failure("needs_passphrase", "Enter your passphrase.") }
            switch touchIDOutcome {
            case .success: setState(.unlocked)
            case .cancelled: return try failure("cancelled", "The operation stopped.")
            case .unavailable: return try failure("unavailable", "Touch ID is not available.")
            }
            return try success(session)
        case "lock":
            if active != nil { setState(.locked) }
            return try success(session)
        case "questions":
            return try success(QuestionSnapshot(
                broker: true, vault: state, questions: waiting, closed: closed, attempt: attempt
            ))
        case "question_answer":
            return try answerQuestion(request)
        case "question_later":
            return try success(EmptyResult())
        case "owner_check_finish":
            if let id = request.checkID, let subject = checkSubjects[id] {
                guard let handler = finishHandlers[subject] else {
                    return try failure("unavailable", "No handler can finish this owner check.")
                }
                let reply = try handler(self, data)
                if (try? decoder.decode(CoreEnvelope<EmptyResult>.self, from: Data(reply.utf8)))?.ok == true {
                    checkSubjects.removeValue(forKey: id)
                }
                return reply
            }
            return try finishCheck(request)
        case "activity", "window_visibility":
            return try success(EmptyResult())
        case "items", "item":
            guard let active else { return try failure("no_vault", "Open a vault first.") }
            guard state == .unlocked else { return try failure("locked", "Unlock the vault.") }
            if request.op == "item" {
                guard let item = active.items.first(where: { $0.id == request.id?.item }) else {
                    return try failure("not_found", "Credential not found.")
                }
                return try success(item)
            }

            let query = request.query ?? ""
            let matches = active.items.filter { Self.matches($0, query: query, kind: request.kind) }
            return try success(ItemList(items: matches.map(\.summary)))
        default:
            return try failure("invalid_input", "Unknown operation.")
        }
    }

    static func matches(_ item: ItemDetails, query: String, kind: CredentialKind?) -> Bool {
        (kind == nil || kind == item.kind)
            && (query.isEmpty || [item.name, item.service, item.project, item.username].contains {
                $0.localizedCaseInsensitiveContains(query)
            })
    }

    private static func hash(_ text: String) -> SHA256.Digest {
        SHA256.hash(data: Data(text.utf8))
    }

    var session: Session {
        Session(state: state, vault: active?.ref, touchIDUnlock: active?.touchID ?? false)
    }

    var activeItems: [ItemDetails] {
        get { active?.items ?? [] }
        set {
            guard let path = active?.ref.path,
                  let index = vaults.firstIndex(where: { $0.ref.path == path }) else { return }
            vaults[index].items = newValue
            active = vaults[index]
        }
    }

    func syntheticVaultMatches(_ passphrase: String) -> Bool {
        active?.passphraseHash == Self.hash(passphrase)
    }

    /// Every vault of the list, also the locked ones.
    var syntheticVaults: [(ref: Session.Vault, items: [ItemDetails])] {
        vaults.map { ($0.ref, $0.items) }
    }

    func syntheticVaultMatches(_ passphrase: String, at path: String) -> Bool {
        vaults.first { $0.ref.path == path }?.passphraseHash == Self.hash(passphrase)
    }

    /// Add a locked vault that opens with `fixturePassphrase`. The active vault does not change.
    func addSyntheticVault(name: String, items: [ItemDetails]) -> Session.Vault? {
        let ref = Session.Vault(name: name, path: "/fake/\(name).apassy")
        guard !vaults.contains(where: { $0.ref.path == ref.path }) else { return nil }
        vaults.append(Vault(
            ref: ref, passphraseHash: Self.hash(Self.fixturePassphrase), touchID: false, items: items
        ))
        return ref
    }

    /// Prepare one vault as if it were active and unlocked. The session does not change.
    func withSyntheticVault(_ path: String, _ body: () throws -> Void) rethrows {
        let (previous, previousState) = (active?.ref.path, state)
        active = vaults.first { $0.ref.path == path }
        state = .unlocked
        defer {
            active = vaults.first { $0.ref.path == previous }
            state = previousState
        }
        try body()
    }

    func nextUnlockNumber() -> UInt64 {
        lastUnlockNumber += 1
        return lastUnlockNumber
    }

    /// Make an unlocked additional vault active. `revision` is the number of its unlock, so it keeps
    /// its unlock ID. This also locks the additional vaults: the caller restores the ones that stay.
    func activateSyntheticVault(_ path: String, revision: UInt64) {
        guard state == .unlocked, let next = vaults.first(where: { $0.ref.path == path }) else { return }
        endActiveSession()
        active = next
        syntheticSessionRevision = revision
        state = .unlocked
        eventContinuation.yield(#"{"topics":["session"]}"#)
    }

    /// End the checks, requests, and shown values of the active vault, as a lock does.
    private func endActiveSession() {
        if let attempt = lastItemAttempt {
            _ = try? respond(to: Data(#"{"op":"item_cancel","attempt":\#(attempt)}"#.utf8))
            lastItemAttempt = nil
        }
        cancelSubjectChecks()
        if let check {
            self.check = nil
            emitOwnerCheck(.cancel(check.checkID))
        }
        if let attempt, attempt.state == .checking { resolve(attempt, state: .failed) }
        for question in waiting { end(question, kind: .vaultLocked) }
        closed.removeAll()
        setNotices([])
        // `showCards` replaces this handler with the cards of one vault.
        handlers["cards"] = Self.cardsHandlers["cards"]
        state = .locked
        // These domains drop their open steps when they see a locked vault.
        for op in ["questions", "folders"] { _ = try? respond(to: Data(#"{"op":"\#(op)"}"#.utf8)) }
    }

    func syntheticBackup() -> SyntheticVaultBackup? {
        guard state == .unlocked, let active else { return nil }
        return SyntheticVaultBackup(passphraseHash: active.passphraseHash, items: active.items)
    }

    func restoreSyntheticVault(_ backup: SyntheticVaultBackup, name: String) -> Session.Vault? {
        let ref = Session.Vault(name: name, path: "/fake/\(name).apassy")
        guard !vaults.contains(where: { $0.ref.path == ref.path }) else { return nil }
        let vault = Vault(ref: ref, passphraseHash: backup.passphraseHash, touchID: false, items: backup.items)
        vaults.append(vault)
        active = vault
        setState(.locked)
        return ref
    }

    func changeSyntheticPassphrase(to passphrase: String) {
        updateSyntheticVault {
            $0.passphraseHash = Self.hash(passphrase)
            $0.touchID = false
        }
        syntheticSessionRevision = nextUnlockNumber()
        emit(topics: ["session"])
    }

    func setSyntheticTouchID(_ on: Bool) {
        updateSyntheticVault { $0.touchID = on }
        emit(topics: ["session"])
    }

    private func updateSyntheticVault(_ update: (inout Vault) -> Void) {
        guard let path = active?.ref.path,
              let index = vaults.firstIndex(where: { $0.ref.path == path }) else { return }
        update(&vaults[index])
        active = vaults[index]
    }

    private func setState(_ state: Session.State) {
        setNotices([])
        syntheticSessionRevision = nextUnlockNumber()
        if state == .locked, self.state == .unlocked {
            for question in waiting { end(question, kind: .vaultLocked) }
            closed.removeAll()
        } else if state == .unlocked {
            for index in waiting.indices { waiting[index].waitingForUnlock = false }
        }
        self.state = state
        eventContinuation.yield(#"{"topics":["session"]}"#)
    }

    func success<Result: Encodable>(_ result: Result) throws -> String {
        let envelope = CoreEnvelope(ok: true, result: result, error: nil)
        return String(decoding: try JSONEncoder().encode(envelope), as: UTF8.self)
    }

    func failure(_ code: String, _ message: String) throws -> String {
        let envelope = CoreEnvelope<EmptyResult>(
            ok: false, result: nil, error: CoreFailure(code: code, message: message)
        )
        return String(decoding: try JSONEncoder().encode(envelope), as: UTF8.self)
    }

    public func simulateClose(_ id: UInt64, kind: ClosedQuestion.Kind = .answeredElsewhere) {
        guard let question = waiting.first(where: { $0.id == id }) else { return }
        end(question, kind: kind)
    }

    private func answerQuestion(_ request: CoreRequest) throws -> String {
        guard let question = waiting.first(where: { $0.id == request.id?.question }) else {
            return try failure("not_waiting", "The request ended.")
        }
        guard request.view == question.view else { return try failure("changed", "The request changed.") }
        guard state == .unlocked else { return try failure("locked", "Unlock the vault.") }
        guard check == nil else { return try failure("busy", "An owner check is active.") }
        guard let answer = request.answer else { return try failure("invalid_input", "Select an answer.") }
        if answer == .inProject, request.scope.map(answerScopes.contains) != true
            || question.answers.inProject == nil {
            return try failure("not_offered", "This answer is not available.")
        }
        if answer == .once, !question.answers.once {
            return try failure("not_offered", "This answer is not available.")
        }

        if answer == .deny {
            end(question, kind: .answeredHere, outcome: "denied")
            return try success(QuestionAnswerReply(state: .done, outcome: "denied"))
        }

        nextAttempt += 1
        let attempt = QuestionAttempt(id: nextAttempt, question: question.id, answer: answer, state: .checking, message: nil)
        self.attempt = attempt
        automatic = request.auto == true
        touchFailures = 0
        if questionScript != .waitingCore {
            prompt(
                attempt, method: questionScript == .passphrase ? .passphrase : .touchID,
                error: questionScript == .error ? .touchIDFailed : nil
            )
        }
        if questionScript == .closed {
            Task {
                try? await Task.sleep(for: .milliseconds(300))
                simulateClose(question.id)
            }
        }
        return try success(QuestionAnswerReply(state: .checking, attempt: attempt.id))
    }

    private func finishCheck(_ request: CoreRequest) throws -> String {
        guard let check, check.checkID == request.checkID, let attempt,
              let question = waiting.first(where: { $0.id == attempt.question }) else {
            return try failure("not_found", "The owner check ended.")
        }
        guard let outcome = request.outcome else { return try failure("invalid_input", "Select an outcome.") }
        self.check = nil
        switch outcome {
        case .passed where check.method == .touchID:
            resolve(attempt, state: .success)
            end(question, kind: .answeredHere, outcome: "allowed")
        case .passphrase where check.method == .passphrase:
            if request.passphrase == Self.fixturePassphrase {
                resolve(attempt, state: .success)
                end(question, kind: .answeredHere, outcome: "allowed")
            } else {
                prompt(attempt, method: .passphrase, error: .wrongPassphrase)
            }
        case .failed where !automatic:
            touchFailures += 1
            if touchFailures < 3 {
                prompt(attempt, method: .touchID, error: .touchIDFailed)
            } else {
                prompt(attempt, method: .passphrase, error: .touchIDFailed)
            }
        case .usePassphrase, .unavailable, .notEnrolled, .lockedOut:
            automatic = false
            prompt(attempt, method: .passphrase)
        default:
            resolve(attempt, state: .failed)
        }
        return try success(EmptyResult())
    }

    private func prompt(_ attempt: QuestionAttempt, method: OwnerCheck.Method, error: OwnerCheck.Failure? = nil) {
        let check = OwnerCheck(
            checkID: UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased(),
            attempt: attempt.id, question: attempt.question, method: method,
            title: attempt.answer == .inProject ? "Touch ID to allow in apassy" : "Touch ID to allow once",
            reason: "Confirm the request from Codex.", fresh: true,
            allowPassphrase: true, error: error
        )
        self.check = check
        emitOwnerCheck(.check(check))
        eventContinuation.yield(#"{"topics":["questions"]}"#)
    }

    private func resolve(_ attempt: QuestionAttempt, state: QuestionAttempt.State) {
        self.attempt = QuestionAttempt(
            id: attempt.id, question: attempt.question, answer: attempt.answer, state: state, message: nil
        )
        eventContinuation.yield(#"{"topics":["questions"]}"#)
    }

    private func end(_ question: Question, kind: ClosedQuestion.Kind, outcome: String? = nil) {
        waiting.removeAll { $0.id == question.id }
        for index in waiting.indices {
            waiting[index].position = index + 1
            waiting[index].count = waiting.count
        }
        if let check, check.question == question.id {
            self.check = nil
            emitOwnerCheck(.cancel(check.checkID))
        }
        closed.insert(ClosedQuestion(
            id: question.id, agent: question.agent, kind: kind,
            device: kind == .answeredElsewhere ? "iPhone 17 Pro" : nil,
            outcome: outcome ?? (kind == .answeredElsewhere ? "allowed" : nil),
            at: Date().timeIntervalSince1970
        ), at: 0)
        eventContinuation.yield(#"{"topics":["questions"]}"#)
    }

    public func emitOwnerCheck(_ event: OwnerCheckEvent) {
        switch event {
        case .check where preparingShutdown:
            return
        case .check(let check) where check.subject != "question":
            checkSubjects[check.checkID] = check.subject
            if check.subject == "item" { lastItemAttempt = check.attempt }
        case .cancel(let checkID):
            checkSubjects.removeValue(forKey: checkID)
        default:
            break
        }
        if let data = try? JSONEncoder().encode(event) {
            ownerContinuation.yield(String(decoding: data, as: UTF8.self))
        }
    }

    private static func questionFixtures(_ script: QuestionScript?) -> [Question] {
        guard let script else { return [] }
        let count = script == .queue ? 3 : 1
        let production = script == .production
        return (1...count).map { position in
            let credentials = [production ? "Stripe live" : "Stripe test"]
            var question = Question(
                id: UInt64(position), view: String(repeating: String(position), count: 64),
                position: position, count: count, agent: "Codex", credentials: credentials,
                title: "First time in this project.", project: .init(label: "apassy"),
                projectText: "apassy", action: production ? "change" : "read", hosts: ["api.stripe.com"],
                reason: "Other", why: "", command: "npm test -- stripe",
                production: production, cloud: false, flags: [],
                answers: .init(once: true, inProject: .init(
                    action: production ? "change" : "read", production: production, scopes: AnswerScope.allCases
                )),
                defaultOnce: !production, fresh: true, secondsLeft: 290,
                waitingForUnlock: script.startsLocked
            )
            question.effect = question.action
            question.purpose = production
                ? "Publish the new prices for January."
                : "Check that the payment webhook test uses the right account before I change the code."
            question.folder = "/Users/test/apassy"
            question.variables = ["STRIPE_SECRET_KEY"]
            return question
        }
    }

    private static let fixtures: [ItemDetails] = [
        fixture(12, "Stripe test", .apiKey, service: "api.stripe.com", host: "api.stripe.com",
                secret: "Secret", details: [Detail(name: "var", label: "Variable", value: "STRIPE_SECRET_KEY")]),
        fixture(13, "Stripe live", .apiKey, service: "api.stripe.com", host: "api.stripe.com", secret: "Secret"),
        fixture(14, "GitHub", .login, service: "github.com", username: "owner@example.com",
                website: "https://github.com", secret: "Password"),
        fixture(15, "Postgres staging", .database, host: "db.example.com", secret: "Password"),
        fixture(16, "Resend", .apiKey, service: "api.resend.com", host: "api.resend.com", secret: "Secret"),
        fixture(17, "Recovery codes", .custom, details: [Detail(name: "codes", label: "Codes", hidden: true)])
    ]

    static func fixture(
        _ id: Int64, _ name: String, _ kind: CredentialKind, service: String = "",
        host: String = "", username: String = "", website: String = "",
        secret: String? = nil, details: [Detail] = []
    ) -> ItemDetails {
        ItemDetails(
            id: id, name: name, kind: kind, service: service, project: "", notes: "",
            username: username, website: website, host: host, revision: 3, archived: false,
            secretFields: secret.map { [SecretField(name: "secret", label: $0)] } ?? [], details: details
        )
    }
}
