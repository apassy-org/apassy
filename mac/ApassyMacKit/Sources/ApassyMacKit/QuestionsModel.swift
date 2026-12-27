import Foundation
import Observation

@MainActor @Observable
public final class QuestionsModel: OwnerCheckHandling {
    public private(set) var waiting: [Question] = []
    public private(set) var question: Question?
    public private(set) var tray = TrayMachine()
    public private(set) var message: String?
    public private(set) var isSending = false
    public let hasInlineTouchIDUnlock: Bool

    private var deadlines: [UInt64: Date] = [:]
    @ObservationIgnored private let core: MacCore
    @ObservationIgnored private let resultHold: Duration
    @ObservationIgnored private let automaticDelay: Duration
    @ObservationIgnored private let presence: PanelPresenceEvents?
    @ObservationIgnored private var read = 0
    @ObservationIgnored private var supportsQuestions = true
    @ObservationIgnored private var cardSnapshot: CardSnapshot?
    @ObservationIgnored private var handledInterruption = Interruption()
    @ObservationIgnored private var hasSeenCheck = false
    /// The vault state of the last snapshot, and when this model saw the vault unlock. A Touch ID
    /// unlock counts as an earlier owner check for the pause before the next automatic check.
    @ObservationIgnored private var vaultLocked: Bool?
    @ObservationIgnored private var unlockedAt: ContinuousClock.Instant?
    // A run that the owner opened from the menu or a notification. A priority card does not take its place.
    @ObservationIgnored private var ownerChoice: UInt64?
    /// Cards whose body does not fit and whose last target row was not yet visible.
    public private(set) var unseenTargets: Set<UInt64> = []
    @ObservationIgnored private var hidden: Set<UInt64> = []
    @ObservationIgnored private var panelShown = false
    @ObservationIgnored private var autoStarted = false
    @ObservationIgnored private var automaticSend: Task<Void, Never>?
    @ObservationIgnored private var automaticDelayPending = false
    @ObservationIgnored private var durationMenuOpen = false
    @ObservationIgnored private var earlyCheck: OwnerCheck?
    @ObservationIgnored private var startingAnswer = false
    @ObservationIgnored private var touchLease: TouchCheckLease?
    @ObservationIgnored private var checkReader: Task<Void, Never>?
    @ObservationIgnored private var hold: Task<Void, Never>?
    @ObservationIgnored private var pendingCancellation: Task<Void, Never>?
    @ObservationIgnored private var replacedAttempt: UInt64?

    public init(
        core: MacCore, hasInlineTouchIDUnlock: Bool = false, resultHold: Duration = .milliseconds(900),
        presence: PanelPresenceEvents? = nil, automaticDelay: Duration = .seconds(1)
    ) {
        self.core = core
        self.hasInlineTouchIDUnlock = hasInlineTouchIDUnlock
        self.resultHold = resultHold
        self.automaticDelay = automaticDelay
        self.presence = presence
    }

    public var scopes: [AnswerScope] {
        let offered = question?.answers.inProject?.scopes ?? []
        return AnswerScope.allCases.filter { offered.contains($0) }
    }

    public func deadline(for id: UInt64) -> Date? { deadlines[id] }

    public func start() {
        guard checkReader == nil else { return }
        checkReader = Task { [weak self, checks = core.ownerChecks] in
            for await json in checks {
                guard let self else { return }
                if let event = try? JSONDecoder().decode(OwnerCheckEvent.self, from: Data(json.utf8)) {
                    handle(event)
                }
            }
        }
    }

    public func stop() {
        checkReader?.cancel()
        checkReader = nil
        hold?.cancel()
        if automaticDelayPending { automaticSend?.cancel() }
        touchLease?.invalidate()
        touchLease = nil
    }

    public func receiveEvent(_ json: String) async {
        struct Event: Decodable { let topics: [String] }
        guard let event = try? JSONDecoder().decode(Event.self, from: Data(json.utf8)),
              event.topics.contains("questions") || event.topics.contains("session") ||
                event.topics.contains("cards") else { return }
        await load()
    }

    public func load() async {
        guard supportsQuestions else { return }
        read += 1
        let thisRead = read
        do {
            async let cards = try? core.cards()
            let value = try await core.questions()
            let latestCards = await cards
            guard thisRead == read, !Task.isCancelled else { return }
            cardSnapshot = value.vault == .unlocked ? (latestCards ?? cardSnapshot) : nil
            apply(value)
            startAutomaticCheck()
        } catch CoreError.invalidInput {
            // The S1 core has no questions operation.
            if thisRead == read { supportsQuestions = false }
        } catch {
            // Keep the last snapshot for a transient transport error.
        }
    }

    /// The window calls this only after the question is visible.
    public func panelDidShow(for target: Question? = nil) async {
        if let target, !current(target) { return }
        panelShown = true
        await startAutomaticCheck()?.value
    }

    /// The automatic check starts as soon as the panel shows the request, also when a card hides
    /// a target below its scroll area (owner decision 2026-12-18). Only a request that follows an
    /// earlier owner check or a vault unlock waits `automaticDelay`, so one touch cannot answer
    /// two of them.
    @discardableResult
    private func startAutomaticCheck() -> Task<Void, Never>? {
        guard panelShown, !autoStarted, automaticSend == nil, !durationMenuOpen,
              !isSending, tray.state == .answers, tray.attempt == nil,
              let question, question.answers.once else { return nil }
        if question.kind != .run {
            // An access request starts with its one-time answer. A list of accounts waits for a choice.
            guard let card = question.card, card.autoStart, !card.readOnly,
                  card.choices.count < 2 || card.defaultChoice != nil else { return nil }
        }
        autoStarted = true
        let afterUnlock = unlockedAt.map { ContinuousClock.now - $0 < automaticDelay } ?? false
        let delay = hasSeenCheck || afterUnlock ? automaticDelay : .zero
        automaticDelayPending = delay > .zero
        let task = Task {
            defer {
                automaticDelayPending = false
                automaticSend = nil
                startAutomaticCheck()
            }
            if delay > .zero {
                do { try await Task.sleep(for: delay) } catch { return }
            }
            automaticDelayPending = false
            if delay > .zero { hasSeenCheck = false }
            guard panelShown else { return }
            await send(.once, question: question, scope: nil, automatic: true, choice: question.card?.defaultChoice)
        }
        automaticSend = task
        return task
    }

    public func summon(id: UInt64? = nil) async {
        await load()
        guard let target = waiting.first(where: { $0.id == id })
            ?? (id == nil ? question.flatMap { displayed in waiting.first { $0.id == displayed.id } }
                ?? waiting.first : nil) else { return }
        hidden.remove(target.id)
        if question?.id != target.id {
            show(target)
            await pendingCancellation?.value
        }
        if id != nil, target.kind == .run { ownerChoice = target.id }
    }

    @discardableResult
    public func summon(activation: RequestActivation) async -> Bool {
        guard let id = activation.id else { return false }
        await load()
        let target = waiting.first { question in
            switch activation.kind {
            case .run: question.kind == .run && question.id == id
            case .credential: question.kind == .credential && question.notificationKey == id
            case .remote: question.card?.device != nil && question.notificationKey == id
            default: false
            }
        }
        guard let target else { return false }
        hidden.remove(target.id)
        if question?.id != target.id {
            show(target)
            await pendingCancellation?.value
        }
        if target.kind == .run { ownerChoice = target.id }
        return true
    }

    public func answer(
        _ answer: QuestionAnswer, scope: AnswerScope? = nil, choice: Int? = nil, for target: Question? = nil
    ) async {
        guard let question = target ?? question, question.kind != .unknown,
              question.card?.readOnly != true else { return }
        let choice = answer == .once ? choice ?? question.card?.defaultChoice : nil
        switch answer {
        case .deny: break
        case .once:
            guard question.kind == .run || question.kind == .card, question.answers.once else { return }
            if let card = question.card {
                guard !unseenTargets.contains(question.id) else { return }
                if let choice {
                    guard card.choices.indices.contains(choice) else { return }
                } else if card.choices.count > 1 {
                    return
                }
            }
        case .inProject: guard question.kind == .run, scope.map(scopes.contains) == true else { return }
        case .save, .useExisting: return
        }
        await submitAnswer(answer, question: question, scope: scope, choice: choice)
    }

    public func answerCredential(_ question: Question, values: [SecretInput]) async {
        guard question.kind == .credential, question.answers.save == true else { return }
        await submitAnswer(.save, question: question, credential: .save(values))
    }

    public func answerRemoteCredential(_ question: Question, values: [SecretInput]) async {
        guard let card = question.card, card.device != nil, card.canAllow,
              !card.credentialFields.isEmpty, values.count == card.credentialFields.count,
              !unseenTargets.contains(question.id) else { return }
        await submitAnswer(.once, question: question, credential: .save(values))
    }

    public func useExisting(_ question: Question, item: UInt64) async {
        guard question.kind == .credential, question.answers.useExisting == true else { return }
        await submitAnswer(.useExisting, question: question, credential: .link(item))
    }

    public func items(for question: Question, query: String) async throws -> [QuestionItem] {
        guard current(question), question.kind == .credential else { throw CoreError.notWaiting }
        let items = try await core.credentialItems(for: question, query: query)
        guard current(question) else { throw CoreError.notWaiting }
        return items
    }

    private enum CredentialSubmission {
        case save([SecretInput])
        case link(UInt64)
    }

    private func submitAnswer(
        _ answer: QuestionAnswer, question: Question, scope: AnswerScope? = nil, choice: Int? = nil,
        credential: CredentialSubmission? = nil
    ) async {
        guard current(question), !isSending, tray.state == .answers else { return }
        isSending = true
        durationMenuOpen = false
        if automaticSend != nil {
            if automaticDelayPending { automaticSend?.cancel() }
            cancelCurrentCheck()
            tray.reset()
            await automaticSend?.value
        }
        if current(question), tray.state == .answers {
            await send(answer, question: question, scope: scope, automatic: false, choice: choice, credential: credential)
        }
        isSending = false
        await startAutomaticCheck()?.value
    }

    public func durationMenuDidOpen(for target: Question) {
        guard current(target), tray.state == .answers else { return }
        durationMenuOpen = true
        cancelCurrentCheck()
        tray.reset()
    }

    public func durationMenuDidClose(for target: Question) async {
        guard current(target), durationMenuOpen else { return }
        durationMenuOpen = false
        autoStarted = false
        await startAutomaticCheck()?.value
    }

    public func later(for target: Question? = nil) async {
        if let target, !current(target) { return }
        guard let question, tray.state == .answers || tray.state == .locked else { return }
        await dismiss(question)
    }

    public func handle(_ event: OwnerCheckEvent) {
        switch event {
        case .check(let check):
            guard ["question", "credential", "card"].contains(check.subject) else { return }
            if let question, check.question == question.id {
                guard check.subject == question.ownerSubject else {
                    queueCancellation(check)
                    return
                }
            }
            guard let questionID = check.question, check.attempt != replacedAttempt else {
                queueCancellation(check)
                return
            }
            if startingAnswer, tray.attempt == nil, questionID == question?.id {
                hasSeenCheck = true
                if let old = earlyCheck, old.checkID != check.checkID { queueCancellation(old) }
                earlyCheck = check
                return
            }
            if tray.handle(event) {
                hasSeenCheck = true
                if check.method == .unknown {
                    Task { @MainActor in await finish(check.checkID, outcome: .cancelled) }
                }
            } else if tray.check?.checkID != check.checkID {
                queueCancellation(check)
            }
        case .cancel(let id):
            if earlyCheck?.checkID == id { earlyCheck = nil }
            if tray.handle(event) { releaseTouch(id) }
        }
    }

    public var ownerCheck: OwnerCheck? { tray.check }

    public func attachTouch(_ lease: TouchCheckLease, checkID: String) -> Bool {
        guard tray.check?.checkID == checkID, tray.check?.method == .touchID else {
            lease.invalidate()
            return false
        }
        if touchLease !== lease { touchLease?.invalidate() }
        touchLease = lease
        return true
    }

    public func finishTouch(_ id: String, outcome: OwnerCheckOutcome) async {
        guard tray.check?.method == .touchID, outcome != .passphrase else { return }
        await finish(id, outcome: outcome)
    }

    public func usePassphrase(checkID: String? = nil) async {
        if tray.state == .locked, checkID == nil {
            message = nil
            tray.enterUnlockPassphrase()
        } else if let check = tray.check, check.checkID == checkID, check.method == .touchID, check.allowPassphrase {
            await finish(check.checkID, outcome: .usePassphrase)
        }
    }

    public func submit(passphrase: VaultPassphrase, questionID: UInt64, checkID: String?) async {
        guard question?.id == questionID else { return }
        if tray.state == .unlockPassphrase, checkID == nil {
            await unlock(passphrase: passphrase)
        } else if case .passphrase(let check) = tray.state, check.checkID == checkID {
            await finish(check.checkID, outcome: .passphrase, passphrase: passphrase)
        }
    }

    /// The card view reports whether the last target row of a card was visible.
    /// Allow waits while a card that does not fit hides a target. The automatic Touch ID does not wait.
    public func setTargetsSeen(_ seen: Bool, for id: UInt64) {
        if seen {
            unseenTargets.remove(id)
        } else if !unseenTargets.contains(id) {
            unseenTargets.insert(id)
        }
    }

    public func engagePassphrase(checkID: String) {
        guard tray.engagePassphrase(checkID) else { return }
        struct Request: Encodable, Sendable {
            let op = "owner_check_engaged"
            let check_id: String
        }
        struct Reply: Decodable, Sendable {}
        Task {
            let _: Reply? = try? await core.send(Request(check_id: checkID))
        }
    }

    public func submitOwnerCheck(passphrase: VaultPassphrase, checkID: String) async {
        guard let questionID = question?.id else { return }
        await submit(passphrase: passphrase, questionID: questionID, checkID: checkID)
    }

    public func unlockTouchID() async {
        guard hasInlineTouchIDUnlock, tray.state == .locked else { return }
        await unlock(passphrase: nil)
    }

    public func cancel(checkID: String? = nil) async {
        if let checkID, tray.check?.checkID != checkID { return }
        if tray.state == .unlockPassphrase {
            message = nil
            tray.endUnlockPassphrase()
        } else if tray.answer != nil, question != nil {
            cancelCurrentCheck()
            tray.reset()
            message = nil
            await pendingCancellation?.value
            await load()
        }
    }

    public func escape(for target: Question? = nil) async {
        if let target, !current(target) { return }
        switch tray.state {
        case .answers, .locked: await later(for: target)
        case .touch, .passphrase, .unlockPassphrase: await cancel()
        default: break
        }
    }

    public func panelClosed() async {
        if let question { await dismiss(question) }
    }

    private func dismiss(_ question: Question) async {
        hidden.insert(question.id)
        if question.kind == .card {
            let next = waiting.first { !hidden.contains($0.id) }
            if next == nil { presence?.post(.later) }
            show(next)
            await pendingCancellation?.value
        } else {
            hidden.formUnion(waiting.filter { $0.kind != .card }.map(\.id))
            let nextCard = waiting.first { $0.kind == .card && !hidden.contains($0.id) }
            if nextCard == nil { presence?.post(.later) }
            show(nextCard)
            await pendingCancellation?.value
            try? await core.questionLater()
        }
        await load()
    }

    private func send(
        _ answer: QuestionAnswer, question: Question, scope: AnswerScope?, automatic: Bool,
        choice: Int? = nil, credential: CredentialSubmission? = nil
    ) async {
        guard current(question), !automatic || (!isSending && !durationMenuOpen) else { return }
        cancelCurrentCheck()
        let replacingAttempt = replacedAttempt != nil || pendingCancellation != nil
        tray.begin(answer, automatic: automatic)
        message = nil
        read += 1

        do {
            startingAnswer = true
            let reply = try await sendAnswer(
                answer, question: question, scope: scope, automatic: automatic,
                replacingAttempt: replacingAttempt, choice: choice, credential: credential
            )
            startingAnswer = false
            let early = earlyCheck
            earlyCheck = nil
            if current(question), tray.answer == answer {
                switch reply.state {
                case .done:
                    tray.done(answer)
                    holdResult()
                case .checking:
                    if let attempt = reply.attempt { tray.bind(attempt) } else { tray.reset() }
                }
            } else {
                // The panel or duration menu discarded the tray before the reply.
                replacedAttempt = reply.attempt
            }
            if let early { handle(.check(early)) }
        } catch {
            startingAnswer = false
            let early = earlyCheck
            earlyCheck = nil
            if current(question), tray.answer == answer {
                tray.reset()
                if let inputError = error as? CredentialQuestionInputError {
                    message = inputError.message
                } else if !automatic {
                    switch error as? CoreError {
                    case .notWaiting, .changed, .locked: break
                    case .busy: message = "An owner check is still active. Try again."
                    default: message = "Apassy could not complete this answer."
                    }
                }
            }
            queueCancellation(early)
        }
        await load()
    }

    private func sendAnswer(
        _ answer: QuestionAnswer, question: Question, scope: AnswerScope?, automatic: Bool,
        replacingAttempt: Bool, choice: Int?, credential: CredentialSubmission?
    ) async throws -> QuestionAnswerReply {
        defer { replacedAttempt = nil }
        // Rust clears the previous attempt on its worker after accepting cancellation.
        for delay in [0, 40, 100, 200, 400] {
            if delay > 0 { try await Task.sleep(for: .milliseconds(delay)) }
            while let cancellation = pendingCancellation {
                pendingCancellation = nil
                await cancellation.value
            }
            guard current(question), tray.answer == answer else { throw CoreError.notWaiting }
            do {
                switch credential {
                case .save(let values):
                    if question.kind == .card {
                        return try await core.saveRemoteCredential(for: question, values: values)
                    }
                    return try await core.saveCredential(for: question, values: values)
                case .link(let item): return try await core.linkCredential(for: question, item: item)
                case nil:
                    if question.kind == .card {
                        return try await core.answerCard(id: question.id, answer: answer, choice: choice, automatic: automatic)
                    }
                    return try await core.questionAnswer(question, answer: answer, scope: scope, auto: automatic)
                }
            } catch CoreError.busy where answer != .save && delay < 400 &&
                    (automatic ? question.kind != .card : replacingAttempt) {
                continue
            }
        }
        throw CoreError.busy
    }

    private func finish(_ id: String, outcome: OwnerCheckOutcome, passphrase: VaultPassphrase? = nil) async {
        guard tray.finish(id, outcome: outcome) else { return }
        releaseTouch(id)
        do {
            try await core.ownerCheckFinish(id, outcome: outcome, passphrase: passphrase)
        } catch CoreError.notFound {
            // The core can remove a check before the reply arrives.
        } catch {
            message = "Apassy could not complete the owner check."
        }
        await load()
    }

    private func unlock(passphrase: VaultPassphrase?) async {
        guard !isSending else { return }
        isSending = true
        message = nil
        do {
            if let passphrase {
                _ = try await core.unlock(passphrase: passphrase)
            } else {
                _ = try await core.unlockTouchID()
            }
        } catch CoreError.wrongPassphrase {
            message = "The passphrase is incorrect."
        } catch {
            message = "Apassy could not unlock the vault."
        }
        isSending = false
        await load()
    }

    private func apply(_ value: QuestionSnapshot) {
        let locked = value.vault != .unlocked
        if vaultLocked == true, !locked { unlockedAt = .now }
        vaultLocked = locked
        let previousIDs = Set(waiting.map(\.id))
        let cards = (cardSnapshot?.questions ?? []).map { Question(card: $0) }
        let priority = cards.filter { $0.card?.priority == true }
        let queue = priority + value.questions + cards.filter { $0.card?.priority != true }
        waiting = queue.enumerated().map { index, entry in
            var question = entry
            question.position = index + 1
            question.count = queue.count
            return question
        }
        let displayedAttempt = question?.kind == .card ? cardSnapshot?.attempt : value.attempt
        let now = Date()
        deadlines = Dictionary(waiting.map {
            ($0.id, now.addingTimeInterval(TimeInterval($0.secondsLeft)))
        }, uniquingKeysWith: { first, _ in first })
        hidden.formIntersection(waiting.map(\.id))
        let hasArrival = waiting.contains { !previousIDs.contains($0.id) }

        unseenTargets.formIntersection(waiting.map(\.id))
        let interruption = Interruption(
            run: cardSnapshot?.interruptedRun, generation: cardSnapshot?.interruption
        )
        if interruption != handledInterruption {
            handledInterruption = interruption
            // A run, or a card of another computer whose automatic check a service card ended.
            if let shown = question, shown.kind == .run || shown.kind == .card, shown.id == interruption.run,
               shown.id != ownerChoice, !isSending, !tray.hasOwnerAnswer,
               let next = waiting.first(where: { $0.card?.priority == true && !hidden.contains($0.id) }) {
                show(next)
                return
            }
        }
        if let attempt = displayedAttempt, tray.update(attempt) {
            releaseTouch(nil)
            if attempt.state == .success {
                holdResult()
            } else if tray.state == .answers {
                message = attempt.message
            }
        }
        if hold != nil { return }

        guard let shown = question else {
            if hasArrival { hidden.subtract(waiting.filter { $0.kind != .card }.map(\.id)) }
            show(waiting.first(where: { !hidden.contains($0.id) }))
            return
        }
        if let updated = waiting.first(where: { $0.id == shown.id }) {
            question = updated
            if updated.view != shown.view || updated.waitingForUnlock != shown.waitingForUnlock {
                show(updated)
            } else if !startingAnswer, let attempt = tray.attempt, displayedAttempt?.id != attempt {
                cancelCurrentCheck()
                tray.reset()
            }
            return
        }

        let closed = value.closed.first { $0.id == shown.id }
        // The queue can close before the answer call returns or the worker records success.
        if value.vault != .locked, closed?.kind == .answeredHere || shown.kind == .card,
           tray.answer != nil,
           startingAnswer || (displayedAttempt?.id == tray.attempt && displayedAttempt?.state == .checking) {
            return
        }
        cancelCurrentCheck()
        // The core clears closed records when the vault locks.
        let kind: ClosedQuestion.Kind = value.vault == .locked ? .vaultLocked : .withdrawn
        tray.close(closed ?? ClosedQuestion(id: shown.id, agent: shown.agent, kind: kind, questionKind: shown.kind))
        holdResult()
    }

    private func current(_ target: Question) -> Bool {
        question?.id == target.id && question?.view == target.view
            && question?.waitingForUnlock == target.waitingForUnlock && hold == nil
    }

    private func show(_ question: Question?) {
        if automaticDelayPending { automaticSend?.cancel() }
        cancelCurrentCheck()
        hold?.cancel()
        hold = nil
        self.question = question
        if question == nil { hasSeenCheck = false }
        if question?.id != ownerChoice { ownerChoice = nil }
        message = nil
        panelShown = false
        autoStarted = false
        durationMenuOpen = false
        tray = TrayMachine()
        if let question { tray.show(question) }
    }

    private func holdResult() {
        guard hold == nil else { return }
        hold = Task { [weak self, resultHold] in
            do { try await Task.sleep(for: resultHold) } catch { return }
            guard let self else { return }
            let previous = question?.id
            show(waiting.first { $0.id != previous && !hidden.contains($0.id) })
            await load()
        }
    }

    private func cancelCurrentCheck() {
        if let attempt = tray.attempt { replacedAttempt = attempt }
        let check = tray.check ?? earlyCheck
        earlyCheck = nil
        releaseTouch(nil)
        queueCancellation(check)
    }

    private func releaseTouch(_ id: String?) {
        guard let touchLease, id == nil || touchLease.checkID == id else { return }
        touchLease.invalidate()
        self.touchLease = nil
    }

    private func queueCancellation(_ check: OwnerCheck?) {
        guard let check else { return }
        let previous = pendingCancellation
        pendingCancellation = Task { [core] in
            await previous?.value
            try? await core.ownerCheckFinish(check.checkID, outcome: .cancelled)
        }
    }
}

private struct Interruption: Equatable {
    var run: UInt64?
    var generation: UInt64?
}
