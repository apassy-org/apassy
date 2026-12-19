import Foundation
import Observation

/// The run questions of the watch and its answers (ADR 0051, "The watch card"; ios-core-v1 section
/// 5.13). Its own state machine, next to the access requests of `WatchRequestsModel`: list, open,
/// prepare, sign, answer. The rules are in `WatchRunRules`.
///
/// - Deny is signed by the core with the relay key and needs no check.
/// - Allow Once is offered only under a signed `allow_once` policy of the asking Mac. With
///   `second_tap`, it shows a confirmation screen first; Confirm starts the one check of the wrist.
///   The answer key of this watch then signs the prepared bytes with a fresh context.
/// - An answer goes out at most three times with the same bytes (the guard of the core), never
///   again with a new signature by itself. Only a verified settle v2 says "Answered on …".
/// - The background, a suspension, a lock and a removal cancel a signature and drop the
///   preparation of the core.
@MainActor @Observable
public final class WatchRunsModel {
    /// The run questions, newest first.
    public private(set) var rows: [WatchRun] = []
    /// The display cards that this watch opened, by `WatchRun.id`, with the digest of their row.
    public private(set) var cards: [String: QuestionCard] = [:]
    /// Why a card did not open, by `WatchRun.id`.
    public private(set) var openFailures: [String: String] = [:]
    /// What this watch did with each run.
    public private(set) var progress: [String: WatchRunProgress]
    /// Open on iPhone, by `WatchRun.id`.
    public private(set) var handoff: [String: WatchRunHandoffState] = [:]
    /// A notice above the list (the question key was rotated, a newer version).
    public private(set) var notice: WatchListNotice?
    /// Why Allow Once is off on this watch for every run (its row), or nil.
    public private(set) var allowOffReason: String?
    /// A passcode is set (`WatchAnswerKeys.canSign`), read off the main actor.
    private var canSign = false
    /// This watch holds an answer key for its questions team.
    private var hasKey = false

    @ObservationIgnored private let service: any WatchService
    @ObservationIgnored private let keys: any WatchAnswerKeys
    /// The questions team of the replica: the team of the answer key, and of Open on iPhone.
    @ObservationIgnored private var team: String?
    @ObservationIgnored private var attempt: (any WatchSigningAttempt)?
    @ObservationIgnored private var answerTask: Task<Void, Never>?
    @ObservationIgnored private var busyID: String?
    @ObservationIgnored private var generation = 0
    @ObservationIgnored private var listGeneration = 0
    @ObservationIgnored private var submitted: Set<String> = []
    @ObservationIgnored private let retryDelays: [Duration]
    @ObservationIgnored private var sendToIPhone: (@Sendable (WatchRunLocator) async -> WatchRunHandoffResult)?
    /// An Allow once of an access request checks the wrist now: one check at a time.
    @ObservationIgnored var otherSigning: @MainActor () -> Bool = { false }

    public init(
        service: any WatchService, keys: any WatchAnswerKeys, progress: [String: WatchRunProgress] = [:],
        retryDelays: [Duration] = [.seconds(2), .seconds(4)]
    ) {
        self.service = service
        self.keys = keys
        self.progress = progress
        self.retryDelays = retryDelays
    }

    public func run(_ id: String) -> WatchRun? { rows.first { $0.id == id } }

    /// The display card of `id`, only while its digest is the digest of the row.
    public func card(for id: String) -> QuestionCard? {
        guard let card = cards[id], let run = self.run(id), run.digest == card.digest else { return nil }
        return card
    }

    /// A check of the wrist runs for a run.
    public var isSigning: Bool { busyID.map { progress[$0] == .checkingWrist } ?? false }

    /// The state of the Run screen now.
    public func currentPhase(for id: String) -> WatchRunPhase { phase(for: id, at: .now) }

    /// The state of the Run screen at `date`.
    public func phase(for id: String, at date: Date) -> WatchRunPhase {
        let run = self.run(id)
        return WatchRunRules.phase(
            of: run, cardLoaded: card(for: id) != nil, progress: progress[id],
            allowBlock: run.flatMap { allowBlock(for: $0) }, at: date)
    }

    /// Why this watch cannot sign Allow Once for `run`, or nil when it can.
    public func allowBlock(for run: WatchRun) -> String? {
        if let allowOffReason { return allowOffReason }
        if !canSign { return WatchRunText.needsWrist }
        if team == nil || !hasKey { return WatchRunText.connectAgain }
        return nil
    }

    /// The Mac confirmed an answer that this watch sent (the success haptic).
    public func isConfirmedHere(_ id: String) -> Bool {
        guard let receipt = run(id)?.receipt else { return false }
        return WatchRunRules.result(of: receipt).byThisWatch
    }

    /// The times when a screen changes by itself: the expiry, and the end of the wait for a
    /// confirmation. A coarse timeline, never a countdown.
    public func deadlines(for id: String) -> [Date] {
        guard let run = self.run(id) else { return [] }
        var dates = [Date(timeIntervalSince1970: TimeInterval(run.expiresAt))]
        if case .sent(_, let at)? = progress[id] { dates.append(at.addingTimeInterval(WatchRunRules.confirmationWait)) }
        return dates.sorted()
    }

    /// The expiry of every row.
    public var expiries: [Date] { rows.map { Date(timeIntervalSince1970: TimeInterval($0.expiresAt)) }.sorted() }

    /// The questions team of the replica (`WatchAppModel` after it opened or connected it).
    func setTeam(_ team: String?) {
        guard team != self.team else { return }
        self.team = team
        hasKey = false
    }

    func setAllowOffReason(_ message: String?) { allowOffReason = message }

    /// Open on iPhone: send a locator to the paired iPhone (`WatchLinkReceiver` on a watch).
    public func setHandoff(_ send: @escaping @Sendable (WatchRunLocator) async -> WatchRunHandoffResult) {
        sendToIPhone = send
    }

    // MARK: - The keys

    private struct KeyState: Sendable {
        let canSign: Bool
        let hasKey: Bool
    }

    /// Read the key state again (the app became active: a passcode may have changed).
    public func refreshKeyState() async {
        let current = listGeneration
        let state = await Self.readKeys(keys, team: team)
        guard current == listGeneration else { return }
        apply(state)
    }

    private func apply(_ state: KeyState) {
        canSign = state.canSign
        hasKey = state.hasKey
    }

    /// The keychain and `LAContext` calls run off the main actor.
    private nonisolated static func readKeys(_ keys: any WatchAnswerKeys, team: String?) async -> KeyState {
        await Task.detached(priority: .userInitiated) {
            KeyState(canSign: keys.canSign, hasKey: team.flatMap { keys.publicKey(team: $0) } != nil)
        }.value
    }

    // MARK: - The list

    /// Read the list. A membership problem (the watch was removed, the replica is locked) is
    /// returned for `WatchAppModel`; every other failure keeps the rows.
    @discardableResult
    public func refresh() async -> VaultError? {
        let current = listGeneration
        do {
            let snapshot = try await service.watchRunsList()
            guard current == listGeneration else { return nil }
            guard snapshot.protocolName == "apassy-watch-run", snapshot.version == 1 else {
                drop(notice: .update)
                return nil
            }
            let updated = snapshot.runs
            let keyState = await Self.readKeys(keys, team: team)
            guard current == listGeneration else { return nil }
            if let busyID, !updated.contains(where: { $0.id == busyID && $0.state == "open" && $0.receipt == nil }) {
                cancelSigning()
            }
            rows = updated
            // A card stays only with the digest of its row: a changed run is opened again.
            cards = cards.filter { id, card in updated.contains { $0.id == id && $0.digest == card.digest } }
            openFailures = openFailures.filter { id, _ in updated.contains { $0.id == id } }
            handoff = handoff.filter { id, _ in updated.contains { $0.id == id } }
            for (id, value) in progress where value == .confirming && cards[id] == nil {
                // The facts changed under the confirmation screen: the owner decides again.
                progress[id] = nil
            }
            apply(keyState)
            notice = nil
            return nil
        } catch let error as VaultError {
            guard current == listGeneration else { return nil }
            switch error.code {
            case .unsupported, .notAllowed:
                // An older core: no run questions on this watch.
                drop(notice: nil)
                return nil
            case .removed, .locked, .noVault, .noQuestions:
                return error
            case .unreadable, .answerKeyChanged, .notRegistered:
                notice = .connectAgain
                return nil
            case .unsupportedSchema:
                notice = .update
                return nil
            default:
                // Offline, or a refusal of the relay: the rows stay; the access list says offline.
                if error.rekeyed { notice = .connectAgain }
                return nil
            }
        } catch {
            return nil
        }
    }

    private func drop(notice: WatchListNotice?) {
        cancelSigning()
        rows = []
        cards = [:]
        openFailures = [:]
        handoff = [:]
        self.notice = notice
    }

    /// Open the display card of `id` (the Run screen appeared, or its digest changed).
    public func open(_ id: String) async {
        guard let run = self.run(id), run.problem == nil, let digest = run.digest, card(for: id) == nil else { return }
        let current = listGeneration
        do {
            let opened = try await service.watchRunOpen(vaultID: run.vaultID, qid: run.qid)
            guard current == listGeneration else { return }
            guard opened.card.digest == digest, opened.run.digest == digest, opened.run.id == id,
                let index = rows.firstIndex(where: { $0.id == id && $0.digest == digest })
            else {
                openFailures[id] = WatchRunText.changed
                return
            }
            rows[index] = opened.run
            cards[id] = opened.card
            openFailures[id] = nil
        } catch let error as VaultError {
            guard current == listGeneration else { return }
            openFailures[id] = error.message
        } catch {
            guard current == listGeneration else { return }
            openFailures[id] = error.localizedDescription
        }
    }

    /// Cancel a signature and drop what the screens show: the scene went to the background, the
    /// watch was removed, or it locked. Sent answers stay known. The core drops its preparations on
    /// the suspend, the lock, or the removal.
    public func clearSensitive() {
        cancelSigning()
        listGeneration += 1
        rows = []
        cards = [:]
        openFailures = [:]
        handoff = [:]
        notice = nil
        hasKey = false
        progress = progress.filter { $0.value.postedKind != nil }
        // No call of its own: the suspend, the lock, or the removal that comes with this drops the
        // preparations of the core. A late cancel could drop a fresh preparation after the return.
    }

    /// Forget everything, the sent answers too (the watch was removed on this watch).
    func reset() {
        clearSensitive()
        progress = [:]
        submitted = []
        allowOffReason = nil
        team = nil
    }

    // MARK: - Answers

    /// Deny `id`. Deny never needs a check of the wrist.
    public func deny(_ id: String) {
        if let busyID, busyID != id, progress[busyID] == .checkingWrist {
            // Deny on another run: the wrist check of the first one ends; nothing of it was sent.
            cancelSigning()
        }
        if progress[id] == .confirming { progress[id] = nil }
        start(id, kind: .deny)
    }

    /// The first tap of Allow Once: the confirmation screen when the run asks for a second tap,
    /// else the check of the wrist at once.
    public func allowOnce(_ id: String) {
        guard busyID == nil, let run = self.run(id), canStart(run, kind: .approve, at: .now) else { return }
        if run.policy?.secondTap == true {
            progress[id] = .confirming
        } else {
            start(id, kind: .approve)
        }
    }

    /// Confirm on the confirmation screen: the one check of the wrist starts.
    public func confirmAllowOnce(_ id: String) {
        guard progress[id] == .confirming else { return }
        progress[id] = nil
        start(id, kind: .approve)
    }

    /// Cancel on the confirmation screen, or the screen closed: nothing was signed or sent.
    public func cancelConfirmation(_ id: String) {
        if progress[id] == .confirming { progress[id] = nil }
    }

    /// The answer that runs, for tests.
    func answerFinished() async { await answerTask?.value }

    private func canStart(_ run: WatchRun, kind: WatchRunAnswer, at date: Date) -> Bool {
        guard WatchRunRules.isActionable(run, at: date), let policy = run.policy, run.digest != nil,
            card(for: run.id) != nil
        else { return false }
        switch progress[run.id] {
        case .sent?, .uncertain?, .stopped?, .checkingWrist?, .sending?: return false
        default: break
        }
        guard kind == .approve else { return true }
        return policy.allowsOnce && allowBlock(for: run) == nil && !otherSigning()
    }

    private func start(_ id: String, kind: WatchRunAnswer) {
        guard busyID == nil, let run = self.run(id), let policy = run.policy, canStart(run, kind: kind, at: .now) else {
            return
        }
        generation += 1
        let mine = generation
        busyID = id
        progress[id] = kind == .approve ? .checkingWrist : .sending(kind)
        answerTask = Task { [weak self] in
            await self?.perform(run, policyHash: policy.policyHash, kind: kind, generation: mine)
        }
    }

    /// End a check of the wrist that runs, and discard its result. An answer that may have been
    /// posted stays "Not confirmed"; nothing else was sent.
    public func cancelSigning() {
        generation += 1
        let hadAttempt = attempt != nil
        attempt?.cancel()
        attempt = nil
        answerTask?.cancel()
        answerTask = nil
        if let busyID {
            switch progress[busyID] {
            case .sending(let kind)? where submitted.contains(busyID):
                progress[busyID] = .uncertain(kind)
            case .checkingWrist?, .sending?:
                progress[busyID] = nil
            default:
                break
            }
        }
        busyID = nil
        if hadAttempt {
            // Only the preparation of the cancelled attempt: a new answer that started in the
            // meantime keeps its own.
            let service = service
            let mine = generation
            Task { [weak self] in
                guard let self, mine == self.generation else { return }
                await service.watchRunCancelPrepared()
            }
        }
    }

    /// The codes of the core that come before any post of this call.
    private static let beforePost: Set<VaultError.Code> = [
        .runUnavailable, .staleAnswer, .invalidInput, .answerKeyChanged, .historyStorageUnavailable, .locked,
        .removed, .unreadable,
    ]

    private func perform(_ current: WatchRun, policyHash: String, kind: WatchRunAnswer, generation mine: Int) async {
        let id = current.id
        defer {
            if mine == generation {
                busyID = nil
                attempt = nil
                answerTask = nil
            }
        }
        // A post that may have reached the relay in this call (a network error, then a retry).
        var mayHavePosted = false
        do {
            await service.watchRunCancelPrepared()
            guard mine == generation else { return }
            let prepared = try await service.watchRunPrepare(current, policyHash: policyHash, kind: kind)
            guard mine == generation else { return }
            guard prepared.digest == current.digest, prepared.policyHash == policyHash,
                prepared.needsAnswerKey == (kind == .approve), let bytes = Base64URL.decode(prepared.bytes)
            else {
                await service.watchRunCancelPrepared()
                progress[id] = .failed(WatchRunText.changed)
                return
            }
            let started = ContinuousClock.now
            let wall = Date.now
            let remainder = min(
                50, Double(prepared.retryBefore) - wall.timeIntervalSince1970,
                Double(current.expiresAt) - wall.timeIntervalSince1970)
            guard remainder > 0 else { throw VaultError(.expired, WatchRunText.expired) }
            var signature: Data?
            if kind == .approve {
                guard let team = self.team else { throw VaultError(.answerKeyChanged, WatchRunText.connectAgain) }
                // A fresh context for this one signature, invalidated after it.
                let attempt = keys.attempt(team: team, reason: WatchRunText.wristReason)
                self.attempt = attempt
                // End the check at the deadline of the prepared bytes, even if the system is
                // still checking; a later signature could never be sent.
                let expiry = Task { [weak self] in
                    do { try await Task.sleep(for: .seconds(remainder)) } catch { return }
                    guard let self, mine == self.generation else { return }
                    attempt.cancel()
                }
                defer { expiry.cancel() }
                do {
                    signature = try await withTaskCancellationHandler {
                        try await attempt.sign(bytes)
                    } onCancel: {
                        attempt.cancel()
                    }
                } catch {
                    attempt.cancel()
                    guard mine == generation else { return }
                    self.attempt = nil
                    await service.watchRunCancelPrepared()
                    progress[id] = .refused
                    return
                }
                attempt.cancel()
                self.attempt = nil
                guard mine == generation else { return }
                progress[id] = .sending(kind)
            }
            // A cancelled, expired, answered, or changed run never posts.
            guard mine == generation, !Task.isCancelled,
                rows.contains(where: {
                    $0.id == id && $0.state == "open" && $0.receipt == nil && $0.digest == current.digest
                        && $0.policy?.policyHash == policyHash
                })
            else {
                if mine == generation {
                    progress[id] = nil
                    await service.watchRunCancelPrepared()
                }
                return
            }
            let elapsed = started.duration(to: .now)
            guard elapsed < .seconds(50),
                abs(Date.now.timeIntervalSince(wall) - Double(elapsed.components.seconds)) < 2
            else {
                await service.watchRunCancelPrepared()
                progress[id] = .failed("The time of this watch changed. Nothing was sent. Choose the answer again.")
                return
            }
            for attemptNumber in 0...retryDelays.count {
                guard mine == generation, Date.now.timeIntervalSince1970 < Double(prepared.retryBefore),
                    Date.now.timeIntervalSince1970 < Double(current.expiresAt)
                else { throw VaultError(.expired, WatchRunText.expired) }
                do {
                    submitted.insert(id)
                    let result = try await service.watchRunAnswer(
                        current, kind: kind, prepared: prepared, signature: signature)
                    guard mine == generation else { return }
                    progress[id] = result.sent ? .sent(kind, at: .now) : .uncertain(kind)
                    if result.sent { await refresh() }
                    return
                } catch let error as VaultError where error.code == .relayUnreachable && attemptNumber < retryDelays.count {
                    // The same bytes and signature only; the core reserves every post in its guard.
                    mayHavePosted = true
                    try await Task.sleep(for: retryDelays[attemptNumber])
                }
            }
        } catch {
            guard mine == generation else { return }
            let code = (error as? VaultError)?.code
            let message = (error as? VaultError)?.message ?? error.localizedDescription
            let beforePost = code.map { Self.beforePost.contains($0) } ?? false
            let posted = submitted.contains(id) && (mayHavePosted || !beforePost)
            if !posted { submitted.remove(id) }
            switch code {
            case .tooManyAnswers?, .historyStorageUnavailable?:
                // An earlier post of this answer may have arrived: never "Answer on the Mac"
                // then, but no claim that it was sent either.
                progress[id] = posted ? .uncertain(kind) : .stopped(message)
            case .alreadyAnswered?:
                progress[id] = posted ? .uncertain(kind) : .stopped(message)
            case .answerKeyChanged?:
                notice = .connectAgain
                progress[id] = posted ? .uncertain(kind) : .failed(message)
            case .expired?:
                progress[id] = posted ? .uncertain(kind) : .failed(WatchRunText.expired)
            default:
                progress[id] = posted ? .uncertain(kind) : .failed("Nothing was sent. \(message)")
            }
        }
    }

    // MARK: - Open on iPhone

    /// Open on iPhone: the iPhone gets the locator of the run only, and opens the question that its
    /// own core verified. When the iPhone cannot be reached, the question stays open on the Mac.
    public func openOnIPhone(_ id: String) async {
        guard let run = self.run(id) else { return }
        guard let send = sendToIPhone else {
            handoff[id] = .failed(WatchRunText.handoffUnavailable)
            return
        }
        guard let team = self.team, let digest = run.digest, let card = self.card(for: id) else {
            handoff[id] = .failed(WatchRunText.handoffUnreachable(run))
            return
        }
        let locator = WatchRunLocator(team: team, asker: card.askerDevice, qid: run.qid, digest: digest)
        guard locator.isWellFormed else {
            handoff[id] = .failed(WatchRunText.handoffUnreachable(run))
            return
        }
        let current = listGeneration
        handoff[id] = .sending
        let result = await send(locator)
        guard current == listGeneration else { return }
        switch result {
        case .sent: handoff[id] = .sent
        case .refused(let message):
            handoff[id] = .failed(message.isEmpty ? WatchRunText.handoffUnreachable(run) : WatchRequestText.escaped(message))
        case .unreachable: handoff[id] = .failed(WatchRunText.handoffUnreachable(run))
        }
    }
}
