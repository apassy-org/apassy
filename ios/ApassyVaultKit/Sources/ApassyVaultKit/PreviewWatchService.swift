import Foundation

/// The watch core in memory, with synthetic data only: the previews, the screenshots
/// (`-ApassyWatchPreview`), and the tests. Production uses `WatchCoreService` over the Rust core,
/// which checks every signature.
public actor PreviewWatchService: WatchService {
    /// What `watch_connect_start` and `watch_connect_poll` do.
    public enum Connection: Sendable {
        /// Waits for the Mac for ever.
        case waits
        /// Attached at the first poll.
        case attaches
        /// The first call fails.
        case fails(VaultError)
    }

    public static let words = ["amber", "cobalt", "harbor", "lunar", "orbit", "velvet"]

    private var state: WatchStatus.State
    private var vault: WatchVault?
    private var macs: [String]
    private var rows: [RelayAccessRequest]
    private let connection: Connection
    private var posts: [(id: String, choice: AccessChoice, signature: Data?)] = []
    private var failures: [VaultError] = []
    private var problem: String?
    private let settles: Bool
    /// How long `watch_connect_start` and `unlock` take: the core sets the join, and opens the
    /// replica, only when they return.
    private let startDelay: Duration
    private let unlockDelay: Duration
    /// The run questions (ADR 0051), and the display card of each by `WatchRun.id`.
    private var runs: [WatchRun]
    private var runCards: [String: QuestionCard]
    private var runPosts: [(id: String, kind: WatchRunAnswer, signature: Data?)] = []
    private var runPrepareFailures: [VaultError] = []
    private var runAnswerFailures: [VaultError] = []
    private var runPreparations = 0
    private var runCancels = 0

    public init(
        state: WatchStatus.State, vault: WatchVault? = WatchPreview.vault, macs: [String] = [WatchPreview.mac],
        requests: [RelayAccessRequest] = [], runs: [WatchRun] = [], runCards: [String: QuestionCard] = [:],
        connection: Connection = .waits, settles: Bool = true, startDelay: Duration = .zero,
        unlockDelay: Duration = .zero
    ) {
        self.runs = runs
        self.runCards = runCards
        self.startDelay = startDelay
        self.unlockDelay = unlockDelay
        self.state = state
        self.vault = state == .unpaired ? nil : vault
        self.macs = macs
        self.rows = requests
        self.connection = connection
        self.settles = settles
    }

    // MARK: Fixture controls

    public func setRequests(_ requests: [RelayAccessRequest]) { rows = requests }
    public func setState(_ value: WatchStatus.State) { state = value }
    public func failNextAnswer(_ error: VaultError) { failures.append(error) }
    /// What `networkProblem` says after a relay call that failed.
    public func setNetworkProblem(_ value: String?) { problem = value }
    /// The answers posted so far: the request, the choice, and the signature (Allow once).
    public func postedAnswers() -> [(id: String, choice: AccessChoice, signature: Data?)] { posts }
    public func setRuns(_ value: [WatchRun], cards: [String: QuestionCard]? = nil) {
        runs = value
        if let cards { runCards = cards }
    }
    public func failNextRunPrepare(_ error: VaultError) { runPrepareFailures.append(error) }
    public func failNextRunAnswer(_ error: VaultError) { runAnswerFailures.append(error) }
    /// The run answers posted so far: the run, the kind, and the signature (Allow Once).
    public func postedRunAnswers() -> [(id: String, kind: WatchRunAnswer, signature: Data?)] { runPosts }
    /// How many run answers were prepared, and how often the preparations were dropped.
    public func runPreparationCount() -> Int { runPreparations }
    public func runCancelCount() -> Int { runCancels }

    // MARK: WatchService

    public func status(answerKey: Data?) throws -> WatchStatus {
        let own = state == .ready ? WatchStatus.Own(found: true, answerKeyMatches: true) : nil
        return WatchStatus(state: state, vault: state == .unpaired ? nil : vault, macs: state == .ready ? macs : [], own: own)
    }

    public func connectStart(link: String, name: String, answerKey: Data, passphrase: String) async throws
        -> WatchConnectInfo
    {
        guard state == .unpaired || state == .removed else {
            throw VaultError(.alreadyConnected, "This watch is connected to a vault already. Forget it first.")
        }
        if case .fails(let error) = connection { throw error }
        // Not cancellable, as the relay call of the core: a cancel meanwhile finds no join.
        await Self.pause(startDelay)
        state = .connecting
        return WatchConnectInfo(
            state: .waiting, words: Self.words, expiresAt: UInt64(Date.now.timeIntervalSince1970) + 600)
    }

    public func connectPoll() throws -> WatchConnectInfo {
        guard state == .connecting else { throw VaultError(.invalidInput, "No connection waits.") }
        switch connection {
        case .attaches:
            state = .ready
            let vault = vault ?? WatchPreview.vault
            self.vault = vault
            return WatchConnectInfo(state: .attached, vault: vault)
        case .waits, .fails:
            return WatchConnectInfo(
                state: .waiting, words: Self.words, expiresAt: UInt64(Date.now.timeIntervalSince1970) + 600)
        }
    }

    public func connectCancel() { if state == .connecting { state = .unpaired } }

    public func networkProblem() -> String? { problem }

    public func forget() {
        state = .unpaired
        vault = nil
        rows = []
        runs = []
    }

    public func select(vaultID: String) throws {
        guard vault?.id == vaultID else { throw VaultError(.notFound, "No such vault.") }
    }

    public func unlock(passphrase: String) async throws {
        guard state == .locked || state == .ready else { throw VaultError(.noVault, "No vault.") }
        await Self.pause(unlockDelay)
        state = .ready
    }

    public func lock() { if state == .ready { state = .locked } }

    public func suspend() { lock() }

    public func accessRequestsList() throws -> AccessRequestsSnapshot {
        switch state {
        case .ready: break
        case .removed: throw VaultError(.removed, "A Mac removed this watch.")
        default: throw VaultError(.locked, "The vault is locked.")
        }
        return AccessRequestsSnapshot(protocolName: "apassy-access-request", version: 1, requests: rows)
    }

    public func accessRequestPrepare(_ request: RelayAccessRequest, choice: AccessChoice) throws
        -> PreparedAccessAnswer
    {
        guard state == .ready, rows.contains(where: { $0.id == request.id && $0.state == "open" }),
            request.card.valid_answers.contains(choice)
        else { throw VaultError(.accessUnavailable, "Review on the synthetic Mac.") }
        let now = UInt64(Date.now.timeIntervalSince1970)
        guard now < request.card.expires_at else { throw VaultError(.expired, "The fixture request expired.") }
        return PreparedAccessAnswer(
            bytes: Base64URL.encode(Data("synthetic:\(request.id):\(choice.rawValue):\(now)".utf8)),
            time: now, digest: request.digest, needs_face_id: choice == .allow_once,
            retry_before: min(now + 50, request.card.expires_at))
    }

    public func accessRequestAnswer(
        _ request: RelayAccessRequest, choice: AccessChoice, prepared: PreparedAccessAnswer, signature: Data?
    ) throws -> SentAccessAnswer {
        guard state == .ready, let index = rows.firstIndex(where: { $0.id == request.id && $0.state == "open" }),
            (choice == .allow_once) == (signature != nil), prepared.digest == request.digest
        else { throw VaultError(.accessUnavailable, "The fixture answer is unavailable.") }
        posts.append((request.id, choice, signature))
        if !failures.isEmpty { throw failures.removeFirst() }
        if settles {
            rows[index] = WatchPreview.settled(rows[index], choice: choice, byWatch: true)
        }
        return SentAccessAnswer(sent: true)
    }

    public func accessRequestCancelPrepared() {}

    // MARK: Run questions

    private func ready() throws {
        switch state {
        case .ready: return
        case .removed: throw VaultError(.removed, "A Mac removed this watch.")
        default: throw VaultError(.locked, "The vault is locked.")
        }
    }

    public func watchRunsList() throws -> WatchRunsSnapshot {
        try ready()
        return WatchRunsSnapshot(runs: runs)
    }

    public func watchRunOpen(vaultID: String, qid: String) throws -> WatchOpenedRun {
        try ready()
        guard let run = runs.first(where: { $0.vaultID == vaultID && $0.qid == qid }) else {
            throw VaultError(.expired, "This question expired.")
        }
        guard run.problem == nil, let card = runCards[run.id] else {
            throw VaultError(.unreadable, run.problem ?? "This question could not be read.")
        }
        return WatchOpenedRun(run: run, card: card)
    }

    public func watchRunPrepare(_ run: WatchRun, policyHash: String, kind: WatchRunAnswer) throws -> WatchRunPrepared {
        try ready()
        if !runPrepareFailures.isEmpty { throw runPrepareFailures.removeFirst() }
        guard let current = runs.first(where: { $0.id == run.id }), current.state == "open", current.receipt == nil,
            let policy = current.policy, let digest = current.digest, digest == run.digest,
            policy.policyHash == policyHash, kind == .deny || policy.allowsOnce
        else { throw VaultError(.runUnavailable, "This run can't be answered on this watch.") }
        let now = UInt64(Date.now.timeIntervalSince1970)
        guard now < current.expiresAt else { throw VaultError(.expired, "This question expired.") }
        runPreparations += 1
        return WatchRunPrepared(
            bytes: Base64URL.encode(Data("synthetic-run:\(run.qid):\(kind.rawValue):\(now)".utf8)), time: now,
            digest: digest, policyHash: policyHash, needsAnswerKey: kind == .approve,
            retryBefore: min(now + 50, current.expiresAt))
    }

    public func watchRunAnswer(_ run: WatchRun, kind: WatchRunAnswer, prepared: WatchRunPrepared, signature: Data?)
        throws -> WatchRunSent
    {
        try ready()
        guard let index = runs.firstIndex(where: { $0.id == run.id && $0.state == "open" && $0.receipt == nil }),
            (kind == .approve) == (signature != nil), prepared.digest == runs[index].digest,
            prepared.policyHash == runs[index].policy?.policyHash
        else { throw VaultError(.runUnavailable, "This run can't be answered on this watch.") }
        runPosts.append((run.id, kind, signature))
        if !runAnswerFailures.isEmpty { throw runAnswerFailures.removeFirst() }
        if settles {
            runs[index] = WatchPreview.settled(runs[index], kind: kind, byWatch: true)
        }
        return WatchRunSent(sent: true)
    }

    public func watchRunCancelPrepared() { runCancels += 1 }

    /// A pause that a cancelled caller cannot shorten, as a blocking call of the core.
    private static func pause(_ duration: Duration) async {
        guard duration > .zero else { return }
        await Task.detached { _ = try? await Task.sleep(for: duration) }.value
    }

    /// No change comes by itself: the wait ends after a short time.
    public func wait(timeout: Int) async throws -> Bool {
        try await Task.sleep(for: .seconds(min(max(timeout, 1), 25)))
        return false
    }
}
