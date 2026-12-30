import Foundation

/// The questions of the preview vault: one synthetic question of the contract's test vectors,
/// answers kept in memory, and a join that the "Mac" confirms at the second poll. No value is
/// real, and nothing leaves the process.
///
/// With `addQuestionsVault`, it answers as a core that keeps the questions of every unlocked
/// vault: the list has `vaults` and each question its vault, and the push token reaches every
/// team. Without, it answers as an older core: the selected vault only.
public struct PreviewQuestions: Sendable {
    public struct Sent: Sendable, Equatable {
        public var qid: String
        public var answer: RemoteAnswer
        public var time: Int64
        public var signature: Data?
        /// The `vaultID` of the call.
        public var vaultID: String? = nil
        /// The `teamID` of the call.
        public var teamID: String? = nil
    }

    /// Another unlocked vault with a questions team.
    struct Other: Sendable {
        var id: String
        var name: String
        var team: String
        var questions: [RemoteQuestion]
        var answerKey: Data?
        var registered: Bool
        var removed: Bool
        var pushToken: Data?
        /// The core holds its context: it was unlocked in this session, and no lock or suspend
        /// came since.
        var open = true
        /// The questions team is on this node (a pinned origin).
        var node: NodeInfo? = nil
        /// The code of the last failed relay call of this vault (`QuestionsVault.error`).
        var error: String? = nil

        var status: QuestionsStatus {
            QuestionsStatus(
                enabled: true, teamID: team, relayDeviceID: 4,
                deviceUUID: answerKey == nil ? nil : "7a2d1f3b-4c5e-4f60-9a1b-2c3d4e5f6a7b", answerKey: answerKey,
                hasKey: true, registered: registered, removed: removed,
                // The core names the origin only; the name is in the vault entry.
                node: node.map { NodeInfo(origin: $0.origin) })
        }
    }

    /// One `joinAttach`.
    public struct AttachCall: Sendable, Equatable {
        public let link: String
        public let answerKey: Data
    }

    var history: [RequestHistoryVault] = []
    var enabled = false
    /// The hosted relay ended the questions of the selected vault's team (410, plan s7 R3).
    var relayEnded = false
    var reportVaultScope = false
    var questions: [RemoteQuestion] = []
    /// The other Macs of the selected vault that serve their own requests.
    var macs: [QuestionsMac] = []
    var answerKey: Data?
    var sent: [Sent] = []
    var pushToken: Data?
    var attach: AttachInfo?
    var attachPolls = 0
    /// Test support: the next `joinAttach` fails with this error.
    var nextAttachError: VaultError?
    /// Test support: the next `joinAttachPoll` calls fail with these errors, in order.
    var attachPollErrors: [VaultError] = []
    /// The next `questionAnswer` fails with this error.
    var nextAnswerError: VaultError?
    var waits: [Bool] = []
    var registrations = 0
    /// The row of this iPhone is in the vault (the Mac that confirmed it wrote the row).
    var registered = true
    /// The owner removed this iPhone on a Mac.
    var removed = false
    /// The relay removed this iPhone from the team of the selected vault, and the vault does not know.
    var relayRemoved = false
    /// The answer key that the last `joinAttach` / `joinStart` sent.
    var attachAnswerKey: Data?
    /// The link and the answer key of each `joinAttach`, in order, also of a refused one.
    var attachCalls: [AttachCall] = []
    var others: [Other] = []
    /// The selected vault keeps its context after a selection, until a lock or a suspend.
    var ownOpen = false
    /// The vault IDs of each `questionsUnlock`, in order.
    var unlocks: [String] = []
    /// The questions team of the selected vault is on this node (a pinned origin).
    var node: NodeInfo?
    /// The node of the selected vault does not answer (Tailscale is off on this iPhone).
    var nodeUnreachable = false

    public init() {}
}

extension PreviewVaultService {
    /// The question of the contract's test vectors (section 7.1), open for five minutes.
    /// A synthetic connect request (card v2 `kind = connect`): Grok Bot asks to connect to the Mac.
    public static func sampleConnectQuestion(qid: String = "Y29ubmVjdC1yZXF1ZXN0LTE", now: Date = Date())
        -> RemoteQuestion
    {
        let at = Int64(now.timeIntervalSince1970)
        let connect = ConnectRequestCard(
            askerDevice: "0b7e5c3a-9d1f-4a2b-8c6d-4e0f1a2b3c4d", createdAt: at, id: "cr_7Hq2xN",
            clientName: "Grok Bot", macName: "Mac mini (office)", code: "K7Q-4MD", expiresAt: at + 271,
            digest: "920e1b31aac3c46fc4bb12a5e3f79d391663c7fa878a3dbbba328de9040b3d12",
            redirectHost: "grok.example", returnsTo: "Returns to grok.example")
        return RemoteQuestion(
            qid: qid, state: .open, askerName: "Mac mini (office)", createdAt: at, expiresAt: at + 271,
            connect: connect)
    }

    public static func sampleQuestion(qid: String = "oKGio6SlpqeoqaqrrK2urw", now: Date = Date()) -> RemoteQuestion {
        let at = Int64(now.timeIntervalSince1970)
        let card = QuestionCard(
            askerDevice: "0b7e5c3a-9d1f-4a2b-8c6d-4e0f1a2b3c4d", createdAt: at,
            run: QuestionRun(
                id: "123456789012345", agent: "claude-code", command: ["npm", "run", "migrate"],
                cwd: "/tmp/synthetic-shop", envNames: ["DATABASE_URL", "API_TOKEN"],
                purpose: "Apply the new migration.", risk: "production credential: always asks the owner",
                userRequest: "Deploy the new schema to staging.", requestSource: "from the host hook",
                agentRequest: "Run the migration."),
            question: QuestionInfo(
                items: [
                    .init(itemID: "7", name: "Shop database", production: true, unconfirmed: false, alwaysAsk: false),
                    .init(itemID: "9", name: "API token", production: false, unconfirmed: true, alwaysAsk: false),
                ],
                project: .init(key: "/tmp/synthetic-shop/.git", label: "synthetic-shop"), action: .deploy,
                production: true, why: "A production credential goes to a deploy.",
                validAnswers: [
                    "once", "production:deploy", "correct_environment", "never_for_agent", "always_ask_for_agent",
                    "disconnect",
                ]),
            digest: "f3b3231d5e65efa3edf428f34bb446d0b6d81ac964256e973c2ebf1d517f267d")
        return RemoteQuestion(
            qid: qid, state: .open, askerName: "MacBook Pro", createdAt: at, expiresAt: at + 300, card: card)
    }

    // MARK: Test and preview hooks

    /// Opt into the modern vault-scoped list for a single-vault preview.
    /// Default false retains the older-core fixture behavior used by existing tests.
    public func setQuestionsReportVaultScope(_ enabled: Bool) {
        questionsState.reportVaultScope = enabled
    }

    /// The Macs of the selected vault with a queue of their own. Their questions are in `setQuestions`,
    /// with `ownQueue`; the list leaves out those of a Mac that has an error or is not here.
    public func setQuestionsMacs(_ macs: [QuestionsMac]) {
        questionsState.reportVaultScope = true
        questionsState.macs = macs
    }

    /// Turn the questions team on or off, with these questions.
    public func setQuestions(
        enabled: Bool, questions: [RemoteQuestion] = [], answerKey: Data? = nil, registered: Bool = true,
        removed: Bool = false
    ) {
        questionsState.enabled = enabled
        questionsState.questions = questions
        questionsState.answerKey = answerKey
        questionsState.registered = registered
        questionsState.removed = removed
        if enabled, !removed, ownContext, let selected {
            observeHistory(questions, vaultID: selected)
        }
    }

    /// Another unlocked vault with its own questions team and questions. From then on the service
    /// answers as a core that keeps the questions of every unlocked vault.
    ///
    /// - Parameters:
    ///   - onPhone: the vault is on this iPhone too (`info`), as a relay vault of `team`.
    ///   - open: the core holds its context now; false: `questionsUnlock` makes it, with the
    ///     passphrase of the preview.
    public func addQuestionsVault(
        id: String, name: String, team: String, questions: [RemoteQuestion] = [], answerKey: Data? = nil,
        registered: Bool = true, removed: Bool = false, onPhone: Bool = false, open: Bool = true,
        node: NodeInfo? = nil, error: String? = nil
    ) {
        questionsState.others.removeAll { $0.id == id }
        questionsState.others.append(
            .init(
                id: id, name: name, team: team, questions: questions, answerKey: answerKey, registered: registered,
                removed: removed, open: open, node: node, error: error))
        if onPhone, !vaults.contains(where: { $0.id == id }) {
            vaults.append(
                VaultEntry(
                    id: id, name: name, relayURL: node?.origin ?? "https://relay.apassy.example", teamID: team,
                    deviceID: 4, addedAt: 1_791_000_100,
                    pin: node == nil ? nil : "u7Ri74l_xMBm74XnZDWpOC6Z4p6n4aUqwWmsV6firLE", nodeName: node?.name))
        }
    }

    /// The questions team of the selected vault is on `node` (nil: the hosted relay). With
    /// `unreachable`, the node does not answer: the list of the selected vault alone fails with
    /// `relay_unreachable`, as the core's when every vault failed; with other vaults, the vault
    /// has that error.
    /// As the core after a 410 `free_connect_ended` or `hosted_retired`: the status of the selected
    /// vault says so, and the push token goes there no more.
    public func setQuestionsRelayEnded(_ ended: Bool) { questionsState.relayEnded = ended }

    public func setQuestionsNode(_ node: NodeInfo?, unreachable: Bool = false) {
        questionsState.node = node
        questionsState.nodeUnreachable = node != nil && unreachable
    }

    /// The vault IDs of each `questionsUnlock`, in order.
    public func questionsUnlocks() -> [String] { questionsState.unlocks }

    /// Whether the core holds the questions context of the other vault `vaultID`.
    public func hasQuestionsContext(vaultID: String) -> Bool {
        questionsState.others.first { $0.id == vaultID }?.open ?? false
    }

    /// A lock, a suspend, or a removal drops the context of every vault, as the core does.
    func dropQuestionContexts() {
        questionsState.ownOpen = false
        for at in questionsState.others.indices { questionsState.others[at].open = false }
        // The actions that this process posted go with the contexts.
        feedState.posted = [:]
    }

    /// The push token in the team of the vault `vaultID` (the selected vault: `currentPushToken`).
    public func pushToken(vaultID: String) -> Data? {
        questionsState.others.first { $0.id == vaultID }?.pushToken
    }

    /// The answer key that the last `joinAttach` sent.
    public func attachedAnswerKey() -> Data? { questionsState.attachAnswerKey }

    /// Each `joinAttach`, in order, also a refused one.
    public func attachCalls() -> [PreviewQuestions.AttachCall] { questionsState.attachCalls }

    /// The relay removed this iPhone from the team of the selected vault, but the removal is not in the
    /// vault: the list says `removed` as the core does, and `joinAttach` proves it.
    public func setQuestionsRelayRemoved(_ removed: Bool) { questionsState.relayRemoved = removed }

    /// Test support: make the next `joinAttach` fail with `error`.
    public func failNextAttach(_ error: VaultError) { questionsState.nextAttachError = error }

    /// Test support: make the next `joinAttachPoll` calls fail with `errors`, in order.
    public func failAttachPolls(_ errors: [VaultError]) { questionsState.attachPollErrors = errors }

    /// The answers that `questionAnswer` took, in order.
    public func sentAnswers() -> [PreviewQuestions.Sent] { questionsState.sent }

    public func registeredAnswerKey() -> Data? { questionsState.answerKey }

    public func answerKeyRegistrations() -> Int { questionsState.registrations }

    public func currentPushToken() -> Data? { questionsState.pushToken }

    /// The next answer fails with `error`, as the relay or the core would.
    public func failNextAnswer(_ error: VaultError) { questionsState.nextAnswerError = error }

    /// The answers of the next `questionsWait` calls; after them it answers false.
    public func scriptQuestionWaits(_ waits: [Bool]) { questionsState.waits = waits }

    /// How many scripted answers of `questionsWait` are left.
    public func questionWaitsLeft() -> Int { questionsState.waits.count }

    /// The Mac settles a question.
    public func settleQuestion(qid: String, by device: String) {
        guard let at = questionsState.questions.firstIndex(where: { $0.qid == qid }) else { return }
        questionsState.questions[at].state = .settled
        questionsState.questions[at].settle = QuestionSettle(
            outcome: "approved", deviceName: device, deviceKind: "iphone", kind: nil,
            at: Int64(Date().timeIntervalSince1970))
    }

    /// Mirror the core's metadata selection with synthetic in-memory observations only.
    private func observeHistory(_ questions: [RemoteQuestion], vaultID: String) {
        // Nothing seen, nothing saved: an empty record would make a vault without questions available.
        guard !questions.isEmpty, let vault = vaults.first(where: { $0.id == vaultID }) else { return }
        var saved = questionsState.history.first { $0.vaultID == vaultID }
            ?? RequestHistoryVault(vaultID: vaultID, vaultName: vault.name, availability: .available)
        guard saved.availability == .available else { return }
        let now = Int64(Date.now.timeIntervalSince1970)
        for question in questions {
            guard let card = question.card else { continue }
            let id = Self.historyID(question, vaultID: vaultID)
            var entry = saved.entries.first { $0.id == id } ?? RequestHistoryEntry(
                id: id, vaultID: vaultID, qid: question.qid,
                title: card.question.items.prefix(4).map(\.name).joined(separator: ", "),
                agent: card.run.agent, project: card.question.project?.label, action: card.question.action.rawValue,
                production: card.question.production, deviceName: question.askerName,
                firstSeenAt: now, lastSeenAt: now, expiresAt: question.expiresAt, teamID: question.queueTeam)
            entry.lastSeenAt = now
            if let settle = question.settle {
                entry.outcome = settle.outcome
                entry.confirmedKind = settle.kind
                entry.confirmedAt = settle.at
                entry.confirmedBy = settle.deviceName
                entry.replacedBy = settle.replacedBy
            }
            saved.entries.removeAll { $0.id == id }
            saved.entries.append(entry)
        }
        questionsState.history.removeAll { $0.vaultID == vaultID }
        questionsState.history.append(saved)
    }

    /// Synthetic history fixtures only; the preview never writes a journal to disk.
    public func setRequestHistory(_ vaults: [RequestHistoryVault]) {
        questionsState.history = vaults
    }

    public func requestHistory() async throws -> RequestHistorySnapshot {
        if unlocked { questionsState.ownOpen = true }
        return RequestHistorySnapshot(vaults: vaults.map { vault in
            let accessible = vault.id == selected ? ownContext : questionsState.others.contains { $0.id == vault.id && $0.open && !$0.removed }
            // As the core: an open selected vault without a questions team is off, not locked.
            // A synthetic history fixture keeps the vault available for previews.
            if vault.id == selected, unlocked, !questionsState.enabled,
                !questionsState.history.contains(where: { $0.vaultID == vault.id }) {
                return RequestHistoryVault(vaultID: vault.id, vaultName: vault.name, availability: .off)
            }
            guard accessible else {
                return RequestHistoryVault(vaultID: vault.id, vaultName: vault.name, availability: .locked)
            }
            return questionsState.history.first { $0.vaultID == vault.id }
                ?? RequestHistoryVault(vaultID: vault.id, vaultName: vault.name, availability: .available)
        })
    }

    public func clearRequestHistory(vaultID: String) async throws {
        let snapshot = try await requestHistory()
        guard snapshot.vaults.contains(where: { $0.vaultID == vaultID && $0.availability != .locked }) else {
            throw VaultError(.locked, "Unlock this vault to clear its history.")
        }
        questionsState.history.removeAll { $0.vaultID == vaultID }
    }

    // MARK: VaultService

    private var questionsStatus: QuestionsStatus {
        QuestionsStatus(
            enabled: questionsState.enabled, teamID: questionsState.enabled ? "t_7k2m5q4x3c" : nil,
            relayDeviceID: questionsState.enabled ? 3 : nil,
            deviceUUID: questionsState.answerKey == nil ? nil : "6f1c0e2a-3b4d-4e5f-8a9b-0c1d2e3f4a5b",
            answerKey: questionsState.answerKey, hasKey: questionsState.enabled,
            registered: questionsState.enabled && questionsState.registered,
            removed: questionsState.enabled && questionsState.removed,
            relayEnded: questionsState.enabled && questionsState.relayEnded,
            node: questionsState.enabled ? questionsState.node : nil)
    }

    private func requireQuestions() throws {
        guard questionsState.enabled else {
            throw VaultError(.noQuestions, "Questions through the relay are off for this vault.")
        }
    }

    /// The other vault of `vaultID`, or else the one that holds `qid`; nil for the selected vault.
    private func other(qid: String, vaultID: String?) -> Int? {
        if let vaultID { return questionsState.others.firstIndex { $0.id == vaultID } }
        return questionsState.others.firstIndex { $0.questions.contains { $0.qid == qid } }
    }

    private static func matches(_ question: RemoteQuestion, _ qid: String, _ teamID: String?) -> Bool {
        question.qid == qid && (teamID == nil || question.teamID == nil || question.teamID == teamID)
    }

    /// As the core: the queue of a Mac is a part of the place of a request.
    private static func historyID(_ question: RemoteQuestion, vaultID: String) -> String {
        (["relay", vaultID] + [question.queueTeam].compactMap(\.self) + [question.qid]).joined(separator: ":")
    }

    private func openQuestion(_ qid: String, other: Int? = nil, teamID: String? = nil) throws -> RemoteQuestion {
        let questions: [RemoteQuestion]
        if let other {
            guard questionsState.others[other].open else {
                throw VaultError(.locked, "Unlock this vault to answer its questions.")
            }
            questions = questionsState.others[other].questions
        } else {
            try requireQuestions()
            questions = questionsState.questions
        }
        guard let question = questions.first(where: { Self.matches($0, qid, teamID) }) else {
            throw VaultError(.expired, "This question expired.")
        }
        switch question.state {
        case .open: return question
        case .settled: throw VaultError(.alreadyAnswered, "Already answered on another device.")
        case .expired: throw VaultError(.expired, "This question expired.")
        }
    }

    private static func tagged(_ questions: [RemoteQuestion], _ id: String, _ name: String) -> [RemoteQuestion] {
        questions.map { question in
            var question = question
            question.vaultID = id
            question.vaultName = name
            return question
        }
    }

    /// The selected vault has a context: it is open, or it was since the last lock or suspend.
    private var ownContext: Bool { unlocked || questionsState.ownOpen }

    public func questionsList() async throws -> QuestionsList {
        if unlocked { questionsState.ownOpen = true }
        let openOthers = questionsState.others.filter(\.open)
        guard ownContext || !openOthers.isEmpty else { throw VaultError(.locked, "The vault is locked.") }
        // A node that does not answer: the call fails when no other vault answered (the core's
        // rule), else that vault has the error and no question.
        let ownUnreachable = questionsState.enabled && questionsState.nodeUnreachable
        if ownUnreachable, openOthers.allSatisfy({ $0.error != nil }) {
            throw VaultError(.relayUnreachable, "The relay cannot be reached. Check the connection.")
        }
        // The same rule for a relay that removed this iPhone.
        let ownRemoved = questionsState.enabled && !questionsState.removed && questionsState.relayRemoved
        if ownRemoved, openOthers.allSatisfy({ $0.error != nil }) {
            throw VaultError(.removed, "A Mac removed this iPhone from the vault.")
        }
        let own = ownContext && questionsState.enabled && !questionsState.removed && !ownUnreachable && !ownRemoved
            ? questionsState.questions.filter { question in
                question.queueTeam.map { team in
                    questionsState.macs.contains { $0.teamID == team && $0.error == nil }
                } ?? true
            } : []
        if let selected { observeHistory(own, vaultID: selected) }
        for other in openOthers where !other.removed { observeHistory(other.questions, vaultID: other.id) }
        if !questionsState.reportVaultScope && questionsState.others.isEmpty {
            return QuestionsList(status: questionsStatus, questions: own)
        }
        let selected = try await info().selectedVault
        let (id, name) = (selected?.id ?? "", selected?.name ?? "This vault")
        var vaults: [QuestionsVault] = []
        if questionsState.enabled, ownContext {
            vaults.append(
                QuestionsVault(
                    vaultID: id, vaultName: name, status: questionsStatus,
                    error: ownRemoved
                        ? VaultError.Code.removed.rawValue
                        : ownUnreachable ? VaultError.Code.relayUnreachable.rawValue : nil,
                    macs: questionsState.macs.isEmpty ? nil : questionsState.macs))
        }
        var questions = Self.tagged(own, id, name)
        for other in openOthers {
            vaults.append(QuestionsVault(vaultID: other.id, vaultName: other.name, status: other.status, error: other.error))
            if !other.removed, other.error == nil { questions += Self.tagged(other.questions, other.id, other.name) }
        }
        return QuestionsList(status: questionsStatus, questions: questions, vaults: vaults)
    }

    public func questionsUnlock(vaultID: String, passphrase: String) async throws -> QuestionsStatus {
        guard vaults.contains(where: { $0.id == vaultID }) else {
            throw VaultError(.noVault, "This vault is not on this iPhone.")
        }
        // The key derivation of the core takes a moment.
        try await Task.sleep(for: .milliseconds(100))
        guard passphrase == unlockPassphrase else {
            throw VaultError(.wrongPassphrase, "The passphrase does not open this vault.")
        }
        questionsState.unlocks.append(vaultID)
        if vaultID == selected {
            questionsState.ownOpen = true
            return questionsStatus
        }
        // The core read the keys of this vault again: the feeds that it shows came before them.
        feedKeysRead(vaultID: vaultID)
        guard let at = questionsState.others.firstIndex(where: { $0.id == vaultID }) else { return .off }
        questionsState.others[at].open = true
        return questionsState.others[at].status
    }

    public func questionsWait(timeout: Int) async throws -> Bool {
        if questionsState.waits.isEmpty {
            try await Task.sleep(for: .milliseconds(200))
            return false
        }
        return questionsState.waits.removeFirst()
    }

    public func questionOpen(qid: String) async throws -> RemoteQuestion { try openQuestion(qid) }

    public func questionAnswerString(qid: String, answer: RemoteAnswer) async throws -> PreparedAnswer {
        try await questionAnswerString(qid: qid, answer: answer, vaultID: nil)
    }

    public func questionAnswerString(qid: String, answer: RemoteAnswer, vaultID: String?) async throws
        -> PreparedAnswer
    {
        try await questionAnswerString(qid: qid, answer: answer, vaultID: vaultID, teamID: nil)
    }

    public func questionAnswerString(qid: String, answer: RemoteAnswer, vaultID: String?, teamID: String?) async throws
        -> PreparedAnswer
    {
        let other = other(qid: qid, vaultID: vaultID)
        let question = try openQuestion(qid, other: other, teamID: teamID)
        let status = other.map { questionsState.others[$0].status } ?? questionsStatus
        let time = Int64(Date().timeIntervalSince1970)
        let line =
            switch answer.kind {
            case .approveInProject, .allowProduction:
                "\(answer.kind.rawValue):\(question.card?.question.action.rawValue ?? ""):/tmp/synthetic-shop/.git"
            case .correctEnvironment:
                "correct_environment:\(answer.environment?.rawValue ?? ""):\(answer.itemID ?? "")"
            default: answer.signedChoice
            }
        let text = [
            "apassy-question-answer-v1", status.deviceUUID ?? "", question.teamID ?? status.teamID ?? "", qid, line,
            question.card?.digest ?? question.connect?.digest ?? "", String(time),
        ].joined(separator: "\n")
        return PreparedAnswer(time: time, answerString: text, needsFaceID: answer.needsFaceID)
    }

    public func questionAnswer(qid: String, answer: RemoteAnswer, time: Int64, signature: Data?) async throws
        -> SentAnswer
    {
        try await questionAnswer(qid: qid, answer: answer, time: time, signature: signature, vaultID: nil)
    }

    public func questionAnswer(
        qid: String, answer: RemoteAnswer, time: Int64, signature: Data?, vaultID: String?
    ) async throws -> SentAnswer {
        try await questionAnswer(
            qid: qid, answer: answer, time: time, signature: signature, vaultID: vaultID, teamID: nil)
    }

    public func questionAnswer(
        qid: String, answer: RemoteAnswer, time: Int64, signature: Data?, vaultID: String?, teamID: String?
    ) async throws -> SentAnswer {
        let other = other(qid: qid, vaultID: vaultID)
        let question = try openQuestion(qid, other: other, teamID: teamID)
        let status = other.map { questionsState.others[$0].status } ?? questionsStatus
        if status.removed { throw VaultError(.removed, "This device was removed from questions.") }
        if let error = questionsState.nextAnswerError {
            questionsState.nextAnswerError = nil
            throw error
        }
        guard status.answerKey != nil else {
            throw VaultError(.notRegistered, "Turn on answers on this iPhone first.")
        }
        if answer.needsFaceID != (signature != nil) {
            throw VaultError(.invalidInput, "This answer needs Face ID.")
        }
        questionsState.sent.append(
            .init(qid: qid, answer: answer, time: time, signature: signature, vaultID: vaultID, teamID: teamID))
        if let other {
            if let at = questionsState.others[other].questions.firstIndex(where: { Self.matches($0, qid, teamID) }) {
                questionsState.others[other].questions[at].answered = answer.kind
            }
        } else if let at = questionsState.questions.firstIndex(where: { Self.matches($0, qid, teamID) }) {
            questionsState.questions[at].answered = answer.kind
        }
        if let id = other.map({ questionsState.others[$0].id }) ?? selected {
            let requests = other.map { questionsState.others[$0].questions } ?? questionsState.questions
            observeHistory(requests, vaultID: id)
            if let vaultIndex = questionsState.history.firstIndex(where: { $0.vaultID == id }),
               let entryIndex = questionsState.history[vaultIndex].entries.firstIndex(where: {
                   $0.id == Self.historyID(question, vaultID: id)
               }) {
                questionsState.history[vaultIndex].entries[entryIndex].selectedKind = answer.kind.rawValue
                questionsState.history[vaultIndex].entries[entryIndex].selectedEnvironment = answer.environment?.rawValue
                questionsState.history[vaultIndex].entries[entryIndex].selectedItemID = answer.itemID
                questionsState.history[vaultIndex].entries[entryIndex].attemptedAt = time
                questionsState.history[vaultIndex].entries[entryIndex].sentAt = time
            }
        }
        return SentAnswer(id: UInt64(questionsState.sent.count), at: time, kind: answer.kind)
    }

    public func answerKeyRegister(publicKey: Data) async throws -> AnswerKeyRegistration {
        try requireQuestions()
        guard publicKey.count == 65, publicKey.first == 0x04 else {
            throw VaultError(.invalidInput, "The answer key is not a P-256 public key.")
        }
        if questionsState.removed { throw VaultError(.removed, "This device was removed from questions.") }
        if let row = questionsState.answerKey, row != publicKey {
            throw VaultError(
                .answerKeyChanged,
                "The answer key of this iPhone changed. On a Mac, remove this iPhone in Settings › Devices, then connect it again.")
        }
        questionsState.answerKey = publicKey
        questionsState.registered = true
        questionsState.registrations += 1
        return AnswerKeyRegistration(
            deviceUUID: "6f1c0e2a-3b4d-4e5f-8a9b-0c1d2e3f4a5b", teamID: "t_7k2m5q4x3c", relayDeviceID: 3)
    }

    public func pushTokenSet(token: Data, environment: PushEnvironment) async throws {
        if questionsState.others.isEmpty { try requireQuestions() }
        if questionsState.others.isEmpty, questionsState.relayEnded {
            throw VaultError(
                .relayEnded,
                "Approvals through this relay have ended. Pair this iPhone again from Apassy on your Mac.")
        }
        if questionsState.enabled { questionsState.pushToken = token }
        for at in questionsState.others.indices where questionsState.others[at].open {
            questionsState.others[at].pushToken = token
        }
    }

    public func pushTokenClear() async throws -> PushCleared {
        // As the core: the teams of the vaults with a context drop the token now; each other
        // vault on this iPhone keeps it until it opens.
        var result = PushCleared()
        if ownContext, let selected {
            questionsState.pushToken = nil
            result.cleared.append(selected)
        }
        for at in questionsState.others.indices where questionsState.others[at].open {
            questionsState.others[at].pushToken = nil
            result.cleared.append(questionsState.others[at].id)
        }
        result.pending = vaults.map(\.id).filter { !result.cleared.contains($0) }.sorted()
        result.cleared.sort()
        return result
    }

    public func joinAttach(link: String, deviceName: String, answerKey: Data) async throws -> AttachInfo {
        guard link.contains("apassy_lnk_") else {
            throw VaultError(.linkInvalid, "This code does not work.")
        }
        questionsState.attachCalls.append(.init(link: link, answerKey: answerKey))
        guard !questionsState.enabled || questionsState.removed || questionsState.relayRemoved else {
            throw VaultError(
                .invalidInput,
                "This iPhone is still connected. On the Mac, open Settings > Devices, remove the iPhone in the row “Answers requests”, then make a new code.")
        }
        if let error = questionsState.nextAttachError {
            questionsState.nextAttachError = nil
            throw error
        }
        // As the core: the answer key of the removed row, before the link is used.
        if questionsState.enabled, questionsState.answerKey == answerKey {
            throw VaultError(.removed, "This device was removed from questions.")
        }
        questionsState.attachPolls = 0
        questionsState.attachAnswerKey = answerKey
        let info = AttachInfo(
            state: .waiting, team: "Notifications",
            words: link.contains("&handoff=2.") ? ["amber", "marble", "cedar", "river", "panda", "tulip"] : ["amber", "marble"],
            expiresAt: Int64(Date().timeIntervalSince1970) + 600)
        questionsState.attach = info
        return info
    }

    public func joinAttachPoll() async throws -> AttachInfo {
        guard var info = questionsState.attach else {
            throw VaultError(.invalidInput, "No connection waits. Scan the code of the Mac again.")
        }
        if !questionsState.attachPollErrors.isEmpty { throw questionsState.attachPollErrors.removeFirst() }
        questionsState.attachPolls += 1
        if questionsState.attachPolls >= 2 {
            info.state = .attached
            questionsState.attach = nil
            questionsState.enabled = true
            // The Mac that confirms writes the row of this iPhone with the key that it sent.
            questionsState.answerKey = questionsState.attachAnswerKey
            questionsState.registered = true
            questionsState.removed = false
            questionsState.relayRemoved = false
        } else {
            questionsState.attach = info
        }
        return info
    }

    public func joinAttachCancel() async throws { questionsState.attach = nil }
}
