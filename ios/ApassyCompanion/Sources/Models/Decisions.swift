import ApassyCompanionKit
import ApassyVaultKit
import Foundation

/// One row of "Waiting" in Decisions (ADR 0026 §8): a question through the relay, or a run of the
/// Mac paired on this Wi-Fi (ADR 0020). Both block an agent until the owner answers.
struct WaitingDecision: Identifiable, Equatable {
    enum Source: Equatable {
        case question(RemoteQuestion)
        case run(PendingRun)
    }

    let source: Source
    /// When it started to wait, or nil when the Mac did not say.
    let createdAt: Date?
    /// When an answer is too late, or nil when the Mac did not say.
    let deadline: Date?
    /// The vault and the asking Mac of a question ("Personal · Mac mini"), when the questions of
    /// two vaults or more show; else nil.
    var vault: String? = nil
    /// A paired device identifier, never a Mac display name. Nil in legacy callers.
    var pairedDeviceID: String? = nil

    var id: String {
        switch source {
        case .question(let question): question.requestIdentity
        case .run(let run):
            "run:\((pairedDeviceID ?? "unqualified").utf8.count):\(pairedDeviceID ?? "unqualified"):\(run.id):\(run.digest)"
        }
    }

    /// Seconds left, rounded up, never below 0; nil when the deadline is not known.
    func secondsLeft(now: Date) -> Int? {
        deadline.map { Decisions.secondsLeft(until: $0, now: now) }
    }

    /// The agent, as the owner knows it ("Claude Code").
    var agent: String {
        switch source {
        case .question(let question):
            AgentName.display(question.connect?.clientName ?? question.card?.run.agent ?? question.askerName)
        case .run(let run): AgentName.display(run.agent)
        }
    }

    /// The first line of the row: the credential of a question; the variables of a run, or its
    /// command when it has none.
    var title: String {
        switch source {
        case .question(let question): return question.credentialTitle
        case .run(let run):
            guard let first = run.envNames.first else { return CommandDisplay.line(run.command) }
            return run.envNames.count > 1 ? "\(first) +\(run.envNames.count - 1)" : first
        }
    }

    /// The second line: "Claude Code · acme-billing".
    var subtitle: String {
        switch source {
        case .question(let question):
            if let connect = question.connect { return connect.macName }
            return [agent, question.card?.question.project?.label].compactMap { $0 }.joined(separator: " · ")
        case .run(let run):
            return [agent, run.cwd?.split(separator: "/").last.map(String.init)].compactMap { $0 }
                .joined(separator: " · ")
        }
    }

    /// A production credential: the row has a red dot.
    var production: Bool {
        if case .question(let question) = source {
            return question.card?.question.items.contains(where: { $0.production && !$0.unconfirmed }) ?? false
        }
        return false
    }
}

/// The logic of the Decisions list.
enum Decisions {
    /// How long a question through the relay waits (ADR 0025 §3e).
    static let questionLifetime = 300

    /// Seconds from `now` to `deadline`, rounded up, never below 0 (as `clock` on the Mac).
    static func secondsLeft(until deadline: Date, now: Date) -> Int {
        Int(max(0, deadline.timeIntervalSince(now)).rounded(.up))
    }

    /// `deadline` in its last minute: before that, the page of a request shows no clock.
    static func lastMinute(_ deadline: Date, now: Date) -> Date? {
        secondsLeft(until: deadline, now: now) <= 60 ? deadline : nil
    }

    /// "4:52".
    static func clock(_ seconds: Int) -> String { WaitClock.text(seconds) }

    /// Everything that waits for the owner, newest first, in one list: the open questions through
    /// the relay that have not expired, and the runs of the paired Mac, named `pairedMac`. A run
    /// that a question already shows (the same run of the same agent, asked by that Mac) is not
    /// shown twice; the question is richer. A run whose waiting time the Mac did not say goes last.
    /// With `namesVaults` (the questions of two vaults or more), each question names its vault.
    static func waiting(
        questions: [RemoteQuestion], runs: [PendingRun], runTimeout: Int, fetchedAt: Date?, pairedMac: String?,
        namesVaults: Bool = false, pairedDeviceID: String? = nil, now: Date
    ) -> [WaitingDecision] {
        let at = Int64(now.timeIntervalSince1970)
        let open = questions.filter {
            $0.state == .open && $0.settle == nil && $0.answered == nil && $0.expiresAt > at
        }
        var rows = open.map { question in
            WaitingDecision(
                source: .question(question), createdAt: Date(timeIntervalSince1970: TimeInterval(question.createdAt)),
                deadline: Date(timeIntervalSince1970: TimeInterval(question.expiresAt)),
                vault: namesVaults ? question.vaultLine : nil)
        }
        for run in runs where !questions.contains(where: {
            $0.state == .open && $0.expiresAt > at && shows($0, run, pairedMac: pairedMac)
        }) {
            var created: Date?
            var deadline: Date?
            if let fetchedAt, let waited = run.waitingSeconds {
                created = fetchedAt.addingTimeInterval(-TimeInterval(max(0, waited)))
                deadline = fetchedAt.addingTimeInterval(TimeInterval(max(0, runTimeout - max(0, waited))))
            }
            rows.append(WaitingDecision(source: .run(run), createdAt: created, deadline: deadline, pairedDeviceID: pairedDeviceID))
        }
        // A stable sort: equal times keep the order above (questions first).
        return rows.enumerated().sorted { lhs, rhs in
            switch (lhs.element.createdAt, rhs.element.createdAt) {
            case (let l?, let r?) where l != r: return l > r
            case (nil, _?): return false
            case (_?, nil): return true
            default: return lhs.offset < rhs.offset
            }
        }.map(\.element)
    }

    /// Waiting as Decisions shows it: the questions, and the runs of `session`'s Mac.
    @MainActor
    static func waiting(
        questions: [RemoteQuestion], session: SessionModel?, namesVaults: Bool = false, now: Date
    ) -> [WaitingDecision] {
        waiting(
            questions: questions, runs: session?.runs ?? [],
            runTimeout: session?.approvalTimeout ?? SessionModel.defaultApprovalTimeout,
            fetchedAt: session?.fetchedAt, pairedMac: session?.macName, namesVaults: namesVaults,
            pairedDeviceID: session?.requestSourceID, now: now)
    }

    /// The number on the Decisions tab: the rows of Waiting (a run that a question shows counts
    /// once), the requests of the Mac, and the open credential
    /// requests (ADR 0049), declaration requests (ADR 0053), and access requests through the relay.
    /// `isWaiting` leaves out a question whose answer is on its way. No filter of the list changes it.
    @MainActor
    static func badge(
        questions: [RemoteQuestion], session: SessionModel?, accessRequests: Int = 0, credentialRequests: Int = 0,
        declarationRequests: Int = 0, now: Date, isWaiting: (RemoteQuestion) -> Bool = { _ in true }
    ) -> Int {
        let rows = waiting(questions: questions, session: session, now: now).filter {
            if case .question(let question) = $0.source { return isWaiting(question) }
            return true
        }
        return rows.count + (session?.accessRequests.count ?? 0) + accessRequests + credentialRequests
            + declarationRequests
    }

    /// Whether the owner must still answer an access request through the relay. `sent`: this iPhone
    /// answered it, so it waits for the Mac.
    static func isWaiting(_ request: RelayAccessRequest, sent: Bool, at date: Date) -> Bool {
        request.state == "open" && request.receipt == nil && !sent
            && date.timeIntervalSince1970 < Double(request.card.expires_at)
    }

    /// When the next request ends, so that the number on the tab changes without a new read.
    static func nextEnd(_ ends: [Date], after now: Date) -> Date? { ends.filter { $0 > now }.min() }

    /// Whether `question` is the same run as `run`: the asking Mac sends each waiting run to the
    /// relay too. The run IDs of two Macs can meet, so the question must come from the paired Mac.
    /// The iPhone knows that Mac by its name only (the relay device of the card is not part of the
    /// pairing). Both names are usually the Mac's computer name, but the owner can rename the Mac's
    /// relay device; a name that does not match keeps both rows, which shows a run twice but never
    /// hides one.
    private static func shows(_ question: RemoteQuestion, _ run: PendingRun, pairedMac: String?) -> Bool {
        guard let card = question.card, let pairedMac, sameMac(question.askerName, pairedMac) else { return false }
        return card.run.id == run.id && card.run.agent == run.agent && card.run.command == run.command
    }

    /// Whether two names are of one Mac: the listener writes the computer name without control
    /// characters and cut to 40 characters, the trusted device trimmed and without control
    /// characters, so both are compared cut and trimmed.
    static func sameMac(_ lhs: String, _ rhs: String) -> Bool {
        let clean = { (name: String) -> String in
            let scalars = name.unicodeScalars.filter { !CharacterSet.controlCharacters.contains($0) }.prefix(40)
            return String(String.UnicodeScalarView(scalars)).trimmingCharacters(in: .whitespacesAndNewlines)
        }
        let left = clean(lhs)
        return !left.isEmpty && left == clean(rhs)
    }
}

// MARK: Wi-Fi only (ADR 0028 stage 1)

extension Decisions {
    /// The one quiet line in Requests for a vault whose requests do not come through the relay.
    /// `managed`: a vault of the Apassy Connect account, which this iPhone turns on itself.
    static func wifiOnlyLine(vault name: String, managed: Bool = false) -> String {
        managed
            ? "Requests of \(name) are not on for this iPhone. Turn them on in Settings › Devices."
            : "Requests from \(name) reach this iPhone only on the same Wi-Fi as the Mac. Turn on relay questions on the Mac."
    }

    /// The vaults of `entries` (in their order, each once) whose requests do not come through the
    /// relay: the selected vault when `selectedOff` (it is open and has no questions team), and the
    /// vaults of `withoutQuestions` (they said so when they opened in this launch).
    static func wifiOnlyVaults(
        entries: [(id: String, name: String)], selected: String?, selectedOff: Bool, withoutQuestions: Set<String>
    ) -> [String] {
        entries.filter { entry in
            (selectedOff && entry.id == selected) || withoutQuestions.contains(entry.id)
        }.map(\.name)
    }
}

extension SessionModel.ConnectionState {
    /// The state of the Mac on Wi-Fi in Settings › Devices, the only place it shows (ADR 0028
    /// stage 1): Requests never says that a Mac on Wi-Fi is unavailable.
    var wifiText: String {
        switch self {
        case .connected: "Connected"
        case .connecting: "Connecting"
        case .unreachable: "Not on this Wi-Fi"
        case .localNetworkDenied: "Local Network is off"
        case .pinMismatch: "Not verified"
        case .problem: "Unavailable"
        }
    }
}

/// Drops the taps on an answer bar that come right after a decision appears or changes: a finger
/// that was on its way to the screen before (a row, a notification, "I have read the new version")
/// must not answer the new one.
struct AnswerGuard: Equatable {
    static let delay: TimeInterval = 0.5

    private(set) var armedAt: Date?

    /// The decision appeared or changed at `now`.
    mutating func arm(now: Date) { armedAt = now }

    /// Whether a tap at `now` counts.
    func accepts(now: Date) -> Bool {
        guard let armedAt else { return true }
        return now.timeIntervalSince(armedAt) >= Self.delay
    }
}

/// The names of the agents as the owner knows them.
enum AgentName {
    private static let known = [
        "claude-code": "Claude Code", "claude": "Claude Code", "codex": "Codex", "t3-code": "T3 Code",
        "cursor": "Cursor", "gemini-cli": "Gemini CLI", "opencode": "OpenCode",
    ]

    /// "claude-code" → "Claude Code"; an agent Apassy does not know keeps its name.
    static func display(_ agent: String) -> String {
        known[agent.lowercased()] ?? agent
    }

    /// The agents with a mark of their own.
    enum Brand: Sendable {
        case claude, codex, cursor, t3
    }

    /// Only for the exact name: "codex-helper" is not Codex, so it gets its letter.
    static func brand(_ agent: String) -> Brand? {
        switch display(agent) {
        case "Claude Code": .claude
        case "Codex": .codex
        case "Cursor": .cursor
        case "T3 Code": .t3
        default: nil
        }
    }
}

extension RemoteQuestion {
    /// "Personal · Mac mini": the vault of the question and the Mac that asks.
    var vaultLine: String {
        [vaultName, askerName].compactMap { $0 }.filter { !$0.isEmpty }.joined(separator: " · ")
    }

    /// The credential of the row: the first item, and how many more. A connect request: "Grok Bot
    /// wants to connect".
    var credentialTitle: String {
        if let connect { return "\(connect.clientName) wants to connect" }
        guard let items = card?.question.items, let first = items.first else { return "A question" }
        return items.count > 1 ? "\(first.name) +\(items.count - 1)" : first.name
    }

    /// Seconds left until the question expires, rounded up, never below 0.
    func secondsLeft(now: Date) -> Int {
        Decisions.secondsLeft(until: Date(timeIntervalSince1970: TimeInterval(expiresAt)), now: now)
    }
}
