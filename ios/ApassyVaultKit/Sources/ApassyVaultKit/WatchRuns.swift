import Foundation

// Run questions on the Apple Watch (ADR 0051, contract ios-core-v1 section 5.13, "Run questions on
// the watch"): the models of `watch_runs_list`, `watch_run_open`, `watch_run_prepare` and
// `watch_run_answer`, the rules of the run screens without UI, and their words. The core opens
// and checks each card, its signed policy (`card_ext`), and each settle v2; every text here is for
// display.

/// The kind of a watch answer v2 (relay-questions-v1 section 22.5): Deny, or Allow Once (one run).
public enum WatchRunAnswer: String, Codable, Sendable {
    case deny
    case approve
}

/// The signed policy of the asking Mac for one run, as the core checked it (`policy` of a
/// `WatchRun`). Without it the watch offers Open on iPhone only.
public struct WatchRunPolicy: Decodable, Equatable, Sendable {
    /// `allow_once` or `deny_only`, after check 5 of relay-questions-v1 section 22.8.
    public let watchPolicy: String
    /// The hash of the signed policy; every answer carries it.
    public let policyHash: String
    /// False: Apassy can't tell what this command does (a warning only).
    public let actionKnown: Bool
    public let flags: [String]
    /// Allow Once asks for a confirmation screen first (ADR 0051 decision 5). UX only.
    public let secondTap: Bool
    /// One line for each flag, then one for an unclear command, in the words of the core.
    public let warnings: [String]

    public init(
        watchPolicy: String, policyHash: String, actionKnown: Bool, flags: [String], secondTap: Bool,
        warnings: [String]
    ) {
        self.watchPolicy = watchPolicy
        self.policyHash = policyHash
        self.actionKnown = actionKnown
        self.flags = flags
        self.secondTap = secondTap
        self.warnings = warnings
    }

    /// The Mac lets this watch Allow Once.
    public var allowsOnce: Bool { watchPolicy == "allow_once" }

    enum CodingKeys: String, CodingKey {
        case flags, warnings
        case watchPolicy = "watch_policy"
        case policyHash = "policy_hash"
        case actionKnown = "action_known"
        case secondTap = "second_tap"
    }
}

/// The result of a run from a settle v2 that the core verified. Nothing else says "Answered on".
public struct WatchRunReceipt: Decodable, Equatable, Sendable {
    /// `approved`, `denied`, `timed_out`, `invalidated`, or `replaced`.
    public let outcome: String
    public let deviceName: String?
    /// `mac`, `iphone`, or `watch`.
    public let deviceKind: String?
    /// The kind of the answer that won (`approve` and `deny` from a watch).
    public let kind: String?
    public let at: UInt64
    public let replacedBy: String?
    /// The core found the UUID of this watch's row in the signed `answered_by`. Missing (an older
    /// core): false.
    public let byThisDevice: Bool

    public init(
        outcome: String, deviceName: String? = nil, deviceKind: String? = nil, kind: String? = nil, at: UInt64,
        replacedBy: String? = nil, byThisDevice: Bool = false
    ) {
        self.outcome = outcome
        self.deviceName = deviceName
        self.deviceKind = deviceKind
        self.kind = kind
        self.at = at
        self.replacedBy = replacedBy
        self.byThisDevice = byThisDevice
    }

    enum CodingKeys: String, CodingKey {
        case outcome, kind, at
        case deviceName = "device_name"
        case deviceKind = "device_kind"
        case replacedBy = "replaced_by"
        case byThisDevice = "by_this_device"
    }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        outcome = try container.decode(String.self, forKey: .outcome)
        deviceName = try container.decodeIfPresent(String.self, forKey: .deviceName)
        deviceKind = try container.decodeIfPresent(String.self, forKey: .deviceKind)
        kind = try container.decodeIfPresent(String.self, forKey: .kind)
        at = try container.decode(UInt64.self, forKey: .at)
        replacedBy = try container.decodeIfPresent(String.self, forKey: .replacedBy)
        byThisDevice = try container.decodeIfPresent(Bool.self, forKey: .byThisDevice) ?? false
    }

    /// A watch's Allow Once (relay-questions-v1 section 22.7): `approve` from a watch. Every other
    /// approval, of an iPhone or a Mac, is "Allowed".
    public var isWatchAllowOnce: Bool { outcome == "approved" && deviceKind == "watch" && kind == "approve" }
}

/// One run question in the list of the watch (`WatchRun`). With a `problem`, the digest, the
/// agent, the action, production, the policy and the receipt are nil, and nothing can be answered.
public struct WatchRun: Decodable, Equatable, Identifiable, Sendable {
    public let vaultID: String
    public let qid: String
    /// `open`, `settled`, or `expired`.
    public let state: String
    public let askerName: String
    public let expiresAt: UInt64
    public let digest: String?
    public let agent: String?
    public let action: String?
    /// The run or any item is production.
    public let production: Bool?
    /// Why the question cannot be read ("Connect this watch again to read this question." …), or nil.
    public let problem: String?
    public let policy: WatchRunPolicy?
    public let receipt: WatchRunReceipt?

    public init(
        vaultID: String, qid: String, state: String, askerName: String, expiresAt: UInt64, digest: String?,
        agent: String?, action: String?, production: Bool?, problem: String? = nil, policy: WatchRunPolicy? = nil,
        receipt: WatchRunReceipt? = nil
    ) {
        self.vaultID = vaultID
        self.qid = qid
        self.state = state
        self.askerName = askerName
        self.expiresAt = expiresAt
        self.digest = digest
        self.agent = agent
        self.action = action
        self.production = production
        self.problem = problem
        self.policy = policy
        self.receipt = receipt
    }

    /// Distinct from the identity of an access request (`RelayAccessRequest.id`).
    public var id: String { "run:\(vaultID):\(qid)" }

    enum CodingKeys: String, CodingKey {
        case qid, state, digest, agent, action, production, problem, policy, receipt
        case vaultID = "vault_id"
        case askerName = "asker_name"
        case expiresAt = "expires_at"
    }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        vaultID = try container.decode(String.self, forKey: .vaultID)
        qid = try container.decode(String.self, forKey: .qid)
        state = try container.decode(String.self, forKey: .state)
        askerName = try container.decode(String.self, forKey: .askerName)
        expiresAt = try container.decode(UInt64.self, forKey: .expiresAt)
        digest = try container.decodeIfPresent(String.self, forKey: .digest)
        agent = try container.decodeIfPresent(String.self, forKey: .agent)
        action = try container.decodeIfPresent(String.self, forKey: .action)
        production = try container.decodeIfPresent(Bool.self, forKey: .production)
        problem = try container.decodeIfPresent(String.self, forKey: .problem)
        // Fail closed: a policy that this app cannot read offers Open on iPhone only, and a receipt
        // that it cannot read confirms nothing.
        policy = (try? container.decodeIfPresent(WatchRunPolicy.self, forKey: .policy)) ?? nil
        receipt = (try? container.decodeIfPresent(WatchRunReceipt.self, forKey: .receipt)) ?? nil
    }
}

/// The answer of `watch_runs_list`.
public struct WatchRunsSnapshot: Decodable, Sendable {
    public let protocolName: String
    public let version: Int
    public let runs: [WatchRun]

    public init(protocolName: String = "apassy-watch-run", version: Int = 1, runs: [WatchRun]) {
        self.protocolName = protocolName
        self.version = version
        self.runs = runs
    }

    enum CodingKeys: String, CodingKey {
        case protocolName = "protocol"
        case version, runs
    }
}

/// The answer of `watch_run_open`: the run, and its display card (the card of `question_open`).
public struct WatchOpenedRun: Decodable, Sendable {
    public let run: WatchRun
    public let card: QuestionCard

    public init(run: WatchRun, card: QuestionCard) {
        self.run = run
        self.card = card
    }

    enum CodingKeys: String, CodingKey { case card }

    public init(from decoder: any Decoder) throws {
        run = try WatchRun(from: decoder)
        card = try decoder.container(keyedBy: CodingKeys.self).decode(QuestionCard.self, forKey: .card)
    }
}

/// The answer of `watch_run_prepare`: the exact bytes of the answer v2 at `time`.
public struct WatchRunPrepared: Decodable, Sendable {
    /// b64u of the `answer_message`.
    public let bytes: String
    public let time: UInt64
    public let digest: String
    public let policyHash: String
    /// Allow Once: the answer key of this watch signs `bytes` after a check of the wrist.
    public let needsAnswerKey: Bool
    public let retryBefore: UInt64

    public init(
        bytes: String, time: UInt64, digest: String, policyHash: String, needsAnswerKey: Bool, retryBefore: UInt64
    ) {
        self.bytes = bytes
        self.time = time
        self.digest = digest
        self.policyHash = policyHash
        self.needsAnswerKey = needsAnswerKey
        self.retryBefore = retryBefore
    }

    enum CodingKeys: String, CodingKey {
        case bytes, time, digest
        case policyHash = "policy_hash"
        case needsAnswerKey = "needs_answer_key"
        case retryBefore = "retry_before"
    }
}

/// The answer of `watch_run_answer`: the relay took the post. Only a verified settle v2 confirms.
public struct WatchRunSent: Decodable, Sendable {
    public let sent: Bool

    public init(sent: Bool) { self.sent = sent }
}

// MARK: - Open on iPhone

/// What the watch sends to the paired iPhone for Open on iPhone: where the question is, never what
/// it says. It carries no command, no key, and no authority; the iPhone finds the vault itself
/// and opens the question only when its own core verified the same card, after the owner
/// unlocked that vault.
public struct WatchRunLocator: Equatable, Hashable, Sendable {
    /// The questions team.
    public let team: String
    /// The device UUID of the asking Mac.
    public let asker: String
    public let qid: String
    /// Digest v2 of the card, lowercase hex.
    public let digest: String

    /// The WatchConnectivity message: `[messageKey: [team, asker, qid, digest]]`.
    public static let messageKey = "apassy.open-run"

    public init(team: String, asker: String, qid: String, digest: String) {
        self.team = team
        self.asker = asker
        self.qid = qid
        self.digest = digest
    }

    /// The four fields have the form of a team, a device, a `qid`, and a digest.
    public var isWellFormed: Bool {
        Self.isToken(team, max: 64) && Self.isToken(asker, max: 64)
            && Base64URL.decode(qid).map { (8...32).contains($0.count) } == true
            && digest.count == 64 && digest.allSatisfy { $0.isHexDigit && !$0.isUppercase }
    }

    private static func isToken(_ text: String, max: Int) -> Bool {
        (1...max).contains(text.utf8.count)
            && text.unicodeScalars.allSatisfy { CharacterSet.alphanumerics.contains($0) || "-_.".unicodeScalars.contains($0) }
            && text.allSatisfy(\.isASCII)
    }

    public var message: [String: Any] {
        [Self.messageKey: ["team": team, "asker": asker, "qid": qid, "digest": digest]]
    }

    /// The locator of a message, or nil when it holds none or a damaged one.
    public init?(message: [String: Any]) {
        guard let fields = message[Self.messageKey] as? [String: Any], fields.count == 4,
            let team = fields["team"] as? String, let asker = fields["asker"] as? String,
            let qid = fields["qid"] as? String, let digest = fields["digest"] as? String
        else { return nil }
        self.init(team: team, asker: asker, qid: qid, digest: digest)
        guard isWellFormed else { return nil }
    }
}

/// What the iPhone said about Open on iPhone.
public enum WatchRunHandoffResult: Equatable, Sendable {
    /// The iPhone took the locator: Apassy there opens the question.
    case sent
    /// The iPhone refused it, with a sentence for the owner.
    case refused(String)
    /// The iPhone could not be reached.
    case unreachable
}

/// The state of Open on iPhone for one run on this watch.
public enum WatchRunHandoffState: Equatable, Sendable {
    case sending
    case sent
    case failed(String)
}

// MARK: - The rules

/// What this watch did with one run. Sent and uncertain answers outlive a trip to the background,
/// so a sent answer never looks unanswered.
public enum WatchRunProgress: Equatable, Sendable {
    /// Allow Once was tapped on a run that asks for a second tap: the confirmation screen shows.
    case confirming
    /// Allow Once: the watch checks that it is unlocked on the wrist.
    case checkingWrist
    /// The answer is being prepared or posted.
    case sending(WatchRunAnswer)
    /// The relay took the answer at `at`; the Mac has not confirmed it yet.
    case sent(WatchRunAnswer, at: Date)
    /// An answer may have been posted, but its result is not known.
    case uncertain(WatchRunAnswer)
    /// The system refused Allow Once (locked, off the wrist, no passcode). Nothing was sent.
    case refused
    /// Nothing was sent, for this reason; another answer may be tried.
    case failed(String)
    /// This watch can answer this run no more (`too_many_answers`, no guard storage).
    case stopped(String)

    /// The answer that this watch sent or may have sent.
    public var postedKind: WatchRunAnswer? {
        switch self {
        case .sent(let kind, _), .uncertain(let kind): kind
        default: nil
        }
    }
}

/// The confirmed result of a run, from a verified settle v2 only.
public struct WatchRunResult: Equatable, Sendable {
    public enum Outcome: Equatable, Sendable { case allowedOnce, allowed, denied, expired, replaced, invalidated }

    public let outcome: Outcome
    /// "This watch", or the escaped name of the answering device.
    public let answeredOn: String?
    /// This watch sent the answer that the Mac confirmed.
    public let byThisWatch: Bool

    public var symbol: String {
        switch outcome {
        case .allowedOnce, .allowed: "checkmark.circle.fill"
        case .denied: "xmark.circle"
        case .expired: "clock"
        case .replaced, .invalidated: "exclamationmark.circle"
        }
    }

    public var headline: String {
        switch outcome {
        case .allowedOnce: "Allowed once"
        case .allowed: "Allowed"
        case .denied: "Denied"
        case .expired: "Expired"
        case .replaced: "Replaced by a newer question"
        case .invalidated: "Ended on the Mac"
        }
    }

    /// The lines under the headline, in order.
    public func lines(mac: String) -> [String] {
        var lines: [String]
        switch outcome {
        case .allowedOnce: lines = ["One run. The bouncer still checks the command."]
        case .allowed: lines = ["Check on \(mac)."]
        case .denied, .expired: lines = ["Nothing ran."]
        case .replaced: lines = ["Answer the newer question."]
        case .invalidated: lines = ["Review on \(mac)."]
        }
        if let answeredOn { lines.append("Answered on \(answeredOn)") }
        return lines
    }
}

/// The state of the Run screen.
public enum WatchRunPhase: Equatable, Sendable {
    /// The card is being opened: no answer before the facts.
    case loading
    /// The question cannot be read; no control.
    case problem(String)
    /// No signed policy of the asking Mac: Open on iPhone only, no answer here.
    case openOnIPhoneOnly(notes: [String])
    /// The owner decides: Deny, Allow Once when `allowOnce`, and Open on iPhone.
    case decide(allowOnce: Bool, notes: [String])
    /// The second tap: the confirmation screen with the warnings, Confirm and Cancel.
    case confirm
    case checkingWrist
    case sending
    case sent
    /// 60 s with no confirmation, past the expiry, or an answer whose result is not known.
    case notConfirmed
    /// This watch can answer no more: Open on iPhone, or the Mac.
    case answerElsewhere(String)
    /// The run ended without a receipt that this watch can check.
    case ended
    case expired
    case result(WatchRunResult)
    /// The run left the list.
    case unavailable
}

/// The rules of the run screens, without UI (ADR 0051, "The watch card").
public enum WatchRunRules {
    /// After this long without a confirmation, a sent answer is "Not confirmed".
    public static let confirmationWait: TimeInterval = WatchRequestRules.confirmationWait

    public static func isExpired(_ run: WatchRun, at date: Date) -> Bool {
        run.state == "expired" || date.timeIntervalSince1970 >= Double(run.expiresAt)
    }

    /// Open, readable, not answered, and not expired.
    public static func isActionable(_ run: WatchRun, at date: Date) -> Bool {
        run.state == "open" && run.receipt == nil && run.problem == nil && !isExpired(run, at: date)
    }

    /// The state of the Run screen.
    ///
    /// - Parameters:
    ///   - run: the run in the list, or nil when it left the list.
    ///   - cardLoaded: the display card with the digest of `run` is open on this watch.
    ///   - progress: what this watch did with it.
    ///   - allowBlock: why this watch cannot sign Allow Once, or nil when it can.
    public static func phase(
        of run: WatchRun?, cardLoaded: Bool, progress: WatchRunProgress?, allowBlock: String?, at now: Date
    ) -> WatchRunPhase {
        guard let run else { return .unavailable }
        if let receipt = run.receipt { return .result(result(of: receipt)) }
        if let problem = run.problem { return .problem(WatchRequestText.escaped(problem)) }
        let expired = isExpired(run, at: now)
        var failure: String?
        switch progress {
        case .confirming?:
            if !expired && run.state == "open" && run.policy?.allowsOnce == true && cardLoaded { return .confirm }
        case .checkingWrist?:
            if !expired { return .checkingWrist }
        case .sending?:
            return .sending
        case .sent(_, let at)?:
            return expired || now.timeIntervalSince(at) >= confirmationWait ? .notConfirmed : .sent
        case .uncertain?:
            return .notConfirmed
        case .stopped(let message)?:
            if !expired && run.state == "open" { return .answerElsewhere(message) }
        case .refused?:
            failure = WatchRunText.notOnWrist
        case .failed(let message)?:
            failure = message
        case nil:
            break
        }
        if expired { return .expired }
        // No answer controls on a run that is not open.
        if run.state != "open" { return .ended }
        guard let policy = run.policy else {
            return .openOnIPhoneOnly(notes: [WatchRunText.noPolicy(run)])
        }
        guard cardLoaded else { return .loading }
        let notes = failure.map { [$0] } ?? []
        if !policy.allowsOnce { return .decide(allowOnce: false, notes: [WatchRunText.denyOnly(run)] + notes) }
        if let allowBlock { return .decide(allowOnce: false, notes: [allowBlock] + notes) }
        return .decide(allowOnce: true, notes: notes)
    }

    /// The confirmed result. It is "by this watch" only when the core found this watch in the
    /// signed `answered_by` (`byThisDevice`).
    public static func result(of receipt: WatchRunReceipt) -> WatchRunResult {
        let outcome: WatchRunResult.Outcome =
            switch receipt.outcome {
            case "approved": receipt.isWatchAllowOnce ? .allowedOnce : .allowed
            case "denied": .denied
            case "timed_out": .expired
            case "replaced": .replaced
            default: .invalidated
            }
        let byThisWatch = receipt.byThisDevice
        let answeredOn = byThisWatch ? "This watch" : receipt.deviceName.map(WatchRequestText.escaped)
        return WatchRunResult(outcome: outcome, answeredOn: answeredOn, byThisWatch: byThisWatch)
    }
}

// MARK: - The words

/// The words of the run screens of the watch, in one place. Every text that an agent or a Mac
/// supplies is escaped first, as on the iPhone.
public enum WatchRunText {
    public static let openOnIPhone = "Open on iPhone"
    public static let allowOnce = "Allow Once"
    public static let deny = "Deny"
    public static let confirm = "Confirm"
    public static let cancel = "Cancel"
    public static let production = "Production"
    public static let confirmTitle = "Allow this run once?"
    public static let allowFootnote = "Allows this one run. The bouncer still checks the command."
    public static let sent = "Sent. Waiting for the Mac to confirm."
    public static let expired = "Expired. Nothing was allowed."
    public static let unavailable = "This run is no longer available"
    public static let redacted = "Raise your wrist to see this run."
    public static let notOnWrist = "Allow Once needs this watch unlocked on your wrist. Nothing was sent."
    public static let needsWrist = "Allow Once needs this watch unlocked on your wrist."
    public static let connectAgain = "Allow Once is off: connect this watch again."
    public static let changed = "This run changed. Nothing was sent."
    /// The reason of the check of the wrist (not shown on watchOS, but not empty).
    public static let wristReason = "Allow one run"
    public static let handoffSent = "Open Apassy on your iPhone to see this question. Nothing was answered here."
    public static let handoffUnavailable = "Open on iPhone isn't available here."

    public static func mac(_ run: WatchRun) -> String { WatchRequestText.escaped(run.askerName) }

    /// "<agent> asks to run a command", or "A question from <Mac>" without a readable card.
    public static func title(_ run: WatchRun) -> String {
        guard let agent = run.agent, !agent.isEmpty else { return "A question from \(mac(run))" }
        return "\(WatchRequestText.escaped(agent)) asks to run a command"
    }

    public static func onMac(_ run: WatchRun) -> String { "on \(mac(run))" }

    public static func askedOn(_ run: WatchRun) -> String { "Asked on \(mac(run))" }

    /// The time when it expires, as a static time (no countdown).
    public static func until(_ run: WatchRun) -> String { "Until \(WatchRequestText.time(run.expiresAt))" }

    public static func notConfirmed(_ run: WatchRun) -> String { "Not confirmed. Check on \(mac(run))." }

    public static func ended(_ run: WatchRun) -> String { "Not confirmed. Check on \(mac(run))." }

    /// No signed policy: an old Mac or relay, or an extension that failed a check.
    public static func noPolicy(_ run: WatchRun) -> String {
        "Answer this run on your iPhone or on \(mac(run))."
    }

    /// The Mac allows Deny only for this run.
    public static func denyOnly(_ run: WatchRun) -> String {
        "Allow Once is off for this run. Deny here, or review on your iPhone or \(mac(run))."
    }

    public static func handoffUnreachable(_ run: WatchRun) -> String {
        "Your iPhone can't be reached. The question stays open on \(mac(run))."
    }

    /// The environment of an item as text, never as a color alone.
    public static func environment(_ item: QuestionInfo.Item) -> String {
        if item.unconfirmed { return "Environment not confirmed" }
        return item.production ? "Production" : "Development"
    }

    /// The status of a row: "Until <time>", or how it ended.
    public static func rowStatus(_ run: WatchRun, at date: Date) -> String {
        if let receipt = run.receipt {
            return WatchRunRules.result(of: receipt).headline
        }
        if run.problem != nil { return "Can't read this question" }
        if WatchRunRules.isExpired(run, at: date) { return "Expired" }
        if run.state != "open" { return "Not confirmed" }
        return until(run)
    }

    /// One VoiceOver sentence for a row.
    public static func rowAccessibility(_ run: WatchRun, at date: Date) -> String {
        let status = rowStatus(run, at: date)
        let lowered = status.prefix(1).lowercased() + status.dropFirst()
        let production = run.production == true ? ", Production" : ""
        return "\(title(run)) \(onMac(run))\(production), \(lowered)"
    }
}
