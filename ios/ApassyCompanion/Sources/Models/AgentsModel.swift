import ApassyCompanionKit
import ApassyVaultKit
import Foundation
import Observation

/// One agent as a feed shows it: the agent, its Mac, and the vault of that Mac.
struct AgentEntry: Equatable, Identifiable {
    let vaultID: String
    let vaultName: String
    let teamID: String
    /// The vault holds the row of this iPhone: it can send actions.
    let registered: Bool
    /// The row has an answer key: it can send the removals that need Face ID.
    let answerKey: Bool
    let mac: FeedMac
    /// The Mac as the screens name it (`AgentSection.macLabel`). An action signs `mac.name`.
    let macLabel: String
    let agent: FeedAgent

    var id: String { Self.id(vaultID: vaultID, mac: mac.device, agent: agent.id) }

    static func id(vaultID: String, mac: String, agent: String) -> String { "\(vaultID)/\(mac)/\(agent)" }
}

/// The agents of one Mac in one vault: a section of the list.
struct AgentSection: Equatable, Identifiable {
    let vaultID: String
    let vaultName: String
    let mac: FeedMac
    /// "Mac mini", or "Mac mini (device 5)" when the vault has two Macs of that name.
    let macLabel: String
    /// "Mac mini", or "Work · Mac mini" when the list has the Macs of two vaults or more.
    let title: String
    let agents: [AgentEntry]

    var id: String { "\(vaultID)/\(mac.device)" }
}

/// The reports of the Macs of one vault. Each Mac counts its own decisions, at its own time, so
/// nothing here adds the numbers of two reports.
struct AgentVaultReports: Equatable, Identifiable {
    let vaultID: String
    let vaultName: String
    /// Why this iPhone could not look for newer reports of this vault. It is about the way from
    /// this iPhone to the relay now, and says nothing about a Mac or the age of its report.
    let problem: String?
    let macs: [AgentSection]

    var id: String { vaultID }
}

/// The report of a Mac by the time the Mac made it (`generated_at`). It is not whether the Mac is
/// online: the feed has no signal for that.
enum AgentReportState: Equatable {
    /// No report of this Mac opened on this iPhone: there are no numbers, not zeros.
    case missing
    /// A report without its time.
    case undated
    case current(Date)
    /// More than 24 hours old: read only.
    case outdated(Date)

    static let outdatedAfter: TimeInterval = 24 * 60 * 60

    /// `stale` is from the last read of the list. A report also gets old while the list shows, so
    /// its age counts too.
    init(_ mac: FeedMac, now: Date) {
        guard let at = mac.generatedAt else {
            self = mac.seq == nil ? .missing : .undated
            return
        }
        let date = Date(timeIntervalSince1970: TimeInterval(at))
        let old = mac.stale || now.timeIntervalSince(date) > Self.outdatedAfter
        self = old ? .outdated(date) : .current(date)
    }

    var isOutdated: Bool {
        if case .outdated = self { return true }
        return false
    }

    /// When the Mac made the report.
    var date: Date? {
        switch self {
        case .missing, .undated: nil
        case .current(let date), .outdated(let date): date
        }
    }
}

/// What reading the keys of a vault that is not selected again gave (`AgentKeys.read`).
enum AgentKeysRead: Equatable {
    /// The core read them from the vault.
    case read
    /// Face ID was cancelled, or Apassy locked meanwhile: nothing happened.
    case cancelled
    /// They were not read; the text says why and what to do.
    case failed(String)
}

/// Reads the keys of a vault that is not selected again, with Face ID and its stored passphrase
/// (`QuestionsModel.readKeys`), so that its feeds can be acted on (contract ios-core-v1 section
/// 5.12, `can_act`).
struct AgentKeys {
    /// Whether the keys of the vault can be read so: its passphrase is stored behind Face ID.
    var canRead: @MainActor (_ vaultID: String) -> Bool
    /// Read them, with a Face ID prompt that says `reason`.
    var read: @MainActor (_ vaultID: String, _ vaultName: String, _ reason: String) async -> AgentKeysRead

    /// No vault that is not selected can be read again: "Select <vault>…".
    static let none = AgentKeys(canRead: { _ in false }, read: { _, _, _ in .cancelled })
}

/// The Agents tab on the relay feed (contract relay-feed-v1; ios-core-v1 section 5.12): the agents
/// that each Mac publishes for each unlocked vault, read with `feed_list` and followed with the
/// long poll `feed_wait` while the tab shows, and the removal of an exception of an agent.
///
/// The feed holds no secret: credentials are named by their title only. A removal that gives the
/// agent authority back (`never`, `always_ask`) is signed by the answer key of the vault's own
/// questions team after Face ID; the core signs the removal of an `only` item. No key of another
/// team ever signs.
@MainActor
@Observable
final class AgentsModel {
    enum Phase: Equatable {
        case loading
        /// No Mac publishes its agents to this iPhone yet (or the core or the relay cannot carry
        /// them): the tab says where the agents are (`AgentsReach`).
        case noFeed
        /// At least one Mac of an unlocked vault: its agents, or why they do not show.
        case ready
        /// The vault is locked: nothing shows until it opens.
        case locked
        case failed(String)
    }

    /// A removal of an exception while it runs and after it ended.
    enum Removal: Equatable {
        /// Face ID, the relay, or the Mac: what it waits for now.
        case working(String)
        /// The Mac applied it: "Block lifted on Mac mini."
        case removed(String)
        /// Nothing was removed; the text says why and what to do.
        case failed(String)
    }

    private(set) var phase = Phase.loading
    private(set) var vaults: [FeedVault] = []
    /// A problem while the list shows (a failed refresh), for a line under it.
    private(set) var notice: String?
    private(set) var removals: [FeedRemoval: Removal] = [:]

    @ObservationIgnored private let service: any VaultService
    @ObservationIgnored private let signers: any AnswerSigners
    /// The answer key that the row of this iPhone holds in `team` for the vault (from the
    /// questions), so that the signer of that row signs; nil when it is not known.
    @ObservationIgnored private let registeredKey: @MainActor (_ vaultID: String, _ team: String) -> Data?
    /// Whether a vault belongs to the Apassy Connect account: its texts name no relay.
    @ObservationIgnored var isManaged: @MainActor (_ vaultID: String) -> Bool = { _ in false }
    /// Reads the keys of a vault that is not selected again before a removal on its Macs.
    @ObservationIgnored private let keys: AgentKeys
    @ObservationIgnored private let now: @MainActor () -> Date
    @ObservationIgnored private let retryInterval: Duration
    /// The long poll of `feed_action_wait` (0 to 25 s).
    @ObservationIgnored private let actionWait: Int
    /// Counts the locks and the leaves of the app: work of an earlier one stops.
    @ObservationIgnored private var generation = 0
    /// The service has no feed calls (an older core): the tab stays on `AgentsReach`.
    @ObservationIgnored private var unsupported = false
    /// A screen follows the feeds now (`watch`).
    @ObservationIgnored private var isWatching = false
    /// The exceptions that a Mac applied a removal of, with the `seq` of the feed that showed them:
    /// hidden until that Mac sends another feed.
    @ObservationIgnored private var hidden: [FeedRemoval: UInt64?] = [:]

    init(
        service: any VaultService, signers: any AnswerSigners,
        registeredKey: @escaping @MainActor (_ vaultID: String, _ team: String) -> Data? = { _, _ in nil },
        keys: AgentKeys = .none, now: @escaping @MainActor () -> Date = { Date() },
        retryInterval: Duration = .seconds(2),
        actionWait: Int = 25
    ) {
        self.service = service
        self.signers = signers
        self.registeredKey = registeredKey
        self.keys = keys
        self.now = now
        self.retryInterval = retryInterval
        self.actionWait = actionWait
    }

    /// What the tab shows.
    enum Screen: Equatable {
        case loading
        /// The honest screen of `AgentsReach`: where the agents are, and the one action that helps.
        case reach
        case list
        case failed(String)
    }

    var screen: Screen {
        switch phase {
        case .loading: .loading
        // Locked: the tabs show only once the vault is open, so this is the moment of a resume.
        case .noFeed, .locked: .reach
        case .ready: .list
        case .failed(let message): .failed(message)
        }
    }

    // MARK: The list

    /// Whether the sections name their vault: the Macs of two vaults or more show.
    var namesVaults: Bool { vaults.filter { !$0.macs.isEmpty }.count >= 2 }

    /// The agents by Mac, and by vault when there are two or more, in the order of the core.
    var sections: [AgentSection] {
        let names = namesVaults
        return vaults.flatMap { vault in
            vault.macs.map { mac in
                let label = AgentsText.macLabel(mac, among: vault.macs)
                return AgentSection(
                    vaultID: vault.vaultID, vaultName: vault.vaultName, mac: mac, macLabel: label,
                    title: names ? "\(vault.vaultName) · \(label)" : label,
                    agents: mac.agents.map { agent in
                        AgentEntry(
                            vaultID: vault.vaultID, vaultName: vault.vaultName, teamID: vault.teamID,
                            registered: vault.registered, answerKey: vault.answerKey, mac: mac,
                            macLabel: label, agent: visible(agent, vaultID: vault.vaultID, mac: mac))
                    })
            }
        }
    }

    /// The Macs by vault, in the order of the core. A vault without a Mac stays in the list: its
    /// reports are missing, or this iPhone could not read them.
    var reports: [AgentVaultReports] {
        let all = sections
        return vaults.map { vault in
            AgentVaultReports(
                vaultID: vault.vaultID, vaultName: vault.vaultName,
                problem: AgentsText.vaultProblem(vault, managed: isManaged(vault.vaultID)),
                macs: all.filter { $0.vaultID == vault.vaultID })
        }
    }

    /// The Mac with this ID (`AgentSection.id`), as the list shows it now.
    func section(_ id: String) -> AgentSection? { sections.first { $0.id == id } }

    /// The agent with this ID (`AgentEntry.id`), as the list shows it now.
    func entry(_ id: String) -> AgentEntry? {
        for section in sections {
            if let entry = section.agents.first(where: { $0.id == id }) { return entry }
        }
        return nil
    }

    /// All listed agents, including revoked and stale reports. This is not live connectivity.
    var agentCount: Int { sections.flatMap(\.agents).count }

    /// The agent without the exceptions whose removal its Mac applied, until that Mac reports again.
    private func visible(_ agent: FeedAgent, vaultID: String, mac: FeedMac) -> FeedAgent {
        guard !hidden.isEmpty else { return agent }
        var agent = agent
        agent.exceptions.removeAll { exception in
            guard let removal = Self.removal(exception, vaultID: vaultID, mac: mac.device, agent: agent.id),
                let seq = hidden[removal]
            else { return false }
            return seq == mac.seq
        }
        return agent
    }

    /// Read the feeds of every unlocked vault.
    func refresh() async {
        guard !unsupported else {
            phase = .noFeed
            return
        }
        let started = generation
        do {
            let list = try await service.feedList()
            // A lock while the list was read: its agents must not show again.
            guard started == generation else { return }
            vaults = list.vaults
            notice = nil
            phase = vaults.contains { !$0.macs.isEmpty } ? .ready : .noFeed
            forgetHidden()
        } catch let error as VaultError where error.code == .locked {
            guard started == generation else { return }
            showLocked()
        } catch let error as VaultError where error.code == .unsupported || error.code == .feedUnavailable {
            guard started == generation else { return }
            if error.code == .unsupported { unsupported = true }
            vaults = []
            phase = .noFeed
        } catch {
            guard started == generation else { return }
            if case .ready = phase {
                notice = error.localizedDescription
            } else {
                phase = .failed(error.localizedDescription)
            }
        }
    }

    /// A hidden exception shows again once its Mac sent another feed, or left the list.
    private func forgetHidden() {
        hidden = hidden.filter { removal, seq in
            vaults.first { $0.vaultID == removal.vaultID }?.macs.first { $0.device == removal.macDevice }?.seq == seq
        }
    }

    /// The pause after a poll that answered at once (relay-feed-v1 section 10.10): 5 s at
    /// first, then twice the last, up to 60 s; the sleep adds ±20 % jitter. Scaled by
    /// `retryInterval` (2 s in the app), so tests stay fast.
    private func backOff(after last: Duration?) -> Duration {
        let first = retryInterval * 5 / 2
        let most = retryInterval * 30
        guard let last else { return first }
        return min(last * 2, most)
    }

    /// Read the list, then follow it with the long poll while the task runs: the Agents tab or an
    /// agent page is on the screen (contract section 5.12).
    ///
    /// One long poll serves every screen of this model: Agent Access in Settings can open over the
    /// Agents tab, and a poll of a screen that closed can still run. A later call waits for its turn
    /// and asks the relay nothing until then; the list that the first one reads shows on both.
    func watch() async {
        while isWatching {
            try? await Task.sleep(for: retryInterval)
            if Task.isCancelled { return }
        }
        isWatching = true
        defer { isWatching = false }
        await refresh()
        var early: Duration?
        while !Task.isCancelled {
            let waits = phase == .ready || (phase == .noFeed && !vaults.isEmpty)
            guard waits, !unsupported else {
                // Locked: the vault opens soon after the owner returns. No Mac: look again now
                // and then, without a poll that would answer at once.
                let pause: Duration =
                    switch phase {
                    case .locked, .loading: retryInterval
                    default: unsupported ? .seconds(3600) : .seconds(30)
                    }
                try? await Task.sleep(for: pause)
                if Task.isCancelled { return }
                await refresh()
                continue
            }
            let started = ContinuousClock.now
            do {
                if try await service.feedWait(timeout: 25) {
                    early = nil
                    await refresh()
                } else if ContinuousClock.now - started < .seconds(1) {
                    // A poll that answers at once (a vault without a team, or a relay with no
                    // free seat): back off, relay-feed-v1 section 10.10.
                    let pause = backOff(after: early)
                    early = pause
                    try? await Task.sleep(for: pause * Double.random(in: 0.8...1.2))
                } else {
                    early = nil
                }
            } catch {
                if Task.isCancelled { return }
                try? await Task.sleep(for: retryInterval)
                await refresh()
            }
        }
    }

    // MARK: The lock

    /// The vault locks: the core drops the feeds of every vault, and so does the tab.
    func vaultDidLock() {
        generation += 1
        removals = [:]
        hidden = [:]
        showLocked()
    }

    /// The app leaves the screen: the core suspends and drops the actions it posted, so a removal
    /// that waits for its Mac ends here, honestly.
    func vaultWillLeave() {
        generation += 1
        for (removal, state) in removals {
            guard case .working = state else { continue }
            removals[removal] = .failed(
                "Apassy closed before the Mac answered. Pull to refresh to see whether the rule is still there.")
        }
    }

    /// The vault opened again (an unlock or a resume).
    func vaultDidOpen() {
        Task { await refresh() }
    }

    private func showLocked() {
        vaults = []
        notice = nil
        phase = .locked
    }

    // MARK: Removing an exception

    /// The removal of `exception` as the feed of `entry` shows it, with the `seq` of that feed;
    /// nil for a deleted credential.
    func removal(of exception: FeedException, in entry: AgentEntry) -> FeedRemoval? {
        Self.removal(
            exception, vaultID: entry.vaultID, mac: entry.mac.device, agent: entry.agent.id, seq: entry.mac.seq)
    }

    private static func removal(
        _ exception: FeedException, vaultID: String, mac: String, agent: String, seq: UInt64? = nil
    ) -> FeedRemoval? {
        guard let item = exception.item else { return nil }
        return FeedRemoval(
            vaultID: vaultID, macDevice: mac, agent: agent, item: item, kind: exception.kind,
            createdAt: exception.createdAt, feedSeq: seq)
    }

    /// Why `exception` offers no "Remove" now, or nil when it does.
    func removalBlock(of exception: FeedException, in entry: AgentEntry) -> String? {
        if exception.item == nil { return "The credential was deleted on the Mac." }
        if entry.mac.stale || AgentReportState(entry.mac, now: now()).isOutdated {
            return "You can change this when \(entry.mac.name) reports again."
        }
        if entry.agent.revoked { return "This agent is disconnected." }
        // Apassy on that Mac is older than the names in an action (0.5.2): it takes no removal
        // that gives authority back from this iPhone.
        if exception.kind.needsFaceID, !entry.mac.checksNames { return AgentsText.updateMac(entry.mac.name) }
        // A vault that is not selected holds a copy of its keys from its last unlock: this list
        // came after it, perhaps from a Mac removed since (the core refuses it too). With its
        // passphrase behind Face ID, "Remove" reads them again first (`removeTapped`).
        if !entry.mac.canAct, !keys.canRead(entry.vaultID) { return AgentsText.selectVaultNote(entry.vaultName) }
        if !entry.registered {
            return "This iPhone can change rules once the vault has synced from the Mac that confirmed it."
        }
        if exception.kind.needsFaceID, !entry.answerKey {
            return "Connect this iPhone again on a Mac to use Face ID here."
        }
        return nil
    }

    /// Whether a removal of `exception` runs now.
    func isRemoving(_ exception: FeedException, in entry: AgentEntry) -> Bool {
        guard let removal = removal(of: exception, in: entry), case .working = removals[removal] else { return false }
        return true
    }

    /// The results of the removals of `entry` that ended, for the lines under its exceptions.
    func results(of entry: AgentEntry) -> [(removal: FeedRemoval, state: Removal)] {
        removals
            .filter {
                $0.key.vaultID == entry.vaultID && $0.key.macDevice == entry.mac.device
                    && $0.key.agent == entry.agent.id
            }
            .map { (removal: $0.key, state: $0.value) }
            .sorted { $0.removal.item < $1.removal.item }
    }

    /// "Remove" of `exception` in `entry`: whether its confirmation shows. When the core cannot
    /// act on this feed (`can_act: false`, a vault that is not selected), the keys of the vault are
    /// read again first with Face ID, then the list; the confirmation shows only when the core now
    /// can act on it. Nothing is prepared or signed here.
    func removeTapped(_ exception: FeedException, in entry: AgentEntry) async -> Bool {
        guard let removal = removal(of: exception, in: entry), removalBlock(of: exception, in: entry) == nil else {
            return false
        }
        if case .working = removals[removal] { return false }
        if entry.mac.canAct { return true }
        let started = generation
        removals[removal] = .working("Unlocking \(entry.vaultName)…")
        let read = await keys.read(entry.vaultID, entry.vaultName, AgentsText.readKeysReason(entry.vaultName))
        guard started == generation else { return false }
        switch read {
        case .cancelled:
            removals[removal] = nil
            return false
        case .failed(let text):
            removals[removal] = .failed(text)
            return false
        case .read:
            break
        }
        await refresh()
        guard started == generation else { return false }
        guard let fresh = self.entry(entry.id), fresh.mac.canAct, fresh.agent.exceptions.contains(exception) else {
            removals[removal] = .failed(AgentsText.listChanged(entry.mac.name))
            return false
        }
        removals[removal] = nil
        return true
    }

    /// Remove `exception` of `entry` on its Mac: the action string of the core; for a kind that
    /// gives authority back, Face ID and the answer key of the vault's team; the post; then the
    /// outcome that the Mac settles. The owner confirmed it before, and `entry` is the list as the
    /// confirmation showed it: the core refuses the string for another feed of that Mac, and
    /// nothing is sent when the names that the string signs are not the ones shown. A feed that
    /// the core cannot act on sends nothing: `removeTapped` reads the keys again first.
    func remove(_ exception: FeedException, in entry: AgentEntry) async {
        guard let removal = removal(of: exception, in: entry), removalBlock(of: exception, in: entry) == nil,
            entry.mac.canAct
        else {
            return
        }
        if case .working = removals[removal] { return }
        let mac = entry.mac.name
        let started = generation
        removals[removal] = .working("Removing…")
        do {
            let prepared = try await service.feedActionString(removal, actionID: nil, time: nil)
            guard started == generation else { return }
            // The string must be of this vault and its team: no other team's key signs it.
            guard prepared.vaultID == removal.vaultID, !entry.teamID.isEmpty, prepared.teamID == entry.teamID else {
                throw VaultError(.invalidInput, "This action is not for the team of this vault, so nothing was sent.")
            }
            // The names that the Mac checks are the ones the owner confirmed, byte for byte.
            guard prepared.agentName == entry.agent.name, prepared.macName == entry.mac.name,
                prepared.credentialName == AgentsText.shownName(exception)
            else {
                removals[removal] = .failed(AgentsText.listChanged(mac))
                await refresh()
                return
            }
            var signature: Data?
            if prepared.needsFaceID || removal.kind.needsFaceID {
                signature = try await sign(prepared, vaultID: removal.vaultID, agent: entry.agent.name)
                guard started == generation else { return }
            }
            let sent = try await post(removal, prepared, signature, started: started)
            guard started == generation else { return }
            removals[removal] = .working("Waiting for \(mac)…")
            let outcome = try await settle(sent, vaultID: removal.vaultID, started: started)
            guard started == generation else { return }
            removals[removal] = Self.result(of: outcome, kind: removal.kind, mac: mac)
            // Hidden in the feed shown now (a newer one may have come during Face ID), until the
            // Mac sends its next one.
            if outcome.outcome == .applied, outcome.verified {
                let seq: UInt64? = shownSeq(of: removal) ?? entry.mac.seq
                hidden[removal] = .some(seq)
            }
        } catch is CancellationError {
            if started == generation { removals[removal] = nil }
            return
        } catch CompanionKeyError.cancelled {
            if started == generation { removals[removal] = nil }
            return
        } catch CompanionKeyError.biometryChanged {
            guard started == generation else { return }
            removals[removal] = .failed(
                "Face ID changed on this iPhone, so Apassy made a new answer key. On a Mac, remove this iPhone in Settings › Devices, then connect it again. Change the rule on the Mac for now."
            )
            // A new key for this team only: the rows of the other vaults keep theirs.
            _ = try? signers.renew(team: entry.teamID)
            return
        } catch let error as VaultError {
            guard started == generation else { return }
            removals[removal] = .failed(Self.message(for: error, mac: mac))
        } catch {
            guard started == generation else { return }
            removals[removal] = .failed(error.localizedDescription)
        }
        await refresh()
    }

    /// The `seq` of the feed of the Mac of `removal` that the list holds now.
    private func shownSeq(of removal: FeedRemoval) -> UInt64? {
        vaults.first { $0.vaultID == removal.vaultID }?.macs.first { $0.device == removal.macDevice }?.seq
    }

    /// Clear the line of an ended removal.
    func dismissResult(_ removal: FeedRemoval) {
        if case .working = removals[removal] { return }
        removals[removal] = nil
    }

    /// Sign the action string with the answer key of the team of `prepared` after Face ID, with the
    /// core's reason. The row's registered key, when known, must be that key.
    private func sign(_ prepared: PreparedFeedAction, vaultID: String, agent: String) async throws -> Data {
        let registered = registeredKey(vaultID, prepared.teamID)
        guard let signer = signers.signer(team: prepared.teamID, registered: registered) else {
            throw VaultError(.notRegistered, QuestionsModel.noKeyText)
        }
        if let registered, try signer.publicKey() != registered {
            throw VaultError(.notRegistered, QuestionsModel.keyChangedText)
        }
        let reason = prepared.faceIDReason.isEmpty ? Self.faceIDReason(agent: agent) : prepared.faceIDReason
        return try await signer.sign(Data(prepared.actionString.utf8), reason: reason)
    }

    /// The reason of the Face ID prompt when the core gives none (contract section 5.12).
    static func faceIDReason(agent: String) -> String {
        let cleaned = String(
            String.UnicodeScalarView(
                agent.unicodeScalars.filter { !CharacterSet.controlCharacters.contains($0) && $0 != "\"" }))
        return "remove an exception of agent \"\(cleaned.prefix(40))\""
    }

    /// Post, and post again after a network failure while the time of the action is younger than
    /// 55 s; the same `action_id`, `time`, and signature, so the relay takes it once.
    private func post(_ removal: FeedRemoval, _ prepared: PreparedFeedAction, _ signature: Data?, started: Int)
        async throws -> SentFeedAction
    {
        while true {
            do {
                return try await service.feedAction(
                    removal, actionID: prepared.actionID, time: prepared.time, signature: signature)
            } catch let error as VaultError
                where error.code == .relayUnreachable
                && Int64(now().timeIntervalSince1970) - prepared.time < 55 && started == generation
            {
                try await Task.sleep(for: retryInterval)
            }
        }
    }

    /// Wait for the Mac to settle the action. The core says `expired` once it is open past its end.
    private func settle(_ sent: SentFeedAction, vaultID: String, started: Int) async throws -> FeedActionOutcome {
        var early: Duration?
        while true {
            guard started == generation, !Task.isCancelled else { throw CancellationError() }
            let asked = ContinuousClock.now
            do {
                let outcome = try await service.feedActionWait(
                    actionID: sent.actionID, vaultID: vaultID, timeout: actionWait)
                if outcome.outcome != .pending { return outcome }
                if let end = sent.expiresAt, Int64(now().timeIntervalSince1970) > end + 60 {
                    return FeedActionOutcome(actionID: sent.actionID, outcome: .expired, verified: false)
                }
                if ContinuousClock.now - asked < .seconds(1) {
                    let pause = backOff(after: early)
                    early = pause
                    try await Task.sleep(for: pause * Double.random(in: 0.8...1.2))
                } else {
                    early = nil
                }
            } catch let error as VaultError where error.code == .relayUnreachable || error.code == .rateLimited {
                try await Task.sleep(for: retryInterval)
            }
        }
    }

    /// What the owner reads after the Mac settled.
    static func result(of outcome: FeedActionOutcome, kind: FeedExceptionKind, mac: String) -> Removal {
        // A settle that does not open is the relay's word only. The one a Mac sends so is a
        // refusal; it never shows as removed or as changed, and the row stays.
        if !outcome.verified, [.applied, .refused, .stale].contains(outcome.outcome) {
            return .failed(AgentsText.unverifiedSettle(mac: mac))
        }
        switch outcome.outcome {
        case .applied:
            return .removed(AgentsText.removed(kind, mac: mac))
        case .refused:
            // A Mac of 0.5.2 takes no action that signs the names (relay-feed-v1 section 14.2).
            if outcome.reason == AgentsText.oldMacReason { return .failed(AgentsText.updateMac(mac)) }
            let reason = outcome.reason?.trimmingCharacters(in: .whitespacesAndNewlines.union(.init(charactersIn: ".")))
            if let reason, !reason.isEmpty { return .failed("\(mac) refused it: \(reason).") }
            return .failed("\(mac) refused it.")
        case .stale:
            return .failed("\(mac) did not accept it: the rule changed. Pull to refresh.")
        case .expired, .pending:
            return .failed("\(mac) did not answer. It may be asleep or locked.")
        }
    }

    static func message(for error: VaultError, mac: String) -> String {
        switch error.code {
        case .notFound: AgentsText.listChanged(mac)
        case .staleAction: "This took too long, so nothing was sent. Try again."
        case .staleFeed: "\(mac) has not reported for a day. Try again when it reports."
        case .notRouted: "\(mac) does not take actions from this iPhone."
        case .removed: "This iPhone was removed from this vault on a Mac."
        case .locked: "Apassy locked before \(mac) answered. Unlock, then pull to refresh."
        default: error.message
        }
    }
}

// MARK: - Text

/// The words of the Agents tab, kept here so the tests read them.
enum AgentsText {
    /// "No uses this week", "1 use this week", "54 uses this week".
    static func uses(_ count: UInt64) -> String {
        switch count {
        case 0: "No uses this week"
        case 1: "1 use this week"
        default: "\(count) uses this week"
        }
    }

    /// The second line of a row: "Mac mini · 54 uses this week".
    static func subtitle(_ entry: AgentEntry) -> String {
        if entry.agent.revoked { return "\(entry.macLabel) · Disconnected" }
        return "\(entry.macLabel) · \(uses(entry.agent.usesThisWeek))"
    }

    // MARK: The report of a Mac

    /// The name of a Mac, with its device number when another Mac of the vault has the same name.
    static func macLabel(_ mac: FeedMac, among macs: [FeedMac]) -> String {
        guard macs.filter({ $0.name == mac.name }).count > 1, let number = mac.relayDeviceID else { return mac.name }
        return "\(mac.name) (device \(number))"
    }

    /// "Report created today, 09:39", or why there is no report. A report that came and did not
    /// open is not "not received".
    static func created(_ mac: FeedMac, now: Date, calendar: Calendar = .current) -> String {
        let state = AgentReportState(mac, now: now)
        guard let date = state.date else {
            if state == .undated { return "Report date unknown" }
            return mac.problem == nil ? "No report received" : "Report could not be opened"
        }
        return "Report created \(moment(date, now: now, calendar: calendar))"
    }

    /// "today, 09:39", "yesterday, 17:14", "18 Dec, 17:14". A time ahead of this iPhone's clock is now.
    static func moment(_ date: Date, now: Date, calendar: Calendar = .current) -> String {
        let date = min(date, now)
        let time = date.formatted(
            Date.FormatStyle(
                date: .omitted, time: .shortened, locale: calendar.locale ?? .current, calendar: calendar,
                timeZone: calendar.timeZone))
        return "\(dayName(date, now: now, calendar: calendar)), \(time)"
    }

    private static func dayName(_ date: Date, now: Date, calendar: Calendar) -> String {
        if calendar.isDate(date, inSameDayAs: now) { return "today" }
        if let before = calendar.date(byAdding: .day, value: -1, to: now), calendar.isDate(date, inSameDayAs: before) {
            return "yesterday"
        }
        return day(date, now: now, calendar: calendar)
    }

    /// "18 Dec", with the year when it is not this year.
    private static func day(_ date: Date, now: Date, calendar: Calendar) -> String {
        let style = Date.FormatStyle(
            locale: calendar.locale ?? .current, calendar: calendar, timeZone: calendar.timeZone
        ).day().month(.abbreviated)
        let sameYear = calendar.component(.year, from: date) == calendar.component(.year, from: now)
        return date.formatted(sameYear ? style : style.year())
    }

    /// The full time of a report with its time zone, for VoiceOver.
    static func spokenDate(_ date: Date) -> String {
        date.formatted(.dateTime.weekday(.wide).day().month(.wide).year().hour().minute().timeZone())
    }

    /// The 7 days that the numbers of a report cover: they end when the Mac made it.
    static func period(_ state: AgentReportState, now: Date, calendar: Calendar = .current) -> String {
        switch state {
        case .missing: "No report"
        case .undated: "7 days before the report"
        case .current: "Last 7 days"
        case .outdated(let date): "7 days to \(day(date, now: now, calendar: calendar))"
        }
    }

    /// "4 agents". A report that was cut to fit can leave agents out.
    static func agents(_ mac: FeedMac) -> String {
        let count = mac.agents.count
        let words = count == 1 ? "1 agent" : "\(count) agents"
        return mac.truncated ? "At least \(words)" : words
    }

    /// "1 run", "50 runs".
    static func runs(_ count: UInt64) -> String { count == 1 ? "1 run" : "\(count) runs" }

    /// "5 asked you · 2 not allowed": parts of the runs that can overlap, so they are no sum.
    static func runParts(_ day: FeedAgentDay) -> String {
        let asked = "\(day.asked) asked you"
        return day.notAllowed == 0 ? asked : "\(asked) · \(day.notAllowed) not allowed"
    }

    /// The count at the end of an agent's row: its runs, or its uses when the report has no runs of
    /// it. The unit is always named. Nil for a disconnected agent without a run.
    static func rowCount(_ agent: FeedAgent) -> String? {
        if let totals = agent.runTotals, totals.runs > 0 { return runs(totals.runs) }
        return agent.revoked ? nil : shortUses(agent.usesThisWeek)
    }

    /// Whether the report has neither a use nor a run of the agent.
    static func isUnused(_ agent: FeedAgent) -> Bool {
        agent.usesThisWeek == 0 && (agent.runTotals?.runs ?? 0) == 0
    }

    /// What the agent can use, by its rules in the report: "All credentials except 1 · Always asks for 2".
    /// Access that the owner granted on the Mac is not in the report, so a list of chosen credentials
    /// is "listed", never the whole number.
    static func access(_ agent: FeedAgent) -> String {
        if agent.revoked { return "Disconnected" }
        func items(_ kind: FeedExceptionKind) -> Set<String> {
            Set(agent.exceptions.filter { $0.kind == kind }.compactMap(\.item))
        }
        let never = items(.never)
        let asks = items(.alwaysAsk).subtracting(never).count
        let access: String
        if agent.restricted {
            let listed = items(.only).subtracting(never).count
            access = listed == 0 ? "Only chosen credentials" : "Only chosen credentials (\(listed) listed)"
        } else {
            access = never.isEmpty ? "All credentials" : "All credentials except \(never.count)"
        }
        return asks == 0 ? access : "\(access) · Always asks for \(asks)"
    }

    /// The credentials that the page of a restricted agent lists: a "Never" wins over the list.
    static func listed(_ agent: FeedAgent) -> [FeedException] {
        let never = Set(agent.exceptions.filter { $0.kind == .never }.compactMap(\.item))
        return agent.exceptions.filter { exception in
            exception.kind == .only && !(exception.item.map(never.contains) ?? false)
        }
    }

    /// "Every credential in Personal", without the ones that the rules below it block.
    static func everyCredential(_ entry: AgentEntry) -> String {
        let blocks = entry.agent.exceptions.contains { $0.kind == .never && $0.item != nil }
        return "Every credential in \(entry.vaultName)" + (blocks ? ", except those with “Never” below" : "")
    }

    /// The counts of a current report, one line for each base; none for an old one, whose page has
    /// them with their dates.
    static func reportCounts(_ mac: FeedMac, now: Date) -> [String] {
        let state = AgentReportState(mac, now: now)
        guard state != .missing, !state.isOutdated else { return [] }
        var parts: [String] = []
        if let week = mac.week { parts = ["\(week.automatic) automatic", "\(week.byYou) by you"] }
        parts.append(agents(mac))
        var lines = [parts.joined(separator: " · ")]
        // Of another base than the counts above: runs only, also those that were not allowed.
        if let totals = mac.week?.runTotals { lines.append("\(runs(totals.runs)) · \(totals.asked) asked you") }
        return lines
    }

    /// The link to the report of a Mac for VoiceOver: several Macs have the same row.
    static func reportLabel(_ section: AgentSection, now: Date) -> String {
        var parts = ["Mac report", section.macLabel, section.vaultName]
        if AgentReportState(section.mac, now: now).isOutdated { parts.append("Outdated") }
        return (parts + reportCounts(section.mac, now: now)).joined(separator: ", ")
    }

    /// "54 uses", or a dash for an agent that the Mac reports without a use.
    static func shortUses(_ count: UInt64) -> String {
        switch count {
        case 0: "—"
        case 1: "1 use"
        default: "\(count) uses"
        }
    }

    /// An agent for VoiceOver. The uses of an old report are not "this week".
    static func rowLabel(_ entry: AgentEntry, now: Date, calendar: Calendar = .current) -> String {
        let agent = entry.agent
        let state = AgentReportState(entry.mac, now: now)
        var parts = [agent.name]
        if state.isOutdated, !agent.revoked {
            let uses = agent.usesThisWeek == 0 ? "No uses" : shortUses(agent.usesThisWeek)
            parts.append("\(entry.macLabel) · \(uses) in the \(period(state, now: now, calendar: calendar))")
        } else {
            parts.append(subtitle(entry))
        }
        if let totals = agent.runTotals, totals.runs > 0 {
            parts.append("\(runs(totals.runs)), \(totals.asked) asked you, \(totals.notAllowed) not allowed")
        }
        if !agent.projects.isEmpty { parts.append(agent.projects.joined(separator: ", ")) }
        if !agent.revoked { parts.append(access(agent)) }
        return parts.joined(separator: ", ")
    }

    /// Why this iPhone could not look for newer reports of `vault` (the codes of contract section
    /// 5.12), or nil after a read that worked.
    static func vaultProblem(_ vault: FeedVault, managed: Bool = false) -> String? {
        if vault.relayEnded { return relayEnded }
        guard let error = vault.error else { return nil }
        switch VaultError.Code(rawValue: error) {
        case .relayUnreachable:
            return "This iPhone cannot reach \(managed ? "your Mac" : "the relay"), so newer reports may be missing."
        case .feedUnavailable:
            return managed ? "Update Apassy on your Mac to get its reports." : "The relay of this vault does not carry reports."
        case .feedRate, .rateLimited:
            return "\(managed ? "Your Mac" : "The relay") asks this iPhone to wait a minute before it looks for new reports."
        case .removed: return "This iPhone was removed from this vault on a Mac."
        case .relayEnded: return relayEnded
        default: return "This iPhone could not look for new reports."
        }
    }

    private static let relayEnded =
        "New reports of this vault no longer arrive. Pair this iPhone again from Apassy on your Mac."

    /// Under every report: its time is not a connection.
    static let snapshotNote =
        "Each report shows what its Mac sent at that time. It does not show whether the Mac is online now."

    /// Under the two counts. They count different things, so the app shows no sum and no share.
    static let countsNote =
        "Automatic: allowed without asking you, by Apassy, a remembered command, or an earlier answer. The report does not say how many of these Apassy decided itself. By you: your answers, checks, and corrections."

    /// Under the days of a report.
    static let daysNote =
        "Runs that agents asked for, allowed or not, by the calendar days of the Mac. Asked you: those that waited for your answer."

    /// Under the runs of one agent.
    static let agentRunsNote =
        "By the calendar days of the Mac. Not allowed: denied by you or by a rule, or not answered. Some of these also asked you. The report does not say which runs Apassy decided itself."

    /// In place of the days that a report does not have. No days are not zero runs.
    static let noDays = "This report has no runs by day."
    static let noAgentDays = "This report has no run counts for this agent."

    /// Under the uses of an agent, which have another unit than its runs.
    static let usesNote = "Each credential counts as one use, so one run can have several uses."

    /// Under the agents of a report that was cut to fit (relay-feed-v1 section 7.3): uses and agents
    /// can be left out, the days never.
    static func shortened(_ mac: FeedMac, label: String) -> String? {
        guard mac.truncated else { return nil }
        let text = "This report was shortened. Some uses or agents may be on \(label) only."
        return mac.week?.runTotals == nil ? text : "\(text) The runs by day still count every agent."
    }

    /// The same for the page of one agent.
    static func shortened(_ entry: AgentEntry) -> String? {
        guard entry.mac.truncated else { return nil }
        let text = "Some older uses are on the Mac only."
        return entry.agent.runTotals == nil ? text : "\(text) The runs by day are complete."
    }

    /// A day of `FeedWeek.days`, from the day of the report back. The feed does not name the time
    /// zone of the Mac, so a date of this iPhone could be the wrong one.
    static func reportDay(_ index: Int) -> String {
        switch index {
        case 0: "Report day"
        case 1: "1 day before"
        default: "\(index) days before"
        }
    }

    /// A day for VoiceOver: "Report day, 5 runs, 2 asked you".
    static func spokenDay(_ day: FeedDay, index: Int) -> String {
        "\(reportDay(index)), \(runs(day.runs)), \(day.asked) asked you"
    }

    /// A day of one agent for VoiceOver: "Report day, 5 runs, 2 asked you, 1 not allowed".
    static func spokenDay(_ day: FeedAgentDay, index: Int) -> String {
        "\(reportDay(index)), \(runs(day.runs)), \(day.asked) asked you, \(day.notAllowed) not allowed"
    }

    /// "42s", "3m 5s", "2h 10m": the median time of the owner's answers.
    static func answerTime(_ seconds: UInt64) -> String {
        if seconds < 60 { return "\(seconds)s" }
        if seconds < 3600 { return seconds % 60 == 0 ? "\(seconds / 60)m" : "\(seconds / 60)m \(seconds % 60)s" }
        let minutes = seconds % 3600 / 60
        return minutes == 0 ? "\(seconds / 3600)h" : "\(seconds / 3600)h \(minutes)m"
    }

    /// The median for VoiceOver, with whole words.
    static func spokenAnswerTime(_ seconds: UInt64) -> String {
        Duration.seconds(Int64(clamping: seconds)).formatted(
            .units(allowed: [.hours, .minutes, .seconds], width: .wide, maximumUnitCount: 2))
    }

    /// A short age: "now", "5m", "2h", "3d". A time ahead of this iPhone's clock is "now".
    static func ago(_ at: Int64, now: Date) -> String {
        let seconds = Int64(now.timeIntervalSince1970) - at
        if seconds < 60 { return "now" }
        if seconds < 3600 { return "\(seconds / 60)m" }
        if seconds < 86400 { return "\(seconds / 3600)h" }
        return "\(seconds / 86400)d"
    }

    /// "From Mac mini, 2 min ago": where and when the list was made.
    static func from(_ mac: FeedMac, now: Date) -> String {
        guard let at = mac.generatedAt else { return "From \(mac.name)" }
        let seconds = Int64(now.timeIntervalSince1970) - at
        let when: String =
            if seconds < 60 { "just now" } else if seconds < 3600 { "\(seconds / 60) min ago" } else if seconds < 86400
            { seconds / 3600 == 1 ? "1 hour ago" : "\(seconds / 3600) hours ago" } else {
                seconds / 86400 == 1 ? "1 day ago" : "\(seconds / 86400) days ago"
            }
        return "From \(mac.name), \(when)"
    }

    /// The result of a removal whose settle this iPhone could not open (contract relay-feed-v1
    /// section 9.6): never "removed".
    static func unverifiedSettle(mac: String) -> String { "Not applied, or unknown. Check the list on \(mac)." }

    /// What to do when Apassy on `mac` is too old to take a removal from this iPhone.
    static func updateMac(_ mac: String) -> String { "Update Apassy on \(mac) to remove this from the iPhone." }

    /// The reason a Mac of 0.5.2 gives for an action that signs the names: shown as `updateMac`.
    static let oldMacReason = "it has a bad form"

    /// The list of `mac` is not the one the confirmation showed, or still cannot be acted on after
    /// the keys were read again.
    static func listChanged(_ mac: String) -> String { "The list on \(mac) changed. Look at it again." }

    /// The name of the credential of `exception` that the confirmation shows and an action signs:
    /// the title on this iPhone, else the Mac's title, without the words around it.
    static func shownName(_ exception: FeedException) -> String {
        if let title = exception.title, !title.isEmpty { return title }
        return exception.itemTitle
    }

    /// Why a feed of a vault that is not selected offers no "Remove" (its keys are a copy).
    static func selectVaultNote(_ vault: String) -> String {
        "Select \(vault) on this iPhone to change the rules of its agents."
    }

    /// The reason of the Face ID that reads the keys of a vault that is not selected again.
    static func readKeysReason(_ vault: String) -> String {
        "Unlock \(vault) to change this rule"
    }

    /// The stored passphrase did not open the vault.
    static func keysNotRead(_ vault: String) -> String {
        "Face ID did not open \(vault). \(selectVaultNote(vault))"
    }

    /// The footer of "Sees" for an agent with "only these items": the list holds its `only` rows.
    static func seesFooter(mac: String) -> String {
        "Listed for this agent on \(mac). Access granted on the Mac is not shown here."
    }

    /// The line of a Mac whose feed is more than a day old (contract section 5.12).
    static func staleNote(_ mac: FeedMac) -> String {
        guard let at = mac.generatedAt else { return "\(mac.name) has not reported yet." }
        let date = Date(timeIntervalSince1970: TimeInterval(at))
        return
            "\(mac.name) has not reported since \(date.formatted(.dateTime.month(.wide).day())). Open Apassy on it to update this list."
    }

    /// The name of a credential of the feed: the title on this iPhone, else the Mac's title "not on
    /// this iPhone", or "A deleted credential".
    static func credential(item: String?, itemTitle: String, title: String?, here: Bool?) -> String {
        guard item != nil else { return "A deleted credential" }
        if let title, !title.isEmpty { return title }
        let name = itemTitle.isEmpty ? "A credential" : itemTitle
        return here == false ? "\(name) (not on this iPhone)" : name
    }

    static func credential(_ exception: FeedException) -> String {
        credential(item: exception.item, itemTitle: exception.itemTitle, title: exception.title, here: exception.here)
    }

    static func credential(_ use: FeedUse) -> String {
        credential(item: use.item, itemTitle: use.itemTitle, title: use.title, here: use.here)
    }

    /// "Never: Stripe live key".
    static func exception(_ exception: FeedException) -> String {
        "\(exception.kind.label): \(credential(exception))"
    }

    /// The button that removes a rule, by what it does for the agent.
    static func action(_ kind: FeedExceptionKind) -> String {
        switch kind {
        case .never: "Lift block"
        case .alwaysAsk: "Stop asking every time"
        case .only: "Remove access"
        }
    }

    /// "Lift block: Stripe live key", for VoiceOver.
    static func actionLabel(_ exception: FeedException) -> String {
        "\(action(exception.kind)): \(credential(exception))"
    }

    static func removed(_ kind: FeedExceptionKind, mac: String) -> String {
        switch kind {
        case .never: "Block lifted on \(mac)."
        case .alwaysAsk: "“Always ask” removed on \(mac)."
        case .only: "Access removed on \(mac)."
        }
    }

    /// The question of the confirmation, which names the agent, the credential, and the Mac.
    static func confirmTitle(_ exception: FeedException, agent: String, mac: String) -> String {
        let name = credential(exception)
        return switch exception.kind {
        case .never: "Lift the block on \(name) for \(agent) on \(mac)?"
        case .alwaysAsk: "Stop asking every time \(agent) on \(mac) uses \(name)?"
        case .only: "Remove access to \(name) from \(agent) on \(mac)?"
        }
    }

    /// What changes for the agent. Its other rules stay, so the text counts the ones for the same
    /// credential. "Always ask me" of the credential is not in the report.
    static func confirmMessage(_ exception: FeedException, agent: FeedAgent, mac: String) -> String {
        let name = credential(exception)
        func keeps(_ kind: FeedExceptionKind) -> Bool {
            agent.exceptions.contains { $0.kind == kind && $0.item == exception.item }
        }
        let itemRule = "If “Always ask me” is on for this credential, each use still waits for you."
        let what: String =
            switch exception.kind {
            case .never where agent.restricted && !keeps(.only):
                "\(agent.name) can use \(name) again only if you gave it access on \(mac). Apassy may then allow a use without asking you. \(itemRule)"
            case .never where keeps(.alwaysAsk):
                "\(agent.name) can use \(name) again. “Always ask” stays, so each use waits for you."
            case .never:
                "\(agent.name) can use \(name) again, and Apassy may allow a use without asking you. \(itemRule)"
            case .alwaysAsk where keeps(.never):
                "“Never” stays, so \(agent.name) still cannot use \(name)."
            case .alwaysAsk:
                "Apassy may allow \(agent.name) to use \(name) without asking you each time. \(itemRule)"
            case .only:
                "\(agent.name) can no longer use \(name), unless you gave it separate access on \(mac)."
            }
        let how = exception.kind.needsFaceID ? " Face ID confirms it, and \(mac) applies it." : " \(mac) applies it."
        return what + how
    }

    /// The mark of a recent use.
    enum Mark: Equatable {
        /// Allowed without the owner (the bouncer, a rule, a pattern).
        case allowed
        /// Allowed by the owner's answer.
        case allowedByYou
        case denied
        case timedOut
    }

    static func mark(_ use: FeedUse) -> Mark {
        switch use.outcome {
        case .allowed, .other: use.decidedBy == .owner || use.decidedBy == .answer ? .allowedByYou : .allowed
        case .denied, .refused: .denied
        case .timedOut: .timedOut
        }
    }

    /// "Allowed by a rule", "You allowed it on iPhone", "Denied by Apassy"…
    static func outcome(_ use: FeedUse) -> String {
        let device = use.answeredOn.isEmpty ? "" : " on \(use.answeredOn)"
        switch use.outcome {
        case .timedOut: return "No answer in time"
        case .refused: return "Refused"
        case .allowed, .denied, .other:
            let verb = use.outcome == .denied ? "denied" : "allowed"
            switch use.decidedBy {
            case .owner, .answer: return "You \(verb) it\(device)"
            case .rule: return "\(verb.capitalized) by a rule"
            case .pattern: return "\(verb.capitalized) by a remembered command"
            case .bouncer, .other: return "\(verb.capitalized) by Apassy"
            }
        }
    }
}
