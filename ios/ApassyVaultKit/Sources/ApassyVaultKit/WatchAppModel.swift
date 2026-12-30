import ApassyCompanionKit
import Foundation
import Observation

/// Why a connection of the watch did not happen (flow spec S1, "After a failed attempt").
public enum WatchConnectProblem: Equatable, Sendable {
    case wordsDiffer
    case codeExpired
    /// `detail`: what the network layer of the watch said (`WatchService.networkProblem`).
    case relayUnreachable(detail: String?)
    /// Cancel found no open request: a Mac may have allowed this watch before.
    case askNotPending
    /// The owner left a request that the iPhone did not take back.
    case askMayBeOpen
    /// A sentence of the core or of this watch.
    case other(String)

    public var text: String {
        switch self {
        case .wordsDiffer: "The words didn't match, so nothing was connected. Start again on your iPhone."
        case .codeExpired: "The code expired. Show a new code on your Mac."
        case .relayUnreachable(let detail):
            "Couldn't reach the relay. Check that this watch is online, then start again on your iPhone."
                + (detail.map { "\n\nDetails: \($0)" } ?? "")
        case .askNotPending:
            "No request was open. If your Mac already allowed this watch, remove it there."
        case .askMayBeOpen: "The request may still be open. Don't allow this watch on your Mac."
        case .other(let message): message
        }
    }

    /// A failure of the requests through the iPhone: no code and no words are part of them.
    static func ofAsk(_ error: any Error) -> WatchConnectProblem {
        guard let error = error as? VaultError else { return of(error) }
        return .other(error.message)
    }

    static func of(_ error: any Error) -> WatchConnectProblem {
        guard let error = error as? VaultError else {
            return .other("This watch couldn't make its keys. Set a passcode on this watch, then start again on your iPhone.")
        }
        switch error.code {
        case .safetyMismatch, .joinRefused: return .wordsDiffer
        case .linkInvalid, .expired: return .codeExpired
        case .relayUnreachable, .rateLimited, .busy: return .relayUnreachable(detail: nil)
        default: return .other(error.message)
        }
    }
}

/// The screen of the watch that replaces Requests until the watch is connected.
public enum WatchScreen: Equatable, Sendable {
    /// The first status (well under 2 s, no network).
    case starting
    /// S1: not connected, with the reason of a failed attempt.
    case connect(WatchConnectProblem?)
    /// S1, Removed: a Mac removed this watch.
    case removed
    /// S3, loading: the link is being registered.
    case connecting
    /// S3: the six safety words.
    case words([String])
    /// The iPhone asked for this watch, and a Mac must allow it. `note`: what the watch waits for.
    case askingMac(note: String?)
    /// Cancel of that request: the iPhone takes it back. `problem`: why it is not cancelled yet.
    case cancellingAsk(problem: String?)
    /// S5: connected to `vault`, on these Macs.
    case connected(vault: String, macs: [String])
    /// A1 and the screens above it.
    case requests
    /// The core did not start on this watch.
    case unavailable(String)

    /// S1: the watch takes a link from the iPhone.
    public var takesLink: Bool {
        switch self {
        case .connect, .removed: true
        default: false
        }
    }
}

/// The Apple Watch app (ADR 0039): its connection, its replica vault, and its requests.
///
/// The replica opens when the app becomes active and suspends in the background. In the
/// background a running signature is cancelled and the requests are dropped (ADR 0033 section 7).
@MainActor @Observable
public final class WatchAppModel {
    public private(set) var screen: WatchScreen = .starting
    public private(set) var status: WatchStatus?
    /// The screens on top of Requests (one `NavigationStack`).
    public var path: [WatchRoute]
    /// This watch (the settings sheet).
    public var showsSettings: Bool
    public let requests: WatchRequestsModel
    public private(set) var phase: WatchScenePhase = .inactive

    @ObservationIgnored private let service: (any WatchService)?
    @ObservationIgnored private let keys: any WatchAnswerKeys
    @ObservationIgnored private let replica: any WatchReplicaStore
    @ObservationIgnored private let deviceName: String
    @ObservationIgnored private let pollInterval: Duration
    @ObservationIgnored private var launchLink: String?
    /// The iPhone, for the requests through Apassy Connect. Nil in previews.
    @ObservationIgnored private let phone: (any WatchRequestsPhone)?
    @ObservationIgnored private let settings: any SettingsStore
    @ObservationIgnored private let askInterval: Duration
    @ObservationIgnored private let refreshPause: Duration
    @ObservationIgnored private var refreshTask: Task<Void, Never>?
    @ObservationIgnored private var lastPhoneRefresh: ContinuousClock.Instant?
    /// The iPhone said that its keys changed, and this watch did not take them yet.
    @ObservationIgnored private var hasNewKeys = false
    @ObservationIgnored private var connectTask: Task<Void, Never>?
    @ObservationIgnored private var connectGeneration = 0
    @ObservationIgnored private var started = false
    @ObservationIgnored private var opening = false
    /// The scene went to the background: the replica opens again at the next `.active`. The real
    /// order is background, inactive, active, so the previous phase cannot tell.
    @ObservationIgnored private var reopenWhenActive = false
    /// The open or the suspend of the replica that runs, in the order of the scene phases.
    @ObservationIgnored private var lifecycleTask: Task<Void, Never>?

    /// - Parameters:
    ///   - service: the core, or nil when it did not start (`startupError` says why).
    ///   - deviceName: the name of the watch, for the link name (`WatchConnectLink.defaultName`).
    ///   - launchLink: a Connect code to start with (a development aid of the Simulator).
    ///   - phone, settings: the iPhone, and whether this watch gets its keys from it.
    ///   - progress, path, showsSettings: the state of a preview.
    public init(
        service: (any WatchService)?, keys: any WatchAnswerKeys, replica: any WatchReplicaStore,
        deviceName: String, startupError: String? = nil, launchLink: String? = nil,
        progress: [String: WatchAnswerProgress] = [:], path: [WatchRoute] = [], showsSettings: Bool = false,
        pollInterval: Duration = .seconds(2), retryDelays: [Duration] = [.seconds(2), .seconds(4)],
        phone: (any WatchRequestsPhone)? = nil, settings: any SettingsStore = MemorySettingsStore(),
        askInterval: Duration = .seconds(5), refreshPause: Duration = .seconds(60)
    ) {
        self.phone = phone
        self.settings = settings
        self.askInterval = askInterval
        self.refreshPause = refreshPause
        self.service = service
        self.keys = keys
        self.replica = replica
        self.deviceName = deviceName
        self.launchLink = launchLink
        self.path = path
        self.showsSettings = showsSettings
        self.pollInterval = pollInterval
        self.requests = WatchRequestsModel(
            service: service ?? UnavailableWatchService(), keys: keys, progress: progress, retryDelays: retryDelays)
        requests.usesPhone = settings.bool(forKey: Self.usesPhoneKey)
        if service == nil {
            screen = .unavailable(startupError ?? "Apassy couldn't open its data on this watch.")
        }
    }

    /// Which watch this is, for the switch of the iPhone. Nil fingerprint while the first status runs, or
    /// while the replica is closed after a launch: the iPhone ends nothing for that.
    public var identity: WatchIdentity {
        let fingerprint: String? =
            switch screen {
            case .starting, .unavailable: nil
            case .connect, .removed, .connecting, .words: knowsItself ? "" : nil
            case .askingMac, .cancellingAsk, .connected, .requests: ownFingerprint
            }
        return WatchIdentity(fingerprint: fingerprint, hasPasscode: hasPasscode)
    }

    /// The fingerprint of the relay key, from the last offer or status.
    private var ownFingerprint: String?
    private var hasPasscode: Bool?
    /// The first status and the ask of an earlier launch are read.
    private var knowsItself = false

    /// The live updates run: the requests show and the app is not in the background. Wrist down
    /// (inactive, Always On) keeps the running long poll; a wrist flick does not start another.
    public var isLive: Bool { screen == .requests && phase != .background }

    /// The Macs that can ask, escaped.
    public var macs: [String] { (status?.macs ?? []).map(WatchRequestText.escaped) }

    /// The connected vault, escaped.
    public var vaultName: String? { status?.vault.map { WatchRequestText.escaped($0.name) } }

    /// What the watch tells the paired iPhone about its connection, or nil while it does not
    /// know yet (starting) or its core did not start. The vault name is escaped, as on screen.
    public var connectionReport: WatchConnectionReport? {
        switch screen {
        case .starting, .unavailable: nil
        case .connect, .connecting, .words, .askingMac, .cancellingAsk: .notConnected
        case .removed: .removed
        case .connected(let vault, _): .connected(vault: vault)
        case .requests: .connected(vault: vaultName ?? "")
        }
    }

    // MARK: - The scene

    /// The scene phase changed (`onChange`, synchronous). The background drops the requests and
    /// cancels a signature at once; opening and suspending the replica run in order after it.
    public func setScenePhase(_ phase: WatchScenePhase) {
        guard phase != self.phase || !started else { return }
        self.phase = phase
        let previous = lifecycleTask
        switch phase {
        case .active:
            lifecycleTask = Task { [weak self] in
                await previous?.value
                await self?.becameActive()
            }
        case .inactive:
            // Wrist down (Always On): the screens redact themselves; nothing is dropped.
            break
        case .background:
            reopenWhenActive = true
            refreshTask?.cancel()
            requests.clearSensitive()
            path = []
            showsSettings = false
            lifecycleTask = Task { [weak self] in
                await previous?.value
                await self?.suspendInBackground()
            }
        }
    }

    /// `setScenePhase`, then wait for the open or the suspend that it started (tests, previews).
    public func scenePhaseChanged(_ phase: WatchScenePhase) async {
        setScenePhase(phase)
        await lifecycleTask?.value
    }

    private func becameActive() async {
        guard phase == .active else { return }
        hasPasscode = await Self.canSign(keys)
        guard phase == .active else { return }
        if !started {
            started = true
            reopenWhenActive = false
            await start()
        } else if reopenWhenActive {
            reopenWhenActive = false
            if screen == .requests { await open() }
        } else if screen == .requests {
            // A passcode may have changed while the app was inactive.
            await requests.refreshKeyState()
        }
    }

    /// Off the main actor: the answer comes from the system.
    private nonisolated static func canSign(_ keys: any WatchAnswerKeys) async -> Bool {
        await Task.detached { keys.canSign }.value
    }

    private func suspendInBackground() async {
        guard phase == .background, screen == .requests, let service else { return }
        try? await service.suspend()
    }

    /// The first status after launch.
    func start() async {
        guard let service else { return }
        defer { knowsItself = true }
        do {
            let status = try await service.status(answerKey: nil)
            self.status = status
            switch status.state {
            case .unpaired:
                screen = .connect(nil)
                await resumeAsk()
            case .connecting:
                // A connection of an earlier launch does not survive; start again.
                try? await service.connectCancel()
                screen = .connect(nil)
            case .removed:
                screen = .removed
            case .locked, .ready:
                if settings.bool(forKey: Self.cancelsAskKey) {
                    // The keys came while the owner cancelled, and the app ended before it forgot them.
                    await forgetLocally(problem: .askNotPending)
                    return
                }
                screen = .requests
                await open()
            }
        } catch {
            screen = .unavailable(error.localizedDescription)
        }
        if screen.takesLink, let link = launchLink {
            launchLink = nil
            _ = receiveLink(link)
        }
    }

    /// Unlock the replica with the passphrase of the keychain, then read the requests.
    func open() async {
        guard let service, !opening else { return }
        opening = true
        defer { opening = false }
        do {
            guard let secret = try replica.load() else {
                // The keychain lost the passphrase (the passcode was turned off): connect again.
                await forgetLocally(problem: .other(WatchListNotice.connectAgain.message))
                return
            }
            var status = try await service.status(answerKey: keys.publicKey(team: secret.team))
            // The scene may have gone to the background during each call: stay closed then.
            guard phase != .background else { return reopenLater() }
            if status.state == .locked {
                if let vault = status.vault { try await service.select(vaultID: vault.id) }
                try await service.unlock(passphrase: secret.passphrase)
                guard phase != .background else {
                    try? await service.suspend()
                    return reopenLater()
                }
                status = try await service.status(answerKey: keys.publicKey(team: secret.team))
            }
            guard phase != .background else {
                try? await service.suspend()
                return reopenLater()
            }
            apply(status)
            guard screen == .requests else { return }
            await refreshRequests()
            refreshFromPhone()
        } catch let error as VaultError where error.code == .wrongPassphrase {
            await forgetLocally(problem: .other(WatchListNotice.connectAgain.message))
        } catch {
            screen = .unavailable(error.localizedDescription)
        }
    }

    private func reopenLater() { reopenWhenActive = true }

    private func apply(_ status: WatchStatus) {
        self.status = status
        if let identity = status.identity { ownFingerprint = identity }
        switch status.state {
        case .removed:
            requests.clearSensitive()
            path = []
            showsSettings = false
            screen = .removed
        case .unpaired:
            requests.reset()
            screen = .connect(nil)
        case .ready, .locked, .connecting:
            if let own = status.own, own.found, !own.answerKeyMatches {
                requests.setAllowOffReason("Update Apassy on your Mac to connect this watch.")
            } else {
                requests.setAllowOffReason(nil)
            }
        }
    }

    /// Read the requests; a removal or a lock found on the way changes the screen.
    public func refreshRequests() async {
        guard let problem = await requests.refresh() else {
            // The Mac made a new question key: the iPhone has it after its next sync.
            if requests.notice == .connectAgain || hasNewKeys { refreshFromPhone() }
            return
        }
        let status = try? await service?.status(answerKey: nil)
        switch problem.code {
        case .locked:
            await open()
        case .removed:
            apply(WatchStatus(state: .removed, vault: status?.vault, macs: status?.macs ?? [], own: status?.own))
        default:
            if let status { apply(status) }
            if hasNewKeys { refreshFromPhone() }
        }
    }

    /// Read the status again (the settings sheet).
    public func reloadStatus() async {
        guard let service, screen == .requests else { return }
        let team = (try? replica.load())?.team
        if let status = try? await service.status(answerKey: team.flatMap { keys.publicKey(team: $0) }) {
            apply(status)
        }
    }

    /// The live updates while Requests shows and the app is active: a long poll of the core, with
    /// the backoff of the questions (2, 4, 8, 16, 30 s) after a failure. It ends with its task.
    public func liveUpdates() async {
        guard let service else { return }
        var failures = 0
        while !Task.isCancelled, isLive {
            let began = ContinuousClock.now
            do {
                let changed = try await service.wait(timeout: 25)
                failures = 0
                guard !Task.isCancelled, isLive else { return }
                if hasNewKeys { refreshFromPhone() }
                if changed {
                    await refreshRequests()
                } else if began.duration(to: .now) < .seconds(1) {
                    // A core that cannot wait: refresh every few seconds instead.
                    try await Task.sleep(for: .seconds(5))
                    await refreshRequests()
                }
            } catch is CancellationError {
                return
            } catch {
                failures += 1
                let delays = [2, 4, 8, 16, 30]
                do { try await Task.sleep(for: .seconds(delays[min(failures, delays.count) - 1])) } catch { return }
                guard isLive else { return }
                await refreshRequests()
            }
        }
    }

    // MARK: - Connect

    /// A Connect code from the iPhone (WatchConnectivity) or from a launch argument. Taken only
    /// on S1. Nil when the watch took it; else a sentence for the iPhone.
    public func receiveLink(_ link: String) -> String? {
        guard service != nil else { return "Apassy can't open on this watch." }
        guard screen.takesLink else {
            switch screen {
            case .connecting, .words, .askingMac, .cancellingAsk: return "This watch is connecting. Finish or cancel on the watch."
            default: return "This watch is connected already. Remove it in This watch first."
            }
        }
        let trimmed = link.trimmingCharacters(in: .whitespacesAndNewlines)
        let classified = ApassyCode.classify(trimmed)
        guard WatchConnectLink.problem(classified) == nil, let team = WatchConnectLink.team(of: trimmed) else {
            return WatchConnectLink.problem(classified) ?? ApassyCode.notApassyText
        }
        let wasRemoved = screen == .removed
        connectGeneration += 1
        let generation = connectGeneration
        screen = .connecting
        // An earlier connect, cancel, or removal ends first: the core sets a join only when its
        // start returns, so nothing may overtake it.
        let previous = connectTask
        previous?.cancel()
        connectTask = Task { [weak self] in
            await previous?.value
            await self?.connect(link: trimmed, team: team, wasRemoved: wasRemoved, generation: generation)
        }
        return nil
    }

    /// The connection that runs, for tests.
    func connectFinished() async { await connectTask?.value }

    private func connect(link: String, team: String, wasRemoved: Bool, generation: Int) async {
        guard let service, generation == connectGeneration else { return }
        do {
            if wasRemoved {
                // The replica of the removed connection goes first.
                try? await service.forget()
                if let old = try? replica.load() { keys.delete(team: old.team) }
                requests.reset()
                guard generation == connectGeneration else { return }
            }
            if let old = try? replica.load(), old.team != team { keys.delete(team: old.team) }
            let answerKey = try keys.create(team: team)
            let secret = try replica.create(team: team)
            let name = WatchConnectLink.defaultName(deviceName: deviceName)
            setUsesPhone(false)
            var info = try await service.connectStart(
                link: link, name: name, answerKey: answerKey, passphrase: secret.passphrase)
            while generation == connectGeneration, !Task.isCancelled {
                switch info.state {
                case .waiting:
                    if let expiry = info.expiresAt, Date.now.timeIntervalSince1970 >= Double(expiry) {
                        try? await service.connectCancel()
                        fail(.codeExpired, team: team, generation: generation)
                        return
                    }
                    screen = .words(info.words)
                    try await Task.sleep(for: pollInterval)
                    guard generation == connectGeneration else { return }
                    do {
                        info = try await service.connectPoll()
                    } catch let error as VaultError
                        where [.relayUnreachable, .rateLimited, .busy, .io].contains(error.code)
                    {
                        // The connection waits in the core; poll again.
                        continue
                    }
                case .attached:
                    let status = try await service.status(answerKey: answerKey)
                    guard generation == connectGeneration else { return }
                    self.status = status
                    apply(status)
                    let vault = status.vault?.name ?? info.vault?.name ?? ""
                    screen = .connected(
                        vault: WatchRequestText.escaped(vault), macs: status.macs.map(WatchRequestText.escaped))
                    return
                }
            }
        } catch is CancellationError {
            return
        } catch {
            guard generation == connectGeneration else { return }
            var problem = WatchConnectProblem.of(error)
            if case .relayUnreachable = problem {
                problem = .relayUnreachable(detail: await service.networkProblem())
                guard generation == connectGeneration else { return }
            }
            fail(problem, team: team, generation: generation)
        }
    }

    private func fail(_ problem: WatchConnectProblem, team: String, generation: Int) {
        guard generation == connectGeneration else { return }
        keys.delete(team: team)
        replica.delete()
        dropSentAsk()
        screen = .connect(problem)
    }

    // MARK: - Requests through Apassy Connect

    static let usesPhoneKey = "requests.keys-from-iphone"

    /// Whether this watch gets its keys and its route from the iPhone (connect-requests-v1 section 8).
    private func setUsesPhone(_ value: Bool) {
        settings.set(value, forKey: Self.usesPhoneKey)
        requests.usesPhone = value
        if !value { hasNewKeys = false }
    }

    /// The vault and the offer that the iPhone got last. A cancel names exactly this offer, also after a
    /// new launch. It holds public keys and their signature, no secret.
    static let sentAskKey = "requests.sent-ask"
    /// The owner chose Cancel, and the iPhone did not confirm it yet.
    static let cancelsAskKey = "requests.cancels-ask"

    private var sentAsk: (vaultID: String, offer: String)? {
        guard let kept = settings.stringArray(forKey: Self.sentAskKey), kept.count == 2 else { return nil }
        return (kept[0], kept[1])
    }

    private func dropSentAsk() {
        settings.removeObject(forKey: Self.sentAskKey)
        settings.removeObject(forKey: Self.cancelsAskKey)
    }

    /// The iPhone wants to ask a Mac for this watch: the offer of this watch for `vaultID`. The answer
    /// key and the passphrase stay here, the same ones for the keys that come later. An error is a
    /// sentence for the iPhone.
    ///
    /// `fresh`: the switch of the iPhone starts over. The keys of this vault and of an earlier ask go, and
    /// every key of the offer is new. A watch of another vault keeps it.
    public func beginRequests(vaultID: String, fresh: Bool = false) async throws -> String {
        guard service != nil, phone != nil else { throw VaultError(.internal, "Apassy can't open on this watch.") }
        guard WatchRequestsAsk.isVaultID(vaultID) else { throw VaultError(.invalidInput, "Update Apassy on your iPhone.") }
        guard phase != .background else {
            throw VaultError(.locked, "Open Apassy on your Apple Watch, then try again.")
        }
        switch screen {
        case .requests where !fresh: return try await offerOfReplica(vaultID: vaultID)
        case .requests: try requireReplica(of: vaultID)
        case .connect, .removed, .askingMac, .cancellingAsk: break
        case .connecting, .words, .connected:
            throw VaultError(.busy, "This watch is connecting. Finish or cancel on the watch.")
        case .starting, .unavailable: throw VaultError(.busy, "Apassy is not ready on your watch. Try again.")
        }
        let startsOver = fresh || screen == .removed
        if fresh {
            path = []
            showsSettings = false
            refreshTask?.cancel()
            setUsesPhone(false)
        }
        let team = WatchRequestsAsk.team(vaultID: vaultID)
        connectGeneration += 1
        let generation = connectGeneration
        let previous = connectTask
        previous?.cancel()
        screen = .askingMac(note: nil)
        let making = Task { [weak self] () async throws -> String in
            await previous?.value
            guard let self else { throw CancellationError() }
            return try await self.makeAsk(team: team, wasRemoved: startsOver, generation: generation)
        }
        connectTask = Task { _ = await making.result }
        settings.removeObject(forKey: Self.cancelsAskKey)
        do {
            let offer = try await making.value
            guard generation == connectGeneration else { throw CancellationError() }
            settings.set([vaultID, offer], forKey: Self.sentAskKey)
            ownFingerprint = WatchRequestsAsk.identity(offer: offer)
            connectTask = Task { [weak self] in
                await self?.awaitMac(vaultID: vaultID, team: team, offer: offer, generation: generation)
            }
            return offer
        } catch {
            guard generation == connectGeneration, !(error is CancellationError) else {
                throw VaultError(.cancelled, "The connection was cancelled on the watch.")
            }
            fail(.ofAsk(error), team: team, generation: generation)
            throw error
        }
    }

    /// The keys of the ask: those that wait already for the same vault, else new ones.
    private func makeAsk(team: String, wasRemoved: Bool, generation: Int) async throws -> String {
        guard let service, generation == connectGeneration else { throw CancellationError() }
        let old = try replica.load()
        if wasRemoved {
            // A key of a removed watch never counts again, and a new attempt has new keys.
            try? await service.forget()
            requests.reset()
            guard generation == connectGeneration else { throw CancellationError() }
        }
        let answerKey: Data
        let secret: WatchReplicaSecret
        if !wasRemoved, let old, old.team == team, let key = keys.publicKey(team: team) {
            (answerKey, secret) = (key, old)
        } else {
            if let old { keys.delete(team: old.team) }
            answerKey = try keys.create(team: team)
            secret = try replica.create(team: team)
        }
        return try await service.requestsOffer(
            name: WatchConnectLink.defaultName(deviceName: deviceName), answerKey: answerKey,
            passphrase: secret.passphrase)
    }

    /// The offer of a connected watch, with the keys that it has: a Mac moves it to Apassy Connect.
    private func offerOfReplica(vaultID: String) async throws -> String {
        try requireReplica(of: vaultID)
        let generation = connectGeneration
        guard let offer = try await replicaOffer(), generation == connectGeneration, screen == .requests else {
            throw VaultError(.busy, "Apassy is not ready on your watch. Try again.")
        }
        setUsesPhone(true)
        return offer
    }

    private func requireReplica(of vaultID: String) throws {
        guard status?.vault?.id == vaultID else {
            throw VaultError(.alreadyConnected, "This watch is connected to another vault. Remove it in This watch first.")
        }
    }

    private func replicaOffer() async throws -> String? {
        guard let service, let secret = try replica.load(), let key = keys.publicKey(team: secret.team) else { return nil }
        return try await service.requestsOffer(
            name: WatchConnectLink.defaultName(deviceName: deviceName), answerKey: key, passphrase: secret.passphrase)
    }

    /// An ask of an earlier launch goes on with its keys.
    private func resumeAsk() async {
        if phone != nil, sentAsk != nil, settings.bool(forKey: Self.cancelsAskKey) {
            // The owner cancelled in an earlier launch: this watch takes no keys for it.
            screen = .cancellingAsk(problem: "The request isn't cancelled yet.")
            return
        }
        guard phone != nil, let secret = try? replica.load(),
            let vaultID = WatchRequestsAsk.vaultID(team: secret.team), keys.publicKey(team: secret.team) != nil
        else { return }
        let generation = connectGeneration
        guard let offer = try? await replicaOffer(), generation == connectGeneration, screen == .connect(nil) else { return }
        ownFingerprint = WatchRequestsAsk.identity(offer: offer)
        screen = .askingMac(note: nil)
        connectTask = Task { [weak self] in
            await self?.awaitMac(vaultID: vaultID, team: secret.team, offer: offer, generation: generation)
        }
    }

    /// Ask the iPhone for the sealed keys until a Mac allowed this watch, then make the replica.
    private func awaitMac(vaultID: String, team: String, offer: String, generation: Int) async {
        guard let service, let phone else { return }
        while generation == connectGeneration {
            do { try await Task.sleep(for: askInterval) } catch { return }
            guard generation == connectGeneration else { return }
            guard phase != .background else { continue }
            let handoff: String
            do {
                handoff = try await phone.handoff(vaultID: vaultID, offer: offer)
            } catch let error as VaultError where error.code == .cancelled {
                // The iPhone gave up: no Face ID, or it was turned off there.
                return fail(.other(error.message), team: team, generation: generation)
            } catch {
                guard generation == connectGeneration else { return }
                let waits = (error as? VaultError)?.code == .notReady
                screen = .askingMac(note: waits ? nil : error.localizedDescription)
                continue
            }
            guard generation == connectGeneration else { return }
            guard phase != .background else { continue }
            guard let secret = try? replica.load(), secret.team == team, let key = keys.publicKey(team: team) else {
                return fail(.other(WatchListNotice.connectAgain.message), team: team, generation: generation)
            }
            do {
                _ = try await service.requestsApply(handoff: handoff, answerKey: key, passphrase: secret.passphrase)
            } catch let error as VaultError
                where [.relayUnreachable, .rateLimited, .busy, .locked, .cancelled].contains(error.code)
            {
                continue
            } catch {
                return fail(.ofAsk(error), team: team, generation: generation)
            }
            guard generation == connectGeneration else {
                // Cancelled while the core made the replica: nothing of it stays.
                try? await service.forget()
                return
            }
            setUsesPhone(true)
            lastPhoneRefresh = .now
            guard phase != .background else {
                dropSentAsk()
                try? await service.suspend()
                screen = .requests
                return reopenLater()
            }
            let fresh = try? await service.status(answerKey: key)
            guard generation == connectGeneration else {
                try? await service.forget()
                return
            }
            dropSentAsk()
            guard let fresh else {
                screen = .requests
                return
            }
            apply(fresh)
            screen = .connected(
                vault: WatchRequestText.escaped(fresh.vault?.name ?? ""), macs: fresh.macs.map(WatchRequestText.escaped))
            return
        }
    }

    /// Take the question key and the route of now from the iPhone, at most once in a while. Only for a
    /// watch that asked through its iPhone; it never interrupts an answer.
    private func refreshFromPhone() {
        guard requests.usesPhone, phone != nil, refreshTask == nil, isLive else { return }
        let told = hasNewKeys
        if !told, let last = lastPhoneRefresh, last.duration(to: .now) < refreshPause { return }
        // During an answer the keys stay as they are: `refreshRequests` comes back here after it.
        if told, requests.isAnswering { return }
        hasNewKeys = false
        lastPhoneRefresh = .now
        let generation = connectGeneration
        refreshTask = Task { [weak self] in
            let taken = await self?.takeKeys(generation: generation) ?? true
            guard let self else { return }
            refreshTask = nil
            if hasNewKeys {
                // The keys changed again during this refresh.
                refreshFromPhone()
            } else if told, !taken, generation == connectGeneration {
                hasNewKeys = true
            }
        }
    }

    /// The iPhone says that the keys or the routes of `vaultID` changed: a Mac came, moved, or left. The
    /// watch asks for them now, or after the answer that runs. The message itself changes nothing.
    public func keysChanged(vaultID: String) {
        guard requests.usesPhone, status?.vault?.id == vaultID else { return }
        hasNewKeys = true
        refreshFromPhone()
    }

    /// The refresh that runs, for tests.
    func phoneRefreshFinished() async {
        while let task = refreshTask { await task.value }
    }

    /// False: this watch still has its earlier keys.
    private func takeKeys(generation: Int) async -> Bool {
        guard let service, let phone, let vaultID = status?.vault?.id, let secret = try? replica.load(),
            let key = keys.publicKey(team: secret.team), let offer = try? await replicaOffer(),
            let handoff = try? await phone.handoff(vaultID: vaultID, offer: offer)
        else { return false }
        guard generation == connectGeneration, isLive, !Task.isCancelled, !requests.isAnswering else { return false }
        guard (try? await service.requestsApply(handoff: handoff, answerKey: key, passphrase: secret.passphrase)) != nil,
            generation == connectGeneration, isLive, !Task.isCancelled,
            let fresh = try? await service.status(answerKey: key), generation == connectGeneration, isLive
        else { return false }
        apply(fresh)
        if screen == .requests { await requests.refresh() }
        return true
    }

    /// Cancel while the watch waits for a Mac: the iPhone takes the request back. The keys of the watch
    /// stay until it answered, so the owner can try again. This never ends an allowance: when a Mac was
    /// first, the owner removes the watch there.
    public func cancelAsk() {
        switch screen {
        case .askingMac, .cancellingAsk(problem: .some): break
        default: return
        }
        // No offer left this watch: only its own keys go.
        guard let phone, let ask = sentAsk else { return cancelConnect() }
        connectGeneration += 1
        let generation = connectGeneration
        settings.set(true, forKey: Self.cancelsAskKey)
        let previous = connectTask
        previous?.cancel()
        screen = .cancellingAsk(problem: nil)
        connectTask = Task { [weak self] in
            let result: Result<Bool, any Error>
            do {
                result = .success(try await phone.cancelAsk(vaultID: ask.vaultID, offer: ask.offer))
            } catch {
                result = .failure(error)
            }
            // A replica that the core makes now is forgotten first (`awaitMac`).
            await previous?.value
            await self?.endCancelledAsk(result, generation: generation)
        }
    }

    private func endCancelledAsk(_ result: Result<Bool, any Error>, generation: Int) async {
        guard generation == connectGeneration else { return }
        switch result {
        case .success(let cancelled):
            await endCancelledConnect(generation: generation)
            guard generation == connectGeneration else { return }
            dropSentAsk()
            screen = .connect(cancelled ? nil : .askNotPending)
        case .failure(let error):
            screen = .cancellingAsk(problem: error.localizedDescription)
        }
    }

    /// Leave a request that the iPhone did not take back: this watch forgets its keys, so an allowance
    /// that comes later gives it nothing.
    public func leaveAsk() {
        guard case .cancellingAsk = screen else { return }
        cancelConnect(problem: .askMayBeOpen)
    }

    /// Cancel on S3: the core gives the join up, and this watch forgets the new keys.
    ///
    /// A `watch_connect_start` that runs ends first: before it returns, the core has no join to
    /// cancel, and a cancel then would leave the join live.
    public func cancelConnect() { cancelConnect(problem: nil) }

    private func cancelConnect(problem: WatchConnectProblem?) {
        connectGeneration += 1
        let generation = connectGeneration
        let previous = connectTask
        previous?.cancel()
        dropSentAsk()
        screen = .connect(problem)
        connectTask = Task { [weak self] in
            await previous?.value
            await self?.endCancelledConnect(generation: generation)
        }
    }

    private func endCancelledConnect(generation: Int) async {
        if let service { try? await service.connectCancel() }
        // A new code may have come in the meantime: its keys stay.
        guard generation == connectGeneration else { return }
        if let team = (try? replica.load())?.team { keys.delete(team: team) }
        replica.delete()
    }

    /// Done on S5.
    public func finishConnecting() {
        guard case .connected = screen else { return }
        screen = .requests
        let previous = connectTask
        connectTask = Task { [weak self] in
            await previous?.value
            await self?.refreshRequests()
        }
    }

    // MARK: - Remove

    /// Remove This Watch: the core leaves the team and deletes the replica; the keys and the
    /// passphrase of this watch are deleted. The watch shows S1.
    public func forget() {
        connectGeneration += 1
        let previous = connectTask
        previous?.cancel()
        showsSettings = false
        path = []
        connectTask = Task { [weak self] in
            await previous?.value
            await self?.forgetLocally(problem: nil)
        }
    }

    /// The removal that runs, for tests.
    func forgetFinished() async { await connectTask?.value }

    private func forgetLocally(problem: WatchConnectProblem?) async {
        requests.reset()
        refreshTask?.cancel()
        setUsesPhone(false)
        if let service { try? await service.forget() }
        dropSentAsk()
        if let team = (try? replica.load())?.team { keys.delete(team: team) }
        replica.delete()
        status = nil
        screen = .connect(problem)
    }
}

/// The service of a watch whose core did not start: every call fails.
private struct UnavailableWatchService: WatchService {
    private var error: VaultError { VaultError(.internal, "Apassy can't open on this watch.") }
    func status(answerKey: Data?) async throws -> WatchStatus { throw error }
    func connectStart(link: String, name: String, answerKey: Data, passphrase: String) async throws
        -> WatchConnectInfo { throw error }
    func connectPoll() async throws -> WatchConnectInfo { throw error }
    func connectCancel() async throws { throw error }
    func forget() async throws { throw error }
    func select(vaultID: String) async throws { throw error }
    func unlock(passphrase: String) async throws { throw error }
    func lock() async throws { throw error }
    func suspend() async throws { throw error }
    func accessRequestsList() async throws -> AccessRequestsSnapshot { throw error }
    func accessRequestPrepare(_ request: RelayAccessRequest, choice: AccessChoice) async throws
        -> PreparedAccessAnswer { throw error }
    func accessRequestAnswer(
        _ request: RelayAccessRequest, choice: AccessChoice, prepared: PreparedAccessAnswer, signature: Data?
    ) async throws -> SentAccessAnswer { throw error }
    func accessRequestCancelPrepared() async {}
    func wait(timeout: Int) async throws -> Bool { throw error }
}
