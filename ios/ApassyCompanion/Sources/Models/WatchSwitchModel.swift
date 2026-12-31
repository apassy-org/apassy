import ApassyVaultKit
import Foundation
import Observation

/// The Apple Watch switch in Settings › Devices (connect-requests-v1 sections 8.1 to 8.4).
///
/// On: the watch makes new keys, the owner confirms exactly this watch with Face ID, and the Mac takes
/// it without a click. Off: the keys of the watch end for good, and the switch shows `Removing…` until
/// every Mac confirmed it. The core decides each state from the vault; this model keeps none of it.
///
/// `WatchRequestsSetup` still carries the messages of the watch: its offer, its sealed keys, and a cancel.
@MainActor @Observable
final class WatchSwitchModel {
    /// What WatchConnectivity knows of the paired watch. `isReachable` only says that its app is open. It
    /// is no contact with a Mac.
    struct Watch: Equatable, Sendable {
        var isSupported = true
        var isActivated = true
        var isPaired = false
        var isInstalled = false
        var isReachable = false
        var report: WatchConnectionReport?
        var identity = WatchIdentity()

        var switchReport: WatchSwitchReport? {
            guard isInstalled, report != nil else { return nil }
            var connected = false
            if case .connected = report { connected = true }
            return WatchSwitchReport(identity: identity.fingerprint, connected: connected)
        }
    }

    struct Hooks {
        var session: @MainActor () -> RequestsSession?
        var service: @MainActor (_ vaultID: String) -> (any WatchRequestsCalling)?
        var watch: @MainActor () -> Watch
        var registration: @MainActor (_ vaultID: String) -> ConnectRequestsModel.Registration
        /// Send the vault now; false when it waits for a later sync.
        var sync: @MainActor () async -> Bool
    }

    private(set) var state: WatchSwitchState?
    private(set) var isWorking = false
    /// Why the last action did not work.
    private(set) var problem: String?

    @ObservationIgnored private let hooks: Hooks
    @ObservationIgnored private let signers: any AnswerSigners
    @ObservationIgnored private let setup: WatchRequestsSetup
    @ObservationIgnored private let leavePause: Duration
    @ObservationIgnored private var generation = 0
    @ObservationIgnored private var shownSession: RequestsSession?
    @ObservationIgnored private var lastLeave: ContinuousClock.Instant?
    @ObservationIgnored private var isLoading = false
    @ObservationIgnored private var loadsAgain = false

    static let faceIDProblem = "The watch stays off. Turning it on needs Face ID."
    static let routeText = "Needs your iPhone with Apassy open and unlocked."
    static let notCheckedText = "Not checked"
    static let elsewhereText = "To turn it off, use Apassy on your Mac."

    init(
        hooks: Hooks, signers: any AnswerSigners, setup: WatchRequestsSetup, leavePause: Duration = .seconds(60)
    ) {
        self.hooks = hooks
        self.signers = signers
        self.setup = setup
        self.leavePause = leavePause
    }

    // MARK: What the screen shows

    /// On is only a watch that a Mac allowed, that is the connected one, and that has its keys.
    var isOn: Bool { state?.state == .on }

    /// The switch stands between off and on: a line and a button show instead of it.
    var isBetween: Bool {
        switch state?.state {
        case .asking?, .allowed?, .paused?, .away?, .registered?, .removing?: true
        default: false
        }
    }

    /// Something can be turned off. On another route the owner removes the watch where it was added.
    var canTurnOff: Bool { state?.key != nil && canEnd }

    private var canEnd: Bool { !isWorking && state != nil && hooks.session() != nil && !endsOnMac }

    /// The requests do not come through Apassy Connect, so a Mac removes the watch.
    private var endsOnMac: Bool { state?.unavailable == .hosted || state?.unavailable == .selfHosted }

    /// Instead of the Off buttons on another route: where the owner removes a watch that shows here.
    var elsewhere: String? {
        let shows = state?.key != nil || others.contains { $0.key != nil }
        return endsOnMac && shows ? Self.elsewhereText : nil
    }

    /// Every other watch that may answer requests or is not removed yet: the switch says nothing about
    /// one of them, so each has a line of its own.
    var others: [WatchSwitchState.Other] { state?.others ?? [] }

    func line(of other: WatchSwitchState.Other) -> String {
        switch other.state {
        case .removing: "Removing “\(other.name)”…"
        case .paused: "“\(other.name)” is turned off on your Mac."
        default: "“\(other.name)” can also answer requests."
        }
    }

    func canTurnOff(_ other: WatchSwitchState.Other) -> Bool { other.key != nil && canEnd }

    var canTurnOn: Bool { !isWorking && reason == nil && state != nil && !isOn && !isBetween }

    /// Why the switch cannot be used now: one short line. Nil: it can.
    var reason: String? {
        let watch = hooks.watch()
        if hooks.session() == nil { return "Unlock the vault first." }
        guard let state else { return problem == nil ? "Checking…" : nil }
        switch state.unavailable {
        case .localVault?: return "Approvals need a Mac."
        case .hosted?: return "Move requests to Apassy Connect first."
        case .selfHosted?: return "Use Add Device › Self-hosted for this vault."
        case .noAccount?: return "Join Apassy Connect first."
        case .unknown?: return "Update Apassy on this iPhone."
        case .notOn?: if !isOn { return "Turn on requests on this iPhone first." }
        case nil: break
        }
        if isOn || isBetween { return nil }
        if !watch.isActivated { return "Checking…" }
        if !watch.isPaired { return "Pair an Apple Watch with this iPhone first." }
        if !watch.isInstalled { return "Install Apassy on your Apple Watch first." }
        if watch.report == nil { return "Open Apassy on your Apple Watch." }
        if watch.identity.fingerprint == nil {
            // An earlier version, or the first seconds of a launch.
            return watch.isReachable ? "Update Apassy on your Apple Watch." : "Open Apassy on your Apple Watch."
        }
        if watch.identity.hasPasscode == false { return "Set a passcode on your Apple Watch." }
        if !watch.isReachable { return "Open Apassy on your Apple Watch." }
        return nil
    }

    /// What happens now, for a state that is not simply off or on.
    var line: String? {
        guard let state else { return nil }
        switch state.state {
        case .off, .on, .unknown: return nil
        case .asking:
            if setup.step == .waiting(sent: false) { return "Sent with the next sync." }
            return "Waiting for your Mac. If it asks, choose Allow."
        case .allowed: return "Allowed. Open Apassy on your watch."
        case .paused: return "Turned off on your Mac."
        case .away: return "Allowed, but not connected now."
        case .registered: return "Allowed. This watch did not confirm it."
        case .removing:
            guard !state.waitsFor.isEmpty else { return "Removing…" }
            return "Removing… Waiting for \(state.waitsFor.formatted(.list(type: .and)))."
        case .refused:
            if case .cancelled = setup.step { return "Cancelled on your watch." }
            return "Your Mac did not allow this watch."
        case .removed: return "Your Mac removed this watch."
        }
    }

    /// How the requests reach the watch, only while it is on: being on promises no way to a Mac.
    var route: (needs: String, lastContact: Date?)? {
        guard isOn, !endsOnMac else { return nil }
        return (Self.routeText, state?.lastContact.map { Date(timeIntervalSince1970: TimeInterval($0)) })
    }

    // MARK: Reading

    /// A lock, another vault, or the end of the account.
    func reset() {
        generation += 1
        state = nil
        problem = nil
        isWorking = false
        shownSession = nil
    }

    /// Read the state, after a sync, a report of the watch, or a contact. It also ends the watch of this
    /// switch when that watch is not there any more, and goes on with a removal.
    func load() async {
        guard !isLoading else {
            loadsAgain = true
            return
        }
        isLoading = true
        repeat {
            loadsAgain = false
            await read()
        } while loadsAgain
        isLoading = false
    }

    private func read() async {
        guard let session = hooks.session(), let service = hooks.service(session.vaultID) else { return reset() }
        if shownSession != session { reset() }
        shownSession = session
        let current = generation
        let watch = hooks.watch()
        // Before the session with the watch is active, "no watch" is not known.
        if !isWorking, watch.isSupported, watch.isActivated,
            (try? await service.requestsWatchSeen(paired: watch.isPaired, watch: watch.switchReport)) == true
        {
            guard isCurrent(current, session) else { return }
            _ = await hooks.sync()
        }
        guard isCurrent(current, session) else { return }
        do {
            let fresh = try await service.requestsWatchState(watch: watch.switchReport)
            guard isCurrent(current, session) else { return }
            state = fresh
        } catch {
            guard isCurrent(current, session) else { return }
            state = nil
            problem = error.localizedDescription
            return
        }
        if state?.state == .removing || others.contains(where: { $0.state == .removing }) { await leave(service) }
    }

    /// Best effort, once in a while: only the Macs confirm a removal.
    private func leave(_ service: any WatchRequestsCalling) async {
        if let last = lastLeave, last.duration(to: .now) < leavePause { return }
        lastLeave = .now
        try? await service.requestsWatchLeave()
    }

    private func isCurrent(_ current: Int, _ session: RequestsSession) -> Bool {
        current == generation && hooks.session() == session
    }

    // MARK: Actions

    func turnOn() async {
        guard canTurnOn, let session = hooks.session() else { return }
        let current = generation
        isWorking = true
        problem = nil
        await setup.ask()
        guard isCurrent(current, session) else { return }
        isWorking = false
        if case .failed(let message) = setup.step { problem = message }
        await load()
    }

    /// The step of `WatchRequestsSetup` that asks for the offer of the watch: Face ID now, for exactly
    /// this watch, then the ask with its grant. Without Face ID nothing is written.
    func grant(_ service: any WatchRequestsCalling, offer: String) async throws {
        guard let session = hooks.session() else { throw VaultError(.locked, WatchRequestsSetup.openText) }
        let row = hooks.registration(session.vaultID)
        guard let registered = row.answerKey, let signer = signers.signer(team: row.team, registered: registered) else {
            throw VaultError(.answerKeyChanged, "Open Requests once, then try again.")
        }
        let grant = try await service.requestsWatchGrant(offer: offer)
        guard let message = Base64URL.decode(grant.message) else {
            throw VaultError(.internal, "This iPhone could not prepare the watch.")
        }
        let signature: Data
        do {
            signature = try await signer.sign(
                message, reason: "Turn on requests on “\(grant.watch)” for “\(grant.mac)”", everyTime: true)
        } catch {
            throw VaultError(.cancelled, Self.faceIDProblem)
        }
        guard hooks.session() == session else { throw VaultError(.locked, WatchRequestsSetup.openText) }
        try await service.requestsWatchOn(offer: offer, body: grant.body, signature: signature)
    }

    /// Off, after the confirmation of the owner. No Face ID: it only takes authority away.
    /// `other`: a watch of `others`; nil is the one of the switch.
    func turnOff(_ other: WatchSwitchState.Other? = nil) async {
        guard canEnd, let key = other.map(\.key) ?? state?.key, let session = hooks.session(),
            let service = hooks.service(session.vaultID)
        else { return }
        let current = generation
        isWorking = true
        problem = nil
        do {
            try await service.requestsWatchOff(key: key)
        } catch {
            guard isCurrent(current, session) else { return }
            isWorking = false
            problem = error.localizedDescription
            return
        }
        if other == nil { setup.stop() }
        lastLeave = nil
        // The screen says it at once; the Macs that answer now are asked at the same time.
        async let sent = hooks.sync()
        await load()
        _ = await sent
        guard isCurrent(current, session) else { return }
        isWorking = false
        await load()
    }
}
