import ApassyVaultKit
import Foundation
import Observation

/// One open session of one vault (`VaultModel.requestsSession`).
struct RequestsSession: Equatable, Sendable {
    let vaultID: String
    let epoch: Int
}

/// The Requests switch of this iPhone, in Settings › Devices.
///
/// Each action belongs to the vault session in which the owner started it. An answer that comes after
/// a lock, another vault, or `reset` (the account left this iPhone) changes nothing on the screen,
/// and no later step of that action runs.
@MainActor @Observable
final class ConnectRequestsModel {
    /// The row of this iPhone in the vault, for the key of an ask.
    struct Registration: Equatable, Sendable {
        var team: String?
        var answerKey: Data?
    }

    struct Hooks {
        var session: @MainActor () -> RequestsSession?
        var service: @MainActor (_ vaultID: String) -> (any ConnectRequestsCalling)?
        var registration: @MainActor (_ vaultID: String) -> Registration
        var deviceName: @MainActor () -> String
        /// Send the vault now; false when it waits for a later sync.
        var sync: @MainActor () async -> Bool
        /// The time of the last sync when it sent everything, else nil.
        var syncedAt: @MainActor () -> Int64? = { nil }
        /// The requests or their route changed: read them again.
        var changed: @MainActor () async -> Void
    }

    private(set) var state: ConnectRequestsState?
    private(set) var isWorking = false
    /// Why the last action did not work.
    private(set) var problem: String?
    /// The last change is on this iPhone only, until the next sync.
    private(set) var waitsForSync = false
    /// `syncedAt` when the last change did not leave this iPhone.
    @ObservationIgnored private var unsentSince: Int64?

    @ObservationIgnored private let hooks: Hooks
    @ObservationIgnored private let signers: any AnswerSigners
    /// Face ID with a context of its own: the Face ID window of the app never counts here.
    @ObservationIgnored private let freshCheck: any OwnerCheck
    @ObservationIgnored private var generation = 0
    @ObservationIgnored private var shownSession: RequestsSession?

    static let faceIDReason = "Turn on requests on this iPhone"
    static let notPendingText = "The request is not open any more. Your Mac may have answered it."
    static let faceIDProblem = "Requests stay off. Turning them on needs Face ID."

    init(hooks: Hooks, signers: any AnswerSigners, freshCheck: any OwnerCheck) {
        self.hooks = hooks
        self.signers = signers
        self.freshCheck = freshCheck
    }

    private struct Work {
        let generation: Int
        let session: RequestsSession
        let service: any ConnectRequestsCalling
    }

    private func isCurrent(_ work: Work) -> Bool {
        work.generation == generation && hooks.session() == work.session && !Task.isCancelled
    }

    /// Drop everything read: a lock, another vault, or the end of the account.
    func reset() {
        generation += 1
        state = nil
        problem = nil
        waitsForSync = false
        isWorking = false
        shownSession = nil
    }

    private func begin() -> Work? {
        guard let session = hooks.session(), let service = hooks.service(session.vaultID) else {
            reset()
            return nil
        }
        if shownSession != session { reset() }
        shownSession = session
        generation += 1
        return Work(generation: generation, session: session, service: service)
    }

    /// Read the state. It takes no turn from an action that runs.
    func load() async {
        guard !isWorking || shownSession != hooks.session(), let work = begin() else { return }
        do {
            let fresh = try await work.service.requestsState()
            guard isCurrent(work) else { return }
            let before = state
            state = fresh
            if !fresh.asked || hooks.syncedAt().map({ $0 != unsentSince }) == true { waitsForSync = false }
            if let before, before.state != fresh.state || before.paired != fresh.paired { await hooks.changed() }
        } catch {
            guard isCurrent(work) else { return }
            problem = error.localizedDescription
        }
    }

    private enum Outcome {
        /// A record changed: sync it. `ifPaired` is the text for a Mac that allowed this iPhone before
        /// the change reached it.
        case changed(ConnectRequestsState, ifPaired: String? = nil)
        /// Nothing to send; the text says why.
        case settled(ConnectRequestsState, String)
    }

    /// One action at a time. `body` runs its steps and throws `CancellationError` once stale.
    private func act(_ body: (Work) async throws -> Outcome) async {
        guard !isWorking, let work = begin() else { return }
        isWorking = true
        problem = nil
        defer { if work.generation == generation { isWorking = false } }
        do {
            let outcome = try await body(work)
            guard isCurrent(work) else { return }
            let allowedText: String?
            switch outcome {
            case .settled(let fresh, let text):
                state = fresh
                problem = text
                await hooks.changed()
                return
            case .changed(let fresh, let ifPaired):
                state = fresh
                allowedText = ifPaired
            }
            let sent = await hooks.sync()
            guard isCurrent(work) else { return }
            waitsForSync = !sent
            unsentSince = sent ? nil : hooks.syncedAt()
            // The sync can bring the answer of the Mac.
            if let settled = try? await work.service.requestsState(), isCurrent(work) { state = settled }
            guard isCurrent(work) else { return }
            if let allowedText, state?.paired == true { problem = allowedText }
            await hooks.changed()
        } catch is CancellationError {
        } catch {
            guard isCurrent(work) else { return }
            problem = error.localizedDescription
        }
    }

    /// Ask the Mac for the requests of this vault, or to move them to Apassy Connect.
    func ask() async {
        // `waiting` without an open ask: a Mac allowed this iPhone, and its keys must stay.
        guard let known = state, !known.asked, ![.noAccount, .unknown, .waiting].contains(known.state) else { return }
        await act { [self] work in
            let row = hooks.registration(work.session.vaultID)
            // A paired row whose key is not known here must not ask with another key.
            guard !known.paired || row.answerKey != nil else {
                throw VaultError(.answerKeyChanged, "Open Requests once, then try again.")
            }
            let key = try signers.askKey(
                vaultID: work.session.vaultID, team: row.team, registered: known.paired ? row.answerKey : nil,
                fresh: known.state == .removed)
            return .changed(try await work.service.requestsAsk(name: hooks.deviceName(), answerKey: key))
        }
    }

    /// Take the ask back while no Mac allowed this iPhone. An allowance wins at each point: one that is
    /// here already ends the cancel, and one that crosses it comes with the answer of the core or with
    /// the sync after it. The core keeps the key of the ask for that, so the requests work then, and the
    /// owner reads why they did not stop.
    func cancelAsk() async {
        guard state?.canCancelAsk == true else { return }
        await act { [self] work in
            _ = await hooks.sync()
            guard isCurrent(work) else { throw CancellationError() }
            let fresh = try await work.service.requestsState()
            guard isCurrent(work) else { throw CancellationError() }
            guard fresh.canCancelAsk else { return .settled(fresh, Self.notPendingText) }
            // A paired iPhone takes back only the ask of a move: its requests stay as they are.
            return .changed(
                try await work.service.requestsAskCancel(), ifPaired: fresh.paired ? nil : Self.notPendingText)
        }
    }

    /// Off works at once. On needs Face ID now, and only in the same vault session.
    func setOn(_ on: Bool) async {
        guard let known = state, known.paired, known.state == .on || known.state == .off else { return }
        guard on != (known.state == .on) else { return }
        await act { [self] work in
            if on {
                let allowed = await freshCheck.confirm(reason: Self.faceIDReason)
                guard isCurrent(work) else { throw CancellationError() }
                guard allowed else { throw VaultError(.cancelled, Self.faceIDProblem) }
            }
            return .changed(try await work.service.requestsSet(on: on))
        }
    }
}
