import ApassyVaultKit
import Foundation
import Observation

/// The Apple Watch of this iPhone on Apassy Connect (connect-requests-v1 section 8): this iPhone asks
/// a Mac for the watch, gives the watch its sealed keys, and passes its requests on.
///
/// Nothing of the watch stays here: the offer and the keys go straight on, and an answer waits in
/// memory only (`WatchForwardServer`). Each ask belongs to one vault session, as in
/// `ConnectRequestsModel`.
@MainActor @Observable
final class WatchRequestsSetup {
    enum Step: Equatable {
        case ready
        case asking
        /// A Mac must allow the watch. `sent`: the ask left this iPhone.
        case waiting(sent: Bool)
        /// The watch has its keys.
        case delivered
        /// The watch took its ask back. `sent`: that left this iPhone.
        case cancelled(sent: Bool)
        /// The watch cancelled, but no ask was open: a Mac may have allowed it before.
        case notPending
        case failed(String)
    }

    struct Hooks {
        var session: @MainActor () -> RequestsSession?
        var service: @MainActor (_ vaultID: String) -> (any WatchRequestsCalling)?
        var sync: @MainActor () async -> Bool
        /// The offer of the watch for a vault. It throws a sentence for the owner.
        var begin: @MainActor (_ vaultID: String) async throws -> String
        /// One relay request of the watch, off the main actor.
        var forward: @Sendable (_ request: String) async throws -> String
        /// Tell the watch that its keys changed. False: the watch did not get it.
        var notify: @MainActor (_ vaultID: String) async -> Bool = { _ in false }
        /// Write the ask for the offer. The switch of the watch confirms it with Face ID first
        /// (`WatchSwitchModel.grant`).
        var write: @MainActor (_ service: any WatchRequestsCalling, _ offer: String) async throws -> Void = {
            try await $0.requestsWatchAsk(offer: $1)
        }
    }

    private(set) var step = Step.ready

    @ObservationIgnored private let hooks: Hooks
    @ObservationIgnored private let server: WatchForwardServer
    @ObservationIgnored private var generation = 0
    /// The write of the ask that runs, or of the last one: a cancel comes after it.
    @ObservationIgnored private var writing: Task<Void, any Error>?
    /// The last offer that the watch cancelled. An ask that is not written yet stops at it.
    @ObservationIgnored private var cancelledOffer: String?
    /// The last offer that this iPhone gave up before it asked: the watch stops waiting for it.
    @ObservationIgnored private var droppedOffer: String?
    /// The offer of the last ask, to see its end.
    @ObservationIgnored private var sentOffer: String?
    /// The sync after a cancel.
    @ObservationIgnored private(set) var cancelSync: Task<Void, Never>?

    /// The revision of each vault that the watch knows of (`requestsWatchRevision`).
    @ObservationIgnored private var toldRevisions: [String: String] = [:]
    @ObservationIgnored private var isTelling = false

    /// Fixed texts, not state: `nonisolated`, so a message handler off the main actor can reply with them.
    nonisolated static let openText = "Open Apassy on your iPhone and unlock it."
    nonisolated static let otherVaultText = "Open the vault of this watch on your iPhone."
    nonisolated static let refusedText = "Your Mac did not allow this watch."
    nonisolated static let droppedText = "This watch was not turned on. Start again on your iPhone."

    init(hooks: Hooks) {
        self.hooks = hooks
        server = WatchForwardServer(forward: hooks.forward)
    }

    /// The account left this iPhone, or the vault locked: running steps show nothing, and no answer
    /// of the watch stays in memory.
    func reset() {
        generation += 1
        step = .ready
        sentOffer = nil
        toldRevisions = [:]
        Task { [server] in await server.reset() }
    }

    /// The owner turned the watch off: nothing waits for it any more.
    func stop() {
        droppedOffer = sentOffer ?? droppedOffer
        reset()
    }

    /// The app left the screen: the core has no keys now, so no answer waits either.
    func enterBackground() {
        Task { [server] in await server.reset() }
    }

    /// Tell the watch to ask for its keys again when a queue of a Mac, a device, or a key changed. Once
    /// for each change that the watch got; a watch that is away gets it at the next call, and it asks by
    /// itself when it opens.
    func refreshWatch() async {
        guard !isTelling, let session = hooks.session(), let service = hooks.service(session.vaultID) else { return }
        isTelling = true
        defer { isTelling = false }
        await checkAsk(session, service)
        guard let revision = try? await service.requestsWatchRevision(), hooks.session() == session,
            toldRevisions[session.vaultID] != revision
        else { return }
        if await hooks.notify(session.vaultID), hooks.session() == session {
            toldRevisions[session.vaultID] = revision
        }
    }

    /// A connected watch does not ask for its keys while it waits, so a refusal of the Mac shows here.
    private func checkAsk(_ session: RequestsSession, _ service: any WatchRequestsCalling) async {
        guard case .waiting = step, let offer = sentOffer else { return }
        let current = generation
        do {
            _ = try await service.requestsWatchHandoff(offer: offer)
        } catch let error as VaultError where error.code == .notAllowed {
            guard isCurrent(current, session), case .waiting = step else { return }
            step = .failed(Self.refusedText)
        } catch {}
    }

    /// Ask a Mac to allow the watch in the open vault.
    func ask() async {
        guard step != .asking else { return }
        guard let session = hooks.session(), let service = hooks.service(session.vaultID) else {
            step = .failed("Unlock the vault first.")
            return
        }
        generation += 1
        let current = generation
        step = .asking
        writing = nil
        cancelledOffer = nil
        sentOffer = nil
        var unsent: String?
        do {
            let offer = try await hooks.begin(session.vaultID)
            unsent = offer
            guard isCurrent(current, session) else {
                droppedOffer = offer
                return
            }
            guard offer != cancelledOffer else {
                step = .cancelled(sent: true)
                return
            }
            let write = Task { [hooks] in try await hooks.write(service, offer) }
            writing = write
            try await write.value
            unsent = nil
            guard isCurrent(current, session) else { return }
            let sent = await hooks.sync()
            guard isCurrent(current, session) else { return }
            // The watch can have its keys already: a Mac allowed it before.
            if step == .asking {
                step = .waiting(sent: sent)
                sentOffer = offer
            }
        } catch {
            if let unsent { droppedOffer = unsent }
            guard isCurrent(current, session) else { return }
            step = .failed(error.localizedDescription)
        }
    }

    /// False once the step is stale; a changed vault session also ends what the screen shows.
    private func isCurrent(_ current: Int, _ session: RequestsSession) -> Bool {
        guard current == generation else { return false }
        guard hooks.session() == session else {
            step = .ready
            return false
        }
        return true
    }

    /// The reply for a message of the watch. Nil: not a message of the requests.
    func reply(to message: [String: String]) async -> [String: String]? {
        if let request = WatchRequestsMessage.handoffRequest(message) {
            return await handoff(vaultID: request.vaultID, offer: request.offer)
        }
        if let request = WatchRequestsMessage.cancelRequest(message) {
            return await cancel(vaultID: request.vaultID, offer: request.offer)
        }
        return await server.reply(to: message)
    }

    /// Take back the ask for exactly this offer. The core compares the keys of the watch and the account
    /// key of this iPhone. It never ends an allowance: then no ask is open.
    private func cancel(vaultID: String, offer: String) async -> [String: String] {
        guard let session = hooks.session() else { return WatchRequestsMessage.errorReply(Self.openText) }
        guard session.vaultID == vaultID, let service = hooks.service(vaultID) else {
            return WatchRequestsMessage.errorReply(Self.otherVaultText)
        }
        cancelledOffer = offer
        _ = await writing?.result
        guard hooks.session() == session else { return WatchRequestsMessage.errorReply(Self.openText) }
        let cancelled: Bool
        do {
            cancelled = try await service.requestsWatchCancel(offer: offer)
        } catch let error as VaultError where error.code == .notAllowed {
            return WatchRequestsMessage.cancelRefusedReply()
        } catch {
            return WatchRequestsMessage.errorReply(error.localizedDescription)
        }
        // The answer is true for the watch also after a lock. The screen belongs to the session, and an
        // ask that waits for its offer goes on (`ask` stops at the cancelled one).
        guard hooks.session() == session else { return WatchRequestsMessage.cancelReply(cancelled) }
        let ends = step != .asking || writing != nil
        if ends {
            generation += 1
            step = cancelled ? .cancelled(sent: false) : .notPending
        }
        if cancelled {
            let current = generation
            // The watch does not wait for the sync: WatchConnectivity gives up a late reply.
            cancelSync = Task { [weak self] in
                guard let self else { return }
                let sent = await hooks.sync()
                if ends, sent, isCurrent(current, session) { step = .cancelled(sent: true) }
            }
        }
        return WatchRequestsMessage.cancelReply(cancelled)
    }

    private func handoff(vaultID: String, offer: String) async -> [String: String] {
        if offer == droppedOffer { return WatchRequestsMessage.endedReply(Self.droppedText) }
        guard let session = hooks.session() else { return WatchRequestsMessage.errorReply(Self.openText) }
        guard session.vaultID == vaultID, let service = hooks.service(vaultID) else {
            return WatchRequestsMessage.errorReply(Self.otherVaultText)
        }
        let current = generation
        do {
            var sealed: String
            do {
                sealed = try await service.requestsWatchHandoff(offer: offer)
            } catch let error as VaultError where error.code == .notReady {
                // The allowance of the Mac comes with a sync.
                guard hooks.session() == session, await hooks.sync() else { return WatchRequestsMessage.notReadyReply() }
                guard hooks.session() == session else { return WatchRequestsMessage.errorReply(Self.openText) }
                if step == .waiting(sent: false) { step = .waiting(sent: true) }
                sealed = try await service.requestsWatchHandoff(offer: offer)
            }
            guard hooks.session() == session else { return WatchRequestsMessage.errorReply(Self.openText) }
            switch step {
            case .asking, .waiting: step = .delivered
            case .ready, .delivered, .cancelled, .notPending, .failed: break
            }
            return WatchRequestsMessage.handoffReply(sealed)
        } catch let error as VaultError where error.code == .notReady {
            return WatchRequestsMessage.notReadyReply()
        } catch let error as VaultError where error.code == .notAllowed {
            guard hooks.session() == session else { return WatchRequestsMessage.errorReply(Self.openText) }
            // The answer can be about the ask before the one that goes out now.
            guard current == generation, step != .asking else { return WatchRequestsMessage.notReadyReply() }
            switch step {
            case .cancelled, .notPending: return WatchRequestsMessage.notReadyReply()
            case .waiting: step = .failed(Self.refusedText)
            case .ready, .asking, .delivered, .failed: break
            }
            return WatchRequestsMessage.errorReply(Self.refusedText + " Ask again on your iPhone.")
        } catch {
            return WatchRequestsMessage.errorReply(error.localizedDescription)
        }
    }
}
