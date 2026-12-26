import Foundation
import Observation

@MainActor @Observable
public final class RemoteModel: OwnerCheckHandling {
    public private(set) var snapshot: RemoteSnapshot?
    public private(set) var message: String?
    public private(set) var ownerCheck: OwnerCheck?
    public private(set) var isSending = false
    public private(set) var changing = false
    public private(set) var sessionRevision = 0

    public let simulated: Bool
    private let core: MacCore
    @ObservationIgnored private let eventReload = CoreEventReload()
    @ObservationIgnored private var visibilityRequest: Task<Void, Never>?
    @ObservationIgnored private var ownerReader: Task<Void, Never>?
    @ObservationIgnored private var lease: TouchCheckLease?
    @ObservationIgnored private var checkRevision: Int?
    @ObservationIgnored private var revision = 0
    @ObservationIgnored private var visiblePages = 0

    public init(core: MacCore, simulated: Bool = false) {
        self.core = core
        self.simulated = simulated
        let events = core.ownerChecks
        ownerReader = Task { [weak self] in
            for await event in events {
                await self?.receiveCheck(event)
            }
        }
    }

    deinit { ownerReader?.cancel() }

    public func stop() {
        revision += 1
        eventReload.cancel()
        ownerReader?.cancel()
        ownerReader = nil
        clearCheck()
    }

    @discardableResult
    public func receive(_ event: CoreEvent) -> Task<Void, Never>? {
        let sessionChanged = event.topics.contains("session")
        guard sessionChanged || event.topics.contains("remote") else { return nil }
        if sessionChanged {
            sessionRevision += 1
            revision += 1
            snapshot = nil
            message = nil
        }
        return eventReload.schedule(event) { [weak self] _ in await self?.reload() }
    }

    public func reload() async {
        revision += 1
        let request = revision
        do {
            let next: RemoteSnapshot = try await core.send(RemoteRequest(op: "remote"))
            guard request == revision, !Task.isCancelled else { return }
            snapshot = next
            if !next.unlocked { clearCheck() }
        } catch {
            guard request == revision, !Task.isCancelled else { return }
            message = (error as? CoreError)?.userMessage ?? "Apassy cannot complete the remote access operation."
        }
    }

    /// The Remote page and the Add Agent sheet can show at once. The checks of the core stop
    /// only after both close.
    public func setPageVisible(_ visible: Bool) {
        visiblePages = max(0, visiblePages + (visible ? 1 : -1))
        guard visible || visiblePages == 0 else { return }
        let pending = visibilityRequest
        visibilityRequest = Task { [weak self, core] in
            await pending?.value
            let _: EmptyResult? = try? await core.send(RemoteRequest(op: "remote_visibility", visible: visible))
            if visible { await self?.reload() }
        }
    }

    /// `route`: the route to save with the first turn-on, when the owner chose none before.
    public func setEnabled(_ on: Bool, route: RemoteSnapshot.Route? = nil) async {
        await change(RemoteRequest(op: on ? "remote_on" : "remote_off", route: on ? route : nil))
    }

    public func choose(_ route: RemoteSnapshot.Route) async {
        await change(RemoteRequest(op: "remote_route", route: route))
    }

    public func remove(_ id: UInt64) async {
        await change(RemoteRequest(op: "remote_agent_remove", id: id))
    }

    public func retry(port: UInt16? = nil) async {
        await change(RemoteRequest(op: "remote_retry", port: port))
    }

    private func change(_ request: RemoteRequest) async {
        guard !changing, snapshot?.unlocked == true else { return }
        changing = true
        let session = sessionRevision
        checkRevision = request.op == "remote_on" ? sessionRevision : nil
        message = nil
        defer {
            changing = false
            checkRevision = nil
            clearCheck()
        }
        do {
            let result: RemoteMutation = try await core.send(request)
            if result.restart == true, session == sessionRevision {
                message = "Removed here. Remote access restarts to finish it."
            }
        } catch let error as CoreError where error == .cancelled || error == .locked {
            // The core withdrew or cancelled the check.
        } catch {
            if session == sessionRevision, snapshot?.unlocked == true { message = (error as? CoreError)?.userMessage ?? "Apassy cannot complete the remote access operation." }
        }
        await reload()
    }

    private func receiveCheck(_ data: String) async {
        guard let event = try? JSONDecoder().decode(OwnerCheckEvent.self, from: Data(data.utf8)) else { return }
        switch event {
        case .check(let check) where check.subject == "remote":
            guard checkRevision == sessionRevision else {
                try? await core.ownerCheckFinish(check.checkID, outcome: .cancelled)
                return
            }
            clearCheck()
            ownerCheck = check
        case .cancel(let id) where ownerCheck?.checkID == id:
            clearCheck()
        default:
            break
        }
    }

    private func clearCheck() {
        lease?.invalidate()
        lease = nil
        ownerCheck = nil
    }

    public func attachTouch(_ lease: TouchCheckLease, checkID: String) -> Bool {
        guard ownerCheck?.checkID == checkID, ownerCheck?.method == .touchID else {
            lease.invalidate()
            return false
        }
        if self.lease !== lease { self.lease?.invalidate() }
        self.lease = lease
        return true
    }

    public func finishTouch(_ id: String, outcome: OwnerCheckOutcome) async {
        guard ownerCheck?.method == .touchID, outcome != .passphrase else { return }
        await finish(id, outcome: outcome)
    }

    public func usePassphrase(checkID: String?) async {
        guard let checkID, ownerCheck?.allowPassphrase == true else { return }
        await finish(checkID, outcome: .usePassphrase)
    }

    public func submitOwnerCheck(passphrase: VaultPassphrase, checkID: String) async {
        guard ownerCheck?.method == .passphrase else { return }
        await finish(checkID, outcome: .passphrase, passphrase: passphrase)
    }

    public func cancel(checkID: String?) async {
        guard let checkID else { return }
        await finish(checkID, outcome: .cancelled)
    }

    private func finish(_ id: String, outcome: OwnerCheckOutcome, passphrase: VaultPassphrase? = nil) async {
        guard ownerCheck?.checkID == id, !isSending else { return }
        isSending = true
        defer { isSending = false }
        do {
            try await core.ownerCheckFinish(id, outcome: outcome, passphrase: passphrase)
            if ownerCheck?.checkID == id { clearCheck() }
        } catch {
            if ownerCheck?.checkID == id { message = (error as? CoreError)?.userMessage ?? "Apassy cannot complete the remote access operation." }
        }
    }
}
