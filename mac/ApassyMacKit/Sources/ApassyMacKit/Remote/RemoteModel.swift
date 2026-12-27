import Foundation
import Observation

@MainActor @Observable
public final class RemoteCredentialChoice: Identifiable {
    public let agent: RemoteSnapshot.Agent
    public let fromSetup: Bool
    public var search = ""
    public fileprivate(set) var loading = true
    public fileprivate(set) var message: String?
    public fileprivate(set) var wanted: Set<UInt64> = []
    private var duplicates: Set<UInt64> = []
    fileprivate var list: RemoteCredentials? {
        didSet {
            let groups = Dictionary(grouping: list?.items ?? []) { "\($0.kind.rawValue):\($0.name)" }
            duplicates = Set(groups.values.filter { $0.count > 1 }.flatMap { $0.map(\.id) })
        }
    }
    fileprivate let unlock: String?

    fileprivate init(agent: RemoteSnapshot.Agent, fromSetup: Bool, unlock: String?) {
        self.agent = agent
        self.fromSetup = fromSetup
        self.unlock = unlock
    }

    public var hasList: Bool { list != nil }
    public var restricted: Bool { list?.restricted == true }
    public var empty: Bool { list?.items.isEmpty == true }
    public var matches: [RemoteCredential] {
        let query = search.trimmingCharacters(in: .whitespacesAndNewlines)
        return list?.items.filter { query.isEmpty || $0.name.localizedCaseInsensitiveContains(query) } ?? []
    }
    public var changed: Bool {
        restricted && wanted != Set(list?.items.filter(\.chosen).map(\.id) ?? [])
    }
    public var additions: [RemoteCredential] {
        list?.items.filter { !$0.chosen && wanted.contains($0.id) } ?? []
    }
    public var removals: [RemoteCredential] {
        list?.items.filter { $0.chosen && !wanted.contains($0.id) } ?? []
    }

    public func needsItemID(_ item: RemoteCredential) -> Bool { duplicates.contains(item.id) }

    public func toggle(_ item: RemoteCredential) {
        guard restricted, !item.fixed else { return }
        if wanted.remove(item.id) == nil { wanted.insert(item.id) }
    }

    fileprivate func clear() {
        search = ""
        wanted = []
        list = nil
        message = nil
        loading = false
    }
}

@MainActor @Observable
public final class RemoteModel: OwnerCheckHandling {
    public private(set) var snapshot: RemoteSnapshot?
    public private(set) var message: String?
    public private(set) var ownerCheck: OwnerCheck?
    public private(set) var isSending = false
    public private(set) var changing = false
    public private(set) var sessionRevision = 0
    public private(set) var choice: RemoteCredentialChoice?
    @ObservationIgnored private var unlock: String?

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
        closeCredentials()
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
            closeCredentials()
            unlock = nil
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
            let currentUnlock = await core.activeUnlockID
            let next: RemoteSnapshot = try await core.send(RemoteRequest(op: "remote"))
            guard request == revision, !Task.isCancelled else { return }
            snapshot = next
            unlock = currentUnlock
            if !next.unlocked {
                closeCredentials()
                clearCheck()
            } else if let choice, next.loaded, !next.agents.contains(where: { $0.id == choice.agent.id }) {
                removed(choice)
            }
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

    public func chooseCredentials(_ agent: RemoteSnapshot.Agent, fromSetup: Bool = false) {
        guard !changing, choice == nil, snapshot?.unlocked == true,
              snapshot?.agents.contains(where: { $0.id == agent.id }) == true else { return }
        choice = RemoteCredentialChoice(agent: agent, fromSetup: fromSetup, unlock: unlock)
    }

    public func closeCredentials() {
        guard let choice else { return }
        withdrawCheck()
        choice.clear()
        self.choice = nil
    }

    private func withdrawCheck() {
        checkRevision = nil
        if let id = ownerCheck?.checkID {
            clearCheck()
            Task { [core] in try? await core.ownerCheckFinish(id, outcome: .cancelled) }
        }
    }

    private func removed(_ choice: RemoteCredentialChoice) {
        withdrawCheck()
        choice.clear()
        choice.message = "This agent was removed."
    }

    public func loadCredentials(_ choice: RemoteCredentialChoice) async {
        guard self.choice === choice else { return }
        choice.loading = true
        defer { choice.loading = false }
        do {
            let request = RemoteRequest(op: "remote_credentials", id: choice.agent.id)
            let list: RemoteCredentials = try await VaultFence.$unlockID.withValue(choice.unlock) {
                try await core.send(request)
            }
            guard self.choice === choice, choice.loading else { return }
            choice.list = list
            choice.wanted = Set(list.items.filter(\.chosen).map(\.id))
        } catch {
            guard self.choice === choice, choice.loading else { return }
            switch error {
            case CoreError.notFound: removed(choice)
            case CoreError.changed, CoreError.locked, CoreError.noVault: closeCredentials()
            default: choice.message = "Could not load credentials."
            }
        }
    }

    public func saveCredentials(_ choice: RemoteCredentialChoice) async {
        guard self.choice === choice, !changing, !choice.loading, choice.changed, let list = choice.list else { return }
        changing = true
        checkRevision = sessionRevision
        choice.message = nil
        defer {
            changing = false
            checkRevision = nil
            clearCheck()
        }
        do {
            let _: RemoteMutation = try await core.send(RemoteRequest(
                op: "remote_credentials_save", id: choice.agent.id, seen: list.seen, wanted: choice.wanted.sorted()
            ))
            if self.choice === choice { closeCredentials() }
        } catch {
            guard self.choice === choice, choice.hasList else { return }
            switch error {
            case CoreError.cancelled: choice.message = "Check cancelled."
            case CoreError.locked, CoreError.noVault: closeCredentials()
            case CoreError.notFound: removed(choice)
            case CoreError.changed, CoreError.remoteSyncFailed:
                choice.clear()
                await loadCredentials(choice)
                guard self.choice === choice else { return }
                if error as? CoreError == .remoteSyncFailed {
                    choice.message = CoreError.remoteSyncFailed.userMessage
                } else if choice.hasList {
                    choice.message = "The list changed. Review it again."
                }
            default: choice.message = (error as? CoreError)?.userMessage ?? "Could not save credentials."
            }
        }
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
