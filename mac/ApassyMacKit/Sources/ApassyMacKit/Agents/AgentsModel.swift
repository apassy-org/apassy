import Foundation
import Observation

@MainActor @Observable
public final class AgentsModel: OwnerCheckHandling {
    public private(set) var agents: [AgentSummary] = []
    public private(set) var hosts: [AgentHostOption] = []
    public private(set) var selection: UInt64?
    public private(set) var detail: AgentDetails?
    public private(set) var message: String?
    public private(set) var loaded = false
    public private(set) var isAdding = false
    public private(set) var add = AddAgentMachine()
    public private(set) var ownerCheck: OwnerCheck?
    public private(set) var isSending = false
    public let simulated: Bool
    public let exceptionEditor: ItemEditModel

    private let core: MacCore
    @ObservationIgnored private var ownerReader: Task<Void, Never>?
    @ObservationIgnored private var touchLease: TouchCheckLease?
    @ObservationIgnored private var leasedToken: AgentSetupToken?
    @ObservationIgnored private var addRun: UUID?
    @ObservationIgnored private var setupID: String?
    @ObservationIgnored private var pollActive = false
    @ObservationIgnored private var pollAgain = false
    @ObservationIgnored private var reloadNumber = 0
    @ObservationIgnored private let eventReload = CoreEventReload()

    public init(core: MacCore, simulated: Bool = false) {
        self.core = core
        self.simulated = simulated
        self.exceptionEditor = ItemEditModel(core: core)
        exceptionEditor.start()
        let events = core.ownerChecks
        ownerReader = Task { [weak self] in
            for await event in events {
                self?.receiveCheck(event)
            }
        }
    }

    deinit {
        ownerReader?.cancel()
        leasedToken?.clear()
        if let setupID {
            let core = core
            Task { try? await core.finishAgentSetup(setupID) }
        }
    }

    public func stop() {
        eventReload.cancel()
        ownerReader?.cancel()
        ownerReader = nil
        clearCheck()
        exceptionEditor.stop()
    }

    @discardableResult
    public func receive(_ event: CoreEvent) async -> Task<Void, Never>? {
        let editorReload = await exceptionEditor.receive(event)
        guard event.topics.contains("session") || event.topics.contains("agents") else { return editorReload }
        return eventReload.schedule(event) { [weak self] in await self?.reloadForEvent($0) }
    }

    private func reloadForEvent(_ event: CoreEvent) async {
        if event.topics.contains("session") {
            if let session = try? await core.session(), session.state != .unlocked {
                await dismissAdd()
                agents = []
                detail = nil
                selection = nil
            }
        }
        if event.topics.contains("agents") { await pollSetup() }
        await reload()
    }

    public func reload() async {
        reloadNumber += 1
        let number = reloadNumber
        do {
            let list = try await core.agents()
            guard number == reloadNumber, !Task.isCancelled else { return }
            agents = list.agents
            hosts = list.hosts
            loaded = true
            message = nil
            if let selection, !agents.contains(where: { $0.id == selection }) {
                self.selection = nil
                detail = nil
            }
            if let selection { await loadDetail(selection) }
        } catch {
            guard number == reloadNumber, !Task.isCancelled else { return }
            loaded = true
            agents = []
            hosts = []
            detail = nil
            selection = nil
            if let error = error as? CoreError, error == .locked || error == .noVault {
                message = nil
                return
            }
            message = messageFor(error)
        }
    }

    public func select(_ id: UInt64?) async {
        guard selection != id else { return }
        selection = id
        detail = nil
        if let id { await loadDetail(id) }
    }

    private func loadDetail(_ id: UInt64) async {
        let version = reloadNumber
        do {
            let midnight = Calendar.current.startOfDay(for: .now).timeIntervalSince1970
            let next = try await core.agent(id: id, since: UInt64(max(0, midnight)))
            guard selection == id, version == reloadNumber else { return }
            detail = next
        } catch {
            guard selection == id, version == reloadNumber else { return }
            detail = nil
            if error as? CoreError != .notFound { message = messageFor(error) }
        }
    }

    public func showAdd() {
        guard !isAdding else { return }
        add = AddAgentMachine(host: hosts.first(where: { $0.available })?.host ?? .claudeCode)
        ownerCheck = nil
        isAdding = true
    }

    public func choose(_ host: AgentHost) {
        guard hosts.contains(where: { $0.host == host && $0.available }) else { return }
        add.choose(host)
    }

    public func startSetup() async {
        guard isAdding, case .choosing(let host) = add.phase,
              hosts.contains(where: { $0.host == host && $0.available }) else { return }
        let run = UUID()
        addRun = run
        add.begin()
        do {
            let reply = try await core.addAgent(host)
            guard addRun == run else {
                try? await core.finishAgentSetup(reply.setup)
                return
            }
            setupID = reply.setup
            await pollSetup()
        } catch {
            guard addRun == run else { return }
            add.fail(code: "setup_failed", message: messageFor(error))
            clearCheck()
        }
    }

    /// Replace the connection of another vault that the failed setup showed.
    public func replaceConnection() async {
        guard isAdding, add.beginReplace() else { return }
        let host = add.host
        let run = UUID()
        addRun = run
        do {
            let reply = try await core.addAgent(host, replace: true)
            guard addRun == run else {
                try? await core.finishAgentSetup(reply.setup)
                return
            }
            setupID = reply.setup
            await pollSetup()
        } catch {
            guard addRun == run else { return }
            add.fail(code: "setup_failed", message: messageFor(error))
            clearCheck()
        }
    }

    public func dismissAdd() async {
        guard isAdding || setupID != nil else { return }
        let setup = setupID
        setupID = nil
        addRun = nil
        add.dismiss()
        leasedToken = nil
        clearCheck()
        isAdding = false
        if let setup { try? await core.finishAgentSetup(setup) }
    }

    public func remove(_ id: UInt64) async -> Bool {
        do {
            _ = try await core.removeAgent(id: id)
            if selection == id {
                selection = nil
                detail = nil
            }
            await reload()
            return true
        } catch {
            message = messageFor(error)
            return false
        }
    }

    private func pollSetup() async {
        if pollActive {
            pollAgain = true
            return
        }
        pollActive = true
        repeat {
            pollAgain = false
            if let id = setupID, let run = addRun {
                await readSetup(id, run: run)
            }
        } while pollAgain
        pollActive = false
    }

    private func readSetup(_ id: String, run: UUID) async {
        do {
            let status = try await core.agentSetup(id)
            guard addRun == run else {
                status.token?.clear()
                return
            }
            leasedToken = status.token
            add.apply(status)
            if status.state != .checking { clearCheck() }
            guard !add.inProgress else { return }
            setupID = nil
            try? await core.finishAgentSetup(id)
            guard addRun == run else { return }
            await reload()
            if let agentID = status.agentID { await select(agentID) }
        } catch {
            guard addRun == run else { return }
            setupID = nil
            add.fail(code: "setup_failed", message: messageFor(error))
            clearCheck()
            try? await core.finishAgentSetup(id)
        }
    }

    private func receiveCheck(_ data: String) {
        let bytes = Data(data.utf8)
        let decoder = JSONDecoder()
        guard let event = try? decoder.decode(OwnerCheckEvent.self, from: bytes) else { return }
        switch event {
        case .check(let check):
            guard isAdding, add.inProgress, check.subject == "agent_setup" else { return }
            clearCheck()
            ownerCheck = check
        case .cancel(let id):
            if ownerCheck?.checkID == id { clearCheck() }
        }
    }

    private func clearCheck() {
        touchLease?.invalidate()
        touchLease = nil
        ownerCheck = nil
    }

    public func attachTouch(_ lease: TouchCheckLease, checkID: String) -> Bool {
        guard ownerCheck?.checkID == checkID, ownerCheck?.method == .touchID else {
            lease.invalidate()
            return false
        }
        if touchLease !== lease { touchLease?.invalidate() }
        touchLease = lease
        return true
    }

    public func finishTouch(_ id: String, outcome: OwnerCheckOutcome) async {
        guard ownerCheck?.method == .touchID else { return }
        await finish(id, outcome: outcome)
    }

    public func usePassphrase(checkID: String? = nil) async {
        guard let check = ownerCheck, check.checkID == checkID, check.allowPassphrase else { return }
        await finish(check.checkID, outcome: .usePassphrase)
    }

    public func submitOwnerCheck(passphrase: VaultPassphrase, checkID: String) async {
        guard ownerCheck?.method == .passphrase else { return }
        await finish(checkID, outcome: .passphrase, passphrase: passphrase)
    }

    public func cancel(checkID: String?) async {
        guard ownerCheck?.checkID == checkID else { return }
        await dismissAdd()
    }

    private func finish(_ id: String, outcome: OwnerCheckOutcome, passphrase: VaultPassphrase? = nil) async {
        guard ownerCheck?.checkID == id else { return }
        let run = addRun
        clearCheck()
        isSending = true
        defer { isSending = false }
        do {
            try await core.ownerCheckFinish(id, outcome: outcome, passphrase: passphrase)
        } catch {
            if addRun == run, error as? CoreError != .notFound {
                add.fail(code: "setup_failed", message: messageFor(error))
                if let setupID { try? await core.finishAgentSetup(setupID) }
                setupID = nil
            }
        }
    }

    private func messageFor(_ error: any Error) -> String {
        let coreError = error as? CoreError
        if let message = coreError?.message { return message }
        return switch coreError?.kind {
        case .busy: "Another owner check or agent setup is active."
        case .unavailable: "Agent setup is not available."
        case .locked, .noVault: "Unlock the vault first."
        case .cancelled: "Agent setup was cancelled."
        case .internal(let text): text
        default: "Apassy cannot complete the agent operation."
        }
    }
}
