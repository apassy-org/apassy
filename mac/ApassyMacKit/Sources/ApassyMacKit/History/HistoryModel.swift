import Foundation
import Observation

@MainActor @Observable
public final class HistoryModel: OwnerCheckHandling {
    public struct ActionMessage {
        public let text: String
        public let tone: Tone
    }

    public private(set) var entries: [HistoryEntry] = []
    public private(set) var groups: [HistoryPresentation.Group] = []
    public private(set) var agents: [String] = []
    public private(set) var filter: HistoryFilter = .all
    public private(set) var agent: String?
    public private(set) var agentID: UInt64?
    public private(set) var pages = 1
    public private(set) var more = false
    public private(set) var noneYet = false
    public private(set) var selection: String?
    public private(set) var detail: PastDetail?
    public private(set) var attempt: HistoryAttempt?
    public private(set) var machine = HistoryMachine()
    public private(set) var actionMessage: ActionMessage?
    public private(set) var error: String?
    public private(set) var isLoading = true
    public private(set) var isSending = false

    @ObservationIgnored private let core: MacCore
    @ObservationIgnored private let calendar: Calendar
    @ObservationIgnored private let now: () -> Date
    @ObservationIgnored private let resultHold: Duration
    @ObservationIgnored private let eventReload = CoreEventReload()
    @ObservationIgnored private var visible = false
    @ObservationIgnored private var generation = 0
    @ObservationIgnored private var listRead = 0
    @ObservationIgnored private var detailRead = 0
    @ObservationIgnored private var stamp: String?
    @ObservationIgnored private var routedDecision: UInt64?
    @ObservationIgnored private var checkReader: Task<Void, Never>?
    @ObservationIgnored private var hold: Task<Void, Never>?
    @ObservationIgnored private var earlyCheck: OwnerCheck?
    @ObservationIgnored private var touchLease: TouchCheckLease?

    public init(
        core: MacCore, calendar: Calendar = .autoupdatingCurrent, now: @escaping () -> Date = Date.init,
        resultHold: Duration = .milliseconds(900)
    ) {
        self.core = core
        self.calendar = calendar
        self.now = now
        self.resultHold = resultHold
    }

    public var ownerCheck: OwnerCheck? { machine.strip?.check }

    public var selected: HistoryEntry? { entries.first { $0.key == selection } }

    public var message: String? { actionMessage?.text }

    public func timestamp(_ at: TimeInterval) -> String {
        HistoryPresentation.timestamp(at, calendar: calendar, now: now())
    }

    public var isChecking: Bool {
        if case .checking = machine.state { return true }
        return false
    }

    public func start() {
        guard checkReader == nil else { return }
        checkReader = Task { [weak self, checks = core.ownerChecks] in
            for await json in checks {
                guard let self, !Task.isCancelled else { return }
                if let event = try? JSONDecoder().decode(OwnerCheckEvent.self, from: Data(json.utf8)) {
                    await self.handle(event)
                }
            }
        }
    }

    public func stop() {
        hide()
        checkReader?.cancel()
        checkReader = nil
    }

    public func show(route: HistoryRoute? = nil) async {
        start()
        visible = true
        if route != nil, isSending || isChecking { invalidate() }
        switch route {
        case .agent(let id):
            agent = nil
            agentID = id
            filter = .all
            selection = nil
            routedDecision = nil
            await loadFirstPage()
        case .entry(let id):
            routedDecision = id
            selection = entries.first { $0.detail && $0.id == id }?.key
            detail = nil
            await load()
        case nil:
            await load()
        }
    }

    public var agentLabel: String {
        if let agent { return agent }
        if agentID != nil { return entries.first?.agent ?? "Selected Agent" }
        return "All Agents"
    }

    public func hide() {
        visible = false
        eventReload.cancel()
        invalidate()
    }

    @discardableResult
    public func receive(_ event: CoreEvent) -> Task<Void, Never>? {
        let sessionChanged = event.topics.contains("session")
        if sessionChanged { invalidate() }
        let forceTopics: Set<String> = ["questions", "items", "agents"]
        guard visible, sessionChanged || event.topics.contains("history") || !forceTopics.isDisjoint(with: event.topics)
        else { return nil }
        return eventReload.schedule(event) { [weak self] pending in
            await self?.load(force: !forceTopics.isDisjoint(with: pending.topics))
        }
    }

    public func setFilter(_ filter: HistoryFilter) async {
        guard self.filter != filter else { return }
        self.filter = filter
        routedDecision = nil
        await loadFirstPage()
    }

    public func setAgent(_ agent: String?) async {
        guard self.agent != agent || agentID != nil else { return }
        self.agent = agent
        agentID = nil
        routedDecision = nil
        await loadFirstPage()
    }

    private func loadFirstPage() async {
        pages = 1
        await load(force: true)
    }

    public func showMore() async {
        guard more, pages < 10, !isLoading else { return }
        pages += 1
        await load(force: true)
    }

    public func select(_ key: String?) async {
        guard (selection != key || routedDecision != nil), !isSending, !isChecking else { return }
        routedDecision = nil
        selection = key
        detail = nil
        actionMessage = nil
        await loadDetail()
    }

    public func load(force: Bool = false) async {
        if force { stamp = nil }
        listRead += 1
        let read = listRead
        isLoading = true
        defer { if listRead == read { isLoading = false } }
        do {
            let snapshot: HistorySnapshot = try await core.send(
                HistoryRequest(pages: pages, filter: filter, agent: agent, agentID: agentID, stamp: stamp)
            )
            guard listRead == read, !Task.isCancelled else { return }
            stamp = snapshot.stamp
            if !snapshot.unchanged {
                entries = snapshot.entries ?? []
                agents = snapshot.agents ?? []
                more = snapshot.more == true && pages < 10
                noneYet = snapshot.noneYet == true
                if let routedDecision {
                    selection = entries.first { $0.detail && $0.id == routedDecision }?.key
                } else if selected == nil, !isSending, !isChecking {
                    selection = entries.first?.key
                    detail = nil
                }
            }
            groups = HistoryPresentation.groups(entries, calendar: calendar, now: now())
            attempt = snapshot.attempt
            if let attempt, let text = machine.update(attempt) {
                releaseTouch()
                actionMessage = ActionMessage(text: text, tone: attempt.state == .success ? .success : .warning)
                holdResult()
            }
            error = nil
            if !snapshot.unchanged || detail == nil { await loadDetail() }
        } catch {
            guard listRead == read, !Task.isCancelled else { return }
            if error as? CoreError == .locked || error as? CoreError == .noVault {
                invalidate()
                isLoading = false
            }
            self.error = failureMessage(error, fallback: "Apassy could not read History.")
        }
    }

    public func act(_ button: NextButton.ID) async {
        guard !isSending, !isChecking, let detail,
              detail.next.contains(where: { $0.buttons.contains(where: { $0.id == button && $0.target == nil }) }) else { return }
        isSending = true
        let current = generation
        hold?.cancel()
        machine.reset()
        actionMessage = nil
        do {
            let result: HistoryActResult = try await core.send(
                HistoryActRequest(id: detail.id, view: detail.view, button: button)
            )
            guard current == generation else { return }
            switch result.state {
            case .done:
                actionMessage = result.message.map { ActionMessage(text: $0, tone: .success) }
            case .checking:
                if let id = result.attempt { machine.begin(id) }
            }
        } catch {
            guard current == generation else { return }
            actionMessage = ActionMessage(
                text: failureMessage(error, fallback: "Apassy could not change the rule."),
                tone: .warning
            )
        }
        isSending = false
        if let earlyCheck {
            self.earlyCheck = nil
            await handle(.check(earlyCheck))
        }
        if current == generation { await load(force: true) }
    }

    func handle(_ event: OwnerCheckEvent) async {
        switch event {
        case .check(let check):
            guard check.subject == "history" else { return }
            if isSending, !isChecking {
                earlyCheck = check
            } else if machine.show(check) {
                if touchLease?.checkID != check.checkID { releaseTouch() }
            } else if check.method == .unknown, case .checking(check.attempt) = machine.state {
                try? await core.ownerCheckFinish(check.checkID, outcome: .unavailable)
            } else if machine.strip?.check.checkID != check.checkID {
                try? await core.ownerCheckFinish(check.checkID, outcome: .cancelled)
            }
        case .cancel(let id):
            if earlyCheck?.checkID == id { earlyCheck = nil }
            if machine.hide(checkID: id) { releaseTouch() }
        }
    }

    public func attachTouch(_ lease: TouchCheckLease, checkID: String) -> Bool {
        guard case .touch(let check) = machine.strip, check.checkID == checkID else {
            lease.invalidate()
            return false
        }
        if touchLease !== lease { releaseTouch() }
        touchLease = lease
        return true
    }

    public func finishTouch(_ id: String, outcome: OwnerCheckOutcome) async {
        guard case .touch(let check) = machine.strip, check.checkID == id, outcome != .passphrase else { return }
        await finish(id, outcome: outcome)
    }

    public func usePassphrase(checkID: String? = nil) async {
        guard case .touch(let check) = machine.strip, check.checkID == checkID, check.allowPassphrase else { return }
        await finish(check.checkID, outcome: .usePassphrase)
    }

    public func submitOwnerCheck(passphrase: VaultPassphrase, checkID: String) async {
        guard case .passphrase(let check) = machine.strip, check.checkID == checkID else { return }
        await finish(checkID, outcome: .passphrase, passphrase: passphrase)
    }

    public func cancel(checkID: String? = nil) async {
        guard let check = machine.strip?.check, checkID == nil || check.checkID == checkID else { return }
        await finish(check.checkID, outcome: .cancelled)
    }

    private func finish(_ id: String, outcome: OwnerCheckOutcome, passphrase: VaultPassphrase? = nil) async {
        guard machine.hide(checkID: id) else { return }
        releaseTouch()
        try? await core.ownerCheckFinish(id, outcome: outcome, passphrase: passphrase)
        await load()
    }

    private func loadDetail() async {
        detailRead += 1
        let read = detailRead
        guard let id = routedDecision ?? selected.flatMap({ $0.detail ? $0.id : nil }) else {
            detail = nil
            return
        }
        do {
            let past: PastDetail = try await core.send(HistoryEntryRequest(id: id))
            guard detailRead == read, !Task.isCancelled else { return }
            detail = past
        } catch {
            guard detailRead == read, !Task.isCancelled else { return }
            detail = nil
            self.error = failureMessage(error, fallback: "Apassy could not read this decision.")
        }
    }

    private func holdResult() {
        hold?.cancel()
        hold = Task { [weak self, resultHold] in
            try? await Task.sleep(for: resultHold)
            guard !Task.isCancelled else { return }
            self?.machine.reset()
        }
    }

    private func releaseTouch() {
        touchLease?.invalidate()
        touchLease = nil
    }

    private func invalidate() {
        if let id = machine.strip?.check.checkID ?? earlyCheck?.checkID {
            Task { [core] in try? await core.ownerCheckFinish(id, outcome: .cancelled) }
        }
        releaseTouch()
        earlyCheck = nil
        hold?.cancel()
        generation += 1
        listRead += 1
        detailRead += 1
        pages = 1
        stamp = nil
        agent = nil
        agentID = nil
        routedDecision = nil
        entries = []
        groups = []
        agents = []
        selection = nil
        detail = nil
        attempt = nil
        machine.reset()
        actionMessage = nil
        error = nil
        noneYet = false
        more = false
        isSending = false
    }
}

private func failureMessage(_ error: any Error, fallback: String) -> String {
    let coreError = error as? CoreError
    if let message = coreError?.message { return message }
    return switch coreError?.kind {
    case .locked: "Unlock the vault first."
    case .noVault: "No vault is open."
    case .changed: "The decision changed. Try again."
    case .notFound: "The decision is gone."
    case .notOffered: "This action is not available for the decision."
    case .busy: "An owner check is active."
    case .internal(let message): message
    default: fallback
    }
}
