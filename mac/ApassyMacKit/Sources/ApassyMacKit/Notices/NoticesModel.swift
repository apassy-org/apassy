import Foundation
import Observation

@MainActor @Observable
public final class NoticesModel {
    public private(set) var notices: [Notice] = []
    public private(set) var windowActive = false

    @ObservationIgnored private let core: MacCore
    @ObservationIgnored private let infoDuration: Duration
    @ObservationIgnored private let clock = ContinuousClock()
    @ObservationIgnored private let eventReload = CoreEventReload()
    @ObservationIgnored private var timeout: Task<Void, Never>?
    @ObservationIgnored private var deadline: ContinuousClock.Instant?
    @ObservationIgnored private var remaining: [UInt64: Duration] = [:]
    @ObservationIgnored private var announced: Set<UInt64> = []
    @ObservationIgnored private var dismissing: Set<UInt64> = []
    @ObservationIgnored private var stopped = false

    public init(core: MacCore, infoDuration: Duration = .seconds(10)) {
        self.core = core
        self.infoDuration = infoDuration
    }

    public var newest: Notice? { notices.first }

    public var moreLabel: String? {
        notices.count > 1 ? "\(notices.count - 1) more" : nil
    }

    @discardableResult
    public func start() -> Task<Void, Never>? {
        receive(CoreEvent(topics: ["notices"]))
    }

    public func setWindowActive(_ active: Bool) {
        guard !stopped, active != windowActive else { return }
        windowActive = active
        if active {
            startTimer()
        } else {
            pauseTimer()
        }
    }

    public func takeAnnouncement() -> Notice? {
        guard windowActive, let newest, announced.insert(newest.id).inserted else { return nil }
        return newest
    }

    @discardableResult
    public func receive(_ event: CoreEvent) -> Task<Void, Never>? {
        guard !stopped, event.topics.contains("notices") else { return nil }
        return eventReload.schedule(event) { [weak self] _ in
            await self?.reload()
        }
    }

    public func stop() {
        stopped = true
        eventReload.cancel()
        pauseTimer()
        windowActive = false
        notices = []
        announced = []
        remaining = [:]
    }

    public func dismiss(_ id: UInt64) async {
        guard !stopped, dismissing.insert(id).inserted else { return }
        defer {
            dismissing.remove(id)
            startTimer()
        }
        if newest?.id == id { pauseTimer() }
        do {
            try await core.dismissNotice(id)
            await receive(CoreEvent(topics: ["notices"]))?.value
        } catch {
            // Keep the notice available for another manual dismissal.
            if newest?.id == id { remaining[id] = infoDuration }
        }
    }

    private func reload() async {
        guard let updated = try? await core.notices(), !Task.isCancelled, !stopped else { return }
        if newest?.id != updated.first?.id { pauseTimer() }
        notices = updated
        let liveIDs = Set(updated.map(\.id))
        announced.formIntersection(liveIDs)
        remaining = remaining.filter { liveIDs.contains($0.key) }
        startTimer()
    }

    private func pauseTimer() {
        if let deadline, let id = newest?.id {
            remaining[id] = max(.zero, clock.now.duration(to: deadline))
        }
        timeout?.cancel()
        timeout = nil
        deadline = nil
    }

    private func startTimer() {
        guard windowActive, let newest, newest.kind == .info,
              timeout == nil, !dismissing.contains(newest.id) else { return }
        let end = clock.now.advanced(by: remaining[newest.id, default: infoDuration])
        deadline = end
        timeout = Task { [weak self, clock, id = newest.id] in
            do { try await clock.sleep(until: end) } catch { return }
            guard let self, !Task.isCancelled, self.windowActive, self.newest?.id == id else { return }
            self.timeout = nil
            self.deadline = nil
            await self.dismiss(id)
        }
    }
}
