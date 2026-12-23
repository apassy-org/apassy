import Foundation
import Observation

@MainActor @Observable
public final class MenuModel {
    public private(set) var snapshot: MenuSnapshot?
    public private(set) var panelPresenceError: CoreError?

    @ObservationIgnored private let core: MacCore
    @ObservationIgnored private let eventReload = CoreEventReload()
    @ObservationIgnored private var isVisible = false
    @ObservationIgnored private var read = 0

    public init(core: MacCore) {
        self.core = core
    }

    /// The snapshot, if it comes from the unlocked vault of `session`. Another vault can have the
    /// same name, so the paths decide.
    public func snapshot(for session: Session?) -> MenuSnapshot? {
        guard session?.state == .unlocked, let path = session?.vault?.path,
              snapshot?.scope?.path == path else { return nil }
        return snapshot
    }

    public func show(now: Date = .now, calendar: Calendar = .current) async {
        guard !Task.isCancelled else { return }
        isVisible = true
        await load(now: now, calendar: calendar)
    }

    public func hide() {
        isVisible = false
        eventReload.cancel()
        read += 1
        snapshot = nil
    }

    public func load(now: Date = .now, calendar: Calendar = .current) async {
        guard isVisible, !Task.isCancelled else { return }
        read += 1
        let currentRead = read
        let midnight = calendar.startOfDay(for: now).timeIntervalSince1970
        let value = try? await core.scopedMenu(since: UInt64(max(0, midnight)))
        guard read == currentRead, !Task.isCancelled else { return }
        snapshot = value
    }

    @discardableResult
    public func receive(_ event: CoreEvent) -> Task<Void, Never>? {
        guard isVisible, event.topics.contains(where: { ["session", "items", "history", "questions"].contains($0) })
        else { return nil }
        if event.topics.contains("session") {
            read += 1
            snapshot = nil
        }
        return eventReload.schedule(event) { [weak self] _ in await self?.load() }
    }

    public func reportPanelPresence(_ state: MenuPanelState) async {
        do {
            try await core.panelPresence(state)
            panelPresenceError = nil
        } catch {
            let coreError = error as? CoreError ?? .internal("The core operation failed.")
            if coreError != .cancelled { panelPresenceError = coreError }
        }
    }
}
