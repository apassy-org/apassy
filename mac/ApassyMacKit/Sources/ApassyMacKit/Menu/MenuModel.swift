import Foundation
import Observation

@MainActor @Observable
public final class MenuModel {
    public private(set) var snapshot: MenuSnapshot?

    @ObservationIgnored private let core: MacCore
    @ObservationIgnored private var read = 0

    public init(core: MacCore) {
        self.core = core
    }

    public func load(now: Date = .now, calendar: Calendar = .current) async {
        read += 1
        let currentRead = read
        let midnight = calendar.startOfDay(for: now).timeIntervalSince1970
        let value = try? await core.menu(since: UInt64(max(0, midnight)))
        guard read == currentRead, !Task.isCancelled else { return }
        snapshot = value
    }

    public func receive(_ event: CoreEvent) async {
        guard !Set(event.topics).isDisjoint(with: ["session", "items", "history", "questions"]) else { return }
        await load()
    }
}
