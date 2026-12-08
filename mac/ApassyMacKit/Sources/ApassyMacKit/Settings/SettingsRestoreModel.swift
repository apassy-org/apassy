import Foundation
import Observation

@MainActor @Observable
public final class SettingsRestoreModel {
    public struct Request: Identifiable, Equatable, Sendable {
        public let id = UUID()
        public let path: String
    }

    public private(set) var pending: Request?
    @ObservationIgnored private let core: MacCore
    @ObservationIgnored private let present: @MainActor () -> Void
    @ObservationIgnored private let reload = CoreEventReload()

    public init(core: MacCore, present: @escaping @MainActor () -> Void) {
        self.core = core
        self.present = present
    }

    @discardableResult
    public func receive(_ event: CoreEvent) -> Task<Void, Never>? {
        guard event.topics.contains("tools") else { return nil }
        return reload.schedule(event) { [weak self] _ in await self?.read() }
    }

    public func take() -> Request? {
        defer { pending = nil }
        return pending
    }

    public func stop() {
        reload.cancel()
        pending = nil
    }

    private func read() async {
        let reply: SettingsRestorePath? = try? await core.settingsReply(SettingsRequest(op: "settings_take_restore"))
        guard let path = reply?.path, path.hasPrefix("/"), !path.contains("\0"), !Task.isCancelled else { return }
        pending = Request(path: path)
        present()
    }
}
