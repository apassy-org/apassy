import Foundation
import Observation

@MainActor @Observable
public final class SettingsRestoreModel {
    public struct Request: Identifiable, Equatable, Sendable {
        public let id = UUID()
        public let path: String
    }

    public private(set) var pending: Request?
    /// The request that the Settings window shows in its Restore sheet. A session event
    /// does not change it; only the owner closes the sheet.
    public private(set) var presented: Request?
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

    /// Show the pending request, when no other request is shown.
    @discardableResult
    public func presentPending() -> Bool {
        guard presented == nil, let request = take() else { return false }
        presented = request
        return true
    }

    /// The owner closed the sheet of `request`, or of the request now shown.
    public func dismiss(_ request: Request? = nil) {
        guard request == nil || request?.id == presented?.id else { return }
        presented = nil
    }

    /// The owner clicked Lock: the shown sheet closes, because it holds the backup passphrase field.
    /// The request is not lost: it goes back to `pending`, unless a newer request waits there, and the window
    /// shows it again when the lock ends. A Restore that already started is not asked again.
    public func withdraw(started: Bool) {
        guard let presented else { return }
        if !started, pending == nil { pending = presented }
        self.presented = nil
    }

    public func stop() {
        reload.cancel()
        pending = nil
        presented = nil
    }

    private func read() async {
        let reply: SettingsRestorePath? = try? await core.settingsReply(SettingsRequest(op: "settings_take_restore"))
        guard let path = reply?.path, path.hasPrefix("/"), !path.contains("\0"), !Task.isCancelled else { return }
        pending = Request(path: path)
        present()
    }
}
