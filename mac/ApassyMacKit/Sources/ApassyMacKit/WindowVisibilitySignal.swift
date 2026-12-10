import Foundation

/// Sends `window_visibility` to the core once for each change, in the order of the changes.
/// The core works without the signal and then uses its hidden rate.
@MainActor
public final class WindowVisibilitySignal {
    private let core: MacCore
    private var sent: Bool?
    private var last: Task<Void, Never>?

    public init(core: MacCore) {
        self.core = core
    }

    @discardableResult
    public func update(_ visible: Bool) -> Task<Void, Never>? {
        guard visible != sent else { return nil }
        sent = visible
        let previous = last
        let task = Task { [core] in
            await previous?.value
            try? await core.setWindowVisible(visible)
        }
        last = task
        return task
    }
}
