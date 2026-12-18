import Observation

public enum MainRoute: Equatable, Sendable {
    case item(UInt64)
    case history(String?)
    case settings(String)
}

@MainActor @Observable
public final class AppRouter {
    public private(set) var route: MainRoute?
    public private(set) var settingsSection: String?
    @ObservationIgnored public var present: ((MainRoute) -> Void)?
    @ObservationIgnored public var presentMain: (() -> Void)?

    public init() {}

    public func showMain() {
        presentMain?()
    }

    /// When the core last asked to show the main window: for a CLI command (`apassy unlock`,
    /// `show`, `open`) or the browser extension. An agent can run those, so the lock screen
    /// does not start Touch ID for a window that they bring up.
    @ObservationIgnored public private(set) var requestedAt: ContinuousClock.Instant?

    public func showMainOnRequest() {
        requestedAt = .now
        presentMain?()
    }

    /// True for two seconds after `showMainOnRequest`, the time that the window takes to show.
    public var showsMainOnRequest: Bool {
        requestedAt.map { ContinuousClock.now - $0 < .seconds(2) } ?? false
    }

    public func openItem(_ id: UInt64) {
        open(.item(id))
    }

    public func openHistory(_ filter: String? = nil) {
        open(.history(filter))
    }

    public func openSettings(section: String) {
        settingsSection = section
        open(.settings(section))
    }

    public func didHandle(_ route: MainRoute) {
        if self.route == route { self.route = nil }
    }

    private func open(_ route: MainRoute) {
        self.route = route
        present?(route)
    }
}
