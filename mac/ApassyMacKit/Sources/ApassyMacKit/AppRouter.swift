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

    /// How long a request of the core marks the next activation of the main window. It is long, so
    /// a slow window still counts; the first activation uses the mark up.
    public static let mainRequestWindow: Duration = .seconds(10)

    /// True when the core asked for the main window within `mainRequestWindow`.
    public var showsMainOnRequest: Bool {
        requestedAt.map { ContinuousClock.now - $0 < Self.mainRequestWindow } ?? false
    }

    /// Whether the window that becomes active now is the one that the core asked for. It answers
    /// true at most once for each request.
    public func takeMainRequest() -> Bool {
        defer { requestedAt = nil }
        return showsMainOnRequest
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
