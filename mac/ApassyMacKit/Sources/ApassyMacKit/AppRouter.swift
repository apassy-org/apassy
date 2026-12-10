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
