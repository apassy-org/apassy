import Observation

public enum MainRoute: Equatable, Sendable {
    case item(UInt64)
    case history(String?)
    case settings(String)

    /// Whether the route names a record by its number. The same number can name another record in
    /// another vault, so such a route opens only in the vault that it came from.
    public var namesRecord: Bool {
        switch self {
        case .item: true
        case .history(let filter): filter != nil
        case .settings: false
        }
    }
}

/// A route that waits for the window that shows it.
public struct RouteRequest: Equatable, Sendable {
    /// Tells a request apart from an earlier one with the same route.
    let sequence: UInt64
    public let route: MainRoute
    /// The vault that the route belongs to. A route that names a record cannot open without it.
    public let scope: VaultScope?
}

@MainActor @Observable
public final class AppRouter {
    public private(set) var request: RouteRequest?
    public var route: MainRoute? { request?.route }
    public private(set) var settingsSection: String?
    @ObservationIgnored public var present: ((MainRoute) -> Void)?
    @ObservationIgnored public var presentMain: (() -> Void)?
    /// The vault that the app shows now, for a caller that gives no scope.
    @ObservationIgnored public var currentScope: (() -> VaultScope?)?
    @ObservationIgnored private var sequence: UInt64 = 0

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

    /// Opens an item of the vault that the app shows now. A caller with a list that can be older
    /// than the session gives the scope of that list.
    public func openItem(_ id: UInt64) {
        open(.item(id), in: currentScope?())
    }

    public func openItem(_ id: UInt64, in scope: VaultScope) {
        open(.item(id), in: scope)
    }

    public func openHistory(_ filter: String? = nil) {
        open(.history(filter), in: currentScope?())
    }

    public func openHistory(_ filter: String, in scope: VaultScope) {
        open(.history(filter), in: scope)
    }

    public func openSettings(section: String) {
        settingsSection = section
        open(.settings(section), in: nil)
    }

    public func didHandle(_ route: MainRoute) {
        if self.route == route { request = nil }
    }

    public func didHandle(_ request: RouteRequest) {
        if self.request == request { self.request = nil }
    }

    private func open(_ route: MainRoute, in scope: VaultScope?) {
        sequence &+= 1
        request = RouteRequest(sequence: sequence, route: route, scope: scope)
        present?(route)
    }
}
