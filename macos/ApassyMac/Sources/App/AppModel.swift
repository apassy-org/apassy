import AppKit
import Observation

/// The window's core: the backend, its `state`, the navigation, and the calls. Each area
/// keeps its own data in its own model (`vault`, `decisions`, `agents`, `settings`).
@MainActor
@Observable
final class AppModel {
    /// What the main window shows. Settings is its own scene (⌘,).
    enum Place: Hashable {
        case allCredentials
        case folder(String)
        case decisions
        case agents
    }

    /// The bundle of the shipped app. The preview (`com.wydrox.apassy.native-preview`)
    /// runs the same backend on the same data folder, so it starts only while Apassy is
    /// closed. The shipped app is that bundle: LaunchServices keeps it to one copy.
    static let shippedBundleID = "com.wydrox.apassy"

    private(set) var state: BackendState?
    private(set) var otherAppRunning = false
    private(set) var startFailed = false
    var place: Place? = .allCredentials
    /// The host (a window or a sheet) that shows the open owner check
    /// (`ownerCheckSheet(window:)`), and every host, the last opened last.
    var ownerCheckWindow: String?
    @ObservationIgnored var ownerCheckHosts: [String] = []
    /// A call that failed, for the alert of the main window.
    var error: BackendError? {
        didSet { if let error { lastAlert = (error.message, .now) } }
    }
    /// The last alert's message and time: the status line that repeats it shows no toast.
    @ObservationIgnored private var lastAlert: (message: String, at: Date)?

    let isDemo: Bool
    private var client: Client?
    private var polling: Task<Void, Never>?
    private var refreshing = false
    private var refreshAgain = false
    /// The wakes from the backend, for the self-test (`SelfTest.swift`).
    @ObservationIgnored private(set) var wakes = 0

    // The areas. Each reloads its own data when `state.changes` grows (`stateChanged`).
    @ObservationIgnored private(set) lazy var vault = VaultModel(app: self)
    @ObservationIgnored private(set) lazy var decisions = DecisionsModel(app: self)
    @ObservationIgnored private(set) lazy var agents = AgentsModel(app: self)
    @ObservationIgnored private(set) lazy var settings = SettingsModel(app: self)

    init(demo: Bool) {
        isDemo = demo
        // Demo screenshots of an area: `-ApassyDemoPlace decisions|agents`.
        let arguments = CommandLine.arguments
        if demo, let index = arguments.firstIndex(of: "-ApassyDemoPlace"), index + 1 < arguments.count {
            switch arguments[index + 1] {
            case "decisions": place = .decisions
            case "agents": place = .agents
            default: break
            }
        }
    }

    var isOpen: Bool { state?.isOpen ?? false }

    // MARK: Start and stop

    func start() {
        guard client == nil else { return }
        if !isDemo, Bundle.main.bundleIdentifier != Self.shippedBundleID,
           !NSRunningApplication.runningApplications(withBundleIdentifier: Self.shippedBundleID).isEmpty {
            otherAppRunning = true
            return
        }
        otherAppRunning = false
        guard let backend = makeBackend() else {
            startFailed = true
            return
        }
        start(with: backend)
    }

    /// Run the window on `backend` (the tests run the models on a demo that records the calls).
    func start(with backend: any Backend) {
        client = Client(backend: backend)
        // The backend wakes the window on a change; this read covers a missed wake.
        polling = Task { [weak self] in
            while !Task.isCancelled {
                await self?.refreshState()
                try? await Task.sleep(for: .seconds(2))
            }
        }
    }

    func stop() {
        polling?.cancel()
        client?.backend.stop()
        client = nil
    }

    func quitOtherApp() {
        for app in NSRunningApplication.runningApplications(withBundleIdentifier: Self.shippedBundleID) {
            app.terminate()
        }
        Task {
            try? await Task.sleep(for: .seconds(2))
            start()
        }
    }

    private func makeBackend() -> (any Backend)? {
        #if APASSY_FFI
        if !isDemo {
            return FFIBackend { [weak self] in
                Task { @MainActor in self?.wake() }
            }
        }
        #endif
        return DemoBackend(unlocked: CommandLine.arguments.contains("-ApassyDemoUnlocked"))
    }

    /// A wake from the backend: read `state` once, however many wakes came meanwhile.
    private func wake() {
        wakes += 1
        Task { await refreshState() }
    }

    // MARK: State

    func refreshState() async {
        if refreshing {
            refreshAgain = true
            return
        }
        refreshing = true
        defer { refreshing = false }
        repeat {
            refreshAgain = false
            guard let client, let new = try? await client.call("state", as: BackendState.self) else { return }
            apply(new)
        } while refreshAgain
    }

    /// Take a new `state` (from `state` or from a call that answers it).
    func apply(_ new: BackendState) {
        let old = state
        state = new
        let opened = new.isOpen && !(old?.isOpen ?? false)
        let closed = !new.isOpen && (old?.isOpen ?? false)
        if closed {
            // A lock from anywhere (auto-lock, the command line) clears every area.
            place = .allCredentials
            vault.clear()
            decisions.clear()
            agents.clear()
            settings.clear()
        }
        if opened || (new.isOpen && (new.changes != old?.changes || new.areas != old?.areas)) {
            Task {
                await vault.stateChanged(new)
                await decisions.stateChanged(new)
                await agents.stateChanged(new)
                await settings.stateChanged(new)
            }
        }
    }

    /// An alert shows this error now, or showed it a moment ago: the status line of the
    /// same failure comes with the next `state` (2 seconds), or the next poll (the same
    /// text, a little later). The same text long after is a new failure: its toast shows.
    func alertShowsError(_ text: String, now: Date = .now) -> Bool {
        guard error == nil else { return true }
        guard let lastAlert else { return false }
        let age = now.timeIntervalSince(lastAlert.at)
        return age < 2 || (lastAlert.message == text && age < 6)
    }

    // MARK: Calls

    /// A call whose failure shows in the alert of the main window. Nil after a failure.
    func run<T: Decodable & Sendable>(_ method: String, _ fields: [String: JSONValue] = [:], as type: T.Type = T.self) async -> T? {
        do {
            return try await call(method, fields, as: type)
        } catch let failure as BackendError where failure.code == "locked" {
            // The vault locked while the call ran (a load beside the Lock button, auto-lock):
            // the start screen says so, an alert over it would not. Read the lock now.
            await refreshState()
        } catch let failure as BackendError {
            error = failure
        } catch {
            self.error = BackendError(code: "internal", message: "Apassy gave an answer that this window cannot read.")
        }
        return nil
    }

    /// A call whose failure the caller shows itself (a form shows it under its field).
    func call<T: Decodable & Sendable>(_ method: String, _ fields: [String: JSONValue] = [:], as type: T.Type = T.self) async throws -> T {
        guard let client else { throw BackendError(code: "stopped", message: "Apassy is not started.") }
        return try await client.call(method, fields, as: type)
    }

    /// A call that answers the new `state` (lock, unlock, the owner check, ...).
    @discardableResult
    func runState(_ method: String, _ fields: [String: JSONValue] = [:]) async -> Bool {
        guard let new: BackendState = await run(method, fields) else { return false }
        apply(new)
        return true
    }
}
