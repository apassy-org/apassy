import AppKit
import XCTest

/// The demo backend with each call written down: what the window sent, in order.
actor RecordingBackend: Backend {
    struct Call: Sendable {
        var method: String
        var fields: JSONValue
    }

    private let inner: any Backend
    private(set) var calls: [Call] = []

    init(_ inner: any Backend = DemoBackend()) {
        self.inner = inner
    }

    func send(_ request: Data) async -> Data {
        let json = (try? JSONDecoder().decode(JSONValue.self, from: request)) ?? .null
        // `state` is the poll of every model: the calls of the owner are the rest.
        if let method = json["method"].string, method != "state" { calls.append(Call(method: method, fields: json)) }
        return await inner.send(request)
    }

    nonisolated func stop() { inner.stop() }

    func clear() { calls = [] }
}

/// The window's models without the window: an `AppModel` on a recording demo backend,
/// driven through the same methods its views and menus call.
@MainActor
class ModelTestCase: XCTestCase {
    /// Every model of every test stays alive: the areas hold their `AppModel` unowned, and
    /// a task of an area may still run after its test ended.
    private static var kept: [AppModel] = []

    var app: AppModel!
    var backend: RecordingBackend!

    var vault: VaultModel { app.vault }
    var decisions: DecisionsModel { app.decisions }
    var agents: AgentsModel { app.agents }
    var settings: SettingsModel { app.settings }

    override func setUp() async throws {
        // The models read `NSApp` (attention, activation); no window opens in this process.
        _ = NSApplication.shared
        NSApp.setActivationPolicy(.prohibited)
        app = AppModel(demo: true)
        Self.kept.append(app)
        backend = RecordingBackend()
        app.start(with: backend)
        try await until("the first state") { self.app.state != nil }
    }

    override func tearDown() async throws {
        app.stop()
    }

    // MARK: Waiting

    /// Wait until `condition` holds: the models load in their own tasks.
    func until(_ what: String, timeout: Double = 5, file: StaticString = #filePath, line: UInt = #line,
               _ condition: () -> Bool) async throws {
        let end = Date.now.addingTimeInterval(timeout)
        while !condition() {
            guard Date.now < end else {
                XCTFail("Timed out waiting for \(what)", file: file, line: line)
                throw CancellationError()
            }
            try await Task.sleep(for: .milliseconds(10))
        }
    }

    /// Let the tasks that a change started run out (no condition to wait for).
    func settle() async throws {
        try await Task.sleep(for: .milliseconds(150))
    }

    // MARK: The calls

    func methods() async -> [String] { await backend.calls.map(\.method) }

    func lastCall(_ method: String) async -> JSONValue? {
        await backend.calls.last { $0.method == method }?.fields
    }

    func clearCalls() async { await backend.clear() }

    // MARK: Common steps

    /// The start screen's passphrase field, as the owner submits it.
    func unlock(_ passphrase: String = DemoBackend.passphrase) async -> Bool {
        await app.runState("unlock", ["passphrase": .string(passphrase)])
    }

    /// Unlock and wait for the list.
    func openVault() async throws {
        let opened = await unlock()
        XCTAssertTrue(opened)
        try await until("the list") { !self.vault.listing.items.isEmpty }
    }

    /// The owner check sheet's Confirm with the typed passphrase.
    func confirmOwnerCheck(_ passphrase: String = DemoBackend.passphrase) async {
        await app.runState("owner_check_passphrase", ["passphrase": .string(passphrase)])
    }

    /// Select one row and wait for its detail.
    func select(_ id: UInt64) async throws {
        vault.selection = [id]
        try await until("the detail of \(id)") { self.vault.detail?.id == id }
    }
}
