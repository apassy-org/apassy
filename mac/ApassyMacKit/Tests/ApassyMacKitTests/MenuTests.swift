import Foundation
import Testing
@testable import ApassyMacKit

@Test func menuContractFixtures() async throws {
    let file = (0..<5).reduce(URL(fileURLWithPath: #filePath)) { url, _ in
        url.deletingLastPathComponent()
    }.appending(path: "docs/contracts/mac-core-v1/fixtures/menu.json")
    let fixtures = try #require(JSONSerialization.jsonObject(with: Data(contentsOf: file)) as? [String: [String: Any]])
    let expectedSnapshots: [String: MenuSnapshot] = [
        "menu_no_vault": MenuSnapshot(vault: nil, credentials: nil),
        "menu_locked": MenuSnapshot(vault: .init(name: "Personal", state: .locked), credentials: nil),
        "menu_unlocked": MenuSnapshot(vault: .init(name: "Personal", state: .unlocked), credentials: 1),
    ]
    var states: Set<MenuPanelState> = []
    var snapshots: Set<String> = []
    for (name, fixture) in fixtures {
        let request = try #require(fixture["request"] as? [String: Any])
        let response = try #require(fixture["response"])
        let core = MacCore(transport: FixtureTransport(
            request: try JSONSerialization.data(withJSONObject: request),
            response: String(decoding: try JSONSerialization.data(withJSONObject: response), as: UTF8.self)
        ))
        if request["op"] as? String == "panel_presence" {
            let raw = try #require(request["state"] as? String)
            let state = try #require(MenuPanelState(rawValue: raw))
            try await core.panelPresence(state)
            states.insert(state)
        } else {
            let since = try #require(request["since"] as? UInt64)
            let expectation = try #require(expectedSnapshots[name])
            #expect(try await core.menu(since: since) == expectation)
            snapshots.insert(name)
        }
    }
    #expect(snapshots == Set(expectedSnapshots.keys))
    #expect(states == Set(MenuPanelState.allCases))
}

@MainActor
@Test func menuRecordsPanelPresenceRejectionsAndRecovers() async {
    let transport = FakeTransport()
    await transport.register(op: "panel_presence") { fake, data in
        let request = try JSONDecoder().decode(PanelPresenceRequest.self, from: data)
        if request.state == .shown {
            return try fake.failure("invalid_input", "Invalid request.")
        }
        return try fake.success(EmptyResult())
    }
    let model = MenuModel(core: MacCore(transport: transport))
    await model.reportPanelPresence(.shown)
    #expect(model.panelPresenceError == .invalidInput)
    await model.reportPanelPresence(.hidden)
    #expect(model.panelPresenceError == nil)
}

@MainActor
@Test func menuReloadsForItsTopics() async throws {
    let transport = RecordingMenuTransport()
    let core = MacCore(transport: transport)
    let model = MenuModel(core: core)
    for topic in ["session", "items", "history", "questions", "settings"] {
        await model.receive(try JSONDecoder().decode(CoreEvent.self, from: Data("{\"topics\":[\"\(topic)\"]}".utf8)))
    }
    #expect(await transport.operations == ["menu", "menu", "menu", "menu"])
    #expect(model.snapshot?.vault?.state == .unlocked)
    #expect(model.snapshot?.credentials == 6)
}

@MainActor
@Test func menuUsesLocalMidnightAndDiscardsAnOlderReply() async {
    let transport = DelayedMenuTransport()
    var requests = transport.requests.makeAsyncIterator()
    let core = MacCore(transport: transport)
    let model = MenuModel(core: core)
    var calendar = Calendar(identifier: .gregorian)
    calendar.timeZone = TimeZone(secondsFromGMT: 3600)!
    let nextMidnight = Date(timeIntervalSince1970: 86400 - 3600)

    let older = Task { await model.load(now: nextMidnight.addingTimeInterval(-1), calendar: calendar) }
    #expect(await requests.next() == 0)
    await model.load(now: nextMidnight.addingTimeInterval(1), calendar: calendar)
    #expect(await requests.next() == 82800)
    await transport.finishFirstRead()
    await older.value
    #expect(model.snapshot?.vault?.state == .locked)
    #expect(model.snapshot?.credentials == nil)
}

@MainActor
@Test func menuFakesUseTheActiveVault() async throws {
    let core = MacCore(transport: FakeTransport())
    #expect(try await core.menu(since: 0).vault == nil)
    _ = try await core.vaultCreate(name: "Personal", passphrase: VaultPassphrase("synthetic passphrase"), touchID: false)
    #expect(try await core.menu(since: 0).credentials == 0)
    _ = try await core.lock()
    #expect(try await core.menu(since: 0).vault?.state == .locked)
    #expect(try await core.menu(since: 0).credentials == nil)
    let lockedFixture = MacCore(transport: FakeTransport(questions: .locked))
    #expect(try await lockedFixture.questions().questions.count == 1)
    #expect(try await lockedFixture.menu(since: 0).vault?.state == .locked)
}

@Test(arguments: [
    (Session.State.unlocked, 1, "Switching locks Personal. Its waiting requests are denied." as String?),
    (.unlocked, 0, "Switching locks Personal."),
    (.locked, 1, "Switching locks Personal. Its waiting requests are denied."),
    (.locked, 0, nil),
    (.noVault, 0, nil),
])
func vaultSwitchNotice(state: Session.State, waiting: Int, expected: String?) {
    #expect(VaultSwitchNotice.message(name: "Personal", state: state, waiting: waiting) == expected)
}

@MainActor
@Test func vaultSelectionUsesOnlyTheSharedOpenMutation() async throws {
    let transport = RecordingMenuTransport()
    let session = SessionModel(core: MacCore(transport: transport))
    await session.open(path: "/fake/Family.apassy")
    #expect(session.session?.vault?.name == "Family")
    #expect(session.session?.state == .locked)
    #expect(await transport.operations == ["vault_open", "vaults"])
}

private actor RecordingMenuTransport: CoreTransport {
    let events = AsyncStream<String> { $0.finish() }
    let fake = FakeTransport(state: .unlocked)
    private(set) var operations: [String] = []

    func call(_ bytes: CoreRequestBytes) async throws -> String {
        let data = try bytes.consume { Data($0.dropLast()) }
        let request = try JSONDecoder().decode(CoreRequest.self, from: data)
        operations.append(request.op)
        return try await fake.call(CoreRequestBytes(Array(data) + [0]))
    }
}

private actor DelayedMenuTransport: CoreTransport {
    let events = AsyncStream<String> { $0.finish() }
    let requests: AsyncStream<UInt64>
    let record: AsyncStream<UInt64>.Continuation
    private var firstRead: CheckedContinuation<Void, Never>?

    init() {
        (requests, record) = AsyncStream.makeStream()
    }

    func call(_ bytes: CoreRequestBytes) async throws -> String {
        let request = try bytes.consume { buffer in
            try JSONDecoder().decode(MenuRequest.self, from: Data(buffer.dropLast()))
        }
        if request.since == 0 {
            await withCheckedContinuation { continuation in
                firstRead = continuation
                record.yield(request.since)
            }
            return #"{"ok":true,"result":{"vault":{"name":"Personal","state":"unlocked"},"credentials":6}}"#
        }
        record.yield(request.since)
        return #"{"ok":true,"result":{"vault":{"name":"Personal","state":"locked"},"credentials":null}}"#
    }

    func finishFirstRead() {
        firstRead?.resume()
        firstRead = nil
    }
}
