// Measurement only: a changed source file.
import Foundation
import Testing
@testable import ApassyMacKit

@Test func menuContractFixtures() async throws {
    let file = (0..<5).reduce(URL(fileURLWithPath: #filePath)) { url, _ in
        url.deletingLastPathComponent()
    }.appending(path: "docs/contracts/mac-core-v1/fixtures/menu.json")
    let fixtures = try #require(JSONSerialization.jsonObject(with: Data(contentsOf: file)) as? [String: [String: Any]])
    let expectedSnapshots: [String: MenuSnapshot] = [
        "menu_no_vault": MenuSnapshot(vault: nil, credentials: nil, today: []),
        "menu_locked": MenuSnapshot(vault: .init(name: "Personal", state: .locked), credentials: nil, today: []),
        "menu_unlocked": MenuSnapshot(vault: .init(name: "Personal", state: .unlocked), credentials: 1, today: []),
    ]
    var states: Set<MenuPanelState> = []
    var checkedToday = false
    var checkedSearch = false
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
        } else if name == "quick_search_production" {
            let query = try #require(request["query"] as? String)
            let limit = try #require(request["limit"] as? Int)
            let search = try await core.quickSearch(query: query, limit: limit)
            #expect(search.vault == "Personal")
            #expect(search.results.first?.production == true)
            #expect(search.results.first?.copyLabel == "Copy Secret")
            checkedSearch = true
        } else if name == "menu_today" {
            let since = try #require(request["since"] as? UInt64)
            let snapshot = try await core.menu(since: since)
            let entry = try #require(snapshot.today.first)
            #expect(entry.id == 1)
            #expect(entry.status.label == "Allowed automatically")
            #expect(entry.credentials == ["Active key"])
            checkedToday = true
        } else {
            let since = try #require(request["since"] as? UInt64)
            let expectation = try #require(expectedSnapshots[name])
            #expect(try await core.menu(since: since) == expectation)
            snapshots.insert(name)
        }
    }
    #expect(checkedToday && checkedSearch)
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
@Test func menuReloadsForItsTopicsOnlyWhenVisible() async {
    let transport = RecordingMenuTransport()
    let core = MacCore(transport: transport)
    let model = MenuModel(core: core)
    #expect(model.receive(CoreEvent(topics: ["items"])) == nil)
    await model.load()
    #expect(await transport.operations.isEmpty)

    await model.show()
    for topic in ["session", "items", "history", "questions", "settings"] {
        await model.receive(CoreEvent(topics: [topic]))?.value
    }
    #expect(await transport.operations == Array(repeating: "menu", count: 5))
    #expect(model.snapshot?.vault?.state == .unlocked)
    #expect(model.snapshot?.credentials == 6)

    model.hide()
    #expect(model.receive(CoreEvent(topics: ["history"])) == nil)
    await model.load()
    #expect(await transport.operations.count == 5)
    #expect(model.snapshot == nil)

    await model.show()
    #expect(await transport.operations.count == 6)
    #expect(model.snapshot?.credentials == 6)
    #expect(model.snapshot?.today.contains { $0.id == 812 } == true)
}

@MainActor
@Test(.timeLimit(.minutes(1)))
func menuCombinesPendingEventsAndClearsOnSessionChange() async throws {
    let transport = FakeTransport(state: .unlocked)
    let model = MenuModel(core: MacCore(transport: transport))
    await model.show()
    #expect(model.snapshot?.vault?.state == .unlocked)

    let (reads, didRead) = AsyncStream<Void>.makeStream()
    let (release, allowReply) = AsyncStream<Void>.makeStream()
    defer {
        allowReply.finish()
        model.hide()
    }
    await transport.registerCallGate(op: "menu") { _, _ in
        didRead.yield(())
        var wait = release.makeAsyncIterator()
        _ = await wait.next()
        return nil
    }

    var requests = reads.makeAsyncIterator()
    let reload = try #require(model.receive(CoreEvent(topics: ["items"])))
    _ = await requests.next()

    await transport.simulateAutoLock()
    model.receive(CoreEvent(topics: ["session"]))
    model.receive(CoreEvent(topics: ["history"]))
    model.receive(CoreEvent(topics: ["questions"]))
    #expect(model.snapshot == nil)

    allowReply.finish()
    await reload.value
    didRead.finish()
    #expect(await requests.next() != nil)
    #expect(await requests.next() == nil)
    #expect(model.snapshot?.vault?.state == .locked)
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

    let older = Task { await model.show(now: nextMidnight.addingTimeInterval(-1), calendar: calendar) }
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
    /// Only `op`: the type of the other fields depends on the operation.
    private struct Operation: Decodable {
        let op: String
    }

    let events = AsyncStream<String> { $0.finish() }
    let fake = FakeTransport(state: .unlocked)
    private(set) var operations: [String] = []

    func call(_ bytes: CoreRequestBytes) async throws -> String {
        let data = try bytes.consume { Data($0.dropLast()) }
        operations.append(try JSONDecoder().decode(Operation.self, from: data).op)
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
            return #"{"ok":true,"result":{"vault":{"name":"Personal","state":"unlocked"},"credentials":6,"today":[]}}"#
        }
        record.yield(request.since)
        return #"{"ok":true,"result":{"vault":{"name":"Personal","state":"locked"},"credentials":null,"today":[]}}"#
    }

    func finishFirstRead() {
        firstRead?.resume()
        firstRead = nil
    }
}

@MainActor
@Test func quickAccessSearchClampsSelection() async throws {
    let transport = RecordingMenuTransport()
    let model = QuickAccessModel(core: MacCore(transport: transport))
    model.open()
    await model.searchTask?.value
    #expect(model.state == .results)
    model.moveSelection(by: -1)
    #expect(model.activeIndex == 0)
    model.moveSelection(by: 100)
    #expect(model.activeIndex == model.results.count - 1)

    model.setQuery("absent")
    model.setQuery("stri")
    #expect(model.state == .searching)
    await model.searchTask?.value
    #expect(await transport.operations == ["quick_search", "quick_search"])
    #expect(model.activeIndex == 0)
    #expect(model.results.map(\.name) == ["Stripe test", "Stripe live"])
    #expect(model.results.last?.production == true)

    model.setQuery("absent")
    await model.searchTask?.value
    model.moveSelection(by: 1)
    #expect(model.results.isEmpty && model.activeIndex == 0)
    model.close()
    #expect(model.state == .idle)
}

@MainActor
@Test(arguments: [
    (Session.State.locked, QuickAccessModel.State.locked),
    (.noVault, .noVault),
])
func quickAccessShowsVaultState(state: Session.State, expected: QuickAccessModel.State) async {
    let model = QuickAccessModel(core: MacCore(transport: FakeTransport(state: state)))
    model.open()
    await model.searchTask?.value
    #expect(model.state == expected)
    #expect(model.results.isEmpty)
}

@MainActor
@Test func quickAccessCopiesOnlyTheVisibleLoginUsername() async {
    let model = QuickAccessModel(core: MacCore(transport: FakeTransport(state: .unlocked)))
    model.open()
    model.setQuery("GitHub")
    await model.searchTask?.value
    var wroteUsername = false
    await model.copyUsername { username in
        wroteUsername = username == model.activeResult?.username && !username.isEmpty
        return wroteUsername
    }
    #expect(wroteUsername)
    #expect(model.state == .copied(nil))
}

@MainActor
@Test func quickAccessUsesItemCopyAndCancelsTheCheckOnClose() async throws {
    let transport = FakeTransport(state: .unlocked)
    let core = MacCore(transport: transport)
    let model = QuickAccessModel(core: core)
    let observer = core.ownerChecks
    var events = observer.makeAsyncIterator()
    model.start()
    defer { model.stop() }
    model.open()
    model.setQuery("Stripe test")
    await model.searchTask?.value
    await model.copyPrimary()
    let first = try await nextItemCheck(&events)
    for _ in 0..<100 where model.itemEdit.ownerCheck == nil { await Task.yield() }
    #expect(model.state == .checking(first))
    await model.receive(CoreEvent(topics: ["session"]))
    await model.searchTask?.value
    #expect(model.state == .checking(first))
    #expect(model.activeResult?.name == "Stripe test")
    await model.itemEdit.submitOwnerCheck(
        passphrase: VaultPassphrase(FakeTransport.fixturePassphrase), checkID: first.checkID
    )
    #expect(model.state == .copied(30))

    await model.copyPrimary()
    let second = try await nextItemCheck(&events)
    for _ in 0..<100 where model.itemEdit.ownerCheck == nil { await Task.yield() }
    #expect(model.state == .checking(second))
    await model.itemEdit.cancel(checkID: second.checkID)
    #expect(model.state == .results)
    #expect(model.isOpen)

    await model.copyPrimary()
    let third = try await nextItemCheck(&events)
    for _ in 0..<100 where model.itemEdit.ownerCheck == nil { await Task.yield() }
    #expect(model.state == .checking(third))
    model.close()
    #expect(model.state == .idle)
    var attempt = try await core.itemAttempt(third.attempt)
    for _ in 0..<100 where attempt.state == .checking { attempt = try await core.itemAttempt(third.attempt) }
    #expect(attempt.state == .failed)
    #expect(attempt.clearIn == nil)
}

@MainActor
@Test(.timeLimit(.minutes(1)), arguments: [false, true])
func quickAccessDropsPendingCopyWhenTheVaultSessionEnds(locked: Bool) async throws {
    let transport = FakeTransport(state: .unlocked)
    let core = MacCore(transport: transport)
    let model = QuickAccessModel(core: core)
    var events = core.ownerChecks.makeAsyncIterator()
    model.start()
    defer { model.stop() }
    model.open()
    model.setQuery("Stripe test")
    await model.searchTask?.value
    await model.copyPrimary()
    let check = try await nextItemCheck(&events)
    for _ in 0..<100 where model.itemEdit.ownerCheck == nil { await Task.yield() }
    #expect(model.state == .checking(check))

    await transport.register(op: "quick_search") { fake, _ in
        if locked { return try fake.failure("locked", "Unlock the vault first.") }
        return try fake.success(QuickSearch(vault: "Personal", session: "new-session", results: []))
    }
    await model.receive(CoreEvent(topics: ["session"]))
    await model.searchTask?.value
    #expect(model.state == (locked ? .locked : .results))
    #expect(model.itemEdit.ownerCheck == nil)
    #expect(model.results.isEmpty)
    var attempt = try await core.itemAttempt(check.attempt)
    for _ in 0..<100 where attempt.state == .checking { attempt = try await core.itemAttempt(check.attempt) }
    #expect(attempt.state == .failed)
}

private func nextItemCheck(_ events: inout AsyncStream<String>.Iterator) async throws -> OwnerCheck {
    while let json = await events.next() {
        let event = try JSONDecoder().decode(OwnerCheckEvent.self, from: Data(json.utf8))
        if case .check(let check) = event, check.subject == "item" { return check }
    }
    throw CoreError.notFound
}

@MainActor
@Test(.timeLimit(.minutes(1)))
func quickAccessDropsAnInFlightSearchReply() async {
    let transport = DelayedQuickSearchTransport()
    var delayed = transport.started.makeAsyncIterator()
    let model = QuickAccessModel(core: MacCore(transport: transport))
    model.open()
    await model.searchTask?.value

    model.setQuery("Stripe test")
    _ = await delayed.next()
    let older = model.searchTask
    model.setQuery("Stripe live")
    await model.searchTask?.value
    await transport.finishFirstSearch()
    await older?.value
    #expect(model.results.map(\.name) == ["Stripe live"])
}

private actor DelayedQuickSearchTransport: CoreTransport {
    let events = AsyncStream<String> { $0.finish() }
    let started: AsyncStream<Void>
    private let signal: AsyncStream<Void>.Continuation
    private let fake = FakeTransport(state: .unlocked)
    private var firstSearch: CheckedContinuation<Void, Never>?

    init() { (started, signal) = AsyncStream.makeStream() }

    func call(_ bytes: CoreRequestBytes) async throws -> String {
        let data = try bytes.consume { Data($0.dropLast()) }
        let request = try JSONDecoder().decode(QuickSearchRequest.self, from: data)
        if request.query == "Stripe test" {
            await withCheckedContinuation { continuation in
                firstSearch = continuation
                signal.yield()
            }
        }
        return try await fake.call(CoreRequestBytes(Array(data) + [0]))
    }

    func finishFirstSearch() {
        firstSearch?.resume()
        firstSearch = nil
    }
}
