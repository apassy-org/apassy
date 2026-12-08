import Foundation
import Testing
@testable import ApassyMacKit

@MainActor
@Test func createLockAndUnlock() async throws {
    let core = MacCore(transport: FakeTransport())
    let model = SessionModel(core: core)

    await model.load()
    #expect(model.session?.state == .noVault)
    #expect(model.vaults.isEmpty)
    #expect(model.touchIDAvailable)

    await model.create(name: "Personal", passphrase: VaultPassphrase("fixture passphrase"), touchID: false)
    #expect(model.session?.state == .unlocked)
    #expect(model.items.isEmpty)
    #expect(model.vaults.first?.current == true)

    await model.lock()
    #expect(model.session?.state == .locked)

    await model.unlock(passphrase: VaultPassphrase("wrong"))
    #expect(model.session?.state == .locked)
    #expect(model.error == .wrongPassphrase)

    await model.unlock(passphrase: VaultPassphrase("fixture passphrase"))
    #expect(model.session?.state == .unlocked)
    #expect(model.error == nil)
}

@MainActor
@Test func searchAndSwitchVaults() async throws {
    let model = SessionModel(core: MacCore(transport: FakeTransport(state: .unlocked)))
    await model.load()
    #expect(model.items.count == 6)
    #expect(model.selectedItem?.name == "Stripe test")

    model.query = "GitHub"
    await model.search()
    #expect(model.items.map(\.name) == ["GitHub"])
    #expect(model.selectedItem?.name == "GitHub")

    model.kind = .sshKey
    await model.search()
    #expect(model.items.isEmpty)
    #expect(model.selection == nil)
    #expect(model.selectedItem == nil)

    let family = try #require(model.vaults.first { !$0.current })
    await model.open(path: family.path)
    #expect(model.session?.vault?.name == "Family")
    #expect(model.session?.state == .locked)
    #expect(model.query.isEmpty)
    #expect(model.kind == nil)

    await model.unlockTouchID()
    #expect(model.error == .needsPassphrase)
}

@MainActor
@Test func eventsRefreshSessionAndItems() async throws {
    let transport = FakeTransport(state: .unlocked)
    let core = MacCore(transport: transport)
    let model = SessionModel(core: core)
    var events = core.events.makeAsyncIterator()
    await model.load()

    model.query = "Resend"
    await model.receiveEvent(#"{"topics":["items"]}"#)?.value
    #expect(model.items.map(\.name) == ["Resend"])
    #expect(model.selectedItem?.name == "Resend")

    await transport.simulateAutoLock()
    let lockEvent = try #require(await events.next())
    #expect(lockEvent == #"{"topics":["session"]}"#)
    await model.receiveEvent(lockEvent)?.value
    #expect(model.session?.state == .locked)
    #expect(model.items.isEmpty)
    #expect(model.selectedItem == nil)
    #expect(model.selection == nil)

    await model.unlockTouchID()
    #expect(model.session?.state == .unlocked)
    #expect(model.selectedItem?.name == "Resend")
    #expect(await events.next() == #"{"topics":["session"]}"#)

    await model.lock()
    #expect(await events.next() == #"{"topics":["session"]}"#)
}

@MainActor
@Test func discardsLateSearchReply() async {
    let gate = CallGate()
    let transport = FakeTransport(state: .unlocked)
    let model = SessionModel(core: MacCore(transport: TestTransport(events: transport.events) { json in
        let request = try JSONDecoder().decode(CoreRequest.self, from: Data(json.utf8))
        let reply = try await transport.call(CoreRequestBytes(Array(json.utf8) + [0]))
        if request.op == "items", request.query == "Stripe" { await gate.pause() }
        return reply
    }))
    await model.load()

    model.query = "Stripe"
    let olderSearch = Task { await model.search() }
    await gate.waitUntilPaused()

    model.query = "GitHub"
    await model.search()
    gate.resume()
    await olderSearch.value

    #expect(model.items.map(\.name) == ["GitHub"])
    #expect(model.selectedItem?.name == "GitHub")
    #expect(!model.isLoadingItems)
}

@MainActor
@Test func typedSearchSkipsSupersededPrefixesAndDiscardsOldReply() async throws {
    let queries = SearchQueries()
    let older = CallGate()
    let newest = CallGate()
    let transport = FakeTransport(state: .unlocked)
    let model = SessionModel(core: MacCore(transport: TestTransport(events: transport.events) { json in
        let request = try JSONDecoder().decode(CoreRequest.self, from: Data(json.utf8))
        if request.op == "items", let query = request.query { await queries.record(query) }
        let reply = try await transport.call(CoreRequestBytes(Array(json.utf8) + [0]))
        if request.op == "items", request.query == "Git" { await older.pause() }
        if request.op == "items", request.query == "Stripe" { await newest.pause() }
        return reply
    }))
    await model.load()
    model.setSearchQuery("Git")
    await older.waitUntilPaused()
    let olderSearch = model.queryTask
    #expect(await queries.values == ["", "Git"])

    model.setSearchQuery("S")
    model.setSearchQuery("St")
    model.setSearchQuery("Stripe")
    await newest.waitUntilPaused()
    #expect(await queries.values == ["", "Git", "Stripe"])
    #expect(model.items.count == 6)

    newest.resume()
    await model.queryTask?.value
    older.resume()
    await olderSearch?.value
    #expect(model.items.map(\.name) == ["Stripe test", "Stripe live"])
    #expect(model.selectedItem?.name == "Stripe test")
}

@MainActor
@Test func pendingSelectionRetainsInertDetailsUntilNewDetailsArrive() async throws {
    let model = try await DetailFixture()
    let previous = try #require(model.session.selectedItem)
    #expect(model.session.canInteractWithDetail)

    let selection = Task { await model.session.select(model.nextID) }
    await model.read.waitUntilPaused()
    #expect(model.session.selection == model.nextID)
    #expect(model.session.selectedItem == previous)
    #expect(!model.session.canInteractWithDetail)

    model.read.resume()
    await selection.value
    #expect(model.session.selectedItem?.id == model.nextID)
    #expect(model.session.canInteractWithDetail)
}

@MainActor
@Test func pendingSelectionClearsRetainedDetailsOnTimeout() async throws {
    let model = try await DetailFixture()
    let selection = Task { await model.session.select(model.nextID) }
    await model.read.waitUntilPaused()
    #expect(model.session.selectedItem != nil)

    let deadline = ContinuousClock.now.advanced(by: .seconds(2))
    while model.session.selectedItem != nil && ContinuousClock.now < deadline {
        try await Task.sleep(for: .milliseconds(5))
    }
    #expect(model.session.selectedItem == nil)
    #expect(!model.session.canInteractWithDetail)

    model.read.resume()
    await selection.value
    #expect(model.session.selectedItem?.id == model.nextID)
    #expect(model.session.canInteractWithDetail)
}

@MainActor
@Test(arguments: ["lock", "vault_open"])
func sessionChangeClearsRetainedDetailsBeforeCoreReply(operation: String) async throws {
    let mutation = CallGate()
    let model = try await DetailFixture(mutation: (operation, mutation))
    let path = try #require(model.session.vaults.first { !$0.current }?.path)
    let selection = Task { await model.session.select(model.nextID) }
    await model.read.waitUntilPaused()
    #expect(model.session.selectedItem != nil)

    let change = Task {
        if operation == "lock" { await model.session.lock() }
        else { await model.session.open(path: path) }
    }
    await mutation.waitUntilPaused()
    #expect(model.session.selectedItem == nil)
    #expect(!model.session.canInteractWithDetail)

    model.read.resume()
    await selection.value
    #expect(model.session.selectedItem == nil)
    mutation.resume()
    await change.value
    #expect(model.session.selectedItem == nil)
}

@MainActor
@Test func sessionEventClearsRetainedDetailsBeforeCoreReply() async throws {
    let sessionRead = CallGate()
    let model = try await DetailFixture(mutation: ("next_session", sessionRead))
    let selection = Task { await model.session.select(model.nextID) }
    await model.read.waitUntilPaused()
    #expect(model.session.selectedItem != nil)

    await model.transport.simulateAutoLock()
    let refresh = model.session.receiveEvent(#"{"topics":["session"]}"#)
    await sessionRead.waitUntilPaused()
    #expect(model.session.selectedItem == nil)

    model.read.resume()
    await selection.value
    #expect(model.session.selectedItem == nil)
    sessionRead.resume()
    await refresh?.value
    #expect(model.session.session?.state == .locked)
}

@MainActor
@Test func readErrorClearsRetainedDetails() async throws {
    let model = try await DetailFixture(failRead: true)
    let selection = Task { await model.session.select(model.nextID) }
    await model.read.waitUntilPaused()
    #expect(model.session.selectedItem != nil)

    model.read.resume()
    await selection.value
    #expect(model.session.error == .notFound)
    #expect(model.session.selectedItem == nil)
    #expect(!model.session.canInteractWithDetail)
}

@MainActor
@Test func oldDetailReplyCannotReplaceNewSelection() async throws {
    let model = try await DetailFixture()
    let priorID = try #require(model.session.selection)
    let selection = Task { await model.session.select(model.nextID) }
    await model.read.waitUntilPaused()

    await model.session.select(priorID)
    model.read.resume()
    await selection.value
    #expect(model.session.selection == priorID)
    #expect(model.session.selectedItem?.id == priorID)
    #expect(model.session.canInteractWithDetail)
}

@MainActor
private struct DetailFixture {
    let session: SessionModel
    let read = CallGate()
    let transport = FakeTransport(state: .unlocked)
    let nextID: Int64

    init(mutation: (String, CallGate)? = nil, failRead: Bool = false) async throws {
        let items = try await MacCore(transport: transport).items(query: "", kind: nil)
        let nextID = try #require(items.dropFirst().first?.id)
        self.nextID = nextID
        session = SessionModel(core: MacCore(transport: TestTransport(events: transport.events) { [read, transport] json in
            let request = try JSONDecoder().decode(CoreRequest.self, from: Data(json.utf8))
            let reply = try await transport.call(CoreRequestBytes(Array(json.utf8) + [0]))
            if request.op == "item", request.id?.item == nextID {
                await read.pause()
                if failRead { return #"{"ok":false,"error":{"code":"not_found","message":"Credential missing."}}"# }
            }
            if let (op, gate) = mutation,
               request.op == op || (op == "next_session" && request.op == "session" && reply.contains(#""state":"locked""#)) {
                await gate.pause()
            }
            return reply
        }))
        await session.load()
    }
}

private actor SearchQueries {
    private(set) var values: [String] = []

    func record(_ query: String) {
        values.append(query)
    }
}

@MainActor
@Test func reloadsProceedIndependentlyAndCombinePendingTopics() async {
    let gate = CallGate()
    let slow = CoreEventReload()
    let fast = CoreEventReload()
    var slowBatches: [[String]] = []
    let slowTask = slow.schedule(CoreEvent(topics: ["session"])) { event in
        slowBatches.append(event.topics)
        if event.topics == ["session"] { await gate.pause() }
    }
    await gate.waitUntilPaused()

    slow.schedule(CoreEvent(topics: ["settings", "items"])) { _ in
        Issue.record("A second reload started while the first reload was active.")
    }
    slow.schedule(CoreEvent(topics: ["items"])) { _ in
        Issue.record("A second reload started while the first reload was active.")
    }
    var fastFinished = false
    await fast.schedule(CoreEvent(topics: ["agents"])) { _ in fastFinished = true }.value
    #expect(fastFinished)
    #expect(slowBatches == [["session"]])

    gate.resume()
    await slowTask.value
    #expect(slowBatches == [["session"], ["items", "settings"]])
}

@MainActor
@Test func sessionEventDuringUnlockRefreshesAfterOperation() async throws {
    let gate = CallGate()
    let transport = FakeTransport(state: .locked)
    let core = MacCore(transport: TestTransport(events: transport.events) { json in
        let request = try JSONDecoder().decode(CoreRequest.self, from: Data(json.utf8))
        let reply = try await transport.call(CoreRequestBytes(Array(json.utf8) + [0]))
        if request.op == "unlock" { await gate.pause() }
        return reply
    })
    let model = SessionModel(core: core)
    var events = core.events.makeAsyncIterator()
    await model.load()

    let unlock = Task { await model.unlock(passphrase: VaultPassphrase(FakeTransport.fixturePassphrase)) }
    await gate.waitUntilPaused()
    #expect(model.isWorking)
    await transport.simulateAutoLock()
    let event = try #require(await events.next())
    await model.receiveEvent(event)?.value

    gate.resume()
    await unlock.value
    #expect(!model.isWorking)
    #expect(model.session?.state == .locked)
    #expect(model.items.isEmpty)
    #expect(model.selectedItem == nil)
}

@MainActor
@Test func lockedReadClearsCredentialsAndRefreshesSession() async {
    let transport = FakeTransport(state: .unlocked)
    let model = SessionModel(core: MacCore(transport: transport))
    await model.load()
    #expect(!model.items.isEmpty)

    await transport.simulateAutoLock()
    await model.search()

    #expect(model.session?.state == .locked)
    #expect(model.items.isEmpty)
    #expect(model.selection == nil)
    #expect(model.selectedItem == nil)
    #expect(model.error == nil)
    #expect(!model.isLoadingItems)
}

@MainActor
@Test func unknownSessionStateKeepsCredentials() async {
    let transport = FakeTransport(state: .unlocked)
    let model = SessionModel(core: MacCore(transport: TestTransport(events: transport.events) { json in
        let request = try JSONDecoder().decode(CoreRequest.self, from: Data(json.utf8))
        let reply = try await transport.call(CoreRequestBytes(Array(json.utf8) + [0]))
        if request.op == "session", reply.contains(#""state":"locked""#) {
            return reply.replacingOccurrences(of: #""state":"locked""#, with: #""state":"future_state""#)
        }
        return reply
    }))
    await model.load()
    let items = model.items
    let selectedItem = model.selectedItem
    #expect(!items.isEmpty)

    await transport.simulateAutoLock()
    await model.load()

    #expect(model.session?.state == .unknown)
    #expect(model.items == items)
    #expect(model.selectedItem == selectedItem)
}

@MainActor
@Test(arguments: [
    (FakeTransport.TouchIDOutcome.cancelled, CoreError.cancelled, nil),
    (.unavailable, .unavailable, CoreError.unavailable)
])
func mapsFakeTouchIDOutcome(
    _ outcome: FakeTransport.TouchIDOutcome, _ expected: CoreError, _ modelError: CoreError?
) async {
    let transport = FakeTransport(state: .locked, touchIDOutcome: outcome)
    let core = MacCore(transport: transport)
    await #expect(throws: expected) { try await core.unlockTouchID() }

    let model = SessionModel(core: core)
    await model.load()
    await model.unlockTouchID()
    #expect(model.session?.state == .locked)
    #expect(model.error == modelError)
    #expect(model.touchIDUnlockUnavailable == (expected == .unavailable))
}

private struct TestTransport: CoreTransport {
    let events: AsyncStream<String>
    let handler: @Sendable (String) async throws -> String

    func call(_ bytes: CoreRequestBytes) async throws -> String {
        let json = try bytes.consume { String(decoding: $0.dropLast(), as: UTF8.self) }
        return try await handler(json)
    }
}

private struct CallGate: Sendable {
    private let paused = AsyncStream<Void>.makeStream()
    private let resumed = AsyncStream<Void>.makeStream()

    func pause() async {
        paused.continuation.yield(())
        var iterator = resumed.stream.makeAsyncIterator()
        _ = await iterator.next()
    }

    func waitUntilPaused() async {
        var iterator = paused.stream.makeAsyncIterator()
        _ = await iterator.next()
    }

    func resume() {
        resumed.continuation.finish()
    }
}

@MainActor
@Test func updatesTouchIDAvailabilityOnSettingsEvent() async {
    actor Probe {
        private var ready = false
        func complete() { ready = true }
        func reply() -> String {
            #"{"ok":true,"result":{"vaults":[],"touch_id":\#(ready)}}"#
        }
    }
    let probe = Probe()
    let transport = FakeTransport()
    let model = SessionModel(core: MacCore(transport: TestTransport(events: transport.events) { json in
        let request = try JSONDecoder().decode(CoreRequest.self, from: Data(json.utf8))
        if request.op == "vaults" { return await probe.reply() }
        return try await transport.call(CoreRequestBytes(Array(json.utf8) + [0]))
    }))
    await model.load()
    #expect(!model.touchIDAvailable)
    await probe.complete()
    await model.receiveEvent(#"{"topics":["settings"]}"#)?.value
    #expect(model.touchIDAvailable)
}

@MainActor
@Test(arguments: ["vault_open", "vault_create", "unlock", "unlock_touch_id", "lock", "session"])
func cancellationAfterReplyPreservesMutations(op: String) async throws {
    let gate = CallGate()
    let transport = TestTransport(events: AsyncStream { $0.finish() }) { _ in
        await gate.pause()
        return #"{"ok":true,"result":{"state":"locked","vault":null,"touch_id_unlock":false}}"#
    }
    let core = MacCore(transport: transport)
    let task = Task {
        switch op {
        case "vault_open": try await core.vaultOpen(path: "/fixture/Personal.apassy")
        case "vault_create": try await core.vaultCreate(name: "Personal", passphrase: VaultPassphrase("sample"), touchID: false)
        case "unlock": try await core.unlock(passphrase: VaultPassphrase("sample"))
        case "unlock_touch_id": try await core.unlockTouchID()
        case "lock": try await core.lock()
        default: try await core.session()
        }
    }
    await gate.waitUntilPaused()
    task.cancel()
    gate.resume()
    if op == "session" {
        await #expect(throws: CoreError.cancelled) { try await task.value }
    } else {
        #expect(try await task.value.state == .locked)
    }
}
