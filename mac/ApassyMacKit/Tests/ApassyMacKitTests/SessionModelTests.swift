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

    await model.create(name: "Personal", passphrase: "fixture passphrase", touchID: false)
    #expect(model.session?.state == .unlocked)
    #expect(model.items.isEmpty)
    #expect(model.vaults.first?.current == true)

    await model.lock()
    #expect(model.session?.state == .locked)

    await model.unlock(passphrase: "wrong")
    #expect(model.session?.state == .locked)
    #expect(model.error == .wrongPassphrase)

    await model.unlock(passphrase: "fixture passphrase")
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
    await model.receiveEvent(#"{"topics":["items"]}"#)
    #expect(model.items.map(\.name) == ["Resend"])
    #expect(model.selectedItem?.name == "Resend")

    await transport.simulateAutoLock()
    let lockEvent = try #require(await events.next())
    #expect(lockEvent == #"{"topics":["session"]}"#)
    await model.receiveEvent(lockEvent)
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
        let reply = try await transport.call(json)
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
@Test func sessionEventDuringUnlockRefreshesAfterOperation() async throws {
    let gate = CallGate()
    let transport = FakeTransport(state: .locked)
    let core = MacCore(transport: TestTransport(events: transport.events) { json in
        let request = try JSONDecoder().decode(CoreRequest.self, from: Data(json.utf8))
        let reply = try await transport.call(json)
        if request.op == "unlock" { await gate.pause() }
        return reply
    })
    let model = SessionModel(core: core)
    var events = core.events.makeAsyncIterator()
    await model.load()

    let unlock = Task { await model.unlock(passphrase: FakeTransport.fixturePassphrase) }
    await gate.waitUntilPaused()
    #expect(model.isWorking)
    await transport.simulateAutoLock()
    let event = try #require(await events.next())
    await model.receiveEvent(event)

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
        let reply = try await transport.call(json)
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
}

private struct TestTransport: CoreTransport {
    let events: AsyncStream<String>
    let handler: @Sendable (String) async throws -> String

    func call(_ json: String) async throws -> String { try await handler(json) }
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
