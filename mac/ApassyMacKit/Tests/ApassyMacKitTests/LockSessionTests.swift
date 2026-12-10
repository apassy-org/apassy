import Foundation
import Testing
@testable import ApassyMacKit

@MainActor
@Test(arguments: [false, true])
func explicitLockClearsTheVaultBeforeTheCoreReplies(lockFails: Bool) async {
    let transport = DelayedLockTransport(lockFails: lockFails)
    let model = SessionModel(core: MacCore(transport: transport))
    await model.load()
    model.query = "Stripe"
    await model.search()
    #expect(model.session?.state == .unlocked)
    #expect(!model.items.isEmpty)
    #expect(model.selectedItem != nil)

    let lock = Task { await model.lock() }
    await transport.waitForLock()
    #expect(model.isLocking)
    #expect(model.session?.state == .locked)
    #expect(model.items.isEmpty)
    #expect(model.selectedItem == nil)
    #expect(model.selection == nil)
    #expect(model.query.isEmpty)
    await model.lock()
    #expect(model.receiveEvent(#"{"topics":["session"]}"#) == nil)

    transport.resumeLock()
    await lock.value
    #expect(!model.isLocking)
    #expect(model.session?.state == (lockFails ? .unlocked : .locked))
    #expect((model.error != nil) == lockFails)
}

@MainActor
@Test func quitDuringExplicitLockDiscardsTheLateReply() async {
    let transport = DelayedLockTransport(lockFails: true)
    let model = SessionModel(core: MacCore(transport: transport))
    await model.load()

    let lock = Task { await model.lock() }
    await transport.waitForLock()
    model.stopEventReader()
    transport.resumeLock()
    await lock.value

    #expect(model.session?.state == .locked)
    #expect(model.items.isEmpty)
    #expect(!model.isLocking)
    #expect(model.error == nil)
}

private struct DelayedLockTransport: CoreTransport {
    private let fixture = FakeTransport(state: .unlocked)
    private let started = AsyncStream<Void>.makeStream()
    private let resume = AsyncStream<Void>.makeStream()
    let lockFails: Bool

    var events: AsyncStream<String> { fixture.events }

    func call(_ bytes: CoreRequestBytes) async throws -> String {
        let json = try bytes.consume { Data($0.dropLast()) }
        let request = try JSONDecoder().decode(CoreRequest.self, from: json)
        if request.op == "lock" {
            started.continuation.yield(())
            var waiting = resume.stream.makeAsyncIterator()
            _ = await waiting.next()
            if lockFails { return #"{"ok":false,"error":{"code":"internal","message":"Lock failed."}}"# }
        }
        return try await fixture.call(CoreRequestBytes(Array(json) + [0]))
    }

    func waitForLock() async {
        var waiting = started.stream.makeAsyncIterator()
        _ = await waiting.next()
    }

    func resumeLock() {
        resume.continuation.finish()
    }
}
