import Foundation
import Testing
@testable import ApassyMacKit

@MainActor
struct CoreTerminationTests {
    @Test(.timeLimit(.minutes(1)))
    func quitCancelsAnOpenCheckBeforeClose() async throws {
        let fake = FakeTransport(state: .unlocked)
        let core = MacCore(transport: fake)
        var checks = core.ownerChecks.makeAsyncIterator()
        let backup = Task {
            let _: SettingsBackup = try await core.send(SettingsRequest(op: "backup", path: "/fake/backup.apassy"))
        }
        let checkJSON = try #require(await checks.next())
        let event = try JSONDecoder().decode(OwnerCheckEvent.self, from: Data(checkJSON.utf8))
        guard case .check(let check) = event else {
            Issue.record("Expected an open owner check.")
            return
        }

        let termination = CoreTermination()
        let (replies, reply) = AsyncStream<Void>.makeStream()
        var stops = 0
        let start = ContinuousClock.now
        termination.begin(core: core, stop: { stops += 1 }, reply: { reply.yield(()) })
        termination.begin(core: core, stop: { stops += 1 }, reply: {
            Issue.record("Quit sent a second reply.")
        })
        var iterator = replies.makeAsyncIterator()
        _ = await iterator.next()
        #expect(start.duration(to: .now) < .seconds(2))
        #expect(stops == 1)

        let cancelJSON = try #require(await checks.next())
        let cancel = try JSONDecoder().decode(OwnerCheckEvent.self, from: Data(cancelJSON.utf8))
        guard case .cancel(let checkID) = cancel else {
            Issue.record("Expected an owner-check cancellation.")
            return
        }
        #expect(checkID == check.checkID)
        do {
            try await backup.value
            Issue.record("The backup passed an owner check during quit.")
        } catch let error as CoreError {
            #expect(error.kind == .cancelled)
        }
    }

    @Test(.timeLimit(.minutes(1)))
    func quitRepliesAtTheDeadlineWhileCloseIsStillWaiting() async {
        let (unblock, release) = AsyncStream<Void>.makeStream()
        let (closeStarted, started) = AsyncStream<Void>.makeStream()
        let (replies, reply) = AsyncStream<ContinuousClock.Instant>.makeStream()
        let core = MacCore(transport: SlowClose(unblock: unblock, started: started))
        let termination = CoreTermination()
        var count = 0
        let timeout = Duration.milliseconds(50)
        let start = ContinuousClock.now

        termination.begin(core: core, timeout: timeout, stop: {}, reply: {
            count += 1
            reply.yield(.now)
        })
        var closing = closeStarted.makeAsyncIterator()
        _ = await closing.next()
        var answered = replies.makeAsyncIterator()
        if let repliedAt = await answered.next() {
            #expect(start.duration(to: repliedAt) >= timeout)
        } else {
            Issue.record("Quit did not reply at the deadline.")
        }
        #expect(count == 1)
        release.finish()
    }
}


private struct SlowClose: CoreTransport {
    let events = AsyncStream<String> { $0.finish() }
    let unblock: AsyncStream<Void>
    let started: AsyncStream<Void>.Continuation

    func call(_ request: CoreRequestBytes) async throws -> String {
        throw CoreError.unavailable
    }

    func closeForTermination() async {
        started.yield(())
        for await _ in unblock {}
    }
}
