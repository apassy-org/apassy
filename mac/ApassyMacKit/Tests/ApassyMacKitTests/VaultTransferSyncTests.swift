import Foundation
import Synchronization
import Testing
@testable import ApassyMacKit

@MainActor
struct VaultTransferSyncTests {
    private func decoded(_ destination: String, _ source: String, message: String? = nil) throws -> VaultTransferSync {
        try JSONDecoder().decode(VaultTransferSync.self, from: Data(row(1, destination, source, message).utf8))
    }

    private func makeSyncs(_ desk: SyncDesk, limit: Int = 200) async -> VaultTransferSyncs {
        let transport = FakeTransport(state: .unlocked)
        await desk.install(in: transport)
        return VaultTransferSyncs(core: MacCore(transport: transport), limit: limit) { await Task.yield() }
    }

    @Test func aStateOfTheFutureIsNotSynced() throws {
        let sync = try decoded("synced", "from_the_future")
        #expect(sync.source.state == .unknown)
        #expect(!sync.isFinished)
        #expect(!sync.isWaiting)
    }

    @Test func followingEndsWhenBothVaultsSynced() async throws {
        let desk = SyncDesk(
            lists: [[row(1, "waiting", "waiting")], [row(1, "synced", "waiting")], []],
            attempt: attempt(row(1, "synced", "synced"))
        )
        let syncs = await makeSyncs(desk)
        syncs.record(1, .reported(try decoded("waiting", "waiting")))
        #expect(syncs.waiting.count == 1)
        await syncs.follow()
        #expect(syncs.waiting.isEmpty)
        #expect(syncs.last?.sync == .reported(try decoded("synced", "synced")))
        #expect(!syncs.isPaused)
        #expect(desk.reads == 3)
    }

    @Test func aMoveThatLeftTheListIsNotCalledSynced() async throws {
        let desk = SyncDesk(lists: [[]], attempt: nil)
        let syncs = await makeSyncs(desk)
        syncs.record(1, .reported(try decoded("waiting", "waiting")))
        await syncs.refresh()
        #expect(syncs.last?.sync == .unknown)
        #expect(syncs.waiting.isEmpty)
    }

    @Test func aNullOfAnAttemptThatDidNotEndSaysNothing() async throws {
        let desk = SyncDesk(lists: [[]], attempt: #"{"attempt":1,"state":"moving","sync":null}"#)
        let syncs = await makeSyncs(desk)
        syncs.record(1, .unknown)
        await syncs.refresh()
        #expect(syncs.last?.sync == .unknown)
    }

    @Test func followingStopsAtItsLimitAndCanStartAgain() async throws {
        let desk = SyncDesk(lists: [[row(1, "waiting", "local")]], attempt: nil)
        let syncs = await makeSyncs(desk, limit: 3)
        syncs.record(1, .reported(try decoded("waiting", "local")))
        await syncs.follow()
        #expect(desk.reads == 3)
        #expect(syncs.isPaused)
        #expect(syncs.isStale)
        let round = syncs.round
        syncs.checkAgain()
        #expect(syncs.round != round)
        #expect(!syncs.isPaused)
    }

    @Test func aFailedReadKeepsTheLastStateAndSaysSo() async throws {
        let desk = SyncDesk(lists: [], attempt: nil)
        let syncs = await makeSyncs(desk)
        syncs.record(1, .reported(try decoded("waiting", "waiting")))
        await syncs.refresh()
        #expect(syncs.isStale)
        #expect(syncs.waiting.count == 1)
        #expect(syncs.last?.sync == .reported(try decoded("waiting", "waiting")))
    }

    @Test func nothingIsReadWithoutAMoveThatWaits() async throws {
        let desk = SyncDesk(lists: [[]], attempt: nil)
        let syncs = await makeSyncs(desk)
        await syncs.follow()
        syncs.record(1, .thisMacOnly)
        await syncs.follow()
        #expect(desk.reads == 0)
    }

    @Test func theTextNamesTheVaultThatWaitsAndTheRiskOfAQuit() throws {
        let text = VaultTransferSyncText(source: "Personal", destination: "Work")
        let both = try decoded("waiting", "waiting", message: "Unlock this vault to sync the move.")
        #expect(text.reason(both) == "Work: Unlock this vault to sync the move.")
        #expect(text.status(source: both) == "Waits for Work")
        #expect(text.advice(.reported(both)).contains("quit Apassy"))

        let source = try decoded("synced", "waiting", message: "Sync: offline.")
        #expect(text.reason(source) == "Personal: Sync: offline.")
        #expect(text.advice(.reported(source)).contains("Personal unlocked"))

        // The item is still in the source, so no device can lose it.
        let copied = VaultTransferSyncText(source: "Personal", destination: "Work", sourceDeleted: false)
        #expect(!copied.advice(.reported(both)).contains("lose"))
    }

    @Test func theTextSaysSyncedOnlyForASyncedVault() throws {
        let text = VaultTransferSyncText(source: "Personal", destination: "Work")
        #expect(text.advice(.reported(try decoded("synced", "synced"))).hasPrefix("Both vaults have synced."))
        #expect(text.advice(.reported(try decoded("local", "synced"))).contains("Work does not sync"))
        #expect(text.advice(.reported(try decoded("synced", "from_the_future"))) == text.advice(.unknown))
        #expect(text.advice(.unknown).contains("cannot tell"))
    }
}

private func row(_ attempt: Int, _ destination: String, _ source: String, _ message: String? = nil) -> String {
    let message = message.map { "\"\($0)\"" } ?? "null"
    return """
    {"attempt":\(attempt),"destination":{"vault":"work-id","state":"\(destination)"},\
    "source":{"vault":"personal-id","state":"\(source)"},"message":\(message)}
    """
}

private func attempt(_ sync: String) -> String {
    #"{"attempt":1,"state":"done","sync":\#(sync)}"#
}

/// Each read of the list takes the next one. The last one stays. Without a list the read fails.
private final class SyncDesk: Sendable {
    private struct State {
        var lists: [[String]]
        var reads = 0
    }

    private let state: Mutex<State>
    private let attempt: String?

    /// `attempt` nil: another attempt replaced it.
    init(lists: [[String]], attempt: String?) {
        state = Mutex(State(lists: lists))
        self.attempt = attempt
    }

    var reads: Int { state.withLock { $0.reads } }

    func install(in transport: FakeTransport) async {
        await transport.register(op: "multi_vault_transfer_sync") { [self] _, _ in
            try state.withLock { state in
                state.reads += 1
                guard let list = state.lists.first else { throw CoreError.unavailable }
                if state.lists.count > 1 { state.lists.removeFirst() }
                return #"{"ok":true,"result":{"waiting":[\#(list.joined(separator: ","))]}}"#
            }
        }
        await transport.register(op: "multi_vault_transfer_attempt") { [self] _, _ in
            guard let attempt else {
                return #"{"ok":false,"error":{"code":"not_found","message":"This transfer ended."}}"#
            }
            return #"{"ok":true,"result":\#(attempt)}"#
        }
    }
}
