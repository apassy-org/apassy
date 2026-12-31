import ApassyVaultKit
import Foundation
import Testing

@testable import AppModels

/// The Apple Watch through Apassy Connect, on the side of the iPhone. Synthetic values only.
@MainActor
@Suite("Apple Watch through Apassy Connect")
struct WatchRequestsSetupTests {
    actor Calls: WatchRequestsCalling {
        private(set) var asks: [String] = []
        private(set) var handoffs = 0
        /// How many times a Mac did not allow the watch yet.
        var waits = 0
        func setWaits(_ value: Int) { waits = value }
        private var refuses = false
        func setRefuses(_ value: Bool) { refuses = value }

        private(set) var cancels: [String] = []
        private var cancelResult: Result<Bool, VaultError> = .success(true)
        private var holds = false
        private var gate: CheckedContinuation<Void, Never>?
        func setCancel(_ result: Result<Bool, VaultError>) { cancelResult = result }
        func hold() { holds = true }
        var isHeld: Bool { gate != nil }
        func release() {
            holds = false
            gate?.resume()
            gate = nil
        }

        func requestsWatchAsk(offer: String) async {
            if holds { await withCheckedContinuation { gate = $0 } }
            asks.append(offer)
        }
        func requestsWatchCancel(offer: String) throws -> Bool {
            cancels.append(offer)
            return try cancelResult.get()
        }
        func requestsWatchHandoff(offer: String) throws -> String {
            handoffs += 1
            if refuses { throw VaultError(.notAllowed, "synthetic") }
            if waits > 0 {
                waits -= 1
                throw VaultError(.notReady, "synthetic")
            }
            return "sealed"
        }
        func requestsForward(request: String) -> String { "answer of \(request)" }

        private var revision: String?
        func setRevision(_ value: String?) { revision = value }
        func requestsWatchRevision() -> String? { revision }
    }

    @MainActor
    final class Fixture {
        let calls = Calls()
        var session: RequestsSession? = RequestsSession(vaultID: "a1", epoch: 1)
        var syncs = 0
        var syncWorks = true
        var beginError: VaultError?
        /// The vaults that the watch was told of, and whether it is there.
        var told: [String] = []
        var watchIsThere = true
        /// Runs while the watch is told.
        var duringNotify: @MainActor () -> Void = {}
        /// Runs while the watch makes its offer.
        var duringBegin: @MainActor () -> Void = {}
        /// Runs after the watch sent its offer, before `ask` has it.
        var afterOffer: @MainActor () async -> Void = {}
        private(set) var setup: WatchRequestsSetup!

        init() {
            setup = WatchRequestsSetup(
                hooks: .init(
                    session: { [unowned self] in session },
                    service: { [calls] _ in calls },
                    sync: { [unowned self] in
                        syncs += 1
                        return syncWorks
                    },
                    begin: { [unowned self] vaultID in
                        duringBegin()
                        if let beginError { throw beginError }
                        await afterOffer()
                        return "offer for \(vaultID)"
                    },
                    forward: { [calls] in await calls.requestsForward(request: $0) },
                    notify: { [unowned self] vaultID in
                        told.append(vaultID)
                        duringNotify()
                        return watchIsThere
                    }))
        }

        func cancel(_ vaultID: String = "a1", offer: String = "offer for a1") async -> [String: String] {
            await setup.reply(to: ["apassy.requests": "cancel", "vault": vaultID, "offer": offer]) ?? [:]
        }

        func handoff(_ vaultID: String = "a1") async -> [String: String] {
            await setup.reply(to: ["apassy.requests": "handoff", "vault": vaultID, "offer": "o"]) ?? [:]
        }
    }

    @Test("the ask holds the offer of the watch and syncs at once")
    func ask() async {
        let fixture = Fixture()
        await fixture.setup.ask()
        #expect(await fixture.calls.asks == ["offer for a1"])
        #expect(fixture.syncs == 1)
        #expect(fixture.setup.step == .waiting(sent: true))
        fixture.syncWorks = false
        await fixture.setup.ask()
        #expect(fixture.setup.step == .waiting(sent: false))
    }

    @Test("a watch that cannot answer says why, and nothing is asked")
    func watchRefuses() async {
        let fixture = Fixture()
        fixture.beginError = VaultError(.notReady, "Open Apassy on your Apple Watch.")
        await fixture.setup.ask()
        #expect(fixture.setup.step == .failed("Open Apassy on your Apple Watch."))
        #expect(await fixture.calls.asks.isEmpty)
    }

    @Test("a lock, another vault, or the end of the account during the offer writes no ask")
    func staleOffer() async {
        for change in 0..<3 {
            let fixture = Fixture()
            fixture.duringBegin = { [unowned fixture] in
                switch change {
                case 0: fixture.session = nil
                case 1: fixture.session = RequestsSession(vaultID: "b2", epoch: 2)
                default: fixture.setup.reset()
                }
            }
            await fixture.setup.ask()
            #expect(await fixture.calls.asks.isEmpty)
            #expect(fixture.syncs == 0)
            #expect(fixture.setup.step == .ready)
        }
    }

    @Test("the watch gets its keys only from its own open vault")
    func handoff() async {
        let fixture = Fixture()
        await fixture.setup.ask()
        await fixture.calls.setWaits(2)
        #expect(await fixture.handoff()["state"] == "not_ready")
        #expect(fixture.syncs == 2, "the allowance comes with a sync")
        #expect(await fixture.handoff("b2") == WatchRequestsMessage.errorReply(WatchRequestsSetup.otherVaultText))
        #expect(await fixture.calls.handoffs == 2)
        #expect(await fixture.handoff() == WatchRequestsMessage.handoffReply("sealed"))
        #expect(fixture.setup.step == .delivered)
        fixture.session = nil
        #expect(await fixture.handoff() == WatchRequestsMessage.errorReply(WatchRequestsSetup.openText))
    }

    @Test("a refusal of the Mac shows on the iPhone and the watch, and the owner can ask again")
    func refusal() async {
        let fixture = Fixture()
        let refused = WatchRequestsMessage.errorReply(WatchRequestsSetup.refusedText + " Ask again on your iPhone.")
        await fixture.setup.ask()
        await fixture.calls.setRefuses(true)
        #expect(await fixture.handoff() == refused)
        #expect(fixture.setup.step == .failed(WatchRequestsSetup.refusedText))
        #expect(await fixture.handoff() == refused)

        // While a new ask goes out, the core still knows the end of the earlier one.
        fixture.afterOffer = { [unowned fixture] in
            #expect(await fixture.handoff() == WatchRequestsMessage.notReadyReply())
        }
        await fixture.setup.ask()
        await fixture.calls.setRefuses(false)
        #expect(fixture.setup.step == .waiting(sent: true))
        #expect(await fixture.handoff() == WatchRequestsMessage.handoffReply("sealed"))
        #expect(fixture.setup.step == .delivered)
    }

    @Test("a connected watch asks for nothing, so the iPhone sees the refusal itself")
    func refusalOfAConnectedWatch() async {
        let fixture = Fixture()
        await fixture.setup.ask()
        await fixture.setup.refreshWatch()
        #expect(fixture.setup.step == .waiting(sent: true))
        await fixture.calls.setRefuses(true)
        await fixture.setup.refreshWatch()
        #expect(fixture.setup.step == .failed(WatchRequestsSetup.refusedText))
    }

    @Test("after a cancel of the watch a refusal says nothing new")
    func refusalAfterACancel() async {
        let fixture = Fixture()
        await fixture.setup.ask()
        _ = await fixture.cancel()
        await fixture.setup.cancelSync?.value
        await fixture.calls.setRefuses(true)
        #expect(await fixture.handoff() == WatchRequestsMessage.notReadyReply())
        #expect(fixture.setup.step == .cancelled(sent: true))
    }

    @Test("a cancel of the watch passes its offer on, and syncs")
    func cancel() async {
        let fixture = Fixture()
        await fixture.setup.ask()
        fixture.syncWorks = false
        #expect(await fixture.cancel() == WatchRequestsMessage.cancelReply(true))
        await fixture.setup.cancelSync?.value
        #expect(await fixture.calls.cancels == ["offer for a1"])
        #expect(fixture.syncs == 2)
        #expect(fixture.setup.step == .cancelled(sent: false))
        fixture.syncWorks = true
        // The owner can ask again.
        await fixture.setup.ask()
        #expect(fixture.setup.step == .waiting(sent: true))
        _ = await fixture.cancel()
        await fixture.setup.cancelSync?.value
        #expect(fixture.setup.step == .cancelled(sent: true))
    }

    @Test("without an open ask nothing syncs, and the iPhone says that a Mac may have allowed the watch")
    func cancelAfterAllowance() async {
        let fixture = Fixture()
        await fixture.setup.ask()
        await fixture.calls.setCancel(.success(false))
        #expect(await fixture.cancel() == WatchRequestsMessage.cancelReply(false))
        #expect(fixture.setup.step == .notPending)
        #expect(fixture.setup.cancelSync == nil)
        #expect(fixture.syncs == 1)
    }

    @Test("a cancel that the core refuses, or that fails, leaves the ask as it is")
    func cancelRefused() async {
        let fixture = Fixture()
        await fixture.setup.ask()
        await fixture.calls.setCancel(.failure(VaultError(.notAllowed, "synthetic")))
        #expect(await fixture.cancel() == WatchRequestsMessage.cancelRefusedReply())
        await fixture.calls.setCancel(.failure(VaultError(.io, "The disk is full.")))
        #expect(await fixture.cancel() == WatchRequestsMessage.errorReply("The disk is full."))
        #expect(fixture.setup.step == .waiting(sent: true))
        #expect(fixture.syncs == 1)
    }

    @Test("a locked iPhone or another open vault cancels nothing")
    func cancelNeedsTheVault() async {
        let fixture = Fixture()
        await fixture.setup.ask()
        #expect(await fixture.cancel("b2") == WatchRequestsMessage.errorReply(WatchRequestsSetup.otherVaultText))
        fixture.session = nil
        #expect(await fixture.cancel() == WatchRequestsMessage.errorReply(WatchRequestsSetup.openText))
        #expect(await fixture.calls.cancels.isEmpty)
    }

    @Test("a cancel before the ask is written: the ask is never written")
    func cancelBeforeTheAsk() async {
        let fixture = Fixture()
        await fixture.calls.setCancel(.success(false))
        fixture.afterOffer = { [unowned fixture] in _ = await fixture.cancel() }
        await fixture.setup.ask()
        #expect(await fixture.calls.asks.isEmpty)
        #expect(fixture.setup.step == .cancelled(sent: true))
    }

    @Test("a cancel while the ask is written comes after it")
    func cancelDuringTheAsk() async {
        let fixture = Fixture()
        await fixture.calls.hold()
        let ask = Task { await fixture.setup.ask() }
        while await !fixture.calls.isHeld { await Task.yield() }
        let cancel = Task { await fixture.cancel() }
        for _ in 0..<20 { await Task.yield() }
        #expect(await fixture.calls.cancels.isEmpty)
        await fixture.calls.release()
        #expect(await cancel.value == WatchRequestsMessage.cancelReply(true))
        await ask.value
        await fixture.setup.cancelSync?.value
        #expect(await fixture.calls.asks == ["offer for a1"])
        #expect(fixture.setup.step == .cancelled(sent: true))
    }

    @Test("the watch hears of each change of the queues once")
    func refreshWatch() async {
        let fixture = Fixture()
        await fixture.setup.refreshWatch()
        #expect(fixture.told.isEmpty, "no watch in this vault")
        await fixture.calls.setRevision("one queue")
        await fixture.setup.refreshWatch()
        await fixture.setup.refreshWatch()
        #expect(fixture.told == ["a1"])
        await fixture.calls.setRevision("two queues")
        await fixture.setup.refreshWatch()
        await fixture.setup.refreshWatch()
        #expect(fixture.told == ["a1", "a1"])
    }

    @Test("a watch that is away hears of the change later")
    func refreshWatchLater() async {
        let fixture = Fixture()
        await fixture.calls.setRevision("one queue")
        fixture.watchIsThere = false
        await fixture.setup.refreshWatch()
        fixture.watchIsThere = true
        await fixture.setup.refreshWatch()
        await fixture.setup.refreshWatch()
        #expect(fixture.told.count == 2)
    }

    @Test("a locked iPhone tells the watch nothing, and a lock on the way counts as not told")
    func refreshWatchNeedsTheVault() async {
        let fixture = Fixture()
        await fixture.calls.setRevision("one queue")
        let session = fixture.session
        fixture.session = nil
        await fixture.setup.refreshWatch()
        #expect(fixture.told.isEmpty)
        fixture.session = session
        fixture.duringNotify = { [unowned fixture] in
            fixture.session = nil
            fixture.setup.reset()
        }
        await fixture.setup.refreshWatch()
        fixture.duringNotify = {}
        fixture.session = RequestsSession(vaultID: "a1", epoch: 2)
        await fixture.setup.refreshWatch()
        #expect(fixture.told.count == 2)
    }

    @Test("a relay request of the watch passes through, and another message is not taken")
    func forward() async {
        let fixture = Fixture()
        let reply = await fixture.setup.reply(
            to: ["apassy.requests": "forward", "id": UUID().uuidString, "request": "r"])
        #expect(reply?["text"] == "answer of r")
        #expect(await fixture.setup.reply(to: ["apassy.connect-link": "x"]) == nil)
    }
}
