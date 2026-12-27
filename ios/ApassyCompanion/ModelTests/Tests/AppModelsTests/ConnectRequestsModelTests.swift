import ApassyCompanionKit
import ApassyVaultKit
import Foundation
import Synchronization
import Testing

@testable import AppModels

/// The Requests switch of this iPhone (contract ios-core-v1 section 5.17). Synthetic values only.
@MainActor
@Suite("Requests through Apassy Connect")
struct ConnectRequestsModelTests {
    actor Calls: ConnectRequestsCalling {
        var state: ConnectRequestsState
        private(set) var log: [String] = []
        private(set) var keys: [Data] = []
        private var gate: CheckedContinuation<Void, Never>?
        private var holds = false
        /// The state after a cancel that a Mac was faster than.
        private var allowedFirst: ConnectRequestsState?

        init(_ state: ConnectRequestsState) { self.state = state }

        func hold() { holds = true }
        var isHeld: Bool { gate != nil }
        func release() {
            holds = false
            gate?.resume()
            gate = nil
        }

        func requestsState() -> ConnectRequestsState { state }
        func set(_ value: ConnectRequestsState) { state = value }
        func allowFirst(_ value: ConnectRequestsState) { allowedFirst = value }

        func requestsAsk(name: String?, answerKey: Data) async -> ConnectRequestsState {
            log.append("ask \(name ?? "")")
            keys.append(answerKey)
            if holds { await withCheckedContinuation { gate = $0 } }
            state.asked = true
            if !state.paired { (state.state, state.waitingFor) = (.waiting, .approval) }
            return state
        }

        func requestsAskCancel() -> ConnectRequestsState {
            log.append("cancel")
            if let allowedFirst {
                state = allowedFirst
                return state
            }
            state.asked = false
            if state.state == .waiting { (state.state, state.waitingFor) = (.off, nil) }
            return state
        }

        func requestsSet(on: Bool) -> ConnectRequestsState {
            log.append("set \(on)")
            state.state = on ? .on : .off
            return state
        }
    }

    /// Face ID that waits until the test answers.
    final class SlowCheck: OwnerCheck {
        private let waiting = Mutex<CheckedContinuation<Bool, Never>?>(nil)
        var biometry: Biometry { .faceID }
        var isAsking: Bool { waiting.withLock { $0 != nil } }
        func confirm(reason: String) async -> Bool {
            await withCheckedContinuation { continuation in waiting.withLock { $0 = continuation } }
        }
        func answer(_ allowed: Bool) {
            let pending = waiting.withLock { value in
                defer { value = nil }
                return value
            }
            pending?.resume(returning: allowed)
        }
    }

    final class MemoryAsked: AskedServices {
        private let names = Mutex<[String]>([])
        func all() -> [String] { names.withLock { $0 } }
        func add(_ service: String) { names.withLock { $0.append(service) } }
    }

    @MainActor
    final class Fixture {
        let calls: Calls
        let keys = ScriptedKeyStore()
        var session: RequestsSession? = RequestsSession(vaultID: "vault-a", epoch: 1)
        var row = ConnectRequestsModel.Registration()
        var syncs = 0
        var syncWorks = true
        var changes = 0
        var syncedAt: Int64?
        var duringSync: @MainActor () async -> Void = {}
        let signers: TeamAnswerSigners
        private(set) var model: ConnectRequestsModel!

        init(_ state: ConnectRequestsState, check: any OwnerCheck = ScriptedOwnerCheck()) {
            calls = Calls(state)
            signers = TeamAnswerSigners(store: keys, asked: MemoryAsked())
            model = ConnectRequestsModel(
                hooks: .init(
                    session: { [unowned self] in session },
                    service: { [calls] _ in calls },
                    registration: { [unowned self] _ in row },
                    deviceName: { "Test iPhone" },
                    sync: { [unowned self] in
                        syncs += 1
                        await duringSync()
                        return syncWorks
                    },
                    syncedAt: { [unowned self] in syncedAt },
                    changed: { [unowned self] in changes += 1 }),
                signers: signers, freshCheck: check)
        }
    }

    @Test("the state of the contract decodes, and a newer state offers nothing")
    func decodes() throws {
        let text = #"{"state":"waiting","waiting_for":"approval","paired":false,"movable":false,"asked":true}"#
        #expect(
            try JSONDecoder().decode(ConnectRequestsState.self, from: Data(text.utf8))
                == ConnectRequestsState(state: .waiting, waitingFor: .approval, asked: true))
        let null = #"{"state":"on","waiting_for":null,"paired":true,"movable":false,"asked":false}"#
        #expect(try JSONDecoder().decode(ConnectRequestsState.self, from: Data(null.utf8)).waitingFor == nil)
        let later = #"{"state":"waiting","waiting_for":"later","paired":false,"movable":false,"asked":true}"#
        #expect(try JSONDecoder().decode(ConnectRequestsState.self, from: Data(later.utf8)).waitingFor == .unknown)
        let newer = #"{"state":"later","paired":false,"movable":false,"asked":false}"#
        #expect(try JSONDecoder().decode(ConnectRequestsState.self, from: Data(newer.utf8)).state == .unknown)
    }

    @Test("an ask syncs at once, and says when the sync did not work")
    func askSyncs() async {
        let fixture = Fixture(.init(state: .off))
        fixture.syncWorks = false
        await fixture.model.load()
        await fixture.model.ask()
        #expect(await fixture.calls.log == ["ask Test iPhone"])
        #expect(fixture.syncs == 1)
        #expect(fixture.model.state?.asked == true)
        #expect(fixture.model.waitsForSync)
        // It waits already: a second tap asks nothing.
        await fixture.model.ask()
        #expect(fixture.syncs == 1)
    }

    @Test("only an ask that no Mac allowed can be taken back")
    func whatCanBeCancelled() {
        #expect(ConnectRequestsState(state: .waiting, waitingFor: .approval, asked: true).canCancelAsk)
        #expect(ConnectRequestsState(state: .on, paired: true, asked: true).canCancelAsk, "the ask of a move")
        #expect(!ConnectRequestsState(state: .waiting, waitingFor: .sync, paired: true, asked: true).canCancelAsk)
        #expect(!ConnectRequestsState(state: .waiting, waitingFor: .unknown, asked: true).canCancelAsk)
        #expect(!ConnectRequestsState(state: .waiting, asked: true).canCancelAsk)
        #expect(!ConnectRequestsState(state: .waiting, waitingFor: .approval).canCancelAsk)
    }

    @Test("a cancel reads the answer of the Mac first, and syncs after it")
    func cancel() async {
        let fixture = Fixture(.init(state: .waiting, waitingFor: .approval, asked: true))
        await fixture.model.load()
        await fixture.model.cancelAsk()
        #expect(await fixture.calls.log == ["cancel"])
        #expect(fixture.syncs == 2)
        #expect(fixture.model.state == ConnectRequestsState(state: .off))
        #expect(fixture.model.problem == nil)
    }

    @Test(
        "an allowance that crosses the cancel wins, and the owner reads why",
        arguments: [
            ConnectRequestsState(state: .on, paired: true),
            ConnectRequestsState(state: .waiting, waitingFor: .sync, paired: true),
        ])
    func allowanceCrossesCancel(_ allowed: ConnectRequestsState) async {
        // The core finds the allowance during the cancel.
        let fixture = Fixture(.init(state: .waiting, waitingFor: .approval, asked: true))
        await fixture.calls.allowFirst(allowed)
        await fixture.model.load()
        await fixture.model.cancelAsk()
        #expect(await fixture.calls.log == ["cancel"])
        #expect(fixture.model.state == allowed)
        #expect(fixture.model.problem == ConnectRequestsModel.notPendingText)
        #expect(!fixture.model.isWorking)

        // The allowance comes with the sync after the cancel.
        let later = Fixture(.init(state: .waiting, waitingFor: .approval, asked: true))
        await later.model.load()
        later.duringSync = { [unowned later] in
            if later.syncs == 2 { await later.calls.set(allowed) }
        }
        await later.model.cancelAsk()
        #expect(await later.calls.log == ["cancel"])
        #expect(later.model.state == allowed)
        #expect(later.model.problem == ConnectRequestsModel.notPendingText)
    }

    @Test("the cancel of a move keeps the requests on, without a problem")
    func cancelOfAMove() async {
        let fixture = Fixture(.init(state: .on, paired: true, asked: true))
        await fixture.model.load()
        await fixture.model.cancelAsk()
        #expect(await fixture.calls.log == ["cancel"])
        #expect(fixture.model.state == ConnectRequestsState(state: .on, paired: true))
        #expect(fixture.model.problem == nil)
    }

    @Test("a Mac that allowed this iPhone meanwhile keeps its key")
    func cancelAfterAllowance() async {
        let fixture = Fixture(.init(state: .waiting, waitingFor: .approval, asked: true))
        await fixture.model.load()
        let allowed = ConnectRequestsState(state: .waiting, waitingFor: .sync, paired: true, asked: true)
        fixture.duringSync = { [calls = fixture.calls] in await calls.set(allowed) }
        await fixture.model.cancelAsk()
        #expect(await fixture.calls.log.isEmpty)
        #expect(fixture.model.state == allowed)
        #expect(fixture.model.problem == ConnectRequestsModel.notPendingText)
        // Neither a cancel, nor a new ask, nor the switch works before the route is here.
        await fixture.model.cancelAsk()
        await fixture.model.ask()
        await fixture.model.setOn(true)
        #expect(await fixture.calls.log.isEmpty)
        #expect(fixture.syncs == 1)
    }

    @Test("a lock during the sync of a cancel cancels nothing")
    func lockDuringCancel() async {
        let fixture = Fixture(.init(state: .waiting, waitingFor: .approval, asked: true))
        await fixture.model.load()
        fixture.duringSync = { [unowned fixture] in fixture.session = nil }
        await fixture.model.cancelAsk()
        #expect(await fixture.calls.log.isEmpty)
    }

    @Test("an ask that did not leave this iPhone waits for the Mac after the next good sync")
    func askLeavesLater() async {
        let fixture = Fixture(.init(state: .off))
        fixture.syncWorks = false
        fixture.syncedAt = 100
        await fixture.model.load()
        await fixture.model.ask()
        await fixture.model.load()
        #expect(fixture.model.waitsForSync)
        fixture.syncedAt = nil
        await fixture.model.load()
        #expect(fixture.model.waitsForSync, "a sync with a problem sent nothing")
        fixture.syncedAt = 160
        await fixture.model.load()
        #expect(!fixture.model.waitsForSync)
        #expect(fixture.model.state?.waitingFor == .approval)
    }

    @Test("a moved iPhone asks with the key of its row, and that key signs in the new team")
    func moveKeepsTheKey() async throws {
        let fixture = Fixture(.init(state: .on, paired: true, movable: true))
        let old = fixture.keys.add(service: TeamAnswerSigners.service(team: "t_aaaaaaaaaa"))
        fixture.row = .init(team: "t_aaaaaaaaaa", answerKey: old)
        await fixture.model.load()
        await fixture.model.ask()
        #expect(await fixture.calls.keys == [old])
        #expect(try fixture.signers.signer(team: "t_bbbbbbbbbb", registered: old)?.publicKey() == old)
        #expect(fixture.signers.signer(team: "t_bbbbbbbbbb", registered: Data([4, 9])) == nil)
        #expect(fixture.keys.creates.isEmpty)
    }

    @Test("a paired iPhone without its key asks nothing")
    func pairedWithoutKey() async {
        let fixture = Fixture(.init(state: .on, paired: true, movable: true))
        await fixture.model.load()
        await fixture.model.ask()
        #expect(await fixture.calls.log.isEmpty)
        #expect(fixture.model.problem != nil)
    }

    @Test("a removed iPhone asks with a new key")
    func removedGetsANewKey() async throws {
        let fixture = Fixture(.init(state: .removed))
        let earlier = try fixture.signers.askKey(vaultID: "vault-a", team: nil, registered: nil, fresh: false)
        await fixture.model.load()
        await fixture.model.ask()
        #expect(await fixture.calls.keys.first != earlier)
    }

    @Test("On needs Face ID; Off does not")
    func faceID() async {
        let check = ScriptedOwnerCheck(answer: false)
        let fixture = Fixture(.init(state: .on, paired: true), check: check)
        await fixture.model.load()
        await fixture.model.setOn(false)
        #expect(check.calls == 0)
        await fixture.model.setOn(true)
        #expect(check.calls == 1)
        #expect(await fixture.calls.log == ["set false"])
        #expect(fixture.model.problem == ConnectRequestsModel.faceIDProblem)
        check.answer = true
        await fixture.model.setOn(true)
        #expect(await fixture.calls.log == ["set false", "set true"])
        #expect(fixture.model.state?.state == .on)
    }

    @Test("a lock or another vault during Face ID turns nothing on")
    func sessionChangesDuringFaceID() async {
        for next in [nil, RequestsSession(vaultID: "vault-b", epoch: 2), RequestsSession(vaultID: "vault-a", epoch: 3)] {
            let check = SlowCheck()
            let fixture = Fixture(.init(state: .off, paired: true), check: check)
            await fixture.model.load()
            let turn = Task { await fixture.model.setOn(true) }
            #expect(await waitUntil { check.isAsking })
            fixture.session = next
            check.answer(true)
            await turn.value
            #expect(await fixture.calls.log.isEmpty)
            #expect(fixture.syncs == 0)
        }
    }

    @Test("the end of the account during an ask drops its answer")
    func resetDuringAsk() async {
        let fixture = Fixture(.init(state: .off))
        await fixture.model.load()
        await fixture.calls.hold()
        let ask = Task { await fixture.model.ask() }
        while await !fixture.calls.isHeld { await Task.yield() }
        fixture.model.reset()
        await fixture.calls.release()
        await ask.value
        #expect(fixture.model.state == nil)
        #expect(!fixture.model.isWorking)
        #expect(fixture.syncs == 0)
        #expect(fixture.changes == 0)
    }
}
