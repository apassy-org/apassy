import ApassyCompanionKit
import ApassyVaultKit
import Foundation
import Testing

@testable import AppModels

/// The Apple Watch switch of the iPhone (connect-requests-v1 sections 8.1 to 8.4). Synthetic values only.
@MainActor
@Suite("Apple Watch switch")
struct WatchSwitchModelTests {
    /// The core: what it was asked, and the state that it gives.
    actor Core: WatchRequestsCalling {
        private(set) var state = WatchSwitchState(state: .off)
        private(set) var written: [(offer: String, body: String, signature: Data)] = []
        private(set) var offs: [String] = []
        private(set) var leaves = 0
        private(set) var seen: [(paired: Bool, watch: WatchSwitchReport?)] = []
        private(set) var reports: [WatchSwitchReport?] = []
        private var ends = false
        private(set) var asks = 0

        func setState(_ value: WatchSwitchState) { state = value }
        func setEnds() { ends = true }

        func requestsWatchAsk(offer: String) { asks += 1 }
        func requestsWatchCancel(offer: String) -> Bool { true }
        func requestsWatchHandoff(offer: String) throws -> String { throw VaultError(.notReady, "synthetic") }
        func requestsForward(request: String) -> String { "" }
        func requestsWatchGrant(offer: String) -> WatchSwitchGrant {
            .init(
                body: "body of \(offer)", message: Base64URL.encode(Data("message of \(offer)".utf8)),
                watch: "Synthetic Watch", mac: "Synthetic Mac")
        }
        func requestsWatchOn(offer: String, body: String, signature: Data) {
            written.append((offer, body, signature))
            state = .init(state: .asking, key: "key")
        }
        func requestsWatchOff(key: String) {
            offs.append(key)
            state = .init(state: .removing, waitsFor: ["Studio", "MacBook"], key: key)
        }
        func requestsWatchLeave() { leaves += 1 }
        func requestsWatchSeen(paired: Bool, watch: WatchSwitchReport?) -> Bool {
            seen.append((paired, watch))
            defer { ends = false }
            if ends { state = .init(state: .removing, key: "key") }
            return ends
        }
        func requestsWatchState(watch: WatchSwitchReport?) -> WatchSwitchState {
            reports.append(watch)
            return state
        }
    }

    final class Signer: AnswerSigner, @unchecked Sendable {
        var refuses = false
        private(set) var prompts: [(message: Data, reason: String, everyTime: Bool)] = []
        func publicKey() throws -> Data { Data([4]) }
        func sign(_ message: Data, reason: String) async throws -> Data {
            try await sign(message, reason: reason, everyTime: false)
        }
        func sign(_ message: Data, reason: String, everyTime: Bool) async throws -> Data {
            prompts.append((message, reason, everyTime))
            if refuses { throw CompanionKeyError.cancelled }
            return Data("signature".utf8)
        }
        func renew() throws -> Data { Data([4]) }
    }

    @MainActor
    final class Fixture {
        let core = Core()
        let signer = Signer()
        var session: RequestsSession? = RequestsSession(vaultID: "a1", epoch: 1)
        var watch = WatchSwitchModel.Watch(
            isPaired: true, isInstalled: true, isReachable: true, report: .notConnected,
            identity: WatchIdentity(fingerprint: "", hasPasscode: true))
        var syncs = 0
        var begins = 0
        private(set) var setup: WatchRequestsSetup!
        private(set) var model: WatchSwitchModel!

        init() {
            setup = WatchRequestsSetup(
                hooks: .init(
                    session: { [unowned self] in session },
                    service: { [core] _ in core },
                    sync: { [unowned self] in
                        syncs += 1
                        return true
                    },
                    begin: { [unowned self] _ in
                        begins += 1
                        return "offer \(begins)"
                    },
                    forward: { _ in "" },
                    write: { [unowned self] service, offer in try await model.grant(service, offer: offer) }))
            model = WatchSwitchModel(
                hooks: .init(
                    session: { [unowned self] in session },
                    service: { [core] _ in core },
                    watch: { [unowned self] in watch },
                    registration: { _ in .init(team: "t_1", answerKey: Data([4])) },
                    sync: { [unowned self] in
                        syncs += 1
                        return true
                    }),
                signers: SharedAnswerSigners(signer: signer), setup: setup)
        }

        func show(_ state: WatchSwitchState) async {
            await core.setState(state)
            await model.load()
        }

        func handoff(_ offer: String) async -> [String: String] {
            await setup.reply(to: ["apassy.requests": "handoff", "vault": "a1", "offer": offer]) ?? [:]
        }
    }

    @Test("off by default; on needs one Face ID for exactly the text of the core, and no Mac")
    func turnOn() async throws {
        let fixture = Fixture()
        await fixture.model.load()
        #expect(!fixture.model.isOn && fixture.model.canTurnOn && fixture.model.reason == nil)
        await fixture.model.turnOn()
        let prompt = try #require(fixture.signer.prompts.first)
        #expect(fixture.signer.prompts.count == 1)
        #expect(prompt.message == Data("message of offer 1".utf8))
        #expect(prompt.everyTime, "the Face ID window never counts")
        #expect(prompt.reason.contains("Synthetic Watch") && prompt.reason.contains("Synthetic Mac"))
        let written = try #require(await fixture.core.written.first)
        #expect(written.offer == "offer 1" && written.body == "body of offer 1")
        #expect(written.signature == Data("signature".utf8))
        #expect(await fixture.core.asks == 0, "one write holds the ask and its grant")
        #expect(fixture.syncs == 1)
        // Asking is not on, and the text is true for a Mac that still asks.
        #expect(!fixture.model.isOn && fixture.model.isBetween)
        #expect(fixture.model.line == "Waiting for your Mac. If it asks, choose Allow.")
        await fixture.show(.init(state: .on, key: "key"))
        #expect(fixture.model.isOn && fixture.model.reason == nil)
    }

    @Test("a refused Face ID writes nothing, and the watch stops waiting")
    func refusedFaceID() async {
        let fixture = Fixture()
        await fixture.model.load()
        fixture.signer.refuses = true
        await fixture.model.turnOn()
        #expect(await fixture.core.written.isEmpty)
        #expect(await fixture.core.asks == 0)
        #expect(fixture.syncs == 0)
        #expect(fixture.model.problem == WatchSwitchModel.faceIDProblem)
        #expect(!fixture.model.isOn && !fixture.model.isBetween && fixture.model.canTurnOn)
        #expect(await fixture.handoff("offer 1") == WatchRequestsMessage.endedReply(WatchRequestsSetup.droppedText))
        // The next try has a new offer.
        fixture.signer.refuses = false
        await fixture.model.turnOn()
        #expect(await fixture.core.written.map(\.offer) == ["offer 2"])
        #expect(await fixture.handoff("offer 2") == WatchRequestsMessage.notReadyReply())
    }

    @Test("a lock during Face ID writes nothing")
    func lockDuringFaceID() async {
        let fixture = Fixture()
        await fixture.model.load()
        let core = fixture.core
        await #expect(throws: VaultError.self) {
            fixture.session = nil
            try await fixture.model.grant(core, offer: "offer")
        }
        #expect(await core.written.isEmpty)
    }

    @Test("each reason is one short true line, and the switch stays off")
    func reasons() async {
        typealias W = WatchSwitchModel.Watch
        let changes: [(String, (inout W) -> Void)] = [
            ("Pair an Apple Watch with this iPhone first.", { $0.isPaired = false }),
            ("Install Apassy on your Apple Watch first.", { $0.isInstalled = false }),
            ("Set a passcode on your Apple Watch.", { $0.identity.hasPasscode = false }),
            ("Update Apassy on your Apple Watch.", { $0.identity = WatchIdentity() }),
            ("Open Apassy on your Apple Watch.", { $0.isReachable = false }),
            ("Open Apassy on your Apple Watch.", { $0.report = nil }),
            ("Checking…", { $0.isActivated = false }),
        ]
        for (text, change) in changes {
            let fixture = Fixture()
            change(&fixture.watch)
            await fixture.model.load()
            #expect(fixture.model.reason == text)
            #expect(!fixture.model.canTurnOn)
            await fixture.model.turnOn()
            #expect(fixture.begins == 0, "\(text)")
        }
        let vaults: [(WatchSwitchState.Unavailable, String)] = [
            (.localVault, "Approvals need a Mac."), (.noAccount, "Join Apassy Connect first."),
            (.notOn, "Turn on requests on this iPhone first."), (.hosted, "Move requests to Apassy Connect first."),
            (.selfHosted, "Use Add Device › Self-hosted for this vault."),
        ]
        for (unavailable, text) in vaults {
            let fixture = Fixture()
            await fixture.show(.init(state: .off, unavailable: unavailable))
            #expect(fixture.model.reason == text)
            #expect(!fixture.model.canTurnOn)
            #expect(!text.localizedCaseInsensitiveContains("relay") && !text.contains("Tailscale"))
        }
        let locked = Fixture()
        locked.session = nil
        await locked.model.load()
        #expect(locked.model.reason == "Unlock the vault first.")
    }

    @Test("off needs no Face ID, and says Removing until the core says off")
    func turnOff() async {
        let fixture = Fixture()
        await fixture.show(.init(state: .on, key: "key"))
        #expect(fixture.model.canTurnOff)
        await fixture.model.turnOff()
        #expect(await fixture.core.offs == ["key"])
        #expect(fixture.signer.prompts.isEmpty)
        #expect(await fixture.core.leaves == 1, "at once, and not again in the same minute")
        #expect(fixture.syncs == 1)
        #expect(!fixture.model.isOn && fixture.model.isBetween && !fixture.model.canTurnOn)
        #expect(fixture.model.line == "Removing… Waiting for Studio and MacBook.")
        await fixture.model.load()
        #expect(fixture.model.line == "Removing… Waiting for Studio and MacBook.")
        await fixture.show(.init(state: .off))
        #expect(fixture.model.canTurnOn && fixture.model.line == nil)
    }

    @Test("no paired watch counts only from an activated session, and an ended watch is sent at once")
    func identity() async {
        let fixture = Fixture()
        fixture.watch.isActivated = false
        fixture.watch.isPaired = false
        await fixture.model.load()
        #expect(await fixture.core.seen.isEmpty)
        fixture.watch.isActivated = true
        await fixture.core.setEnds()
        await fixture.model.load()
        #expect(await fixture.core.seen.map(\.paired) == [false])
        #expect(await fixture.core.seen.first?.watch == WatchSwitchReport(identity: "", connected: false))
        #expect(fixture.syncs == 1)
        #expect(fixture.model.state?.state == .removing)
        // A watch of an earlier version does not say who it is: that is not "no keys".
        fixture.watch = .init(
            isPaired: true, isInstalled: true, isReachable: true, report: .connected(vault: "Personal"))
        await fixture.model.load()
        #expect(await fixture.core.seen.last?.watch == WatchSwitchReport(identity: nil, connected: true))
        // Apassy is not on the watch: no report at all.
        fixture.watch.isInstalled = false
        await fixture.model.load()
        #expect(await fixture.core.seen.last?.watch == nil)
    }

    @Test("a watch from before the switch is on, and only the owner turns it off")
    func legacyWatch() async {
        let fixture = Fixture()
        fixture.watch.report = .connected(vault: "Personal")
        fixture.watch.identity.fingerprint = String(repeating: "a", count: 64)
        await fixture.show(.init(state: .on, name: "Old Watch", key: "old"))
        #expect(fixture.model.isOn && fixture.model.reason == nil)
        #expect(fixture.begins == 0 && fixture.signer.prompts.isEmpty)
        #expect(await fixture.core.offs.isEmpty)
        // On another route this switch shows it, and leaves it alone.
        for route in [WatchSwitchState.Unavailable.hosted, .selfHosted] {
            await fixture.show(.init(state: .on, key: "old", unavailable: route))
            #expect(fixture.model.isOn && !fixture.model.canTurnOff)
            #expect(fixture.model.route == nil, "it does not need this iPhone")
            await fixture.model.turnOff()
            #expect(await fixture.core.offs.isEmpty)
        }
    }

    @Test("a watch that may answer never reads as off, and it can be turned off")
    func registeredWatch() async {
        let fixture = Fixture()
        fixture.watch.report = nil
        fixture.watch.identity = WatchIdentity()
        await fixture.show(.init(state: .registered, name: "Old Watch", key: "old"))
        #expect(!fixture.model.isOn && fixture.model.isBetween && fixture.model.canTurnOff)
        #expect(!fixture.model.canTurnOn)
        #expect(fixture.model.line == "Allowed. This watch did not confirm it.")
        await fixture.model.turnOff()
        #expect(await fixture.core.offs == ["old"])
        #expect(fixture.signer.prompts.isEmpty && fixture.begins == 0)
    }

    @Test("another allowed watch has a line and an Off of its own, whatever the switch says")
    func otherWatches() async {
        let fixture = Fixture()
        let old = WatchSwitchState.Other(name: "Old Watch", state: .registered, key: "old")
        let paused = WatchSwitchState.Other(name: "Spare", state: .paused, key: "spare")
        let going = WatchSwitchState.Other(name: "Lost", state: .removing)
        await fixture.show(.init(state: .off, others: [old, paused, going]))
        let model = fixture.model!
        #expect(!model.isOn && model.canTurnOn, "the switch is about the connected watch")
        #expect(
            model.others.map(model.line(of:)) == [
                "“Old Watch” can also answer requests.", "“Spare” is turned off on your Mac.", "Removing “Lost”…",
            ])
        #expect(model.others.map(model.canTurnOff) == [true, true, false])
        #expect(await fixture.core.leaves == 1, "the removal of another watch goes on too")
        await model.turnOff(going)
        #expect(await fixture.core.offs.isEmpty)
        await model.turnOff(old)
        #expect(await fixture.core.offs == ["old"])
        // On another route the watch is removed where it was added.
        for route in [WatchSwitchState.Unavailable.hosted, .selfHosted] {
            await fixture.show(.init(state: .off, others: [old], unavailable: route))
            #expect(!model.canTurnOff(old))
            #expect(model.elsewhere == WatchSwitchModel.elsewhereText)
            await fixture.show(.init(state: .registered, key: "old", unavailable: route))
            #expect(!model.canTurnOff && model.elsewhere == WatchSwitchModel.elsewhereText)
            await fixture.show(.init(state: .off, others: [going], unavailable: route))
            #expect(model.elsewhere == nil, "nothing here to turn off")
        }
        await fixture.show(.init(state: .off, others: [old]))
        #expect(model.elsewhere == nil, "it has a button")
        fixture.session = nil
        await model.load()
        #expect(model.others.isEmpty)
    }

    @Test("on is not reachable: the contact comes from a Mac, never from the watch")
    func registeredIsNotReachable() async throws {
        let fixture = Fixture()
        await fixture.show(.init(state: .on, key: "key"))
        for reachable in [true, false] {
            fixture.watch.isReachable = reachable
            let route = try #require(fixture.model.route)
            #expect(route.needs == "Needs your iPhone with Apassy open and unlocked.")
            #expect(route.lastContact == nil)
            #expect(fixture.model.isOn)
        }
        await fixture.show(.init(state: .on, key: "key", lastContact: 1_800_000_000))
        #expect(fixture.model.route?.lastContact == Date(timeIntervalSince1970: 1_800_000_000))
        await fixture.show(.init(state: .off))
        #expect(fixture.model.route == nil)
    }

    @Test("a lock and another vault drop what the screen shows")
    func anotherSession() async {
        let fixture = Fixture()
        await fixture.show(.init(state: .on, key: "key"))
        fixture.session = nil
        await fixture.model.load()
        #expect(fixture.model.state == nil && !fixture.model.isOn && !fixture.model.canTurnOff)
    }
}
