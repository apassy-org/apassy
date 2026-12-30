import Foundation
import Synchronization
import Testing
@testable import ApassyVaultKit

/// The relay requests of the watch through its iPhone, without WatchConnectivity. Synthetic texts only.
@Suite struct WatchRequestsLinkTests {
    /// Loses the replies, or the messages, that a test names by their number.
    private final class Wire: Sendable {
        private struct State {
            var messages: [[String: String]] = []
            var lostReplies: Set<Int> = []
            var unsent: Set<Int> = []
        }
        private let state = Mutex(State())
        let server: WatchForwardServer

        init(_ server: WatchForwardServer, lostReplies: Set<Int> = [], unsent: Set<Int> = []) {
            self.server = server
            state.withLock { ($0.lostReplies, $0.unsent) = (lostReplies, unsent) }
        }

        var messages: [[String: String]] { state.withLock { $0.messages } }

        func send(_ message: [String: String]) async throws(WatchMessageFailure) -> [String: String] {
            let (lost, unsent) = state.withLock { state in
                let number = state.messages.count
                state.messages.append(message)
                return (state.lostReplies.contains(number), state.unsent.contains(number))
            }
            if unsent { throw .notSent }
            let reply = await server.reply(to: message) ?? [:]
            if lost { throw .unknown }
            return reply
        }
    }

    private final class Runs: Sendable {
        private let texts = Mutex<[String]>([])
        var all: [String] { texts.withLock { $0 } }
        func add(_ text: String) { texts.withLock { $0.append(text) } }
    }

    private func client(_ wire: Wire, reachable: Bool = true) -> WatchForwardClient {
        WatchForwardClient(isReachable: { reachable }, retryDelay: .milliseconds(1)) {
            (message) async throws(WatchMessageFailure) in try await wire.send(message)
        }
    }

    /// `forward` blocks, so it runs on a thread of its own, as in the core.
    private func forward(_ client: WatchForwardClient, id: UInt64 = 1, _ text: String = "request", seconds: Double = 20)
        async -> String?
    {
        await withCheckedContinuation { continuation in
            Thread.detachNewThread {
                continuation.resume(returning: client.forward(id: id, request: text, seconds: seconds))
            }
        }
    }

    @Test func piecesKeepTheTextAndTheLimit() {
        for text in ["", "a", String(repeating: "zażółć 🗝️ ", count: 40)] {
            let pieces = WatchRequestsMessage.pieces(of: text, limit: 10)
            #expect(pieces.joined() == text)
            #expect(pieces.allSatisfy { $0.utf8.count <= 10 })
        }
    }

    @Test func anAnswerOfTwoMegabytesComesInSmallMessages() async {
        let answer = #"{"status":200,"headers":[],"body_b64u":""# + String(repeating: "A", count: 2 * 1024 * 1024 * 4 / 3) + #""}"#
        let runs = Runs()
        let server = WatchForwardServer { request in
            runs.add(request)
            return answer
        }
        let wire = Wire(server)
        #expect(await forward(client(wire)) == answer)
        #expect(runs.all == ["request"])
        #expect(wire.messages.count > 50)
        // The iPhone keeps nothing once the watch has it.
        for _ in 0..<200 where await server.kept > 0 { try? await Task.sleep(for: .milliseconds(5)) }
        #expect(await server.kept == 0)
    }

    @Test func aLostReplyNeverSendsTheRequestAgain() async {
        let runs = Runs()
        let wire = Wire(
            WatchForwardServer { request in
                runs.add(request)
                return "answer"
            }, lostReplies: [0, 1])
        #expect(await forward(client(wire)) == "answer")
        #expect(runs.all.count == 1)
    }

    @Test func aLongPollAnswersPendingUntilItEnds() async {
        let wire = Wire(
            WatchForwardServer(wait: .milliseconds(5)) { _ in
                try await Task.sleep(for: .milliseconds(80))
                return "late"
            })
        #expect(await forward(client(wire)) == "late")
        #expect(wire.messages.count > 2)
    }

    @Test func onlyARequestThatWasNotSentGoesAnotherWay() async {
        let refused = Wire(WatchForwardServer { _ in throw VaultError(.notEnabled, "synthetic") })
        #expect(await forward(client(refused)) == nil)
        let unsent = Wire(WatchForwardServer { _ in "answer" }, unsent: [0])
        #expect(await forward(client(unsent)) == nil)
        let answers = Wire(WatchForwardServer { _ in "answer" })
        #expect(await forward(client(answers, reachable: false)) == nil)
        #expect(answers.messages.isEmpty)
        // It may have reached the Mac: never again on another way.
        let failed = Wire(WatchForwardServer { _ in throw VaultError(.internal, "synthetic") })
        #expect(await forward(client(failed)) == WatchForwardClient.broken)
    }

    @Test func anIPhoneThatDoesNotAnswerIsLeftOutForAWhile() async {
        let wire = Wire(WatchForwardServer { _ in "answer" }, lostReplies: [0, 1, 2, 3])
        let client = client(wire)
        #expect(await forward(client) == WatchForwardClient.broken)
        #expect(await forward(client, id: 2) == nil)
    }

    @Test func cancelEndsTheRequestAtOnce() async {
        let wire = Wire(
            WatchForwardServer(wait: .milliseconds(5)) { _ in
                try await Task.sleep(for: .seconds(30))
                return "late"
            })
        let client = client(wire)
        async let answer = forward(client, id: 7)
        while wire.messages.isEmpty { try? await Task.sleep(for: .milliseconds(2)) }
        client.cancel(id: 7)
        #expect(await answer == WatchForwardClient.broken)
        // A cancel can come before its request.
        client.cancel(id: 8)
        #expect(await forward(client, id: 8) == WatchForwardClient.broken)
    }

    @Test func aResetDropsTheAnswerThatRuns() async {
        let server = WatchForwardServer { _ in
            try await Task.sleep(for: .milliseconds(50))
            return "late"
        }
        let id = UUID().uuidString
        async let reply = server.reply(to: ["apassy.requests": "forward", "id": id, "request": "r"])
        while await server.kept == 0 { await Task.yield() }
        await server.reset()
        #expect(await reply?["state"] == "gone")
        #expect(await server.kept == 0)
        #expect(await server.reply(to: ["apassy.connect-link": "x"]) == nil)
    }

    @Test func theKeysOfTheWatchComeWithTheirReason() async throws {
        func phone(_ reply: [String: String]) -> WatchPhoneClient {
            WatchPhoneClient { (_) async throws(WatchMessageFailure) in reply }
        }
        #expect(try await phone(WatchRequestsMessage.handoffReply("sealed")).handoff(vaultID: "a", offer: "o") == "sealed")
        await #expect(throws: VaultError(.notReady, "Allow this watch on your Mac.")) {
            try await phone(WatchRequestsMessage.notReadyReply()).handoff(vaultID: "a", offer: "o")
        }
        await #expect(throws: VaultError(.busy, "Open it.")) {
            try await phone(WatchRequestsMessage.errorReply("Open it.")).handoff(vaultID: "a", offer: "o")
        }
        let large = WatchRequestsMessage.handoffReply(String(repeating: "a", count: WatchRequestsMessage.maxText + 1))
        #expect(WatchRequestsMessage.errorText(in: large) != nil)
    }

    @Test func aCancelNamesItsOfferAndSaysWhatHappened() async throws {
        func phone(_ reply: [String: String]) -> WatchPhoneClient {
            WatchPhoneClient { (message) async throws(WatchMessageFailure) in
                let request = WatchRequestsMessage.cancelRequest(message)
                guard request?.vaultID == "a", request?.offer == "o" else { throw .unknown }
                return reply
            }
        }
        #expect(try await phone(WatchRequestsMessage.cancelReply(true)).cancelAsk(vaultID: "a", offer: "o"))
        #expect(try await !phone(WatchRequestsMessage.cancelReply(false)).cancelAsk(vaultID: "a", offer: "o"))
        await #expect(throws: VaultError(.notAllowed, "This iPhone did not send the request.")) {
            try await phone(WatchRequestsMessage.cancelRefusedReply()).cancelAsk(vaultID: "a", offer: "o")
        }
        await #expect(throws: VaultError(.busy, "Unlock it.")) {
            try await phone(WatchRequestsMessage.errorReply("Unlock it.")).cancelAsk(vaultID: "a", offer: "o")
        }
        await #expect(throws: VaultError(.relayUnreachable, "Keep your iPhone near this watch.")) {
            try await phone([:]).cancelAsk(vaultID: "a", offer: "another")
        }
        // The two messages with an offer are never taken for each other.
        #expect(WatchRequestsMessage.handoffRequest(["apassy.requests": "cancel", "vault": "a", "offer": "o"]) == nil)
        #expect(WatchRequestsMessage.cancelRequest(["apassy.requests": "handoff", "vault": "a", "offer": "o"]) == nil)
    }
}

/// The watch gets its requests through Apassy Connect: the ask, the sealed keys, and new keys later.
@MainActor
@Suite struct WatchRequestsAskTests {
    private let vaultID = WatchPreview.vault.id
    private var team: String { WatchRequestsAsk.team(vaultID: WatchPreview.vault.id) }

    private actor Phone: WatchRequestsPhone {
        private var ready: Bool
        private(set) var asks: [(vaultID: String, offer: String)] = []
        private(set) var cancels: [(vaultID: String, offer: String)] = []
        private var cancelResult: Result<Bool, VaultError> = .success(true)
        init(ready: Bool) { self.ready = ready }
        func setCancel(_ result: Result<Bool, VaultError>) { cancelResult = result }
        func cancelAsk(vaultID: String, offer: String) throws -> Bool {
            cancels.append((vaultID, offer))
            return try cancelResult.get()
        }
        func allow() { ready = true }
        func handoff(vaultID: String, offer: String) throws -> String {
            asks.append((vaultID, offer))
            guard ready else { throw VaultError(.notReady, "synthetic") }
            return "sealed-\(asks.count)"
        }
    }

    private func model(
        _ service: PreviewWatchService, _ keys: MemoryWatchAnswerKeys, _ replica: MemoryWatchReplicaStore, _ phone: Phone,
        settings: MemorySettingsStore = MemorySettingsStore()
    ) -> WatchAppModel {
        WatchAppModel(
            service: service, keys: keys, replica: replica, deviceName: "Synthetic Watch", phone: phone,
            settings: settings, askInterval: .milliseconds(5), refreshPause: .zero)
    }

    private func wait(_ condition: () async -> Bool) async {
        for _ in 0..<400 {
            if await condition() { return }
            try? await Task.sleep(for: .milliseconds(5))
        }
        Issue.record("the condition did not come")
    }

    @Test func theSameKeysServeTheOfferAndTheHandoff() async throws {
        let service = PreviewWatchService(state: .unpaired)
        let (keys, replica, phone) = (MemoryWatchAnswerKeys(), MemoryWatchReplicaStore(), Phone(ready: false))
        let model = model(service, keys, replica, phone)
        await model.scenePhaseChanged(.active)
        let offer = try await model.beginRequests(vaultID: vaultID)
        #expect(model.screen == .askingMac(note: nil))
        #expect(model.connectionReport == .notConnected)
        #expect(model.receiveLink(WatchPreview.link) != nil, "a code does not replace the ask")
        await wait { await phone.asks.count > 1 }
        #expect(await phone.asks.allSatisfy { $0.vaultID == vaultID && $0.offer == offer })
        #expect(await service.requestsApplies().isEmpty)
        await phone.allow()
        await model.connectFinished()
        #expect(model.screen == .connected(vault: "Personal", macs: ["Studio Mac"]))
        let applied = try #require(await service.requestsApplies().first)
        let offered = try #require(await service.requestsOffers().first)
        #expect(applied.answerKey == offered.answerKey && applied.passphrase == offered.passphrase)
        #expect(keys.publicKey(team: team) == applied.answerKey)
        #expect(try replica.load()?.passphrase == applied.passphrase)
    }

    @Test func aSecondStartAndANewLaunchKeepTheKeys() async throws {
        let service = PreviewWatchService(state: .unpaired)
        let (keys, replica, phone) = (MemoryWatchAnswerKeys(), MemoryWatchReplicaStore(), Phone(ready: false))
        let first = model(service, keys, replica, phone)
        await first.scenePhaseChanged(.active)
        _ = try await first.beginRequests(vaultID: vaultID)
        _ = try await first.beginRequests(vaultID: vaultID)
        await first.scenePhaseChanged(.background)
        let second = model(service, keys, replica, phone)
        await second.scenePhaseChanged(.active)
        #expect(second.screen == .askingMac(note: nil))
        let offers = await service.requestsOffers()
        #expect(offers.count == 3)
        #expect(Set(offers.map(\.answerKey)).count == 1 && Set(offers.map(\.passphrase)).count == 1)
        // Another vault never gets the same keys.
        _ = try await second.beginRequests(vaultID: "abc")
        #expect(await service.requestsOffers().last?.answerKey != offers[0].answerKey)
        #expect(keys.publicKey(team: team) == nil)
        second.cancelConnect()
        await second.connectFinished()
    }

    @Test func cancelForgetsTheKeysAndALateReplica() async throws {
        let service = PreviewWatchService(state: .unpaired)
        await service.setApplyDelay(.milliseconds(60))
        let (keys, replica, phone) = (MemoryWatchAnswerKeys(), MemoryWatchReplicaStore(), Phone(ready: true))
        let model = model(service, keys, replica, phone)
        await model.scenePhaseChanged(.active)
        _ = try await model.beginRequests(vaultID: vaultID)
        await wait { await !phone.asks.isEmpty }
        // The Mac was first, so the iPhone finds no open ask: the screen must not read as a removal.
        await phone.setCancel(.success(false))
        model.cancelAsk()
        await model.connectFinished()
        #expect(model.screen == .connect(.askNotPending))
        #expect(try await service.status(answerKey: nil).state == .unpaired)
        #expect(keys.publicKey(team: team) == nil)
        #expect(try replica.load() == nil)
    }

    @Test func cancelTakesBackExactlyTheOriginalOffer() async throws {
        let (keys, replica, phone) = (MemoryWatchAnswerKeys(), MemoryWatchReplicaStore(), Phone(ready: false))
        let settings = MemorySettingsStore()
        let model = model(PreviewWatchService(state: .unpaired), keys, replica, phone, settings: settings)
        await model.scenePhaseChanged(.active)
        let offer = try await model.beginRequests(vaultID: vaultID)
        model.cancelAsk()
        #expect(model.screen == .cancellingAsk(problem: nil))
        model.cancelAsk()
        await model.connectFinished()
        #expect(model.screen == .connect(nil))
        let cancels = await phone.cancels
        #expect(cancels.count == 1 && cancels[0].vaultID == vaultID && cancels[0].offer == offer)
        #expect(keys.publicKey(team: team) == nil)
        #expect(try replica.load() == nil)
        #expect(settings.stringArray(forKey: WatchAppModel.sentAskKey) == nil)
        #expect(!settings.bool(forKey: WatchAppModel.cancelsAskKey))
    }

    /// The iPhone is locked, or shows another vault: the ask stays open, and so do the keys. A new launch
    /// takes no keys from a Mac that allows the watch meanwhile.
    @Test func aCancelThatFailsStaysACancel() async throws {
        let service = PreviewWatchService(state: .unpaired)
        let (keys, replica, phone) = (MemoryWatchAnswerKeys(), MemoryWatchReplicaStore(), Phone(ready: false))
        let settings = MemorySettingsStore()
        let first = model(service, keys, replica, phone, settings: settings)
        await first.scenePhaseChanged(.active)
        let offer = try await first.beginRequests(vaultID: vaultID)
        await phone.setCancel(.failure(VaultError(.busy, "Unlock it.")))
        first.cancelAsk()
        await first.connectFinished()
        #expect(first.screen == .cancellingAsk(problem: "Unlock it."))
        #expect(keys.publicKey(team: team) != nil)
        await first.scenePhaseChanged(.background)

        await phone.allow()
        let asked = await phone.asks.count
        let second = model(service, keys, replica, phone, settings: settings)
        await second.scenePhaseChanged(.active)
        guard case .cancellingAsk(problem: .some) = second.screen else {
            Issue.record("the cancel was forgotten")
            return
        }
        try await Task.sleep(for: .milliseconds(30))
        #expect(await phone.asks.count == asked)
        #expect(await service.requestsApplies().isEmpty)
        await phone.setCancel(.success(true))
        second.cancelAsk()
        await second.connectFinished()
        #expect(second.screen == .connect(nil))
        #expect(await phone.cancels.allSatisfy { $0.offer == offer })
        #expect(keys.publicKey(team: team) == nil)
    }

    @Test func aRequestThatStaysOpenCanBeLeftOrAskedAgain() async throws {
        let (keys, replica, phone) = (MemoryWatchAnswerKeys(), MemoryWatchReplicaStore(), Phone(ready: false))
        let model = model(PreviewWatchService(state: .unpaired), keys, replica, phone)
        await model.scenePhaseChanged(.active)
        _ = try await model.beginRequests(vaultID: vaultID)
        let key = keys.publicKey(team: team)
        await phone.setCancel(.failure(VaultError(.notAllowed, "synthetic")))
        model.cancelAsk()
        await model.connectFinished()
        _ = try await model.beginRequests(vaultID: vaultID)
        #expect(model.screen == .askingMac(note: nil))
        #expect(keys.publicKey(team: team) == key)
        model.cancelAsk()
        await model.connectFinished()
        model.leaveAsk()
        #expect(model.screen == .connect(.askMayBeOpen))
        await model.connectFinished()
        #expect(keys.publicKey(team: team) == nil)
        #expect(try replica.load() == nil)
    }

    /// The app ended after the core made the replica, while the owner cancelled.
    @Test func aReplicaOfACancelledAskIsForgottenAtTheNextLaunch() async throws {
        let (keys, replica) = (MemoryWatchAnswerKeys(), MemoryWatchReplicaStore())
        _ = try keys.create(team: team)
        _ = try replica.create(team: team)
        let settings = MemorySettingsStore([
            WatchAppModel.sentAskKey: [vaultID, "offer"], WatchAppModel.cancelsAskKey: true,
        ])
        let service = PreviewWatchService(state: .ready)
        let model = model(service, keys, replica, Phone(ready: true), settings: settings)
        await model.scenePhaseChanged(.active)
        #expect(model.screen == .connect(.askNotPending))
        #expect(try await service.status(answerKey: nil).state == .unpaired)
        #expect(keys.publicKey(team: team) == nil)
        #expect(!settings.bool(forKey: WatchAppModel.cancelsAskKey))
    }

    @Test func theTextsOfTheAskNameNoRelayAndNoRemoval() {
        let problems: [WatchConnectProblem] = [
            .askNotPending, .askMayBeOpen, .ofAsk(VaultError(.relayUnreachable, "Keep your iPhone near this watch.")),
        ]
        for text in problems.map(\.text) {
            for word in ["relay", "Tailscale", "revoked", "was removed"] {
                #expect(!text.localizedCaseInsensitiveContains(word), "\(word) in \(text)")
            }
        }
    }

    @Test func aHandoffForAnotherWatchConnectsNothing() async throws {
        let service = PreviewWatchService(state: .unpaired)
        await service.failNextApply(VaultError(.invalidInput, "This message is not for this watch."))
        let (keys, replica, phone) = (MemoryWatchAnswerKeys(), MemoryWatchReplicaStore(), Phone(ready: true))
        let model = model(service, keys, replica, phone)
        await model.scenePhaseChanged(.active)
        _ = try await model.beginRequests(vaultID: vaultID)
        await model.connectFinished()
        #expect(model.screen == .connect(.other("This message is not for this watch.")))
        #expect(try replica.load() == nil)
    }

    /// A watch of version 0.5.30: it asks with the keys that it has, and takes new keys at its next open.
    @Test func aConnectedWatchMovesAndRefreshesWithItsKeys() async throws {
        let keys = MemoryWatchAnswerKeys()
        let key = try keys.create(team: WatchPreview.team)
        let replica = MemoryWatchReplicaStore(
            WatchReplicaSecret(passphrase: "synthetic-passphrase-1", team: WatchPreview.team))
        let service = PreviewWatchService(state: .ready)
        let phone = Phone(ready: true)
        let model = model(service, keys, replica, phone)
        await model.scenePhaseChanged(.active)
        await model.phoneRefreshFinished()
        #expect(await phone.asks.isEmpty, "a watch with a code asks its iPhone for nothing")
        await #expect(throws: VaultError.self) { try await model.beginRequests(vaultID: "abc") }
        _ = try await model.beginRequests(vaultID: vaultID)
        #expect(model.screen == .requests)
        await model.scenePhaseChanged(.background)
        await model.scenePhaseChanged(.active)
        await model.phoneRefreshFinished()
        let applied = try #require(await service.requestsApplies().first)
        #expect(applied.answerKey == key && applied.passphrase == "synthetic-passphrase-1")
        #expect(model.screen == .requests)
        model.forget()
        await model.forgetFinished()
        #expect(!model.requests.usesPhone)
    }

    @Test func aRefreshMessageHoldsOnlyTheVault() {
        let message = WatchRequestsMessage.refreshMessage(vaultID: vaultID)
        #expect(message == ["apassy.requests": "refresh", "vault": vaultID])
        #expect(WatchRequestsMessage.refreshVault(message) == vaultID)
        #expect(WatchRequestsMessage.beginVault(message) == nil)
        #expect(WatchRequestsMessage.refreshVault(WatchRequestsMessage.beginMessage(vaultID: vaultID)) == nil)
    }

    /// A watch that has its keys from the iPhone, with a pause that a normal refresh never passes.
    private func connected(_ service: PreviewWatchService, _ phone: Phone) async throws -> WatchAppModel {
        let keys = MemoryWatchAnswerKeys()
        _ = try keys.create(team: WatchPreview.team)
        let replica = MemoryWatchReplicaStore(
            WatchReplicaSecret(passphrase: "synthetic-passphrase-1", team: WatchPreview.team))
        let model = WatchAppModel(
            service: service, keys: keys, replica: replica, deviceName: "Synthetic Watch", phone: phone,
            settings: MemorySettingsStore([WatchAppModel.usesPhoneKey: true]), askInterval: .milliseconds(5),
            refreshPause: .seconds(3600))
        await model.scenePhaseChanged(.active)
        await model.phoneRefreshFinished()
        return model
    }

    /// A queue of a Mac came or left: the watch takes the new keys at once, not after the pause.
    @Test func newKeysOfTheIPhoneAreTakenAtOnce() async throws {
        let service = PreviewWatchService(state: .ready)
        let phone = Phone(ready: true)
        let model = try await connected(service, phone)
        #expect(await service.requestsApplies().count == 1)
        model.keysChanged(vaultID: "abc")
        await model.phoneRefreshFinished()
        #expect(await service.requestsApplies().count == 1, "another vault changes nothing here")
        model.keysChanged(vaultID: vaultID)
        await model.phoneRefreshFinished()
        #expect(await service.requestsApplies().count == 2)
        await model.refreshRequests()
        await model.phoneRefreshFinished()
        #expect(await service.requestsApplies().count == 2, "the change was taken once")
    }

    @Test func newKeysThatDidNotArriveAreAskedForAgain() async throws {
        let service = PreviewWatchService(state: .ready)
        let phone = Phone(ready: false)
        let model = try await connected(service, phone)
        model.keysChanged(vaultID: vaultID)
        await model.phoneRefreshFinished()
        #expect(await service.requestsApplies().isEmpty)
        await phone.allow()
        await model.refreshRequests()
        await model.phoneRefreshFinished()
        #expect(await service.requestsApplies().count == 1)
    }

    @Test func aWatchWithACodeIgnoresTheMessage() async throws {
        let keys = MemoryWatchAnswerKeys()
        _ = try keys.create(team: WatchPreview.team)
        let replica = MemoryWatchReplicaStore(
            WatchReplicaSecret(passphrase: "synthetic-passphrase-1", team: WatchPreview.team))
        let phone = Phone(ready: true)
        let model = model(PreviewWatchService(state: .ready), keys, replica, phone)
        await model.scenePhaseChanged(.active)
        model.keysChanged(vaultID: vaultID)
        await model.phoneRefreshFinished()
        #expect(await phone.asks.isEmpty)
    }

    @Test func aBackgroundWatchMakesNoOffer() async throws {
        let model = model(
            PreviewWatchService(state: .unpaired), MemoryWatchAnswerKeys(), MemoryWatchReplicaStore(), Phone(ready: true))
        await model.scenePhaseChanged(.active)
        await #expect(throws: VaultError.self) { try await model.beginRequests(vaultID: "../other") }
        await model.scenePhaseChanged(.background)
        await #expect(throws: VaultError.self) { try await model.beginRequests(vaultID: vaultID) }
        #expect(model.screen == .connect(nil))
    }
}

/// The watch side of the switch of the iPhone: new keys for each attempt, and which watch this is.
@MainActor
struct WatchSwitchKeysTests {
    private actor Phone: WatchRequestsPhone {
        var result: Result<String, VaultError> = .failure(VaultError(.notReady, "synthetic"))
        func set(_ value: Result<String, VaultError>) { result = value }
        func handoff(vaultID: String, offer: String) throws -> String { try result.get() }
        func cancelAsk(vaultID: String, offer: String) -> Bool { true }
    }

    private let vaultID = WatchPreview.vault.id

    private func model(_ service: PreviewWatchService, _ phone: Phone) -> WatchAppModel {
        WatchAppModel(
            service: service, keys: MemoryWatchAnswerKeys(), replica: MemoryWatchReplicaStore(),
            deviceName: "Synthetic Watch", phone: phone, askInterval: .milliseconds(5), refreshPause: .zero)
    }

    @Test func everyFreshStartHasNewKeys() async throws {
        let service = PreviewWatchService(state: .unpaired)
        let phone = Phone()
        let model = model(service, phone)
        #expect(model.identity.fingerprint == nil, "a watch that starts says nothing")
        await model.scenePhaseChanged(.active)
        #expect(model.identity.fingerprint == "")
        _ = try await model.beginRequests(vaultID: vaultID, fresh: true)
        _ = try await model.beginRequests(vaultID: vaultID, fresh: true)
        var offers = await service.requestsOffers()
        #expect(offers.count == 2)
        #expect(offers[0].answerKey != offers[1].answerKey && offers[0].passphrase != offers[1].passphrase)
        await phone.set(.success("sealed"))
        await model.connectFinished()
        model.finishConnecting()
        #expect(model.screen == .requests)
        // A connected watch starts over too, but never one of another vault.
        await #expect(throws: VaultError.self) { try await model.beginRequests(vaultID: "abc", fresh: true) }
        #expect(model.screen == .requests)
        await phone.set(.failure(VaultError(.notReady, "synthetic")))
        _ = try await model.beginRequests(vaultID: vaultID, fresh: true)
        #expect(model.screen == .askingMac(note: nil))
        offers = await service.requestsOffers()
        #expect(offers.last?.answerKey != offers[1].answerKey)
        model.cancelConnect()
        await model.connectFinished()
    }

    @Test func theWatchStopsWhenTheIPhoneGaveUp() async throws {
        let phone = Phone()
        let model = model(PreviewWatchService(state: .unpaired), phone)
        await model.scenePhaseChanged(.active)
        await phone.set(.failure(VaultError(.cancelled, "Start again.")))
        _ = try await model.beginRequests(vaultID: vaultID, fresh: true)
        await model.connectFinished()
        #expect(model.screen == .connect(.other("Start again.")))
        #expect(model.identity.fingerprint == "")
    }

    @Test func theReportSaysWhichWatchItIs() throws {
        for identity in [
            WatchIdentity(), WatchIdentity(fingerprint: "", hasPasscode: false),
            WatchIdentity(fingerprint: "ab12", hasPasscode: true),
        ] {
            let context = WatchConnectionReport.connected(vault: "Personal").context.merging(identity.context) { $1 }
            #expect(WatchIdentity(context: context) == identity)
            #expect(WatchConnectionReport(context: context) == .connected(vault: "Personal"))
        }
        #expect(WatchIdentity(context: WatchConnectionReport.notConnected.context) == WatchIdentity())
        // SHA-256 of the three bytes 01 02 03.
        let body = #"{"v":1,"sign_key":"AQID"}"#
        let offer = String(decoding: try JSONSerialization.data(withJSONObject: ["offer": body, "key_signature": "x"]), as: UTF8.self)
        #expect(
            WatchRequestsAsk.identity(offer: offer) == "039058c6f2c0cb492c533b0a4d14ef77cc0f78abccced5287d84a1a2011cfb81")
        #expect(WatchRequestsAsk.identity(offer: "synthetic") == nil)
        let begin = WatchRequestsMessage.beginMessage(vaultID: "a1", fresh: true)
        #expect(WatchRequestsMessage.beginVault(begin) == "a1" && WatchRequestsMessage.beginIsFresh(begin))
        #expect(!WatchRequestsMessage.beginIsFresh(WatchRequestsMessage.beginMessage(vaultID: "a1")))
    }
}
