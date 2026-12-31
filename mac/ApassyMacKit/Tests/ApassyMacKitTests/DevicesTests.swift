import Foundation
import Synchronization
import Testing
@testable import ApassyMacKit

struct DevicesTests {
    @Test func wireDecodesAllDevicesFixtures() throws {
        let root = (0..<5).reduce(URL(fileURLWithPath: #filePath)) { url, _ in
            url.deletingLastPathComponent()
        }
        let bytes = try Data(contentsOf: root.appending(path: "docs/contracts/mac-core-v1/fixtures/devices.json"))
        let fixtures = try #require(JSONSerialization.jsonObject(with: bytes) as? [String: [String: Any]])
        #expect(fixtures.count >= 15)
        let decoder = JSONDecoder()
        for (name, fixture) in fixtures {
            if let callback = fixture["callback"] {
                let event = try decoder.decode(
                    OwnerCheckEvent.self, from: JSONSerialization.data(withJSONObject: callback)
                )
                guard case .check(let check) = event else {
                    Issue.record("Expected an owner check in \(name).")
                    continue
                }
                #expect(check.subject == "devices")
                #expect(check.question == nil)
                #expect(check.item == nil)
                continue
            }
            let request = try #require(fixture["request"] as? [String: Any])
            let response = try #require(fixture["response"])
            let data = try JSONSerialization.data(withJSONObject: response)
            let result = (response as? [String: Any])?["result"] as? [String: Any]
            if request["op"] as? String != "pair_code", (response as? [String: Any])?["ok"] as? Bool == false {
                let error = try #require(decoder.decode(CoreEnvelope<EmptyResult>.self, from: data).error)
                #expect(!error.code.isEmpty && !error.message.isEmpty)
                let sent = (response as? [String: Any])?["error"] as? [String: Any]
                #expect(error.reason == sent?["reason"] as? String)
                #expect((error.reason != nil) == (error.code == "no_route"))
                continue
            }
            switch request["op"] as? String {
            case "devices":
                let snapshot = try #require(decoder.decode(CoreEnvelope<DevicesSnapshot>.self, from: data).result)
                #expect(snapshot.canAdd == !snapshot.choices.routes.isEmpty)
                if let pair = result?["pair"] as? [String: Any] {
                    #expect(snapshot.pair?.routes.map(\.rawValue) == pair["routes"] as? [String])
                    #expect(snapshot.pair?.team?.rawValue == pair["team"] as? String)
                    #expect(snapshot.pair?.reason?.rawValue == pair["reason"] as? String)
                }
                #expect(snapshot.problem == result?["problem"] as? String)
                #expect(snapshot.problemCode == result?["problem_code"] as? String)
                #expect(snapshot.problemReason?.rawValue == result?["problem_reason"] as? String)
                let asks = try #require(result?["asks"] as? [[String: Any]])
                #expect(snapshot.asks?.map(\.id) == asks.compactMap { $0["id"] as? String })
                #expect(snapshot.asks?.map(\.fingerprint) == asks.compactMap { $0["fingerprint"] as? String })
                #expect(snapshot.asks?.map(\.revision) == asks.compactMap { $0["revision"] as? String })
                #expect(snapshot.asks?.map(\.accountDevice) == asks.map { $0["account_device"] as? String })
                let move = result?["move"] as? [String: Any]
                #expect(snapshot.move?.ready == move?["ready"] as? Bool)
                #expect(snapshot.move?.missing == move?["missing"] as? [String])
                let rows = try #require(result?["devices"] as? [[String: Any]])
                #expect(snapshot.devices.map(\.requests?.rawValue) == rows.map { $0["requests"] as? String })
                #expect(snapshot.devices.map(\.accountDevice) == rows.map { $0["account_device"] as? String })
                #expect(snapshot.devices.allSatisfy { $0.kind != .watch || $0.accountDevice == nil })
                #expect((snapshot.problem != nil) == (name == "devices_not_served"))
                guard name == "devices" else { continue }
                #expect(snapshot.canAdd)
                #expect(snapshot.devices.first?.state == .thisMac)
                #expect(snapshot.devices.first?.removable == false)
                #expect(snapshot.devices[1].lastSeen == 1764875000)
                #expect(snapshot.devices[2].parent == snapshot.devices[1].id)
                #expect(snapshot.devices[2].answers == "Access requests: Allow Once and Deny.")
                let linux = try #require(snapshot.devices.first { $0.kind == .linux })
                #expect(linux.removable == false)
                #expect(linux.answers == "Syncs a vault. Disconnect it in the existing Vault Sync settings.")
            case "pair_start", "pair_new_code":
                let started = try #require(decoder.decode(CoreEnvelope<PairStarted>.self, from: data).result)
                #expect(started.step == .code)
                #expect(!started.pairing.isEmpty)
                #expect(started.expiresAt > 0)
                #expect(started.via?.map(\.rawValue) == result?["via"] as? [String])
                let sent = try decoder.decode(DevicesRequest.self, from: JSONSerialization.data(withJSONObject: request))
                #expect(sent.route?.rawValue == request["route"] as? String)
            case "pair_status":
                let status = try #require(decoder.decode(CoreEnvelope<PairStatus>.self, from: data).result)
                #expect(status.via?.map(\.rawValue) == result?["via"] as? [String])
                guard name == "pair_words" || name == "pair_done" else { continue }
                #expect(status.device?.kind == .iphone)
                #expect(status.step == (name == "pair_words" ? .words : .done))
                #expect(status.words.count == (status.step == .words ? 6 : 0))
            case "pair_code":
                let encoded = try JSONSerialization.data(withJSONObject: response, options: [.sortedKeys])
                let secret = SecretReply(Array(encoded))
                if name == "expired_code" {
                    #expect(throws: PairCodeFailure(code: "expired", message: "The pairing code expired. Make a new code.")) {
                        try PairCodeWire.withLinkBytes(secret) { _ in false }
                    }
                } else {
                    #expect(try PairCodeWire.withLinkBytes(secret) { $0.elementsEqual("<secret>".utf8) })
                }
            case "sync":
                let snapshot = try #require(decoder.decode(CoreEnvelope<VaultSyncSnapshot>.self, from: data).result)
                #expect(snapshot.vaults.first?.kind == .folder)
                #expect(snapshot.vaults.first?.status == .upToDate)
                #expect(snapshot.vaults.first?.canSyncNow == true)
                #expect(snapshot.vaults.last?.kind == .off)
            case "requests_here":
                let here = try #require(decoder.decode(CoreEnvelope<RequestsHere>.self, from: data).result)
                #expect(here == RequestsHere(state: .waiting, waitingFor: .approval))
            case "requests_allow", "requests_refuse", "requests_set", "requests_move", "requests_ask",
                 "requests_ask_cancel", "requests_cancel":
                #expect(try decoder.decode(CoreEnvelope<EmptyResult>.self, from: data).result != nil)
                // The app sends exactly the fields of the contract.
                let sent = try decoder.decode(DevicesRequest.self, from: JSONSerialization.data(withJSONObject: request))
                let encoded = try JSONSerialization.jsonObject(with: JSONEncoder().encode(sent)) as? NSDictionary
                #expect(encoded == request as NSDictionary)
            case "device_remove", "pair_confirm", "pair_refuse", "pair_cancel", "sync_now", "sync_passphrase":
                #expect(try decoder.decode(CoreEnvelope<EmptyResult>.self, from: data).result != nil)
            default:
                Issue.record("Unknown Devices fixture \(name).")
            }
        }
    }
}

@Test func pairingDeadlineAndReplacement() {
    var pair = PairingMachine(kind: .iphone)
    #expect(pair.step == nil)
    pair.begin(.init(pairing: "first", step: .code, expiresAt: 600))
    #expect(pair.step(at: Date(timeIntervalSince1970: 599)) == .code)
    #expect(pair.step(at: Date(timeIntervalSince1970: 600)) == .expired)
    pair.update(.init(step: .words, words: [], device: nil, expiresAt: 600, error: nil), for: "first")
    #expect(pair.step(at: Date(timeIntervalSince1970: 600)) == .expired)
    pair.update(.init(step: .sending, words: [], device: nil, expiresAt: 600, error: nil), for: "first")
    #expect(pair.step(at: Date(timeIntervalSince1970: 600)) == .sending)

    pair.begin(.init(pairing: "second", step: .code, expiresAt: 1_200))
    pair.update(.init(step: .done, words: [], device: nil, expiresAt: 600, error: nil), for: "first")
    #expect(pair.step == .code)
    #expect(pair.expiresAt == 1_200)
}

@MainActor
@Test(.timeLimit(.minutes(1))) func fakePairingUsesTheSecretPathAndTheDevicesOwnerCheck() async throws {
    let fake = FakeTransport(state: .unlocked)
    let core = MacCore(transport: fake)
    let model = DevicesModel(core: core)
    model.start()
    defer { model.stop() }
    await model.showDevices()
    await model.startPairing(.watch)
    let first = try #require(model.pairing?.started?.pairing)

    do {
        let _: EmptyResult = try await core.devicesReply(.init(op: "pair_code", pairing: first))
        Issue.record("The ordinary call must not return a pairing link.")
    } catch let failure as DevicesFailure {
        #expect(failure.code == "invalid_input")
    }
    let validCode = await model.pairingCode(first) { $0.elementsEqual("apassy-pair-demo".utf8) }
    #expect(validCode == true)
    try await waitForWords(model)
    await model.refusePairing()
    #expect(model.pairing?.step == .refused)
    await model.newPairingCode()
    let second = try #require(model.pairing?.started?.pairing)
    #expect(first != second)
    #expect(await model.pairingCode(second) { !$0.isEmpty } == true)
    try await waitForWords(model)

    let confirmation = Task { await model.confirmPairing() }
    defer { confirmation.cancel() }
    let check = try await waitForCheck(model)
    #expect(check.subject == "devices")
    #expect(try await core.session().state == .unlocked)
    let other = OwnerCheck(
        checkID: "settings-check", attempt: 0, question: nil, method: .touchID, title: "Test", reason: "Test",
        fresh: false, allowPassphrase: true, error: nil, subject: "settings"
    )
    await fake.emitOwnerCheck(.check(other))
    await fake.emitOwnerCheck(.cancel(other.checkID))
    await model.finishTouch(check.checkID, outcome: .passed)
    await confirmation.value
    #expect(model.pairing?.step == .done)
    #expect(model.pairing?.status?.device?.kind == .watch)

    let busyMessage = "Another pairing operation is in progress."
    await fake.registerCallGate(op: "pair_cancel") { fake, _ in
        try fake.failure("busy", busyMessage)
    }
    await model.closePairing()
    #expect(model.pairing?.step == .done)
    #expect(model.pairFailure == DevicesFailure(code: "busy", message: busyMessage))
    #expect(!model.pairBusy)
    #expect(model.isClosingPairing)

    await fake.registerCallGate(op: "pair_cancel", gate: nil)
    await model.closePairing()
    await model.loadDevices()
    #expect(model.pairing == nil)
    #expect(model.pairFailure == nil)
    #expect(!model.isClosingPairing)
    #expect(model.devices?.devices.contains { $0.name == "Apple Watch SE" } == true)
}

@MainActor
@Test func fakeRemovalAndSyncUseTheNormalModelCalls() async throws {
    let core = MacCore(transport: FakeTransport(state: .unlocked))
    let model = DevicesModel(core: core)
    await model.showDevices()
    let phone = try #require(model.devices?.devices.first { $0.id == "q:fake:7" })
    let watch = try #require(model.devices?.devices.first { $0.parent == phone.id })
    await model.remove([phone], watches: [watch])
    #expect(model.devices?.devices.contains { $0.id == phone.id || $0.id == watch.id } == false)
    #expect(model.devices?.devices.contains { $0.state == .thisMac } == true)
    #expect(model.ownerCheck == nil)

    await model.showSync()
    #expect(model.sync?.vaults.first?.status == .needsPassphrase)
    #expect(await model.syncPassphrase("personal", passphrase: VaultPassphrase("wrong")) == false)
    #expect(model.syncFailure?.code == "wrong_passphrase")
    #expect(await model.syncPassphrase("personal", passphrase: VaultPassphrase(FakeTransport.fixturePassphrase)))
    await model.syncNow("personal")
    #expect(model.sync?.vaults.first?.status == .upToDate)
    #expect(model.syncFailure == nil)
}

@Test func syncPassphraseBytesRoundTripAndCanOnlyBeConsumedOnce() throws {
    struct Wire: Decodable, Sendable {
        let op: String
        let vault: String
        let passphrase: String
    }
    let sample = "test \"\\\n\u{0000} µ"
    let request = try DevicesRequest(op: "sync_passphrase", vault: "test").bytes(passphrase: VaultPassphrase(sample))
    let decoded = try request.consume { bytes in
        #expect(bytes.last == 0)
        return try JSONDecoder().decode(Wire.self, from: Data(bytes.dropLast()))
    }
    #expect(decoded.op == "sync_passphrase")
    #expect(decoded.vault == "test")
    #expect(decoded.passphrase == sample)
    #expect(throws: CoreError.self) { try request.consume { _ in true } }
}

@MainActor
private func waitForWords(_ model: DevicesModel) async throws {
    let deadline = ContinuousClock.now.advanced(by: .seconds(5))
    while model.pairing?.step != .words, ContinuousClock.now < deadline {
        try await Task.sleep(for: .milliseconds(50))
        await model.refreshPairing()
    }
    #expect(model.pairing?.status?.words.count == 6)
}

@MainActor
private func waitForCheck(_ model: DevicesModel) async throws -> OwnerCheck {
    let deadline = ContinuousClock.now.advanced(by: .seconds(3))
    while model.ownerCheck == nil, ContinuousClock.now < deadline {
        try await Task.sleep(for: .milliseconds(10))
    }
    return try #require(model.ownerCheck)
}

@MainActor
@Test(.timeLimit(.minutes(1)), arguments: ["devices", "sync"])
func sessionEventReturnsWhileDeviceReloadWaits(_ op: String) async throws {
    let fake = FakeTransport(state: .unlocked)
    let core = MacCore(transport: fake)
    let model = DevicesModel(core: core)
    if op == "devices" {
        await model.showDevices()
        #expect(model.devices != nil)
    } else {
        await model.showSync()
        #expect(model.sync != nil)
    }

    let (reads, didRead) = AsyncStream<String>.makeStream()
    let (release, allowReply) = AsyncStream<Void>.makeStream()
    defer {
        allowReply.finish()
        model.stop()
    }
    await fake.registerCallGate(op: op) { _, _ in
        didRead.yield(op)
        var wait = release.makeAsyncIterator()
        _ = await wait.next()
        return nil
    }

    model.receive(CoreEvent(topics: ["session"]))
    #expect(model.devices == nil && model.sync == nil)
    var pending = reads.makeAsyncIterator()
    #expect(await pending.next() == op)
    #expect(try await core.session().state == .unlocked)
}

// MARK: The route of a new iPhone

@Test func pairChoicesReadTheContractAndKeepUnknownWords() throws {
    let now = try JSONDecoder().decode(DevicesSnapshot.self, from: Data(
        #"{"devices":[],"can_add":true,"add_note":null,"pair":{"team":"relay","routes":["this_mac","relay","later"],"watch":true,"reason":"later","text":"A sentence."}}"#.utf8
    ))
    #expect(now.choices.routes == [.thisMac, .relay])
    #expect(now.choices.defaultRoute == .relay)
    #expect(now.choices.watch)
    #expect(now.choices.reason == .unknown)
    #expect(now.choices.text == "A sentence.")

    let started = try JSONDecoder().decode(PairStarted.self, from: Data(
        #"{"pairing":"p-1","step":"code","expires_at":600,"via":["tailscale","later"]}"#.utf8
    ))
    #expect(started.via == [.tailscale, .unknown])

    // A core without `pair` has only the relay.
    let earlier = try JSONDecoder().decode(DevicesSnapshot.self, from: Data(
        #"{"devices":[],"can_add":true,"add_note":null}"#.utf8
    ))
    #expect(earlier.choices.routes == [.relay])
    #expect(earlier.choices.watch)
    let refused = try JSONDecoder().decode(DevicesSnapshot.self, from: Data(
        #"{"devices":[],"can_add":false,"add_note":"A sentence."}"#.utf8
    ))
    #expect(refused.choices.routes.isEmpty)
    #expect(!refused.choices.watch)
    #expect(refused.choices.text == "A sentence.")
}

@MainActor
@Test(arguments: [
    (FakeDevices.State.both, PairRoute.thisMac, "Through Tailscale or Apassy Connect"),
    (.tailscaleOnly, .thisMac, "Through Tailscale"),
    (.connectOnly, .thisMac, "Through Apassy Connect"),
    (.macTeam, .thisMac, "Through Tailscale or Apassy Connect"),
    (.relayTeam, .relay, nil),
] as [(FakeDevices.State, PairRoute, String?)])
func aNewIPhoneTakesTheRouteOfTheTeam(_ state: FakeDevices.State, _ route: PairRoute, _ line: String?) async throws {
    let model = DevicesModel(core: MacCore(transport: FakeTransport(state: .unlocked, devices: state)))
    defer { model.stop() }
    await model.showDevices()
    await model.startPairing(.iphone)
    #expect(model.pairing?.step == .code)
    #expect(model.pairing?.route == route)
    #expect(model.pairing?.viaText == line)
}

@MainActor
@Test func theRouteStaysForNewCodeAndTryAgain() async throws {
    let fake = FakeTransport(state: .unlocked, devices: .tailscaleOnly)
    let model = DevicesModel(core: MacCore(transport: fake))
    defer { model.stop() }
    await model.showDevices()
    await model.startPairing(.iphone)
    let first = try #require(model.pairing?.started?.pairing)
    await model.newPairingCode()
    #expect(model.pairing?.started?.pairing != first)
    #expect(model.pairing?.route == .thisMac)
    #expect(model.pairing?.via == [.tailscale])

    await fake.registerCallGate(op: "pair_new_code") { fake, _ in
        try fake.failure("changed", "The pairing session closed.")
    }
    await model.newPairingCode()
    #expect(model.pairFailure?.code == "changed")
    #expect(model.pairing?.started == nil)
    #expect(model.pairing?.route == .thisMac)

    let starts = PairLog()
    await fake.registerCallGate(op: "pair_start") { _, data in
        try starts.add(data)
        return nil
    }
    await model.newPairingCode()
    #expect(starts.requests.map(\.route) == [.thisMac])
    #expect(model.pairing?.via == [.tailscale])
    #expect(model.pairFailure == nil)
}

@MainActor
@Test func theOwnerCanChangeTheRoute() async throws {
    let fake = FakeTransport(state: .unlocked)
    let calls = PairLog()
    for op in ["pair_start", "pair_cancel"] {
        await fake.registerCallGate(op: op) { _, data in
            try calls.add(data)
            return nil
        }
    }
    let model = DevicesModel(core: MacCore(transport: fake))
    defer { model.stop() }
    await model.showDevices()
    await model.startPairing(.iphone)
    let first = try #require(model.pairing?.started?.pairing)
    await model.choosePairRoute(.relay)
    #expect(calls.requests.map(\.op) == ["pair_start", "pair_cancel", "pair_start"])
    #expect(calls.requests.map(\.route) == [.thisMac, nil, .relay])
    #expect(calls.requests[1].pairing == first)
    #expect(model.pairing?.route == .relay)
    #expect(model.pairing?.via == [.relay])
    #expect(model.pairing?.step == .code)

    // The same route again changes nothing.
    await model.choosePairRoute(.relay)
    #expect(calls.requests.count == 3)
}

@MainActor
@Test(.timeLimit(.minutes(1))) func aSlowStartEndsOnCancelLockAndAnotherRoute() async throws {
    for ending in ["cancel", "lock", "route"] {
        let fake = FakeTransport(state: .unlocked, devices: .slowStart)
        let cancels = PairLog()
        await fake.registerCallGate(op: "pair_cancel") { _, data in
            try cancels.add(data)
            return nil
        }
        let model = DevicesModel(core: MacCore(transport: fake))
        defer { model.stop() }
        await model.showDevices()
        let start = Task { await model.startPairing(.iphone) }
        try await waitUntil { model.issuingCode }
        // The request must reach the fake core before its cancel.
        try await Task.sleep(for: .milliseconds(200))
        let began = ContinuousClock.now
        switch ending {
        case "cancel":
            await model.closePairing()
            await model.closePairing()
        case "lock":
            model.prepareToLock()
        default:
            await model.choosePairRoute(.relay)
        }
        await start.value
        #expect(ContinuousClock.now - began < .seconds(3), "The wait must end on \(ending).")
        if ending == "route" {
            #expect(model.pairing?.route == .relay)
            #expect(model.pairing?.step == .code)
        } else {
            try await waitUntil { model.pairing == nil }
            #expect(!model.isClosingPairing)
        }
        #expect(!model.pairBusy)
        #expect(cancels.requests.count == 1)
        #expect(cancels.requests.first?.pairing == nil)
    }
}

@MainActor
@Test(arguments: [
    (FakeDevices.State.noRoute, "no_route", DevicesFailure.PairRecovery.retry),
    (.startFailed, "start_failed", .retry),
    (.connectSetup, "connect_setup", .openSettings),
    (.otherMac, "other_mac", .close),
])
func aRefusedStartNamesItsWayOut(
    _ state: FakeDevices.State, _ code: String, _ recovery: DevicesFailure.PairRecovery
) async throws {
    let model = DevicesModel(core: MacCore(transport: FakeTransport(state: .unlocked, devices: state)))
    defer { model.stop() }
    await model.showDevices()
    await model.startPairing(.iphone, route: .thisMac)
    #expect(model.pairFailure?.code == code)
    #expect(model.pairFailure?.reason == (state == .noRoute ? RouteReason.offline : nil))
    #expect(model.pairFailure?.pairRecovery == recovery)
    #expect(model.pairing?.started == nil)
    #expect(model.pairing?.route == .thisMac)
    // The relay is a way out only where Tailscale or Connect is missing.
    #expect(model.offersRelay == [.noRoute, .connectSetup].contains(state))
    guard state != .otherMac else {
        #expect(model.devices?.addNote == "Another computer holds these requests. Add the iPhone there.")
        return
    }
    await model.choosePairRoute(.relay)
    #expect(model.pairing?.step == .code)
    #expect(model.pairFailure == nil)
    #expect(!model.offersRelay)
}

@MainActor
@Test(arguments: [
    (FakeDevices.State.relayTeam, "To pair with this Mac, remove the paired devices first."),
    (.removing, "To pair with this Mac, wait for the removal to finish."),
    (.macTeam, nil), (.both, nil), (.otherMac, nil),
] as [(FakeDevices.State, String?)])
func aRelayTeamNamesTheWayToThisMac(_ state: FakeDevices.State, _ note: String?) async throws {
    let model = DevicesModel(core: MacCore(transport: FakeTransport(state: .unlocked, devices: state)))
    defer { model.stop() }
    await model.showDevices()
    #expect(model.devices?.choices.macRouteNote == note)
}

@MainActor
@Test func aNodeThatDoesNotServeItsDevicesStartsAgain() async throws {
    let model = DevicesModel(core: MacCore(transport: FakeTransport(state: .unlocked, devices: .notServed)))
    defer { model.stop() }
    await model.showDevices()
    #expect(model.devices?.problem == "Turn on Tailscale. Your Connect plan has no remote access.")
    #expect(model.devices?.problemCode == "no_route")
    #expect(model.devices?.problemReason == .noPlan)
    await model.retryThisMac()
    #expect(model.devices != nil)
    #expect(model.devices?.problem == nil)
    #expect(model.devicesFailure == nil)
}

@Test func eachPairingCodeSelectsOneButton() {
    let recovery = { (code: String) in DevicesFailure(code: code, message: "").pairRecovery }
    #expect(recovery("connect_setup") == .openSettings)
    for code in ["no_route", "start_failed", "start_timeout", "network", "changed", "a_future_code"] {
        #expect(recovery(code) == .retry)
    }
    for code in ["other_mac", "removed_here", "remove_first", "removing", "watch_needs_relay"] {
        #expect(recovery(code) == .close)
    }
}

@MainActor
@Test func anAppleWatchNeedsTheRelayAndSendsNoRoute() async throws {
    let fake = FakeTransport(state: .unlocked, devices: .macTeam)
    let starts = PairLog()
    await fake.registerCallGate(op: "pair_start") { _, data in
        try starts.add(data)
        return nil
    }
    let model = DevicesModel(core: MacCore(transport: fake))
    defer { model.stop() }
    await model.showDevices()
    #expect(model.devices?.choices.watch == false)
    await model.startPairing(.watch)
    #expect(starts.requests.map(\.kind) == [.watch])
    #expect(starts.requests.first?.route == nil)
    #expect(model.pairFailure?.code == "watch_needs_relay")
    #expect(model.pairFailure?.pairRecovery == .close)

    let relay = DevicesModel(core: MacCore(transport: FakeTransport(state: .unlocked, devices: .relayTeam)))
    defer { relay.stop() }
    await relay.showDevices()
    #expect(relay.devices?.choices.watch == true)
}

@Test func theAccountSheetNamesTheDeviceThatItAdds() {
    #expect(AccountDeviceTarget.iphone.title == "Add an iPhone to Connect")
    #expect(AccountDeviceTarget.iphone.instruction == "On the iPhone, open Settings › Apassy Connect and scan this code.")
    #expect(AccountDeviceTarget.iphone.failure == "Apassy could not add this iPhone.")
    #expect(AccountDeviceTarget.iphone.done("Test iPhone")
        == "“Test iPhone” was added to your account.")
    #expect(AccountDeviceTarget.iphone.nextStep == "For requests, open the vault on the iPhone and turn on requests there. "
        + "Then allow it in Settings › Devices on your Mac.")
    #expect(AccountDeviceTarget.computer.nextStep == nil)
    #expect(AccountDeviceTarget.computer.title == "Add a Computer to Connect")
    #expect(AccountDeviceTarget.computer.instruction
        == "On the other computer, choose Add This Mac to an Account and enter this code.")
    #expect(AccountDeviceTarget.computer.failure == "Apassy could not add this computer.")
    #expect(AccountDeviceTarget.computer.done(nil) == "The device was added. It can now use your synced vaults.")
}

private final class PairLog: Sendable {
    private let entries = Mutex<[DevicesRequest]>([])

    var requests: [DevicesRequest] { entries.withLock { $0 } }

    func add(_ data: Data) throws {
        let request = try JSONDecoder().decode(DevicesRequest.self, from: data)
        entries.withLock { $0.append(request) }
    }
}

@MainActor
private func waitUntil(_ condition: () -> Bool) async throws {
    let deadline = ContinuousClock.now.advanced(by: .seconds(3))
    while !condition(), ContinuousClock.now < deadline {
        try await Task.sleep(for: .milliseconds(10))
    }
    #expect(condition())
}
