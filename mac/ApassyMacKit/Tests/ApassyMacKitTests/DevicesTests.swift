import Foundation
import Testing
@testable import ApassyMacKit

struct DevicesTests {
    @Test func wireDecodesAllDevicesFixtures() throws {
        let root = (0..<5).reduce(URL(fileURLWithPath: #filePath)) { url, _ in
            url.deletingLastPathComponent()
        }
        let bytes = try Data(contentsOf: root.appending(path: "docs/contracts/mac-core-v1/fixtures/devices.json"))
        let fixtures = try #require(JSONSerialization.jsonObject(with: bytes) as? [String: [String: Any]])
        #expect(fixtures.count == 15)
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
            switch request["op"] as? String {
            case "devices":
                let snapshot = try #require(decoder.decode(CoreEnvelope<DevicesSnapshot>.self, from: data).result)
                #expect(snapshot.canAdd)
                #expect(snapshot.devices.first?.state == .thisMac)
                #expect(snapshot.devices.first?.removable == false)
                #expect(snapshot.devices[1].lastSeen == 1764875000)
                #expect(snapshot.devices[2].parent == snapshot.devices[1].id)
                #expect(snapshot.devices[2].answers == "Runs and access requests: Allow Once and Deny. Never deletes.")
                let linux = try #require(snapshot.devices.first { $0.kind == .linux })
                #expect(linux.removable == false)
                #expect(linux.answers == "Syncs a vault. Disconnect it in the existing Vault Sync settings.")
            case "pair_start", "pair_new_code":
                let started = try #require(decoder.decode(CoreEnvelope<PairStarted>.self, from: data).result)
                #expect(started.step == .code)
                #expect(!started.pairing.isEmpty)
                #expect(started.expiresAt > 0)
            case "pair_status":
                let status = try #require(decoder.decode(CoreEnvelope<PairStatus>.self, from: data).result)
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
