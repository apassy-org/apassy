import Foundation
import Testing
@testable import ApassyMacKit

@MainActor
struct SyncTests {
    @Test func aFailedTurnOnKeepsTheOldPlace() async throws {
        let fake = FakeTransport(state: .unlocked)
        await setupSyncFixture(fake)
        await fake.register(op: "sync_on") { _, data in
            let request = try JSONDecoder().decode(DevicesRequest.self, from: data)
            #expect(request.vault == "work")
            #expect(request.place == "connect")
            return #"{"ok":true,"result":{"attempt":1}}"#
        }
        try await registerFixture(fake, op: "sync_flow", key: "sync_flow_failed")
        let model = SyncModel(core: MacCore(transport: fake))
        await model.showControls()
        #expect(model.selectedPlace == "icloud")
        await model.turnOn(.known("connect"))
        #expect(model.selectedPlace == "icloud")
        #expect(model.failure?.code == "unavailable")
        #expect(!model.busy)
    }

    @Test func cancelWaitsForTheCoreAndKeepsThePlace() async throws {
        let fake = FakeTransport(state: .unlocked)
        await setupSyncFixture(fake)
        try await registerFixture(fake, op: "sync_on", key: "sync_on")
        try await registerFixture(fake, op: "sync_flow", key: "sync_flow_working")
        await fake.register(op: "sync_cancel") { fake, data in
            let request = try JSONDecoder().decode(DevicesRequest.self, from: data)
            #expect(request.attempt == 1)
            fake.register(op: "sync_flow") { _, _ in
                #"{"ok":true,"result":{"attempt":1,"vault":"work","kind":"on","step":"failed","error":{"code":"cancelled","text":"The operation stopped."}}}"#
            }
            return #"{"ok":true,"result":{}}"#
        }
        let model = SyncModel(core: MacCore(transport: fake))
        await model.showControls()
        await model.turnOn(.known("folder"))
        #expect(model.busy)
        await model.cancel()
        #expect(model.failure?.code == "cancelled")
        #expect(model.selectedPlace == "icloud")
        #expect(!model.busy && !model.cancelling)
    }

    @Test func reviewShowsCopiesAndOriginals() async throws {
        let fake = FakeTransport(state: .unlocked)
        try await registerFixture(fake, op: "sync_conflicts", key: "sync_conflicts")
        let model = SyncModel(core: MacCore(transport: fake))
        await model.reload()
        #expect(model.conflicts.count == 2)
        #expect(model.conflicts.rows.map(\.id) == [2, 1, 3])
        #expect(model.conflicts.rows.map(\.isCopy) == [true, false, true])
        #expect(model.conflicts.copies[2]?.originalName == "Example")
        #expect(model.conflicts.copies[3]?.originalName == nil)
        model.prepareToLock()
        #expect(model.conflicts.rows.isEmpty)
    }

    @Test func reviewUsesOnlyTheCoreChoices() async {
        let fake = FakeTransport(state: .unlocked)
        await setupSyncFixture(fake)
        await fake.register(op: "sync_choice") { _, _ in
            #"{"ok":true,"result":{"kind":"departed","device":"Example Mac","token":"fake","options":["merge","a_future_option"]}}"#
        }
        let model = SyncModel(core: MacCore(transport: fake))
        await model.showControls()
        #expect(model.safeReviewOptions == ["merge"])
    }

    @Test func unknownStatusKeepsItsText() throws {
        let value = try JSONDecoder().decode(VaultSyncRow.self, from: Data(
            #"{"id":"work","name":"Personal","kind":"connect","status":"future","tag":"Waiting","text":"A new sync state.","can_sync_now":false}"#.utf8
        ))
        #expect(value.status == .unknown)
        #expect(value.text == "A new sync state.")
    }

    @Test func deviceRowsJoinOnlyByCoreIdentity() throws {
        let existing = try JSONDecoder().decode([DeviceRow].self, from: Data(
            #"[{"id":"local:one","name":"Mac mini","kind":"mac","answers":"Answers requests","state":"ready","removable":true},{"id":"account:second","name":"Same Device","kind":"linux","answers":"","state":"ready","removable":false}]"#.utf8
        ))
        let accountDevices = try JSONDecoder().decode([AccountDevice].self, from: Data(
            #"[{"id":"first","name":"Mac mini","this":false,"removable":true},{"id":"second","name":"Another name","this":false,"removable":true}]"#.utf8
        ))
        let account = FakeDevicesAccount(devices: accountDevices)
        let rows = AccountDeviceModel.rows(existing, account: account)
        #expect(rows.map(\.id) == ["local:one", "account:second", "account:first"])
        #expect(rows[0].account == nil)
        #expect(rows[1].account?.id == "second")
        #expect(rows[2].account?.id == "first")
        #expect(deviceDisplayText("Test\nMac\u{202e}") == "Test Mac")
    }
}

private func setupSyncFixture(_ fake: FakeTransport) async {
    await fake.register(op: "sync") { _, _ in
        #"{"ok":true,"result":{"current":"work","vaults":[{"id":"work","name":"Personal","kind":"folder","status":"up_to_date","tag":"Up to date","text":"Up to date.","can_sync_now":true}]}}"#
    }
    await fake.register(op: "sync_options") { _, _ in
        #"{"ok":true,"result":{"places":[{"id":"icloud","kind":"icloud","name":"iCloud Drive","available":true},{"id":"folder","kind":"folder","name":"Test folder","available":true},{"id":"connect","kind":"connect","name":"Apassy Connect","available":true}],"current":"icloud","can_change":true,"shared":false}}"#
    }
}

func syncOpenFixture(_ key: String) throws -> String {
    let path = (0..<5).reduce(URL(fileURLWithPath: #filePath)) { url, _ in url.deletingLastPathComponent() }
        .appending(path: "docs/contracts/mac-core-v1/fixtures/sync-open.json")
    let cases = try #require(JSONSerialization.jsonObject(with: Data(contentsOf: path)) as? [String: [String: Any]])
    let response = try #require(cases[key]?["response"])
    return String(decoding: try JSONSerialization.data(withJSONObject: response), as: UTF8.self)
}

func registerFixture(_ fake: FakeTransport, op: String, key: String) async throws {
    let response = try syncOpenFixture(key)
    await fake.register(op: op) { _, _ in response }
}

@MainActor
private final class FakeDevicesAccount: AccountDevices {
    let devices: [AccountDevice]
    var snapshot: AccountSnapshot? { nil }
    var deviceFlow: AccountFlow? { nil }
    var deviceErrorCode: String? { nil }
    var ownerCheck: OwnerCheck? { nil }
    var message: String? { nil }
    var isSending: Bool { false }

    init(devices: [AccountDevice]) { self.devices = devices }

    func link() async throws -> UInt64 { throw CoreError.unavailable }
    func remove(device: String) async throws -> UInt64 { throw CoreError.unavailable }
    func confirmLink(attempt: UInt64, join: String) async {}
    func refuseLink(attempt: UInt64, join: String) async {}
    func secret(_ attempt: UInt64, kind: AccountSecretKind) async throws -> SecretReply { throw CoreError.unavailable }
    func endDeviceFlow(attempt: UInt64) {}
    func usePassphrase(checkID: String?) async {}
    func cancel(checkID: String?) async {}
    func attachTouch(_ lease: TouchCheckLease, checkID: String) -> Bool { false }
    func finishTouch(_ id: String, outcome: OwnerCheckOutcome) async {}
    func submitOwnerCheck(passphrase: VaultPassphrase, checkID: String) async {}
}
