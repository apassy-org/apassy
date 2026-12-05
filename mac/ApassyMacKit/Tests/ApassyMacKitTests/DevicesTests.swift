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
                #expect(snapshot.devices[2].answers == "Access requests: Allow Once and Deny.")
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
