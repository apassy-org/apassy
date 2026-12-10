import Foundation
import Testing
@testable import ApassyMacKit

@Test func readsConnectAndSyncContractFixtures() throws {
    let path = (0..<5).reduce(URL(fileURLWithPath: #filePath)) { url, _ in url.deletingLastPathComponent() }
        .appending(path: "docs/contracts/mac-core-v1/fixtures")
    let decoder = JSONDecoder()

    for file in ["connect.json", "sync-open.json"] {
        let data = try Data(contentsOf: path.appending(path: file))
        let cases = try #require(JSONSerialization.jsonObject(with: data) as? [String: [String: Any]])
        for (name, fixture) in cases {
            let request = try #require(fixture["request"] as? [String: Any])
            let op = try #require(request["op"] as? String)
            let response = try #require(fixture["response"] as? [String: Any])
            let bytes = try JSONSerialization.data(withJSONObject: response)
            if name.hasPrefix("error_") {
                let envelope = try decoder.decode(CoreEnvelope<EmptyResult>.self, from: bytes)
                #expect(envelope.error?.code == String(name.dropFirst("error_".count)))
                continue
            }
            switch op {
            case "account":
                let result = try decoder.decode(CoreEnvelope<AccountSnapshot>.self, from: bytes).result
                if name == "account_future_state" {
                    #expect(result?.state == "future_state")
                    #expect(result?.text == "A new account state.")
                }
            case "sync_options":
                _ = try decoder.decode(CoreEnvelope<SyncOptions>.self, from: bytes)
            case "sync_flow":
                _ = try decoder.decode(CoreEnvelope<SyncFlow>.self, from: bytes)
            case "sync_choice":
                _ = try decoder.decode(CoreEnvelope<SyncChoice>.self, from: bytes)
            case "sync_conflicts":
                _ = try decoder.decode(CoreEnvelope<SyncConflicts>.self, from: bytes)
            case "open_status":
                _ = try decoder.decode(CoreEnvelope<OpenVaultStatus>.self, from: bytes)
            case "account_secret":
                // These fixtures contain placeholder bytes only. The app uses callSecret.
                #expect((response["result"] as? [String: String])?["code"] != nil)
            default:
                if (response["result"] as? [String: Any])?["attempt"] != nil {
                    _ = try decoder.decode(CoreEnvelope<AccountSyncAttempt>.self, from: bytes)
                } else {
                    _ = try decoder.decode(CoreEnvelope<EmptyResult>.self, from: bytes)
                }
            }
        }
    }
}
