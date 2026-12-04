import Foundation
import Testing

struct HistoryContractTests {
    @Test func historyFixtureEnvelopes() throws {
        let path = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
            .appendingPathComponent("../../../../docs/contracts/mac-core-v1/fixtures/history.json")
        let bytes = try Data(contentsOf: path)
        let fixtures = try #require(JSONSerialization.jsonObject(with: bytes) as? [String: [String: Any]])
        #expect(fixtures.count == 16)
        for (name, fixture) in fixtures {
            if let callback = fixture["callback"] as? [String: Any] {
                #expect(callback["type"] as? String == name)
                if name == "check" {
                    #expect(callback["subject"] as? String == "history")
                    #expect(callback["question"] is NSNull)
                }
            } else {
                let request = try #require(fixture["request"] as? [String: Any])
                let response = try #require(fixture["response"] as? [String: Any])
                let op = try #require(request["op"] as? String)
                #expect(["history", "history_entry", "history_act"].contains(op))
                let ok = try #require(response["ok"] as? Bool)
                #expect(ok == (response["result"] != nil))
                #expect(ok == (response["error"] == nil))
            }
        }
    }
}
