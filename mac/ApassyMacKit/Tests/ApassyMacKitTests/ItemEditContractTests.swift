import Foundation
import Testing
@testable import ApassyMacKit

@Test func readsItemEditContractFixtures() throws {
    let path = (0..<5).reduce(URL(fileURLWithPath: #filePath)) { url, _ in
        url.deletingLastPathComponent()
    }.appending(path: "docs/contracts/mac-core-v1/fixtures/item_edit.json")
    let cases = try #require(JSONSerialization.jsonObject(with: Data(contentsOf: path)) as? [String: [String: Any]])
    #expect(cases.count == 15)

    for (name, fixture) in cases {
        let response = try #require(fixture["response"])
        let data = try JSONSerialization.data(withJSONObject: response)
        switch name {
        case "actions":
            let reply = try JSONDecoder().decode(CoreEnvelope<ItemActions>.self, from: data)
            #expect(reply.result?.copyable == ["token"])
            #expect(reply.result?.codes.first?.label == "OTP")
        case "form":
            let reply = try JSONDecoder().decode(CoreEnvelope<ItemForm>.self, from: data)
            #expect(reply.result?.secrets[.token] == true)
            #expect(reply.result?.draft.details.first?.value.isEmpty == true)
            #expect(reply.result?.environment == .development)
        case "create", "update":
            let reply = try JSONDecoder().decode(CoreEnvelope<ItemSaved>.self, from: data)
            #expect(reply.result?.id == 12)
        case "archive", "cancel":
            let reply = try JSONDecoder().decode(CoreEnvelope<EmptyResult>.self, from: data)
            #expect(reply.result != nil)
        case "environment", "reveal", "copy", "code_copy", "unarchive", "delete":
            let reply = try JSONDecoder().decode(CoreEnvelope<ItemStarted>.self, from: data)
            #expect(reply.result?.state == (name == "environment" ? .done : .checking))
        case "copy_changed_session":
            let reply = try JSONDecoder().decode(CoreEnvelope<ItemStarted>.self, from: data)
            #expect(reply.error?.code == "conflict")
            let request = try #require(fixture["request"])
            let bytes = try ItemRequest(
                op: "item_copy", id: 12, revision: 3, field: "token", session: "synthetic-expired-session"
            ).bytes()
            let encoded = try bytes.consume { Data($0.dropLast()) }
            let expected = try JSONSerialization.data(withJSONObject: request, options: [.sortedKeys])
            let actual = try JSONSerialization.data(withJSONObject: JSONSerialization.jsonObject(with: encoded), options: [.sortedKeys])
            #expect(actual == expected)
        case "attempt":
            let reply = try JSONDecoder().decode(CoreEnvelope<ItemAttempt>.self, from: data)
            #expect(reply.result?.outcome == .revealed)
        case "revealed":
            let wire = try #require(fixture["wire"] as? String)
            let reply = try RevealedSecrets.decode(SecretReply(Array(wire.utf8)))
            #expect(reply.seconds == 30)
            #expect(reply.withValue("token") { $0.elementsEqual("synthetic-only".utf8) } == true)
            reply.wipe()
            #expect(!reply.hasValue("token"))
        default:
            Issue.record("Unknown item edit fixture: \(name)")
        }
    }
}
