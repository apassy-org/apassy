import Foundation
import Testing
@testable import ApassyMacKit

private struct FixtureTransport: CoreTransport {
    let events = AsyncStream<String> { $0.finish() }
    let request: Data
    let response: String

    func call(_ bytes: CoreRequestBytes) async throws -> String {
        try bytes.consume { buffer in
            let actual = try JSONSerialization.jsonObject(with: Data(buffer.dropLast())) as? NSDictionary
            let expected = try JSONSerialization.jsonObject(with: request) as? NSDictionary
            #expect(actual == expected)
        }
        return response
    }
}

@Test func readsSharedContractFixtures() async throws {
    let fixtureFile = (0..<5).reduce(URL(fileURLWithPath: #filePath)) { url, _ in
        url.deletingLastPathComponent()
    }.appending(path: "docs/contracts/mac-core-v1/fixtures/s1.json")
    let cases = try #require(JSONSerialization.jsonObject(with: Data(contentsOf: fixtureFile)) as? [String: [String: Any]])
    #expect(cases.count == 12)

    for (name, fixture) in cases {
        let request = try #require(fixture["request"] as? [String: Any])
        let response = try #require(fixture["response"])
        let core = MacCore(transport: FixtureTransport(
            request: try JSONSerialization.data(withJSONObject: request),
            response: String(decoding: try JSONSerialization.data(withJSONObject: response), as: UTF8.self)
        ))
        switch name {
        case "info":
            #expect(!(try await core.info()).version.isEmpty)
        case "vaults":
            #expect(try await core.vaults().vaults.first?.name == "Personal")
        case "session_no_vault":
            #expect(try await core.session().state == .noVault)
        case "vault_open":
            let path = try #require(request["path"] as? String)
            #expect(try await core.vaultOpen(path: path).state == .locked)
        case "vault_create":
            let name = try #require(request["name"] as? String)
            let passphrase = VaultPassphrase(try #require(request["passphrase"] as? String))
            let touchID = try #require(request["touch_id"] as? Bool)
            #expect(try await core.vaultCreate(name: name, passphrase: passphrase, touchID: touchID).state == .unlocked)
        case "unlock":
            let passphrase = VaultPassphrase(try #require(request["passphrase"] as? String))
            #expect(try await core.unlock(passphrase: passphrase).state == .unlocked)
        case "unlock_touch_id":
            #expect(try await core.unlockTouchID().state == .unlocked)
        case "unlock_touch_id_no_vault":
            await #expect(throws: CoreError.noVault) { try await core.unlockTouchID() }
        case "lock":
            #expect(try await core.lock().state == .locked)
        case "activity":
            try await core.activity()
        case "items":
            let query = try #require(request["query"] as? String)
            #expect(try await core.items(query: query).first?.name == "Stripe test")
        case "item":
            let id = try #require(request["id"] as? Int64)
            let item = try await core.item(id: id)
            #expect(item.secretFields.map(\.name) == ["token", "x_5265636f76657279"])
            #expect(item.details.map(\.value) == ["STRIPE_SECRET_KEY", nil])
        default:
            Issue.record("Unknown fixture: \(name)")
        }
    }
}
