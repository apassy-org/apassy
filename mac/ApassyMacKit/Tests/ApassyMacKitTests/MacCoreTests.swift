import Foundation
import Testing
@testable import ApassyMacKit

private struct ReplyTransport: CoreTransport {
    let reply: String

    func call(_ json: String) async throws -> String { reply }
}

@Test func decodesSuccessfulEnvelope() async throws {
    let core = MacCore(transport: ReplyTransport(
        reply: #"{"ok":true,"result":{"state":"locked","vault":{"name":"Personal","path":"/fake/Personal.apassy"},"touch_id_unlock":true}}"#
    ))
    let session = try await core.session()
    #expect(session.state == .locked)
    #expect(session.vault?.path == "/fake/Personal.apassy")
    #expect(session.touchIDUnlock)
}

@Test(arguments: [
    ("invalid_input", CoreError.invalidInput),
    ("no_vault", .noVault),
    ("locked", .locked),
    ("wrong_passphrase", .wrongPassphrase),
    ("not_found", .notFound),
    ("exists", .exists),
    ("cancelled", .cancelled),
    ("unavailable", .unavailable),
    ("needs_passphrase", .needsPassphrase),
    ("internal", .internal("Test error.")),
    ("future_error", .internal("Test error."))
])
func decodesErrorEnvelope(_ code: String, _ expected: CoreError) async {
    let core = MacCore(transport: ReplyTransport(
        reply: #"{"ok":false,"error":{"code":"\#(code)","message":"Test error."}}"#
    ))
    await #expect(throws: expected) { try await core.session() }
}

@Test func rejectsMalformedEnvelope() async {
    let core = MacCore(transport: ReplyTransport(reply: #"{"ok":true,"result":[]}"#))
    await #expect(throws: CoreError.internal("Invalid core response.")) { try await core.session() }
}

@Test func sendsExplicitNullKind() async throws {
    struct RequestCheck: CoreTransport {
        func call(_ json: String) async throws -> String {
            let request = try #require(JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any])
            #expect(request["op"] as? String == "items")
            #expect(request["query"] as? String == "Stripe")
            #expect(request["kind"] is NSNull)
            return #"{"ok":true,"result":{"items":[]}}"#
        }
    }

    let core = MacCore(transport: RequestCheck())
    #expect(try await core.items(query: "Stripe") == [])
}

@Test func itemDiscardsSecretValues() async throws {
    let reply = """
    {
      "ok": true,
      "result": {
        "id": 12, "name": "Stripe test", "kind": "api_key",
        "service": "api.stripe.com", "project": "", "notes": "",
        "username": "", "website": "", "host": "api.stripe.com",
        "revision": 3, "archived": false, "secret": "fake-secret",
        "secret_fields": [{"name": "secret", "label": "Secret", "value": "fake-password"}],
        "details": [
          {"name": "var", "label": "Variable", "value": "STRIPE_SECRET_KEY", "hidden": false, "totp": false},
          {"name": "private", "label": "Private", "value": null, "hidden": true, "totp": false},
          {"name": "hidden", "label": "Hidden", "value": "fake-hidden", "hidden": true, "totp": false},
          {"name": "otp", "label": "Code", "value": "fake-seed", "hidden": false, "totp": true}
        ]
      }
    }
    """
    let core = MacCore(transport: ReplyTransport(reply: reply))
    let item = try await core.item(id: 12)
    #expect(item.secretFields == [SecretField(name: "secret", label: "Secret")])
    #expect(item.details.map(\.value) == ["STRIPE_SECRET_KEY", nil, nil, nil])

    let encoded = String(decoding: try JSONEncoder().encode(item), as: UTF8.self)
    #expect(!encoded.contains("fake-"))
}
