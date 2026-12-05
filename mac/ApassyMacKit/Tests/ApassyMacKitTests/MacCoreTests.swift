import Foundation
import Testing
@testable import ApassyMacKit

private struct ReplyTransport: CoreTransport {
    let reply: String
    let events = AsyncStream<String> { $0.finish() }

    func call(_ bytes: CoreRequestBytes) async throws -> String { reply }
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

@Test(arguments: [
    ("The passphrase must have a minimum of 12 characters.", "The passphrase must have a minimum of 12 characters."),
    ("invalid_input", "Check the information and try again."),
    ("", "Check the information and try again."),
])
func displaysCoreSentencesAndKeepsErrorCodes(message: String, expected: String) async throws {
    let envelope = CoreEnvelope<EmptyResult>(
        ok: false, result: nil, error: CoreFailure(code: "invalid_input", message: message)
    )
    let reply = String(decoding: try JSONEncoder().encode(envelope), as: UTF8.self)
    let core = MacCore(transport: ReplyTransport(reply: reply))
    do {
        _ = try await core.vaultCreate(name: "Test", passphrase: VaultPassphrase("test"), touchID: false)
        Issue.record("Expected an invalid-input error")
    } catch let error as CoreError {
        #expect(error == .invalidInput)
        #expect(error.userMessage == expected)
    }
}

@Test(arguments: [("12345678901", false), ("123456789012", true), ("ééééé", false), ("éééééé", true)])
func checksPassphraseLengthInUTF8Bytes(passphrase: String, valid: Bool) {
    #expect(VaultPassphrase.meetsMinimumLength(passphrase) == valid)
}

@Test func rejectsMalformedEnvelope() async {
    let core = MacCore(transport: ReplyTransport(reply: #"{"ok":true,"result":[]}"#))
    await #expect(throws: CoreError.internal("Invalid core response.")) { try await core.session() }
}

@Test func sendsDomainRequestToRegisteredFakeHandler() async throws {
    struct Request: Encodable, Sendable {
        let op = "history"
        let filter = ["sample"]
    }

    struct Reply: Decodable, Sendable {
        let count: Int
    }

    let transport = FakeTransport()
    await transport.register(op: "history") { _, data in
        let request = try JSONSerialization.jsonObject(with: data) as? [String: Any]
        #expect(request?["filter"] as? [String] == ["sample"])
        return #"{"ok":true,"result":{"count":1}}"#
    }
    let reply: Reply = try await MacCore(transport: transport).send(Request())
    #expect(reply.count == 1)
}

@Test func givesEveryOwnerCheckSubscriberTheSameEvents() async {
    let (source, producer) = AsyncStream<String>.makeStream()
    let broadcast = OwnerCheckBroadcast(source: source)
    var first = broadcast.subscribe().makeAsyncIterator()
    var second = broadcast.subscribe().makeAsyncIterator()

    producer.yield("check")
    producer.yield("cancel")
    producer.finish()

    #expect(await first.next() == "check")
    #expect(await second.next() == "check")
    #expect(await first.next() == "cancel")
    #expect(await second.next() == "cancel")
    #expect(await first.next() == nil)
    #expect(await second.next() == nil)
}

@Test func sendsRawAndSecretCallsToRegisteredFakeHandlers() async throws {
    let transport = FakeTransport(state: .unlocked)
    await transport.register(op: "test_action") { fake, data in
        let request = try JSONSerialization.jsonObject(with: data) as? [String: String]
        #expect(request?["value"] == "sample")
        #expect(fake.session.state == .unlocked)
        #expect(!fake.activeItems.isEmpty)
        return #"{"ok":true,"result":{}}"#
    }
    let core = MacCore(transport: transport)
    let bytes = Array(#"{"op":"test_action","value":"sample"}"#.utf8) + [0]
    let reply = try await core.call(raw: CoreRequestBytes(bytes))
    let secret = try await core.callSecret(CoreRequestBytes(bytes))

    #expect(reply == #"{"ok":true,"result":{}}"#)
    #expect(try secret.consume { Array($0) } == Array(reply.utf8))
}

@Test func usesFakeSecretHandlerOnlyForSecretCalls() async throws {
    let fake = FakeTransport()
    let core = MacCore(transport: fake)
    let request = Array(#"{"op":"test_reveal"}"#.utf8) + [0]
    let secretBytes: [UInt8] = [0x7B, 0x7D]
    await fake.registerSecret(op: "test_reveal") { _, _ in SecretReply(secretBytes) }

    let unknown = try await core.call(raw: CoreRequestBytes(request))
    let envelope = try JSONDecoder().decode(CoreEnvelope<EmptyResult>.self, from: Data(unknown.utf8))
    #expect(envelope.error?.error == .invalidInput)

    let ordinaryReply = #"{"ok":true,"result":{}}"#
    await fake.register(op: "test_reveal") { _, _ in ordinaryReply }

    let secret = try await core.callSecret(CoreRequestBytes(request))
    #expect(try secret.consume { Array($0) } == secretBytes)
    #expect(try await core.call(raw: CoreRequestBytes(request)) == ordinaryReply)
}

@Test func routesFakeOwnerCheckFinishBySubject() async throws {
    let transport = FakeTransport(questions: .touch)
    let core = MacCore(transport: transport)
    var events = core.ownerChecks.makeAsyncIterator()
    let itemCheck = OwnerCheck(
        checkID: "item-check", attempt: 9, question: nil, method: .touchID, title: "Test",
        reason: "Test item", fresh: true, allowPassphrase: true, error: nil, subject: "item", item: 12
    )
    await transport.registerOwnerCheckFinish(subject: "item") { _, data in
        let request = try JSONDecoder().decode(CoreRequest.self, from: data)
        #expect(request.checkID == itemCheck.checkID)
        #expect(request.outcome == .passed)
        return #"{"ok":true,"result":{}}"#
    }

    await transport.emitOwnerCheck(.check(itemCheck))
    let itemEvent = try #require(await events.next())
    #expect(try JSONDecoder().decode(OwnerCheckEvent.self, from: Data(itemEvent.utf8)) == .check(itemCheck))
    try await core.ownerCheckFinish(itemCheck.checkID, outcome: .passed)
    await #expect(throws: CoreError.notFound) {
        try await core.ownerCheckFinish(itemCheck.checkID, outcome: .passed)
    }

    let question = try #require(try await core.questions().questions.first)
    let reply = try await core.questionAnswer(question, answer: .once)
    let event = try #require(await events.next())
    guard case .check(let check) = try JSONDecoder().decode(OwnerCheckEvent.self, from: Data(event.utf8)) else {
        Issue.record("Expected a question check")
        return
    }
    #expect(check.subject == "question")
    #expect(check.attempt == reply.attempt)
    try await core.ownerCheckFinish(check.checkID, outcome: .passed)
    #expect(try await core.questions().questions.isEmpty)
}

@Test func sendsExplicitNullKind() async throws {
    struct RequestCheck: CoreTransport {
        let events = AsyncStream<String> { $0.finish() }

        func call(_ bytes: CoreRequestBytes) async throws -> String {
            let json = try bytes.consume { String(decoding: $0.dropLast(), as: UTF8.self) }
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

@Test func sendsVaultCreateAndUnlockRequests() async throws {
    actor RequestCapture: CoreTransport {
        nonisolated let events = AsyncStream<String> { $0.finish() }
        private(set) var requests: [String] = []

        func call(_ bytes: CoreRequestBytes) async throws -> String {
            let json = try bytes.consume { String(decoding: $0.dropLast(), as: UTF8.self) }
            requests.append(json)
            return #"{"ok":true,"result":{"state":"unlocked","vault":null,"touch_id_unlock":false}}"#
        }
    }

    let transport = RequestCapture()
    let core = MacCore(transport: transport)
    _ = try await core.vaultCreate(name: "Personal", passphrase: VaultPassphrase("fixture passphrase"), touchID: true)
    _ = try await core.unlock(passphrase: VaultPassphrase("fixture passphrase"))
    #expect(await transport.requests == [
        #"{"name":"Personal","op":"vault_create","touch_id":true,"passphrase":"fixture passphrase"}"#,
        #"{"op":"unlock","passphrase":"fixture passphrase"}"#
    ])
}

@Test func mapsTransportErrorsAndCancellation() async {
    struct FailingTransport: CoreTransport {
        let error: any Error
        let events = AsyncStream<String> { $0.finish() }

        func call(_ bytes: CoreRequestBytes) async throws -> String { throw error }
    }

    let failure = NSError(domain: "ApassyTests", code: 1, userInfo: [
        NSLocalizedDescriptionKey: "Test transport failed."
    ])
    let failed = MacCore(transport: FailingTransport(error: failure))
    await #expect(throws: CoreError.transportFailed("Test transport failed.")) { try await failed.session() }

    let cancelled = MacCore(transport: FailingTransport(error: CancellationError()))
    await #expect(throws: CoreError.cancelled) { try await cancelled.unlockTouchID() }
}

@Test func decodesUnknownCredentialKindAsCustom() async throws {
    let core = MacCore(transport: ReplyTransport(
        reply: #"{"ok":true,"result":{"items":[{"id":12,"name":"Fixture","kind":"future_kind","service":"","project":"","revision":3}]}}"#
    ))
    let item = try #require(try await core.items().first)
    #expect(item.kind == .custom)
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
