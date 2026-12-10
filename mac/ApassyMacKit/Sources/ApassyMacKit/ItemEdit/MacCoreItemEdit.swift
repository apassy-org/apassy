import Foundation

extension MacCore {
    func itemActions(id: Int64) async throws -> ItemActions {
        try await itemCall(ItemRequest(op: "item_actions", id: id))
    }

    func itemForm(id: Int64) async throws -> ItemForm {
        try await itemCall(ItemRequest(op: "item_form", id: id))
    }

    func itemSave(
        _ draft: ItemDraft, original: ItemForm?, secrets: [ItemSecretField: SecretInput],
        detailSecrets: [SecretInput?]
    ) async throws -> ItemSaved {
        try await itemReply(ItemRequest(
            op: original == nil ? "item_create" : "item_update",
            id: original?.id, revision: original?.revision, draft: draft
        ).bytes(secrets: secrets, detailSecrets: detailSecrets))
    }

    func itemArchive(id: Int64, revision: UInt64) async throws {
        let _: EmptyResult = try await itemCall(ItemRequest(op: "item_archive", id: id, revision: revision))
    }

    func itemStart(_ request: ItemRequest) async throws -> ItemStarted {
        try await itemCall(request)
    }

    func itemAttempt(_ id: UInt64) async throws -> ItemAttempt {
        try await itemCall(ItemRequest(op: "item_attempt", attempt: id))
    }

    func itemCancel(_ id: UInt64) async throws {
        let _: EmptyResult = try await itemCall(ItemRequest(op: "item_cancel", attempt: id))
    }

    func itemRevealed(_ id: UInt64) async throws -> RevealedSecrets {
        let reply = try await callSecret(ItemRequest(op: "item_revealed", attempt: id).bytes())
        return try RevealedSecrets.decode(reply)
    }

    private func itemCall<Result: Decodable & Sendable>(_ request: ItemRequest) async throws -> Result {
        try await itemReply(request.bytes())
    }

    private func itemReply<Result: Decodable & Sendable>(_ request: CoreRequestBytes) async throws -> Result {
        let reply = try await call(raw: request)
        let envelope = try JSONDecoder().decode(CoreEnvelope<Result>.self, from: Data(reply.utf8))
        if envelope.ok, let result = envelope.result { return result }
        if !envelope.ok, let error = envelope.error {
            throw ItemEditFailure(code: error.code, message: error.message)
        }
        throw ItemEditFailure(code: "internal", message: "Invalid credential response.")
    }
}
