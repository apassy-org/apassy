import Foundation

struct SharingRequest: Encodable, Sendable {
    let op: String
    var uuid: String?
    var parent: String?
    var name: String?
    var id: Int64?
    var changes: [FolderChange]?
    var undo: UInt64?
    var target: LinkTarget?
    var expiresIn: Int?
    var oneTime: Bool?
    var emails: [String]?
    var attempt: UInt64?
    var linkID: String?
    var accountID: String?
    var teamID: String?
    var owner: String?
    var code: String?
    var matches: Bool?

    enum CodingKeys: String, CodingKey {
        case op, uuid, parent, name, id, changes, undo, target, emails, attempt, owner, code, matches
        case expiresIn = "expires_in"
        case oneTime = "one_time"
        case linkID = "link_id"
        case accountID = "account_id"
        case teamID = "team_id"
    }
}

extension MacCore {
    public func folders() async throws -> FolderTree {
        try await sharingCall(SharingRequest(op: "folders"))
    }

    public func createFolder(name: String, parent: String?) async throws -> String {
        let reply: FolderCreated = try await sharingCall(SharingRequest(op: "folder_create", parent: parent, name: name))
        return reply.uuid
    }

    public func renameFolder(_ uuid: String, name: String) async throws {
        let _: EmptyResult = try await sharingCall(SharingRequest(op: "folder_rename", uuid: uuid, name: name))
    }

    public func moveFolder(_ uuid: String, to parent: String?) async throws {
        let _: EmptyResult = try await sharingCall(SharingRequest(op: "folder_move", uuid: uuid, parent: parent))
    }

    public func deleteFolder(_ uuid: String) async throws -> Int {
        let reply: FolderDeleted = try await sharingCall(SharingRequest(op: "folder_delete", uuid: uuid))
        return reply.moved
    }

    public func itemFolders(_ id: Int64) async throws -> [ItemFolder] {
        let reply: ItemFolders = try await sharingCall(SharingRequest(op: "item_folders", id: id))
        return reply.folders
    }

    public func changeItemFolders(_ changes: [FolderChange]) async throws -> FolderChanges {
        try await sharingCall(SharingRequest(op: "folder_items_change", changes: changes))
    }

    public func undoFolderChange(_ id: UInt64) async throws {
        let _: EmptyResult = try await sharingCall(SharingRequest(op: "folder_undo", undo: id))
    }

    public func links(target: LinkTarget? = nil) async throws -> LinksSnapshot {
        try await sharingCall(SharingRequest(op: "links", target: target))
    }

    public func refreshLinks() async throws {
        let _: LinksRefresh = try await sharingCall(SharingRequest(op: "links_refresh"))
    }

    public func createLink(target: LinkTarget, options: LinkOptions) async throws -> LinkAttempt {
        try await sharingCall(SharingRequest(
            op: "link_create", target: target, expiresIn: options.expiry.rawValue,
            oneTime: options.oneTime, emails: options.emails
        ))
    }

    public func retryLink(_ attempt: UInt64) async throws -> LinkAttempt {
        try await sharingCall(SharingRequest(op: "link_retry", attempt: attempt))
    }

    public func cancelLink(_ attempt: UInt64) async throws {
        let _: EmptyResult = try await sharingCall(SharingRequest(op: "link_cancel", attempt: attempt))
    }

    public func revokeLink(uuid: String) async throws -> LinkAttempt {
        try await sharingCall(SharingRequest(op: "link_revoke", uuid: uuid))
    }

    public func revokeLink(linkID: String) async throws -> LinkAttempt {
        try await sharingCall(SharingRequest(op: "link_revoke", linkID: linkID))
    }

    public func linkAttempt(_ attempt: UInt64) async throws -> LinkAttempt {
        try await sharingCall(SharingRequest(op: "link_attempt", attempt: attempt))
    }

    public func copyLink(_ uuid: String) async throws -> LinkCopied {
        try await sharingCall(SharingRequest(op: "link_copy", uuid: uuid))
    }

    /// Who has synced access to the open vault, from what this Mac holds. It asks Connect nothing.
    public func people() async throws -> VaultPeople {
        try await sharingCall(SharingRequest(op: "people"))
    }

    /// Read the lists of the people at Connect. A `connect` event follows.
    public func refreshPeople() async throws {
        let _: EmptyResult = try await sharingCall(SharingRequest(op: "people_refresh"))
    }

    public func shareVault(with accountID: String) async throws -> PeopleStep {
        try await sharingCall(SharingRequest(op: "people_share", accountID: accountID))
    }

    public func stopSharingVault(with accountID: String) async throws -> PeopleStep {
        try await sharingCall(SharingRequest(op: "people_stop", accountID: accountID))
    }

    public func acceptShareCode(_ code: String) async throws -> PeopleStep {
        try await sharingCall(SharingRequest(op: "people_accept", code: code))
    }

    public func joinVault(_ offer: VaultOffer) async throws -> PeopleStep {
        try await sharingCall(SharingRequest(op: "people_join", teamID: offer.teamID, owner: offer.owner))
    }

    public func confirmWords(_ attempt: UInt64, matches: Bool) async throws {
        let _: EmptyResult = try await sharingCall(
            SharingRequest(op: "people_confirm", attempt: attempt, matches: matches)
        )
    }

    public func cancelPeopleStep(_ attempt: UInt64) async throws {
        let _: EmptyResult = try await sharingCall(SharingRequest(op: "people_cancel", attempt: attempt))
    }

    public func copyShareCode(_ attempt: UInt64) async throws -> LinkCopied {
        try await sharingCall(SharingRequest(op: "people_code_copy", attempt: attempt))
    }

    func items(query: String, kind: CredentialKind?, folder: FolderFilter?, generation: UInt64) async throws -> [ItemSummary] {
        let reply: ItemList = try await CoreRequestBytes.$discardQueuedOnCancellation.withValue(true) {
            try await send(FolderItemsRequest(query: query, kind: kind, folder: folder?.uuid, searchGeneration: generation))
        }
        return reply.items
    }

    private func sharingCall<Reply: Decodable & Sendable>(_ request: SharingRequest) async throws -> Reply {
        let encoded = try JSONEncoder().encode(request)
        let raw = try await call(raw: CoreRequestBytes(Array(encoded) + [0]))
        let envelope = try JSONDecoder().decode(CoreEnvelope<Reply>.self, from: Data(raw.utf8))
        if envelope.ok, let result = envelope.result { return result }
        if let error = envelope.error { throw SharingFailure(code: error.code, message: error.message) }
        throw SharingFailure(code: "internal", message: "Invalid sharing response.")
    }
}

struct FolderItemsRequest: Codable, Sendable {
    var op = "items"
    let query: String
    let kind: CredentialKind?
    let folder: String?
    let searchGeneration: UInt64?

    enum CodingKeys: String, CodingKey {
        case op, query, kind, folder
        case searchGeneration = "search_generation"
    }
}
