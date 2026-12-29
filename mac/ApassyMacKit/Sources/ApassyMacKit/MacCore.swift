import Foundation

public struct CoreEvent: Codable, Sendable {
    public let topics: [String]
}

/// The unlock of the active vault that a request is made for (`unlock_id` of `session`).
///
/// A request can wait in a queue while the active vault changes, and another vault can have a
/// credential with the same ID and revision. The transport reads this value before it queues the
/// request, and the core refuses a write with `changed` after that unlock ended.
///
/// `MacCore` sets it to the last unlock that it read. A view that stays open during a switch, such
/// as an editor, keeps `MacCore.activeUnlockID` from the time it read its record and sets it around the save.
public enum VaultFence {
    @TaskLocal public static var unlockID: String?
}

public protocol CoreTransport: Sendable {
    /// One consumer reads this stream. The C callback must copy the string,
    /// yield the copy to the continuation, and return immediately.
    /// The callback must never call `apassy_mac_call`.
    var events: AsyncStream<String> { get }

    var ownerChecks: AsyncStream<String> { get }

    func call(_ request: CoreRequestBytes) async throws -> String
    func finishOwnerCheck(_ request: CoreRequestBytes) async throws -> String
    func callSecret(_ request: CoreRequestBytes) async throws -> SecretReply
    func prepareToClose() async
    func closeForTermination() async
}

public extension CoreTransport {
    func prepareToClose() async {}
    func closeForTermination() async {}

    func callSecret(_ request: CoreRequestBytes) async throws -> SecretReply {
        throw CoreError.unavailable
    }

    var ownerChecks: AsyncStream<String> { AsyncStream { $0.finish() } }

    func finishOwnerCheck(_ request: CoreRequestBytes) async throws -> String {
        try await call(request)
    }
}

public struct CoreError: Error, Equatable, Sendable {
    enum Kind: Equatable, Sendable {
        case invalidInput, noVault, locked, wrongPassphrase, notFound, exists
        case notWaiting, changed, busy, notOffered, syncedCopy, remoteSyncFailed
        case cancelled, unavailable, needsPassphrase, transportFailed(String), `internal`(String)
    }

    let kind: Kind
    let message: String?

    private init(_ kind: Kind, message: String? = nil) {
        self.kind = kind
        self.message = message
    }

    public static let invalidInput = Self(.invalidInput)
    public static let noVault = Self(.noVault)
    public static let locked = Self(.locked)
    public static let wrongPassphrase = Self(.wrongPassphrase)
    public static let notFound = Self(.notFound)
    public static let exists = Self(.exists)
    public static let notWaiting = Self(.notWaiting)
    public static let changed = Self(.changed)
    public static let remoteSyncFailed = Self(.remoteSyncFailed)
    public static let busy = Self(.busy)
    public static let notOffered = Self(.notOffered)
    /// `vault_open` refused the file: it is a synced copy, which opens through Use a Vault from Another Mac.
    public static let syncedCopy = Self(.syncedCopy)
    public static let cancelled = Self(.cancelled)
    public static let unavailable = Self(.unavailable)
    public static let needsPassphrase = Self(.needsPassphrase)
    public static func transportFailed(_ detail: String) -> Self { Self(.transportFailed(detail)) }
    public static func `internal`(_ detail: String) -> Self { Self(.internal(detail)) }

    public static func == (lhs: Self, rhs: Self) -> Bool { lhs.kind == rhs.kind }

    public static func ~= (pattern: Self, error: any Error) -> Bool { pattern == error as? Self }

    func reported(_ message: String) -> Self {
        let text = message.trimmingCharacters(in: .whitespacesAndNewlines)
        // The FFI contract excludes secrets. Keep blanks, status tokens, and
        // multiline diagnostics out of the UI.
        guard let last = text.last, ".!?".contains(last),
              text.rangeOfCharacter(from: .controlCharacters) == nil else { return self }
        return Self(kind, message: text)
    }

    public var userMessage: String {
        if let message { return message }
        return switch kind {
        case .invalidInput: "Check the information and try again."
        case .noVault: "Open a vault first."
        case .locked: "Unlock the vault."
        case .wrongPassphrase: "The passphrase is incorrect."
        case .notFound: "The vault or credential does not exist."
        case .exists: "A vault with that name already exists."
        case .cancelled: "The operation stopped."
        case .unavailable: "This operation is not available."
        case .transportFailed: "The Apassy core is unavailable."
        case .needsPassphrase: "Enter your passphrase to unlock the vault."
        case .notWaiting: "The request ended."
        case .changed: "The request changed."
        case .remoteSyncFailed: "Saved, but the node could not update."
        case .busy: "An owner check is active."
        case .notOffered: "This answer is not available."
        case .syncedCopy: "Use a Vault from Another Mac to open this synced copy."
        case .internal: "Apassy could not complete the operation."
        }
    }
}

struct CoreRequest: Codable, Sendable {
    enum ID: Codable, Sendable {
        case item(Int64)
        case question(UInt64)

        var item: Int64? {
            switch self {
            case .item(let value): value
            case .question(let value): Int64(exactly: value)
            }
        }

        var question: UInt64? {
            switch self {
            case .item(let value): UInt64(exactly: value)
            case .question(let value): value
            }
        }

        init(from decoder: any Decoder) throws {
            let field = try decoder.singleValueContainer()
            if let value = try? field.decode(UInt64.self) {
                self = .question(value)
            } else {
                self = .item(try field.decode(Int64.self))
            }
        }

        func encode(to encoder: any Encoder) throws {
            var field = encoder.singleValueContainer()
            switch self {
            case .item(let value): try field.encode(value)
            case .question(let value): try field.encode(value)
            }
        }
    }

    let op: String
    var path: String? = nil
    var name: String? = nil
    var passphrase: String? = nil
    var touchID: Bool? = nil
    var query: String? = nil
    var kind: CredentialKind? = nil
    var id: ID? = nil
    var view: String? = nil
    var answer: QuestionAnswer? = nil
    var scope: AnswerScope? = nil
    var auto: Bool? = nil
    var checkID: String? = nil
    var outcome: OwnerCheckOutcome? = nil

    enum CodingKeys: String, CodingKey {
        case op, path, name, passphrase, query, kind, id, view, answer, scope, auto, outcome
        case checkID = "check_id"
        case touchID = "touch_id"
    }

    func encode(to encoder: any Encoder) throws {
        var fields = encoder.container(keyedBy: CodingKeys.self)
        try fields.encode(op, forKey: .op)
        try fields.encodeIfPresent(path, forKey: .path)
        try fields.encodeIfPresent(name, forKey: .name)
        try fields.encodeIfPresent(touchID, forKey: .touchID)
        try fields.encodeIfPresent(query, forKey: .query)
        if op == "items" { try fields.encode(kind, forKey: .kind) }
        try fields.encodeIfPresent(id, forKey: .id)
        try fields.encodeIfPresent(view, forKey: .view)
        try fields.encodeIfPresent(answer, forKey: .answer)
        try fields.encodeIfPresent(scope, forKey: .scope)
        try fields.encodeIfPresent(auto, forKey: .auto)
        try fields.encodeIfPresent(checkID, forKey: .checkID)
        try fields.encodeIfPresent(outcome, forKey: .outcome)
    }
}

struct CoreFailure: Codable {
    let code: String
    let message: String

    var error: CoreError {
        let mapped: CoreError = switch code {
        case "invalid_input": .invalidInput
        case "no_vault": .noVault
        case "locked": .locked
        case "wrong_passphrase": .wrongPassphrase
        case "not_found": .notFound
        case "exists": .exists
        case "cancelled": .cancelled
        case "unavailable": .unavailable
        case "needs_passphrase": .needsPassphrase
        case "not_waiting": .notWaiting
        case "changed": .changed
        case "sync_failed": .remoteSyncFailed
        case "busy": .busy
        case "not_offered": .notOffered
        case "synced_copy": .syncedCopy
        default: .internal(message)
        }
        return mapped.reported(message)
    }
}

struct CoreEnvelope<Result> {
    let ok: Bool
    let result: Result?
    let error: CoreFailure?
}

extension CoreEnvelope: Encodable where Result: Encodable {}
extension CoreEnvelope: Decodable where Result: Decodable {}

private struct SessionUnlock: Decodable {
    let unlockID: String?

    enum CodingKeys: String, CodingKey {
        case unlockID = "unlock_id"
    }
}

struct EmptyResult: Codable {}
struct ItemList: Codable {
    let items: [ItemSummary]
}

public actor MacCore {
    private let transport: any CoreTransport
    private let ownerCheckBroadcast: OwnerCheckBroadcast
    /// The unlock of the active vault in the last session reply. It stays after a lock and during a
    /// switch, so a write from before is refused instead of sent without a fence.
    public private(set) var activeUnlockID: String?
    private var lastSend: UInt64 = 0
    private var lastSessionRead: UInt64 = 0

    public nonisolated var events: AsyncStream<String> { transport.events }
    public nonisolated var ownerChecks: AsyncStream<String> { ownerCheckBroadcast.subscribe() }

    public init(transport: any CoreTransport) {
        self.transport = transport
        ownerCheckBroadcast = OwnerCheckBroadcast(source: transport.ownerChecks)
    }

    func shutdown() async {
        await transport.prepareToClose()
        await transport.closeForTermination()
    }

    public func send<Req: Encodable & Sendable, Res: Decodable & Sendable>(_ request: Req) async throws -> Res {
        try await send(request, passphrase: nil, changesSession: false, ownerCheck: false)
    }

    /// Send an erasable request and get a reply that contains no secret values.
    func call(raw request: CoreRequestBytes) async throws -> String {
        try await exchange(request, changesSession: false, ownerCheck: false)
    }

    public func callSecret(_ request: CoreRequestBytes) async throws -> SecretReply {
        do {
            try Task.checkCancellation()
            let reply = try await transport.callSecret(request)
            try Task.checkCancellation()
            return reply
        } catch is CancellationError {
            throw CoreError.cancelled
        }
    }

    public func info() async throws -> CoreInfo {
        try await call(CoreRequest(op: "info"))
    }

    public func vaults() async throws -> VaultList {
        try await call(CoreRequest(op: "vaults"))
    }

    public func session() async throws -> Session {
        try await call(CoreRequest(op: "session"))
    }

    public func vaultOpen(path: String) async throws -> Session {
        try await call(CoreRequest(op: "vault_open", path: path), changesSession: true)
    }

    public func vaultCreate(name: String, passphrase: VaultPassphrase, touchID: Bool) async throws -> Session {
        try await call(CoreRequest(op: "vault_create", name: name, touchID: touchID), passphrase: passphrase, changesSession: true)
    }

    public func unlock(passphrase: VaultPassphrase) async throws -> Session {
        try await call(CoreRequest(op: "unlock"), passphrase: passphrase, changesSession: true)
    }

    public func unlockTouchID() async throws -> Session {
        try await call(CoreRequest(op: "unlock_touch_id"), changesSession: true)
    }

    public func lock() async throws -> Session {
        try await call(CoreRequest(op: "lock"), changesSession: true)
    }

    public func activity() async throws {
        let _: EmptyResult = try await call(CoreRequest(op: "activity"))
    }

    /// Tells the core whether the main window or Settings is on screen. The core works without it.
    public func setWindowVisible(_ visible: Bool) async throws {
        let _: EmptyResult = try await send(
            WindowVisibilityRequest(visible: visible), passphrase: nil, changesSession: false, ownerCheck: false
        )
    }

    public func items(query: String = "", kind: CredentialKind? = nil) async throws -> [ItemSummary] {
        let result: ItemList = try await call(CoreRequest(op: "items", query: query, kind: kind))
        return result.items
    }

    public func item(id: Int64) async throws -> ItemDetails {
        try await call(CoreRequest(op: "item", id: .item(id)))
    }

    public func questions() async throws -> QuestionSnapshot {
        try await call(CoreRequest(op: "questions"))
    }

    public func questionAnswer(
        _ question: Question, answer: QuestionAnswer, scope: AnswerScope? = nil, auto: Bool? = nil
    ) async throws -> QuestionAnswerReply {
        try await call(CoreRequest(
            op: "question_answer", id: .question(question.id), view: question.view,
            answer: answer, scope: scope, auto: auto
        ))
    }

    public func questionLater() async throws {
        let _: EmptyResult = try await call(CoreRequest(op: "question_later"))
    }

    public func ownerCheckFinish(
        _ id: String, outcome: OwnerCheckOutcome, passphrase: VaultPassphrase? = nil
    ) async throws {
        let _: EmptyResult = try await call(
            CoreRequest(op: "owner_check_finish", checkID: id, outcome: outcome), passphrase: passphrase
        )
    }

    private func call<Result: Decodable>(
        _ request: CoreRequest, passphrase: VaultPassphrase? = nil, changesSession: Bool = false
    ) async throws -> Result {
        try await send(
            request, passphrase: passphrase, changesSession: changesSession,
            ownerCheck: request.op == "owner_check_finish"
        )
    }

    func send<Request: Encodable, Result: Decodable>(
        _ request: Request, passphrase: VaultPassphrase?, changesSession: Bool, ownerCheck: Bool
    ) async throws -> Result {
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        let data = try encoder.encode(request)
        if Task.isCancelled { throw CoreError.cancelled }
        let bytes = try passphrase?.append(to: data) ?? CoreRequestBytes(Array(data) + [0])
        lastSend += 1
        let started = lastSend
        let reply = try await exchange(bytes, changesSession: changesSession, ownerCheck: ownerCheck)

        let envelope: CoreEnvelope<Result>
        do {
            envelope = try JSONDecoder().decode(CoreEnvelope<Result>.self, from: Data(reply.utf8))
        } catch {
            throw CoreError.internal("Invalid core response.")
        }
        if envelope.ok, let result = envelope.result {
            if Result.self == Session.self {
                noteSession(reply, started: started, changesSession: changesSession)
            }
            return result
        }
        if !envelope.ok, let error = envelope.error { throw error.error }
        throw CoreError.internal("Incomplete core response.")
    }

    /// Replies can arrive in another order than their requests. A read that started before the last
    /// accepted one is old. A change is always newer than the reads that started before it ended.
    private func noteSession(_ reply: String, started: UInt64, changesSession: Bool) {
        guard changesSession || started > lastSessionRead else { return }
        lastSessionRead = changesSession ? lastSend : started
        let session = try? JSONDecoder().decode(CoreEnvelope<SessionUnlock>.self, from: Data(reply.utf8))
        if let unlockID = session?.result?.unlockID { activeUnlockID = unlockID }
    }

    private func exchange(
        _ request: CoreRequestBytes, changesSession: Bool, ownerCheck: Bool
    ) async throws -> String {
        let reply: String
        do {
            try Task.checkCancellation()
            if ownerCheck {
                reply = try await transport.finishOwnerCheck(request)
            } else {
                reply = try await VaultFence.$unlockID.withValue(VaultFence.unlockID ?? activeUnlockID) {
                    try await transport.call(request)
                }
            }
            if !changesSession { try Task.checkCancellation() }
        } catch is CancellationError {
            throw CoreError.cancelled
        } catch CoreError.cancelled {
            throw CoreError.cancelled
        } catch {
            if let coreError = error as? CoreError, case .transportFailed = coreError.kind {
                throw coreError
            }
            throw CoreError.transportFailed(error.localizedDescription)
        }
        return reply
    }
}

private struct WindowVisibilityRequest: Encodable {
    let op = "window_visibility"
    let visible: Bool
}
