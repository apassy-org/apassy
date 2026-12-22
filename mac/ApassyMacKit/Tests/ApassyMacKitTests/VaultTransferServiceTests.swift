import Foundation
import Testing
@testable import ApassyMacKit

private let digest = String(repeating: "a", count: 64)
private let request = VaultTransferRequest(
    source: .init(vault: "personal-id", unlockID: "u1"), destination: .init(vault: "work-id", unlockID: "u2"),
    item: 1, revision: 3, folder: nil
)

@MainActor
@Test func aConfirmedPreviewMovesTheCredentialAfterTheOwnerCheck() async throws {
    let core = TransferTransport()
    let service = makeService(core)
    let preview = try await service.prepare(request)
    #expect(preview.digest == digest)
    #expect(service.phase == .ready)
    #expect(service.expiresAt != nil)

    let move = Task { try await service.confirm(digest: preview.digest) }
    await until("the owner check opens") { service.ownerCheck != nil }
    #expect(service.phase == .checking)
    await service.finishTouch("check-1", outcome: .passed)
    let outcome = try await move.value
    #expect(outcome.state == .moved)
    #expect(service.phase == .idle)
    #expect(service.ownerCheck == nil)
    #expect(await core.confirmed == [digest])
    // This core did not say how the vaults sync.
    #expect(service.syncs.last == VaultTransferSyncs.Report(attempt: 1, sync: .unknown))

    // One preview works once.
    await #expect(throws: VaultTransferError.expired) { try await service.confirm(digest: digest) }
}

@MainActor
@Test func aCancelBeforeTheCommitMovesNothing() async throws {
    let core = TransferTransport()
    let service = makeService(core)
    _ = try await service.prepare(request)
    let move = Task { try await service.confirm(digest: digest) }
    await until("the owner check opens") { service.ownerCheck != nil }
    move.cancel()
    await #expect(throws: VaultTransferError.cancelled) { try await move.value }
    #expect(service.ownerCheck == nil)
    #expect(service.phase == .idle)
    // Nothing was moved, so nothing waits to sync.
    #expect(service.syncs.last == nil)
}

@MainActor
@Test func aLostAnswerAfterTheConfirmationIsNotAFailureWithoutChanges() async throws {
    let core = TransferTransport()
    let service = makeService(core)
    _ = try await service.prepare(request)
    await core.loseReplies()
    do {
        _ = try await service.confirm(digest: digest)
        Issue.record("Expected an error")
    } catch {
        #expect(error == .unconfirmed)
        #expect(error.mayHaveChangedVaults)
    }
    #expect(service.syncs.last?.sync == .unknown)
}

@MainActor
@Test func aPreviewThatTheAppCannotDescribeIsNotOffered() async {
    let core = TransferTransport(warning: #"{"code":"from_the_future"}"#)
    let service = makeService(core)
    await #expect(throws: VaultTransferError.self) { try await service.prepare(request) }
    #expect(service.phase == .idle)
}

@MainActor
@Test func aCheckOfAnotherAttemptIsIgnored() async throws {
    let core = TransferTransport(checkAttempt: 99)
    let service = makeService(core)
    _ = try await service.prepare(request)
    let move = Task { try await service.confirm(digest: digest) }
    await until("the confirmation arrives") { await core.confirmed.count == 1 }
    for _ in 0..<20 { await Task.yield() }
    #expect(service.ownerCheck == nil)
    await service.cancel()
    await #expect(throws: VaultTransferError.cancelled) { try await move.value }
}

@MainActor
@Test func repeatedCancelsInTheOwnerCheckSendOneRequest() async throws {
    let core = TransferTransport()
    let service = makeService(core)
    let dialog = Dialog()
    _ = try await service.prepare(request, for: dialog)
    let move = Task { try await service.confirm(digest: digest) }
    await until("the owner check opens") { service.ownerCheck != nil }

    // The first cancel waits for its answer while the others come.
    await core.hold(.cancel, .request)
    let first = Task { await service.cancel() }
    await until("the first cancel arrives") { await core.count(.cancel) == 1 }
    let second = service.stop(for: dialog)
    #expect(second != nil)
    move.cancel()
    // Only the core can say that the confirmed attempt ended.
    #expect(service.phase == .checking)
    await core.release(.cancel)
    await first.value
    await second?.value
    await #expect(throws: VaultTransferError.cancelled) { try await move.value }
    #expect(service.phase == .idle)
    #expect(await core.cancelled == [1])
}

@MainActor
@Test func aCancelThatDidNotArriveCanBeRepeated() async throws {
    let core = TransferTransport()
    let service = makeService(core)
    _ = try await service.prepare(request)
    let move = Task { try await service.confirm(digest: digest) }
    await until("the owner check opens") { service.ownerCheck != nil }
    await core.loseNext(.cancel)
    await service.cancel()
    #expect(service.phase == .checking)
    #expect(await core.cancelled.isEmpty)
    await service.cancel()
    await #expect(throws: VaultTransferError.cancelled) { try await move.value }
    #expect(await core.cancelled == [1])
}

@MainActor
@Test func aCancelDuringThePreparationDropsAPreviewThatComesLate() async throws {
    let core = TransferTransport()
    let service = makeService(core)
    let dialog = Dialog()
    // The core has the preview, but its answer is still on its way.
    await core.hold(.attempt, .reply)
    let first = Task { try await service.prepare(request, for: dialog) }
    await until("the core has a waiting answer") { await core.waits(.attempt) }
    let stop = service.stop(for: dialog)
    #expect(stop != nil)
    #expect(service.phase == .idle)
    #expect(service.stop(for: dialog) == nil)
    await stop?.value
    await core.release(.attempt)
    await #expect(throws: VaultTransferError.cancelled) { try await first.value }
    #expect(service.phase == .idle)
    #expect(service.expiresAt == nil)
    #expect(await core.cancelled == [1])
}

@MainActor
@Test func aCancelBeforeTheAttemptHasANumberDoesNotStopTheNextOne() async throws {
    let core = TransferTransport()
    let service = makeService(core)
    let dialog = Dialog()
    await core.hold(.prepare, .reply)
    let first = Task { try await service.prepare(request, for: dialog) }
    await until("the core has a waiting answer") { await core.waits(.prepare) }
    #expect(service.stop(for: dialog) == nil)
    #expect(service.phase == .idle)

    await core.letNextPass(.prepare)
    let next = Dialog()
    _ = try await service.prepare(request, for: next)
    // The first attempt gets its number, and its cancel, while the next preview is open.
    await core.release(.prepare)
    await #expect(throws: VaultTransferError.cancelled) { try await first.value }
    await until("the first attempt is cancelled") { await core.cancelled == [1] }
    #expect(service.stop(for: dialog) == nil)
    #expect(service.phase == .ready)
    try await finishMove(service, core)
    #expect(await core.cancelled == [1])
}

@MainActor
@Test func aCancelThatArrivesLateDoesNotStopTheNextAttempt() async throws {
    let core = TransferTransport()
    let service = makeService(core)
    let dialog = Dialog()
    _ = try await service.prepare(request, for: dialog)
    await core.hold(.cancel, .request)
    let stop = service.stop(for: dialog)
    await until("the cancel is on its way") { await core.waits(.cancel) }
    // The same dialog can prepare again.
    _ = try await service.prepare(request, for: dialog)
    await core.release(.cancel)
    await stop?.value
    #expect(service.phase == .ready)
    try await finishMove(service, core)
    #expect(await core.cancelled == [1])
}

@MainActor
@Test func aCancelDuringTheCommitKeepsTheResult() async throws {
    let core = TransferTransport(holdsCommit: true)
    let service = makeService(core)
    let dialog = Dialog()
    _ = try await service.prepare(request, for: dialog)
    let move = Task { try await service.confirm(digest: digest) }
    await until("the owner check opens") { service.ownerCheck != nil }
    await service.finishTouch("check-1", outcome: .passed)
    await until("the commit runs") { service.phase == .moving }
    #expect(service.stop(for: dialog) == nil)
    await service.cancel()
    move.cancel()
    #expect(service.phase == .moving)
    await core.finishCommit()
    #expect(try await move.value.state == .moved)
    #expect(service.phase == .idle)
    #expect(await core.cancelled.isEmpty)
}

@MainActor
@Test func aCancelThatMeetsTheCommitKeepsTheResult() async throws {
    let core = TransferTransport(holdsCommit: true)
    let service = makeService(core)
    let dialog = Dialog()
    _ = try await service.prepare(request, for: dialog)
    let move = Task { try await service.confirm(digest: digest) }
    await until("the owner check opens") { service.ownerCheck != nil }
    // The commit starts, but the app does not know that yet.
    await core.hold(.attempt, .request)
    await service.finishTouch("check-1", outcome: .passed)
    #expect(service.phase == .checking)
    await service.stop(for: dialog)?.value
    #expect(service.phase == .checking)
    await core.finishCommit()
    await core.release(.attempt)
    #expect(try await move.value.state == .moved)
    #expect(service.phase == .idle)
    #expect(service.syncs.last?.attempt == 1)
    #expect(await core.cancelled == [1])
}

/// Stands for the dialog that prepared an attempt.
@MainActor
private final class Dialog {}

/// Confirm the open preview, and pass the owner check.
@MainActor
private func finishMove(_ service: VaultTransferService, _ core: TransferTransport) async throws {
    let move = Task { try await service.confirm(digest: digest) }
    await until("the owner check opens") { service.ownerCheck != nil }
    await service.finishTouch("check-1", outcome: .passed)
    #expect(try await move.value.state == .moved)
}

@MainActor
private func makeService(_ transport: TransferTransport) -> VaultTransferService {
    VaultTransferService(core: MacCore(transport: transport)) { try? await Task.sleep(for: .milliseconds(1)) }
}

@MainActor
private func until(
    _ expected: String, sourceLocation: SourceLocation = #_sourceLocation, _ condition: @MainActor () async -> Bool
) async {
    for _ in 0..<2000 {
        if await condition() { return }
        try? await Task.sleep(for: .milliseconds(1))
    }
    Issue.record("Timeout before: \(expected)", sourceLocation: sourceLocation)
}

/// The attempt of the bridge, without vaults.
private actor TransferTransport: CoreTransport {
    private struct Call: Decodable {
        let op: String
        let attempt: UInt64?
        let digest: String?
        let outcome: String?
    }

    enum Operation: String {
        case prepare = "multi_vault_transfer_prepare"
        case attempt = "multi_vault_transfer_attempt"
        case cancel = "multi_vault_transfer_cancel"
    }

    /// Where a held call waits: before the core sees it, or with the answer ready.
    enum Point { case request, reply }

    nonisolated let events: AsyncStream<String> = AsyncStream { $0.finish() }
    nonisolated let ownerChecks: AsyncStream<String>
    private let checks: AsyncStream<String>.Continuation
    private let warning: String
    private let checkAttempt: UInt64?
    private let holdsCommit: Bool
    private var number: UInt64 = 0
    private var state = "preparing"
    private var lost = false
    private var lostOnce: Set<String> = []
    private var holds: [String: Point] = [:]
    private var waiting: [String: [CheckedContinuation<Void, Never>]] = [:]
    private var received: [String] = []
    private(set) var confirmed: [String] = []
    /// The attempt of each cancel that the core got.
    private(set) var cancelled: [UInt64] = []

    /// Without `checkAttempt` the owner check names the current attempt.
    init(
        warning: String = #"{"code":"same_title","count":1}"#, checkAttempt: UInt64? = nil, holdsCommit: Bool = false
    ) {
        self.warning = warning
        self.checkAttempt = checkAttempt
        self.holdsCommit = holdsCommit
        (ownerChecks, checks) = AsyncStream.makeStream()
    }

    func loseReplies() { lost = true }
    func loseNext(_ op: Operation) { lostOnce.insert(op.rawValue) }
    func finishCommit() { state = "done" }

    func hold(_ op: Operation, _ point: Point) { holds[op.rawValue] = point }
    func waits(_ op: Operation) -> Bool { waiting[op.rawValue]?.isEmpty == false }
    func count(_ op: Operation) -> Int { received.count { $0 == op.rawValue } }

    /// Later calls do not wait. The held ones still do.
    func letNextPass(_ op: Operation) { holds[op.rawValue] = nil }

    func release(_ op: Operation) {
        holds[op.rawValue] = nil
        for call in waiting.removeValue(forKey: op.rawValue) ?? [] { call.resume() }
    }

    private func pause(_ op: String, at point: Point) async {
        guard holds[op] == point else { return }
        await withCheckedContinuation { waiting[op, default: []].append($0) }
    }

    func finishOwnerCheck(_ request: CoreRequestBytes) async throws -> String { try await call(request) }

    func call(_ request: CoreRequestBytes) async throws -> String {
        let call = try request.consume { try JSONDecoder().decode(Call.self, from: Data($0.dropLast())) }
        received.append(call.op)
        if lost || lostOnce.remove(call.op) != nil { throw CoreError.transportFailed("synthetic") }
        await pause(call.op, at: .request)
        let reply = try answer(call)
        await pause(call.op, at: .reply)
        return reply
    }

    private func answer(_ call: Call) throws -> String {
        switch call.op {
        case "multi_vault_transfer_prepare":
            number += 1
            state = "preparing"
        case "multi_vault_transfer_attempt": if state == "preparing" { state = "ready" }
        case "multi_vault_transfer_confirm":
            confirmed.append(call.digest ?? "")
            state = "checking"
            checks.yield("""
            {"type":"check","check_id":"check-1","attempt":\(checkAttempt ?? number),"subject":"transfer","question":null,\
            "item":null,"method":"touch_id","title":"Move a credential to another vault","reason":"move",\
            "fresh":true,"allow_passphrase":true,"error":null}
            """)
        case "multi_vault_transfer_cancel":
            cancelled.append(call.attempt ?? 0)
            // The core refuses the number of an earlier attempt, and does not stop a commit.
            guard call.attempt == number else {
                return #"{"ok":false,"error":{"code":"not_found","message":"This transfer ended."}}"#
            }
            if state != "done", state != "moving" { state = "cancelled" }
        case "owner_check_finish":
            if call.outcome == "passed" { state = holdsCommit ? "moving" : "done" }
            return #"{"ok":true,"result":{}}"#
        default: throw CoreError.unavailable
        }
        return #"{"ok":true,"result":\#(view)}"#
    }

    private var view: String {
        let preview = """
        {"digest":"\(digest)","item_id":1,"title":"Mail","kind":"login","revision":3,"fields":[],\
        "has_passkey":false,"archived":false,"always_ask":false,"folder":null,"folder_path":[],\
        "access":{"gains":[],"keeps":[],"loses":[]},"warnings":[\(warning)],"finishes_earlier":false}
        """
        return switch state {
        case "ready": #"{"attempt":\#(number),"state":"ready","expires_in":300,"preview":\#(preview)}"#
        case "done": #"{"attempt":\#(number),"state":"done","outcome":{"state":"moved","item_id":7,"uuid":"synthetic"}}"#
        case "cancelled": #"{"attempt":\#(number),"state":"failed","error":{"code":"cancelled","message":"Stopped."}}"#
        default: #"{"attempt":\#(number),"state":"\#(state)"}"#
        }
    }
}
