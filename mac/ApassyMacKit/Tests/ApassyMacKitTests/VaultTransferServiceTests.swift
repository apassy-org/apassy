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
    await until { service.ownerCheck != nil }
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
    await until { service.ownerCheck != nil }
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
    await until { await core.confirmed.count == 1 }
    for _ in 0..<20 { await Task.yield() }
    #expect(service.ownerCheck == nil)
    await service.cancel()
    await #expect(throws: VaultTransferError.cancelled) { try await move.value }
}

@MainActor
private func makeService(_ transport: TransferTransport) -> VaultTransferService {
    VaultTransferService(core: MacCore(transport: transport)) { try? await Task.sleep(for: .milliseconds(1)) }
}

@MainActor
private func until(_ condition: @MainActor () async -> Bool) async {
    for _ in 0..<2000 {
        if await condition() { return }
        try? await Task.sleep(for: .milliseconds(1))
    }
    Issue.record("The state did not come")
}

/// The attempt of the bridge, without vaults.
private actor TransferTransport: CoreTransport {
    private struct Call: Decodable {
        let op: String
        let digest: String?
        let outcome: String?
    }

    nonisolated let events: AsyncStream<String> = AsyncStream { $0.finish() }
    nonisolated let ownerChecks: AsyncStream<String>
    private let checks: AsyncStream<String>.Continuation
    private let warning: String
    private let checkAttempt: UInt64
    private var state = "preparing"
    private var lost = false
    private(set) var confirmed: [String] = []

    init(warning: String = #"{"code":"same_title","count":1}"#, checkAttempt: UInt64 = 1) {
        self.warning = warning
        self.checkAttempt = checkAttempt
        (ownerChecks, checks) = AsyncStream.makeStream()
    }

    func loseReplies() { lost = true }

    func finishOwnerCheck(_ request: CoreRequestBytes) async throws -> String { try await call(request) }

    func call(_ request: CoreRequestBytes) async throws -> String {
        let call = try request.consume { try JSONDecoder().decode(Call.self, from: Data($0.dropLast())) }
        if lost { throw CoreError.transportFailed("synthetic") }
        switch call.op {
        case "multi_vault_transfer_prepare": state = "preparing"
        case "multi_vault_transfer_attempt": if state == "preparing" { state = "ready" }
        case "multi_vault_transfer_confirm":
            confirmed.append(call.digest ?? "")
            state = "checking"
            checks.yield("""
            {"type":"check","check_id":"check-1","attempt":\(checkAttempt),"subject":"transfer","question":null,\
            "item":null,"method":"touch_id","title":"Move a credential to another vault","reason":"move",\
            "fresh":true,"allow_passphrase":true,"error":null}
            """)
        case "multi_vault_transfer_cancel": if state != "done" { state = "cancelled" }
        case "owner_check_finish":
            if call.outcome == "passed" { state = "done" }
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
        case "ready": #"{"attempt":1,"state":"ready","expires_in":300,"preview":\#(preview)}"#
        case "done": #"{"attempt":1,"state":"done","outcome":{"state":"moved","item_id":7,"uuid":"synthetic"}}"#
        case "cancelled": #"{"attempt":1,"state":"failed","error":{"code":"cancelled","message":"Stopped."}}"#
        default: #"{"attempt":1,"state":"\#(state)"}"#
        }
    }
}
