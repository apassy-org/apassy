import Foundation
import Testing
@testable import ApassyMacKit

/// Records the fence of each request. A `session` read can wait until the test lets it go.
private actor FenceTransport: CoreTransport {
    nonisolated let events = AsyncStream<String> { $0.finish() }
    private(set) var fences: [String: String?] = [:]
    private var unlockID: String? = "a1"
    private var holdsNextSession = false
    private var held: CheckedContinuation<Void, Never>?

    func setUnlock(_ id: String?) { unlockID = id }
    func holdNextSession() { holdsNextSession = true }
    var isHolding: Bool { held != nil }
    func release() {
        held?.resume()
        held = nil
    }

    func call(_ request: CoreRequestBytes) async throws -> String {
        let op = request.operationName ?? ""
        fences[op] = VaultFence.unlockID
        guard op == "session" || op == "lock" else { return #"{"ok":true,"result":{}}"# }
        let id = unlockID.map { #""\#($0)""# } ?? "null"
        let state = unlockID == nil ? "locked" : "unlocked"
        if op == "session", holdsNextSession {
            holdsNextSession = false
            await withCheckedContinuation { held = $0 }
        }
        return #"{"ok":true,"result":{"state":"\#(state)","vault":null,"touch_id_unlock":false,"unlock_id":\#(id)}}"#
    }
}

@Test func aWriteCarriesTheLastUnlockThatTheAppRead() async throws {
    let transport = FenceTransport()
    let core = MacCore(transport: transport)
    try await core.itemArchive(id: 1, revision: 1)
    #expect(await transport.fences["item_archive"] == .some(nil))

    _ = try await core.session()
    // The core changed the active vault, and the app did not read the new session yet.
    await transport.setUnlock("b2")
    try await core.itemArchive(id: 1, revision: 1)
    #expect(await transport.fences["item_archive"] == "a1")

    _ = try await core.session()
    try await core.itemArchive(id: 1, revision: 1)
    #expect(await transport.fences["item_archive"] == "b2")
}

@Test func aLockKeepsTheFenceOfTheEarlierUnlock() async throws {
    let transport = FenceTransport()
    let core = MacCore(transport: transport)
    _ = try await core.session()
    await transport.setUnlock(nil)
    _ = try await core.lock()
    #expect(await core.activeUnlockID == "a1")
}

@Test func anOlderSessionReplyDoesNotBringTheEarlierUnlockBack() async throws {
    let transport = FenceTransport()
    let core = MacCore(transport: transport)
    await transport.holdNextSession()
    let old = Task { try await core.session() }
    while !(await transport.isHolding) { await Task.yield() }

    await transport.setUnlock("b2")
    _ = try await core.session()
    await transport.release()
    _ = try await old.value
    #expect(await core.activeUnlockID == "b2")
}

@Test func aViewCanKeepTheUnlockOfItsRecord() async throws {
    let transport = FenceTransport()
    let core = MacCore(transport: transport)
    _ = try await core.session()
    let opened = await core.activeUnlockID
    await transport.setUnlock("b2")
    _ = try await core.session()
    try await VaultFence.$unlockID.withValue(opened) {
        try await core.itemArchive(id: 1, revision: 1)
    }
    #expect(await transport.fences["item_archive"] == "a1")
}
