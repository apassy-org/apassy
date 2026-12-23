import Foundation
import Synchronization
import Testing
@testable import ApassyMacKit

private let personal = "fake-Personal"
private let work = "fake-Work"

/// The Move dialog with another vault. `VaultTransferServiceTests` has the owner check.
@MainActor
struct MoveTransferTests {
    private struct Fixture {
        let desk: TransferDesk
        let core: MacCore
        let session: SessionModel
        let sharing: SharingModel
        let item: ItemDetails
        let model: MoveItemModel

        func status(_ vault: String) async throws -> VaultStatus {
            try #require(try await core.multiVaultStatus().vaults.first { $0.id == vault })
        }
    }

    /// Item 12 is in no folder.
    private func fixture(_ desk: TransferDesk = TransferDesk()) async throws -> Fixture {
        let transport = await FakeMultiVault.transport(.unlocked)
        await desk.install(in: transport)
        let core = MacCore(transport: transport)
        let session = SessionModel(core: core)
        await session.load()
        await session.multiVault.start()
        let sharing = SharingModel(core: core, session: session)
        let model = MoveItemModel(sharing: sharing, item: 12, vault: session.multiVault.activeVault)
        await model.load()
        return Fixture(
            desk: desk, core: core, session: session, sharing: sharing,
            item: try await core.item(id: 12), model: model
        )
    }

    private func review(_ f: Fixture) async throws {
        await f.model.choose(vault: try await f.status(work))
        await f.model.review()
    }

    @Test func movesTheWholeItemFromNoFolderWithTheRealUnlocksAndRevision() async throws {
        let f = try await fixture()
        #expect(f.sharing.crossVault === f.sharing.transfer)
        #expect(f.model.memberships.isEmpty)
        await f.model.choose(vault: try await f.status(work))
        #expect(f.model.destination == .noFolder)
        #expect(f.model.choices.map(\.title) == ["No folder", "Shared", "Shared / Databases"])
        #expect(f.model.choices.allSatisfy { !$0.isCurrent })
        let folder = try #require(f.model.choices.last)
        f.model.destination = folder.destination
        await f.model.review()
        #expect(f.model.step == .review)
        #expect(f.model.transferPreview != nil)
        #expect(f.model.preview == nil)

        let sent = try #require(f.desk.prepared.first)
        #expect(sent.source.vault == personal)
        #expect(sent.source.unlock_id == (try await f.status(personal)).unlockID)
        #expect(sent.destination.vault == work)
        #expect(sent.destination.unlock_id == (try await f.status(work)).unlockID)
        #expect(sent.item == 12)
        #expect(sent.revision == f.item.revision)
        #expect(sent.folder == folder.destination.uuid)

        #expect(await f.model.commit(undoManager: nil))
        #expect(f.desk.confirmed == [TransferDesk.digest])
        #expect(!f.model.isCommitting)
        #expect(f.model.step == .moved)
        #expect(f.model.sync == .thisMacOnly)
    }

    @Test func aMoveThatWaitsToSyncStaysOnScreenAfterALock() async throws {
        let f = try await fixture(TransferDesk(sync: TransferDesk.waitingSync))
        try await review(f)
        #expect(await f.model.commit(undoManager: nil))
        #expect(f.model.step == .moved)
        #expect(f.model.movedPath == "Work / No folder")
        await f.session.multiVault.lock(work)
        f.model.vaultsChanged(f.session.multiVault.vaults)
        #expect(f.model.step == .moved)
        #expect(f.model.otherVault?.name == "Work")
        #expect(f.model.transferError == nil)
        #expect(!f.model.canReview)
        let syncs = f.sharing.transfer.syncs
        #expect(syncs.waiting.map(\.destination.vault) == [work])
        #expect(syncs.name(of: work) == "Work")
        guard case .reported(let sync) = f.model.sync else {
            Issue.record("Expected the sync of the move")
            return
        }
        #expect(sync.isWaiting)
    }

    @Test func aRemainingSourceGetsANewPreviewThatFinishesTheMove() async throws {
        let f = try await fixture(TransferDesk(results: [.sourceRemains, .moved]))
        try await review(f)
        #expect(await f.model.commit(undoManager: nil) == false)
        #expect(f.model.sourceRemains)
        #expect(f.model.transferPreview?.finishesEarlier == true)
        #expect(!f.model.canGoBack)
        #expect(f.desk.prepared.count == 2)
        #expect(await f.model.commit(undoManager: nil))
        #expect(f.desk.confirmed.count == 2)
    }

    @Test func anUnknownResultIsNotOfferedAgain() async throws {
        let f = try await fixture(TransferDesk(results: [.unconfirmed]))
        try await review(f)
        #expect(await f.model.commit(undoManager: nil) == false)
        #expect(f.model.step == .unconfirmed)
        #expect(f.model.transferError?.mayHaveChangedVaults == true)
        #expect(!f.model.canReview)
        #expect(!f.model.canGoBack)
        #expect(f.model.sync != nil)
    }

    @Test func anExpiredPreviewNeedsANewOne() async throws {
        let f = try await fixture(TransferDesk(expiresIn: 0))
        try await review(f)
        try await until("the preview is gone", f.model.transferPreview == nil, is: true)
        #expect(f.model.transferError == .expired)
        #expect(await f.model.commit(undoManager: nil) == false)
        #expect(f.desk.confirmed.isEmpty)
        #expect(f.model.canReview)
    }

    @Test func closingTheDialogStopsTheTransfer() async throws {
        let f = try await fixture()
        try await review(f)
        f.model.cancel()
        #expect(f.model.transferPreview == nil)
        // The service stops before `cancel` returns, so nothing can send a second cancel.
        #expect(f.sharing.transfer.phase == .idle)
        f.model.cancel()
        await f.sharing.transfer.cancel()
        try await until("the cancelled attempts", f.desk.stopped, is: [1])
        try await until("the phase of the transfer", f.sharing.transfer.phase, is: .idle)
        #expect(f.desk.cancelled == 1)
    }

    @Test func closingADialogDoesNotStopTheTransferOfTheNextOne() async throws {
        let f = try await fixture()
        try await review(f)
        f.model.cancel()

        let next = MoveItemModel(sharing: f.sharing, item: 12, vault: f.session.multiVault.activeVault)
        await next.load()
        await next.choose(vault: try await f.status(work))
        await next.review()
        #expect(next.step == .review)
        // The first dialog disappears late.
        f.model.cancel()
        #expect(f.sharing.transfer.phase == .ready)
        #expect(await next.commit(undoManager: nil))
        #expect(next.step == .moved)
        try await until("the cancelled attempts", f.desk.stopped, is: [1])
    }

    @Test func aDialogWhosePreviewWasReplacedDoesNotStopTheNewOne() async throws {
        let f = try await fixture()
        try await review(f)
        let next = MoveItemModel(sharing: f.sharing, item: 12, vault: f.session.multiVault.activeVault)
        await next.load()
        await next.choose(vault: try await f.status(work))
        await next.review()
        #expect(f.model.transferPreview != nil)
        f.model.cancel()
        #expect(f.sharing.transfer.phase == .ready)
        #expect(await next.commit(undoManager: nil))
        #expect(f.desk.stopped.isEmpty)
    }

    @Test func aLockOfTheOtherVaultEndsTheReview() async throws {
        let f = try await fixture()
        try await review(f)
        await f.session.multiVault.lock(work)
        f.model.vaultsChanged(f.session.multiVault.vaults)
        #expect(f.model.step == .choose)
        #expect(f.model.otherVault == nil)
        #expect(f.model.transferPreview == nil)
        #expect(f.model.transferError != nil)
        #expect(f.sharing.crossVault == nil)
    }

    @Test func aMoveInsideTheVaultStartsNoTransfer() async throws {
        let f = try await fixture()
        let folder = try #require(f.model.choices.last)
        f.model.destination = folder.destination
        await f.model.review()
        #expect(f.model.transferPreview == nil)
        #expect(await f.model.commit(undoManager: nil))
        #expect(try await f.core.itemFolders(12).map(\.uuid) == [folder.destination.uuid])
        #expect(f.desk.prepared.isEmpty)
    }

    @Test func anotherUnlockDoesNotOpenTheItem() async throws {
        let f = try await fixture()
        let other = MoveItemModel(sharing: f.sharing, item: 12, vault: try await f.status(work))
        await other.load()
        #expect(other.item == nil)
        #expect(other.error != nil)
    }

    /// Wait for a value. A timeout names the value, and says what came instead.
    private func until<Value: Equatable>(
        _ name: String, _ value: @autoclosure () -> Value, is expected: Value,
        sourceLocation: SourceLocation = #_sourceLocation
    ) async throws {
        for _ in 0..<500 {
            if value() == expected { return }
            try await Task.sleep(for: .milliseconds(10))
        }
        Issue.record("Timeout: \(name): expected \(expected), got \(value())", sourceLocation: sourceLocation)
    }
}

/// The transfer operations without an owner check. Each confirmation takes the next result.
private final class TransferDesk: Sendable {
    enum Result { case moved, sourceRemains, unconfirmed }

    struct Prepare: Decodable, Sendable {
        struct Place: Decodable, Sendable {
            let vault: String
            let unlock_id: String
        }

        let source: Place
        let destination: Place
        let item: Int64
        let revision: UInt64
        let folder: String?
    }

    private struct Confirm: Decodable { let digest: String }
    private struct Cancel: Decodable { let attempt: UInt64 }

    private struct State {
        var results: [Result]
        var prepared: [Prepare] = []
        var confirmed: [String] = []
        var stopped: [UInt64] = []
        var finishes = false
    }

    static let digest = String(repeating: "a", count: 64)

    private let state: Mutex<State>
    private let expiresIn: Int
    private let sync: String

    static let waitingSync = """
    {"attempt":1,"destination":{"vault":"\(work)","state":"waiting"},\
    "source":{"vault":"\(personal)","state":"waiting"},"message":null}
    """

    init(results: [Result] = [.moved], expiresIn: Int = 300, sync: String = "null") {
        self.sync = sync
        state = Mutex(State(results: results))
        self.expiresIn = expiresIn
    }

    var prepared: [Prepare] { state.withLock { $0.prepared } }
    var confirmed: [String] { state.withLock { $0.confirmed } }
    /// The attempt of each cancel that arrived.
    var stopped: [UInt64] { state.withLock { $0.stopped } }
    var cancelled: Int { stopped.count }

    func install(in transport: FakeTransport) async {
        await transport.register(op: "multi_vault_transfer_prepare") { [self] _, data in
            let request = try JSONDecoder().decode(Prepare.self, from: data)
            return state.withLock { state in
                state.prepared.append(request)
                return reply(state, #""state":"ready","expires_in":\#(expiresIn),"preview":\#(preview(state))"#)
            }
        }
        await transport.register(op: "multi_vault_transfer_confirm") { [self] _, data in
            let request = try JSONDecoder().decode(Confirm.self, from: data)
            return state.withLock { state in
                state.confirmed.append(request.digest)
                switch state.results.removeFirst() {
                case .moved:
                    return reply(state, #""state":"done","outcome":{"state":"moved","item_id":7,"uuid":"synthetic"}"#)
                case .sourceRemains:
                    state.finishes = true
                    return reply(
                        state, #""state":"done","outcome":{"state":"source_remains","item_id":7,"uuid":"synthetic"}"#
                    )
                case .unconfirmed:
                    return reply(state, #""state":"failed","failure":{"code":"unconfirmed","message":"unknown"}"#)
                }
            }
        }
        await transport.register(op: "multi_vault_transfer_cancel") { [self] _, data in
            let request = try JSONDecoder().decode(Cancel.self, from: data)
            return state.withLock { state in
                state.stopped.append(request.attempt)
                return reply(state, #""state":"failed","error":{"code":"cancelled","message":"Stopped."}"#)
            }
        }
    }

    private func reply(_ state: State, _ fields: String) -> String {
        #"{"ok":true,"result":{"attempt":\#(state.prepared.count),"sync":\#(sync),\#(fields)}}"#
    }

    private func preview(_ state: State) -> String {
        """
        {"digest":"\(Self.digest)","item_id":12,"title":"Stripe test","kind":"api_key","revision":1,"fields":[],\
        "has_passkey":false,"archived":false,"always_ask":false,"folder":null,"folder_path":[],\
        "access":{"gains":[],"keeps":[],"loses":[]},"warnings":[],"finishes_earlier":\(state.finishes)}
        """
    }
}
