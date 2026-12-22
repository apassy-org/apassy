import ApassyVaultKit
import Foundation
import Testing

@testable import ApassyVaultCore

/// The sharing calls over the real core (macOS slice), on a vault without an Apassy Connect account.
/// The rules, and the links of an account, are in the core's own tests
/// (`ios/ApassyCore/tests/sharing_flow.rs`); here the wire of the Swift side. Synthetic values only.
@Suite struct CoreSharingTests {
    @Test func aReviewedMoveAndTheSharingOfAVaultWithoutAnAccount() async throws {
        let dir = FileManager.default.temporaryDirectory.appending(path: "apassy-core-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let core = try CoreVaultService(
            dataDirectory: dir, deviceName: "Test iPhone", role: .app, historyKeyStore: CoreTestHistoryKeys().store)
        let vaultID = try await core.createLocalVault(name: "Studio", passphrase: "synthetic-swift-pass").id
        let acme = try await core.createFolder(parent: nil, name: "Acme")
        let billing = try await core.createFolder(parent: acme.uuid, name: "Billing")
        let launch = try await core.createFolder(parent: nil, name: "Launch")
        let draft = ItemDraft(
            title: "Synthetic key", kind: .apiKey, notes: "", tags: [],
            fields: [.named("token", "synthetic-token", secret: true)])
        let item = try await core.save(id: nil, revision: nil, draft: draft).id
        try await core.addItemToFolder(id: item, folder: billing.uuid)
        try await core.addItemToFolder(id: item, folder: launch.uuid)

        // The review names the folders and changes nothing.
        let move = ItemMove(vaultID: vaultID, itemID: item, from: billing.uuid, to: acme.uuid)
        let review = try await core.reviewMove(move)
        #expect(review.title == "Synthetic key")
        #expect(review.vaultName == "Studio")
        #expect(review.from?.label == "Acme › Billing")
        #expect(review.to?.label == "Acme")
        #expect(review.stays.map(\.uuid) == [launch.uuid])
        #expect(review.links.isEmpty)
        #expect(try await Set(core.item(id: item).row.folders) == [billing.uuid, launch.uuid])

        // The move changes one folder.
        #expect(try await Set(core.applyMove(move, expected: review.expected)) == [acme.uuid, launch.uuid])
        #expect(try await Set(core.item(id: item).row.folders) == [acme.uuid, launch.uuid])

        // The old review does not fit any more, and another vault answers nothing.
        await expect(.conflict) { try await core.applyMove(move, expected: review.expected) }
        await expect(.wrongVault) {
            _ = try await core.reviewMove(ItemMove(vaultID: "another", itemID: item, from: acme.uuid, to: nil))
        }

        // Without an account the core does not say that nobody has the vault.
        let local = try await core.sharing(vaultID: vaultID, target: .folder(acme.uuid), connect: false)
        #expect(local.name == "Acme")
        #expect(local.count == 1)
        #expect(local.links.isEmpty)
        #expect(local.connect.state == .notAsked)
        let asked = try await core.sharing(vaultID: vaultID, target: .item(item), connect: true)
        #expect(Set(asked.places.map(\.uuid)) == [acme.uuid, launch.uuid])
        #expect(asked.connect.state == .none)
        #expect(asked.connect.vault == nil)
        await expect(.notFound) { try await core.revokeLink(vaultID: vaultID, uuid: "synthetic-link") }

        try await core.lock()
        await expect(.locked) { _ = try await core.sharing(vaultID: vaultID, target: .vault, connect: false) }
    }

    private func expect(_ code: VaultError.Code, _ work: () async throws -> Void) async {
        do {
            try await work()
            Issue.record("the call did not fail with \(code)")
        } catch {
            #expect((error as? VaultError)?.code == code)
        }
    }
}
