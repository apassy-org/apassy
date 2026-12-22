import Foundation
import Testing

@testable import ApassyVaultKit

/// The answers of the sharing calls, and the preview vault that follows the rules of the core
/// (`ios/ApassyCore/src/core/sharing.rs`). Synthetic values only.
@Suite struct SharingTests {
    private typealias FolderID = PreviewOrganize.FolderID

    private static func link(
        _ uuid: String, root: SharedLink.Root, mine: Bool? = true, state: SharedLink.State = .live
    ) -> SharedLink {
        SharedLink(
            uuid: uuid, root: root, name: uuid, relation: .direct, createdAt: 10, expiresAt: 1000, mine: mine,
            state: state, opens: 2, lastOpenedAt: 20)
    }

    private static let account = SharingConnect(
        state: .account, linksCheckedAt: 100, vault: VaultShare(state: .notShared))

    /// GitHub (100) is in "Acme", Stripe (101) in "Acme › Billing", OpenAI (102) in no folder.
    private func service(links: [PreviewLink] = [], connect: SharingConnect? = SharingTests.account) async
        -> PreviewVaultService
    {
        let service = PreviewVaultService(empty: false, unlocked: true)
        await service.setSharing(links: links, connect: connect)
        return service
    }

    private func move(_ item: UInt64, from: String?, to: String?) -> ItemMove {
        ItemMove(vaultID: PreviewVaultService.vaultID, itemID: item, from: from, to: to)
    }

    private func code(_ work: () async throws -> Void) async -> VaultError.Code? {
        do {
            try await work()
            return nil
        } catch {
            return (error as? VaultError)?.code
        }
    }

    // MARK: The answers

    @Test func theAnswerOfTheCoreDecodes() throws {
        let json = """
            {"vault_id": "v-1", "vault_name": "Studio", "name": "Stripe", "count": 1,
             "places": [{"uuid": "f-1", "path": ["Acme", "Billing"]}],
             "links": [{"uuid": "l-1", "root_kind": "folder", "name": "Billing", "path": ["Acme", "Billing"],
                        "relation": "inherited", "created_at": 10, "expires_at": 20, "one_time": true,
                        "addresses": ["person@example.com"], "mine": null, "state": "not_listed",
                        "opens": null, "last_opened_at": null}],
             "connect": {"state": "account", "message": null, "links_checked_at": 15, "links_message": null,
                         "vault": {"state": "member", "complete": false,
                                   "people": [{"account_id": "a-1", "name": "Test Owner", "role": "owner",
                                               "this": false, "ending": false, "fingerprint": "0000 1111"}]}}}
            """
        let info = try JSONDecoder().decode(SharingInfo.self, from: Data(json.utf8))
        #expect(info.places.map(\.label) == ["Acme › Billing"])
        let link = try #require(info.links.first)
        #expect(link.relation == .inherited)
        #expect(link.state == .notListed)
        #expect(!link.isLive)
        #expect(link.mine == nil)
        #expect(info.connect.vault?.state == .member)
        #expect(info.connect.vault?.complete == false)
        #expect(info.connect.vault?.people.first?.role == .owner)
    }

    @Test func aNewStateNeverReadsAsNotShared() throws {
        let json = """
            {"state": "paused", "message": null, "links_checked_at": null, "links_message": null,
             "vault": {"state": "someday", "people": [], "complete": true}}
            """
        let connect = try JSONDecoder().decode(SharingConnect.self, from: Data(json.utf8))
        #expect(connect.state == .unavailable)
        #expect(connect.vault?.state == .unverified)
    }

    // MARK: Links

    @Test func aLinkIsDirectInheritedOrInside() async throws {
        let service = await service(links: [
            PreviewLink(link: Self.link("acme", root: .folder), root: .folder(FolderID.acme)),
            PreviewLink(link: Self.link("stripe", root: .item), root: .item(101)),
            PreviewLink(link: Self.link("personal", root: .folder), root: .folder(FolderID.personal)),
        ])
        let vaultID = PreviewVaultService.vaultID
        let item = try await service.sharing(vaultID: vaultID, target: .item(101), connect: true)
        #expect(item.links.map(\.uuid) == ["stripe", "acme"])
        #expect(item.links.map(\.relation) == [.direct, .inherited])
        let acme = try await service.sharing(vaultID: vaultID, target: .folder(FolderID.acme), connect: true)
        #expect(acme.links.map(\.uuid) == ["acme", "stripe"])
        #expect(acme.links.map(\.relation) == [.direct, .inside])
        let vault = try await service.sharing(vaultID: vaultID, target: .vault, connect: true)
        #expect(vault.links.allSatisfy { $0.relation == .inside })
        #expect(vault.links.count == 3)
    }

    @Test func onlyConnectSaysWhoMadeALinkAndHowOftenItWasOpened() async throws {
        let service = await service(links: [PreviewLink(link: Self.link("stripe", root: .item), root: .item(101))])
        let local = try await service.sharing(
            vaultID: PreviewVaultService.vaultID, target: .item(101), connect: false)
        #expect(local.connect.state == .notAsked)
        #expect(local.links.first?.mine == nil)
        #expect(local.links.first?.opens == nil)
    }

    @Test func aRevokedLinkIsGoneAndAnotherAccountKeepsItsLink() async throws {
        let service = await service(links: [
            PreviewLink(link: Self.link("mine", root: .item), root: .item(101)),
            PreviewLink(link: Self.link("other", root: .item, mine: false), root: .item(101)),
        ])
        let vaultID = PreviewVaultService.vaultID
        try await service.revokeLink(vaultID: vaultID, uuid: "mine")
        #expect(await code { try await service.revokeLink(vaultID: vaultID, uuid: "other") } == .notAllowed)
        #expect(await code { try await service.revokeLink(vaultID: vaultID, uuid: "none") } == .notFound)
        #expect(await code { try await service.revokeLink(vaultID: "another", uuid: "other") } == .wrongVault)
        let left = try await service.sharing(vaultID: vaultID, target: .item(101), connect: true)
        #expect(left.links.map(\.uuid) == ["other"])
        #expect(await service.revokedLinks() == ["mine"])
    }

    // MARK: Moves

    @Test func aMoveChangesOneFolderAndKeepsTheOthers() async throws {
        let service = await service()
        try await service.addItemToFolder(id: 101, folder: FolderID.personal)
        let move = move(101, from: FolderID.billing, to: FolderID.acme)
        let review = try await service.reviewMove(move)
        #expect(review.from?.label == "Acme › Billing")
        #expect(review.to?.label == "Acme")
        #expect(review.stays.map(\.uuid) == [FolderID.personal])
        #expect(Set(review.after.map(\.uuid)) == [FolderID.acme, FolderID.personal])
        // The review changed nothing.
        #expect(try await Set(service.item(id: 101).row.folders) == [FolderID.billing, FolderID.personal])
        let after = try await service.applyMove(move, expected: review.expected)
        #expect(Set(after) == [FolderID.acme, FolderID.personal])
        #expect(try await Set(service.item(id: 101).row.folders) == [FolderID.acme, FolderID.personal])
    }

    @Test func aMoveWithoutItsFolderNeverReplacesTheFolders() async throws {
        let service = await service()
        #expect(
            await code { _ = try await service.reviewMove(move(101, from: nil, to: FolderID.personal)) } == .conflict)
        #expect(
            await code { _ = try await service.reviewMove(move(101, from: FolderID.personal, to: nil)) } == .conflict)
        #expect(try await service.item(id: 101).row.folders == [FolderID.billing])
        // An item without a folder goes into one.
        let first = move(102, from: nil, to: FolderID.personal)
        let review = try await service.reviewMove(first)
        #expect(try await service.applyMove(first, expected: review.expected) == [FolderID.personal])
    }

    @Test func aMoveAfterAChangeOfTheFoldersFails() async throws {
        let service = await service()
        let move = move(101, from: FolderID.billing, to: FolderID.personal)
        let review = try await service.reviewMove(move)
        await service.moveBeforeNextApply(to: [FolderID.billing, FolderID.acme])
        #expect(await code { try await service.applyMove(move, expected: review.expected) } == .conflict)
        #expect(try await Set(service.item(id: 101).row.folders) == [FolderID.billing, FolderID.acme])
        #expect(await service.reviewedMoves().isEmpty)
    }

    @Test func theReviewNamesTheLiveLinksOfTheItemAndOfTheFolders() async throws {
        let service = await service(links: [
            PreviewLink(link: Self.link("item", root: .item), root: .item(101)),
            PreviewLink(link: Self.link("leaves", root: .folder), root: .folder(FolderID.billing)),
            PreviewLink(link: Self.link("stays", root: .folder), root: .folder(FolderID.acme)),
            PreviewLink(link: Self.link("ended", root: .item, state: .expired), root: .item(101)),
            PreviewLink(link: Self.link("other", root: .folder), root: .folder(FolderID.personal)),
        ])
        let review = try await service.reviewMove(move(101, from: FolderID.billing, to: FolderID.acme))
        let relations = Dictionary(uniqueKeysWithValues: review.links.map { ($0.uuid, $0.relation) })
        #expect(relations == ["item": .item, "leaves": .leaves, "stays": .stays])
        let away = try await service.reviewMove(move(101, from: FolderID.billing, to: FolderID.personal))
        #expect(away.links.first { $0.uuid == "other" }?.relation == .enters)
    }

    @Test func aLockedVaultAnswersNothing() async throws {
        let service = await service()
        try await service.lock()
        let vaultID = PreviewVaultService.vaultID
        #expect(
            await code { _ = try await service.sharing(vaultID: vaultID, target: .vault, connect: false) } == .locked)
        #expect(await code { _ = try await service.reviewMove(move(101, from: FolderID.billing, to: nil)) } == .locked)
    }
}
