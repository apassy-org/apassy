import ApassyVaultKit
import Foundation
import Testing

@testable import AppModels

// The sharing screen and "Move item" over the preview vault: what is known, what is not, the end of
// a link, and a move of one folder with its review. The values are synthetic.

private typealias FolderID = PreviewOrganize.FolderID

@MainActor
private func openVault(
    links: [PreviewLink] = [], connect: SharingConnect? = nil
) async -> (VaultModel, PreviewVaultService) {
    let service = PreviewVaultService(empty: false, unlocked: true)
    await service.setSharing(links: links, connect: connect)
    let (vault, _) = makeVault(service: service)
    await vault.start()
    vault.stopSync()
    return (vault, service)
}

private func link(_ uuid: String, root: SharedLink.Root = .item, mine: Bool? = true) -> SharedLink {
    SharedLink(
        uuid: uuid, root: root, name: uuid, relation: .direct, createdAt: 1_790_000_000, expiresAt: 1_890_000_000,
        mine: mine)
}

private let owner = SharingPerson(accountID: "account-1", name: "Test Owner", role: .owner, isMe: true)
private let member = SharingPerson(accountID: "account-2", name: "Test Member", role: .member)

private let shared = SharingConnect(
    state: .account, linksCheckedAt: 100, vault: VaultShare(state: .owner, people: [owner, member]))

@MainActor
@Suite("Sharing")
struct SharingModelTests {
    @Test("the screen shows the people and the links after Connect answered")
    func loads() async {
        let (vault, _) = await openVault(
            links: [PreviewLink(link: link("stripe"), root: .item(101))], connect: shared)
        let model = SharingModel(vault: vault, target: .item(101))
        #expect(model.phase == .loading)
        #expect(model.people == .checking)
        #expect(model.name == "Stripe live key")
        await model.load()
        #expect(model.phase == .loaded)
        #expect(model.people == .people([owner, member], complete: true))
        #expect(model.links(.direct).map(\.uuid) == ["stripe"])
        #expect(!model.isChecking)
    }

    @Test("without an account the screen does not say that nobody has the vault")
    func withoutAccount() async {
        let (vault, _) = await openVault()
        let model = SharingModel(vault: vault, target: .vault)
        await model.load()
        guard case .unknown = model.people else {
            Issue.record("the people are \(model.people)")
            return
        }
    }

    @Test("only a complete answer says that the vault is not shared")
    func peopleOfAnAnswer() {
        func people(_ state: SharingConnect.State, _ share: VaultShare?) -> SharingPeople {
            SharingPeople(SharingConnect(state: state, vault: share))
        }
        #expect(people(.account, VaultShare(state: .notShared)) == .notShared)
        let unclear: [SharingPeople] = [
            people(.account, VaultShare(state: .notShared, complete: false)),
            people(.account, VaultShare(state: .unverified, complete: false)), people(.account, nil),
            people(.none, nil), people(.removed, nil), people(.joinAgain, nil), people(.offline, nil),
            people(.unavailable, nil),
        ]
        for one in unclear {
            guard case .unknown = one else {
                Issue.record("an unclear answer reads as \(one)")
                continue
            }
        }
        #expect(people(.notAsked, nil) == .checking)
    }

    @Test("a lock drops what was read")
    func lockDrops() async {
        let (vault, _) = await openVault(
            links: [PreviewLink(link: link("stripe"), root: .item(101))], connect: shared)
        let model = SharingModel(vault: vault, target: .vault)
        await model.load()
        #expect(model.info != nil)
        await vault.lock()
        #expect(model.info == nil)
        #expect(model.phase == .loading)
        await model.load()
        #expect(model.info == nil)
    }

    @Test("a revoked link leaves the list")
    func revokes() async throws {
        let (vault, service) = await openVault(
            links: [PreviewLink(link: link("stripe"), root: .item(101))], connect: shared)
        let model = SharingModel(vault: vault, target: .item(101))
        await model.load()
        let found = try #require(model.link("stripe"))
        #expect(await model.revoke(found))
        #expect(model.link("stripe") == nil)
        #expect(await service.revokedLinks() == ["stripe"])
    }

    @Test("a failed revoke keeps the link and shows why")
    func revokeFails() async throws {
        let (vault, service) = await openVault(
            links: [PreviewLink(link: link("stripe"), root: .item(101))], connect: shared)
        let model = SharingModel(vault: vault, target: .item(101))
        await model.load()
        await service.failNextRevoke(VaultError(.relayUnreachable, "Apassy Connect did not answer."))
        let found = try #require(model.link("stripe"))
        #expect(await model.revoke(found) == false)
        #expect(model.link("stripe") != nil)
        #expect(model.alert == "Apassy Connect did not answer.")
        #expect(await service.revokedLinks().isEmpty)
    }

    @Test("a link of another account, or an unknown one, cannot be revoked here")
    func revokeRefused() async throws {
        let (vault, service) = await openVault(
            links: [PreviewLink(link: link("other", mine: false), root: .item(101))], connect: shared)
        let model = SharingModel(vault: vault, target: .item(101))
        await model.load()
        let found = try #require(model.link("other"))
        #expect(await model.revoke(found) == false)
        #expect(await service.revokedLinks().isEmpty)
        #expect(SharingText.revokeRefusal(link("mine"), connect: shared) == nil)
        #expect(SharingText.revokeRefusal(link("unknown", mine: nil), connect: shared) != nil)
        for state in [SharingConnect.State.notAsked, .none, .removed, .joinAgain, .offline, .unavailable] {
            #expect(SharingText.revokeRefusal(link("mine"), connect: SharingConnect(state: state)) != nil)
        }
    }

    @Test("a service without the sharing calls says so")
    func unsupported() async {
        let (vault, _) = makeVault(service: SpyVaultService.olderCore())
        let model = SharingModel(vault: vault, target: .vault)
        await model.load()
        #expect(model.phase == .unsupported)
        #expect(!SharingMoveModel(vault: vault, item: 101, from: nil).isSupported)
    }

    @Test("a folder and an item name the vault as the source of the access")
    func sources() {
        #expect(SharingText.source(member, target: .vault, vaultName: "Studio") == "Member")
        #expect(SharingText.source(member, target: .item(1), vaultName: "Studio") == "Member · Via Studio vault")
        var ending = member
        ending.ending = true
        #expect(SharingText.source(ending, target: .vault, vaultName: "Studio") == "Member · Access is ending")
        #expect(SharingText.initials(member) == "TM")
        #expect(SharingText.name(owner) == "Test Owner (you)")
        #expect(SharingText.name(SharingPerson(accountID: "0123456789", name: " ", role: .member)) == "Account 01234567")
    }
}

@MainActor
@Suite("Move item")
struct SharingMoveModelTests {
    @Test("an item in one folder leaves that folder, also without the folder of the list")
    func oneFolder() async {
        let (vault, _) = await openVault()
        let model = SharingMoveModel(vault: vault, item: 101, from: nil)
        #expect(model.source == FolderID.billing)
        #expect(!model.needsSource)
        #expect(model.sourceTitle == "Acme › Billing")
        #expect(!model.canReview)
        // The current folder is no destination.
        #expect(model.choices.filter(\.isCurrent).map(\.destination) == [.folder(FolderID.billing)])
        model.choose(.folder(FolderID.billing))
        #expect(model.destination == nil)
        model.choose(.folder(FolderID.personal))
        #expect(model.canReview)
    }

    @Test("an item in several folders needs a choice, and the others stay")
    func severalFolders() async throws {
        let (vault, service) = await openVault()
        try await service.addItemToFolder(id: 101, folder: FolderID.personal)
        await vault.reload()
        let model = SharingMoveModel(vault: vault, item: 101, from: nil)
        #expect(model.needsSource)
        model.choose(.folder(FolderID.acme))
        #expect(!model.canReview)
        model.choose(source: FolderID.billing)
        #expect(model.canReview)
        await model.review()
        guard case .review(let review) = model.step else {
            Issue.record("no review: \(model.step)")
            return
        }
        #expect(review.stays.map(\.uuid) == [FolderID.personal])
        // The review moved nothing.
        #expect(await service.reviewedMoves().isEmpty)
        #expect(await model.confirm())
        #expect(Set(vault.item(101)?.folders ?? []) == [FolderID.acme, FolderID.personal])
    }

    @Test("back keeps the choice")
    func back() async {
        let (vault, _) = await openVault()
        let model = SharingMoveModel(vault: vault, item: 101, from: FolderID.billing)
        model.choose(.noFolder)
        await model.review()
        model.back()
        #expect(model.step == .choose)
        #expect(model.destination == .noFolder)
        #expect(model.canReview)
    }

    @Test("a move never runs without its review")
    func noReview() async {
        let (vault, service) = await openVault()
        let model = SharingMoveModel(vault: vault, item: 101, from: FolderID.billing)
        model.choose(.folder(FolderID.personal))
        #expect(await model.confirm() == false)
        #expect(await service.reviewedMoves().isEmpty)
    }

    @Test("when the folders changed, the old review moves nothing and the owner reviews again")
    func conflict() async {
        let (vault, service) = await openVault()
        let model = SharingMoveModel(vault: vault, item: 101, from: FolderID.billing)
        model.choose(.folder(FolderID.personal))
        await model.review()
        await service.moveBeforeNextApply(to: [FolderID.billing, FolderID.acme])
        #expect(await model.confirm() == false)
        #expect(model.step == .choose)
        #expect(model.message != nil)
        #expect(Set(vault.item(101)?.folders ?? []) == [FolderID.billing, FolderID.acme])
        // The choice still fits, so the owner can review it.
        #expect(model.source == FolderID.billing)
        #expect(model.canReview)
    }

    @Test("a sync that changes the folders ends the review")
    func syncEndsReview() async throws {
        let (vault, service) = await openVault()
        let model = SharingMoveModel(vault: vault, item: 101, from: FolderID.billing)
        model.choose(.folder(FolderID.personal))
        await model.review()
        // The same folders: the review stays.
        await vault.reload()
        model.vaultDidChange()
        #expect(model.step != .choose)
        try await service.addItemToFolder(id: 101, folder: FolderID.acme)
        await vault.reload()
        model.vaultDidChange()
        #expect(model.step == .choose)
        #expect(model.message == SharingMoveModel.changedMessage)
    }

    @Test("a lock ends the review")
    func lockEndsReview() async {
        let (vault, service) = await openVault()
        let model = SharingMoveModel(vault: vault, item: 101, from: FolderID.billing)
        model.choose(.folder(FolderID.personal))
        await model.review()
        await vault.lock()
        #expect(model.step == .choose)
        #expect(await model.confirm() == false)
        #expect(await service.reviewedMoves().isEmpty)
    }

    @Test("the review names the people, the agents, and each link")
    func impacts() async {
        let (vault, _) = await openVault(
            links: [
                PreviewLink(link: link("Key"), root: .item(101)),
                PreviewLink(link: link("Billing", root: .folder), root: .folder(FolderID.billing)),
            ], connect: shared)
        let model = SharingMoveModel(vault: vault, item: 101, from: FolderID.billing)
        model.choose(.folder(FolderID.personal))
        await model.review()
        await model.loadPeople()
        guard case .review(let review) = model.step else {
            Issue.record("no review: \(model.step)")
            return
        }
        let impacts = SharingText.impacts(review, people: model.people)
        #expect(impacts.map(\.id) == ["people", "agents", "Key", "Billing"])
        #expect(impacts[0].detail.contains("Test Member"))
        #expect(impacts[0].detail.contains("Personal"))
        #expect(impacts[2].title == "Link “Key” stays live")
        #expect(impacts[3].title == "Link “Billing” stays live")
        // Without an answer the review speaks of everyone who has the vault.
        #expect(SharingText.impacts(review, people: .checking)[0].detail.hasPrefix("Everyone"))
    }
}
