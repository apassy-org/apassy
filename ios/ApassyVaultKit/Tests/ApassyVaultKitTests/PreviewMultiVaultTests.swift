import Foundation
import Testing

@testable import ApassyVaultKit

/// The preview service with two vaults that use the same item IDs: it keeps them apart as the core
/// does, and closes them together. Synthetic values only.
@Suite struct PreviewMultiVaultTests {
    private static let personal = PreviewVaultService.vaultID
    private static let family = "0a1b2c3d4e5f60718293a4b5c6d7e8f9"
    /// "GitHub" in both vaults.
    private static let sharedID: UInt64 = 100

    /// Personal is open; Family is on this iPhone, closed, with a questions team.
    private func twoVaults() async -> PreviewVaultService {
        let service = PreviewVaultService()
        await service.setQuestionsReportVaultScope(true)
        await service.setQuestions(enabled: true, questions: [PreviewVaultService.sampleQuestion(qid: "personal-question")])
        await service.addQuestionsVault(
            id: Self.family, name: "Family", team: "t_fffffffff2",
            questions: [PreviewVaultService.sampleQuestion(qid: "family-question")], onPhone: true, open: false)
        await service.seedFamilyItems(vaultID: Self.family)
        return service
    }

    private func openFamily(_ service: PreviewVaultService) async throws {
        try await service.openAdditionalVault(id: Self.family, passphrase: PreviewVaultService.passphrase)
    }

    private func code(_ work: () async throws -> Void) async -> VaultError.Code? {
        do {
            try await work()
            return nil
        } catch {
            return (error as? VaultError)?.code
        }
    }

    @Test func aClosedVaultGivesNothing() async throws {
        let service = await twoVaults()
        let family = service.bound(to: Self.family)
        #expect(await code { _ = try await family.items(archived: .all) } == .locked)
        #expect(await code { _ = try await family.reveal(id: Self.sharedID, field: "password") } == .locked)
        #expect(await code { try await service.activateVault(id: Self.family) } == .locked)
        #expect(await code { _ = try await service.bound(to: "gone").items(archived: .all) } == .noVault)
        #expect(try await service.openVaults() == OpenVaults(home: Self.personal, active: Self.personal, open: [Self.personal]))
    }

    @Test func aWrongPassphraseOpensNothing() async throws {
        let service = await twoVaults()
        #expect(
            await code { try await service.openAdditionalVault(id: Self.family, passphrase: "wrong") } == .wrongPassphrase)
        #expect(try await service.openVaults().open == [Self.personal])
        try await service.lock()
        #expect(await code { try await self.openFamily(service) } == .locked)
    }

    @Test func theSameIDIsAnotherItemInEachVault() async throws {
        let service = await twoVaults()
        try await openFamily(service)
        let personal = service.bound(to: Self.personal)
        let family = service.bound(to: Self.family)
        #expect(try await personal.item(id: Self.sharedID).row.subtitle == PreviewVaultService.personalGitHubUsername)
        #expect(try await family.item(id: Self.sharedID).row.subtitle == PreviewVaultService.familyGitHubUsername)
        #expect(
            try await personal.reveal(id: Self.sharedID, field: "password")
                != family.reveal(id: Self.sharedID, field: "password"))
        #expect(try await family.folders().map(\.name) == ["Acme"])
        #expect(try await personal.folders().count == 3)
        // Without a vault the calls are for the active one.
        #expect(try await service.item(id: Self.sharedID).row.subtitle == PreviewVaultService.personalGitHubUsername)
    }

    @Test func aChangeStaysInItsVaultAlsoAfterASwitch() async throws {
        let service = await twoVaults()
        try await openFamily(service)
        let personal = service.bound(to: Self.personal)
        let family = service.bound(to: Self.family)
        let before = try await personal.items(archived: .all)

        try await family.archive(id: Self.sharedID, archived: true)
        try await family.setItemFolder(id: 101, folder: PreviewOrganize.FolderID.acme)
        #expect(try await personal.items(archived: .all) == before)

        // A handle that was taken before the switch keeps its vault.
        try await service.activateVault(id: Self.family)
        try await personal.delete(id: 101, revision: 1)
        #expect(await code { _ = try await personal.item(id: 101) } == .notFound)
        #expect(try await family.item(id: 101).row.title == "Family calendar")
        #expect(try await service.item(id: 101).row.title == "Family calendar")
    }

    @Test func aSwitchKeepsTheHomeVaultAndRefusesStaleActiveCalls() async throws {
        let service = await twoVaults()
        try await openFamily(service)
        let both = [Self.personal, Self.family].sorted()
        try await service.activateVault(id: Self.family)
        #expect(try await service.openVaults() == OpenVaults(home: Self.personal, active: Self.family, open: both))
        #expect(await code { _ = try await service.bound(to: Self.personal).syncStatus() } == .wrongVault)
        #expect(await code { _ = try await service.bound(to: Self.personal).devices() } == .wrongVault)
        #expect(try await service.bound(to: Self.family).syncStatus().state == .ok)

        // A vault in iCloud Drive syncs only while it is active; one with a relay syncs beside it.
        #expect(try await service.syncOpenVault(id: Self.personal) == OpenVaultSync(synced: false, changed: false))
        try await service.activateVault(id: Self.personal)
        #expect(try await service.openVaults().home == Self.personal)
        #expect(try await service.syncOpenVault(id: Self.family) == OpenVaultSync(synced: true, changed: false))
    }

    @Test func oneVaultClosesAloneAndTheHomeVaultDoesNot() async throws {
        let service = await twoVaults()
        try await openFamily(service)
        try await service.activateVault(id: Self.family)
        #expect(await code { try await service.closeAdditionalVaults(id: Self.personal) } == .invalidInput)
        try await service.closeAdditionalVaults(id: Self.family)
        #expect(try await service.openVaults() == OpenVaults(home: Self.personal, active: Self.personal, open: [Self.personal]))
        #expect(await code { _ = try await service.bound(to: Self.family).items(archived: .all) } == .locked)
        #expect(try await !service.items(archived: .all).isEmpty)
    }

    @Test func aLockClosesEveryVaultAndAnUnlockOpensTheHomeVaultAlone() async throws {
        let service = await twoVaults()
        try await openFamily(service)
        try await service.activateVault(id: Self.family)
        try await service.lock()
        #expect(try await service.openVaults() == OpenVaults(home: Self.personal, active: Self.personal, open: []))
        for id in [Self.personal, Self.family] {
            #expect(await code { _ = try await service.bound(to: id).items(archived: .all) } == .locked)
        }
        try await service.unlock(passphrase: PreviewVaultService.passphrase, keep: true)
        #expect(try await service.openVaults().open == [Self.personal])

        try await openFamily(service)
        try await service.suspend()
        #expect(try await service.resume())
        #expect(try await service.openVaults().open == [Self.personal])
    }

    @Test func aLockDuringAnUnlockLeavesTheVaultClosed() async throws {
        let service = await twoVaults()
        let opening = Task { await self.code { try await self.openFamily(service) } }
        // The unlock waits 300 ms for its key.
        try await Task.sleep(for: .milliseconds(100))
        try await service.lock()
        #expect(await opening.value == .locked)
        #expect(try await service.openVaults().open.isEmpty)
    }

    @Test func questionsKeepTheNameOfTheirVault() async throws {
        let service = await twoVaults()
        try await openFamily(service)
        let expected: [String: String?] = ["personal-question": Self.personal, "family-question": Self.family]
        func owners() async throws -> [String: String?] {
            let list = try await service.questionsList()
            return Dictionary(uniqueKeysWithValues: list.questions.map { ($0.qid, $0.vaultID) })
        }
        #expect(try await owners() == expected)
        try await service.activateVault(id: Self.family)
        #expect(try await owners() == expected)
        try await service.activateVault(id: Self.personal)
        #expect(try await owners() == expected)
    }

    // MARK: "Always ask me" of a new item

    private func draft(_ marker: String, _ main: String, secret: Bool = true, kind: ItemKind = .custom) -> ItemDraft {
        ItemDraft(
            title: "Synthetic", kind: kind, notes: "", tags: [],
            fields: [.named("service", marker, secret: false), .named(main, "synthetic", secret: secret)])
    }

    @Test(arguments: [
        ("Payment card", "card_number"), ("Bank account", "account_number"), ("Secure note", "note"),
        ("File", "file_data"), ("Identity document", "document_number"),
    ])
    func aNewStructuredItemAsksFromTheStart(marker: String, main: String) async throws {
        let service = PreviewVaultService()
        let saved = try await service.save(id: nil, revision: nil, draft: draft(marker, main))
        #expect(try await service.item(id: saved.id).alwaysAsk == true)
    }

    @Test func otherNewItemsKeepTheDefault() async throws {
        let service = PreviewVaultService()
        for other in [
            draft("Wi-Fi", "wifi_password"), draft("secure note", "note"), draft("Secure note", "card_number"),
            draft("Secure note", "note", secret: false), draft("Secure note", "note", kind: .apiKey),
        ] {
            let saved = try await service.save(id: nil, revision: nil, draft: other)
            #expect(try await service.item(id: saved.id).alwaysAsk == false)
        }
    }

    @Test func anEditKeepsTheSetting() async throws {
        let service = PreviewVaultService()
        let note = draft("Secure note", "note")
        let saved = try await service.save(id: nil, revision: nil, draft: note)
        try await service.setItemOptions(id: saved.id, alwaysAsk: false, environment: nil)
        let edited = try await service.save(id: saved.id, revision: saved.revision, draft: note)
        #expect(try await service.item(id: edited.id).alwaysAsk == false)

        // An ordinary item that an edit makes structured is no new item either.
        let plain = try await service.save(id: nil, revision: nil, draft: draft("Example", "note"))
        let changed = try await service.save(id: plain.id, revision: plain.revision, draft: note)
        #expect(try await service.item(id: changed.id).alwaysAsk == false)
    }
}
