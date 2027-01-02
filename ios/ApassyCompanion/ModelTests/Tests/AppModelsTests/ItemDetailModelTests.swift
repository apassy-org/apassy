import ApassyVaultKit
import Foundation
import Testing

@testable import AppModels

@MainActor
@Suite("ItemDetailModel")
struct ItemDetailModelTests {
    private let password = "synthetic-Pw-7Hq2!kLm9x"

    /// An unlocked preview vault with a detail model of an item.
    private func makeDetail(
        id: UInt64 = 100, check: ScriptedOwnerCheck = ScriptedOwnerCheck(),
        lifetime: Duration = .milliseconds(80)
    ) async -> (ItemDetailModel, VaultModel) {
        let (vault, _) = makeVault(service: PreviewVaultService(empty: false, unlocked: true), check: check)
        await vault.start()
        vault.stopSync()
        let detail = ItemDetailModel(id: id, vault: vault, revealLifetime: lifetime)
        await detail.load()
        return (detail, vault)
    }

    private func field(_ detail: ItemDetailModel, _ name: String) throws -> FieldView {
        try #require(detail.detail?.fields.first { $0.name == name })
    }

    private func totpField(_ detail: ItemDetailModel) throws -> FieldView {
        try #require(detail.detail?.field(.totp))
    }

    @Test("load reads the four fields of an item")
    func load() async {
        let (detail, _) = await makeDetail()
        #expect(detail.detail?.fields.count == 4)
        #expect(detail.title == "GitHub")
        #expect(!detail.isGone)
        #expect(detail.loadError == nil)
    }

    @Test("an item that is not in the vault is gone")
    func gone() async {
        let (detail, _) = await makeDetail(id: 9999)
        #expect(detail.isGone)
        #expect(detail.detail == nil)
    }

    @Test("a revealed secret shows after the owner check and goes after its lifetime")
    func revealExpires() async throws {
        let check = ScriptedOwnerCheck(answer: true)
        let (detail, _) = await makeDetail(check: check)
        let field = try field(detail, "password")
        await detail.reveal(field)
        #expect(detail.revealed["password"] == password)
        #expect(detail.isRevealed(field))
        #expect(check.reasons == ["Show the password of “GitHub”"])
        #expect(await waitUntil(seconds: 1) { detail.revealed["password"] == nil })
    }

    @Test("a cancelled passphrase prompt reveals nothing")
    func revealCancelled() async throws {
        let check = ScriptedOwnerCheck(answer: false)
        let (detail, vault) = await makeDetail(check: check)
        let field = try field(detail, "password")
        let task = Task { await detail.reveal(field) }
        #expect(await waitUntil { vault.gate.prompt != nil })
        vault.gate.cancel()
        await task.value
        #expect(detail.revealed.isEmpty)
        #expect(detail.working.isEmpty)
    }

    @Test("hide removes a revealed secret at once")
    func hide() async throws {
        let (detail, _) = await makeDetail(lifetime: .seconds(30))
        let field = try field(detail, "password")
        await detail.reveal(field)
        #expect(detail.isRevealed(field))
        detail.hide(field)
        #expect(!detail.isRevealed(field))
    }

    @Test("dropSecrets clears the revealed values, the codes, and a secret in large type")
    func dropSecrets() async throws {
        let (detail, _) = await makeDetail(lifetime: .seconds(30))
        await detail.reveal(try field(detail, "password"))
        await detail.showCode(try totpField(detail))
        await detail.showLargeType(try field(detail, "password"))
        #expect(!detail.revealed.isEmpty)
        #expect(!detail.codes.isEmpty)
        #expect(detail.largeType != nil)

        detail.dropSecrets()
        #expect(detail.revealed.isEmpty)
        #expect(detail.codes.isEmpty)
        #expect(detail.largeType == nil)
    }

    @Test("a one-time code shows as six digits after the owner check")
    func showCode() async throws {
        let check = ScriptedOwnerCheck(answer: true)
        let (detail, _) = await makeDetail(check: check)
        let field = try totpField(detail)
        await detail.showCode(field)
        let code = try #require(detail.codes[field.name]).code
        #expect(code.code.count == 6)
        #expect(code.code.allSatisfy { $0.isASCII && $0.isNumber })
        #expect(check.calls == 1)
        detail.hideCode(field)
        #expect(detail.codes.isEmpty)
    }

    @Test("a field that is not a one-time password shows no code")
    func showCodeWrongRole() async throws {
        let check = ScriptedOwnerCheck(answer: true)
        let (detail, _) = await makeDetail(check: check)
        await detail.showCode(try field(detail, "password"))
        #expect(detail.codes.isEmpty)
        #expect(check.calls == 0)
    }

    @Test("large type of a plain field needs no owner check")
    func largeTypePlain() async throws {
        let check = ScriptedOwnerCheck(answer: true)
        let (detail, _) = await makeDetail(check: check)
        await detail.showLargeType(try field(detail, "username"))
        #expect(check.calls == 0)
        #expect(detail.largeType?.value == "octocat")
        #expect(detail.largeType?.secret == false)
        detail.closeLargeType()
        #expect(detail.largeType == nil)
    }

    @Test("large type of a secret needs the owner check and is marked secret")
    func largeTypeSecret() async throws {
        let check = ScriptedOwnerCheck(answer: true)
        let (detail, _) = await makeDetail(check: check)
        await detail.showLargeType(try field(detail, "password"))
        #expect(check.calls == 1)
        #expect(detail.largeType?.secret == true)
        #expect(detail.largeType?.value == password)
        #expect(await waitUntil(seconds: 1) { detail.largeType == nil })
    }

    @Test("delete removes the item from the vault")
    func delete() async {
        let (detail, vault) = await makeDetail()
        #expect(vault.item(100) != nil)
        #expect(await detail.delete())
        #expect(vault.item(100) == nil)
    }

    @Test("the delete question names the reach, the other people, and the loss")
    func deleteQuestion() async {
        let (detail, vault) = await makeDetail()
        #expect(detail.offersDelete)
        let onlyCopy = vault.vault?.isOnlyCopy == true
        let text = detail.deleteMessage(others: 3)
        #expect(
            text.hasPrefix(
                onlyCopy
                    ? "This deletes it from the only copy of the vault that Apassy knows."
                    : "This deletes it on all devices with this vault, at their next sync."))
        #expect(text.contains("3 other people with this vault lose it too."))
        #expect(text.hasSuffix("There is no undo. To keep it, archive it instead."))
        #expect(detail.deleteMessage(others: 1).contains("1 other person with this vault loses it too."))
        #expect(!detail.deleteMessage(others: 0).contains("people"))
        #expect(detail.deleteMessage(others: nil).contains("Other people with this vault, if any") == !onlyCopy)
        #expect(!text.contains("passkey"))

        await detail.setArchived(true)
        #expect(detail.deleteMessage(others: 0).hasSuffix("To keep it, leave it in the archive."))
    }

    @Test("archive and restore say so after the vault shows it")
    func archiveAndRestore() async {
        let (detail, vault) = await makeDetail()
        #expect(await detail.setArchived(true) == "“GitHub” archived. Find it in Folders and tools.")
        #expect(vault.item(100)?.archived == true)
        #expect(await detail.setArchived(false) == "“GitHub” restored.")
        #expect(detail.detail?.row.archived == false)
    }

    @Test("a conflict says which version is on the screen and what differs")
    func conflict() async throws {
        let (original, vault) = await makeDetail()
        let copyRow = try #require(vault.items.first { $0.conflictOf == 100 })
        let copy = ItemDetailModel(id: copyRow.id, vault: vault)
        await copy.load()
        let onCopy = try #require(copy.conflict)
        #expect(onCopy.title == "This is a conflict copy of “GitHub”")
        #expect(onCopy.message.hasPrefix("A sync kept two versions. Differs: Password"))
        #expect(onCopy.canCompare)
        #expect(onCopy.other?.id == 100)
        let onOriginal = try #require(original.conflict)
        #expect(onOriginal.title == "This is the original")
        #expect(onOriginal.message.hasPrefix("A sync also kept a conflict copy. Differs: Password"))

        // In the archive the copy waits for nothing, and the original says nothing.
        await copy.setArchived(true)
        #expect(copy.conflict?.message == "A sync kept two versions. This one is in the archive.")
        #expect(copy.conflict?.canCompare == false)
        await original.load()
        #expect(original.conflict == nil)
    }

    @Test("an unknown difference is not guessed")
    func unknownConflict() async throws {
        let (_, vault) = await makeDetail()
        let copy = try #require(vault.items.first { $0.conflictOf == 100 })
        var conflict = try #require(ItemConflict(of: copy.id, in: vault.items))
        #expect(conflict.message == "A sync kept two versions.")
        conflict.comparison = .init(nil)
        #expect(conflict.message.hasSuffix("Apassy cannot say what differs. Open both before you archive one."))
        #expect(!conflict.canCompare)
        let gone = try #require(ItemConflict(of: copy.id, in: [copy]))
        #expect(gone.title == "This is a conflict copy")
        #expect(ItemConflict(of: 102, in: vault.items) == nil)
    }

    @Test("a favorite is toggled from the item")
    func favorite() async {
        let (detail, _) = await makeDetail()
        #expect(!detail.isFavorite)
        detail.toggleFavorite()
        #expect(detail.isFavorite)
    }
}
