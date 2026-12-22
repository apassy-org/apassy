import Foundation
import Testing
@testable import ApassyMacKit

private let work = "fake-Work"
private let refusal = "The active vault changed. Nothing was done. Open the credential again."

/// A form or a sheet of "Personal" stays open while "Work" becomes the active vault. Both vaults have an
/// item 12 with the same revision.
@MainActor
struct RecordUnlockTests {
    private struct Fixture {
        let core: MacCore
        let session: SessionModel
        let edit: ItemEditModel
        let sharing: SharingModel
        /// The unlock of "Personal" before the switch.
        let earlier: String
    }

    /// The fake has no fences. These gates refuse a write as the core does. A write without a fence
    /// goes on, so a test fails when a model loses the unlock that it kept.
    private func fixture() async throws -> Fixture {
        let transport = await FakeMultiVault.transport(.unlocked)
        for op in [
            "item_create", "item_update", "item_archive", "item_environment", "item_delete",
            "folder_create", "folder_items_change", "folder_undo", "link_create",
        ] {
            await transport.registerCallGate(op: op) { fake, _ in
                guard let fence = VaultFence.unlockID,
                      fence != "synthetic-unlock-\(fake.syntheticSessionRevision)" else { return nil }
                return try fake.failure("changed", refusal)
            }
        }
        let core = MacCore(transport: transport)
        let session = SessionModel(core: core)
        await session.load()
        await session.multiVault.start()
        let edit = ItemEditModel(core: core)
        edit.session = session
        return Fixture(
            core: core, session: session, edit: edit, sharing: SharingModel(core: core, session: session),
            earlier: try #require(session.shownUnlockID)
        )
    }

    private func switchToWork(_ f: Fixture) async throws {
        await f.session.multiVault.makeActive(work)
        #expect(f.session.session?.vault?.name == "Work")
        let current = try #require(f.session.shownUnlockID)
        #expect(current != f.earlier)
    }

    @Test func aFormOfTheEarlierVaultDoesNotSaveToAnEqualItem() async throws {
        let f = try await fixture()
        let form = try await f.edit.form(id: 12)
        #expect(form.unlockID == f.earlier)
        try await switchToWork(f)
        let before = try await f.core.item(id: 12)
        #expect(before.revision == form.revision)

        var draft = form.draft
        draft.name = "Renamed"
        await #expect(throws: ItemEditFailure(code: "changed", message: refusal)) {
            try await f.edit.save(draft, original: form, secrets: [:], detailSecrets: [])
        }
        #expect(try await f.core.item(id: 12) == before)

        // A form of the new active vault saves.
        let next = try await f.edit.form(id: 12)
        draft = next.draft
        draft.name = "Renamed in Work"
        _ = try await f.edit.save(draft, original: next, secrets: [:], detailSecrets: [])
        #expect(try await f.core.item(id: 12).name == "Renamed in Work")
    }

    @Test func aFormSavesInItsOwnVault() async throws {
        let f = try await fixture()
        let form = try await f.edit.form(id: 12)
        var draft = form.draft
        draft.name = "Renamed"
        let saved = try await f.edit.save(draft, original: form, secrets: [:], detailSecrets: [])
        #expect(try await f.core.item(id: 12).name == "Renamed")
        // The second step of the same sheet.
        await f.edit.select(id: saved.id, revision: saved.revision)
        await f.edit.changeEnvironment(id: saved.id, revision: saved.revision, to: .production, in: form.unlockID)
        #expect(try await f.core.itemActions(id: 12).production)
    }

    @Test func aSheetOfTheEarlierVaultDoesNotCreateArchiveOrDelete() async throws {
        let f = try await fixture()
        try await switchToWork(f)
        let item = try await f.core.item(id: 12)
        let count = try await f.core.items().count

        var draft = ItemDraft()
        draft.name = "Synthetic key"
        await #expect(throws: ItemEditFailure(code: "changed", message: refusal)) {
            try await f.edit.save(draft, in: f.earlier, secrets: [:], detailSecrets: [])
        }
        await #expect(throws: ItemEditFailure(code: "changed", message: refusal)) {
            try await f.edit.archive(id: 12, revision: item.revision, in: f.earlier)
        }
        await f.edit.select(id: 12, revision: item.revision)
        await f.edit.delete(id: 12, revision: item.revision, in: f.earlier)
        #expect(f.edit.status == .failed(refusal))
        #expect(f.edit.ownerCheck == nil)
        #expect(try await f.core.item(id: 12) == item)
        #expect(try await f.core.items().count == count)
    }

    @Test func aSharingSheetOfTheEarlierVaultChangesNothing() async throws {
        let f = try await fixture()
        await f.sharing.openSheet(target: .item(12))
        try await switchToWork(f)
        let folders = try await f.core.folders()
        let folder = try #require(folders.folders.first).uuid

        await #expect(throws: SharingFailure(code: "changed", message: refusal)) {
            try await f.sharing.createFolder(name: "Late", parent: nil, in: f.earlier)
        }
        await f.sharing.change([.add(id: 12, to: folder)], undoManager: nil, in: f.earlier)
        #expect(f.sharing.error == refusal)
        await f.sharing.createLink(target: .item(12), options: LinkOptions(), in: f.earlier)
        #expect(f.sharing.sheetError == refusal)
        #expect(f.sharing.attempt == nil)
        #expect(try await f.core.folders() == folders)
        #expect(try await f.core.itemFolders(12).isEmpty)
    }

    @Test func aReviewedMoveOfTheEarlierVaultDoesNotMoveAnEqualItem() async throws {
        let f = try await fixture()
        let move = MoveItemModel(sharing: f.sharing, item: 12, vault: f.session.multiVault.activeVault)
        await move.load()
        move.destination = try #require(move.choices.last).destination
        await move.review()
        #expect(move.step == .review)
        try await switchToWork(f)
        #expect(await move.commit(undoManager: nil) == false)
        #expect(move.error == refusal)
        #expect(try await f.core.itemFolders(12).isEmpty)
    }

    @Test func anUndoKeepsTheUnlockOfItsChange() async throws {
        let f = try await fixture()
        let folder = try #require(try await f.core.folders().folders.first).uuid
        let manager = UndoManager()
        manager.groupsByEvent = false
        func change() async throws {
            manager.beginUndoGrouping()
            try await f.sharing.applyFolderChanges([.add(id: 12, to: folder)], undoManager: manager)
            manager.endUndoGrouping()
        }

        try await change()
        manager.undo()
        try await wait { try await f.core.itemFolders(12).isEmpty }
        #expect(f.sharing.error == nil)

        // The sharing model did not get the event of the switch yet, so the undo is still there.
        try await change()
        try await switchToWork(f)
        manager.undo()
        try await wait { f.sharing.error != nil }
        #expect(f.sharing.error == refusal)
    }

    private func wait(_ condition: () async throws -> Bool) async throws {
        for _ in 0..<100 {
            if try await condition() { return }
            try await Task.sleep(for: .milliseconds(10))
        }
        Issue.record("The step did not finish.")
    }
}
