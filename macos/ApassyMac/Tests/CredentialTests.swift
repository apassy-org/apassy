import XCTest

/// One credential: select, reveal through the owner check, copy, edit, archive, restore,
/// delete, as the detail column, its toolbar, and the Item menu do.
final class CredentialTests: ModelTestCase {
    override func setUp() async throws {
        try await super.setUp()
        try await openVault()
    }

    func testRevealAsksTheOwnerCheckAndShowsTheValueAfterThePassphrase() async throws {
        try await select(1)
        let detail = try XCTUnwrap(vault.detail)
        XCTAssertFalse(detail.revealed)
        XCTAssertNil(detail.secrets.first?.value)

        await vault.toggleReveal(detail)
        let check = try XCTUnwrap(app.state?.ownerCheck, "the owner check opens")
        XCTAssertFalse(check.question)
        XCTAssertTrue(check.action.contains("secret values"))
        XCTAssertNotNil(app.windowOwnerCheck)
        XCTAssertTrue(app.mainWindowBusy)
        XCTAssertNil(vault.detail?.secrets.first?.value, "nothing shows before the check")
        let reveal = await lastCall("reveal")
        XCTAssertEqual(reveal?["id"].uint64, 1)

        // A wrong passphrase keeps the sheet with its message.
        await confirmOwnerCheck("wrong")
        XCTAssertNotNil(app.state?.ownerCheck?.message)
        XCTAssertNil(vault.detail?.secrets.first?.value)

        await confirmOwnerCheck()
        XCTAssertNil(app.state?.ownerCheck)
        try await until("the value shows") { self.vault.detail?.secrets.first?.value != nil }
        XCTAssertEqual(vault.detail?.revealed, true)
        XCTAssertEqual(vault.detail?.secrets.first?.value, "demo-password-not-real")
        XCTAssertNotNil(vault.detail?.note)
        XCTAssertFalse(app.mainWindowBusy)

        // Hide Values needs no check.
        await vault.toggleReveal(vault.detail!)
        XCTAssertNil(app.state?.ownerCheck)
        try await until("the value hides") { self.vault.detail?.revealed == false }
        XCTAssertNil(vault.detail?.secrets.first?.value)
    }

    func testCancelOfTheOwnerCheckShowsNothing() async throws {
        try await select(2)
        await vault.toggleReveal(vault.detail!)
        XCTAssertNotNil(app.state?.ownerCheck)

        await app.runState("owner_check_cancel")
        XCTAssertNil(app.state?.ownerCheck)
        XCTAssertNil(app.error)
        try await settle()
        XCTAssertEqual(vault.detail?.revealed, false)
        XCTAssertNil(vault.detail?.secrets.first?.value)
    }

    func testCopyGoesThroughTheBackendAfterTheCheck() async throws {
        try await select(10)
        let detail = try XCTUnwrap(vault.detail)
        await vault.copy(detail, field: "password")
        let copy = await lastCall("copy_field")
        XCTAssertEqual(copy?["id"].uint64, 10)
        XCTAssertEqual(copy?["field"].string, "password")
        XCTAssertEqual(copy?["revision"].uint64, detail.revision)
        XCTAssertTrue(app.state?.ownerCheck?.action.contains("Copy the password") == true)
        await confirmOwnerCheck()
        XCTAssertNil(app.state?.ownerCheck)
        XCTAssertEqual(vault.detail?.revealed, false, "a copy shows no value")

        // "Copy Password…" of the Item menu and of a row: the backend names the field.
        await clearCalls()
        await vault.copySecret(of: 10)
        let fromRow = await lastCall("copy_field")
        XCTAssertEqual(fromRow?["id"].uint64, 10)
        XCTAssertEqual(fromRow?["field"], .null)
        await app.runState("owner_check_cancel")
    }

    func testOneTimePasswordShowsAfterTheCheckAndHides() async throws {
        try await select(1)
        let detail = try XCTUnwrap(vault.detail)
        XCTAssertNil(detail.codes.first?.code)
        await vault.showCode(detail, field: "detail_one_time_password")
        await confirmOwnerCheck()
        try await until("the code shows") { self.vault.detail?.codeShown == true }
        await vault.hideCode(vault.detail!, field: "detail_one_time_password")
        try await until("the code hides") { self.vault.detail?.codeShown == false }
    }

    func testEditAndSaveChangesTheDetail() async throws {
        try await select(4)
        await vault.openEdit(4)
        let form = try XCTUnwrap(vault.editing)
        XCTAssertEqual(form.name, "Netflix")
        XCTAssertTrue(app.mainWindowBusy)

        // The edit sheet's request (`CredentialEditView.save`).
        var request: [String: JSONValue] = [
            "id": JSONValue(form.id), "revision": JSONValue(form.revision), "name": "Netflix (family)",
            "service": .string(form.service), "project": .string(form.project), "notes": "Shared with the family.",
            "details": [], "detail_secrets": [],
        ]
        for field in form.fields { request[field.key] = .string(field.value) }
        for secret in form.secrets { request[secret.key] = "" }
        try await vault.save(request)

        XCTAssertNil(vault.editing, "the sheet closes")
        try await until("the new name") { self.vault.detail?.name == "Netflix (family)" }
        XCTAssertEqual(vault.detail?.notes, "Shared with the family.")
        XCTAssertEqual(vault.row(4)?.name, "Netflix (family)")
        XCTAssertGreaterThan(vault.detail?.revision ?? 0, form.revision)

        // A second save of the old form is a conflict: the sheet stays with the message.
        await vault.openEdit(4)
        do {
            try await vault.save(request)
            XCTFail("an old revision saves")
        } catch let error as BackendError {
            XCTAssertEqual(error.code, "conflict")
        }
        XCTAssertNotNil(vault.editing)
        vault.editing = nil
    }

    func testEditWithANewDetailAddsOneEmptyRow() async throws {
        try await select(5)
        await vault.openEdit(5, addDetail: true)
        let form = try XCTUnwrap(vault.editing)
        XCTAssertEqual(form.details.count, 2)
        XCTAssertEqual(form.details.last?.label, "")
        vault.editing = nil
    }

    func testArchiveAndRestoreWithConfirmation() async throws {
        try await select(9)
        // "Archive…" opens the confirmation; its button archives.
        vault.confirmingArchive = vault.detail
        XCTAssertTrue(app.mainWindowBusy)
        let detail = try XCTUnwrap(vault.confirmingArchive)
        vault.confirmingArchive = nil
        await vault.archive(detail)
        XCTAssertNil(app.state?.ownerCheck, "archiving needs no check")
        try await until("archived") { self.vault.detail?.archived == true }
        XCTAssertFalse(vault.groups.flatMap(\.items).contains { $0.id == 9 }, "the list hides it")
        XCTAssertEqual(vault.hiddenArchived, 2)
        XCTAssertEqual(ItemMenuSelection(app).detail?.archived, true)

        // Restore asks for the check.
        await vault.unarchive(9)
        XCTAssertNotNil(app.state?.ownerCheck)
        await confirmOwnerCheck()
        try await until("restored") { self.vault.detail?.archived == false }
        XCTAssertTrue(vault.groups.flatMap(\.items).contains { $0.id == 9 })
    }

    func testDeleteWithConfirmationAndTheCheckRemovesTheCredential() async throws {
        try await select(8)
        vault.confirmingDelete = vault.detail
        let detail = try XCTUnwrap(vault.confirmingDelete)
        vault.confirmingDelete = nil
        await vault.delete(detail)
        let sent = await lastCall("delete")
        XCTAssertEqual(sent?["revision"].uint64, detail.revision)
        XCTAssertNotNil(app.state?.ownerCheck)
        XCTAssertNotNil(vault.row(8), "nothing is deleted before the check")

        await confirmOwnerCheck()
        try await until("gone") { self.vault.row(8) == nil }
        XCTAssertTrue(vault.selection.isEmpty)
        XCTAssertNil(vault.detail)
        XCTAssertNil(app.error)
    }

    func testCancelledDeleteKeepsTheCredential() async throws {
        try await select(8)
        await vault.delete(vault.detail!)
        await app.runState("owner_check_cancel")
        try await settle()
        XCTAssertNotNil(vault.row(8))
        XCTAssertEqual(vault.detail?.id, 8)
    }

    func testAlwaysAskOffAndEnvironmentAskTheCheck() async throws {
        try await select(10)
        XCTAssertEqual(vault.detail?.access?.alwaysAsk, true)
        await vault.setAlwaysAsk(vault.detail!, on: false)
        XCTAssertNotNil(app.state?.ownerCheck)
        await confirmOwnerCheck()
        try await until("always ask off") { self.vault.detail?.access?.alwaysAsk == false }

        // Without a declaration the environment opens the declaration sheet.
        try await select(4)
        XCTAssertEqual(vault.detail?.access?.canChooseEnvironment, false)
        await vault.setEnvironment(vault.detail!, "development")
        if case .declaration(4, let environment)? = vault.hostsSheet {
            XCTAssertEqual(environment, "development")
        } else {
            XCTFail("the declaration sheet opens: \(String(describing: vault.hostsSheet))")
        }
        vault.hostsSheet = nil
    }

    /// The Agent Access footer says the "not set" status once: the Environment row
    /// repeats no note of it, and keeps the note of an environment that waits for the owner.
    func testAgentAccessSaysTheEnvironmentStatusOnce() async throws {
        try await select(4)
        let notSet = try XCTUnwrap(vault.detail?.access)
        XCTAssertEqual(notSet.environment, "Not set")
        XCTAssertNotNil(notSet.environmentNote)
        XCTAssertNil(notSet.shownEnvironmentNote)
        XCTAssertTrue(notSet.status.contains("until you set the environment"))

        try await select(7)
        let unconfirmed = try XCTUnwrap(vault.detail?.access)
        XCTAssertEqual(unconfirmed.shownEnvironmentNote, unconfirmed.environmentNote)
        XCTAssertNotNil(unconfirmed.shownEnvironmentNote)

        try await select(2)
        XCTAssertNil(vault.detail?.access?.shownEnvironmentNote)
        XCTAssertFalse(vault.detail?.access?.status.isEmpty ?? true)
    }
}
