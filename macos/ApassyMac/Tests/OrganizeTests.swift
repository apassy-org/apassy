import XCTest

/// Organizing: the selection and its folders with Undo, New Credential, folders, import,
/// duplicates, and sharing links.
final class OrganizeTests: ModelTestCase {
    override func setUp() async throws {
        try await super.setUp()
        try await openVault()
    }

    func testMultiSelectMoveToFolderAndUndo() async throws {
        vault.selection = [2, 3, 10]
        try await until("no detail for three") { self.vault.detail == nil && self.vault.selection.count == 3 }
        let menu = ItemMenuSelection(app)
        XCTAssertTrue(menu.canMove)
        XCTAssertFalse(menu.canEdit)
        XCTAssertFalse(menu.canDelete)

        // Item › Move to Folder…, then the picker's Move.
        vault.folderAction = .init(mode: .move, ids: menu.ids.sorted())
        XCTAssertTrue(app.mainWindowBusy)
        let action = try XCTUnwrap(vault.folderAction)
        vault.folderAction = nil
        let undo = UndoManager()
        vault.undoManager = undo
        await vault.changeFolders(action, to: "infra")

        let moved = await lastCall("move_items")
        XCTAssertEqual(moved?["ids"], [2, 3, 10])
        XCTAssertEqual(moved?["folder"], "infra")
        XCTAssertEqual(moved?["place"], .null)
        for id: UInt64 in [2, 3, 10] { XCTAssertEqual(vault.row(id)?.folders, ["infra"]) }
        XCTAssertEqual(vault.listing.undo, "Undo Move")
        try await until("the undo registers") { undo.canUndo }
        XCTAssertEqual(undo.undoActionName, "Move")

        // Edit › Undo Move.
        undo.undo()
        try await until("the folders come back") { self.vault.row(2)?.folders == ["acme"] }
        XCTAssertEqual(vault.row(10)?.folders, ["acme"])
        XCTAssertNil(vault.listing.undo)
    }

    /// A filter that hides the selected credential clears the selection and its detail.
    func testFilterThatHidesTheSelectionClearsIt() async throws {
        vault.selection = [1]
        try await until("the detail") { self.vault.detail?.id == 1 }
        vault.filter = .archived
        XCTAssertTrue(vault.selection.isEmpty, "GitHub is not archived")
        try await until("no detail") { self.vault.detail == nil }
        vault.filter = .all
        vault.selection = [1]
        vault.filter = .all
        XCTAssertEqual(vault.selection, [1], "an unchanged filter keeps the selection")
    }

    func testMoveFromAFolderReplacesOnlyThatFolder() async throws {
        app.place = .folder("work")
        vault.selection = [1]
        try await until("the detail") { self.vault.detail?.id == 1 }
        await vault.changeFolders(.init(mode: .move, ids: [1]), to: "side")
        let moved = await lastCall("move_items")
        XCTAssertEqual(moved?["place"], "work")
        XCTAssertEqual(vault.row(1)?.folders, ["side"])
    }

    func testRemoveFromThisFolderOnlyInTheFolderItself() async throws {
        app.place = .folder("work")
        vault.selection = [2]
        try await until("the detail") { self.vault.detail?.id == 2 }
        // Stripe live is in Acme, under Work: not in Work itself.
        XCTAssertFalse(ItemMenuSelection(app).canRemoveFromThisFolder)
        app.place = .folder("acme")
        XCTAssertTrue(ItemMenuSelection(app).canRemoveFromThisFolder)
        let undo = UndoManager()
        vault.undoManager = undo
        await vault.removeFromThisFolder([2])
        XCTAssertEqual(vault.row(2)?.folders, [])
        try await until("the undo registers") { undo.canUndo }
        XCTAssertEqual(undo.undoActionName, "Remove")
    }

    /// Undo of a folder change goes to the main window's manager from every entry point:
    /// the picker sheet (whose own manager goes away when it closes), the menu command and
    /// context menu, and a drop on a folder of the sidebar.
    func testFolderChangesUndoInTheMainWindowFromEveryEntryPoint() async throws {
        let main = UndoManager()
        vault.undoManager = main
        // The picker sheet's Move: the sheet closes first, then the change runs.
        vault.folderAction = .init(mode: .move, ids: [2])
        let action = try XCTUnwrap(vault.folderAction)
        vault.folderAction = nil
        await vault.changeFolders(action, to: "infra")
        XCTAssertEqual(vault.row(2)?.folders, ["infra"])
        try await until("the sheet's move undoes in the main window") { main.canUndo }
        XCTAssertEqual(main.undoActionName, "Move")
        main.undo()
        try await until("the sheet's move is undone") { self.vault.row(2)?.folders == ["acme"] }

        // Item › Remove from This Folder, and the row's context menu.
        app.place = .folder("acme")
        await vault.removeFromThisFolder([2])
        XCTAssertEqual(vault.row(2)?.folders, [])
        try await until("the removal undoes in the main window") { main.canUndo }
        XCTAssertEqual(main.undoActionName, "Remove")
        main.undo()
        try await until("the removal is undone") { self.vault.row(2)?.folders == ["acme"] }

        // A drag of two rows onto a folder of the sidebar.
        app.place = .allCredentials
        await vault.drop(["2,3"], on: "infra")
        let dropped = await lastCall("move_items")
        XCTAssertEqual(dropped?["ids"], [2, 3])
        try await until("the drop undoes in the main window") { main.canUndo }
        main.undo()
        try await until("the drop is undone") { self.vault.row(3)?.folders == ["acme"] }
    }

    func testNewCredentialFromAPasteSelectsTheSavedRow() async throws {
        app.place = .decisions
        vault.newCredential()
        XCTAssertTrue(vault.showingNew)
        XCTAssertEqual(vault.newRoute, .paste)
        XCTAssertEqual(app.place, .allCredentials, "New Credential… shows the list")

        let text = "sk_test_demo_not_real_0000"
        let detection = try await XCTUnwrapAsync(await vault.detect(text))
        XCTAssertEqual(detection.rows.count, 1)
        XCTAssertFalse(detection.masked.contains("demo_not_real"), "the mask hides the value")
        let row = detection.rows[0]
        try await vault.addPasted(text: text, rows: [["key": .string(row.key), "title": "Stripe sandbox", "keep": true]], folder: nil)

        let saved = try XCTUnwrap(vault.listing.items.first { $0.name == "Stripe sandbox" })
        XCTAssertEqual(vault.selection, [saved.id])
        XCTAssertEqual(app.place, .allCredentials)
        try await until("its detail") { self.vault.detail?.id == saved.id }
        XCTAssertTrue(vault.groups.flatMap(\.items).contains { $0.id == saved.id }, "the list shows it")
    }

    func testNewCredentialFromAnEnvFileKeepsTheChosenRows() async throws {
        vault.search = "netflix"
        await vault.runSearch()
        vault.filter = .archived
        let text = "RESEND_API_KEY=re_demo_not_real\nANTHROPIC_API_KEY=sk-ant-demo-not-real"
        let detection = try await XCTUnwrapAsync(await vault.detect(text))
        XCTAssertEqual(detection.rows.count, 2)
        let rows: [JSONValue] = detection.rows.enumerated().map { index, row in
            ["key": .string(row.key), "title": .string(row.title), "keep": .bool(index == 0)]
        }
        try await vault.addPasted(text: text, rows: rows, folder: "side")

        XCTAssertEqual(app.place, .folder("side"))
        XCTAssertEqual(vault.search, "", "the search is cleared so the row shows")
        XCTAssertEqual(vault.filter, .all)
        let added = vault.listing.items.filter { $0.folders == ["side"] && $0.createdAt != nil && $0.name.contains("Resend") }
        XCTAssertEqual(added.count, 1)
        XCTAssertFalse(vault.listing.items.contains { $0.name.contains("Anthropic API key") }, "the skipped row is not added")
        XCTAssertEqual(vault.selection, [added[0].id])
        XCTAssertTrue(vault.groups.flatMap(\.items).contains { $0.id == added[0].id })
    }

    func testNewLoginInAFolderSelectsTheSavedRow() async throws {
        app.place = .folder("home")
        vault.newCredential(.login)
        XCTAssertEqual(vault.placeFolderID, "home")
        let form = try await XCTUnwrapAsync(await vault.newForm(kind: "login"))
        XCTAssertEqual(form.fields.map(\.key), ["username", "website"])
        // The login form's request (`NewCredentialView.save`).
        try await vault.addItem([
            "kind": "login", "name": "Library", "service": "", "project": "", "notes": "", "otp": "",
            "folder": "home", "username": "reader@example.com", "website": "library.example", "password": "not-real",
        ])
        let saved = try XCTUnwrap(vault.listing.items.first { $0.name == "Library" })
        XCTAssertEqual(app.place, .folder("home"))
        XCTAssertEqual(vault.selection, [saved.id])
        try await until("its detail") { self.vault.detail?.username == "reader@example.com" }

        // A form without a name shows the message in the sheet: nothing is added.
        do {
            try await vault.addItem(["kind": "login", "name": " "])
            XCTFail("a nameless login is added")
        } catch let error as BackendError {
            XCTAssertEqual(error.code, "invalid_input")
        }
        XCTAssertNil(app.error, "the sheet shows it, not the alert")
    }

    func testFolderNewRenameMoveDelete() async throws {
        // New Folder… in Home.
        vault.newFolder(parent: "home")
        XCTAssertEqual(vault.folderSheet, .new(parent: "home"))
        try await vault.createFolder(named: "Insurance", in: "home")
        let uuid = try XCTUnwrap(vault.listing.folders.first { $0.name == "Insurance" }?.uuid)
        XCTAssertEqual(app.place, .folder(uuid), "the new folder shows")
        XCTAssertEqual(vault.path(of: uuid), "Home › Insurance")
        // The same name again is refused under the field.
        do {
            try await vault.createFolder(named: "insurance", in: "home")
            XCTFail("a second Insurance")
        } catch let error as BackendError {
            XCTAssertEqual(error.code, "invalid_input")
        }

        try await vault.saveFolderName(uuid, "Insurance Papers")
        XCTAssertEqual(vault.folderName(uuid), "Insurance Papers")

        // A folder cannot move under itself; it moves to the top level.
        try await vault.createFolder(named: "Car", in: uuid)
        let car = try XCTUnwrap(vault.listing.folders.first { $0.name == "Car" }?.uuid)
        do {
            try await vault.saveFolderMove(uuid, to: car)
            XCTFail("a folder moved into itself")
        } catch {}
        try await vault.saveFolderMove(uuid, to: nil)
        XCTAssertNil(vault.listing.folders.first { $0.uuid == uuid }?.parent)
        XCTAssertTrue(vault.folderTree.contains { $0.id == uuid })

        // Delete… while the list shows its subfolder: the list shows the parent of the deleted one.
        app.place = .folder(car)
        vault.deleteFolder(uuid)
        XCTAssertEqual(vault.deletingFolder, uuid)
        XCTAssertTrue(vault.deleteFolderMessage(uuid).contains("No credential is deleted"))
        vault.deletingFolder = nil
        await vault.confirmDeleteFolder(uuid)
        XCTAssertNil(vault.folderName(uuid))
        XCTAssertEqual(app.place, .allCredentials)
        XCTAssertNil(vault.listing.folders.first { $0.uuid == car }?.parent, "its subfolder goes to the top level")
    }

    func testDeleteAFolderMovesItsCredentialsToTheParent() async throws {
        app.place = .folder("acme")
        await vault.confirmDeleteFolder("acme")
        XCTAssertEqual(app.place, .folder("work"))
        XCTAssertEqual(vault.row(2)?.folders, ["work"])
    }

    func testImportFlow() async throws {
        let before = vault.listing.items.count
        vault.importFromOnePassword()
        XCTAssertTrue(vault.showingImport)
        // The sheet's steps: read the file, import the chosen items, close.
        let answer = try await app.call("import_read", ["path": "/Users/demo/Downloads/1PasswordExport.1pux"], as: ImportAnswer.self)
        let preview = try XCTUnwrap(answer.preview)
        let selected = preview.items.filter(\.selected).map(\.index)
        XCTAssertEqual(selected, [0, 1, 2])
        let ran: ImportAnswer? = await app.run("import_run", ["selected": .array(selected.map { .number(Double($0)) })])
        await vault.reload()
        XCTAssertEqual(ran?.report?.imported, 3)
        XCTAssertEqual(vault.listing.items.count, before + 3)
        let deleted: ImportAnswer? = await app.run("import_delete_file")
        XCTAssertEqual(deleted?.report?.deleted, true)
        vault.showingImport = false
        let closed: Empty? = await app.run("import_close")
        XCTAssertNotNil(closed)
        XCTAssertNil(app.error)
    }

    func testDuplicatesMergeArchivesTheOthers() async throws {
        try await until("the duplicate groups") { !self.vault.duplicateGroups.isEmpty }
        let group = try XCTUnwrap(vault.duplicateGroups.first { $0.ids.contains(1) })
        XCTAssertEqual(Set(group.ids), [1, 15])
        XCTAssertEqual(vault.duplicateCount, 2)
        vault.filter = .duplicates
        XCTAssertEqual(vault.groups.count, 1)

        vault.findDuplicates()
        XCTAssertTrue(vault.showingDuplicates)
        try await vault.merge(group, keep: 1)
        XCTAssertTrue(vault.duplicateGroups.isEmpty)
        XCTAssertEqual(vault.row(15)?.archived, true)
        XCTAssertEqual(vault.row(1)?.archived, false)
        XCTAssertTrue(vault.groups.isEmpty)
    }

    func testShareLinkCreateAndRevoke() async throws {
        try await select(5)
        vault.sharing = .item(5)
        XCTAssertTrue(app.mainWindowBusy)
        let target = ShareTarget.item(5)
        func load() async throws -> ShareView { try await app.call("share", target.fields) }
        func act(_ action: String, _ fields: [String: JSONValue] = [:]) async {
            var all = target.fields.merging(fields) { $1 }
            all["action"] = .string(action)
            await app.runState("share_act", all)
        }
        var view = try await load()
        XCTAssertEqual(view.name, "Home Wi-Fi")
        XCTAssertTrue(view.links.isEmpty)

        await act("open_form")
        view = try await load()
        let form = try XCTUnwrap(view.form)
        // An e-mail link without addresses: the sheet shows why, no check opens.
        await act("submit", ["expires_in": JSONValue(form.expiresIn), "one_time": true, "emails": true, "addresses": ""])
        XCTAssertNil(app.state?.ownerCheck)
        view = try await load()
        XCTAssertNotNil(view.error)

        await act("submit", ["expires_in": 3600, "one_time": true, "emails": false, "addresses": ""])
        XCTAssertTrue(app.state?.ownerCheck?.action.contains("Home Wi-Fi") == true)
        await confirmOwnerCheck()
        view = try await load()
        XCTAssertEqual(view.links.count, 1)
        XCTAssertEqual(view.made, view.links.first?.uuid)
        XCTAssertNil(view.form)

        await act("revoke", ["uuid": .string(view.links[0].uuid)])
        view = try await load()
        XCTAssertTrue(view.links.isEmpty)
        XCTAssertNil(view.made)

        // Done.
        vault.sharing = nil
        await act("done")
        XCTAssertNil(app.error)
    }

    func testShareOfAFolder() async throws {
        let view: ShareView = try await app.call("share", ShareTarget.folder("home").fields)
        XCTAssertEqual(view.name, "Home")
    }
}

/// `XCTUnwrap` of an async value.
@MainActor
func XCTUnwrapAsync<T>(_ value: @autoclosure () async throws -> T?, file: StaticString = #filePath, line: UInt = #line) async throws -> T {
    let value = try await value()
    return try XCTUnwrap(value, file: file, line: line)
}
