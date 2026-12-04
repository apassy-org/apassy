import AppKit
import XCTest

/// The rules that decide what the window offers: the menu commands, the host of the owner
/// check, and the status toast. Pure logic on the models.
final class LogicTests: ModelTestCase {
    // MARK: Menu commands

    func testMenuCommandsNeedTheUnlockedWindowWithNothingOpen() async throws {
        XCTAssertFalse(app.takesCommands, "locked")
        XCTAssertFalse(app.canLock)
        try await openVault()
        XCTAssertTrue(app.takesCommands)
        XCTAssertFalse(app.mainWindowBusy)

        // Each sheet, dialog, alert, or check of the main window holds the commands.
        let opens: [(String, () -> Void, () -> Void)] = [
            ("New Credential", { self.vault.showingNew = true }, { self.vault.showingNew = false }),
            ("folder sheet", { self.vault.folderSheet = .rename("work") }, { self.vault.folderSheet = nil }),
            ("delete folder", { self.vault.deletingFolder = "work" }, { self.vault.deletingFolder = nil }),
            ("Move to Folder", { self.vault.folderAction = .init(mode: .move, ids: [1]) }, { self.vault.folderAction = nil }),
            ("Share", { self.vault.sharing = .folder("work") }, { self.vault.sharing = nil }),
            ("import", { self.vault.showingImport = true }, { self.vault.showingImport = false }),
            ("duplicates", { self.vault.showingDuplicates = true }, { self.vault.showingDuplicates = false }),
            ("hosts", { self.vault.hostsSheet = .variable(1) }, { self.vault.hostsSheet = nil }),
            ("connect agent", { self.agents.showingConnect = true }, { self.agents.showingConnect = false }),
            ("token", { self.agents.showingToken = true }, { self.agents.showingToken = false }),
            ("disconnect", { self.agents.disconnecting = .init(id: 1, name: "A", remote: false) }, { self.agents.disconnecting = nil }),
            ("rotate", { self.agents.rotating = .init(id: 1, name: "A", remote: false) }, { self.agents.rotating = nil }),
            ("choose", { self.agents.choosing = .init(id: 1, name: "A", remote: false) }, { self.agents.choosing = nil }),
            ("alert", { self.app.error = BackendError(code: "x", message: "x") }, { self.app.error = nil }),
        ]
        for (name, open, close) in opens {
            open()
            XCTAssertTrue(app.mainWindowBusy, name)
            XCTAssertFalse(app.takesCommands, name)
            XCTAssertTrue(app.canLock, "\(name): Lock stays")
            close()
            XCTAssertTrue(app.takesCommands, name)
        }
    }

    func testItemMenuFollowsTheSelectionOfTheListInFront() async throws {
        try await openVault()
        var menu = ItemMenuSelection(app)
        XCTAssertTrue(menu.ids.isEmpty)
        XCTAssertFalse(menu.canEdit || menu.canCopySecret || menu.canMove || menu.canDelete)

        vault.selection = [1]
        // Before the detail loads, the row commands work and the detail commands wait.
        menu = ItemMenuSelection(app)
        XCTAssertTrue(menu.canCopySecret)
        XCTAssertTrue(menu.canCopyUsername)
        try await until("the detail") { self.vault.detail?.id == 1 }
        menu = ItemMenuSelection(app)
        XCTAssertTrue(menu.canEdit && menu.canToggleValues && menu.canShare && menu.canArchive && menu.canDelete)
        XCTAssertTrue(menu.canAddToFolder)
        XCTAssertFalse(menu.canRemoveFromThisFolder, "All Credentials is not a folder")

        // An API key has no username to copy.
        try await select(2)
        XCTAssertFalse(ItemMenuSelection(app).canCopyUsername)

        // Decisions in front: the selection behind is not acted on.
        app.place = .decisions
        menu = ItemMenuSelection(app)
        XCTAssertTrue(menu.ids.isEmpty)
        XCTAssertNil(menu.detail)
        XCTAssertFalse(menu.canMove)

        // A stale detail of another credential never counts.
        app.place = .allCredentials
        vault.selection = [3]
        menu = ItemMenuSelection(app)
        XCTAssertNil(menu.detail, "the detail of 2 is not the detail of 3")
        XCTAssertFalse(menu.canEdit)
        XCTAssertNil(ItemMenuSelection(nil).detail)
    }

    // MARK: The owner check's host

    func testAWindowAndItsSheetBothKeyGiveTheCheckToTheSheet() async throws {
        try await openVault()
        app.ownerCheckHosts = ["main", "sheet"]
        try await select(1)
        await vault.toggleReveal(vault.detail!)
        XCTAssertNotNil(app.windowOwnerCheck)
        for order in [["main", "sheet"], ["sheet", "main"]] {
            app.ownerCheckWindow = nil
            for host in order { XCTAssertTrue(app.claimOwnerCheck(host, key: true)) }
            XCTAssertEqual(app.ownerCheckWindow, "sheet", "\(order)")
        }
    }

    func testTheOwnerCheckShowsInTheKeyWindowElseInTheLastHost() async throws {
        try await openVault()
        app.ownerCheckHosts = ["main", "settings"]
        // No check: nobody claims.
        app.claimUnclaimedOwnerCheck("settings")
        XCTAssertNil(app.ownerCheckWindow)

        try await select(1)
        await vault.toggleReveal(vault.detail!)
        XCTAssertNotNil(app.windowOwnerCheck)

        // The key window takes it at once.
        XCTAssertTrue(app.claimOwnerCheck("main", key: true))
        XCTAssertEqual(app.ownerCheckWindow, "main")
        // Settings, behind, does not take it later.
        XCTAssertFalse(app.claimOwnerCheck("settings", key: false))
        app.claimUnclaimedOwnerCheck("settings")
        XCTAssertEqual(app.ownerCheckWindow, "main")

        // With no window in front, the host that opened last takes it.
        app.ownerCheckWindow = nil
        app.claimUnclaimedOwnerCheck("main")
        XCTAssertNil(app.ownerCheckWindow, "main is not the last host")
        app.claimUnclaimedOwnerCheck("settings")
        XCTAssertEqual(app.ownerCheckWindow, "settings")

        // Settings closes: the check goes to the host below.
        app.ownerCheckHostGone("settings")
        XCTAssertNil(app.ownerCheckWindow)
        XCTAssertEqual(app.ownerCheckHosts, ["main"])
        app.claimUnclaimedOwnerCheck("main")
        XCTAssertEqual(app.ownerCheckWindow, "main")

        // A host that does not show it closes: nothing moves.
        app.ownerCheckHosts.append("sheet")
        app.ownerCheckHostGone("sheet")
        XCTAssertEqual(app.ownerCheckWindow, "main")
        await app.runState("owner_check_cancel")
        XCTAssertNil(app.windowOwnerCheck)
    }

    func testAQuestionWindowCheckHasNoMainHost() async throws {
        try await openVault()
        app.ownerCheckHosts = ["main"]
        await decisions.reload()
        let question = try XCTUnwrap(decisions.openDecisions.first { $0.kind == "question" })
        await decisions.answer(question, "once", window: true)
        XCTAssertNotNil(app.state?.ownerCheck)
        XCTAssertNil(app.windowOwnerCheck)
        app.claimUnclaimedOwnerCheck("main")
        XCTAssertNil(app.ownerCheckWindow)
        await app.runState("owner_check_cancel")
    }

    // MARK: The status toast

    func testAnErrorToastIsNotShownBesideItsAlert() async throws {
        XCTAssertFalse(app.alertShowsError("The vault is locked."), "no alert yet")
        let at = Date.now
        app.error = BackendError(code: "locked", message: "The vault is locked.")
        XCTAssertTrue(app.alertShowsError("Anything else"), "an open alert shows no error toast")
        app.error = nil
        // The status line of the same failure comes a moment later: no toast.
        XCTAssertTrue(app.alertShowsError("Some other words", now: at.addingTimeInterval(1)))
        XCTAssertTrue(app.alertShowsError("The vault is locked.", now: at.addingTimeInterval(4)))
        // Later, another failure, or the same words again, is news.
        XCTAssertFalse(app.alertShowsError("Some other words", now: at.addingTimeInterval(4)))
        XCTAssertFalse(app.alertShowsError("The vault is locked.", now: at.addingTimeInterval(600)))
    }

    // MARK: The app icon

    /// The preview has the Apassy icon: the start screen's `NSImage(named: "AppIcon")`
    /// finds it in the bundle that the scheme builds beside the tests.
    func testThePreviewBundleHasTheAppIcon() throws {
        let products = Bundle(for: Self.self).bundleURL.deletingLastPathComponent()
        let app = products.appending(path: "Apassy Preview.app")
        guard let bundle = Bundle(url: app) else {
            throw XCTSkip("The preview app is not built beside the tests: \(app.path)")
        }
        XCTAssertEqual(bundle.object(forInfoDictionaryKey: "CFBundleIconFile") as? String, "AppIcon")
        let icon = try XCTUnwrap(bundle.urlForImageResource("AppIcon"), "AppIcon.icns is in the resources")
        let image = try XCTUnwrap(NSImage(contentsOf: icon))
        XCTAssertGreaterThanOrEqual(image.representations.map(\.pixelsWide).max() ?? 0, 512)
        // Outside a bundle with the icon (this test process), the start screen falls back.
        XCTAssertNil(Bundle.main.urlForImageResource("AppIcon"))
    }
}
