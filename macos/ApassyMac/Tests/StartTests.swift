import XCTest

/// Start, unlock, lock: what the owner sees first and last.
final class StartTests: ModelTestCase {
    func testWrongPassphraseShowsTheAlertAndTheRightOneOpensTheVault() async throws {
        XCTAssertEqual(app.state?.hasVault, true)
        XCTAssertEqual(app.state?.locked, true)

        let wrong = await unlock("not the passphrase")
        XCTAssertFalse(wrong)
        XCTAssertEqual(app.error?.code, "wrong_passphrase")
        XCTAssertEqual(app.state?.locked, true)
        XCTAssertTrue(app.mainWindowBusy, "the alert holds the menu commands")
        // The alert's OK.
        app.error = nil

        try await openVault()
        XCTAssertTrue(app.isOpen)
        XCTAssertNil(app.error)
        XCTAssertEqual(app.place, .allCredentials)
        let sent = await methods()
        XCTAssertEqual(sent.filter { $0 == "unlock" }.count, 2)
        XCTAssertTrue(sent.contains("items"))
        // A call while locked is refused by the backend, never sent from a locked list.
        XCTAssertEqual(sent.firstIndex(of: "items").map { $0 > sent.lastIndex(of: "unlock")! }, true)
    }

    /// The start screen's Connect path shows its empty state only for a signed-in account
    /// whose list is loaded and empty.
    func testConnectStartWithoutAVaultIsTheEmptyState() {
        let empty = StartConnectData(account: .init(kind: "open"), stores: .init(list: []), busy: false)
        XCTAssertTrue(StartConnectView.noVault(empty))
        var one = empty
        one.stores = .init(list: [.init(teamId: "t1", name: "Personal", shared: false)])
        XCTAssertFalse(StartConnectView.noVault(one), "a vault to open")
        var loading = empty
        loading.stores = nil
        XCTAssertFalse(StartConnectView.noVault(loading), "still asking")
        var signedOut = empty
        signedOut.account.kind = "signed_out"
        XCTAssertFalse(StartConnectView.noVault(signedOut), "sign in first")
    }

    /// The lock button of the sidebar (and ⌃⌘L): every area forgets what it showed.
    func testLockClearsEveryArea() async throws {
        try await openVault()
        // Something open in each area.
        try await select(1)
        vault.search = "stripe"
        await vault.runSearch()
        vault.filter = .archived
        vault.showingNew = true
        vault.sharing = .item(1)
        vault.folderSheet = .new(parent: nil)
        app.place = .decisions
        await decisions.reload()
        try await until("a decision is selected") { self.decisions.selection != nil }
        decisions.mode = .history
        await agents.reload()
        agents.selection = .remoteAccess
        agents.showingConnect = true
        settings.visible = true
        await settings.reload()
        XCTAssertNotNil(settings.data)

        await app.runState("lock")

        XCTAssertEqual(app.state?.locked, true)
        XCTAssertEqual(app.place, .allCredentials)
        XCTAssertTrue(vault.listing.items.isEmpty)
        XCTAssertNil(vault.detail)
        XCTAssertTrue(vault.selection.isEmpty)
        XCTAssertEqual(vault.search, "")
        XCTAssertEqual(vault.filter, .all)
        XCTAssertFalse(vault.showingNew)
        XCTAssertNil(vault.sharing)
        XCTAssertNil(vault.folderSheet)
        XCTAssertNil(decisions.list)
        XCTAssertNil(decisions.selection)
        XCTAssertEqual(decisions.mode, .open)
        XCTAssertNil(agents.listing)
        XCTAssertNil(agents.selection)
        XCTAssertFalse(agents.showingConnect)
        XCTAssertNil(settings.data)
        XCTAssertFalse(app.mainWindowBusy)
        try await settle()
        // The loads that were running when it locked do not fill the areas again.
        XCTAssertTrue(vault.listing.items.isEmpty)
        XCTAssertNil(vault.detail)
    }

    /// Lock while the areas still load (a change came just before): a load that the
    /// locked backend refuses shows no alert over the start screen.
    func testLockDuringLoadsShowsNoAlert() async throws {
        try await openVault()
        try await select(1)
        vault.search = "git"
        for _ in 0..<3 {
            Task { await self.vault.reload() }
            Task { await self.decisions.reload() }
            Task { await self.agents.reload() }
            await app.runState("lock")
            try await settle()
            XCTAssertNil(app.error, "no alert after the lock: \(app.error?.message ?? "")")
            XCTAssertTrue(vault.listing.items.isEmpty)
            XCTAssertNil(decisions.list)
            XCTAssertNil(agents.listing)
            app.error = nil
            try await openVault()
        }
    }

    /// Vault › Switch To: the other vault's start screen, then its list.
    func testSwitchToAnotherVaultLocksAndOpensIt() async throws {
        try await openVault()
        try await select(1)
        let vaults = app.state?.start?.vaults ?? []
        XCTAssertEqual(vaults.count, 2)
        let other = try XCTUnwrap(vaults.first { !$0.current })
        await app.runState("vault_switch", ["id": .string(other.id)])
        XCTAssertEqual(app.state?.vaultName, other.name)
        XCTAssertEqual(app.state?.locked, true)
        XCTAssertTrue(vault.listing.items.isEmpty)
        XCTAssertNil(vault.detail)
        try await openVault()
        XCTAssertEqual(app.state?.start?.vaults.first { $0.current }?.id, other.id)
    }

    /// Vault › New Vault…: the create screen, then the new vault opens.
    func testNewVaultFromTheMenu() async throws {
        try await openVault()
        await app.runState("start_step", ["step": "create"])
        XCTAssertEqual(app.state?.locked, true)
        XCTAssertEqual(app.state?.start?.step, "create")
        let short = await app.runState("create", ["name": "Travel", "passphrase": "short", "repeat": "short", "sync_folder": ""])
        XCTAssertFalse(short)
        XCTAssertNotNil(app.error)
        app.error = nil
        let made = await app.runState("create", [
            "name": "Travel", "passphrase": "a-long-demo-passphrase", "repeat": "a-long-demo-passphrase", "sync_folder": "",
        ])
        XCTAssertTrue(made)
        XCTAssertEqual(app.state?.vaultName, "Travel")
        XCTAssertTrue(app.isOpen)
    }

    /// A lock from elsewhere (auto-lock, the command line) arrives with the poll.
    func testLockFromOutsideClearsOnTheNextState() async throws {
        try await openVault()
        try await select(2)
        // The backend locks without the window asking.
        _ = await backend.send(try JSONEncoder().encode(["method": "lock"] as [String: String]))
        await app.refreshState()
        XCTAssertEqual(app.state?.locked, true)
        XCTAssertNil(vault.detail)
        XCTAssertTrue(vault.listing.items.isEmpty)
    }

    func testAnOwnerCheckOfTheMainWindowHoldsTheLockMenu() async throws {
        try await openVault()
        XCTAssertTrue(app.canLock)
        try await select(1)
        await vault.toggleReveal(vault.detail!)
        XCTAssertNotNil(app.state?.ownerCheck)
        XCTAssertFalse(app.canLock, "Lock waits while the main window's check is open")
        await app.runState("owner_check_cancel")
        XCTAssertTrue(app.canLock)
    }
}
