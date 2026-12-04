import XCTest

/// Agents: connect with the owner check, the token shown once, disconnect, rotate.
final class AgentsTests: ModelTestCase {
    override func setUp() async throws {
        try await super.setUp()
        try await openVault()
        app.place = .agents
        await agents.reload()
        XCTAssertFalse(agents.agents.isEmpty)
    }

    func testConnectShowsTheTokenOnceAndForgetsItOnDone() async throws {
        // File › Connect an Agent…, then the sheet's "Connect Claude Code" with a name.
        agents.showingConnect = true
        XCTAssertTrue(app.mainWindowBusy)
        agents.pendingConnect = (.claude, "Claude Code (laptop)")
        agents.showingConnect = false
        await agents.runPending()
        let sent = await lastCall("agent_connect")
        XCTAssertEqual(sent?["host"], "claude")
        XCTAssertEqual(sent?["name"], "Claude Code (laptop)")
        XCTAssertNil(agents.pendingConnect, "it runs once")
        XCTAssertNotNil(app.state?.ownerCheck)
        XCTAssertFalse(agents.showingToken, "the token waits for the check")

        await confirmOwnerCheck()
        try await until("the token sheet") { self.agents.showingToken }
        XCTAssertEqual(agents.summary?.fresh?.agentName, "Claude Code (laptop)")
        let token = try await XCTUnwrapAsync(await agents.loadToken())
        XCTAssertTrue(token.token.hasPrefix("apassy_agt_"))
        XCTAssertTrue(token.config.contains(token.token))
        await agents.copyToken("token")
        XCTAssertNil(app.error)

        // Done: the backend forgets it; it is never shown again.
        await agents.finishToken()
        XCTAssertFalse(agents.showingToken)
        try await settle()
        XCTAssertNil(agents.summary?.fresh)
        XCTAssertFalse(agents.showingToken)
        let again = await agents.loadToken()
        XCTAssertNil(again)
        XCTAssertEqual(app.error?.code, "not_found")
        app.error = nil
        try await until("the new agent") { self.agents.agents.contains { $0.name == "Claude Code (laptop)" } }
    }

    func testCancelledConnectSendsNothing() async throws {
        agents.showingConnect = true
        agents.showingConnect = false
        await agents.runPending()
        let sent = await methods()
        XCTAssertFalse(sent.contains("agent_connect"))
    }

    func testDisconnectAfterConfirmation() async throws {
        let codex = try XCTUnwrap(agents.agents.first { $0.name == "Codex" })
        let id = try XCTUnwrap(codex.id)
        agents.selection = .agent(codex.key)
        try await until("its detail") { self.agents.detail != nil }
        agents.disconnecting = .init(id: id, name: codex.name, remote: codex.remote)
        XCTAssertTrue(app.mainWindowBusy)
        let target = try XCTUnwrap(agents.disconnecting)
        agents.disconnecting = nil
        await agents.disconnect(target)
        await agents.reload()
        XCTAssertTrue(agents.disconnected.contains { $0.id == id })
        XCTAssertEqual(agents.connectedCount, 3)
    }

    func testRotateShowsANewTokenAfterTheCheck() async throws {
        let claude = try XCTUnwrap(agents.agents.first { $0.name == "Claude Code" && $0.id != nil })
        await agents.rotate(.init(id: claude.id!, name: claude.name, remote: false))
        XCTAssertNotNil(app.state?.ownerCheck)
        await confirmOwnerCheck()
        try await until("the token sheet") { self.agents.showingToken }
        XCTAssertEqual(agents.summary?.fresh?.rotated, true)
        await agents.finishToken()
    }

    func testChooseCredentialsMoreAsksTheCheck() async throws {
        let codex = try XCTUnwrap(agents.agents.first { $0.name == "Codex" })
        let items = await agents.choices(codex.id!)
        let chosen = Set(items.filter(\.chosen).map(\.id))
        XCTAssertFalse(chosen.isEmpty)
        agents.pendingChoice = (codex.id!, chosen.union([4]))
        await agents.runPending()
        XCTAssertNotNil(app.state?.ownerCheck)
        await app.runState("owner_check_cancel")
        // Fewer needs no check.
        agents.pendingChoice = (codex.id!, [chosen.first!])
        await agents.runPending()
        XCTAssertNil(app.state?.ownerCheck)
    }

    func testRemoteAccessOnAsksTheCheckOffDoesNot() async throws {
        await agents.setRemoteAccess(false)
        XCTAssertNil(app.state?.ownerCheck)
        await agents.setRemoteAccess(true)
        XCTAssertNotNil(app.state?.ownerCheck)
        await confirmOwnerCheck()
    }

    func testActivityOfOneAgent() async throws {
        agents.showActivity(of: "Claude Code")
        XCTAssertEqual(agents.mode, .activity)
        try await until("the activity") { self.agents.activity != nil }
        XCTAssertTrue(agents.activityGroups.flatMap(\.events).allSatisfy { $0.agent == "Claude Code" })
    }
}
