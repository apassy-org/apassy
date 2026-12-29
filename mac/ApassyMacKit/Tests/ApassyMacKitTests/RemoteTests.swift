import Foundation
import Testing
@testable import ApassyMacKit

@MainActor
@Test func RemoteOwnerCheckAllowsOrCancelsTheSwitch() async throws {
    let fake = await FakeRemote.transport(.off)
    let model = RemoteModel(core: MacCore(transport: fake), simulated: true)
    defer { model.stop() }
    await model.reload()
    #expect(model.snapshot?.routeOn == false)

    let cancelled = Task { await model.setEnabled(true) }
    let first = try await remoteCheck(model)
    #expect(first.subject == "remote")
    #expect(first.title == "Turn on remote access from the internet")
    await model.cancel(checkID: first.checkID)
    await cancelled.value
    #expect(model.snapshot?.routeOn == false)
    #expect(model.ownerCheck == nil)

    let enabled = Task { await model.setEnabled(true) }
    let second = try await remoteCheck(model)
    #expect(second.checkID != first.checkID)
    await model.finishTouch(second.checkID, outcome: .passed)
    await enabled.value
    #expect(model.snapshot?.routeOn == true)
    #expect(model.snapshot?.running == true)
    #expect(model.snapshot?.address?.hasSuffix("/mcp") == true)
    await model.setEnabled(false)
    #expect(model.snapshot?.routeOn == false)
}

@MainActor
@Test func RemotePassphraseUsesTheNewCheck() async throws {
    let fake = await FakeRemote.transport(.off)
    let model = RemoteModel(core: MacCore(transport: fake), simulated: true)
    defer { model.stop() }
    await model.reload()

    let enabled = Task { await model.setEnabled(true) }
    let touch = try await remoteCheck(model)
    await model.usePassphrase(checkID: touch.checkID)
    let passphrase = try await remoteCheck(model, method: .passphrase)
    #expect(passphrase.checkID != touch.checkID)
    await model.submitOwnerCheck(passphrase: VaultPassphrase(FakeTransport.fixturePassphrase), checkID: passphrase.checkID)
    await enabled.value
    #expect(model.snapshot?.routeOn == true)
}

@MainActor
@Test func RemoteProblemAndOfflineRemovalUseTheSnapshot() async throws {
    let failed = await FakeRemote.transport(.failed)
    let model = RemoteModel(core: MacCore(transport: failed))
    defer { model.stop() }
    await model.reload()
    #expect(model.snapshot?.problem?.message?.contains("Tailscale did not respond") == true)
    await model.retry()
    #expect(model.snapshot?.problem == nil)

    let offline = await FakeRemote.transport(.offWithAgent)
    let list = RemoteModel(core: MacCore(transport: offline))
    defer { list.stop() }
    await list.reload()
    let agent = try #require(list.snapshot?.agents.first)
    #expect(list.snapshot?.routeOn == false)
    await list.remove(agent.id)
    #expect(list.snapshot?.agents.isEmpty == true)
    await offline.simulateAutoLock()
    let reload = list.receive(CoreEvent(topics: ["session"]))
    #expect(list.snapshot == nil)
    await reload?.value
    #expect(list.snapshot?.unlocked == false)
}

@MainActor
@Test func RemoteRouteFollowsTheChoiceOfTheOwner() async throws {
    let fake = await FakeRemote.transport(.policy)
    let model = RemoteModel(core: MacCore(transport: fake), simulated: true)
    defer { model.stop() }
    await model.reload()
    #expect(model.snapshot?.route == .funnel)
    await model.choose(.connect)
    #expect(model.snapshot?.route == .connect)
    #expect(model.snapshot?.routeOn == true)
    #expect(model.snapshot?.problem == nil)
    await model.choose(.funnel)
    #expect(model.snapshot?.route == .funnel)
}

@MainActor
@Test func RemoteFirstTurnOnSendsTheShownRoute() async throws {
    let fake = await FakeRemote.transport(.off)
    let model = RemoteModel(core: MacCore(transport: fake), simulated: true)
    defer { model.stop() }
    await model.reload()
    let route = try #require(model.snapshot?.shownRoute)
    let enabled = Task { await model.setEnabled(true, route: route) }
    let check = try await remoteCheck(model)
    await model.finishTouch(check.checkID, outcome: .passed)
    await enabled.value
    #expect(model.snapshot?.route == .funnel)
    #expect(model.snapshot?.running == true)
}

@Test func RemoteNeverPreselectsConnect() {
    let off = FakeRemote.snapshot(.off)
    #expect(off.route == nil)
    #expect(off.connect?.available == true)
    #expect(off.shownRoute == .funnel)
    #expect(FakeRemote.snapshot(.offWithAgent).shownRoute == .funnel)
    #expect(FakeRemote.snapshot(.policy).shownRoute == .funnel)
    #expect(FakeRemote.snapshot(.connectOff).shownRoute == .connect, "A saved choice stays.")

    // Connect does not need Tailscale.
    let missing = FakeRemote.snapshot(.notInstalled)
    #expect(missing.problem(on: .funnel)?.kind == .notInstalled)
    #expect(missing.problem(on: .connect) == nil)
    #expect(!missing.canEnable(on: .funnel))
    #expect(missing.canEnable(on: .connect))
    #expect(FakeRemote.snapshot(.failed).problem(on: .connect)?.kind == .failed)
    #expect(!FakeRemote.snapshot(.connectNoPlan).canEnable(on: .connect))
    #expect(!FakeRemote.snapshot(.connectNoAccount).canEnable(on: .connect))
}

@Test(arguments: [
    (FakeRemote.State.connectNoAccount, "No Apassy Connect account.", RemoteSnapshot.ConnectNote.Action.openSettings),
    (.connectNoPlan, "Your plan has no remote access.", .openSettings),
    (.connectSignedOut, "Apassy Connect is signed out.", .openSettings),
    (.connectOffline, "Apassy Connect does not answer.", .checkAgain),
    (.connectTooManyMacs, "Too many Macs on this account.", .openSettings),
    (.connectOtherVault, "The Connect key is in another vault.", nil),
    (.connectRemoved, "This Mac was removed from the account.", .openSettings),
    (.connectFailed, "Apassy Connect did not accept this Mac.", .checkAgain),
    (.connectStarting, "Connecting…", nil),
    (.connectReconnecting, "Reconnecting…", nil),
    (.connectCertificate, "Getting a certificate…", nil),
    (.connectNoAddress, "No public address yet.", nil),
] as [(FakeRemote.State, String, RemoteSnapshot.ConnectNote.Action?)])
func RemoteConnectSaysWhyInOneLine(
    _ state: FakeRemote.State, _ line: String, _ action: RemoteSnapshot.ConnectNote.Action?
) throws {
    let snapshot = FakeRemote.snapshot(state)
    let note = try #require(snapshot.connectNote)
    #expect(note.line == line)
    #expect(note.action == action)
    #expect(note.isProblem == (snapshot.connect?.reason != nil))
    #expect(snapshot.shownAddress == nil)
}

@Test func RemoteShowsOnlyAnAddressThatWorks() throws {
    #expect(FakeRemote.snapshot(.on).shownAddress == "https://mac.example.ts.net:8443/mcp")
    #expect(FakeRemote.snapshot(.on).connectNote == nil)
    #expect(FakeRemote.snapshot(.policy).shownAddress == nil)
    #expect(FakeRemote.snapshot(.connectOn).shownAddress != nil)
    #expect(FakeRemote.snapshot(.connectOn).connectNote == nil)
    #expect(FakeRemote.snapshot(.connectOff).connectNote == nil)

    // An address without its certificate does not work, also when a core sends it.
    let json = #"{"available":true,"unlocked":true,"route_on":true,"starting":false,"running":true,"loaded":true,"address":"https://a.example.test/mcp","problem":null,"agents":[],"route":"connect","connect":{"available":true,"state":"on","why":null,"reason":null,"certificate":"the certificate is on its way"}}"#
    let waiting = try JSONDecoder().decode(RemoteSnapshot.self, from: Data(json.utf8))
    #expect(waiting.shownAddress == nil)
    #expect(waiting.connectNote?.line == "Getting a certificate…")
    #expect(waiting.connectNote?.action == nil, "An order that runs is no reason to leave Connect.")
    #expect(FakeRemote.snapshot(.connectNoAddress).connectNote?.help
        == "Cloud agents need Tailscale Funnel for now. Connect says: the certificate authority could not reach this Mac.")
}

@Test func RemoteSnapshotReadsTheReasonOfTheCore() throws {
    for (word, reason) in [("no_plan", RemoteSnapshot.Connect.Reason.noPlan), ("key_in_other_vault", .keyInOtherVault),
                           ("a_future_reason", .unknown)] {
        let connect = try JSONDecoder().decode(RemoteSnapshot.Connect.self, from: Data(
            #"{"available":true,"state":"reconnecting","why":"A detail","reason":"\#(word)","certificate":null}"#.utf8
        ))
        #expect(connect.reason == reason)
    }
}

@Test func RemoteSnapshotReadsTheRouteOfTheCore() throws {
    let json = #"{"available":true,"unlocked":true,"route_on":true,"starting":false,"running":true,"loaded":true,"address":"https://a.example.test/mcp","problem":null,"agents":[],"route":"connect","connect":{"available":true,"state":"not_on_connect","why":null,"certificate":null}}"#
    let state = try JSONDecoder().decode(RemoteSnapshot.self, from: Data(json.utf8))
    #expect(state.route == .connect)
    #expect(state.connect == .init(available: true, state: .notOnConnect))
}

@MainActor
@Test func RemoteCredentialsKeepACancelledChoiceAndRemoveWithoutChecking() async throws {
    let fake = await FakeRemote.transport(.onWithAgent)
    let model = RemoteModel(core: MacCore(transport: fake), simulated: true)
    defer { model.stop() }
    await model.reload()
    let agent = try #require(model.snapshot?.agents.first)
    model.chooseCredentials(agent, fromSetup: true)
    let choice = try #require(model.choice)
    #expect(choice.loading && choice.fromSetup)
    await model.loadCredentials(choice)
    #expect(!choice.changed && choice.wanted.isEmpty)
    choice.search = "STRIPE"
    let item = try #require(choice.matches.first)
    choice.toggle(item)
    choice.search = "nonexistent"
    #expect(choice.matches.isEmpty && !choice.empty && choice.changed)
    let cancelled = Task { await model.saveCredentials(choice) }
    let check = try await remoteCheck(model)
    #expect(check.subject == "remote" && check.fresh && model.changing)
    await model.cancel(checkID: check.checkID)
    await cancelled.value
    #expect(model.choice === choice && choice.wanted == [item.id])
    #expect(!model.changing && model.ownerCheck == nil)
    let passed = Task { await model.saveCredentials(choice) }
    let retry = try await remoteCheck(model)
    #expect(retry.checkID != check.checkID)
    await model.finishTouch(retry.checkID, outcome: .passed)
    await passed.value
    #expect(model.choice == nil && choice.wanted.isEmpty && choice.search.isEmpty)
    model.chooseCredentials(agent)
    let again = try #require(model.choice)
    await model.loadCredentials(again)
    #expect(again.wanted == [item.id] && !again.changed)
    again.toggle(try #require(again.matches.first(where: { $0.id == item.id })))
    await model.saveCredentials(again)
    #expect(model.choice == nil && model.ownerCheck == nil)
}

@MainActor
@Test func RemoteCredentialsReloadAConflictAndClearOnLock() async throws {
    let fake = await FakeRemote.transport(.offWithAgent)
    let model = RemoteModel(core: MacCore(transport: fake))
    defer { model.stop() }
    await model.reload()
    model.chooseCredentials(try #require(model.snapshot?.agents.first))
    let choice = try #require(model.choice)
    await model.loadCredentials(choice)
    let item = try #require(choice.matches.first)
    for code in ["changed", "sync_failed"] {
        await fake.register(op: "remote_credentials_save") { fake, _ in try fake.failure(code, "Failed.") }
        choice.toggle(item)
        await model.saveCredentials(choice)
        #expect(!choice.changed && choice.hasList)
        #expect(choice.message?.contains(code == "changed" ? "changed" : "Saved") == true)
    }
    choice.search = "Stripe"
    await fake.simulateAutoLock()
    let reload = model.receive(CoreEvent(topics: ["session"]))
    #expect(model.choice == nil && !choice.hasList && choice.search.isEmpty)
    await reload?.value
}

@MainActor
@Test func RemoteCredentialsConsentIncludesHiddenChangesAndDuplicateIDs() async throws {
    let fake = await FakeRemote.transport(.onWithAgent)
    let items = [
        RemoteCredential(id: 1, name: "Key", kind: .apiKey, chosen: true, fixed: false),
        RemoteCredential(id: 2, name: "Key", kind: .apiKey, chosen: false, fixed: false),
        RemoteCredential(id: 3, name: "Key", kind: .login, chosen: false, fixed: false),
    ]
    await fake.register(op: "remote_credentials") { fake, _ in
        try fake.success(RemoteCredentials(seen: "stamp", restricted: true, items: items))
    }
    let model = RemoteModel(core: MacCore(transport: fake))
    defer { model.stop() }
    await model.reload()
    model.chooseCredentials(try #require(model.snapshot?.agents.first))
    let choice = try #require(model.choice)
    await model.loadCredentials(choice)
    choice.toggle(items[0])
    choice.toggle(items[1])
    choice.search = "something else"
    #expect(choice.matches.isEmpty)
    #expect(choice.additions == [items[1]])
    #expect(choice.removals == [items[0]])
    #expect(choice.needsItemID(items[0]) && choice.needsItemID(items[1]))
    #expect(!choice.needsItemID(items[2]))
}

@MainActor
@Test func RemoteCredentialsCloseWithdrawsThePassphraseFallback() async throws {
    let fake = await FakeRemote.transport(.onWithAgent)
    let model = RemoteModel(core: MacCore(transport: fake), simulated: true)
    defer { model.stop() }
    await model.reload()
    let agent = try #require(model.snapshot?.agents.first)
    model.chooseCredentials(agent)
    let choice = try #require(model.choice)
    await model.loadCredentials(choice)
    choice.toggle(try #require(choice.matches.first))
    let saving = Task { await model.saveCredentials(choice) }
    let touch = try await remoteCheck(model)
    await model.usePassphrase(checkID: touch.checkID)
    _ = try await remoteCheck(model, method: .passphrase)
    model.closeCredentials()
    #expect(model.ownerCheck == nil && model.choice == nil && !choice.hasList)
    await saving.value
    #expect(!model.changing)
    model.chooseCredentials(agent)
    let reopened = try #require(model.choice)
    await model.loadCredentials(reopened)
    #expect(reopened.wanted.isEmpty)
}

@MainActor
@Test func RemoteCredentialsSyncFailureSurvivesFailedReload() async throws {
    let fake = await FakeRemote.transport(.onWithAgent)
    let model = RemoteModel(core: MacCore(transport: fake))
    defer { model.stop() }
    await model.reload()
    model.chooseCredentials(try #require(model.snapshot?.agents.first))
    let choice = try #require(model.choice)
    await model.loadCredentials(choice)
    choice.toggle(try #require(choice.matches.first))
    await fake.register(op: "remote_credentials_save") { fake, _ in try fake.failure("sync_failed", "Saved.") }
    await fake.register(op: "remote_credentials") { fake, _ in try fake.failure("remote_failed", "Read failed.") }
    await model.saveCredentials(choice)
    #expect(!choice.hasList && !choice.loading)
    #expect(choice.message == "Saved, but the node could not update.")
}

@MainActor
@Test func RemoteCredentialsHandleEmptyVaultAndAgentRemoval() async throws {
    let fake = await FakeRemote.transport(.onWithAgent)
    await fake.register(op: "remote_credentials") { fake, _ in
        try fake.success(RemoteCredentials(seen: "empty", restricted: true, items: []))
    }
    let model = RemoteModel(core: MacCore(transport: fake))
    defer { model.stop() }
    await model.reload()
    let agent = try #require(model.snapshot?.agents.first)
    model.chooseCredentials(agent)
    let choice = try #require(model.choice)
    await model.loadCredentials(choice)
    #expect(choice.empty && !choice.changed)
    await model.remove(agent.id)
    #expect(!choice.hasList && choice.message == "This agent was removed.")
}

@Test func RemoteCredentialsWireUsesOnlyMetadataAndTheSeenList() throws {
    let data = Data(#"{"seen":"stamp","restricted":true,"items":[{"id":7,"name":"Key","kind":"api_key","chosen":false,"fixed":true}]}"#.utf8)
    let list = try JSONDecoder().decode(RemoteCredentials.self, from: data)
    #expect(list.items.first?.kind == .apiKey && list.items.first?.fixed == true)
    let request = RemoteRequest(op: "remote_credentials_save", id: 8, seen: list.seen, wanted: [9])
    let wire = try JSONSerialization.jsonObject(with: JSONEncoder().encode(request)) as? NSDictionary
    #expect(wire == ["op": "remote_credentials_save", "id": 8, "seen": "stamp", "wanted": [9]] as NSDictionary)
}

@MainActor
private func remoteCheck(_ model: RemoteModel, method: OwnerCheck.Method = .touchID) async throws -> OwnerCheck {
    let deadline = ContinuousClock.now + .seconds(2)
    while ContinuousClock.now < deadline {
        if let check = model.ownerCheck, check.method == method { return check }
        try await Task.sleep(for: .milliseconds(5))
    }
    return try #require(nil as OwnerCheck?, "The remote owner check did not appear.")
}
