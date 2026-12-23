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
    let route = try #require(model.snapshot?.shownRoute(planActive: true))
    let enabled = Task { await model.setEnabled(true, route: route) }
    let check = try await remoteCheck(model)
    await model.finishTouch(check.checkID, outcome: .passed)
    await enabled.value
    #expect(model.snapshot?.route == .connect)
    #expect(model.snapshot?.running == true)
}

@Test func RemoteShownRouteNeedsAnAccountAndAPlan() {
    let off = FakeRemote.snapshot(.off)
    #expect(off.route == nil)
    #expect(off.shownRoute(planActive: true) == .connect)
    #expect(off.shownRoute(planActive: false) == .funnel)
    #expect(FakeRemote.snapshot(.offWithAgent).shownRoute(planActive: true) == .funnel, "Its agents know Funnel's address.")
    #expect(FakeRemote.snapshot(.policy).shownRoute(planActive: true) == .funnel, "A saved choice stays.")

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

@Test func RemoteSnapshotReadsTheRouteOfTheCore() throws {
    let json = #"{"available":true,"unlocked":true,"route_on":true,"starting":false,"running":true,"loaded":true,"address":"https://a.example.test/mcp","problem":null,"agents":[],"route":"connect","connect":{"available":true,"state":"not_on_connect","why":null,"certificate":null}}"#
    let state = try JSONDecoder().decode(RemoteSnapshot.self, from: Data(json.utf8))
    #expect(state.route == .connect)
    #expect(state.connect == .init(available: true, state: .notOnConnect))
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
