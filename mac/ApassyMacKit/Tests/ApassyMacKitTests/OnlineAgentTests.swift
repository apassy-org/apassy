import Foundation
import Synchronization
import Testing
@testable import ApassyMacKit

private let address = "https://mac.example.ts.net:8443/mcp"

@Test @MainActor func addAgentOpensThePlaceOfItsSection() async {
    let model = AgentsModel(core: MacCore(transport: await FakeAgents.transport(.other)), simulated: true)
    defer { model.stop() }
    await model.reload()
    model.showAdd()
    #expect(model.addPlace == .local)
    await model.dismissAdd()

    model.showAdd(.remote)
    #expect(model.addPlace == .remote)
    // The remote place never starts a setup of this Mac, so it never makes a local token.
    await model.startSetup()
    guard case .choosing = model.add.phase else { Issue.record("A local setup started."); return }
    #expect(model.ownerCheck == nil)

    model.setAddPlace(.local)
    #expect(model.addPlace == .local)
    await model.startSetup()
    #expect(!model.canChangeAddPlace)
    model.setAddPlace(.remote)
    #expect(model.addPlace == .local, "A setup in progress keeps its place.")
    await model.dismissAdd()
}

@Test func onlineAgentStepsUseTheAddressAndNoLocalSetup() throws {
    #expect(OnlineAgent.allCases.map(\.title) == ["ChatGPT and Dots", "Hermes Agent", "Grok Bot", "Another app"])
    for agent in OnlineAgent.allCases {
        let steps = agent.steps(address: address)
        #expect(!steps.isEmpty)
        let text = (steps.flatMap { [$0.text, $0.copy ?? ""] } + [
            agent.tokenFallback(address: address)?.commands ?? "",
            agent.tokenFallback(address: address)?.use.copy ?? "",
        ]).joined(separator: "\n")
        for local in ["stdio", "APASSY_AGENT_TOKEN", "apassy-mcp", "mcpServers", "apassy_agt_"] {
            #expect(!text.contains(local), "\(agent) must not name the local setup: \(local)")
        }
    }
    #expect(OnlineAgent.hermes.steps(address: address)[0].copy == "hermes mcp add apassy --url \(address) --auth oauth")
    #expect(OnlineAgent.grokBot.steps(address: address)[0].copy?.hasSuffix(address) == true, "No mark after the address.")
    #expect(OnlineAgent.chatGPT.steps(address: address).contains { $0.text.contains("OAuth") })
}

@Test func onlineAgentTokenFollowsTheContract() throws {
    #expect(OnlineAgent.chatGPT.tokenFallback(address: address) == nil, "ChatGPT cannot send a token.")
    let hermes = try #require(OnlineAgent.hermes.tokenFallback(address: address))
    #expect(hermes.commands == "eval \"$(apassy login)\"\napassy agent add-remote \"Hermes Agent\" --days 90")
    #expect(hermes.use.copy == "hermes mcp add apassy --url \(address) --auth header")
    #expect(OnlineAgent.grokBot.tokenFallback(address: address) != nil)
    #expect(OnlineAgent.other.tokenFallback(address: address) != nil)
}

@Test func onlineAgentSaysWhatIsNotConfirmed() {
    let chatGPT = OnlineAgent.chatGPT.cautions(address: address).map(\.text)
    #expect(chatGPT == ["Not confirmed: ChatGPT with port 8443.", "Not confirmed: custom plugins in Dots."])
    #expect(OnlineAgent.chatGPT.cautions(address: "https://k7m2q4x3ca.node.example.test/mcp").count == 1)
    #expect(OnlineAgent.hermes.cautions(address: address).first?.help?.contains("iss") == true)
    #expect(OnlineAgent.grokBot.cautions(address: address).count == 1)
    #expect(OnlineAgent.untested.hasPrefix("Not tested"))
}

@Test func onlineAgentCommandKeepsAnUnusualAddressInOneWord() {
    #expect(OnlineAgent.shellWord(address) == address)
    #expect(OnlineAgent.shellWord("https://a.test/$(id)'x") == "'https://a.test/$(id)'\\''x'")
}

@Test(arguments: [
    FakeRemote.State.unavailable, .locked, .connectNoAddress, .off, .starting, .loading, .notInstalled, .notConnected, .policy, .portTaken, .httpsPublic, .failed,
    .connectOff, .connectStarting, .connectCertificate, .connectReconnecting, .connectNoPlan, .connectNoAccount,
    .connectSignedOut, .connectOffline, .connectTooManyMacs, .connectOtherVault, .connectRemoved, .connectFailed,
])
func onlineSetupStopsAtTheConnectionWithoutAnAddress(_ state: FakeRemote.State) {
    var setup = OnlineAgentSetup(vault: "a")
    let snapshot = FakeRemote.snapshot(state)
    setup.choose(.hermes)
    setup.next(snapshot)
    #expect(setup.step == .connection)
    setup.next(snapshot)
    #expect(setup.step == .connection, "Continue needs an address that works.")
}

@Test(arguments: [FakeRemote.State.on, .connectOn])
func onlineSetupUsesAnyRouteWithAnAddress(_ state: FakeRemote.State) {
    var setup = OnlineAgentSetup(vault: "a")
    setup.next(FakeRemote.snapshot(state))
    #expect(setup.step == .instructions, "Funnel is not required when Connect has an address.")
    setup.back()
    #expect(setup.step == .choosing)
    setup.next(nil)
    #expect(setup.step == .connection)
    setup.next(FakeRemote.snapshot(state))
    #expect(setup.step == .instructions)
}

@Test func onlineSetupShowsOnlyANewAgentOfThisVault() {
    let old = RemoteSnapshot.Agent(id: 1, name: "Old agent"), new = RemoteSnapshot.Agent(id: 9, name: "Hermes Agent")
    var setup = OnlineAgentSetup(vault: "a")
    setup.next(FakeRemote.snapshot(.on, agents: [old]))
    setup.observe(FakeRemote.snapshot(.on, agents: [old]), vault: "a")
    #expect(setup.step == .instructions, "An agent from before is not the new one.")
    // A session event clears the copy for a moment. It is no reason to forget the old agents.
    setup.observe(nil, vault: "a")
    setup.observe(FakeRemote.snapshot(.on, unlocked: false, agents: []), vault: "a")
    setup.observe(FakeRemote.snapshot(.on, agents: [old]), vault: "a")
    #expect(setup.step == .instructions)
    var other = setup
    other.observe(FakeRemote.snapshot(.on, agents: [new]), vault: "b")
    #expect(other.step == .choosing, "An agent of another vault must not end the steps.")
    setup.observe(FakeRemote.snapshot(.on, agents: [old, new]), vault: "a")
    #expect(setup.step == .added)
    #expect(setup.addedAgents == [new])
    setup.observe(FakeRemote.snapshot(.on, agents: [old]), vault: "b")
    #expect(setup.addedAgents.isEmpty)
}

@Test(arguments: [true, false], [true, false])
func onlineSetupShowsEveryNewAgent(together: Bool, token: Bool) {
    let old = RemoteSnapshot.Agent(id: 1, name: "Old")
    let first = RemoteSnapshot.Agent(id: 2, name: "Hermes Agent")
    let second = RemoteSnapshot.Agent(id: 3, name: "Hermes Agent 2")
    var setup = OnlineAgentSetup(vault: "a")
    setup.choose(.hermes)
    setup.next(FakeRemote.snapshot(.on, agents: [old]))
    setup.usesToken = token
    if !together {
        setup.observe(FakeRemote.snapshot(.on, agents: [old, first]), vault: "a")
        #expect(setup.addedAgents == [first])
        #expect(setup.step == (token ? .instructions : .added))
    }
    setup.observe(FakeRemote.snapshot(.on, agents: [old, first, second]), vault: "a")
    #expect(setup.addedAgents == [first, second])
    #expect(setup.step == (token ? .instructions : .added))
    setup.observe(FakeRemote.snapshot(.on, agents: [old, second]), vault: "a")
    #expect(setup.addedAgents == [second])
}

@Test func onlineSetupKeepsTheStepsOfATokenAfterTheAgentAppears() {
    var setup = OnlineAgentSetup(vault: "a")
    setup.choose(.hermes)
    setup.next(FakeRemote.snapshot(.on))
    setup.usesToken = true
    // The Terminal command makes the agent before the owner gives the token to the app.
    setup.observe(FakeRemote.snapshot(.on, agents: [.init(id: 9, name: "Hermes Agent")]), vault: "a")
    #expect(setup.step == .instructions)
    #expect(setup.addedAgents.map(\.name) == ["Hermes Agent"])
    setup.observe(FakeRemote.snapshot(.on, agents: [
        .init(id: 9, name: "Hermes Agent"), .init(id: 10, name: "Another agent")
    ]), vault: "a")
    #expect(setup.addedAgents.map(\.id) == [9, 10])
    #expect(setup.address == address)
}

@Test func onlineSetupKeepsTheAddressWhileTheCopyLoads() {
    var setup = OnlineAgentSetup(vault: "a")
    setup.next(FakeRemote.snapshot(.on))
    setup.observe(nil, vault: "a")
    #expect(setup.address == address, "A session event is no lost address.")
    setup.observe(FakeRemote.snapshot(.off), vault: "a")
    #expect(setup.address == nil)
}

@Test func onlineSetupGoesBackToRepairALostAddress() {
    var setup = OnlineAgentSetup()
    setup.repairConnection()
    #expect(setup.step == .choosing)
    setup.next(FakeRemote.snapshot(.on))
    setup.observe(FakeRemote.snapshot(.notConnected), vault: nil)
    #expect(setup.step == .instructions)
    setup.repairConnection()
    #expect(setup.step == .connection)
}

@Test @MainActor func connectWithoutAnAddressOffersNoOtherRoute() async {
    let fake = await FakeRemote.transport(.connectNoAddress)
    let model = RemoteModel(core: MacCore(transport: fake), simulated: true)
    defer { model.stop() }
    await model.reload()
    #expect(model.snapshot?.connectNote?.line == "No public address yet.")
    #expect(model.snapshot?.connectNote?.action == nil)
    await model.choose(.funnel)
    #expect(model.snapshot?.route == .funnel)
    #expect(model.snapshot?.shownAddress == address)
}

@Test @MainActor func remoteChecksStopOnlyAfterThePageAndTheSheetClose() async throws {
    let fake = await FakeRemote.transport(.on)
    let sent = Mutex<[Bool]>([])
    let log: @Sendable (Bool) -> Void = { visible in sent.withLock { $0.append(visible) } }
    await fake.register(op: "remote_visibility") { fake, data in
        log(try JSONDecoder().decode(RemoteRequest.self, from: data).visible == true)
        return try fake.success(EmptyResult())
    }
    let model = RemoteModel(core: MacCore(transport: fake), simulated: true)
    defer { model.stop() }
    model.setPageVisible(true)
    model.setPageVisible(true)
    model.setPageVisible(false)
    model.setPageVisible(false)
    let deadline = ContinuousClock.now + .seconds(2)
    while sent.withLock({ $0.count }) < 3, ContinuousClock.now < deadline { try await Task.sleep(for: .milliseconds(5)) }
    #expect(sent.withLock { $0 } == [true, true, false])
}
