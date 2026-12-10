import Foundation
import LocalAuthentication
import Testing
@testable import ApassyMacKit

private struct AgentFixtureTransport: CoreTransport {
    let events = AsyncStream<String> { $0.finish() }
    let request: Data
    let response: Data

    func call(_ bytes: CoreRequestBytes) async throws -> String {
        try await String(decoding: callSecret(bytes).consume { Array($0) }, as: UTF8.self)
    }

    func callSecret(_ request: CoreRequestBytes) async throws -> SecretReply {
        try request.consume { bytes in
            let actual = try JSONSerialization.jsonObject(with: Data(bytes.dropLast())) as? NSDictionary
            let expected = try JSONSerialization.jsonObject(with: self.request) as? NSDictionary
            #expect(actual == expected)
        }
        return SecretReply(Array(response))
    }
}

@Test func agentContractDecodesAllFixtures() async throws {
    let fixtureFile = (0..<5).reduce(URL(fileURLWithPath: #filePath)) { url, _ in
        url.deletingLastPathComponent()
    }.appending(path: "docs/contracts/mac-core-v1/fixtures/agents.json")
    let examples = try #require(
        JSONSerialization.jsonObject(with: Data(FakeAgents.fixtureJSON.utf8)) as? NSDictionary
    )
    try #require(FileManager.default.fileExists(atPath: fixtureFile.path))
    let contract = try #require(
        JSONSerialization.jsonObject(with: Data(contentsOf: fixtureFile)) as? NSDictionary
    )
    #expect(contract == examples)
    let cases = try #require(examples as? [String: [String: Any]])
    #expect(cases.count == 12)
    for (name, fixture) in cases {
        let request = try #require(fixture["request"] as? [String: Any])
        let response = try #require(fixture["response"])
        let core = MacCore(transport: AgentFixtureTransport(
            request: try JSONSerialization.data(withJSONObject: request),
            response: try JSONSerialization.data(withJSONObject: response)
        ))
        switch name {
        case "agents_empty", "agents_two":
            let list = try await core.agents()
            #expect(list.agents.count == (name == "agents_empty" ? 0 : 2))
            #expect(list.hosts.allSatisfy { $0.host != .unknown })
            #expect(list.agents.allSatisfy { $0.host != .unknown && $0.state != .unknown })
        case "agent_setting_up", "agent_ready", "agent_hook_untrusted":
            let id = try #require(request["id"] as? UInt64)
            let detail = try await core.agent(id: id, since: request["since"] as? UInt64)
            #expect(detail.id == id)
            #expect(detail.checklist.count == 3)
            #expect(detail.host != .unknown)
            #expect(detail.state != .unknown)
            for step in detail.checklist {
                #expect(step.step != .unknown)
                #expect(step.state != .unknown)
                #expect(step.reason != .unknown)
            }
            #expect(detail.firstRequest?.outcome != .unknown)
            #expect(detail.exceptions.allSatisfy { $0.rule != .unknown })
        case "agent_add":
            #expect(try await core.addAgent(.codex).state == .checking)
        case "agent_add_busy":
            await #expect(throws: CoreError.busy) { try await core.addAgent(.codex) }
        case "agent_setup_done_codex", "agent_setup_done_other_token",
             "agent_setup_done_other_again", "agent_setup_failed_conflict":
            let setup = try #require(request["setup"] as? String)
            let status = try await core.agentSetup(setup)
            #expect(status.state == (name.hasPrefix("agent_setup_failed") ? .failed : .done))
            #expect((status.token != nil) == (name == "agent_setup_done_other_token"))
            #expect((status.error?.reason == "config_conflict") == (name == "agent_setup_failed_conflict"))
            #expect(status.error?.message.contains("Advanced") != true)
            status.token?.clear()
        case "agent_remove": #expect(try await core.removeAgent(id: 7).denied == 2)
        default: Issue.record("Unknown agent fixture: \(name)")
        }
    }
}

@Test func futureAgentStatusStillDecodes() throws {
    let step = try JSONDecoder().decode(ChecklistStep.self, from: Data(
        #"{"step":"future_step","state":"future_state","reason":"future_reason","at":null}"#.utf8
    ))
    #expect(step.step == .unknown)
    #expect(step.state == .unknown)
    #expect(step.reason == .unknown)
}

@Test func addMachineClearsTheTokenOnDoneAndDismiss() {
    var machine = AddAgentMachine()
    machine.choose(.other)
    machine.begin()
    machine.apply(.init(state: .writing, agentID: nil, error: nil, token: nil, mcpCommand: nil))
    guard case .writing = machine.phase else { Issue.record("Expected writing."); return }
    let token = AgentSetupToken("synthetic")
    machine.apply(.init(state: .done, agentID: 1, error: nil, token: token, mcpCommand: "/fake/apassy-mcp"))
    #expect(token.text == "synthetic")
    machine.clearToken()
    #expect(token.text.isEmpty)
    machine = AddAgentMachine(host: .other)
    machine.begin()
    let second = AgentSetupToken("synthetic")
    machine.apply(.init(state: .done, agentID: 2, error: nil, token: second, mcpCommand: nil))
    machine.dismiss()
    #expect(second.text.isEmpty)
}

@Test @MainActor func setupModelFinishesAndShowsTheTokenOnce() async throws {
    let transport = await FakeAgents.transport(.other)
    let core = MacCore(transport: transport)
    let model = AgentsModel(core: core, simulated: true)
    let eventTask = Task {
        for await event in core.events {
            if let event = try? JSONDecoder().decode(CoreEvent.self, from: Data(event.utf8)) {
                await model.receive(event)?.value
            }
        }
    }
    defer { eventTask.cancel() }

    await model.reload()
    model.showAdd()
    model.choose(.other)
    await model.startSetup()
    await waitFor { model.ownerCheck?.subject == "agent_setup" }
    let check = try #require(model.ownerCheck)
    await model.finishTouch(check.checkID, outcome: .passed)
    await waitFor {
        if case .done = model.add.phase { return true }
        return false
    }
    guard case .done(let token?, _) = model.add.phase else {
        Issue.record("The first Other reply did not contain the token.")
        return
    }
    #expect(!token.text.isEmpty)
    await waitFor { model.agents.count == 1 }
    await model.dismissAdd()
    #expect(token.text.isEmpty)

    // The fake refuses a new setup until it receives agent_setup_finish.
    model.showAdd()
    await model.startSetup()
    await waitFor { model.ownerCheck != nil }
    await model.dismissAdd()
    #expect(!model.isAdding)
    #expect(try await core.agents().agents.count == 1)
}

@Test func replaceIsSentOnlyWhenTheOwnerChoseIt() async throws {
    let started = #"{"ok":true,"result":{"setup":"0123456789abcdef0123456789abcdef","state":"checking"}}"#
    for replace in [false, true] {
        var request: [String: Any] = ["op": "agent_add", "host": "claude_code", "name": NSNull()]
        if replace { request["replace"] = true }
        let core = MacCore(transport: AgentFixtureTransport(
            request: try JSONSerialization.data(withJSONObject: request), response: Data(started.utf8)
        ))
        #expect(try await core.addAgent(.claudeCode, replace: replace).state == .checking)
    }
}

@Test func addMachineAsksBeforeItReplacesAnotherVault() {
    var machine = AddAgentMachine(host: .claudeCode)
    let early = machine.beginReplace()
    #expect(!early)
    machine.begin()
    let refusal = SetupStatus.Failure(code: "setup_failed", message: "Connected to another vault.", reason: "other_vault")
    machine.apply(.init(state: .failed, agentID: nil, error: refusal, token: nil, mcpCommand: nil))
    guard case .otherVault(let message) = machine.phase else { Issue.record("Expected a question."); return }
    #expect(message == "Connected to another vault.")
    #expect(!machine.inProgress)
    let replaced = machine.beginReplace()
    #expect(replaced)
    #expect(machine.inProgress)
    let again = machine.beginReplace()
    #expect(!again)
}

@Test @MainActor func replaceRunsTheNormalOwnerCheck() async throws {
    let transport = await FakeAgents.transport(.otherVault)
    let core = MacCore(transport: transport)
    let model = AgentsModel(core: core, simulated: true)
    let eventTask = Task {
        for await event in core.events {
            if let event = try? JSONDecoder().decode(CoreEvent.self, from: Data(event.utf8)) {
                await model.receive(event)?.value
            }
        }
    }
    defer { eventTask.cancel() }

    await model.reload()
    model.showAdd()
    model.choose(.claudeCode)
    await model.startSetup()
    await waitFor {
        if case .otherVault = model.add.phase { return true }
        return false
    }
    #expect(model.ownerCheck == nil)
    await model.replaceConnection()
    await waitFor { model.ownerCheck?.subject == "agent_setup" }
    let check = try #require(model.ownerCheck)
    await model.finishTouch(check.checkID, outcome: .passed)
    await waitFor {
        if case .done = model.add.phase { return true }
        return false
    }
    await model.dismissAdd()
}

@Test @MainActor func stoppingAgentsInvalidatesItsTouchCheck() async throws {
    let core = MacCore(transport: await FakeAgents.transport(.other))
    let model = AgentsModel(core: core, simulated: true)
    await model.reload()
    model.showAdd()
    await model.startSetup()
    await waitFor { model.ownerCheck != nil }

    let check = try #require(model.ownerCheck)
    let context = AgentCheckContext()
    let lease = TouchCheckLease(checkID: check.checkID, context: context)
    #expect(model.attachTouch(lease, checkID: check.checkID))
    model.stop()
    #expect(context.invalidated)
    #expect(model.ownerCheck == nil)
    await model.dismissAdd()
}

@MainActor private final class AgentCheckContext: LAContextProtocol {
    var touchIDAuthenticationAllowableReuseDuration: Double = 0
    var localizedFallbackTitle: String?
    var invalidated = false

    func canEvaluatePolicy(_ policy: LAPolicy, error: NSErrorPointer) -> Bool { true }
    func evaluatePolicy(
        _ policy: LAPolicy, localizedReason: String, reply: @escaping @Sendable (Bool, (any Error)?) -> Void
    ) {}
    func invalidate() { invalidated = true }
}

@MainActor private func waitFor(_ predicate: () -> Bool) async {
    let clock = ContinuousClock()
    let deadline = clock.now + .seconds(3)
    while !predicate(), clock.now < deadline {
        try? await Task.sleep(for: .milliseconds(10))
    }
    #expect(predicate())
}

@MainActor
@Test func removesAgentExceptionOnlyAfterTheOwnerCheck() async throws {
    let transport = await FakeAgents.transport(.ready)
    let model = AgentsModel(core: MacCore(transport: transport))
    defer { model.stop() }
    await model.reload()
    await model.select(7)
    let exception = try #require(model.detail?.exceptions.first)
    let editor = model.exceptionEditor
    await editor.removeException(agent: 7, exception: exception)
    for _ in 0..<100 where editor.ownerCheck == nil { try await Task.sleep(for: .milliseconds(5)) }
    let check = try #require(editor.ownerCheck)
    #expect(model.detail?.exceptions == [exception])
    await editor.submitOwnerCheck(passphrase: VaultPassphrase(FakeTransport.fixturePassphrase), checkID: check.checkID)
    await model.reload()
    #expect(model.detail?.exceptions == [])
}
