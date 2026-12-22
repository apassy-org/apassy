import Foundation
import Synchronization

public enum FakeAgents {
    public enum Scenario: Sendable {
        case empty, list, waiting, ready, untrusted, other, conflict, writing
        /// The first setup finds the connection of another vault. Replace succeeds.
        case otherVault
        /// The wrapper belongs to an active agent of this vault.
        case alreadyConnected
    }

    /// The synthetic cases match the published contract and need no native core.
    public static let fixtureJSON: String = #"""
    {
      "agents_empty": {"request": {"op": "agents"}, "response": {"ok": true, "result": {"agents": [], "hosts": [{"host": "claude_code", "available": true}, {"host": "codex", "available": true}, {"host": "t3_code", "available": true}, {"host": "other", "available": true}]}}},
      "agents_two": {"request": {"op": "agents"}, "response": {"ok": true, "result": {"agents": [{"id": 7, "name": "Claude Code", "host": "claude_code", "state": "ready", "last_request_at": 1796414520}, {"id": 8, "name": "Codex", "host": "codex", "state": "setting_up", "last_request_at": null}], "hosts": [{"host": "claude_code", "available": true}, {"host": "codex", "available": true}, {"host": "t3_code", "available": true}, {"host": "other", "available": true}]}}},
      "agent_setting_up": {"request": {"op": "agent", "id": 7}, "response": {"ok": true, "result": {"id": 7, "name": "Claude Code", "host": "claude_code", "state": "setting_up", "added_at": 1796390400, "token_expires_at": 1798982400, "config_path": "~/.claude.json", "checklist": [{"step": "mcp_server", "state": "done", "reason": null, "at": null}, {"step": "prompt_hook", "state": "waiting", "reason": null, "at": null}, {"step": "first_request", "state": "waiting", "reason": null, "at": null}], "first_request": null, "prompt": "Run the Apassy sandbox test: in the folder /tmp/apassy/apassy-sandbox, use apassy_run_with_secrets with the credential \"Sandbox test\" and run: test -n \"$SANDBOX_TEST_TOKEN\" && echo ok", "projects": [], "exceptions": []}}},
      "agent_ready": {"request": {"op": "agent", "id": 7, "since": 1796390400}, "response": {"ok": true, "result": {"id": 7, "name": "Claude Code", "host": "claude_code", "state": "ready", "added_at": 1796390400, "token_expires_at": 1798982400, "config_path": "~/.claude.json", "checklist": [{"step": "mcp_server", "state": "done", "reason": null, "at": null}, {"step": "prompt_hook", "state": "done", "reason": null, "at": 1796414460}, {"step": "first_request", "state": "done", "reason": null, "at": 1796414520}], "first_request": {"at": 1796414520, "credential": "Sandbox test", "outcome": "allowed", "log_at": 1796414520}, "prompt": "Run the Apassy sandbox test: in the folder /tmp/apassy/apassy-sandbox, use apassy_run_with_secrets with the credential \"Sandbox test\" and run: test -n \"$SANDBOX_TEST_TOKEN\" && echo ok", "projects": [{"label": "apassy-sandbox", "requests_today": 1, "last_at": 1796414520}], "exceptions": [{"credential": "Stripe live", "rule": "never", "item_id": 13, "revision": 3}]}}},
      "agent_hook_untrusted": {"request": {"op": "agent", "id": 8}, "response": {"ok": true, "result": {"id": 8, "name": "Codex", "host": "codex", "state": "setting_up", "added_at": 1796390400, "token_expires_at": 1798982400, "config_path": "~/.codex/config.toml", "checklist": [{"step": "mcp_server", "state": "done", "reason": null, "at": null}, {"step": "prompt_hook", "state": "waiting", "reason": "hook_untrusted", "at": null}, {"step": "first_request", "state": "waiting", "reason": null, "at": null}], "first_request": null, "prompt": "Run the Apassy sandbox test: in the folder /tmp/apassy/apassy-sandbox, use apassy_run_with_secrets with the credential \"Sandbox test\" and run: test -n \"$SANDBOX_TEST_TOKEN\" && echo ok", "projects": [], "exceptions": []}}},
      "agent_add": {"request": {"op": "agent_add", "host": "codex", "name": null}, "response": {"ok": true, "result": {"setup": "0123456789abcdef0123456789abcdef", "state": "checking"}}},
      "agent_setup_done_codex": {"request": {"op": "agent_setup", "setup": "0123456789abcdef0123456789abcdef"}, "response": {"ok": true, "result": {"state": "done", "agent_id": 8, "error": null, "token": null, "mcp_command": null}}},
      "agent_setup_done_other_token": {"request": {"op": "agent_setup", "setup": "0123456789abcdef0123456789abcdef"}, "response": {"ok": true, "result": {"state": "done", "agent_id": 9, "error": null, "token": "apassy_agt_synthetic", "mcp_command": "/tmp/apassy/apassy-mcp"}}},
      "agent_setup_done_other_again": {"request": {"op": "agent_setup", "setup": "0123456789abcdef0123456789abcdef"}, "response": {"ok": true, "result": {"state": "done", "agent_id": 9, "error": null, "token": null, "mcp_command": "/tmp/apassy/apassy-mcp"}}},
      "agent_setup_failed_conflict": {"request": {"op": "agent_setup", "setup": "0123456789abcdef0123456789abcdef"}, "response": {"ok": true, "result": {"state": "failed", "agent_id": null, "error": {"code": "setup_failed", "message": "~/.claude.json has another server with the name apassy. Remove it there, then try again.", "reason": "config_conflict"}, "token": null, "mcp_command": null}}},
      "agent_remove": {"request": {"op": "agent_remove", "id": 7}, "response": {"ok": true, "result": {"removed": 7, "denied": 2}}},
      "agent_add_busy": {"request": {"op": "agent_add", "host": "codex", "name": null}, "response": {"ok": false, "error": {"code": "busy", "message": "An owner check or agent setup is active."}}}
    }
    """#

    public static func transport(_ scenario: Scenario) async -> FakeTransport {
        let transport = FakeTransport(state: .unlocked)
        await transport.configureAgents(scenario)
        return transport
    }

    fileprivate static func result<T: Decodable>(_ name: String, as type: T.Type) -> T {
        let cases = try! JSONSerialization.jsonObject(with: Data(fixtureJSON.utf8)) as! [String: [String: Any]]
        let data = try! JSONSerialization.data(withJSONObject: cases[name]!["response"]!)
        return try! JSONDecoder().decode(CoreEnvelope<T>.self, from: data).result!
    }
}

extension FakeTransport {
    static var agentsHandlers: [String: Handler] {
        FakeAgentState(.empty).handlers
    }

    public func configureAgents(_ scenario: FakeAgents.Scenario) {
        let preview = FakeAgentState(scenario)
        let itemEdit = FakeItemEdit(removeException: { agent, item, kind in
            preview.removeException(agent: agent, item: item, kind: kind)
        })
        for (op, handler) in itemEdit.handlers { register(op: op, handler: handler) }
        for (op, handler) in preview.handlers {
            register(op: op, handler: handler)
        }
    }
}

private final class FakeAgentState: Sendable {
    private struct State {
        var agents: [UInt64: AgentDetails]
        /// The names of the removed agents that had a run. The report keeps their figures.
        var removed: [UInt64: String] = [:]
        var pending: AgentHost?
        var setup: String?
        var phase: SetupStatus.State = .cancelled
        var check: String?
        var showToken = false
        var addedID: UInt64?
        var failure: SetupStatus.Failure?
    }

    private let state: Mutex<State>
    private let scenario: FakeAgents.Scenario
    private let hosts = FakeAgents.result("agents_empty", as: AgentList.self).hosts

    init(_ scenario: FakeAgents.Scenario) {
        self.scenario = scenario
        let examples: [String] = switch scenario {
        case .list: ["agent_ready", "agent_hook_untrusted"]
        case .waiting: ["agent_setting_up"]
        case .ready: ["agent_ready"]
        case .untrusted: ["agent_hook_untrusted"]
        default: []
        }
        let details = examples.map { FakeAgents.result($0, as: AgentDetails.self) }
        state = Mutex(State(agents: Dictionary(uniqueKeysWithValues: details.map { ($0.id, $0) })))
    }

    var handlers: [String: FakeTransport.Handler] {
        let operations = ["agents", "agent", "agent_add", "agent_setup", "agent_setup_finish", "agent_remove"]
        var result: [String: FakeTransport.Handler] = [:]
        for op in operations {
            let handler: FakeTransport.Handler = { transport, data in
                let request = try JSONDecoder().decode(AgentRequest.self, from: data)
                if request.op == "agent_add" {
                    transport.registerOwnerCheckFinish(subject: "agent_setup") { transport, data in
                        try self.finishCheck(transport, JSONDecoder().decode(CoreRequest.self, from: data))
                    }
                }
                return try self.call(transport, request)
            }
            result[op] = handler
        }
        result["agent_report"] = { transport, data in
            guard let request = try? JSONDecoder().decode(AgentReportRequest.self, from: data),
                  Self.isValid(request) else {
                return try transport.failure("invalid_input", "The request is invalid.")
            }
            switch transport.session.state {
            case .unlocked: break
            case .noVault: return try transport.failure("no_vault", "No vault is open.")
            case .locked, .unknown: return try transport.failure("locked", "Unlock the vault first.")
            }
            return try transport.success(self.report(request))
        }
        return result
    }

    /// The rules of the core: 1 to 31 days, each before the next one, and the last before `until`.
    private static func isValid(_ request: AgentReportRequest) -> Bool {
        let ends = request.days.dropFirst() + [request.until]
        return (1...31).contains(request.days.count) && request.until <= UInt64(Int64.max)
            && zip(request.days, ends).allSatisfy { $0 < $1 }
    }

    /// Synthetic figures. Only an agent with a request has runs, and the days add up to the total.
    private func report(_ request: AgentReportRequest) -> AgentReport {
        typealias Reported = (id: UInt64, name: String, source: AgentReport.Source)
        var active = state.withLock { state -> [Reported] in
            let local: [Reported] = state.agents.values.filter { $0.firstRequest != nil }
                .map { (id: $0.id, name: $0.name, source: .local) }
            let removed: [Reported] = state.removed.map {
                (id: $0.key, name: $0.value, source: .removed)
            }
            return (local + removed).sorted { $0.id < $1.id }
        }
        if scenario == .list { active.append((id: 90, name: "Remote agent", source: .remote)) }
        let days = request.days.enumerated().map { index, since in
            let agents = active.enumerated().map { place, agent in
                let runs = agent.source == .remote ? 2 : 6 + (index * 5 + place * 3) % 14
                let asked = runs / 5
                let denied = index % 3 == 0 ? 1 : 0
                return AgentReport.Agent(
                    id: agent.id, name: agent.name, source: agent.source, runs: runs, asked: asked,
                    denied: denied, allowedWithoutAsking: runs - asked - denied
                )
            }
            let next = index + 1 < request.days.count ? request.days[index + 1] : request.until
            return Self.period(since: since, until: next, agents: agents)
        }
        let agents = active.map { agent in
            let parts = days.flatMap(\.agents).filter { $0.id == agent.id }
            return AgentReport.Agent(
                id: agent.id, name: agent.name, source: agent.source,
                runs: parts.reduce(0) { $0 + $1.runs }, asked: parts.reduce(0) { $0 + $1.asked },
                denied: parts.reduce(0) { $0 + $1.denied },
                allowedWithoutAsking: parts.reduce(0) { $0 + $1.allowedWithoutAsking }
            )
        }
        return AgentReport(
            total: Self.period(since: request.days[0], until: request.until, agents: agents), days: days
        )
    }

    private static func period(since: UInt64, until: UInt64, agents: [AgentReport.Agent]) -> AgentReport.Period {
        let asked = agents.reduce(0) { $0 + $1.asked }
        return AgentReport.Period(
            since: since, until: until, complete: true, runs: agents.reduce(0) { $0 + $1.runs }, asked: asked,
            denied: agents.reduce(0) { $0 + $1.denied },
            allowedWithoutAsking: agents.reduce(0) { $0 + $1.allowedWithoutAsking },
            medianAnswerMs: asked > 0 ? 8_000 : nil, ownerAnswers: asked, agents: agents
        )
    }

    func removeException(agent: UInt64, item: UInt64, kind: String) -> Bool {
        state.withLock { state in
            guard var detail = state.agents[agent] else { return false }
            let count = detail.exceptions.count
            detail.exceptions.removeAll { $0.itemID == item && $0.rule.rawValue == kind }
            state.agents[agent] = detail
            return detail.exceptions.count < count
        }
    }

    func call(_ transport: isolated FakeTransport, _ request: AgentRequest) throws -> String {
        guard transport.session.state == .unlocked else {
            return try transport.failure("locked", "Unlock the vault first.")
        }
        return try state.withLock { state in
            switch request.op {
            case "agents":
                let list = state.agents.values.sorted(by: { $0.id < $1.id }).map { detail in
                    AgentSummary(
                        id: detail.id, name: detail.name, host: detail.host, state: detail.state,
                        lastRequestAt: detail.firstRequest?.at
                    )
                }
                return try transport.success(AgentList(agents: list, hosts: hosts))
            case "agent":
                guard let id = request.id, let agent = state.agents[id] else {
                    return try transport.failure("not_found", "The agent is no longer available.")
                }
                return try transport.success(agent)
            case "agent_add":
                guard let host = request.host else {
                    return try transport.failure("invalid_input", "Select an agent host.")
                }
                guard state.pending == nil else {
                    return try transport.failure("busy", "An owner check or agent setup is active.")
                }
                let setup = UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
                state.setup = setup
                state.pending = host
                state.addedID = nil
                state.showToken = false
                state.failure = nil
                if let refusal = refusal(replace: request.replace == true) {
                    // The core refuses before the owner check.
                    state.phase = .failed
                    state.failure = refusal
                    transport.emit(topics: ["agents"])
                } else {
                    state.phase = .checking
                    prompt(transport, state: &state, method: .touchID)
                }
                return try transport.success(AgentSetupStarted(setup: setup, state: .checking))
            case "agent_setup":
                guard request.setup == state.setup else {
                    return try transport.failure("not_found", "This agent setup is no longer available.")
                }
                return try status(transport, state: &state)
            case "agent_setup_finish":
                if request.setup == state.setup {
                    if let id = state.check { transport.emitOwnerCheck(.cancel(id)) }
                    state.check = nil
                    state.pending = nil
                    state.showToken = false
                    if state.phase == .checking { state.phase = .cancelled }
                    transport.emit(topics: ["agents"])
                }
                return try transport.success(EmptyResult())
            case "agent_remove":
                guard let id = request.id, let agent = state.agents.removeValue(forKey: id) else {
                    return try transport.failure("not_found", "The agent is no longer available.")
                }
                if agent.firstRequest != nil { state.removed[id] = agent.name }
                transport.emit(topics: ["agents"])
                return try transport.success(AgentRemoval(removed: id, denied: 0))
            default: return try transport.failure("invalid_input", "Unknown operation.")
            }
        }
    }

    private struct SetupReply: Codable {
        let state: SetupStatus.State
        var agent_id: UInt64? = nil
        var error: SetupStatus.Failure? = nil
        var token: String? = nil
        var mcp_command: String? = nil
    }

    private func status(_ transport: isolated FakeTransport, state: inout State) throws -> String {
        let reply: SetupReply
        switch state.phase {
        case .done:
            let host = state.addedID.flatMap { state.agents[$0]?.host }
            let example = host == .other
                ? (state.showToken ? "agent_setup_done_other_token" : "agent_setup_done_other_again")
                : "agent_setup_done_codex"
            var added = FakeAgents.result(example, as: SetupReply.self)
            added.agent_id = state.addedID
            state.showToken = false
            return try transport.success(added)
        case .failed:
            reply = state.failure.map { SetupReply(state: .failed, error: $0) }
                ?? FakeAgents.result("agent_setup_failed_conflict", as: SetupReply.self)
        default:
            reply = SetupReply(state: state.phase)
        }
        return try transport.success(reply)
    }

    private func refusal(replace: Bool) -> SetupStatus.Failure? {
        switch scenario {
        case .otherVault where !replace:
            SetupStatus.Failure(
                code: "setup_failed",
                message: "Claude Code is connected to another vault. If you replace the connection, Claude Code stops using that vault.",
                reason: "other_vault"
            )
        case .alreadyConnected:
            SetupStatus.Failure(
                code: "setup_failed",
                message: "Claude Code is already connected as \u{201C}Claude Code\u{201D}. Remove that agent first.",
                reason: "already_connected"
            )
        default: nil
        }
    }

    private func prompt(
        _ transport: isolated FakeTransport, state: inout State, method: OwnerCheck.Method,
        error: OwnerCheck.Failure? = nil
    ) {
        let check = UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
        state.check = check
        transport.emitOwnerCheck(.check(OwnerCheck(
            checkID: check, attempt: 1, question: nil, method: method, title: "Add an agent",
            reason: "Confirm agent setup.", fresh: true, allowPassphrase: method == .touchID,
            error: error, subject: "agent_setup"
        )))
        transport.emit(topics: ["agents"])
    }

    func finishCheck(_ transport: isolated FakeTransport, _ request: CoreRequest) throws -> String {
        try state.withLock { state in
            guard let id = state.check, id == request.checkID, let host = state.pending else {
                return try transport.failure("not_found", "The owner check ended.")
            }
            state.check = nil
            switch request.outcome {
            case .usePassphrase, .unavailable, .notEnrolled, .lockedOut:
                prompt(transport, state: &state, method: .passphrase)
            case .passphrase where request.passphrase != FakeTransport.fixturePassphrase:
                prompt(transport, state: &state, method: .passphrase, error: .wrongPassphrase)
            case .failed:
                prompt(transport, state: &state, method: .touchID, error: .touchIDFailed)
            case .passed, .passphrase:
                state.phase = .writing
                transport.emit(topics: ["agents"])
                if scenario != .writing {
                    let setup = state.setup
                    Task {
                        try? await Task.sleep(for: .milliseconds(150))
                        complete(transport, setup: setup, host: host)
                    }
                }
            default:
                state.phase = .cancelled
                state.pending = nil
                transport.emit(topics: ["agents"])
            }
            return try transport.success(EmptyResult())
        }
    }

    private func complete(_ transport: isolated FakeTransport, setup: String?, host: AgentHost) {
        state.withLock { state in
            guard state.setup == setup, state.phase == .writing else { return }
            if scenario == .conflict {
                state.phase = .failed
            } else {
                let sample = FakeAgents.result(
                    host == .codex ? "agent_hook_untrusted" : "agent_setting_up", as: AgentDetails.self
                )
                let id = (state.agents.keys.max() ?? 6) + 1
                let checklist = host == .other
                    ? [ChecklistStep(step: .token, state: .done, reason: nil, at: sample.addedAt),
                       ChecklistStep(step: .firstRequest, state: .waiting, reason: nil, at: nil)]
                    : sample.checklist
                state.agents[id] = AgentDetails(
                    id: id, name: host == .other ? "Other agent" : host.title, host: host,
                    state: .settingUp, addedAt: sample.addedAt, tokenExpiresAt: sample.tokenExpiresAt,
                    configPath: host == .other ? nil : sample.configPath, checklist: checklist,
                    firstRequest: nil, prompt: sample.prompt, projects: [], exceptions: []
                )
                state.addedID = id
                state.phase = .done
                state.showToken = state.pending == .other
            }
            transport.emit(topics: ["agents"])
        }
    }
}
