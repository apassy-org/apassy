import Foundation

/// The agents of the demo: Claude Code and Codex on this Mac, a cloud agent, an agent of
/// another Mac, and one disconnected. No token is real.
/// `-ApassyDemoAgentsEmpty` starts with none; `-ApassyDemoAgentsShow token|token-other`
/// starts with a new token waiting for its sheet.
actor DemoAgents: DemoArea {
    private struct Agent {
        var id: UInt64?
        var name: String
        var client: String
        var env: String
        var remote = false
        var projects: [String] = []
        var lastActive: TimeInterval?
        var waits = false
        var disconnected = false
        var connectedAt: TimeInterval
        var note = ""
        var see: [AgentDetail.SeeRow] = []
        var seesAll = true
        var tokenEnd: TimeInterval?
        var runs: Int
        var asked: Int
        var denied: Int

        var key: String {
            id.map { "[\"local\",\"\($0)\"]" } ?? "[\"other\",\"mini\",\"\(name)\"]"
        }
    }

    private struct Fresh {
        var agentName: String
        var host: String
        var rotated: Bool
        var issuedAt: TimeInterval
    }

    private static let now = Date().timeIntervalSince1970
    private static let day: TimeInterval = 86_400
    private static let token = "apassy_agt_DEMO-0000-not-a-real-token"

    private var agents: [Agent]
    private var events: [ActivityEvent]
    private var fresh: Fresh?
    private var remoteOn = true
    private var connectOn = false

    init() {
        let now = Self.now
        let arguments = CommandLine.arguments
        if arguments.contains("-ApassyDemoAgentsEmpty") {
            agents = []
            events = []
        } else {
            agents = [
                Agent(id: 1, name: "Claude Code", client: "claude", env: "this", projects: ["apassy", "acme-billing"],
                      lastActive: now - 40, connectedAt: now - 41 * Self.day,
                      note: "Works on Apassy and Acme billing. Only the Stripe test key for Acme.",
                      see: [.init(item: 8, name: "Stripe live", kind: "never"), .init(item: 7, name: "Billing database", kind: "always_ask")],
                      tokenEnd: now + 49 * Self.day, runs: 214, asked: 31, denied: 4),
                Agent(id: 2, name: "Codex", client: "codex", env: "this", projects: ["acme-billing"],
                      lastActive: now - 700, waits: true, connectedAt: now - 12 * Self.day,
                      see: [.init(item: 9, name: "Stripe test", kind: "only"), .init(item: 11, name: "GitHub deploy bot", kind: "only")],
                      seesAll: false, tokenEnd: now + 78 * Self.day, runs: 58, asked: 12, denied: 1),
                Agent(id: 3, name: "Research Agent", client: "other", env: "this", remote: true,
                      lastActive: now - 2 * 3_600, connectedAt: now - 3 * Self.day, runs: 9, asked: 9, denied: 2),
                Agent(id: nil, name: "Claude Code", client: "claude", env: "mini", projects: ["infra"],
                      lastActive: now - Self.day - 3_000, connectedAt: now - 30 * Self.day,
                      note: "Deploys only.", runs: 33, asked: 5, denied: 0),
                Agent(id: 4, name: "Old CI Script", client: "other", env: "this", disconnected: true,
                      connectedAt: now - 90 * Self.day, runs: 0, asked: 0, denied: 0),
            ]
            events = Self.demoEvents(now: now)
        }
        if let index = arguments.firstIndex(of: "-ApassyDemoAgentsShow"), index + 1 < arguments.count {
            switch arguments[index + 1] {
            case "token": fresh = Fresh(agentName: "Claude Code", host: "claude", rotated: false, issuedAt: now + 1)
            case "token-other": fresh = Fresh(agentName: "CI on GitHub", host: "other", rotated: false, issuedAt: now)
            default: break
            }
        }
    }

    private static func demoEvents(now: TimeInterval) -> [ActivityEvent] {
        func event(_ key: String, _ ago: TimeInterval, agent: String?, kind: String = "Run", credential: String? = nil,
                   project: String = "", outcome: String, mark: String, command: String = "", mac: String = "Studio Mac",
                   remote: Bool = false, production: Bool = false, relay: UInt64? = nil) -> ActivityEvent {
            let connection = kind != "Run" && kind != "Request"
            return ActivityEvent(
                key: key, at: UInt64(now - ago), envName: mac, thisMac: mac == "Studio Mac", agent: agent,
                remoteAgent: remote, kind: kind, connection: connection, run: kind == "Run", credential: credential,
                production: production, project: project, outcome: outcome, mark: mark,
                denied: mark == "denied", relayRun: relay, command: command
            )
        }
        return [
            event("demo-1", 40, agent: "Claude Code", credential: "Stripe test", project: "acme-billing",
                  outcome: "Allowed by bouncer", mark: "allowed_bouncer", command: "stripe customers list --limit 5"),
            event("demo-2", 700, agent: "Codex", credential: "Billing database", project: "acme-billing",
                  outcome: "Waits for you", mark: "waits", command: "psql -c 'select count(*) from invoices'"),
            event("demo-3", 1_900, agent: "Claude Code", credential: "Stripe live", project: "acme-billing",
                  outcome: "Denied by you", mark: "denied", command: "stripe refunds create --charge ch_…",
                  production: true),
            event("demo-4", 2 * 3_600, agent: "Research Agent", credential: "OpenAI API",
                  outcome: "Allowed by you", mark: "allowed", remote: true, relay: 41),
            event("demo-5", 3 * 3_600, agent: "Claude Code", credential: "GitHub deploy bot", project: "apassy",
                  outcome: "Allowed by bouncer", mark: "allowed_bouncer", command: "gh release view"),
            event("demo-6", 5 * 3_600, agent: nil, kind: "Remote access on", outcome: "By you", mark: "neutral"),
            event("demo-7", day + 3_000, agent: "Claude Code", credential: "Cloudflare Workers", project: "infra",
                  outcome: "Allowed on iPhone", mark: "allowed", command: "wrangler deploy", mac: "Mac mini (office)"),
            event("demo-8", day + 7_200, agent: "Codex", credential: "Stripe test", project: "acme-billing",
                  outcome: "Allowed by bouncer", mark: "allowed_bouncer", command: "stripe prices list"),
            event("demo-9", 3 * day, agent: "Research Agent", kind: "Connect", outcome: "By you", mark: "neutral",
                  remote: true),
            event("demo-10", 4 * day, agent: "Old CI Script", kind: "Disconnect", outcome: "By you", mark: "neutral"),
        ]
    }

    func handle(_ method: String, _ request: JSONValue) async -> DemoReply? {
        switch method {
        case "agents":
            return .encode(listing())
        case "agent":
            guard let agent = agents.first(where: { $0.key == request["key"].string }) else {
                return .fail("not_found", "The agent is gone.")
            }
            return .encode(detail(agent))
        case "agent_note":
            guard let index = index(request) else { return .fail("not_found", "The agent is gone.") }
            agents[index].note = request["note"].string ?? ""
            return .ok(.null)
        case "agent_remove_exception":
            guard let index = index(request) else { return .fail("not_found", "The agent is gone.") }
            let item = request["item"].uint64
            let kind = request["kind"].string
            let remove: @Sendable () async -> Void = { [weak self] in await self?.removeSee(index, item) }
            if kind == "only" {
                await remove()
                return .ok(.null)
            }
            return .ownerCheck(action: "Remove the exception of \(agents[index].name): the bouncer then decides each use of this credential.", then: remove)
        case "agent_forget_program":
            return .ok(.null)
        case "agent_choices":
            guard let index = index(request) else { return .fail("not_found", "The agent is gone.") }
            let agent = agents[index]
            let names: [(UInt64, String, String, String)] = [
                (4, "Cloudflare Workers", "api_key", "Cloudflare"), (6, "OpenAI API", "api_key", "OpenAI"),
                (7, "Billing database", "database", ""), (8, "Stripe live", "api_key", "Stripe"),
                (9, "Stripe test", "api_key", "Stripe"), (10, "Anthropic API", "api_key", "Anthropic"),
                (11, "GitHub deploy bot", "api_key", "GitHub"),
            ]
            let listed = Set(agent.see.filter { $0.kind == "only" }.map(\.item))
            let items = names.map { AgentChoices.Item(id: $0.0, name: $0.1, kind: $0.2, service: $0.3, chosen: listed.contains($0.0)) }
            return .encode(AgentChoices(items: items))
        case "agent_choose":
            guard let index = index(request) else { return .fail("not_found", "The agent is gone.") }
            let chosen: [UInt64] = if case .array(let values) = request["chosen"] { values.compactMap(\.uint64) } else { [] }
            let apply: @Sendable () async -> Void = { [weak self] in await self?.choose(index, chosen) }
            let before = Set(agents[index].see.filter { $0.kind == "only" }.map(\.item))
            if Set(chosen).isSubset(of: before) {
                await apply()
                return .ok(.null)
            }
            return .ownerCheck(action: "Let \(agents[index].name) see more credential names. It never sees the values.", then: apply)
        case "agent_disconnect":
            guard let index = index(request) else { return .fail("not_found", "The agent is gone.") }
            agents[index].disconnected = true
            agents[index].waits = false
            return .ok(.null)
        case "agent_connect":
            let host = request["host"].string ?? "other"
            let typed = request["name"].string ?? ""
            let name = typed.isEmpty ? AgentClient(id: host).agentName : typed
            return .ownerCheck(action: "Connect \(name): it gets a new token and sees the names of your credentials, never the values.") { [weak self] in
                await self?.connect(name: name, host: host)
            }
        case "agent_rotate":
            guard let index = index(request) else { return .fail("not_found", "The agent is gone.") }
            let agent = agents[index]
            return .ownerCheck(action: "Give \(agent.name) a new token. The old token stops working.") { [weak self] in
                await self?.setFresh(Fresh(agentName: agent.name, host: agent.client, rotated: true, issuedAt: Date().timeIntervalSince1970))
            }
        case "agent_token":
            guard let fresh else { return .fail("not_found", "No new token waits. Apassy shows a token one time.") }
            let config = """
            {
              "mcpServers" : {
                "apassy" : {
                  "command" : "/Applications/Apassy.app/Contents/MacOS/apassy-mcp",
                  "env" : { "APASSY_AGENT_TOKEN" : "\(Self.token)" }
                }
              }
            }
            """
            let launch: String? = switch fresh.host {
            case "codex": "'/Applications/Apassy.app/Contents/MacOS/apassy-sandbox' -- codex -c sandbox_mode=danger-full-access"
            case "claude", "t3": "MCP_TOOL_TIMEOUT=660000 '/Applications/Apassy.app/Contents/MacOS/apassy-sandbox' -- claude --settings '{\"sandbox\":{\"enabled\":false}}'"
            default: nil
            }
            return .encode(FreshToken(agentName: fresh.agentName, rotated: fresh.rotated, host: fresh.host,
                                      token: Self.token, config: config, launchCommand: launch))
        case "agent_token_status":
            guard let fresh else { return .fail("not_found", "No new token waits.") }
            let age = Date().timeIntervalSince1970 - fresh.issuedAt
            let setup = fresh.host != "other"
            return .encode(TokenStatus(host: fresh.host, setupHost: fresh.host == "codex" ? "codex" : "claude",
                                       busy: setup && age < 2, saved: setup && age >= 2, error: nil,
                                       firstUse: age >= 7))
        case "agent_token_copy", "agent_token_setup":
            return fresh == nil ? .fail("not_found", "No new token waits.") : .ok(.null)
        case "agent_token_done":
            fresh = nil
            return .ok(.null)
        case "agents_remote_access":
            let on = request["on"].bool ?? false
            if on {
                return .ownerCheck(action: "Turn on remote access: cloud agents can then ask to connect to this Mac.") { [weak self] in
                    await self?.setRemote(true)
                }
            }
            remoteOn = false
            return .ok(.null)
        case "agents_connect_route":
            connectOn = request["on"].bool ?? false
            return .ok(.null)
        case "agents_access_fix":
            return .ok(.null)
        case "agents_activity", "agents_activity_more":
            return .encode(ActivityListing(events: events, more: false))
        case "agents_activity_requests":
            let at = UInt64(Self.now - 2 * 3_600)
            return .encode(ProxyRequests(requests: [
                .init(at: at, method: "POST", host: "api.openai.com", result: "200", refused: false),
                .init(at: at + 4, method: "POST", host: "api.openai.com", result: "200", refused: false),
                .init(at: at + 9, method: "GET", host: "evil.example", result: "Refused: wrong host", refused: true),
            ]))
        default:
            return nil
        }
    }

    func summary() async -> JSONValue {
        let fresh: JSONValue = self.fresh.map { ["agent_name": .string($0.agentName), "rotated": .bool($0.rotated)] } ?? .null
        return [
            "active": .number(Double(agents.filter { !$0.disconnected }.count)),
            "expired": 0,
            "fresh": fresh,
        ]
    }

    // MARK: Changes

    private func index(_ request: JSONValue) -> Int? {
        agents.firstIndex { $0.id != nil && $0.id == request["id"].uint64 }
    }

    private func removeSee(_ index: Int, _ item: UInt64?) {
        agents[index].see.removeAll { $0.item == item }
    }

    private func choose(_ index: Int, _ chosen: [UInt64]) {
        let names: [UInt64: String] = [4: "Cloudflare Workers", 6: "OpenAI API", 7: "Billing database", 8: "Stripe live",
                                       9: "Stripe test", 10: "Anthropic API", 11: "GitHub deploy bot"]
        let exceptions = agents[index].see.filter { $0.kind != "only" }
        agents[index].see = chosen.map { .init(item: $0, name: names[$0] ?? "A credential", kind: "only") } + exceptions
        agents[index].seesAll = false
    }

    private func connect(name: String, host: String) {
        if !agents.contains(where: { $0.name == name && $0.id != nil && !$0.disconnected }) {
            let id = (agents.compactMap(\.id).max() ?? 0) + 1
            agents.append(Agent(id: id, name: name, client: host == "t3" ? "t3" : host, env: "this",
                                connectedAt: Date().timeIntervalSince1970,
                                tokenEnd: Date().timeIntervalSince1970 + 90 * Self.day, runs: 0, asked: 0, denied: 0))
        }
        fresh = Fresh(agentName: name, host: host, rotated: false, issuedAt: Date().timeIntervalSince1970)
    }

    private func setFresh(_ new: Fresh) { fresh = new }

    private func setRemote(_ on: Bool) { remoteOn = on }

    // MARK: Answers

    private func listing() -> AgentsListing {
        let environments = [
            AgentEnvironment(key: "this", name: "Studio Mac", thisMac: true, detail: "", note: nil, neverReported: false),
            AgentEnvironment(key: "mini", name: "Mac mini (office)", thisMac: false, detail: "2 min ago", note: nil, neverReported: false),
        ]
        let rows = agents.map { agent in
            AgentRow(key: agent.key, id: agent.id, env: agent.env, name: agent.name, client: agent.client,
                     remote: agent.remote, status: status(agent), tone: agent.waits ? "warning" : status(agent) == "Active now" ? "good" : "neutral",
                     projects: agent.projects, runsToday: "\(agent.runs / 20)", asks: "—", asksOften: false,
                     lastActive: agent.lastActive.map { UInt64($0) }, disconnected: agent.disconnected)
        }
        let access = RemoteAccess(
            on: remoteOn, enabled: true, reading: false,
            address: remoteOn ? "https://studio-mac.tail0demo.ts.net/mcp" : nil, problem: nil, noRemoteAgents: false,
            connect: .init(on: connectOn, enabled: true, line: connectOn ? "On" : "Off", tone: connectOn ? "good" : "neutral",
                           address: connectOn && remoteOn ? "https://studio.node.connect.example/mcp" : nil, certificate: nil),
            help: ["Tailscale Funnel opens only the MCP endpoint and the proxy.", "Credential values stay on this Mac.",
                   "Give a cloud agent the address. It asks to connect; you approve it in Decisions.",
                   "Switching on needs Touch ID. Keep this Mac unlocked and awake."],
            connectHelp: ["Apassy Connect relays encrypted bytes between this Mac and your devices or cloud agents. TLS ends on this Mac."]
        )
        return AgentsListing(environments: agents.isEmpty ? [environments[0]] : environments, agents: rows, remoteAccess: access)
    }

    private func status(_ agent: Agent) -> String {
        if agent.waits { return "Waits for you" }
        guard let last = agent.lastActive else { return "—" }
        return Self.now - last < 120 ? "Active now" : ago(last)
    }

    /// "5 min ago", "2 h ago", "3 Dec", as the backend's `bouncer::ago`.
    private func ago(_ last: TimeInterval) -> String {
        let age = Self.now - last
        if age < 3_600 { return "\(Int(age / 60)) min ago" }
        if age < Self.day { return "\(Int(age / 3_600)) h ago" }
        return Date(timeIntervalSince1970: last).formatted(.dateTime.day().month(.abbreviated))
    }

    private func detail(_ agent: Agent) -> AgentDetail {
        let mac = agent.env == "this" ? "Studio Mac" : "Mac mini (office)"
        // As the backend: "last seen …" on this Mac, the time alone for another Mac.
        let when = agent.lastActive.map { last in
            Self.now - last < 120 ? "last seen now" : agent.env == "this" ? "last seen \(ago(last))" : ago(last)
        } ?? "connected"
        var help: [String] = []
        if agent.remote {
            help.append("An MCP client on the internet. Every run asks you.")
            help.append("Its access renews while it stays connected.")
        }
        let share = agent.runs > 0 ? "\(agent.asked * 100 / agent.runs)%" : nil
        let runs = events.filter { $0.agent == agent.name && $0.run && $0.thisMac == (agent.env == "this") }.prefix(5).map { event in
            AgentDetail.Run(at: event.at, first: event.command.isEmpty ? (event.credential ?? "A credential") : event.command,
                            mono: !event.command.isEmpty,
                            second: [event.command.isEmpty ? event.project : event.credential ?? "", event.outcome].filter { !$0.isEmpty }.joined(separator: " · "),
                            mark: event.mark)
        }
        let local = agent.id != nil
        return AgentDetail(
            key: agent.key, id: agent.id, name: agent.name, client: agent.client, remote: agent.remote, envName: mac,
            thisMac: local, line: "\(mac) · \(when)", help: help,
            tiles: [.init(label: "Runs", value: "\(agent.runs)", share: nil),
                    .init(label: "Asked you", value: "\(agent.asked)", share: share),
                    .init(label: "Denied", value: "\(agent.denied)", share: nil)]
                + (local ? [.init(label: "Median answer", value: "14 s", share: nil)] : []),
            runs: Array(runs),
            canSee: local ? .init(all: agent.seesAll, nothing: !agent.seesAll && !agent.see.contains { $0.kind == "only" }, rows: agent.see) : nil,
            programs: agent.id == 1 ? [.init(id: 1, path: "/opt/homebrew/bin/gh", command: "gh auth token", project: "apassy")] : [],
            projects: agent.projects, connectedAt: UInt64(agent.connectedAt), lastActive: agent.lastActive.map { UInt64($0) },
            disconnected: agent.disconnected, tokenExpired: false, tokenEnd: agent.tokenEnd.map { UInt64($0) },
            tokenLifetimeDays: 90, note: agent.note, editable: local && !agent.disconnected,
            canRotate: local && !agent.disconnected && !agent.remote
        )
    }
}
