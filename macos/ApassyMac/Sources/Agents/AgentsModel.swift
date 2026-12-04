import AppKit
import Observation

/// The agents of the window: its data, loaded from the backend
/// (`src/desktop/headless/agents.rs`), reloaded when `state.changes` grows.
@MainActor
@Observable
final class AgentsModel {
    /// The list column: the agents, or the activity of every agent (egui: Bouncer › Logs).
    enum Mode: String, Hashable, CaseIterable {
        case agents = "Agents"
        case activity = "Activity"
    }

    enum Selection: Hashable {
        case remoteAccess
        case agent(String)
    }

    enum ActivityFilter: String, Hashable, CaseIterable {
        case all = "All Events"
        case runs = "Runs"
        case connections = "Connections"
        case denied = "Denied"
    }

    /// An agent of this Mac that a confirmation dialog asks about.
    struct Target: Identifiable, Hashable {
        var id: UInt64
        var name: String
        var remote: Bool
    }

    struct DayGroup: Identifiable {
        var id: String
        var events: [ActivityEvent]
    }

    @ObservationIgnored unowned let app: AppModel

    private(set) var summary: AgentsSummary?
    /// Nil until the first load.
    private(set) var listing: AgentsListing?
    private(set) var detail: AgentDetail?
    var mode: Mode = .agents {
        didSet { if mode != oldValue { Task { await reload() } } }
    }
    var selection: Selection? {
        didSet { if selection != oldValue { Task { await loadDetail() } } }
    }

    private(set) var activity: ActivityListing?
    var eventSelection: String? {
        didSet { if eventSelection != oldValue { Task { await loadRequests() } } }
    }
    private(set) var requests: [ProxyRequests.Request]?
    var activitySearch = ""
    var activityFilter: ActivityFilter = .all
    /// One agent by name, or all.
    var activityAgent: String?

    // The sheets and dialogs (`agentsSheets()`).
    var showingConnect = false
    var showingToken = false
    var choosing: Target?
    var disconnecting: Target?
    var rotating: Target?
    /// What the closed sheet asked for: it runs after the sheet is gone, so the owner
    /// check (a sheet of its own) can show.
    @ObservationIgnored var pendingConnect: (client: AgentClient, name: String)?
    @ObservationIgnored var pendingChoice: (id: UInt64, chosen: Set<UInt64>)?
    @ObservationIgnored private var tokenSoon = false
    @ObservationIgnored private var demoShown = false

    init(app: AppModel) {
        self.app = app
    }

    /// The vault locked: forget everything.
    func clear() {
        summary = nil
        listing = nil
        detail = nil
        selection = nil
        activity = nil
        eventSelection = nil
        requests = nil
        activitySearch = ""
        activityFilter = .all
        activityAgent = nil
        showingConnect = false
        showingToken = false
        choosing = nil
        disconnecting = nil
        rotating = nil
        pendingConnect = nil
        pendingChoice = nil
    }

    func stateChanged(_ state: BackendState) async {
        summary = Self.decode(state.areas["agents"])
        if summary?.fresh == nil {
            showingToken = false
        } else if !showingToken, !tokenSoon {
            // A new token after the owner check: its sheet opens once the check's sheet
            // is gone.
            tokenSoon = true
            try? await Task.sleep(for: .milliseconds(300))
            tokenSoon = false
            if summary?.fresh != nil, app.state?.ownerCheck == nil {
                showingConnect = false
                showingToken = true
            }
        }
        guard app.place == .agents else { return }
        await reload()
    }

    private static func decode<T: Decodable>(_ value: JSONValue) -> T? {
        guard let data = try? JSONEncoder().encode(value) else { return nil }
        return try? Client.decoder.decode(T.self, from: data)
    }

    func reload() async {
        if let listing = try? await app.call("agents", as: AgentsListing.self) { self.listing = listing }
        showDemoPlace()
        await loadDetail()
        if mode == .activity, let activity = try? await app.call("agents_activity", as: ActivityListing.self) {
            self.activity = activity
        }
    }

    private func loadDetail() async {
        guard case .agent(let key) = selection else {
            detail = nil
            return
        }
        do {
            detail = try await app.call("agent", ["key": .string(key)])
        } catch {
            // The agent is gone (its Mac stopped reporting it).
            detail = nil
            if selection == .agent(key) { selection = nil }
        }
    }

    private func loadRequests() async {
        requests = nil
        guard let run = selectedEvent?.relayRun else { return }
        requests = (try? await app.call("agents_activity_requests", ["relay_run": JSONValue(run)], as: ProxyRequests.self))?.requests
    }

    // MARK: Actions

    func saveNote(_ id: UInt64, _ note: String) async {
        await app.runState("agent_note", ["id": JSONValue(id), "note": .string(note)])
    }

    func removeException(_ id: UInt64, _ row: AgentDetail.SeeRow) async {
        await app.runState("agent_remove_exception", ["id": JSONValue(id), "item": JSONValue(row.item), "kind": .string(row.kind)])
    }

    func forgetProgram(_ id: UInt64, _ program: UInt64) async {
        await app.runState("agent_forget_program", ["id": JSONValue(id), "program": JSONValue(program)])
    }

    func choices(_ id: UInt64) async -> [AgentChoices.Item] {
        await app.run("agent_choices", ["id": JSONValue(id)], as: AgentChoices.self)?.items ?? []
    }

    func disconnect(_ target: Target) async {
        await app.runState("agent_disconnect", ["id": JSONValue(target.id)])
    }

    func rotate(_ target: Target) async {
        await app.runState("agent_rotate", ["id": JSONValue(target.id)])
    }

    /// After the connect sheet closed: register the agent and ask for the owner check.
    func runPending() async {
        if case let (client, name)? = pendingConnect {
            pendingConnect = nil
            await app.runState("agent_connect", ["host": .string(client.rawValue), "name": .string(name)])
        }
        if case let (id, chosen)? = pendingChoice {
            pendingChoice = nil
            await app.runState("agent_choose", ["id": JSONValue(id), "chosen": .array(chosen.sorted().map { JSONValue($0) })])
        }
    }

    func setRemoteAccess(_ on: Bool) async {
        await app.runState("agents_remote_access", ["on": .bool(on)])
    }

    func setConnectRoute(_ on: Bool) async {
        await app.runState("agents_connect_route", ["on": .bool(on)])
    }

    func fix(_ fix: RemoteAccess.Fix) async {
        guard let action = fix.action else { return }
        await app.runState("agents_access_fix", ["action": .string(action), "port": fix.port.map { JSONValue($0) } ?? .null])
    }

    func loadMoreActivity() async {
        if let activity = await app.run("agents_activity_more", as: ActivityListing.self) { self.activity = activity }
    }

    /// Activity of one agent: the list column switches to it.
    func showActivity(of name: String) {
        activityAgent = name
        activityFilter = .all
        activitySearch = ""
        eventSelection = nil
        mode = .activity
    }

    // MARK: The token sheet

    /// The new token: only the sheet keeps it, and drops it when it closes.
    func loadToken() async -> FreshToken? {
        await app.run("agent_token", as: FreshToken.self)
    }

    func tokenStatus() async -> TokenStatus? {
        try? await app.call("agent_token_status", as: TokenStatus.self)
    }

    func copyToken(_ what: String) async {
        await app.runState("agent_token_copy", ["what": .string(what)])
    }

    func setUpAgain(_ host: String) async {
        await app.runState("agent_token_setup", ["host": .string(host)])
    }

    func finishToken() async {
        showingToken = false
        await app.runState("agent_token_done")
    }

    // MARK: What the views show

    var agents: [AgentRow] { listing?.agents ?? [] }

    func rows(in environment: AgentEnvironment) -> [AgentRow] {
        agents.filter { $0.env == environment.key && !$0.disconnected }
    }

    var disconnected: [AgentRow] { agents.filter(\.disconnected) }

    var connectedCount: Int { agents.filter { !$0.disconnected }.count }

    var selectedEvent: ActivityEvent? {
        activity?.events.first { $0.key == eventSelection }
    }

    var activityAgents: [String] {
        Array(Set(activity?.events.compactMap(\.agent) ?? [])).sorted()
    }

    var activityGroups: [DayGroup] {
        let query = activitySearch.trimmingCharacters(in: .whitespaces).lowercased()
        let shown = (activity?.events ?? []).filter { event in
            let kind = switch activityFilter {
            case .all: true
            case .runs: event.run
            case .connections: event.connection
            case .denied: event.denied
            }
            let agent = activityAgent.map { $0 == event.agent } ?? true
            let words = [event.agent ?? "", event.credential ?? "", event.envName, event.project, event.kind, event.outcome, event.command]
            return kind && agent && (query.isEmpty || words.contains { $0.lowercased().contains(query) })
        }
        var groups: [DayGroup] = []
        for event in shown {
            let title = Self.dayTitle(event.date)
            if groups.last?.id == title { groups[groups.count - 1].events.append(event) } else {
                groups.append(DayGroup(id: title, events: [event]))
            }
        }
        return groups
    }

    private static func dayTitle(_ date: Date) -> String {
        let calendar = Calendar.current
        if calendar.isDateInToday(date) { return "Today" }
        if calendar.isDateInYesterday(date) { return "Yesterday" }
        return date.formatted(.dateTime.weekday(.wide).day().month(.wide))
    }

    // MARK: Demo screenshots

    /// `-ApassyDemoAgentsShow agent|other-mac|remote|activity|connect|choose|disconnect|rotate`.
    private func showDemoPlace() {
        guard app.isDemo, !demoShown else { return }
        let arguments = CommandLine.arguments
        guard let index = arguments.firstIndex(of: "-ApassyDemoAgentsShow"), index + 1 < arguments.count else { return }
        demoShown = true
        // `-ApassyDemoAgentsTall`: a tall window, so a snapshot shows a whole page.
        if arguments.contains("-ApassyDemoAgentsTall"), let window = NSApp.windows.first(where: { $0.isVisible && !$0.isSheet }) {
            window.setContentSize(NSSize(width: 1180, height: 1700))
        }
        let claude = agents.first { $0.client == "claude" }
        let target = claude.flatMap { row in row.id.map { Target(id: $0, name: row.name, remote: row.remote) } }
        switch arguments[index + 1] {
        case "agent": selection = claude.map { .agent($0.key) }
        case "cloud": selection = agents.first(where: \.remote).map { .agent($0.key) }
        case "other-mac": selection = agents.first { $0.id == nil }.map { .agent($0.key) }
        case "remote": selection = .remoteAccess
        case "activity":
            mode = .activity
            eventSelection = "demo-2"
        case "connect": showingConnect = true
        case "choose":
            selection = claude.map { .agent($0.key) }
            choosing = target
        case "disconnect":
            selection = claude.map { .agent($0.key) }
            disconnecting = target
        case "rotate":
            selection = claude.map { .agent($0.key) }
            rotating = target
        default: break
        }
    }
}
