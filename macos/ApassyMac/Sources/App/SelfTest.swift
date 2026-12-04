#if DEBUG && APASSY_DEV_CORE
import AppKit

/// `-ApassySelfTest <report.json>` (Debug builds on the real backend): check that the
/// window's models read what the Rust backend answers. It creates a synthetic vault (or
/// opens the one of an earlier run), adds credentials of each kind, an agent and a folder,
/// calls every read of every area as the views do, decodes each answer with the model
/// that the view uses, runs guarded actions through the owner check, and checks the wake
/// path. A missing or mistyped field fails; a field that the backend sends and no model
/// reads is listed as `unread`. It writes the report and exits 0 when nothing failed.
/// `-ApassySelfTestMCP <apassy-mcp>` (`cargo build --bin apassy-mcp`) lets the agent ask
/// through its MCP adapter, so Decisions, History and Activity have rows to decode.
///
///   APASSY_MAC_CONFIGURATION=Debug APASSY_CORE_PROFILE=dev scripts/build-mac-native.sh
///   d=$(mktemp -d); mkdir -m 700 $d/home $d/data    # short: the owner socket's path
///   HOME=$d/home APASSY_DEBUG_DATA_DIR=$d/data "…/Apassy Preview" -ApassySelfTest report.json
///
/// `-ApassySelfTestOpen <vault|decisions|history|agents|activity>` with `-ApassySnapshot`: open the
/// self-test vault at that place for a snapshot of the real backend instead.
///
/// Only with a dev backend (`APASSY_CORE_PROFILE=dev`, `APASSY_DEV_CORE`): a release one
/// ignores `APASSY_DEBUG_DATA_DIR`. It refuses to run unless `APASSY_DEBUG_DATA_DIR` and
/// `HOME` point away from the owner's home: it must never touch real data.
@MainActor
final class SelfTest {
    static let passphrase = "self-test-passphrase-not-secret-1"

    private let app: AppModel
    private var checks: [JSONValue] = []
    private var failed = 0

    private init(app: AppModel) {
        self.app = app
    }

    static func scheduleIfAsked(_ app: AppModel) {
        let arguments = CommandLine.arguments
        let report = arguments.firstIndex(of: "-ApassySelfTest").flatMap { $0 + 1 < arguments.count ? arguments[$0 + 1] : nil }
        let place = arguments.firstIndex(of: "-ApassySelfTestOpen").flatMap { $0 + 1 < arguments.count ? arguments[$0 + 1] : nil }
        guard report != nil || place != nil else { return }
        FileHandle.standardError.write(Data("self-test: start\n".utf8))
        guard isolated() else {
            FileHandle.standardError.write(Data("self-test: set APASSY_DEBUG_DATA_DIR and HOME to a temporary folder\n".utf8))
            exit(2)
        }
        // The isolated folders, 0700, when the caller cannot make them: the sandboxed runner
        // of the UI tests reads /tmp but cannot write there (RealBackendUITests).
        for key in ["HOME", "APASSY_DEBUG_DATA_DIR"] {
            guard let path = ProcessInfo.processInfo.environment[key] else { continue }
            try? FileManager.default.createDirectory(atPath: path, withIntermediateDirectories: true,
                                                     attributes: [.posixPermissions: 0o700])
        }
        let test = SelfTest(app: app)
        Task {
            if let report {
                // No window: the models run without their views, and the owner's focus stays.
                NSApp.setActivationPolicy(.accessory)
                app.start()
                await test.run()
                test.write(to: report)
                exit(test.failed == 0 ? 0 : 1)
            } else if let place {
                await test.open(place)
            }
        }
    }

    /// The data folder and the home are not the owner's.
    private static func isolated() -> Bool {
        let environment = ProcessInfo.processInfo.environment
        guard let data = environment["APASSY_DEBUG_DATA_DIR"], !data.isEmpty,
              let home = environment["HOME"], let entry = getpwuid(getuid()), let real = entry.pointee.pw_dir else { return false }
        // Compare resolved paths: "~/", "..", or a symlink must not reach the owner's home.
        func resolved(_ path: String) -> String {
            URL(fileURLWithPath: path).standardizedFileURL.resolvingSymlinksInPath().path
        }
        let owner = resolved(String(cString: real))
        return [home, data].allSatisfy { path in
            let path = resolved(path)
            return path != owner && !path.hasPrefix(owner + "/")
        }
    }

    // MARK: The run

    private func run() async {
        // The check of unread fields checks itself first.
        let probe = Self.unread(["a": 1, "b": [["c": 2, "d": nil]]], ["a": 1, "b": [[:]]], path: "")
        record("unread fields are found", ok: probe == [".b[].c"], error: "found \(probe)")
        guard await setUp() else { return }
        await vault()
        await decisions()
        await agents()
        await settings()
        await guardedActions()
        await wakePath()
        await lockAndUnlock()
    }

    /// Wait for the backend, then create and fill the vault, or unlock the earlier one.
    private func setUp() async -> Bool {
        for _ in 0..<100 where app.state == nil { try? await Task.sleep(for: .milliseconds(100)) }
        guard let state = await read("state (start)", "state", as: BackendState.self) else { return false }
        summary("start summary (start)", state, "start", as: StartSummary.self)
        await read("connect_start", "connect_start", as: StartConnectData.self)
        if state.hasVault {
            guard await act("unlock", ["passphrase": .string(Self.passphrase)]) else { return false }
            return await isOpen()
        }
        guard await act("create", [
            "name": "Self-test", "passphrase": .string(Self.passphrase), "repeat": .string(Self.passphrase), "sync_folder": "",
        ]) else { return false }
        guard await isOpen() else { return false }
        await fill()
        return true
    }

    private func isOpen() async -> Bool {
        await settle()
        let open = app.state?.isOpen == true
        record("vault opens", ok: open, error: open ? nil : "the vault did not open")
        return open
    }

    /// Synthetic credentials of each kind: a login with a one-time password in a folder,
    /// an API key, and through the command line (the owner socket) a production key, a
    /// database, and a custom credential.
    private func fill() async {
        let login: Added? = await read("add login", "add", [
            "kind": "login", "name": "Self-test Login", "username": "owner@example.invalid",
            "website": "https://login.example.invalid", "secret": "not-a-real-password-1",
        ])
        await read("add api key", "add", [
            "kind": "api_key", "name": "Self-test Key", "username": "", "website": "", "secret": "not-a-real-token-1",
        ], as: Added.self)
        await cli(["add", "--folder", "Self-test/Inner", "--create-folder"],
                  stdin: "OPENAI_API_KEY=sk-proj-selftestnotarealkey0000000000000000000000000000\n", name: "cli add")
        await cli(["add"], stdin: "postgres://selftest:not-a-real-password@db.example.invalid:5432/app\n", name: "cli add database")
        let env = NSTemporaryDirectory() + "self-test.env"
        try? "SELF_TEST_CUSTOM=not-a-real-value\n".write(toFile: env, atomically: true, encoding: .utf8)
        await cli(["import", env, "--format", "env", "--kind", "custom", "--bind"], stdin: "", name: "cli import custom")
        try? FileManager.default.removeItem(atPath: env)
        guard let login else { return }
        // A one-time password, as the edit sheet adds it.
        if let form: EditForm = await read("edit_form (login)", "edit_form", ["id": JSONValue(login.id)]) {
            let saved: UpdateResult? = await read("update (login, one-time password)", "update", [
                "id": JSONValue(form.id), "revision": JSONValue(form.revision), "name": .string(form.name),
                "details": [["label": .string(form.otpLabel), "value": "", "hidden": true], ["label": "Region", "value": "eu-test", "hidden": false]],
                "detail_secrets": ["JBSWY3DPEHPK3PXP", ""],
            ])
            record("one-time password saved", ok: saved?.changed == true, error: "update did not change the login")
        }
        await refreshItems()
        // Production, as the owner confirms it on the detail page.
        for row in items?.items ?? [] {
            let detail: ItemDetail? = try? await app.call("item", ["id": JSONValue(row.id), "history": false])
            if detail?.access?.canChooseEnvironment == true {
                await act("set_environment", ["id": JSONValue(row.id), "environment": "production"])
                break
            }
        }
        if let folder = items?.folders.first(where: { $0.name == "Inner" }) {
            await read("move_items", "move_items", [
                "ids": [JSONValue(login.id)], "folder": .string(folder.uuid), "place": nil,
            ], as: FolderChangeResult.self)
        } else {
            record("cli folder", ok: false, error: "the command line made no folder Inner", raw: .array((items?.folders ?? []).map { .string($0.name) }))
        }
        // An agent: its token after the owner check.
        if await act("agent_connect", ["host": "other", "name": "Self-test Agent"]) {
            await passOwnerCheck("agent_connect")
            token = await read("agent_token", "agent_token", as: FreshToken.self)?.token
            await read("agent_token_status", "agent_token_status", as: TokenStatus.self)
            await act("agent_token_done")
        }
    }

    // MARK: Areas

    private var items: Listing?
    /// The agent's token, for its MCP adapter (`-ApassySelfTestMCP <apassy-mcp>`).
    private var token: String?
    private var adapters: [Process] = []
    private var adapterOutputs: [(String, Pipe)] = []

    private func refreshItems() async {
        items = await read("items", "items", as: Listing.self)
    }

    private func vault() async {
        await refreshItems()
        guard let items else { return }
        let kinds = Set(items.items.map(\.kind))
        for kind in ["login", "api_key", "database", "custom"] {
            record("a \(kind) credential", ok: kinds.contains(kind), error: "no \(kind) in items", raw: .array(kinds.sorted().map(JSONValue.string)))
        }
        record("a production credential", ok: items.items.contains(where: \.production), error: "no production credential")
        record("a folder", ok: !items.folders.isEmpty, error: "no folder")
        await read("search", "search", ["query": "self"], as: SearchResult.self)
        for row in items.items {
            await read("item \(row.kind)", "item", ["id": JSONValue(row.id), "history": false], as: ItemDetail.self)
            await read("item \(row.kind) (history)", "item", ["id": JSONValue(row.id), "history": true], as: ItemDetail.self)
            await read("edit_form \(row.kind)", "edit_form", ["id": JSONValue(row.id)], as: EditForm.self)
        }
        summaryOfState("vault summary", "vault", as: JSONValue.self)
    }

    private func decisions() async {
        await agentAsks()
        guard var list = await read("decisions", "decisions", as: DecisionsList.self) else { return }
        // The agent's questions: each kind decodes, then the owner answers it.
        for decision in list.waiting where decision.question != nil {
            // "Never": a rule on the credential and the agent's page.
            await act("decision_answer", ["id": .string(decision.id), "answer": "never"])
        }
        // "Never" can end the agent's other questions about the credential: read again.
        if let again = try? await app.call("decisions", as: DecisionsList.self) { list = again }
        for decision in list.access where decision.access?.live == true {
            await act("decision_access", ["id": .string(decision.id), "answer": "deny"])
        }
        for decision in list.requests { await act("decision_request", ["id": .string(decision.id), "answer": "not_now"]) }
        // History reads the decision log in the background.
        _ = await waitFor {
            if let again = try? await self.app.call("decisions", as: DecisionsList.self) { list = again }
            return !list.history.groups.isEmpty
        }
        if let again = await read("decisions (answered)", "decisions", as: DecisionsList.self) { list = again }
        record("History has the answers", ok: !list.history.groups.isEmpty || adapters.isEmpty, error: "no history rows")
        for process in adapters where process.isRunning { process.terminate() }
        for (tool, output) in adapterOutputs {
            let printed = await Task.detached { String(decoding: output.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self) }.value
            record("agent \(tool) answer", ok: true, raw: .string(printed))
        }
        await read("decisions (seen)", "decisions", ["seen": true], as: DecisionsList.self)
        for filter in ["all", "asked_you", "automatic", "denied"] {
            await read("decisions (\(filter))", "decisions", ["filter": .string(filter)], as: DecisionsList.self)
        }
        await read("decisions (all agents)", "decisions", ["agent": nil, "all_agents": true, "project": nil, "all_projects": true], as: DecisionsList.self)
        for row in list.history.groups.flatMap(\.rows).prefix(5) {
            await read("decision_past", "decision_past", ["id": .string(row.id)], as: PastDecision.self)
        }
        await read("decision_request_detect", "decision_request_detect", ["paste": "ANTHROPIC_API_KEY=sk-ant-selftest-not-real-000000"], as: DetectedCredential.self)
        summaryOfState("decisions summary", "decisions", as: DecisionsSummary.self)
    }

    /// The agent asks through its MCP adapter, as Claude Code would: a run with a
    /// credential, a credential that the vault lacks, and scoped access. Each waits in
    /// Decisions.
    private func agentAsks() async {
        let arguments = CommandLine.arguments
        guard let token, let index = arguments.firstIndex(of: "-ApassySelfTestMCP"), index + 1 < arguments.count,
              let key = items?.items.first(where: { $0.kind == "api_key" }) else {
            record("agent questions", ok: true, error: nil, raw: "skipped: no -ApassySelfTestMCP")
            return
        }
        let adapter = URL(fileURLWithPath: arguments[index + 1])
        let cwd = FileManager.default.temporaryDirectory.path
        let calls: [(String, JSONValue)] = [
            ("apassy_run_with_secrets", ["items": [JSONValue(key.id)], "command": ["/usr/bin/true"], "cwd": .string(cwd), "purpose": "Self-test run", "user_request": "Run the self-test"]),
            ("apassy_ask_owner_for_credential", ["name": "Self-test Service token", "purpose": "Self-test request",
                                                 "fields": [["name": "Token", "secret": true]]]),
            ("apassy_request_access", ["item_id": JSONValue(key.id), "scope": ["action": "read", "hosts": ["api.example.invalid"]],
                                       "reason": "Self-test access", "cwd": .string(cwd)]),
        ]
        for (tool, input) in calls {
            let process = Process()
            process.executableURL = adapter
            var environment = ProcessInfo.processInfo.environment
            environment["APASSY_AGENT_TOKEN"] = token
            process.environment = environment
            let pipe = Pipe()
            process.standardInput = pipe
            let output = Pipe()
            process.standardOutput = output
            process.standardError = output
            adapterOutputs.append((tool, output))
            guard (try? process.run()) != nil else {
                record("agent \(tool)", ok: false, error: "apassy-mcp did not start")
                continue
            }
            adapters.append(process)
            let messages: [JSONValue] = [
                ["jsonrpc": "2.0", "id": 1, "method": "initialize",
                 "params": ["protocolVersion": "2025-06-18", "capabilities": [:], "clientInfo": ["name": "self-test", "version": "1"]]],
                ["jsonrpc": "2.0", "method": "notifications/initialized"],
                ["jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": ["name": .string(tool), "arguments": input]],
            ]
            for message in messages {
                guard let line = try? JSONEncoder().encode(message) else { continue }
                pipe.fileHandleForWriting.write(line + Data("\n".utf8))
            }
        }
        let asked = await waitFor(seconds: 15) {
            guard let list = try? await self.app.call("decisions", as: DecisionsList.self) else { return false }
            return !list.waiting.isEmpty && !list.requests.isEmpty && !list.access.isEmpty
        }
        record("the agent's questions wait in Decisions", ok: asked, error: "a run, a request, or an access question is missing")
        await settle()
        summaryOfState("decisions summary (waiting)", "decisions", as: DecisionsSummary.self)
    }

    private func agents() async {
        // The credentials again: their uses, rules, and history after the agent asked.
        for row in items?.items ?? [] {
            await read("item \(row.kind) (after Decisions)", "item", ["id": JSONValue(row.id), "history": true], as: ItemDetail.self)
        }
        guard var listing = await read("agents", "agents", as: AgentsListing.self) else { return }
        // The rows come from the Bouncer data, which loads in the background.
        _ = await waitFor {
            if let again = try? await self.app.call("agents", as: AgentsListing.self) { listing = again }
            return !listing.agents.isEmpty
        }
        record("an agent", ok: !listing.agents.isEmpty, error: "no agent in agents")
        record("the agents view reloads by itself", ok: app.agents.listing?.agents.isEmpty == false || app.place != .agents,
               error: "AgentsModel.listing has no agent")
        for row in listing.agents {
            await read("agent", "agent", ["key": .string(row.key)], as: AgentDetail.self)
            if let id = row.id { await read("agent_choices", "agent_choices", ["id": JSONValue(id)], as: AgentChoices.self) }
        }
        if let activity = await read("agents_activity", "agents_activity", as: ActivityListing.self) {
            for run in activity.events.compactMap(\.relayRun).prefix(3) {
                await read("agents_activity_requests", "agents_activity_requests", ["relay_run": JSONValue(run)], as: ProxyRequests.self)
            }
            if activity.more { await read("agents_activity_more", "agents_activity_more", as: ActivityListing.self) }
        }
        summaryOfState("agents summary", "agents", as: AgentsSummary.self)
    }

    private func settings() async {
        await read("settings", "settings", ["refresh": false], as: SettingsData.self)
        await read("settings (refresh)", "settings", ["refresh": true], as: SettingsData.self)
        await read("devices", "devices", as: DevicesData.self)
        // A sheet of Devices: the pairing of an iPhone.
        if await act("devices_add", ["kind": "iphone"]) {
            await settle()
            let devices: DevicesData? = await read("devices (pairing sheet)", "devices", as: DevicesData.self)
            record("devices sheet opens", ok: devices?.sheet != nil, error: "devices_add showed no sheet")
            record("state.areas.devices marks the open sheet", ok: app.state?.areas["devices"] != .null, error: "no mark")
            await act("devices_sheet_close")
        }
        await read("connect", "connect", as: ConnectData.self)
        await read("bouncer", "bouncer", as: BouncerData.self)
        if await read("bouncer_hosting_open", "bouncer_hosting_open", as: BouncerHostingStart.self) != nil {
            await act("bouncer_hosting_close")
        }
        summaryOfState("connect summary", "connect", as: ConnectSummary.self)
        for area in ["settings", "devices", "bouncer"] { summaryOfState("\(area) summary", area, as: JSONValue.self) }
    }

    /// Reveal and a one-time code: the owner check opens, the passphrase passes it, the
    /// value shows, and the view of the window reloads by itself.
    private func guardedActions() async {
        guard let login = items?.items.first(where: { $0.kind == "login" }) else { return }
        app.place = .allCredentials
        app.vault.selection = [login.id]
        if await act("reveal", ["id": JSONValue(login.id)]) {
            record("reveal opens the owner check", ok: app.state?.ownerCheck != nil, error: "no owner check", raw: app.state?.areas)
            await passOwnerCheck("reveal")
            let detail: ItemDetail? = await read("item (revealed)", "item", ["id": JSONValue(login.id), "history": false])
            record("reveal shows the value", ok: detail?.revealed == true && detail?.secrets.first?.value != nil,
                   error: "revealed \(String(describing: detail?.revealed)), value \(detail?.secrets.first?.value == nil ? "absent" : "present")")
            let shown = await waitFor { self.app.vault.detail?.revealed == true }
            record("the detail view reloads after the reveal", ok: shown, error: "VaultModel.detail is not revealed")
        }
        if let detail: ItemDetail = await read("item (codes)", "item", ["id": JSONValue(login.id), "history": false]),
           let code = detail.codes.first {
            await act("show_code", ["id": JSONValue(login.id), "field": .string(code.name)])
            if app.state?.ownerCheck != nil { await passOwnerCheck("show_code") }
            let shown: ItemDetail? = await read("item (code shown)", "item", ["id": JSONValue(login.id), "history": false])
            record("show_code shows the code", ok: shown?.codes.first?.code != nil, error: "no code", raw: .array((shown?.codes ?? []).map { JSONValue($0.code) }))
            await act("hide_code", ["id": JSONValue(login.id), "field": .string(code.name)])
        } else {
            record("the login has a one-time password", ok: false, error: "no codes in item")
        }
    }

    /// A change from outside the window (the command line, through the owner socket):
    /// the backend wakes the window, `state.changes` grows, and the list reloads. Then a
    /// revealed value hides itself after 30 seconds, and the detail follows.
    private func wakePath() async {
        if session == nil { await cli(["status"], stdin: "", name: "cli status") }
        let changes = app.state?.changes ?? 0
        let wakes = app.wakes
        await cli(["add"], stdin: "SELF_TEST_WAKE_TOKEN=not-a-real-value-2\n", name: "cli add (wake)", passChecks: false)
        let listed = await waitFor { self.app.vault.listing.items.contains { $0.name.localizedCaseInsensitiveContains("wake") } }
        record("the list reloads after a change from the command line", ok: listed, error: "VaultModel.listing has no Self Test Wake Token")
        record("state.changes grows after a change from the command line", ok: (app.state?.changes ?? 0) > changes,
               error: "changes stayed \(changes)")
        record("the backend wakes the window", ok: app.wakes > wakes, error: "no wake")
        guard app.vault.detail?.revealed == true else { return }
        let hidden = await waitFor(seconds: 40) { self.app.vault.detail?.revealed == false }
        record("the detail view hides an expired reveal", ok: hidden, error: "VaultModel.detail still revealed after 40 s")
    }

    private func lockAndUnlock() async {
        guard await act("lock") else { return }
        if let state = await read("state (locked)", "state", as: BackendState.self) {
            record("lock locks", ok: state.locked, error: "not locked")
            summary("start summary (locked)", state, "start", as: StartSummary.self)
        }
        await read("connect_start (locked)", "connect_start", as: StartConnectData.self)
        await act("unlock", ["passphrase": .string(Self.passphrase)])
        record("unlock opens", ok: app.state?.isOpen == true, error: "not open")
    }

    // MARK: Snapshot mode

    private func open(_ place: String) async {
        guard await setUp() else { return }
        await refreshItems()
        switch place {
        case "decisions": app.place = .decisions
        case "history":
            app.place = .decisions
            app.decisions.mode = .history
        case "activity":
            app.place = .agents
            app.agents.mode = .activity
        case "agents":
            app.place = .agents
            if let key = (try? await app.call("agents", as: AgentsListing.self))?.agents.first?.key {
                app.agents.selection = .agent(key)
            }
        default:
            app.place = .allCredentials
            if let login = items?.items.first(where: { $0.kind == "login" }) { app.vault.selection = [login.id] }
        }
    }

    // MARK: Calls

    /// One call, decoded strictly with `T`.
    @discardableResult
    private func read<T: Codable>(_ name: String, _ method: String, _ fields: [String: JSONValue] = [:], as type: T.Type = T.self) async -> T? {
        let raw: JSONValue
        do {
            raw = try await app.call(method, fields, as: JSONValue.self)
        } catch {
            record(name, method: method, ok: false, error: "call failed: \(Self.describe(error))")
            return nil
        }
        return decode(name, method: method, raw, as: type)
    }

    private func decode<T: Codable>(_ name: String, method: String, _ raw: JSONValue, as type: T.Type) -> T? {
        do {
            let value = try Client.decoder.decode(T.self, from: JSONEncoder().encode(raw))
            let encoder = JSONEncoder()
            encoder.keyEncodingStrategy = .convertToSnakeCase
            let again = try JSONDecoder().decode(JSONValue.self, from: encoder.encode(value))
            let unread = Self.unread(raw, again, path: "")
            record(name, method: method, ok: true, unread: unread, raw: raw)
            return value
        } catch {
            record(name, method: method, ok: false, error: Self.describe(error), raw: raw)
            return nil
        }
    }

    /// A call that answers `state`, applied as the window does.
    @discardableResult
    private func act(_ method: String, _ fields: [String: JSONValue] = [:]) async -> Bool {
        guard let state = await read(method, method, fields, as: BackendState.self) else { return false }
        app.apply(state)
        return true
    }

    private func summary<T: Codable>(_ name: String, _ state: BackendState, _ area: String, as type: T.Type) {
        _ = decode(name, method: "state.areas.\(area)", state.areas[area], as: type)
    }

    private func summaryOfState<T: Codable>(_ name: String, _ area: String, as type: T.Type) {
        guard let state = app.state else { return }
        summary(name, state, area, as: type)
    }

    /// Answer the open owner check with the passphrase, and wait until it closes.
    private func passOwnerCheck(_ action: String) async {
        guard app.state?.ownerCheck != nil else {
            record("\(action): owner check", ok: false, error: "no owner check opened")
            return
        }
        await act("owner_check_passphrase", ["passphrase": .string(Self.passphrase)])
        let closed = await waitFor {
            await self.app.refreshState()
            return self.app.state?.ownerCheck == nil
        }
        record("\(action): owner check passes", ok: closed, error: "the check stayed open", raw: app.state?.ownerCheck.map { .string($0.message ?? $0.action) })
        await settle()
    }

    private func settle() async {
        try? await Task.sleep(for: .milliseconds(400))
        await app.refreshState()
    }

    private func waitFor(seconds: Double = 10, _ condition: @MainActor () async -> Bool) async -> Bool {
        let end = Date.now.addingTimeInterval(seconds)
        while Date.now < end {
            if await condition() { return true }
            try? await Task.sleep(for: .milliseconds(250))
        }
        return await condition()
    }

    /// The command line's session (`apassy login`), for the other commands.
    private var session: String?

    /// The app's own executable as the command line, with this environment and the
    /// session. An owner check that the command opens is passed with the passphrase.
    @discardableResult
    private func cli(_ arguments: [String], stdin text: String, name: String, passChecks: Bool = true) async -> String? {
        if session == nil, arguments.first != "login" {
            session = await cli(["login", "--raw"], stdin: "", name: "cli login")?
                .trimmingCharacters(in: .whitespacesAndNewlines)
        }
        let process = Process()
        process.executableURL = Bundle.main.executableURL
        process.arguments = arguments
        var environment = ProcessInfo.processInfo.environment
        environment["APASSY_SESSION"] = session
        process.environment = environment
        let input = Pipe(), output = Pipe(), errors = Pipe()
        process.standardInput = input
        process.standardOutput = output
        process.standardError = errors
        let ended = AsyncStream<Void> { continuation in
            process.terminationHandler = { _ in continuation.yield(); continuation.finish() }
        }
        do {
            try process.run()
        } catch {
            record(name, method: "cli", ok: false, error: "\(error)")
            return nil
        }
        input.fileHandleForWriting.write(Data(text.utf8))
        try? input.fileHandleForWriting.close()
        let printed = Task.detached { String(decoding: output.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self) }
        let told = Task.detached { String(decoding: errors.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self) }
        let checks = Task {
            // Without checks to pass, only the backend's wake reads `state` (the wake test).
            while passChecks, !Task.isCancelled {
                await app.refreshState()
                if let check = app.state?.ownerCheck, check.running == nil {
                    // Strictly, with the owner check of a command line (its notes).
                    await read("state (owner check of \(name))", "state", as: BackendState.self)
                    await act("owner_check_passphrase", ["passphrase": .string(Self.passphrase)])
                }
                try? await Task.sleep(for: .milliseconds(300))
            }
        }
        for await _ in ended {}
        checks.cancel()
        let out = await printed.value, err = await told.value
        let ok = process.terminationStatus == 0
        // The session token is no credential of the vault, but keep it out of the report.
        record(name, method: "cli " + arguments.joined(separator: " "), ok: ok, error: ok ? nil : "exit \(process.terminationStatus)",
               raw: .string(arguments.first == "login" ? err : out + err))
        return ok ? out : nil
    }

    // MARK: The report

    private func record(_ name: String, method: String? = nil, ok: Bool, error: String? = nil, unread: [String] = [], raw: JSONValue? = nil) {
        if !ok { failed += 1 }
        var entry: [String: JSONValue] = ["name": .string(name), "ok": .bool(ok)]
        if let method { entry["method"] = .string(method) }
        if !ok, let error { entry["error"] = .string(error) }
        if !unread.isEmpty { entry["unread"] = .array(unread.map(JSONValue.string)) }
        // Every answer: the demo must answer the same shapes (synthetic values only).
        if let raw { entry["raw"] = raw }
        checks.append(.object(entry))
        FileHandle.standardError.write(Data("self-test: \(ok ? "ok  " : "FAIL") \(name)\(ok ? "" : ": \(error ?? "")")\n".utf8))
    }

    private func write(to path: String) {
        let report: JSONValue = [
            "passed": .bool(failed == 0), "failed": .number(Double(failed)), "checks": .array(checks),
        ]
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        try? encoder.encode(report).write(to: URL(fileURLWithPath: path))
    }

    /// Fields of `raw` with a value that the decoded model does not have: a model that
    /// reads them under another name, or data no view uses.
    private static func unread(_ raw: JSONValue, _ decoded: JSONValue, path: String) -> [String] {
        switch (raw, decoded) {
        case (.object(let raw), .object(let decoded)):
            return raw.keys.sorted().flatMap { key -> [String] in
                guard let value = raw[key], value != .null else { return [] }
                guard let other = decoded[key] else { return ["\(path).\(key)"] }
                return unread(value, other, path: "\(path).\(key)")
            }
        case (.array(let raw), .array(let decoded)) where raw.count == decoded.count:
            return zip(raw, decoded).enumerated().flatMap { index, pair in unread(pair.0, pair.1, path: "\(path)[\(index)]") }
                .reduce(into: [String]()) { found, key in
                    // One line per field, not per row.
                    let general = key.replacingOccurrences(of: #"\[\d+\]"#, with: "[]", options: .regularExpression)
                    if !found.contains(general) { found.append(general) }
                }
        default:
            return []
        }
    }

    private static func describe(_ error: any Error) -> String {
        func path(_ keys: [any CodingKey]) -> String {
            keys.map { $0.intValue.map { "[\($0)]" } ?? ".\($0.stringValue)" }.joined()
        }
        switch error {
        case DecodingError.keyNotFound(let key, let context): return "missing key \(path(context.codingPath + [key]))"
        case DecodingError.typeMismatch(let type, let context):
            return "type mismatch at \(path(context.codingPath)): expected \(type), \(context.debugDescription)"
        case DecodingError.valueNotFound(let type, let context): return "null at \(path(context.codingPath)): expected \(type)"
        case DecodingError.dataCorrupted(let context): return "corrupted at \(path(context.codingPath)): \(context.debugDescription)"
        case let error as BackendError: return "\(error.code): \(error.message)"
        default: return "\(error)"
        }
    }
}
#endif
