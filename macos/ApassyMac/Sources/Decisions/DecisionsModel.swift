import AppKit
import Foundation
import Observation

/// The decisions of the window: what waits for the owner, History, and the week, loaded
/// from the backend (`src/desktop/headless/decisions.rs`) after each change.
@MainActor
@Observable
final class DecisionsModel {
    enum Mode: String, CaseIterable, Identifiable {
        case open = "Waiting"
        case history = "History"
        var id: Self { self }
    }

    @ObservationIgnored unowned let app: AppModel

    private(set) var list: DecisionsList?
    /// When `list` was read: each countdown ends at `loadedAt + left_ms`.
    private(set) var loadedAt = Date()
    private(set) var summary: DecisionsSummary?
    private(set) var past: PastDecision?
    /// Waiting or History. A switch drops the selection: the detail never shows a row
    /// of the other list.
    var mode: Mode = .open {
        didSet { if mode != oldValue { selection = nil } }
    }
    /// A decision id, or `past:KEY` for a decision of History.
    var selection: String? {
        didSet {
            guard selection != oldValue else { return }
            // The detail never shows the facts of the decision selected before.
            past = nil
            Task { await loadPast() }
        }
    }
    /// The place of the selection in the list: after an answer, the decision that takes
    /// it is selected.
    @ObservationIgnored private var index = 0
    @ObservationIgnored private var seenRuns: Set<String>?
    @ObservationIgnored private var routeSeq: UInt64?
    @ObservationIgnored private var demoArgumentsApplied = false

    init(app: AppModel) {
        self.app = app
    }

    /// The vault locked: forget everything.
    func clear() {
        list = nil
        summary = nil
        past = nil
        selection = nil
        mode = .open
        index = 0
        seenRuns = nil
    }

    func stateChanged(_ state: BackendState) async {
        summary = state.areas["decisions"].decoded(as: DecisionsSummary.self)
        followRoute()
        await reload()
    }

    // MARK: Loading

    func reload() async {
        var fields: [String: JSONValue] = [:]
        // ALERT-01: the owner looks at Decisions, so the expired questions are seen.
        if case .decisions = app.place, NSApp.isActive { fields["seen"] = true }
        guard let new: DecisionsList = await app.run("decisions", fields) else { return }
        list = new
        loadedAt = Date()
        signalNewQuestions(new)
        applyDemoArguments()
        keepSelection()
        if selection?.hasPrefix("past:") == true { await loadPast() }
    }

    /// History's filter, agent, environment, and project. `nil` leaves one as it is.
    func setScope(filter: String? = nil, agent: String?? = nil, device: String? = nil, project: String?? = nil) async {
        var fields: [String: JSONValue] = [:]
        if let filter { fields["filter"] = .string(filter) }
        if let agent { fields["agent"] = JSONValue(agent); fields["all_agents"] = .bool(agent == nil) }
        if let device { fields["device"] = .string(device) }
        if let project { fields["project"] = JSONValue(project); fields["all_projects"] = .bool(project == nil) }
        guard let new: DecisionsList = await app.run("decisions", fields) else { return }
        list = new
        loadedAt = Date()
        keepSelection()
    }

    private func loadPast() async {
        guard let id = selection, id.hasPrefix("past:") else {
            past = nil
            return
        }
        let key = String(id.dropFirst("past:".count))
        let read: PastDecision? = try? await app.call("decision_past", ["id": .string(key)])
        if selection == id { past = read }
    }

    /// The selected decision while it waits, else the one at its place, else the last;
    /// a past decision stays while History has it (as `sync_selection` of the egui view).
    private func keepSelection() {
        if let selection, selection.hasPrefix("past:") {
            let key = selection.dropFirst("past:".count)
            if !(list?.history.groups.contains { $0.rows.contains { $0.id == key } } ?? false) {
                self.selection = nil
            }
            return
        }
        let ids = openIDs
        if let selection, let found = ids.firstIndex(of: selection) {
            index = found
            return
        }
        guard mode == .open else { return }
        selection = ids.isEmpty ? nil : ids[min(index, ids.count - 1)]
    }

    /// A question that was not there before bounces the Dock icon, as the egui window did.
    private func signalNewQuestions(_ new: DecisionsList) {
        let runs = Set(new.waiting.filter { $0.kind == "question" }.map(\.id))
        defer { seenRuns = runs }
        guard let seen = seenRuns, !app.isDemo, !runs.subtracting(seen).isEmpty else { return }
        NSApp.requestUserAttention(.criticalRequest)
    }

    /// A click on a notification of Decisions: the window shows its decision, once.
    private func followRoute() {
        guard let route = summary?.route else { return }
        defer { routeSeq = route.seq }
        guard let last = routeSeq, route.seq != last else { return }
        app.place = .decisions
        mode = .open
        selection = route.id
        NSApp.activate()
    }

    /// Demo screenshots: `-ApassyDemoDecision <id>` selects a decision, `-ApassyDemoHistory`
    /// shows History, `-ApassyDemoQuestionCheck` answers Allow Once in the question window.
    private func applyDemoArguments() {
        guard app.isDemo, !demoArgumentsApplied else { return }
        demoArgumentsApplied = true
        let arguments = CommandLine.arguments
        if arguments.contains("-ApassyDemoHistory") { mode = .history }
        if let index = arguments.firstIndex(of: "-ApassyDemoDecision"), index + 1 < arguments.count {
            selection = arguments[index + 1]
        }
        if arguments.contains("-ApassyDemoQuestionCheck"), let question = windowQuestion {
            Task { await answer(question, "once", window: true) }
        }
    }

    // MARK: Answers

    /// An answer to a question. A guarded one opens the owner check (`state`).
    func answer(_ decision: Decision, _ answer: String, comment: String = "", window: Bool = false) async {
        var fields: [String: JSONValue] = ["id": .string(decision.id), "answer": .string(answer)]
        if !comment.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty { fields["comment"] = .string(comment) }
        if window { fields["window"] = true }
        await runAndReload("decision_answer", fields)
    }

    func connect(_ decision: Decision, allow: Bool) async {
        await runAndReload("decision_connect", [
            "id": .string(decision.id), "allow": .bool(allow), "code": .string(decision.connect?.code ?? ""),
        ])
    }

    func access(_ decision: Decision, _ answer: String) async {
        await runAndReload("decision_access", ["id": .string(decision.id), "answer": .string(answer)])
    }

    func dispatchLegacy(_ decision: Decision) async {
        struct Dispatched: Decodable, Sendable { var id: String? }
        guard let sent: Dispatched = await app.run("decision_legacy", ["id": .string(decision.id)]) else { return }
        await reload()
        if let id = sent.id { selection = id }
    }

    /// Save or Not Now for a credential request. The paste or the values are erased by
    /// the backend after the answer; the view clears its fields.
    func answerRequest(_ decision: Decision, save: Bool, paste: String = "", values: [String] = [], folder: String? = nil) async {
        var fields: [String: JSONValue] = ["id": .string(decision.id), "answer": .string(save ? "save" : "not_now")]
        if save {
            if decision.request?.fields == nil { fields["paste"] = .string(paste) }
            else { fields["values"] = .array(values.map(JSONValue.string)) }
            if let folder { fields["folder"] = .string(folder) }
        }
        await runAndReload("decision_request", fields)
    }

    /// What Apassy finds in a paste; no value comes back.
    func detect(_ paste: String) async -> DetectedCredential? {
        try? await app.call("decision_request_detect", ["paste": .string(paste)])
    }

    func suggestion(_ decision: Decision, _ answer: String) async {
        await runAndReload("decision_suggestion", ["id": .string(decision.id), "answer": .string(answer)])
    }

    func mailTask(_ decision: Decision, _ answer: String) async {
        await runAndReload("decision_mail_task", ["id": .string(decision.id), "answer": .string(answer)])
    }

    /// A button of "Next time". Open Credential and Open Settings come back to do here.
    func pastAct(row: Int, button: Int, openSettings: () -> Void) async {
        guard let past else { return }
        struct Acted: Decodable, Sendable {
            var openCredential: UInt64?
            var openSettings: Bool?
        }
        guard let acted: Acted = await app.run("decision_past_act", [
            "id": .string(past.id), "row": .number(Double(row)), "button": .number(Double(button)),
        ]) else { return }
        if let item = acted.openCredential {
            app.place = .allCredentials
            app.vault.selection = [item]
        } else if acted.openSettings == true {
            openSettings()
        }
        await app.refreshState()
    }

    /// A row's "Show Activity of …": the agent's events in Agents › Activity.
    func showActivity(of agent: String) {
        app.place = .agents
        app.agents.showActivity(of: agent)
    }

    /// An answer: the backend answers the new `state` (an owner check may open).
    private func runAndReload(_ method: String, _ fields: [String: JSONValue]) async {
        if await app.runState(method, fields) { await reload() }
    }
}

extension DecisionsModel {
    /// The red count of the sidebar: what blocks agents now.
    var badge: Int { summary?.badge ?? 0 }

    /// Every decision that waits, in the order of the list.
    var openDecisions: [Decision] {
        guard let list else { return [] }
        return list.waiting + list.access + list.requests + list.legacy + list.suggestions
    }

    private var openIDs: [String] { openDecisions.map(\.id) }

    var selectedDecision: Decision? {
        guard let selection else { return nil }
        return openDecisions.first { $0.id == selection }
    }

    /// The question of the floating window, when one waits.
    var windowQuestion: Decision? {
        guard let id = summary?.question?.id else { return nil }
        return list?.waiting.first { $0.id == id }
    }

    /// The owner check that the floating window shows itself.
    var windowCheck: OwnerCheckState? {
        guard let check = app.state?.ownerCheck, check.question else { return nil }
        return check
    }

    /// When the wait of `decision` ends.
    func deadline(of decision: Decision) -> Date? {
        decision.leftMs.map { loadedAt.addingTimeInterval(Double($0) / 1000) }
    }
}

extension JSONValue {
    /// The value as a Codable type, with snake_case keys as the backend writes them.
    func decoded<T: Decodable>(as type: T.Type) -> T? {
        guard self != .null, let data = try? JSONEncoder().encode(self) else { return nil }
        return try? Client.decoder.decode(T.self, from: data)
    }
}
