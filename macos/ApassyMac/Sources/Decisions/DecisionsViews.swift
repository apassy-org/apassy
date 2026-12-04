import SwiftUI

/// The list column of Decisions: what waits (Waiting, Access Requests, Requests,
/// Suggestions) or History, chosen with the segmented control at the top.
struct DecisionsListView: View {
    @Environment(DecisionsModel.self) private var model

    var body: some View {
        @Bindable var model = model
        List(selection: $model.selection) {
            if model.mode == .open {
                OpenSections()
            } else {
                HistorySections()
            }
        }
        // A list of its own for each mode: the table keeps no row heights of the other.
        .id(model.mode)
        .listStyle(.inset)
        .environment(\.defaultMinListRowHeight, 44)
        .overlay { emptyState }
        .safeAreaInset(edge: .top, spacing: 0) {
            VStack(spacing: 8) {
                Picker("Show", selection: $model.mode) {
                    ForEach(DecisionsModel.Mode.allCases) { mode in
                        Text(mode.rawValue).tag(mode)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 8)
        }
        .safeAreaInset(edge: .bottom, spacing: 0) {
            if let off = model.list?.notificationsOff {
                NotificationsOffFooter(summary: off)
            }
        }
        .navigationTitle("Decisions")
        .navigationSubtitle(model.list?.subtitle ?? "")
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                FilterMenu()
            }
        }
        .task(id: model.mode) {
            // History shows a run that the bouncer allowed by itself within this time.
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(10))
                await model.reload()
            }
        }
    }

    @ViewBuilder private var emptyState: some View {
        if let list = model.list {
            if model.mode == .open, model.openDecisions.isEmpty {
                if let problem = list.receiveProblem {
                    ContentUnavailableView("Requests May Be Missing", systemImage: "exclamationmark.triangle",
                                           description: Text(problem))
                } else {
                    ContentUnavailableView("Nothing Waits for You", systemImage: "checkmark.shield",
                                           description: Text("Questions and requests of agents show here."))
                }
            } else if model.mode == .history, list.history.groups.isEmpty {
                if list.history.noneYet {
                    ContentUnavailableView("No Decisions Yet", systemImage: "clock",
                                           description: Text("The runs of your agents show here."))
                } else {
                    ContentUnavailableView("No Decisions Match", systemImage: "line.3.horizontal.decrease.circle",
                                           description: Text("Choose another filter or agent."))
                }
            }
        } else {
            ProgressView()
        }
    }
}

private struct OpenSections: View {
    @Environment(DecisionsModel.self) private var model

    var body: some View {
        if let list = model.list {
            if let problem = list.receiveProblem, !model.openDecisions.isEmpty {
                Label(problem, systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(.orange)
                    .font(.callout)
                    .selectionDisabled()
            }
            ForEach(list.answered, id: \.self) { line in
                Label(line, systemImage: "checkmark.circle")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .selectionDisabled()
            }
            section("Waiting", list.waiting)
            section("Access Requests", list.access)
            section("Credential Requests", list.requests)
            section("Legacy Access Notes", list.legacy)
            section("Suggestions", list.suggestions)
        }
    }

    @ViewBuilder private func section(_ title: String, _ decisions: [Decision]) -> some View {
        if !decisions.isEmpty {
            Section(title) {
                ForEach(decisions) { decision in
                    DecisionRowView(decision: decision, deadline: model.deadline(of: decision))
                        .tag(decision.id)
                        .contextMenu {
                            if decision.kind == "question" {
                                Button("Deny") { Task { await model.answer(decision, "deny") } }
                            }
                            if decision.kind != "suggestion" {
                                Button("Show Activity of \(decision.agent)") { model.showActivity(of: decision.agent) }
                            }
                        }
                }
            }
        }
    }
}

private struct DecisionRowView: View {
    let decision: Decision
    let deadline: Date?

    var body: some View {
        HStack(spacing: 10) {
            if decision.kind == "suggestion", let suggestion = decision.suggestion {
                ProviderTile(name: decision.title, service: "", kind: suggestion.itemKind, size: 28)
            } else {
                AgentMark(name: decision.agent, remote: decision.isRemoteAgent, size: 28)
            }
            VStack(alignment: .leading, spacing: 1) {
                HStack(spacing: 4) {
                    Text(decision.title).lineLimit(1)
                    if decision.isProduction { ProductionLabel(compact: true) }
                }
                Text(decision.subtitle)
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            Spacer(minLength: 4)
            if let deadline {
                DecisionCountdown(deadline: deadline)
                    .font(.callout)
            }
        }
        .frame(minHeight: 40)
        .accessibilityElement(children: .combine)
        .accessibilityIdentifier("decision.\(decision.title)")
    }
}

private struct HistorySections: View {
    @Environment(DecisionsModel.self) private var model

    var body: some View {
        if let history = model.list?.history {
            ForEach(history.groups, id: \.title) { group in
                Section(group.title) {
                    ForEach(group.rows) { row in
                        HistoryRowView(row: row).tag("past:\(row.id)")
                            .accessibilityIdentifier("past.\(row.id)")
                            .contextMenu {
                                Button("Show Activity of \(row.agent)") { model.showActivity(of: row.agent) }
                            }
                    }
                }
            }
            ForEach(model.list?.week.notes ?? [], id: \.self) { note in
                Text(note).font(.callout).foregroundStyle(.secondary).selectionDisabled()
            }
        }
    }
}

private struct HistoryRowView: View {
    let row: DecisionHistory.Row

    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            AgentMark(name: row.agent, remote: row.remoteAgent, size: 28)
            VStack(alignment: .leading, spacing: 1) {
                HStack {
                    Text(row.title).lineLimit(1)
                    Spacer(minLength: 4)
                    Text(row.meta).font(.callout).foregroundStyle(.secondary)
                }
                Label(row.outcome, systemImage: row.denied ? "xmark.circle.fill" : "checkmark.circle.fill")
                    .font(.callout)
                    .foregroundStyle(row.denied ? .red : .secondary)
                    .labelStyle(OutcomeLabelStyle(denied: row.denied))
                Text(row.reason.isEmpty ? row.envName : row.reason)
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
        }
        .padding(.vertical, 2)
        .accessibilityElement(children: .combine)
    }
}

/// The outcome with its mark: red for a denial, secondary for the rest.
private struct OutcomeLabelStyle: LabelStyle {
    let denied: Bool

    func makeBody(configuration: Configuration) -> some View {
        HStack(spacing: 4) {
            configuration.icon.foregroundStyle(denied ? .red : .green)
            configuration.title.foregroundStyle(denied ? .primary : .secondary)
        }
    }
}

/// The filters of the list, in the toolbar: History's outcome and agent, and the scope of
/// the Bouncer pages (one environment and one project).
private struct FilterMenu: View {
    @Environment(DecisionsModel.self) private var model

    var body: some View {
        if let scope = model.list?.scope {
            let history = model.mode == .history ? model.list?.history : nil
            Menu {
                if let history, !history.noneYet {
                    Picker("Show", selection: Binding(
                        get: { history.filter },
                        set: { filter in Task { await model.setScope(filter: filter) } }
                    )) {
                        Text("All Decisions").tag("all")
                        Text("Asked You").tag("asked_you")
                        Text("Automatic").tag("automatic")
                        Text("Denied").tag("denied")
                    }
                    .pickerStyle(.inline)
                    Picker("Agent", selection: Binding(
                        get: { history.agent },
                        set: { agent in Task { await model.setScope(agent: .some(agent)) } }
                    )) {
                        Text("All Agents").tag(String?.none)
                        Divider()
                        ForEach(agents(history), id: \.self) { agent in
                            Text(agent).tag(String?.some(agent))
                        }
                    }
                    Divider()
                }
                Picker("Environment", selection: Binding(
                    get: { scope.device },
                    set: { device in Task { await model.setScope(device: device) } }
                )) {
                    Text("All Environments").tag("all")
                    ForEach(scope.environments, id: \.id) { env in
                        Text(env.name).tag(env.id)
                    }
                }
                Picker("Project", selection: Binding(
                    get: { scope.project },
                    set: { project in Task { await model.setScope(project: .some(project)) } }
                )) {
                    Text("All Projects").tag(String?.none)
                    ForEach(scope.projects, id: \.self) { project in
                        Text(project).tag(String?.some(project))
                    }
                }
            } label: {
                Label("Filter", systemImage: filtered(scope, history) ? "line.3.horizontal.decrease.circle.fill" : "line.3.horizontal.decrease.circle")
            }
            .help(history == nil ? "Choose the environment and the project" : "Filter the decisions")
        }
    }

    private func filtered(_ scope: DecisionScope, _ history: DecisionHistory?) -> Bool {
        scope.device != "all" || scope.project != nil || (history.map { $0.filter != "all" || $0.agent != nil } ?? false)
    }

    private func agents(_ history: DecisionHistory) -> [String] {
        guard let chosen = history.agent, !history.agents.contains(chosen) else { return history.agents }
        return history.agents + [chosen]
    }
}

/// One line at the bottom of the list when macOS cannot show a notification.
private struct NotificationsOffFooter: View {
    let summary: String

    var body: some View {
        VStack(spacing: 0) {
            Divider()
            HStack(spacing: 6) {
                Image(systemName: "bell.slash.fill").foregroundStyle(.orange)
                Text("macOS notifications are off")
                    .lineLimit(1)
                Spacer()
                SettingsLink { Text("Open Settings") }
                    .buttonStyle(.link)
            }
            .font(.footnote)
            .foregroundStyle(.secondary)
            .padding(.horizontal, 12)
            .padding(.vertical, 8)
            .help(summary)
        }
        .background(.bar)
    }
}

// MARK: - Detail

/// The detail column: the selected decision, a decision of History, or the week.
struct DecisionDetailView: View {
    @Environment(DecisionsModel.self) private var model
    @State private var disconnecting: Decision?

    var body: some View {
        Group {
            if let decision = model.selectedDecision {
                switch decision.kind {
                case "question": QuestionDetail(decision: decision)
                case "connect": ConnectDetail(decision: decision)
                case "access": AccessDetail(decision: decision)
                case "legacy": LegacyDetail(decision: decision)
                case "request": RequestDetail(decision: decision)
                case "suggestion": SuggestionDetail(decision: decision)
                case "mail_task": MailTaskDetail(decision: decision)
                default: ContentUnavailableView("Update Apassy", systemImage: "questionmark.square.dashed",
                                                description: Text("This window cannot show this decision."))
                }
            } else if model.selection?.hasPrefix("past:") == true {
                if let past = model.past {
                    PastDetail(past: past)
                } else {
                    ProgressView()
                }
            } else if let list = model.list {
                WeekView(list: list, waits: !model.openDecisions.isEmpty)
            } else {
                ProgressView()
            }
        }
        .id(model.selection)
        // Always an item here, so the list's button stays over the list: More Answers of a
        // question that has them, else nothing.
        .toolbar {
            if let decision = model.selectedDecision, let answers = decision.question?.answers, answers.hasStricter {
                ToolbarItem(placement: .primaryAction) {
                    MoreAnswersMenu(decision: decision, answers: answers, disconnecting: $disconnecting)
                }
            } else {
                ToolbarPlaceholder()
            }
        }
        .confirmationDialog("Disconnect “\(disconnecting?.agent ?? "")”?",
                            isPresented: Binding(get: { disconnecting != nil }, set: { if !$0 { disconnecting = nil } }),
                            presenting: disconnecting) { decision in
            Button("Disconnect", role: .destructive) { Task { await model.answer(decision, "disconnect") } }
        } message: { _ in
            Text("Apassy denies this question, and the token of the agent stops working at once. You can connect it again later in Agents.")
        }
    }
}

/// The stricter answers of a question (they need no owner check).
private struct MoreAnswersMenu: View {
    @Environment(DecisionsModel.self) private var model
    let decision: Decision
    let answers: DecisionQuestion.Answers
    @Binding var disconnecting: Decision?

    var body: some View {
        Menu {
            if answers.never {
                Button("Never for \(decision.agent)") { send(decision, "never") }
            }
            if answers.alwaysAsk {
                Button("Always Ask for \(decision.agent)") { send(decision, "always_ask") }
            }
            if answers.disconnect {
                Divider()
                Button("Disconnect \(decision.agent)…", role: .destructive) { disconnecting = decision }
            }
        } label: {
            Label("More Answers", systemImage: "ellipsis.circle")
        }
        .help("Stricter answers for this agent")
    }

    private func send(_ decision: Decision, _ answer: String) {
        Task { await model.answer(decision, answer) }
    }
}

/// With nothing selected: "All Clear" and the week (frames 10a and 9c).
private struct WeekView: View {
    let list: DecisionsList
    /// Something waits in the list: "All Clear" would not be true.
    let waits: Bool

    var body: some View {
        let week = list.week
        Form {
            if list.receiveProblem == nil, !week.firstRun, !waits {
                Section {
                    Label {
                        Text("All Clear")
                    } icon: {
                        Image(systemName: "checkmark.circle.fill").foregroundStyle(.green)
                    }
                    .font(.headline)
                }
            }
            Section("This Week") {
                LabeledContent {
                    Text(week.byYou, format: .number).monospacedDigit()
                } label: {
                    Text("By you")
                    Text("Questions and checks you answered")
                }
                LabeledContent {
                    Text(week.automatic, format: .number).monospacedDigit()
                } label: {
                    Text("Automatic")
                    Text("Allowed without a question")
                }
            }
            if !week.firstRun {
                Section("Environments") {
                    ForEach(week.environments, id: \.self) { env in
                        LabeledContent {
                            Text(env.counts)
                        } label: {
                            Text(env.name)
                            if let note = env.note { Text(note) }
                        }
                    }
                }
                Section("Most Active") {
                    if week.topAgents.isEmpty {
                        Text("No agent used a credential this week.").foregroundStyle(.secondary)
                    }
                    ForEach(week.topAgents, id: \.self) { agent in
                        LabeledContent {
                            Text("\(agent.uses) \(agent.uses == 1 ? "use" : "uses") · \(agent.source)")
                        } label: {
                            Label {
                                Text(agent.name)
                            } icon: {
                                AgentMark(name: agent.name, remote: false, size: 20)
                            }
                        }
                    }
                }
            }
            if !week.notes.isEmpty {
                Section {
                    ForEach(week.notes, id: \.self) { Text($0).foregroundStyle(.secondary) }
                }
            }
        }
        .formStyle(.grouped)
    }
}

// MARK: - Parts

/// The mark of an agent in Decisions: the same tile as in Agents. A decision names the
/// agent, not its client: the client comes from the name ("Claude Code", "Codex").
struct AgentMark: View {
    let name: String
    let remote: Bool
    let size: CGFloat

    var body: some View {
        let client = AgentClient.allCases.first { $0 != .other && name.localizedCaseInsensitiveContains($0.name) } ?? .other
        AgentTile(name: name, client: client.rawValue, remote: remote, size: size)
    }
}

/// The time left of a wait, counting down each second.
struct DecisionCountdown: View {
    let deadline: Date
    var suffix = ""

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { context in
            let left = max(0, deadline.timeIntervalSince(context.date))
            Text(Self.clock(left) + suffix)
                .monospacedDigit()
                .foregroundStyle(left < 60 ? .red : .orange)
                .accessibilityLabel("\(Int(left.rounded(.up))) seconds left")
        }
    }

    /// "4:52": minutes and seconds, rounded up, as `ui::decisions::clock`.
    static func clock(_ left: TimeInterval) -> String {
        let seconds = Int(left.rounded(.up))
        return String(format: "%d:%02d", seconds / 60, seconds % 60)
    }
}

/// The bar at the bottom of a detail, above the window's edge.
struct DecisionActionBar<Content: View>: View {
    @ViewBuilder let content: Content

    var body: some View {
        VStack(spacing: 0) {
            Divider()
            HStack(spacing: 8) { content }
                .padding(.horizontal, 16)
                .padding(.vertical, 10)
        }
        .background(.bar)
    }
}

// MARK: - Scenes

// The menu command of Decisions (⌘2) is in `AppMenuCommands`.

/// The scenes of Decisions besides the main window: the floating question window
/// (ADR 0030), above the windows of every app.
struct DecisionsScenes: Scene {
    let model: AppModel

    var body: some Scene {
        Window("Agent Question", id: QuestionWindow.id) {
            QuestionWindow()
                // A question waits for an answer: never minimized into the Dock.
                .windowMinimizeBehavior(.disabled)
                .environment(model)
                .environment(model.decisions)
        }
        .windowLevel(.floating)
        .windowResizability(.contentSize)
        .windowStyle(.titleBar)
        .defaultPosition(.top)
        .restorationBehavior(.disabled)
        .defaultLaunchBehavior(.suppressed)
        // Not in the Window menu: the window shows itself while a question waits.
        .commandsRemoved()
    }
}
