import AppKit
import ApassyMacKit
import SwiftUI

/// One agent of this Mac: its decisions, its setup, its exceptions, and its projects.
struct AgentDetailView: View {
    let model: AgentsModel
    let detail: AgentDetails
    let remove: () -> Void
    @Environment(AppRouter.self) private var router: AppRouter?
    @State private var copied = false

    private var exceptionEditor: ItemEditModel { model.exceptionEditor }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: DS.s5) {
                HStack(spacing: DS.s3) {
                    R9Identity(symbol: "square-terminal", title: detail.name, subtitle: subtitle)
                    Spacer(minLength: DS.s2)
                    if let router {
                        Button("Show Requests") { router.openHistory("agent=\(detail.id)") }
                            .buttonStyle(R9SecondaryButtonStyle())
                    }
                }
                decisions
                section("Setup", footer: setupFooter) {
                    rows(Array(detail.checklist.enumerated()), id: \.offset) { checkRow($0.element) }
                }
                section("Exceptions", footer: "An exception is stronger than an answer in a project.") {
                    if detail.exceptions.isEmpty {
                        emptyRow("No exceptions.")
                    } else {
                        rows(detail.exceptions, id: \.id, content: exceptionRow)
                    }
                    if let check = exceptionEditor.ownerCheck {
                        divider
                        ItemOwnerCheck(check: check, model: exceptionEditor)
                            .padding(.horizontal, R9.inset)
                            .padding(.vertical, DS.s3)
                    } else if case .failed(let message) = exceptionEditor.status {
                        divider
                        Text(message)
                            .font(.system(size: 13))
                            .foregroundStyle(R9.warn)
                            .padding(.horizontal, R9.inset)
                            .padding(.vertical, DS.s3)
                    }
                }
                section("Projects") {
                    if detail.projects.isEmpty {
                        emptyRow("No requests in projects yet.")
                    } else {
                        rows(detail.projects, id: \.id) { project in
                            row(project.label, value: projectActivity(project))
                        }
                    }
                }
                HStack(spacing: DS.s3) {
                    Text("If you remove \(detail.name), its token stops working at once. Answers in projects stay.")
                        .font(.system(size: 13))
                        .foregroundStyle(R9.mut)
                        .fixedSize(horizontal: false, vertical: true)
                    Spacer(minLength: DS.s2)
                    Button("Remove Agent…", role: .destructive, action: remove)
                        .buttonStyle(R9SecondaryButtonStyle())
                        .fixedSize()
                }
            }
            .padding(.horizontal, R9.inset)
            .padding(.bottom, DS.s6)
        }
        .onDisappear { exceptionEditor.deselect() }
        .onChange(of: detail) { old, new in
            guard new.id == old.id else {
                copied = false
                return
            }
            let completed = old.checklist.filter { $0.state == .done }.map(\.step)
            for step in new.checklist where step.state == .done && !completed.contains(step.step) {
                AccessibilityNotification.Announcement("\(title(step)), done").post()
            }
        }
    }

    private var subtitle: String {
        // An agent can have the name of its host.
        detail.name == detail.host.title ? detail.state.title : "\(detail.host.title) · \(detail.state.title)"
    }

    private var setupFooter: String? {
        let waiting = detail.checklist.contains { $0.step == .firstRequest && $0.state != .done }
        return waiting ? "Setup ends with one real request, so you know \(detail.name) can use Apassy." : nil
    }

    // MARK: Decisions

    private var decisions: some View {
        VStack(alignment: .leading, spacing: DS.s3) {
            BouncerReportHeader(model: model)
            if let report = model.report, let period = model.reportPeriod,
               let row = model.rows().first(where: { $0.id == detail.id }) {
                if report.days.count > 1 {
                    ReportChart(days: days(report), selected: model.reportDay, select: model.selectReportDay)
                }
                R9Card {
                    if row.runs == 0 {
                        emptyRow("No runs in this period.")
                    } else {
                        self.row("Runs", value: row.runs?.formatted() ?? "—")
                        divider
                        self.row("Allowed without asking you", value: row.allowedWithoutAsking?.formatted() ?? "—")
                        divider
                        self.row("Asked you", value: "\(row.asked?.formatted() ?? "—") · \(agentShare(row.askRate)) of runs")
                        divider
                        self.row("Denied by you, by a rule, or without an answer", value: row.denied?.formatted() ?? "—")
                    }
                }
                ReportNotes(period: period, showsSources: false)
            } else {
                ReportPlaceholder(model: model)
            }
        }
    }

    private func days(_ report: AgentReport) -> [ReportChart.Day] {
        report.days.map { day in
            let agent = day.agents.first { $0.id == detail.id }
            return ReportChart.Day(
                since: day.since, runs: agent?.runs ?? 0, asked: agent?.asked ?? 0, complete: day.complete
            )
        }
    }

    // MARK: Rows

    private var divider: some View {
        Rectangle().fill(R9.stroke).frame(height: 1).accessibilityHidden(true)
    }

    private func section(
        _ title: String, footer: String? = nil, @ViewBuilder content: () -> some View
    ) -> some View {
        VStack(alignment: .leading, spacing: DS.s2) {
            R9SectionHeader(title)
            R9Card { content() }
            if let footer {
                Text(footer)
                    .font(.system(size: 12))
                    .foregroundStyle(R9.mut)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    private func rows<Value, ID: Hashable>(
        _ values: [Value], id: KeyPath<Value, ID>, @ViewBuilder content: @escaping (Value) -> some View
    ) -> some View {
        ForEach(values, id: id) { value in
            VStack(spacing: 0) {
                if value[keyPath: id] != values.first?[keyPath: id] { divider }
                content(value)
            }
        }
    }

    private func row(_ title: String, value: String) -> some View {
        HStack(spacing: DS.s3) {
            Text(title).foregroundStyle(R9.fg)
            Spacer(minLength: DS.s2)
            Text(value).monospacedDigit().foregroundStyle(R9.mut).multilineTextAlignment(.trailing)
        }
        .font(.system(size: 13))
        .padding(.horizontal, R9.inset)
        .padding(.vertical, DS.s2)
        .frame(minHeight: R9.rowHeight)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(title)
        .accessibilityValue(value)
    }

    private func emptyRow(_ text: String) -> some View {
        Text(text)
            .font(.system(size: 13))
            .foregroundStyle(R9.mut)
            .padding(.horizontal, R9.inset)
            .frame(minHeight: R9.rowHeight)
    }

    private func exceptionRow(_ exception: AgentDetails.Exception) -> some View {
        HStack(spacing: DS.s3) {
            VStack(alignment: .leading, spacing: DS.s0_5) {
                Text(exception.credential).font(.system(size: 13, weight: .medium)).foregroundStyle(R9.fg)
                Text(ruleName(exception.rule)).font(.system(size: 12)).foregroundStyle(R9.mut)
            }
            .accessibilityElement(children: .combine)
            Spacer(minLength: DS.s2)
            Button("Remove") {
                Task { await exceptionEditor.removeException(agent: detail.id, exception: exception) }
            }
            .accessibilityLabel("Remove exception for \(exception.credential)")
            .disabled(exception.rule == .unknown || exceptionEditor.isWorking)
            .fixedSize()
        }
        .padding(.horizontal, R9.inset)
        .padding(.vertical, DS.s2)
        .frame(minHeight: R9.rowHeight)
    }

    private func checkRow(_ step: ChecklistStep) -> some View {
        let name = title(step)
        let description = text(step)
        return HStack(alignment: .firstTextBaseline, spacing: DS.s3) {
            HStack(alignment: .firstTextBaseline, spacing: DS.s3) {
                Icon(name: icon(step.state))
                    .foregroundStyle(color(step.state))
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: DS.s1) {
                    Text(name).font(.system(size: 13, weight: .medium))
                    Text(description).font(.callout).foregroundStyle(.secondary)
                }
            }
            .accessibilityElement(children: .ignore)
            .accessibilityLabel("\(name), \(stateName(step.state))")
            .accessibilityValue(description)
            Spacer(minLength: DS.s2)
            if step.step == .firstRequest {
                if step.state == .done,
                   detail.firstRequest?.logAt != nil, let router {
                    Button("Show in History") {
                        router.openHistory("agent=\(detail.id)")
                    }
                    .buttonStyle(.link)
                    .fixedSize()
                } else if step.state != .done {
                    Button(copied ? "Copied" : "Copy Prompt") {
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(detail.prompt, forType: .string)
                        copied = true
                    }
                    .accessibilityLabel("Copy Prompt")
                    .fixedSize()
                }
            }
        }
        .padding(.horizontal, R9.inset)
        .padding(.vertical, DS.s2)
        .frame(minHeight: R9.rowHeight)
    }

    private func title(_ step: ChecklistStep) -> String {
        switch step.step {
        case .mcpServer: step.state == .done ? "MCP server added" : "MCP server"
        case .promptHook: step.state == .done ? "Prompt hook trusted" : "Prompt hook"
        case .firstRequest: "First request"
        case .token: "Token"
        case .unknown: "Setup step"
        }
    }

    private func text(_ step: ChecklistStep) -> String {
        switch step.reason {
        case .hookUntrusted: return "In Codex, run /hooks and trust the Apassy hook."
        case .hookMissing: return "Apassy cannot find the prompt hook."
        case .hooksDisabled: return "The host settings disable prompt hooks."
        case .mcpMissing: return "Apassy cannot find the MCP server."
        case .unknown, nil: break
        }
        switch step.step {
        case .mcpServer: return detail.configPath.map { "In \($0), for this Mac only." } ?? "For this Mac only."
        case .promptHook: return "Apassy sees the task you gave \(detail.name)."
        case .firstRequest:
            if let first = detail.firstRequest {
                switch first.outcome {
                case .allowed: return "\(first.credential) · allowed at \(agentTime(first.at)) · the agent got its answer."
                case .denied: return "\(first.credential) · denied at \(agentTime(first.at)). Try the test again."
                case .expired: return "\(first.credential) · expired at \(agentTime(first.at)). Try the test again."
                case .unknown: break
                }
            }
            return "In \(detail.name), ask: “Run the Apassy sandbox test.”"
        case .token: return "Use the token in your MCP client."
        case .unknown: return "Status is not available."
        }
    }

    private func icon(_ state: ChecklistStep.State) -> String {
        switch state {
        case .done: "circle-check"
        case .waiting, .unknown: "circle-dashed"
        case .seen, .failed: "circle-alert"
        }
    }

    private func color(_ state: ChecklistStep.State) -> Color {
        switch state {
        case .done: .successText
        case .waiting, .unknown: R9.mut
        case .seen, .failed: .warningText
        }
    }

    private func stateName(_ state: ChecklistStep.State) -> String {
        switch state {
        case .done: "done"
        case .waiting: "waiting"
        case .seen: "request received"
        case .failed: "failed"
        case .unknown: "unknown"
        }
    }

    private func ruleName(_ rule: AgentDetails.Exception.Rule) -> String {
        switch rule {
        case .never: "Never"
        case .alwaysAsk: "Always ask"
        case .only: "Listed credential"
        case .unknown: "Rule unavailable"
        }
    }

    private func projectActivity(_ project: AgentDetails.Project) -> String {
        switch project.requestsToday {
        case 0:
            let date = Date(timeIntervalSince1970: project.lastAt)
            return Calendar.current.isDateInYesterday(date)
                ? "Yesterday"
                : date.formatted(date: .abbreviated, time: .omitted)
        case 1: return "1 request today"
        default: return "\(project.requestsToday) requests today"
        }
    }
}
