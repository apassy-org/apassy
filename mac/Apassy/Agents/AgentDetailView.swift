import AppKit
import ApassyMacKit
import SwiftUI

struct AgentDetailView: View {
    let detail: AgentDetails
    let exceptionEditor: ItemEditModel
    let remove: () -> Void
    @Environment(AppRouter.self) private var router: AppRouter?
    @State private var copied = false

    var body: some View {
        Form {
            Section {
                ForEach(Array(detail.checklist.enumerated()), id: \.offset) { _, step in
                    checkRow(step)
                }
            } header: {
                HStack(spacing: DS.s3) {
                    Tile(icon: "square-terminal", size: DS.lead)
                    VStack(alignment: .leading, spacing: DS.s0_5) {
                        Text(detail.name).font(.system(size: 20, weight: .bold)).foregroundStyle(.primary)
                            .lineLimit(1)
                            .help(detail.name)
                        Text(detail.state.title).font(.body).foregroundStyle(.secondary)
                    }
                    Spacer(minLength: 0)
                }
                .textCase(nil)
                .padding(.bottom, DS.s2)
            } footer: {
                if detail.checklist.contains(where: {
                    $0.step == .firstRequest && $0.state != .done
                }) {
                    Text("Setup ends with one real request, so you know \(detail.name) can use Apassy.")
                }
            }
            Section {
                if detail.exceptions.isEmpty {
                    Text("No exceptions.").foregroundStyle(.secondary)
                } else {
                    ForEach(detail.exceptions) { exception in
                        LabeledContent {
                            Button("Remove") {
                                Task { await exceptionEditor.removeException(agent: detail.id, exception: exception) }
                            }
                            .accessibilityLabel("Remove exception for \(exception.credential)")
                            .disabled(exception.rule == .unknown || exceptionEditor.isWorking)
                            .fixedSize()
                        } label: {
                            Text(exception.credential)
                            Text(ruleName(exception.rule))
                        }
                    }
                }
            } header: {
                Text("Exceptions")
            } footer: {
                Text("An exception is stronger than an answer in a project.")
            }
            if let check = exceptionEditor.ownerCheck {
                Section { ItemOwnerCheck(check: check, model: exceptionEditor) }
            } else if case .failed(let message) = exceptionEditor.status {
                Text(message).foregroundStyle(Color.warningText)
            }
            Section("Projects") {
                if detail.projects.isEmpty {
                    Text("No requests in projects yet.").foregroundStyle(.secondary)
                } else {
                    ForEach(detail.projects) { project in
                        LabeledContent(project.label, value: projectActivity(project))
                    }
                }
            }
            Section {
                LabeledContent {
                    Button("Remove Agent…", role: .destructive, action: remove)
                        .fixedSize()
                } label: {
                    Text("Remove \(detail.name)").lineLimit(1).help(detail.name)
                    Text("Its token stops working at once. Answers in projects stay.")
                }
            }
        }
        .formStyle(.grouped)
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
        .padding(.vertical, DS.s1)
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
        case .waiting, .unknown: .secondary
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
