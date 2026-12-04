import ApassyMacKit
import SwiftUI

struct HistoryListView: View {
    let model: HistoryModel

    private var selection: Binding<String?> {
        Binding(get: { model.selection }, set: { value in Task { await model.select(value) } })
    }

    var body: some View {
        VStack(spacing: 0) {
            controls
            Divider()
            if model.entries.isEmpty, model.isLoading {
                ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
            } else if model.entries.isEmpty, model.noneYet || !model.more {
                ContentUnavailableView(
                    model.error ?? (model.noneYet ? "No decisions yet" : "No matching decisions"),
                    systemImage: "clock.arrow.circlepath"
                )
            } else {
                List(selection: selection) {
                    if model.entries.isEmpty {
                        Text("No matching decisions").foregroundStyle(.secondary)
                    }
                    ForEach(model.groups, id: \.day) { group in
                        Section(group.day.rawValue) {
                            ForEach(group.entries, id: \.key) { entry in
                                row(entry).tag(entry.key)
                            }
                        }
                    }
                    if model.more {
                        Button("Show More") { Task { await model.showMore() } }
                            .disabled(model.isLoading || model.isChecking || model.isSending)
                    }
                }
                .listStyle(.inset)
            }
        }
    }

    private var controls: some View {
        VStack(alignment: .leading, spacing: DS.s2) {
            Picker("Decisions", selection: Binding(
                get: { model.filter }, set: { value in Task { await model.setFilter(value) } }
            )) {
                ForEach(HistoryFilter.allCases, id: \.self) { Text($0.title).tag($0) }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .controlSize(.small)
            Menu(model.agentLabel) {
                Button("All Agents") { Task { await model.setAgent(nil) } }
                ForEach(model.agents, id: \.self) { agent in
                    Button(agent) { Task { await model.setAgent(agent) } }
                }
            }
            .accessibilityLabel("Agent Filter")
            .fixedSize()
        }
        .padding(DS.s3)
        .disabled(model.isChecking || model.isSending)
    }

    private func row(_ entry: HistoryEntry) -> some View {
        let agent = entry.agent ?? "Agent"
        let item = entry.credential.flatMap { $0.isEmpty ? nil : $0 } ?? "Credential request"
        let status = HistoryPresentation.status(entry.outcome, device: entry.device)
        let time = Date(timeIntervalSince1970: entry.at).formatted(date: .omitted, time: .shortened)
        return HStack(spacing: DS.s3) {
            Tile(icon: "square-terminal", size: 28)
            VStack(alignment: .leading, spacing: DS.s0_5) {
                Text("\(agent) · \(item)")
                    .font(.system(size: 13, weight: .semibold))
                    .lineLimit(1)
                HistoryStatus(outcome: entry.outcome, device: entry.device, at: entry.at, muted: true)
                    .font(.callout)
            }
        }
        .padding(.vertical, DS.s1)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel([agent, item, status.label, time, entry.reason].filter { !$0.isEmpty }.joined(separator: ", "))
    }
}

struct HistoryStatus: View {
    let outcome: HistoryOutcome
    let device: String?
    let at: TimeInterval
    var muted = false

    var body: some View {
        let status = HistoryPresentation.status(outcome, device: device)
        HStack(spacing: DS.s1_5) {
            Circle().fill(mark(status.tone))
                .frame(width: DS.s1_5, height: DS.s1_5)
                .accessibilityHidden(true)
            Text(status.label)
                .lineLimit(1)
            Text("·")
                .accessibilityHidden(true)
            Text(Date(timeIntervalSince1970: at), format: .dateTime.hour().minute())
                .monospacedDigit()
                .fixedSize()
        }
        .foregroundStyle(muted ? Color.secondary : ink(status.tone))
        .accessibilityElement(children: .combine)
    }

    private func mark(_ tone: Tone) -> Color {
        switch tone {
        case .success: .green
        case .warning: .orange
        case .production: .red
        case .neutral: .secondary
        }
    }

    private func ink(_ tone: Tone) -> Color {
        switch tone {
        case .success: .successText
        case .warning: .warningText
        case .production: .productionText
        case .neutral: .secondary
        }
    }
}
