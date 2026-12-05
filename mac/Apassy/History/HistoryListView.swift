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
                ContentUnavailableView {
                    Text(model.error ?? (model.noneYet ? "No decisions yet" : "No matching decisions"))
                }
            } else {
                if let error = model.error, !model.entries.isEmpty {
                    Text(error)
                        .foregroundStyle(Color.warningText)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(DS.s3)
                }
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
        .frame(maxHeight: .infinity, alignment: .top)
    }

    private var controls: some View {
        VStack(alignment: .leading, spacing: DS.s2) {
            decisionFilters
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
        .frame(maxWidth: .infinity, alignment: .leading)
        .disabled(model.isChecking || model.isSending)
    }

    private var decisionFilters: some View {
        ViewThatFits(in: .horizontal) {
            Picker("Decisions", selection: Binding(
                get: { model.filter }, set: { value in Task { await model.setFilter(value) } }
            )) {
                ForEach(HistoryFilter.allCases, id: \.self) { Text($0.title).tag($0) }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .fixedSize(horizontal: true, vertical: false)

            LazyVGrid(columns: [GridItem(.flexible(), spacing: DS.s1), GridItem(.flexible())], spacing: DS.s1) {
                ForEach(HistoryFilter.allCases, id: \.self) { filter in
                    Toggle(isOn: Binding(
                        get: { model.filter == filter },
                        set: { selected in
                            if selected { Task { await model.setFilter(filter) } }
                        }
                    )) {
                        Text(filter.title).frame(maxWidth: .infinity)
                    }
                    .toggleStyle(.button)
                }
            }
            .accessibilityElement(children: .contain)
            .accessibilityLabel("Decisions")
        }
        .controlSize(.small)
    }

    private func row(_ entry: HistoryEntry) -> some View {
        let agent = entry.agent ?? "Agent"
        let item = entry.credential.flatMap { $0.isEmpty ? nil : $0 } ?? "Credential request"
        let status = HistoryPresentation.status(entry.outcome, device: entry.device)
        let time = model.timestamp(entry.at)
        return HStack(spacing: DS.s3) {
            Tile(icon: "terminal", size: 28)
            VStack(alignment: .leading, spacing: DS.s0_5) {
                Text("\(agent) · \(item)")
                    .font(.system(size: 13, weight: .medium))
                    .lineLimit(1)
                HistoryStatus(outcome: entry.outcome, device: entry.device, timestamp: time, muted: true)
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
    let timestamp: String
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
            Text(timestamp)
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
