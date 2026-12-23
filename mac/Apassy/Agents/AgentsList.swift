import ApassyMacKit
import SwiftUI

/// The agents of this Mac, with named columns that the owner can sort.
struct AgentsList: View {
    let rows: [AgentTableRow]
    @Binding var selection: UInt64?
    let open: @MainActor (UInt64) -> Void
    let remove: @MainActor (UInt64) -> Void

    @Environment(AppRouter.self) private var router: AppRouter?
    @State private var order = [KeyPathComparator(\AgentTableRow.runsOrder, order: .reverse)]

    var body: some View {
        Table(rows.sorted(using: order), selection: $selection, sortOrder: $order) {
            TableColumn("Agent", value: \.name) { row in
                AgentNameCell(agent: row.agent)
            }
            .width(min: 180, ideal: 260)
            TableColumn("Runs", value: \.runsOrder) { row in
                number(row.runs)
            }
            .width(min: 52, ideal: 70)
            .alignment(.trailing)
            TableColumn("Asked you", value: \.askedOrder) { row in
                number(row.asked)
            }
            .width(min: 72, ideal: 84)
            .alignment(.trailing)
            TableColumn("Denied", value: \.deniedOrder) { row in
                number(row.denied)
            }
            .width(min: 56, ideal: 70)
            .alignment(.trailing)
            TableColumn("Ask rate", value: \.askRateOrder) { row in
                AskRateCell(row: row)
            }
            .width(min: 66, ideal: 130)
            .alignment(.trailing)
            TableColumn("Last request", value: \.lastRequestOrder) { row in
                Text(row.agent.lastRequestAt.map(agentTime) ?? "No requests")
                    .font(.system(size: 13))
                    .foregroundStyle(R9.mut)
                    .lineLimit(1)
            }
            .width(min: 96, ideal: 150)
            .alignment(.trailing)
            TableColumn("Details") { row in
                IconButton(icon: "chevron-right", label: "Show details of \(row.name)") { open(row.id) }
            }
            .width(48)
        }
        .tableStyle(.inset(alternatesRowBackgrounds: false))
        .scrollContentBackground(.hidden)
        .contextMenu(forSelectionType: UInt64.self) { ids in
            if let id = ids.first {
                Button("Show Details") { open(id) }
                if let router {
                    Button("Show Requests") { router.openHistory("agent=\(id)") }
                }
                Divider()
                Button("Remove Agent…", role: .destructive) { remove(id) }
            }
        } primaryAction: { ids in
            if let id = ids.first { open(id) }
        }
        .onKeyPress(.return) {
            guard let selection else { return .ignored }
            open(selection)
            return .handled
        }
        .onDeleteCommand {
            if let selection { remove(selection) }
        }
        .accessibilityLabel("Agents on this Mac")
    }

    private func number(_ value: Int?) -> some View {
        Text(value?.formatted() ?? "—")
            .font(.system(size: 13).monospacedDigit())
            .foregroundStyle(R9.fg)
            .accessibilityLabel(value?.formatted() ?? "Not available")
    }
}

private struct AgentNameCell: View {
    let agent: AgentSummary

    var body: some View {
        HStack(spacing: DS.s3) {
            Tile(icon: "square-terminal").accessibilityHidden(true)
            VStack(alignment: .leading, spacing: DS.s0_5) {
                Text(agent.name)
                    .font(.system(size: 13, weight: .medium))
                    .foregroundStyle(R9.fg)
                Text(agent.state.title)
                    .font(.system(size: 12))
                    .foregroundStyle(agent.state.needsOwner ? R9.warn : R9.mut)
            }
            .lineLimit(1)
        }
        .frame(minHeight: R9.rowHeight)
        .help("\(agent.name) · \(agent.host.title) · \(agent.state.title)")
        .accessibilityElement(children: .combine)
    }
}

private struct AskRateCell: View {
    let row: AgentTableRow

    var body: some View {
        HStack(spacing: DS.s2) {
            if let rate = row.askRate {
                ViewThatFits(in: .horizontal) {
                    Capsule().fill(R9.stroke)
                        .frame(width: 60, height: 5)
                        .overlay(alignment: .leading) {
                            Capsule().fill(row.asksOften ? R9.warn : R9.link).frame(width: 60 * min(1, rate))
                        }
                    Color.clear.frame(width: 0, height: 5)
                }
            }
            Text(agentShare(row.askRate))
                .font(.system(size: 13).monospacedDigit())
                .foregroundStyle(row.asksOften ? R9.warn : R9.fg)
                .fixedSize()
        }
        .help(row.asksOften ? "This agent asks you often." : "")
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(row.askRate == nil ? "No ask rate" : agentShare(row.askRate))
        .accessibilityValue(row.asksOften ? "Asks often" : "")
    }
}

extension AgentState {
    var title: String {
        switch self {
        case .settingUp: "Waiting for the first request"
        case .ready: "Ready"
        case .needsAttention, .unknown: "Needs attention"
        case .tokenExpired: "Token expired"
        }
    }

    var needsOwner: Bool {
        switch self {
        case .settingUp, .ready: false
        case .needsAttention, .tokenExpired, .unknown: true
        }
    }
}

/// The time, with the date when it is not today.
func agentTime(_ seconds: TimeInterval) -> String {
    let date = Date(timeIntervalSince1970: seconds)
    return Calendar.current.isDateInToday(date)
        ? date.formatted(date: .omitted, time: .shortened)
        : date.formatted(date: .abbreviated, time: .shortened)
}
