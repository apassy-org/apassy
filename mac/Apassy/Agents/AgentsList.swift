import ApassyMacKit
import SwiftUI

struct AgentsList: View {
    let model: AgentsModel
    let remove: () -> Void

    var body: some View {
        List(selection: Binding(
            get: { model.selection },
            set: { id in Task { await model.select(id) } }
        )) {
            ForEach(model.agents) { agent in
                AgentRow(agent: agent).tag(agent.id)
            }
        }
        .onDeleteCommand(perform: remove)
    }
}

private struct AgentRow: View {
    let agent: AgentSummary

    private var subtitle: String {
        if agent.state == .ready, let lastRequest = agent.lastRequestAt {
            return "Ready · last request \(agentTime(lastRequest))"
        }
        return agent.state.title
    }

    var body: some View {
        HStack(spacing: DS.s3) {
            Tile(icon: "square-terminal").accessibilityHidden(true)
            VStack(alignment: .leading, spacing: DS.s0_5) {
                Text(agent.name)
                    .font(.system(size: 13, weight: .medium))
                    .lineLimit(1)
                Text(subtitle)
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .help(subtitle)
            }
            .layoutPriority(1)
            Spacer(minLength: DS.s1)
        }
        .padding(.vertical, 3)
        .accessibilityElement(children: .combine)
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
}

func agentTime(_ seconds: TimeInterval) -> String {
    Date(timeIntervalSince1970: seconds).formatted(date: .omitted, time: .shortened)
}
