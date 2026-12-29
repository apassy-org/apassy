import SwiftUI

/// Who gets which key for which place, in rows that keep their order on every request.
struct RequestParties: View {
    let summary: RequestSummary

    var body: some View {
        VStack(spacing: 0) {
            RequestPartyRow(names: [summary.agent.name], note: summary.agent.note) {
                R9AgentMark(name: summary.agent.name)
            }
            ForEach(Array(summary.credentials.enumerated()), id: \.offset) { _, credential in
                RequestPartyRow(names: [credential.name], note: credential.note, isRisk: credential.isRisk) {
                    DecisionTileView(tile: .credential(credential.name))
                }
            }
            RequestPartyRow(names: summary.hosts.isEmpty ? ["No host named"] : summary.hosts, note: summary.hostNote) {
                DecisionTileView(tile: .symbol("globe"))
            }
        }
    }
}
