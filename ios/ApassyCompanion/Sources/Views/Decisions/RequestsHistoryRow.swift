import ApassyVaultKit
import SwiftUI

/// A line of History: the credential, who asked, where, the outcome, and the time. It has no answer.
struct RequestsHistoryRow: View {
    let item: RequestHistoryItem
    /// The name of the vault on this iPhone, or nil when it is not available.
    let vaultName: String?
    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        switch item {
        case .question(let entry):
            row(
                route: .history(entry.id), title: entry.title,
                line: [AgentName.display(entry.agent), entry.project, entry.action.capitalized],
                place: [vaultName ?? "Vault not available", entry.deviceName],
                status: QuestionOutcome(
                    text: RequestHistoryPresentation.status(entry), tone: RequestHistoryPresentation.tone(entry)))
        case .access(let row):
            self.row(
                route: .access(row.id, history: true), title: AccessText.escaped(row.card.item.name),
                line: [
                    AccessText.escaped(row.card.agent.name), row.card.project.map { AccessText.escaped($0.label) },
                    row.card.action.map { AccessText.escaped($0).capitalized },
                ],
                place: [
                    vaultName ?? AccessText.escaped(row.card.vault_name),
                    AccessRequestPresentation.answerDevice(row.receipt).map { "Answered on \(AccessText.escaped($0))" }
                        ?? AccessText.escaped(row.card.asker.name),
                ],
                status: QuestionOutcome(
                    text: AccessRequestPresentation.outcome(row.receipt),
                    tone: RequestHistoryPresentation.tone(row.receipt)))
        }
    }

    private func row(
        route: DecisionRoute, title: String, line: [String?], place: [String], status: QuestionOutcome
    ) -> some View {
        VStack(spacing: 0) {
            RequestsRowLink(route: route) {
                HStack(alignment: .center, spacing: 12) {
                    if !typeSize.isAccessibilitySize { DecisionTileView(tile: .credential(title)) }
                    VStack(alignment: .leading, spacing: 2) {
                        Text(verbatim: title).font(.headline).foregroundStyle(R9.fg)
                        Text(verbatim: line.compactMap { $0 }.filter { !$0.isEmpty }.joined(separator: " · "))
                            .foregroundStyle(R9.mut)
                        Text(verbatim: place.joined(separator: " · ")).foregroundStyle(R9.mut)
                        let layout = typeSize.isAccessibilitySize
                            ? AnyLayout(VStackLayout(alignment: .leading, spacing: 2))
                            : AnyLayout(HStackLayout(alignment: .firstTextBaseline, spacing: 8))
                        layout {
                            DecisionOutcomeLabel(outcome: status)
                            Text(item.date, style: .time).monospacedDigit().foregroundStyle(R9.mut)
                        }
                        .padding(.top, 4)
                    }
                    .font(.subheadline)
                    .multilineTextAlignment(.leading)
                    .fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    Image(systemName: "chevron.right")
                        .font(.footnote.weight(.semibold))
                        .foregroundStyle(R9.mut)
                        .accessibilityHidden(true)
                }
                .padding(.vertical, 12)
                .accessibilityElement(children: .combine)
            }
            DecisionDivider()
        }
    }
}
