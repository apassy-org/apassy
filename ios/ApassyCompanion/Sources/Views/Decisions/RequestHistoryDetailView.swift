import ApassyVaultKit
import SwiftUI

/// Resolves the row from the authorized model on every update, so locking removes its metadata.
struct RequestHistoryDetailView: View {
    let model: QuestionsModel
    let entryID: String

    var body: some View {
        Group {
            if let entry = model.history.first(where: { $0.id == entryID }) {
                DecisionPage(title: "Request history", showsActions: false) {
                    content(entry)
                } actions: {
                    EmptyView()
                }
            } else {
                ContentUnavailableView("History unavailable", systemImage: "lock", description: Text("The vault may be locked or this local record was removed."))
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .r9SurfaceBackground()
            }
        }
        .navigationTitle("Request history")
        .navigationBarTitleDisplayMode(.inline)
    }

    @ViewBuilder
    private func content(_ entry: RequestHistoryEntry) -> some View {
        let agent = AgentName.display(entry.agent)
        DecisionHeader(
            agent: agent, tile: .credential(entry.title), sentence: "\(agent) asked to use \(entry.title)",
            detail: entry.action.capitalized, environment: entry.production ? "Production" : nil)
        DecisionOutcomeLabel(
            outcome: QuestionOutcome(
                text: RequestHistoryPresentation.status(entry), tone: RequestHistoryPresentation.tone(entry)))
        VStack(spacing: 0) {
            DecisionDivider()
            DecisionFact("Execution", "Not reported")
            DecisionFact("Project", entry.project ?? "Not reported")
            DecisionFact("Vault", model.historyVaults.first { $0.vaultID == entry.vaultID }?.vaultName ?? "Not available")
            DecisionFact("Device", entry.deviceName)
        }
        VStack(alignment: .leading, spacing: 8) {
            R9SectionHeader("Answer and confirmation")
            VStack(spacing: 0) {
                DecisionDivider()
                if let selectedKind = entry.selectedKind {
                    DecisionFact("Selected scope", RequestHistoryPresentation.scope(selectedKind))
                }
                if let confirmedKind = entry.confirmedKind {
                    DecisionFact("Confirmed scope", RequestHistoryPresentation.scope(confirmedKind))
                }
                DecisionFact(
                    "Confirmation",
                    entry.confirmedAt == nil ? "Not reported" : "Confirmed by \(entry.confirmedBy ?? entry.deviceName)")
                if let confirmed = entry.confirmedAt { DecisionFact("Confirmed at", time(confirmed)) }
                if let sent = entry.sentAt {
                    DecisionFact("Answer sent", time(sent))
                } else if let attempted = entry.attemptedAt {
                    DecisionFact("Answer attempted", time(attempted))
                }
                DecisionFact("First seen", time(entry.firstSeenAt))
                DecisionFact("Last seen", time(entry.lastSeenAt))
            }
        }
        DecisionNote(
            text: "Commands and request text are not saved. An authorization result does not report whether a command ran.")
    }

    private func time(_ seconds: Int64) -> String {
        Date(timeIntervalSince1970: TimeInterval(seconds)).formatted(date: .abbreviated, time: .shortened)
    }
}
