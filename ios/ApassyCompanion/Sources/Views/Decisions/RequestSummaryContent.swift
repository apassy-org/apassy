import SwiftUI

/// The page of a run and of an access request below the headline: who gets which key for which
/// place, the words of the agent, the command, and the details.
struct RequestSummaryContent<Notices: View>: View {
    let summary: RequestSummary
    /// What the owner must know before the answer, or what happened to it.
    @ViewBuilder let notices: Notices

    var body: some View {
        Group { notices }.padding(.top, 12)
        RequestParties(summary: summary)
        if !summary.purpose.isEmpty { DecisionText("\(summary.agent.name) says", summary.purpose) }
        if !summary.note.isEmpty {
            Text(verbatim: summary.note)
                .font(.body)
                .foregroundStyle(R9.fg)
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
        }
        if let command = summary.command { DecisionCommand(line: command) }
        RequestDetails(details: summary.details, remarks: summary.remarks)
    }
}
